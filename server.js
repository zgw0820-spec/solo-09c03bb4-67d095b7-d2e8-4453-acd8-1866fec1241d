'use strict';

/**
 * Quarantine + trim pipeline and HTTP API.
 *
 * Public surface   /api/*          bench, quarantine, live slot, downloads
 * Publisher surface /publish/api/*  publish-only (the operator console talks
 *                                  to the public surface; /publish/api exists
 *                                  for integrations that only get network
 *                                  access to the publish path)
 *
 * Sizes are never buffered: uploads land on a staging file, validation reads
 * it through a 64 KiB sliding window, trimming streams section slices, and
 * downloads stream from the immutable published snapshot.
 */

const express = require('express');
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { pipeline } = require('stream/promises');

const wasm = require('./lib/wasm');
const samples = require('./lib/samples');
const { SlotStore, SlotError } = require('./lib/slotstore');
const inject = require('./lib/inject');
const { DerivedStore } = require('./lib/derived');
const { parseMultipart, MultipartError } = require('./lib/multipart');

const MAX_UPLOAD_BYTES = 64 * 1024 * 1024;
const MAX_PAYLOAD_BYTES = inject.MAX_PAYLOAD_BYTES;
const SESSION_TTL_MS = 30 * 60 * 1000;
const PAYLOAD_ID_RE = /^[a-f0-9]{24}$/;

function createApp(opts = {}) {
  const dataDir = opts.dataDir || process.env.GATEWAY_DATA_DIR || path.join(os.tmpdir(), 'edge-wasm-gateway');
  const slotDir = path.join(dataDir, 'slots');
  const stagingDir = path.join(dataDir, 'staging');
  const sessionDir = path.join(dataDir, 'sessions');
  const payloadDir = path.join(dataDir, 'payloads');
  const derivedDir = path.join(dataDir, 'derived');
  for (const d of [slotDir, stagingDir, sessionDir, payloadDir, derivedDir]) fs.mkdirSync(d, { recursive: true });
  cleanupStaging(stagingDir);

  const idleMs = opts.idleMs === undefined ? Number(process.env.GATEWAY_IDLE_MS || 15 * 60 * 1000) : opts.idleMs;
  const journal = [];
  const log = (msg) => {
    journal.push({ ...msg, at: Date.now() });
    if (journal.length > 100) journal.shift();
    if (!opts.quiet) console.log(JSON.stringify(msg));
  };
  const store = new SlotStore({ dir: slotDir, idleMs, log });
  store.startJanitor(opts.janitorMs || 15000);
  const derivedIdleMs = opts.derivedIdleMs === undefined
    ? Number(process.env.GATEWAY_DERIVED_TTL_MS || SESSION_TTL_MS)
    : opts.derivedIdleMs;
  const derivedStore = new DerivedStore({ dir: derivedDir, idleMs: derivedIdleMs, log });
  derivedStore.startJanitor(opts.janitorMs || 15000);
  const stagingMonitor = setInterval(() => {
    cleanupStaging(stagingDir);
    cleanupStaging(sessionDir, SESSION_TTL_MS);
    cleanupStaging(payloadDir, SESSION_TTL_MS);
  }, 60000);
  if (stagingMonitor.unref) stagingMonitor.unref();

  const app = express();
  app.disable('x-powered-by');
  app.enable('strict routing');

  const publicApi = express.Router();
  const publisherApi = express.Router();
  app.use('/api', publicApi);
  app.use('/publish/api', publisherApi);

  const sendError = (res, err, phase) => {
    if (err instanceof wasm.WasmError) {
      return res.status(err.status || 422).json({
        ok: false,
        phase,
        error: err.reason,
        offset: err.offset,
        reason: err.reason,
        message: err.message,
        size: err.size,
        details: err.details || null,
      });
    }
    if (err instanceof SlotError) {
      return res.status(err.status || 400).json({ ok: false, phase, code: err.code, error: err.message, reason: err.message });
    }
    if (err instanceof MultipartError || err.status || err.statusCode) {
      const status = err.status || err.statusCode || 400;
      return res.status(status).json({ ok: false, phase, error: err.message, reason: err.message, code: err.code || null });
    }
    log({ event: 'error', phase, error: err.message, stack: err.stack });
    return res.status(500).json({ ok: false, phase, error: 'internal error' });
  };

  /** Resolve a request source (raw upload, ?sample=, ?session=, ...). */
  const resolveSource = async (req, dir, prefix) => {
    if (req.query.sample) {
      const meta = samples.findSample(String(req.query.sample));
      if (!meta) throw Object.assign(new SlotError('unknown-sample', 'unknown sample', { status: 404 }));
      const file = path.join(dir, `${prefix}${meta.id}-${crypto.randomBytes(8).toString('hex')}.wasm`);
      samples.writeSample(meta.id, file);
      return { file, size: meta.size, sourceName: `sample:${meta.id}`, meta, cleanup: () => safeUnlink(file) };
    }
    if (req.query.session) {
      const s = loadSession(String(req.query.session));
      if (!s) throw new SlotError('unknown-session', 'unknown session', { status: 404 });
      return { file: s.file, size: s.size, sourceName: `session:${req.query.session}`, cleanup: () => {} };
    }
    const file = path.join(dir, `${prefix}${crypto.randomBytes(12).toString('hex')}.wasm`);
    if (!req.headers['content-length'] && !req.headers['transfer-encoding']) {
      safeUnlink(file);
      throw new SlotError('empty-body', 'no wasm bytes: send a raw body, ?sample=<id> or ?session=<id>', { status: 400 });
    }
    const upload = await takeLimited(req, MAX_UPLOAD_BYTES, file);
    if (upload.truncated) {
      safeUnlink(file);
      throw new SlotError('too-large', `upload exceeds ${MAX_UPLOAD_BYTES} bytes`, { status: 413 });
    }
    if (!upload.size) {
      safeUnlink(file);
      throw new SlotError('empty-body', 'no wasm bytes: send a raw body, ?sample=<id> or ?session=<id>', { status: 400 });
    }
    return { file, size: upload.size, sourceName: 'upload', cleanup: () => safeUnlink(file) };
  };

  /**
   * Stream an incoming body to `file`. Bytes past `limit` are counted and
   * discarded rather than buffered so a hostile upload cannot pin memory.
   */
  const takeLimited = async (req, limit, file) => {
    const fd = fs.openSync(file, 'w');
    let size = 0;
    try {
      const source = req;
      for await (const chunk of source) {
        size += chunk.length;
        if (size > limit) continue; // discard, keep draining
        let off = 0;
        while (off < chunk.length) off += fs.writeSync(fd, chunk, off, chunk.length - off);
      }
      return { size, truncated: size > limit };
    } catch (e) {
      throw new SlotError('aborted', `upload failed: ${e.message}`, { status: 400 });
    } finally {
      fs.closeSync(fd);
    }
  };

  const withSource = async (req, dir, prefix, fn) => {
    let source;
    try {
      source = await resolveSource(req, dir, prefix);
      const result = await fn(source);
      return result;
    } finally {
      if (source && source.cleanup) source.cleanup();
    }
  };

  /** Quick metadata dump: used by the UI for uploaded / sample bytes. */
  const describe = (analysis, retained) => {
    const retainSet = new Set(retained || []);
    return {
      sections: analysis.sections.map((s) => ({
        id: s.id,
        name: s.name,
        label: s.id === 0 ? (retainSet.has(s.name) ? 'custom-retained' : 'custom-dropped') : wasm.STANDARD_NAMES[s.id],
        offset: s.offset,
        size: s.size,
        exportCount: s.exportCount,
      })),
      exports: analysis.exports.map((e) => ({ name: e.name, kind: e.kind, index: e.index, offset: e.offset })),
      exportCount: analysis.exportCount,
    };
  };

  const runQuarantine = async (source, { requiredNames = [], retained = [], sessionId }) => {
    const rssBefore = process.memoryUsage().rss;
    const started = process.hrtime.bigint();
    let analysis = null;
    let verdict = 'accept';
    let failure = null;
    try {
      analysis = wasm.analyzeFile(source.file, { requiredNames });
      if (source.size !== analysis.size) throw new Error('source size changed during decode');
      try {
        wasm.checkRequired(analysis, requiredNames);
      } catch (e) {
        if (!(e instanceof wasm.WasmError)) throw e;
        verdict = 'reject-export';
        failure = { error: e.reason, offset: e.offset };
      }
    } catch (e) {
      if (!(e instanceof wasm.WasmError)) throw e;
      verdict = 'reject-structure';
      failure = { error: e.reason, offset: e.offset };
    }
    const rssAfter = process.memoryUsage().rss;
    const meta = {
      sourceName: source.sourceName,
      size: source.size,
      sha256: sha256File(source.file),
      verdict,
      failure,
      requiredNames,
      retained,
      sectionCount: analysis ? analysis.sections.length : 0,
      exportCount: analysis ? analysis.exportCount : 0,
      analysis: analysis ? {
        ...describe(analysis, retained),
        standard: analysis.sections.filter((s) => s.id !== 0).map((s) => ({
          id: s.id, name: wasm.STANDARD_NAMES[s.id], offset: s.offset, size: s.size,
        })),
        custom: analysis.sections.filter((s) => s.id === 0).map((s) => ({
          name: s.name, offset: s.offset, size: s.size, retained: (retained || []).includes(s.name),
        })),
      } : null,
      decodeMs: Number(process.hrtime.bigint() - started) / 1e6,
      peakRssDelta: Math.max(0, rssAfter - rssBefore),
    };
    if (sessionId) saveSession(sessionId, source.file, meta);
    return { ok: true, id: sessionId, ...meta };
  };

  const parseList = (v, fallback) => {
    if (v === undefined || v === null || v === '') return fallback;
    const s = Array.isArray(v) ? v.join(',') : String(v);
    return s.split(',').map((x) => x.trim()).filter(Boolean);
  };

  const sourceDefaults = (req) => {
    const meta = req.query.sample ? samples.findSample(String(req.query.sample)) : null;
    return {
      required: parseList(req.query.required, meta ? meta.requiredNames : []),
      retained: parseList(req.query.retained, meta ? meta.retained : []),
    };
  };

  // ---- bench -------------------------------------------------------------

  publicApi.get('/health', (req, res) => {
    res.json({ ok: true, uptime: Math.round(process.uptime()), generation: store.generation, rss: process.memoryUsage().rss });
  });

  publicApi.get('/samples', (req, res) => {
    res.json({ ok: true, samples: samples.allSamples() });
  });

  publicApi.get('/samples/:id/raw', (req, res) => {
    const meta = samples.findSample(String(req.params.id));
    if (!meta) return res.status(404).json({ ok: false, error: 'unknown sample' });
    res.setHeader('content-type', 'application/wasm');
    res.setHeader('content-length', String(meta.size));
    res.setHeader('x-sample-id', meta.id);
    const tmp = path.join(stagingDir, `dl-${crypto.randomBytes(8).toString('hex')}.wasm`);
    try {
      samples.writeSample(meta.id, tmp);
    } catch (e) {
      return sendError(res, e, 'sample');
    }
    res.on('close', () => safeUnlink(tmp));
    pipeline(fs.createReadStream(tmp), res).catch(() => safeUnlink(tmp));
  });

  // ---- quarantine --------------------------------------------------------

  const quarantineHandler = (req, res) => withSource(req, stagingDir, 'q-', async (source) => {
    const { required, retained } = sourceDefaults(req);
    const result = await runQuarantine(source, { requiredNames: required, retained });
    res.json(result);
  }).catch((err) => sendError(res, err, 'quarantine'));

  publicApi.post('/quarantine', quarantineHandler);
  publicApi.post('/quarantine/:sample', (req, res) => { req.query.sample = req.params.sample; return quarantineHandler(req, res); });

  // ---- slots -------------------------------------------------------------

  publicApi.get('/slots', (req, res) => {
    const slot = store.snapshotInfo();
    res.json({ ok: true, slot, blobs: store.blobInfo(), journal: journal.slice(-20) });
  });

  publicApi.get('/slots/current.wasm', (req, res) => store.handle(req, res));
  publicApi.get('/slots/current/download', (req, res) => {
    res.setHeader('content-disposition', 'attachment; filename="slot-current.wasm"');
    store.handle(req, res);
  });

  publicApi.get('/state', (req, res) => res.json({
    ok: true, slot: store.snapshotInfo(), blobs: store.blobInfo(), journal: journal.slice(-20),
  }));

  publicApi.post('/admin/reap', (req, res) => {
    store._gcNow();
    res.json({ ok: true, blobs: store.blobInfo() });
  });

  // ---- publish -----------------------------------------------------------

  const publishHandler = (req, res) => withSource(req, stagingDir, 'p-', async (source) => {
    const { required, retained } = sourceDefaults(req);
    const result = await publishFile(source, { requiredNames: required, retained, dryRun: truthy(req.query.dryRun) });
    res.status(result.published ? 201 : 200).json({ ok: true, ...result });
  }).catch((err) => sendError(res, err, 'publish'));

  publisherApi.post('/publish', publishHandler);
  publicApi.post('/publish', publishHandler);
  const publishById = (req, res) => { req.query.sample = req.params.sample; return publishHandler(req, res); };
  publisherApi.post('/publish/:sample', publishById);
  publicApi.post('/publish/:sample', publishById);

  /** Strict validation + trim + atomic rename + snapshot swap. */
  const publishFile = async (source, { requiredNames, retained, dryRun }) => {
    const started = process.hrtime.bigint();
    const rssBefore = process.memoryUsage().rss;
    const analysis = wasm.analyzeFile(source.file, { requiredNames });
    wasm.checkRequired(analysis, requiredNames); // throws -> live slot untouched

    const generation = store.generation + 1;
    const staging = path.join(stagingDir, `gen-${generation}-${crypto.randomBytes(6).toString('hex')}.wasm`);
    let hash;
    try {
      const trimmed = wasm.writeTrimmedFile(source.file, analysis.sections, retained, staging);
      hash = trimmed.sha256;
      const outAnalysis = wasm.analyzeFile(staging, { requiredNames });
      wasm.checkRequired(outAnalysis, requiredNames);
      const exported = outAnalysis.exports.map((e) => ({ name: e.name, kind: e.kind, index: e.index }));
      const keptCustom = outAnalysis.sections.filter((s) => s.id === 0).map((s) => s.name);
      const droppedCustom = analysis.sections.filter((s) => s.id === 0 && !retained.includes(s.name)).map((s) => s.name);
      const summary = {
        sourceName: source.sourceName,
        generation,
        sourceSize: source.size,
        size: trimmed.size,
        sha256: hash,
        exports: exported,
        keptCustomSections: keptCustom,
        droppedCustomSections: droppedCustom,
        retainedNames: retained,
        requiredNames,
        decodeMs: Number(process.hrtime.bigint() - started) / 1e6,
      };
      if (dryRun) {
        safeUnlink(staging);
        return { ...summary, ok: true, published: false, dryRun: true };
      }
      const finalPath = path.join(slotDir, `slot-gen-${generation}-${hash.slice(0, 12)}.wasm`);
      fs.renameSync(staging, finalPath);
      const blob = store.publish({ file: finalPath, size: trimmed.size, sha256: hash, exports: exported, retained: keptCustom, sourceSize: source.size });
      log({ event: 'published', generation: blob.generation, size: trimmed.size, sha256: hash, droppedCustomSections: droppedCustom });
      return { ...summary, ok: true, published: true, publishedAt: blob.createdAt, peakRssDelta: Math.max(0, process.memoryUsage().rss - rssBefore) };
    } catch (err) {
      safeUnlink(staging);
      throw err;
    }
  };

  // ---- rule-package derivation (本地规则包 → 派生 Wasm) ------------------

  const jsonBodyParser = express.json({ limit: '16mb' });

  const newTempName = (prefix, ext = '.wasm') =>
    path.join(stagingDir, `${prefix}${crypto.randomBytes(12).toString('hex')}${ext}`);

  const runCleanups = (cleanups) => {
    for (const fn of cleanups || []) {
      try { fn(); } catch (_) { /* cleanup best effort */ }
    }
  };

  const payloadFromId = (id) => {
    const sid = String(id == null ? '' : id);
    if (!PAYLOAD_ID_RE.test(sid)) {
      throw new SlotError('bad-payload-id', 'payload id must be 24 hex characters', { status: 400 });
    }
    const file = path.join(payloadDir, `${sid}.bin`);
    if (!fs.existsSync(file)) {
      throw new SlotError('unknown-payload', `payload ${sid} not found; upload it via POST /api/derive/payload`, { status: 404 });
    }
    return { file, size: fs.statSync(file).size, owned: false };
  };

  /** Resolve a server-side base source (slot / sample / session). */
  const resolveServerBase = (q, cleanups) => {
    if (q.source === 'slot' || truthy(q.slot) || q.baseSource === 'slot') {
      if (!store.slot) {
        throw new SlotError('no-slot', '当前槽位为空：请先发布基座 Wasm，或选择内置样本/上传模块', { status: 404 });
      }
      return { file: store.slot.file, size: store.slot.size, sourceName: `slot:gen${store.slot.generation}`, owned: false };
    }
    const sampleId = q.sample || q.sampleId;
    if (sampleId) {
      const meta = samples.findSample(String(sampleId));
      if (!meta) throw new SlotError('unknown-sample', `unknown sample ${sampleId}`, { status: 404 });
      const file = newTempName('d-sample-');
      samples.writeSample(meta.id, file);
      cleanups.push(() => safeUnlink(file));
      return { file, size: meta.size, sourceName: `sample:${meta.id}`, owned: true };
    }
    const sessionId = q.session || q.baseSession;
    if (sessionId) {
      const s = loadSession(String(sessionId));
      if (!s) throw new SlotError('unknown-session', 'unknown session', { status: 404 });
      return { file: s.file, size: s.size, sourceName: `session:${sessionId}`, owned: false };
    }
    return null;
  };

  const writeEncodedTemp = (value, encoding, prefix, ext) => {
    const buf = encoding === 'hex' ? Buffer.from(String(value), 'hex') : Buffer.from(String(value), 'base64');
    const file = newTempName(prefix, ext);
    fs.writeFileSync(file, buf);
    return { file, size: buf.length };
  };

  const firstUploadedFile = (mp, aliases) => {
    for (const a of aliases) {
      if (mp.files[a] && mp.files[a].length) return mp.files[a][0];
    }
    const keys = Object.keys(mp.files);
    for (const a of aliases) {
      const hit = keys.find((k) => k.toLowerCase() === String(a).toLowerCase());
      if (hit) return mp.files[hit][0];
    }
    return null;
  };

  /**
   * Resolve one derive request into { base, payload, params, mode }.
   * Supports multipart/form-data, JSON (base64/hex) and the raw-body + query
   * style used by the rest of the bench API. When the base is chosen
   * server-side (slot/sample/session), a raw request body is the payload;
   * when the raw body is the uploaded base, the payload arrives via
   * /api/derive/payload + payloadId (or multipart/JSON).
   */
  const resolveDeriveRequest = async (req, cleanups) => {
    const q = req.query || {};
    const ctype = String(req.headers['content-type'] || '');
    let params = { ...(req.body && typeof req.body === 'object' ? req.body : {}), ...q };
    let base = null;
    let payload = null;
    let download = truthy(q.download) || q.mode === 'download' || /application\/wasm/i.test(String(req.headers.accept || ''));
    let dryRun = truthy(q.dryRun);

    const payloadFromField = (v, enc) => {
      const w = writeEncodedTemp(v, enc, 'd-payload-', '.bin');
      cleanups.push(() => safeUnlink(w.file));
      return { file: w.file, size: w.size, owned: true };
    };
    const baseFromField = (v, enc) => {
      const w = writeEncodedTemp(v, enc, 'd-base-', '.wasm');
      cleanups.push(() => safeUnlink(w.file));
      return { file: w.file, size: w.size, sourceName: enc === 'hex' ? 'upload:base-hex' : 'upload:base-base64', owned: true };
    };
    const streamRawBase = async () => {
      const file = newTempName('d-base-');
      const up = await takeLimited(req, MAX_UPLOAD_BYTES, file);
      if (up.truncated) { safeUnlink(file); throw new SlotError('too-large', `base exceeds ${MAX_UPLOAD_BYTES} bytes`, { status: 413 }); }
      if (!up.size) { safeUnlink(file); throw new SlotError('empty-body', 'no base wasm bytes: send the module as the raw body', { status: 400 }); }
      cleanups.push(() => safeUnlink(file));
      return { file, size: up.size, sourceName: 'upload', owned: true };
    };
    const streamRawPayload = async () => {
      const file = newTempName('d-payload-', '.bin');
      const up = await takeLimited(req, MAX_PAYLOAD_BYTES, file);
      if (up.truncated) { safeUnlink(file); throw new SlotError('too-large', `payload exceeds ${MAX_PAYLOAD_BYTES} bytes`, { status: 413 }); }
      cleanups.push(() => safeUnlink(file));
      return { file, size: up.size, owned: true };
    };

    if (ctype.startsWith('multipart/form-data')) {
      const mp = await parseMultipart(req, { fileDir: stagingDir, filePrefix: 'dmp-', maxFileBytes: MAX_UPLOAD_BYTES });
      for (const [k, v] of Object.entries(mp.fields)) q[k] = v;
      params = { ...(req.body || {}), ...q };
      download = download || truthy(mp.fields.download);
      dryRun = dryRun || truthy(mp.fields.dryRun);

      const basePart = firstUploadedFile(mp, ['base', 'module', 'wasm', 'baseModule', 'baseWasm', 'wasmModule', 'base_file', 'baseFile']);
      if (basePart) {
        base = { file: basePart.path, size: basePart.size, sourceName: `upload:${basePart.filename || 'module.wasm'}`, owned: true };
        cleanups.push(() => safeUnlink(basePart.path));
      } else {
        base = resolveServerBase(q, cleanups);
      }
      const payPart = firstUploadedFile(mp, ['payload', 'rules', 'rule', 'rulePackage', 'rule_package', 'rulepack', 'package', 'data', 'payloadFile', 'payload_file']);
      if (payPart) {
        payload = { file: payPart.path, size: payPart.size, owned: true };
        cleanups.push(() => safeUnlink(payPart.path));
      } else if (mp.fields.payloadId) {
        payload = payloadFromId(mp.fields.payloadId);
      } else if (mp.fields.payloadBase64) {
        payload = payloadFromField(mp.fields.payloadBase64, 'base64');
      } else if (mp.fields.payloadHex) {
        payload = payloadFromField(mp.fields.payloadHex, 'hex');
      }
    } else if (ctype.startsWith('application/json')) {
      const b = req.body && typeof req.body === 'object' ? req.body : {};
      params = { ...b, ...q };
      download = download || truthy(b.download);
      dryRun = dryRun || truthy(b.dryRun);

      if (b.baseBase64) base = baseFromField(b.baseBase64, 'base64');
      else if (b.baseHex) base = baseFromField(b.baseHex, 'hex');
      else base = resolveServerBase(params, cleanups);

      if (b.payloadId || q.payloadId) payload = payloadFromId(b.payloadId || q.payloadId);
      else if (b.payloadBase64) payload = payloadFromField(b.payloadBase64, 'base64');
      else if (b.payloadHex) payload = payloadFromField(b.payloadHex, 'hex');
      else if (typeof b.payload === 'string') payload = payloadFromField(Buffer.from(b.payload, 'utf8').toString('base64'), 'base64');
    } else {
      const serverBase = resolveServerBase(q, cleanups);
      if (q.payloadId) {
        payload = payloadFromId(q.payloadId);
        base = serverBase || await streamRawBase();
      } else if (q.payloadBase64) {
        base = serverBase || await streamRawBase();
        payload = payloadFromField(q.payloadBase64, 'base64');
      } else if (q.payloadHex) {
        base = serverBase || await streamRawBase();
        payload = payloadFromField(q.payloadHex, 'hex');
      } else if (serverBase) {
        base = serverBase;
        const hasBody = req.headers['content-length'] !== undefined || req.headers['transfer-encoding'];
        if (!hasBody) {
          throw new SlotError('missing-payload', 'select a server-side base and send the rule package as the raw request body', { status: 400 });
        }
        payload = await streamRawPayload();
      } else {
        base = await streamRawBase();
        throw new SlotError('missing-payload', 'base module uploaded as the raw body; send the payload to POST /api/derive/payload and pass ?payloadId=<id>, or use multipart/form-data', { status: 400 });
      }
    }

    if (!base) throw new SlotError('missing-base', 'could not resolve a base module (use source=slot, sample=<id>, session=<id>, a base file part or a raw wasm body)', { status: 400 });
    if (!payload) throw new SlotError('missing-payload', 'rule package payload is required', { status: 400 });
    if (payload.size > MAX_PAYLOAD_BYTES) {
      throw new SlotError('too-large', `payload exceeds ${MAX_PAYLOAD_BYTES} bytes`, { status: 413 });
    }
    return { base, payload, params, download, dryRun };
  };

  /** Upload a raw rule-package body; returns a payload id for derive calls. */
  const payloadUploadHandler = async (req, res) => {
    const id = crypto.randomBytes(12).toString('hex');
    const file = path.join(payloadDir, `${id}.bin`);
    try {
      const upload = await takeLimited(req, MAX_PAYLOAD_BYTES, file);
      if (upload.truncated) {
        safeUnlink(file);
        throw new SlotError('too-large', `payload exceeds ${MAX_PAYLOAD_BYTES} bytes`, { status: 413 });
      }
      res.json({ ok: true, payloadId: id, size: upload.size, sha256: sha256File(file) });
    } catch (err) {
      safeUnlink(file);
      sendError(res, err, 'payload');
    }
  };

  const deriveHandler = async (req, res) => {
    const cleanups = [];
    let resolved;
    try {
      resolved = await resolveDeriveRequest(req, cleanups);
    } catch (err) {
      runCleanups(cleanups);
      return sendError(res, err, 'derive');
    }
    const { base, payload, params, download, dryRun } = resolved;
    const outFile = dryRun ? newTempName('dry-derived-') : path.join(derivedDir, `derived-${crypto.randomBytes(10).toString('hex')}.wasm`);
    let report;
    try {
      report = inject.derivePackageFiles(base.file, payload.file, params, outFile);
    } catch (err) {
      safeUnlink(outFile);
      runCleanups(cleanups);
      log({ event: 'derive-rejected', reason: err.reason || err.message, offset: err.offset });
      return sendError(res, err, 'derive');
    }
    const sourceInfo = { name: base.sourceName || 'unknown', size: base.size, sha256: sha256File(base.file) };
    runCleanups(cleanups);

    if (dryRun) {
      safeUnlink(outFile);
      return res.status(200).json({ ok: true, phase: 'derive', dryRun: true, source: sourceInfo, ...report, derived: null });
    }

    const snapshot = derivedStore.create({
      file: outFile,
      size: report.size,
      sha256: report.sha256,
      filename: report.filename,
      report,
    });
    log({
      event: 'derived', id: snapshot.id, size: report.size,
      pagesAfter: report.pages.after, addrName: report.params.addrName, lenName: report.params.lenName,
      offset: report.params.offset, payloadSize: report.params.payloadSize,
    });

    if (download) return derivedStore.streamCreated(snapshot, req, res, { attachment: true });
    return res.status(200).json({
      ok: true,
      phase: 'derive',
      source: sourceInfo,
      ...report,
      // common aliases for integrations expecting flat field names
      pageSize: report.pages.pageSize,
      initialPages: report.pages.before,
      finalPages: report.pages.after,
      pageCount: report.pages.after,
      bindings: report.binds,
      dataSegments: report.segments,
      derived: derivedStore.info(snapshot.id),
    });
  };

  const deriveAliases = [
    '/derive', '/inject', '/derive-package', '/derive-package-v2',
    '/rule-package', '/rules/inject', '/rules/derive', '/package/derive',
    '/patch-rule', '/patch',
  ];
  for (const router of [publicApi, publisherApi]) {
    for (const p of deriveAliases) router.post(p, jsonBodyParser, deriveHandler);
    router.post('/derive/payload', payloadUploadHandler);
    router.post('/inject/payload', payloadUploadHandler);
    router.get('/derived/:id', (req, res) => {
      try { res.json({ ok: true, derived: derivedStore.info(req.params.id) }); }
      catch (e) { sendError(res, e, 'derived'); }
    });
    router.get('/derived/:id/download', (req, res) => derivedStore.handle(req, res, req.params.id, { attachment: true }));
    router.get('/derived/:id/raw', (req, res) => derivedStore.handle(req, res, req.params.id, { attachment: false }));
  }
  // Convenience: derive directly from the live slot with the raw body = payload.
  publicApi.post('/slots/current/derive', (req, res) => {
    req.query = req.query || {};
    req.query.source = 'slot';
    deriveHandler(req, res);
  });

  // ---- sessions ----------------------------------------------------------

  const validSessionId = (id) => typeof id === 'string' && /^[a-f0-9]{16}$/.test(id);
  const sessionWasm = (id) => path.join(sessionDir, `${id}.wasm`);
  const sessionJson = (id) => path.join(sessionDir, `${id}.json`);

  function saveSession(id, file, meta) {
    // copy on disk, never through a Buffer, so large uploads stay off-heap
    fs.copyFileSync(file, sessionWasm(id));
    fs.writeFileSync(sessionJson(id), JSON.stringify(meta));
  }

  function loadSession(id) {
    if (!validSessionId(id)) return null;
    const file = sessionWasm(id);
    if (!fs.existsSync(file)) return null;
    return { file, size: fs.statSync(file).size };
  }

  const sessionMeta = (id) => (validSessionId(id) && fs.existsSync(sessionJson(id)) ? JSON.parse(fs.readFileSync(sessionJson(id), 'utf8')) : null);

  publicApi.get('/sessions/:id', (req, res) => {
    const meta = sessionMeta(String(req.params.id));
    if (!meta || !loadSession(String(req.params.id))) return res.status(404).json({ ok: false, error: 'unknown session' });
    res.json({ ok: true, id: req.params.id, ...meta });
  });

  // Upload once, keep a session, then re-quarantine / publish by session id.
  // Regular /quarantine requests do not persist uploads.
  publicApi.post('/bench', (req, res) => withSource(req, stagingDir, 'b-', async (source) => {
    const { required, retained } = sourceDefaults(req);
    const id = crypto.randomBytes(8).toString('hex');
    const result = await runQuarantine(source, { requiredNames: required, retained, sessionId: id });
    res.json(result);
  }).catch((err) => sendError(res, err, 'bench')));

  // ---- page --------------------------------------------------------------

  app.get('/publisher/', (req, res) => res.sendFile(path.join(__dirname, 'public', 'publisher.html')));
  app.get('/publisher', (req, res) => res.redirect('/publisher/'));
  app.get('/', (req, res) => res.redirect('/publisher/'));
  app.use('/static', express.static(path.join(__dirname, 'public')));

  app.use((req, res) => res.status(404).json({ ok: false, error: 'not found' }));
  // eslint-disable-next-line no-unused-vars
  app.use((err, req, res, next) => {
    if (err && (err.type === 'entity.too.large' || err.code === 'LIMIT_FILE_SIZE')) {
      return res.status(413).json({ ok: false, error: `payload exceeds ${MAX_UPLOAD_BYTES} bytes` });
    }
    if (err && err.type === 'entity.parse.failed') {
      return res.status(400).json({ ok: false, phase: 'http', error: 'invalid JSON body', reason: err.message, offset: null });
    }
    return sendError(res, err, 'http');
  });

  return {
    app, store, derivedStore, log, journal, publishFile, runQuarantine, deriveHandler,
    loadSession, dataDir, sessionMeta, constants: { MAX_UPLOAD_BYTES, MAX_PAYLOAD_BYTES, SESSION_TTL_MS },
  };
}

function safeUnlink(file) {
  try {
    fs.unlinkSync(file);
  } catch (e) {
    if (e.code !== 'ENOENT') throw e;
  }
}

function truthy(v) {
  return v === '' || v === '1' || v === 'true' || v === true;
}

function cleanupStaging(dir, ttlMs = 60 * 60 * 1000) {
  try {
    for (const name of fs.readdirSync(dir)) {
      const file = path.join(dir, name);
      try {
        if (Date.now() - fs.statSync(file).mtimeMs > ttlMs) fs.unlinkSync(file);
      } catch (_) { /* raced */ }
    }
  } catch (_) { /* dir missing */ }
}

function sha256File(file) {
  const hash = crypto.createHash('sha256');
  const fd = fs.openSync(file, 'r');
  const buf = Buffer.allocUnsafe(64 * 1024);
  try {
    let pos = 0;
    for (;;) {
      const n = fs.readSync(fd, buf, 0, buf.length, pos);
      if (n <= 0) break;
      hash.update(buf.subarray(0, n));
      pos += n;
    }
  } finally {
    fs.closeSync(fd);
  }
  return hash.digest('hex');
}

function startServer(opts = {}) {
  const ctx = createApp(opts);
  const port = opts.port || Number(process.env.PORT || 8080);
  const server = ctx.app.listen(port, () => {
    console.log(JSON.stringify({ event: 'listening', port, dataDir: ctx.dataDir }));
  });
  return { ...ctx, server };
}

module.exports = { createApp, startServer, MAX_UPLOAD_BYTES, sha256File };

if (require.main === module) startServer();
