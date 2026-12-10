'use strict';

/**
 * Tests for the local rule-package injection / derived-package pipeline:
 * byte-level patch contract, page/overlap/cap rules, engine instantiation and
 * readback, HTTP API (raw / payload-id / slot / multipart / JSON), locked
 * derived snapshots not blocking slot switches, and the 32 MiB streaming RSS
 * bound.
 */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const crypto = require('node:crypto');

const { createApp } = require('../server');
const wasm = require('../lib/wasm');
const inject = require('../lib/inject');
const samples = require('../lib/samples');
const { buildRuleBase, buildMemoryImportBase, buildSampleModule } = require('../lib/build');

const ADDR = 'site.rule_addr';
const LEN = 'site.rule_len';

function tempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

async function startApp(opts = {}) {
  const dataDir = opts.dataDir || tempDir('inject-test-');
  const ctx = createApp({ dataDir, quiet: true, idleMs: 0, derivedIdleMs: 0, janitorMs: 60000, ...opts });
  const server = ctx.app.listen(0);
  await new Promise((r) => server.once('listening', r));
  const base = `http://127.0.0.1:${server.address().port}`;
  return {
    ctx, server, base, dataDir,
    async close() {
      await new Promise((r) => server.close(r));
      ctx.derivedStore.close();
      ctx.store.close();
      fs.rmSync(dataDir, { recursive: true, force: true });
    },
  };
}

async function jsonFetch(url, opts) {
  const res = await fetch(url, opts);
  const text = await res.text();
  let body = null;
  try { body = JSON.parse(text); } catch (_) { body = { raw: text.slice(0, 200) }; }
  return { status: res.status, headers: res.headers, body };
}

function rulePayload(n, fill = 0x5a) {
  return Buffer.alloc(n, fill);
}

// ---------------------------------------------------------------------------
// Unit: buffer patching + instantiation readback
// ---------------------------------------------------------------------------

test('derivePackage patches the contract base and the derived module reads back via the two exports', () => {
  const base = buildRuleBase();
  const payload = Buffer.from('RULE-PACKAGE-CONTENT-0123456789', 'utf8');
  const offset = 4096;
  const out = inject.derivePackage(base, payload, { addrName: ADDR, lenName: LEN, offset });

  assert.ok(out.bytes.length > base.length);
  assert.ok(WebAssembly.validate(new Uint8Array(out.bytes)), 'derived module must be engine-valid');

  const analyzed = wasm.analyze(new wasm.BufferSource(out.bytes));
  const ids = analyzed.sections.map((s) => s.id);
  assert.deepStrictEqual(ids, [1, 2, 3, 5, 6, 7, 10, 11]);

  // The two new exports are kind 3 pointing at the two new immutable globals.
  const addrExport = analyzed.exports.find((e) => e.name === ADDR);
  const lenExport = analyzed.exports.find((e) => e.name === LEN);
  assert.ok(addrExport && addrExport.kind === 3);
  assert.ok(lenExport && lenExport.kind === 3);
  assert.strictEqual(addrExport.index, 1); // one pre-existing global (index 0)
  assert.strictEqual(lenExport.index, 2);

  // 5-byte s32 LEB encodings are present exactly as required.
  const addrLeb = wasm.s32Leb5(offset);
  const lenLeb = wasm.s32Leb5(payload.length);
  assert.ok(out.bytes.includes(Buffer.concat([Buffer.from([0x41]), addrLeb, Buffer.from([0x0b])])), 'address global uses 5-byte i32.const');
  assert.ok(out.bytes.includes(Buffer.concat([Buffer.from([0x41]), lenLeb, Buffer.from([0x0b])])), 'length global uses 5-byte i32.const');
  assert.strictEqual(addrLeb.length, 5);
  assert.strictEqual(lenLeb.length, 5);

  const rb = inject.readBackPayload(out.bytes, { addrName: ADDR, lenName: LEN });
  assert.strictEqual(rb.address, offset);
  assert.strictEqual(rb.length, payload.length);
  assert.ok(rb.bytes.equals(payload), 'payload read back through the bound exports');
  assert.strictEqual(rb.memoryPages, 1);

  // Original segment bytes are unchanged in the instantiated memory.
  const inst = new WebAssembly.Instance(new WebAssembly.Module(new Uint8Array(out.bytes)));
  const mem = new Uint8Array(inst.exports.memory.buffer);
  assert.ok(Buffer.from(mem.subarray(0, 19)).equals(Buffer.from('ORIGINAL-SEGMENT-00')));

  // Report surfaces pages, binds and segments.
  assert.strictEqual(out.report.pages.before, 1);
  assert.strictEqual(out.report.pages.after, 1);
  assert.deepStrictEqual(out.report.binds.map((b) => b.value), [offset, payload.length]);
  assert.strictEqual(out.report.segments.length, 2);
  assert.strictEqual(out.report.segments[0].kind, 'original');
  assert.strictEqual(out.report.segments[1].kind, 'rule-package');
});

test('page growth is in 64 KiB steps and the new segment lands beyond the old page', () => {
  const offset = 2 * inject.PAGE_SIZE + 16; // needs 3 initial pages
  const payload = rulePayload(128);
  const base = buildRuleBase({ minPages: 1 });
  const out = inject.derivePackage(base, payload, { addrName: 'a_addr', lenName: 'a_len', offset });
  assert.strictEqual(out.report.pages.after, 3);
  assert.strictEqual(out.report.pages.addedPages, 2);
  assert.strictEqual(out.report.pages.expanded, true);

  const contract = inject.inspectContract(new wasm.BufferSource(out.bytes), wasm.analyze(new wasm.BufferSource(out.bytes)));
  assert.strictEqual(contract.memory.minPages, 3);

  const rb = inject.readBackPayload(out.bytes, { addrName: 'a_addr', lenName: 'a_len' });
  assert.strictEqual(rb.memoryPages, 3);
  assert.ok(rb.bytes.equals(payload));
});

test('untouched sections are copied byte-for-byte; only 5/6/7/11 change', () => {
  const base = buildRuleBase();
  const srcAnalysis = wasm.analyze(new wasm.BufferSource(base));
  const out = inject.derivePackage(base, rulePayload(32), { addrName: ADDR, lenName: LEN, offset: 1024 });
  const outAnalysis = wasm.analyze(new wasm.BufferSource(out.bytes));
  for (const id of [1, 2, 3, 10]) {
    const a = srcAnalysis.sections.find((s) => s.id === id);
    const b = outAnalysis.sections.find((s) => s.id === id);
    assert.ok(base.subarray(a.bodyStart, a.bodyEnd).equals(out.bytes.subarray(b.bodyStart, b.bodyEnd)), `section ${id} body verbatim`);
    assert.ok(base.subarray(a.offset, a.bodyStart).equals(out.bytes.subarray(b.offset, b.bodyStart)), `section ${id} header verbatim`);
  }
});

test('empty payload adds an empty segment and is allowed at any non-overlapping offset', () => {
  const out = inject.derivePackage(buildRuleBase(), Buffer.alloc(0), { addrName: 'e_addr', lenName: 'e_len', offset: 777 });
  assert.strictEqual(out.report.segments[1].length, 0);
  const rb = inject.readBackPayload(out.bytes, { addrName: 'e_addr', lenName: 'e_len' });
  assert.strictEqual(rb.length, 0);
  assert.strictEqual(rb.bytes.length, 0);
});

// ---------------------------------------------------------------------------
// Validation / rejection
// ---------------------------------------------------------------------------

test('overlap with a non-empty original segment is rejected with a base byte offset', () => {
  const base = buildRuleBase({ segments: [{ offset: 0, bytes: Buffer.alloc(16, 0xaa) }] });
  assert.throws(
    () => inject.derivePackage(base, rulePayload(8), { addrName: 'x', lenName: 'y', offset: 8 }),
    (e) => e instanceof wasm.WasmError && typeof e.offset === 'number' && /overlap/.test(e.reason),
  );
  // Empty original segments never conflict.
  const emptyBase = buildRuleBase({ segments: [{ offset: 0, bytes: Buffer.alloc(0) }] });
  const out = inject.derivePackage(emptyBase, rulePayload(8), { addrName: 'x', lenName: 'y', offset: 0 });
  assert.strictEqual(out.report.segments.length, 2);
});

test('parameter errors: missing / equal / empty / negative / non-integer names and offset', () => {
  const base = buildRuleBase();
  assert.throws(() => inject.derivePackage(base, rulePayload(1), { lenName: 'l' }), /address export name is required/);
  assert.throws(() => inject.derivePackage(base, rulePayload(1), { addrName: 'a' }), /length export name is required/);
  assert.throws(() => inject.derivePackage(base, rulePayload(1), { addrName: 'same', lenName: 'same' }), /must be different/);
  assert.throws(() => inject.derivePackage(base, rulePayload(1), { addrName: '', lenName: 'l' }), /must not be empty/);
  assert.throws(() => inject.derivePackage(base, rulePayload(1), { addrName: 'a', lenName: 'l', offset: -1 }), /non-negative integer/);
  assert.throws(() => inject.derivePackage(base, rulePayload(1), { addrName: 'a', lenName: 'l', offset: 1.5 }), /non-negative integer/);
  assert.throws(() => inject.derivePackage(base, rulePayload(1), { addrName: 'run', lenName: 'l', offset: 0 }), /already exists/);
  assert.throws(() => inject.derivePackage(base, rulePayload(1), { addrName: 'memory', lenName: 'l', offset: 0 }), /already exists/);
});

test('page caps: declared max and the 65536-page hard limit are enforced', () => {
  const capped = buildRuleBase({ minPages: 1, maxPages: 1 });
  assert.throws(
    () => inject.derivePackage(capped, rulePayload(70000), { addrName: 'a', lenName: 'b', offset: 0 }),
    (e) => /declared memory maximum/.test(e.reason) && typeof e.offset === 'number',
  );
  const hugeOffset = inject.MAX_PAGES * inject.PAGE_SIZE; // exactly 4 GiB -> end beyond cap with payload
  assert.throws(
    () => inject.derivePackage(buildRuleBase(), rulePayload(1), { addrName: 'a', lenName: 'b', offset: hugeOffset }),
    /non-negative s32 range|hard cap/,
  );
});

test('base contract: memory import and missing required sections are rejected with offsets', () => {
  assert.throws(
    () => inject.derivePackage(buildMemoryImportBase(), rulePayload(1), { addrName: 'a', lenName: 'b', offset: 0 }),
    (e) => e instanceof wasm.WasmError && /no memory import/.test(e.reason) && e.offset >= 0,
  );
  // header-only module lacks 2/5/6/7/11
  assert.throws(
    () => inject.derivePackage(Buffer.from([0, 0x61, 0x73, 0x6d, 1, 0, 0, 0]), rulePayload(1), { addrName: 'a', lenName: 'b', offset: 0 }),
    /missing the required (import|memory|global|export|data) section/,
  );
  // truncated base reports a decode offset
  const good = buildSampleModule();
  const cut = good.subarray(0, 40);
  assert.throws(
    () => inject.derivePackage(cut, rulePayload(1), { addrName: 'a', lenName: 'b', offset: 0 }),
    (e) => e instanceof wasm.WasmError && typeof e.offset === 'number',
  );
  // malformed sample catalog entry
  const badMagic = Buffer.from(buildRuleBase());
  badMagic[0] = 1;
  assert.throws(() => inject.derivePackage(badMagic, rulePayload(1), { addrName: 'a', lenName: 'b', offset: 0 }), /bad magic/);
});

test('buffer and file pipelines produce identical bytes', () => {
  const dir = tempDir('inject-file-');
  try {
    const baseFile = path.join(dir, 'base.wasm');
    const payloadFile = path.join(dir, 'payload.bin');
    const outFile = path.join(dir, 'out.wasm');
    const base = buildRuleBase({ segments: [{ offset: 0, bytes: Buffer.from('ORIG') }, { offset: 0x200, bytes: Buffer.from('SEG2') }] });
    const payload = crypto.randomBytes(5000);
    fs.writeFileSync(baseFile, base);
    fs.writeFileSync(payloadFile, payload);
    const bufOut = inject.derivePackage(base, payload, { addrName: ADDR, lenName: LEN, offset: 0x1000 });
    const report = inject.derivePackageFiles(baseFile, payloadFile, { addrName: ADDR, lenName: LEN, offset: 0x1000 }, outFile);
    const fileOut = fs.readFileSync(outFile);
    assert.ok(fileOut.equals(bufOut.bytes));
    assert.strictEqual(report.sha256, bufOut.sha256);
    assert.strictEqual(report.size, bufOut.size);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('compatibility shim modules expose the same API', () => {
  for (const name of ['rules', 'derive', 'patch']) {
    const mod = require(`../lib/${name}`);
    assert.strictEqual(mod.derivePackage, inject.derivePackage);
    assert.strictEqual(mod.derivePackageFiles, inject.derivePackageFiles);
  }
});

test('the baseline canonical legal-bench module is an accepted injection base and keeps its exports', () => {
  const base = buildSampleModule(); // all standard sections + interleaved customs
  const payload = Buffer.from('canonical-bench-rules');
  const out = inject.derivePackage(base, payload, { addrName: 'ruleAddr', lenName: 'ruleLen', offset: 4096 });
  assert.ok(WebAssembly.validate(new Uint8Array(out.bytes)));
  const rb = inject.readBackPayload(out.bytes, { addrName: 'ruleAddr', lenName: 'ruleLen' });
  assert.ok(rb.bytes.equals(payload));
  const inst = new WebAssembly.Instance(new WebAssembly.Module(new Uint8Array(out.bytes)));
  assert.strictEqual(typeof inst.exports.run, 'function');
  assert.ok(inst.exports.memory instanceof WebAssembly.Memory);
  assert.strictEqual(inst.exports.ruleAddr.value, 4096);
  assert.strictEqual(inst.exports.ruleLen.value, payload.length);
});

test('built-in catalog advertises injection bases and keeps declared sizes exact', () => {
  for (const id of ['rule-base', 'rule-base-max1', 'rule-base-two-segments', 'rule-base-mem-import']) {
    const meta = samples.findSample(id);
    assert.ok(meta, id);
    const f = path.join(os.tmpdir(), `inject-sample-${id}-${crypto.randomBytes(4).toString('hex')}.wasm`);
    try {
      assert.strictEqual(samples.writeSample(id, f), meta.size, id);
      assert.ok(fs.existsSync(f));
    } finally {
      safeUnlink(f);
    }
  }
  assert.strictEqual(samples.findSample('rule-base').injectable, true);
  assert.strictEqual(samples.findSample('rule-base-mem-import').injectable, false);
});

function safeUnlink(f) { try { fs.unlinkSync(f); } catch (_) { /* ignore */ } }

// ---------------------------------------------------------------------------
// HTTP integration
// ---------------------------------------------------------------------------

test('HTTP RSS: deriving from a 32 MiB single-section sample grows RSS < 8 MiB and streams the result', async () => {
  const app = await startApp();
  try {
    const sampleId = 'legal-huge-debug';
    const spec = samples.findSample(sampleId);
    assert.ok(spec.size > 32 * 1024 * 1024 - 64);

    // Warm sample generation AND one full derive pass so V8/allocator warm-up
    // is excluded from the measured window (same methodology as the baseline
    // 32 MiB pipeline test).
    const warm = path.join(app.dataDir, 'warm-huge.wasm');
    samples.writeSample(sampleId, warm);
    fs.unlinkSync(warm);
    const warmRes = await jsonFetch(`${app.base}/api/derive?sample=${sampleId}&addrName=warm_addr&lenName=warm_len&offset=4096`, {
      method: 'POST', body: Buffer.from('warm'),
    });
    assert.strictEqual(warmRes.status, 200, JSON.stringify(warmRes.body).slice(0, 300));
    if (global.gc) global.gc();
    const rss0 = process.memoryUsage().rss;

    const payload = Buffer.from('small-rule-package');
    const r = await jsonFetch(`${app.base}/api/derive?sample=${sampleId}&addrName=huge_addr&lenName=huge_len&offset=4096`, {
      method: 'POST', body: payload, headers: { 'content-type': 'application/octet-stream' },
    });
    assert.strictEqual(r.status, 200, JSON.stringify(r.body).slice(0, 400));
    assert.ok(r.body.ok);
    const rssAfterDerive = process.memoryUsage().rss;

    // The patch/build window must stay bounded: every 32 MiB section is copied
    // through 64 KiB windows. (The full download is verified separately below
    // and is not part of the pipeline RSS window.)
    const growth = rssAfterDerive - rss0;
    assert.ok(growth < 8 * 1024 * 1024, `derive pipeline RSS growth ${(growth / 1048576).toFixed(2)} MiB >= 8 MiB`);

    // Stream the ~32 MiB derived download through a hashing reader (no full buffer).
    const hash = crypto.createHash('sha256');
    let bytes = 0;
    const res = await fetch(`${app.base}${r.body.derived.downloadUrl}`);
    assert.strictEqual(res.status, 200);
    assert.ok((res.headers.get('content-disposition') || '').includes('attachment'));
    for await (const chunk of res.body) { hash.update(chunk); bytes += chunk.length; }
    assert.strictEqual(hash.digest('hex'), r.body.sha256);
    assert.strictEqual(bytes, r.body.size);
  } finally {
    await app.close();
  }
});

test('HTTP: one-call derive (sample base + raw payload) returns report and a streamable attachment', async () => {
  const app = await startApp({ derivedIdleMs: 60000 });
  try {
    const payload = Buffer.from('http-one-call-rule-package');
    const r = await jsonFetch(`${app.base}/api/derive?sample=rule-base&addrName=${ADDR}&lenName=${LEN}&offset=8192`, {
      method: 'POST', body: payload, headers: { 'content-type': 'application/octet-stream' },
    });
    assert.strictEqual(r.status, 200, JSON.stringify(r.body));
    assert.strictEqual(r.body.ok, true);
    assert.strictEqual(r.body.pages.before, 1);
    assert.strictEqual(r.body.pages.after, 1);
    assert.deepStrictEqual(r.body.binds.map((b) => [b.exportName, b.globalIndex, b.value]), [
      [ADDR, 1, 8192], [LEN, 2, payload.length],
    ]);
    assert.strictEqual(r.body.segments.length, 2);
    assert.ok(r.body.derived.downloadUrl.startsWith('/api/derived/'));

    const dl = await fetch(`${app.base}${r.body.derived.downloadUrl}`);
    assert.strictEqual(dl.status, 200);
    assert.ok(dl.headers.get('content-type').includes('application/wasm'));
    assert.ok((dl.headers.get('content-disposition') || '').includes('attachment'));
    const bytes = Buffer.from(await dl.arrayBuffer());
    assert.strictEqual(crypto.createHash('sha256').update(bytes).digest('hex'), r.body.sha256);
    const rb = inject.readBackPayload(bytes, { addrName: ADDR, lenName: LEN });
    assert.ok(rb.bytes.equals(payload));

    // metadata endpoint + 404
    const meta = await jsonFetch(`${app.base}/api/derived/${r.body.derived.id}`);
    assert.strictEqual(meta.status, 200);
    assert.strictEqual(meta.body.derived.id, r.body.derived.id);
    const missing = await jsonFetch(`${app.base}/api/derived/nope1234567890ab`);
    assert.strictEqual(missing.status, 404);
  } finally {
    await app.close();
  }
});

test('HTTP: payload upload + raw base upload flow works and /api/inject alias + publisher surface respond', async () => {
  const app = await startApp();
  try {
    const payload = crypto.randomBytes(4096);
    const up = await jsonFetch(`${app.base}/api/derive/payload`, { method: 'POST', body: payload });
    assert.strictEqual(up.status, 200);
    assert.match(up.body.payloadId, /^[a-f0-9]{24}$/);

    const base = buildRuleBase();
    const r = await jsonFetch(`${app.base}/api/inject?addrName=up_addr&lenName=up_len&offset=0x2000&payloadId=${up.body.payloadId}`, {
      method: 'POST', body: base, headers: { 'content-type': 'application/wasm' },
    });
    assert.strictEqual(r.status, 200, JSON.stringify(r.body));
    assert.strictEqual(r.body.binds[0].value, 0x2000);
    const bytes = Buffer.from(await (await fetch(`${app.base}${r.body.derived.downloadUrl}`)).arrayBuffer());
    assert.ok(inject.readBackPayload(bytes, { addrName: 'up_addr', lenName: 'up_len' }).bytes.equals(payload));

    // publisher-prefixed alias with the one-call raw-payload style
    const r2 = await jsonFetch(`${app.base}/publish/api/derive?sample=rule-base&addrName=pub_addr&lenName=pub_len&offset=1024`, {
      method: 'POST', body: payload,
    });
    assert.strictEqual(r2.status, 200, JSON.stringify(r2.body).slice(0, 300));
    assert.ok(r2.body.ok);

    // direct binary mode (?download=1) sends the attachment after successful build
    const r3 = await fetch(`${app.base}/api/derive?sample=rule-base&addrName=dl_addr&lenName=dl_len&offset=512&download=1`, {
      method: 'POST', body: payload,
    });
    assert.strictEqual(r3.status, 200);
    assert.ok((r3.headers.get('content-disposition') || '').includes('attachment'));
    const direct = Buffer.from(await r3.arrayBuffer());
    assert.ok(WebAssembly.validate(new Uint8Array(direct)));
  } finally {
    await app.close();
  }
});

test('HTTP: multipart/form-data with base + payload files derives successfully', async () => {
  const app = await startApp();
  try {
    const payload = Buffer.from('multipart-rule-payload');
    const fd = new FormData();
    fd.set('source', 'upload');
    fd.append('base', new Blob([buildRuleBase()], { type: 'application/wasm' }), 'base.wasm');
    fd.set('addrName', 'mp_addr');
    fd.set('lenName', 'mp_len');
    fd.set('offset', '2048');
    fd.append('payload', new Blob([payload], { type: 'application/octet-stream' }), 'rules.bin');
    const r = await jsonFetch(`${app.base}/api/derive`, { method: 'POST', body: fd });
    assert.strictEqual(r.status, 200, JSON.stringify(r.body).slice(0, 400));
    assert.ok(r.body.ok);
    const bytes = Buffer.from(await (await fetch(`${app.base}${r.body.derived.downloadUrl}`)).arrayBuffer());
    assert.ok(inject.readBackPayload(bytes, { addrName: 'mp_addr', lenName: 'mp_len' }).bytes.equals(payload));
  } finally {
    await app.close();
  }
});

test('HTTP: JSON body with base64 payload and slot/sample source', async () => {
  const app = await startApp();
  try {
    const payload = Buffer.from('json-base64-payload');
    const r = await jsonFetch(`${app.base}/api/derive`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ source: 'sample', sample: 'rule-base', addrName: 'j_addr', lenName: 'j_len', offset: 3000, payloadBase64: payload.toString('base64') }),
    });
    assert.strictEqual(r.status, 200, JSON.stringify(r.body));
    const bytes = Buffer.from(await (await fetch(`${app.base}${r.body.derived.downloadUrl}`)).arrayBuffer());
    assert.ok(inject.readBackPayload(bytes, { addrName: 'j_addr', lenName: 'j_len' }).bytes.equals(payload));
  } finally {
    await app.close();
  }
});

test('HTTP: violations/truncation return offset+reason and never send an attachment; process and slot survive', async () => {
  const app = await startApp();
  try {
    // establish the live slot with a valid publish
    const pub = await jsonFetch(`${app.base}/api/publish/rule-base?retained=`, { method: 'POST' });
    assert.strictEqual(pub.status, 201);
    const slotSha = pub.body.sha256;

    const cases = [
      ['bad-magic', { addrName: 'a', lenName: 'b', offset: 0 }],
      ['trunc-section', { addrName: 'a', lenName: 'b', offset: 0 }],
      ['rule-base-mem-import', { addrName: 'a', lenName: 'b', offset: 0 }],
      ['rule-base-two-segments', { addrName: 'a', lenName: 'b', offset: 260 }], // overlaps segment #1 [256,273)
    ];
    for (const [sampleId, q] of cases) {
      const qs = new URLSearchParams({ sample: sampleId, download: '1', ...q });
      const res = await fetch(`${app.base}/api/derive?${qs}`, { method: 'POST', body: Buffer.alloc(20) });
      assert.strictEqual(res.status, 422, sampleId);
      assert.ok((res.headers.get('content-type') || '').includes('application/json'), sampleId);
      assert.strictEqual(res.headers.get('content-disposition'), null, `${sampleId} must not send an attachment`);
      const body = await res.json();
      assert.ok(body.reason && body.reason.length > 0, sampleId);
      if (sampleId !== 'rule-base-two-segments') assert.strictEqual(typeof body.offset, 'number', sampleId);
      else assert.ok(body.offset != null, sampleId);
    }

    // base uploaded as the raw body but no payload reference -> 400
    const noPayload = await jsonFetch(`${app.base}/api/derive?addrName=a&lenName=b&offset=0`, {
      method: 'POST', body: buildRuleBase(), headers: { 'content-type': 'application/wasm' },
    });
    assert.strictEqual(noPayload.status, 400);
    assert.ok(/payload/.test(noPayload.body.error || noPayload.body.reason || ''));
    // unknown sample -> 404
    const unknown = await jsonFetch(`${app.base}/api/derive?sample=nope&addrName=a&lenName=b&offset=0`, {
      method: 'POST', body: Buffer.from('x'),
    });
    assert.strictEqual(unknown.status, 404);

    // health + original slot unchanged and still downloadable
    const health = await jsonFetch(`${app.base}/api/health`);
    assert.strictEqual(health.status, 200);
    const slots = await jsonFetch(`${app.base}/api/slots`);
    assert.strictEqual(slots.body.slot.generation, 1);
    assert.strictEqual(slots.body.slot.sha256, slotSha);
    const cur = await fetch(`${app.base}/api/slots/current.wasm`);
    assert.strictEqual(cur.status, 200);
    assert.strictEqual(crypto.createHash('sha256').update(Buffer.from(await cur.arrayBuffer())).digest('hex'), slotSha);
  } finally {
    await app.close();
  }
});

test('slot source derive uses the live snapshot and the convenience route works', async () => {
  const app = await startApp();
  try {
    const pub = await jsonFetch(`${app.base}/api/publish/rule-base?retained=`, { method: 'POST' });
    assert.strictEqual(pub.status, 201);
    const payload = Buffer.from('from-live-slot');
    const r = await jsonFetch(`${app.base}/api/derive?source=slot&addrName=slot_addr&lenName=slot_len&offset=1024`, {
      method: 'POST', body: payload,
    });
    assert.strictEqual(r.status, 200, JSON.stringify(r.body));
    assert.strictEqual(r.body.source.name, 'slot:gen1');
    const bytes = Buffer.from(await (await fetch(`${app.base}${r.body.derived.downloadUrl}`)).arrayBuffer());
    assert.ok(inject.readBackPayload(bytes, { addrName: 'slot_addr', lenName: 'slot_len' }).bytes.equals(payload));

    // convenience POST /api/slots/current/derive forces source=slot
    const r2 = await jsonFetch(`${app.base}/api/slots/current/derive?addrName=c_addr&lenName=c_len&offset=0x400`, {
      method: 'POST', body: payload,
    });
    assert.strictEqual(r2.status, 200, JSON.stringify(r2.body).slice(0, 300));
    assert.strictEqual(r2.body.source.name, 'slot:gen1');
  } finally {
    await app.close();
  }
});

test('locked derived download in flight does not block slot switch or old-slot reclamation', async () => {
  const app = await startApp();
  try {
    const pub1 = await jsonFetch(`${app.base}/api/publish/rule-base?retained=`, { method: 'POST' });
    assert.strictEqual(pub1.status, 201);
    const slotGen1 = app.ctx.store.slot;

    // A sizeable payload so the derived response exceeds socket buffers.
    const payload = Buffer.alloc(12 * 1024 * 1024, 0x6b);
    const drv = await jsonFetch(`${app.base}/api/derive?source=slot&addrName=slow_addr&lenName=slow_len&offset=4096`, {
      method: 'POST', body: payload,
    });
    assert.strictEqual(drv.status, 200, JSON.stringify(drv.body).slice(0, 300));
    const derivedId = drv.body.derived.id;
    const derivedSnap = app.ctx.derivedStore.snapshots.get(derivedId);
    assert.ok(derivedSnap);

    const slow = startSlowDownload(`${app.base}/api/derived/${derivedId}/download`);
    await slow.started;
    assert.strictEqual(slow.status, 200);
    await waitFor(() => derivedSnap.refs > 0, 2000);

    // Switch the main slot while the derived download is stalled.
    const t0 = Date.now();
    const pub2 = await jsonFetch(`${app.base}/api/publish?retained=`, {
      method: 'POST', body: buildSampleModule(), headers: { 'content-type': 'application/wasm' },
    });
    const switchMs = Date.now() - t0;
    assert.strictEqual(pub2.status, 201, JSON.stringify(pub2.body));
    assert.strictEqual(app.ctx.store.slot.generation, 2);
    assert.ok(switchMs < 5000, `slot switch blocked for ${switchMs}ms`);
    // idleMs=0 reclaims the retired slot snapshot immediately (its own refs are 0).
    await waitFor(() => !fs.existsSync(slotGen1.file), 3000);
    assert.strictEqual(app.ctx.store.blobInfo().some((b) => b.id === slotGen1.id), false);

    // The locked derived download still completes byte-exact.
    const all = await slow.done();
    assert.strictEqual(all.length, drv.body.size);
    assert.strictEqual(crypto.createHash('sha256').update(all).digest('hex'), drv.body.sha256);
    // Last release with derivedIdleMs=0 deletes the derived file.
    await waitFor(() => derivedSnap.refs === 0, 2000);
    await waitFor(() => !fs.existsSync(derivedSnap.file), 3000);
  } finally {
    await app.close();
  }
});

test('publisher page exposes the derive controls and its script parses', async () => {
  const app = await startApp();
  try {
    const res = await fetch(`${app.base}/publisher/`);
    assert.strictEqual(res.status, 200);
    const html = await res.text();
    for (const id of ['btnDerive', 'drvSource', 'drvSample', 'drvBaseFile', 'drvPayload', 'drvAddrName', 'drvLenName', 'drvOffset', 'drvOut', 'drvDownloadLink', 'pane-derive']) {
      assert.ok(html.includes(`id="${id}"`), `missing derive control ${id}`);
    }
    assert.ok(html.includes('规则包派生'));
    assert.ok(html.includes('/api/derive/payload'));
    const script = html.match(/<script>([\s\S]*?)<\/script>/)[1];
    assert.doesNotThrow(() => new Function(script), 'publisher script must parse');
  } finally {
    await app.close();
  }
});

// --- helpers (slow download duty cycle, copied pattern from pipeline tests) -

function startSlowDownload(url, { readDelayMs = 10 } = {}) {
  const chunks = [];
  let response;
  let status;
  let resolveStarted;
  let rejectStarted;
  const started = new Promise((r, j) => { resolveStarted = r; rejectStarted = j; });
  let ended = false;
  let finishBody;
  const done = new Promise((resolve) => { finishBody = resolve; });
  const req = http.get(url, (res) => {
    response = res;
    status = res.statusCode;
    res.pause();
    res.on('data', (c) => chunks.push(c));
    res.on('end', () => { ended = true; finishBody(Buffer.concat(chunks)); });
    res.on('error', rejectStarted);
    resolveStarted({ status, headers: res.headers });
  });
  req.on('error', rejectStarted);
  let drainTimer = null;
  let draining = false;
  const tick = () => {
    if (draining) return;
    drainTimer = setTimeout(() => {
      if (!response || ended) return;
      response.read(0);
      tick();
    }, readDelayMs);
    if (drainTimer.unref) drainTimer.unref();
  };
  const startedAndPaused = started.then((s) => { tick(); return s; });
  return {
    get status() { return status; },
    get started() { return startedAndPaused; },
    done() {
      draining = true;
      if (drainTimer) clearTimeout(drainTimer);
      if (response && !ended) { response.read(0); response.resume(); }
      return startedAndPaused.then(() => done);
    },
  };
}

async function waitFor(fn, ms) {
  const start = Date.now();
  while (Date.now() - start < ms) {
    if (fn()) return;
    await new Promise((r) => setTimeout(r, 20));
  }
  throw new Error('condition not met in time');
}
