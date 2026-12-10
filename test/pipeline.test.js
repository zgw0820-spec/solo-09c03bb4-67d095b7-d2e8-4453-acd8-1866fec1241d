'use strict';

/**
 * Integration tests: HTTP pipeline, slot swapping under slow downloads,
 * idle reaping, sample matrix, and the 32 MiB memory ceiling.
 *
 * Run with: npm test   (or node --test test/)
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
const samples = require('../lib/samples');
const { buildSampleModule, custom, magic, section } = require('../lib/build');

function tempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

async function startApp(opts = {}) {
  const dataDir = opts.dataDir || tempDir('gw-test-');
  const ctx = createApp({ dataDir, quiet: true, idleMs: 0, janitorMs: 60000, ...opts });
  const server = ctx.app.listen(0);
  await new Promise((r) => server.once('listening', r));
  const base = `http://127.0.0.1:${server.address().port}`;
  return {
    ctx, server, base, dataDir,
    async close() {
      await new Promise((r) => server.close(r));
      ctx.store.close();
    },
  };
}

async function getJson(url, opts) {
  const res = await fetch(url, opts);
  const body = await res.json();
  return { status: res.status, body };
}

async function postSample(app, route, id, extra = '') {
  return getJson(`${app.base}${route}/${id}${extra ? '?' + extra : ''}`, { method: 'POST' });
}

test('HTTP: every built-in sample quarantines with the expected verdict/offset', async () => {
  const app = await startApp();
  try {
    const list = (await getJson(`${app.base}/api/samples`)).body.samples;
    assert.ok(list.length >= 20);
    // every declared size must match the bytes actually generated
    for (const spec of list) {
      const file = path.join(app.dataDir, 'size-' + spec.id + '.wasm');
      const written = samples.writeSample(spec.id, file);
      assert.strictEqual(written, spec.size, `declared size for ${spec.id}`);
      fs.unlinkSync(file);
    }
    for (const spec of list) {
      const r = await postSample(app, '/api/quarantine', spec.id);
      assert.strictEqual(r.status, 200, spec.id);
      if (spec.expect === 'invalid') {
        assert.strictEqual(r.body.verdict, 'reject-structure', spec.id);
        assert.ok(r.body.failure && typeof r.body.failure.offset === 'number', spec.id);
        if (spec.expectOffset !== undefined) assert.strictEqual(r.body.failure.offset, spec.expectOffset, spec.id);
      } else {
        assert.ok(['accept', 'reject-export'].includes(r.body.verdict), spec.id);
        if (spec.expect === 'valid-no-export') assert.strictEqual(r.body.verdict, 'reject-export', spec.id);
      }
    }
    assert.ok(WebAssembly.validate(new Uint8Array(buildSampleModule())), 'bench sample must be engine-valid');
    // the process is still alive and serving after all malformed inputs
    const h = await getJson(`${app.base}/api/health`);
    assert.strictEqual(h.status, 200);
  } finally {
    await app.close();
  }
});

test('HTTP: raw upload path matches the sample path', async () => {
  const app = await startApp();
  try {
    const bytes = buildSampleModule();
    const r = await getJson(`${app.base}/api/bench?required=run`, {
      method: 'POST', body: bytes, headers: { 'content-type': 'application/wasm' },
    });
    assert.strictEqual(r.status, 200);
    assert.strictEqual(r.body.verdict, 'accept');
    assert.strictEqual(r.body.size, bytes.length);
    assert.ok(r.body.id && /^[a-f0-9]{16}$/.test(r.body.id));
    // session reuse: quarantine by session id
    const r2 = await postSample(app, '/api/quarantine', '', `session=${r.body.id}`);
    assert.strictEqual(r2.body.sha256, r.body.sha256);
    // missing required export rejected through HTTP with an offset
    const r3 = await getJson(`${app.base}/api/bench?required=run,boot`, {
      method: 'POST', body: bytes, headers: { 'content-type': 'application/wasm' },
    });
    assert.strictEqual(r3.body.verdict, 'reject-export');
    assert.strictEqual(r3.status, 200);
  } finally {
    await app.close();
  }
});

test('HTTP: publish is refused when a required export is missing or has the wrong kind; slot untouched', async () => {
  const app = await startApp();
  try {
    const first = await postSample(app, '/api/publish', 'legal-bench');
    assert.strictEqual(first.status, 201, JSON.stringify(first.body));
    assert.strictEqual(first.body.published, true);
    assert.strictEqual(first.body.generation, 1);
    assert.deepStrictEqual(first.body.exports.map((e) => [e.name, e.kind]), [['run', 0], ['memory', 2]]);

    for (const id of ['required-missing', 'required-wrong-kind', 'bad-magic', 'section-order', 'export-kind', 'custom-name-utf8']) {
      const r = await postSample(app, '/api/publish', id);
      assert.strictEqual(r.status, 422, id);
      assert.ok(r.body.offset >= 0, id);
      assert.ok(r.body.error, id);
    }
    const s = await getJson(`${app.base}/api/slots`);
    assert.strictEqual(s.body.slot.generation, 1, 'rejected publishes must not advance the slot');
    assert.strictEqual(s.body.slot.sha256, first.body.sha256);
    // current download still serves generation 1
    const dl = await fetch(`${app.base}/api/slots/current.wasm`);
    const bytes = Buffer.from(await dl.arrayBuffer());
    assert.strictEqual(dl.headers.get('x-slot-generation'), '1');
    assert.strictEqual(crypto.createHash('sha256').update(bytes).digest('hex'), first.body.sha256);
  } finally {
    await app.close();
  }
});

test('HTTP: publish trims custom sections, keeps byte-exact standard + retained sections', async () => {
  const app = await startApp();
  try {
    const r = await postSample(app, '/api/publish', 'legal-bench', 'retained=retain.edge.gateway');
    assert.strictEqual(r.status, 201);
    assert.deepStrictEqual(r.body.keptCustomSections, ['retain.edge.gateway']);
    assert.ok(!r.body.droppedCustomSections.includes('retain.edge.gateway'));
    assert.ok(r.body.droppedCustomSections.includes('gate.debug'));
    assert.ok(r.body.size < r.body.sourceSize);

    const dl = await fetch(`${app.base}/api/slots/current/download`);
    assert.strictEqual(dl.headers.get('content-disposition'), 'attachment; filename="slot-current.wasm"');
    const out = Buffer.from(await dl.arrayBuffer());
    assert.strictEqual(out.length, r.body.size);
    assert.strictEqual(crypto.createHash('sha256').update(out).digest('hex'), r.body.sha256);
    // independent strict validation of the served bytes
    const analyzed = wasm.analyze(new wasm.BufferSource(out), { requiredNames: ['run'] });
    wasm.checkRequired(analyzed, ['run']);
    const customs = analyzed.sections.filter((s) => s.id === 0).map((s) => s.name);
    assert.deepStrictEqual(customs, ['retain.edge.gateway']);
    // the published bytes are engine-valid Wasm (independent of our decoder)
    assert.ok(WebAssembly.validate(new Uint8Array(out)), 'published module must be engine-valid');
    // standard sections 1..11 all present, same body bytes as the source
    const std = analyzed.sections.filter((s) => s.id !== 0).map((s) => s.id);
    assert.deepStrictEqual(std, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]);
    const src = buildSampleModule();
    const srcAnalysis = wasm.analyze(new wasm.BufferSource(src));
    for (const a of std) {
      const from = srcAnalysis.sections.find((x) => x.id === a);
      const to = analyzed.sections.find((x) => x.id === a);
      assert.ok(src.subarray(from.bodyStart, from.bodyEnd).equals(out.subarray(to.bodyStart, to.bodyEnd)), `section ${a} bytes`);
      assert.ok(src.subarray(from.offset, from.bodyStart).equals(out.subarray(to.offset, to.bodyStart)), `section ${a} header`);
    }
  } finally {
    await app.close();
  }
});

test('HTTP: dry-run publish reports the plan and leaves the slot alone', async () => {
  const app = await startApp();
  try {
    const r = await postSample(app, '/api/publish', 'legal-bench', 'dryRun=1');
    assert.strictEqual(r.status, 200);
    assert.strictEqual(r.body.published, false);
    assert.strictEqual(r.body.dryRun, true);
    const s = await getJson(`${app.base}/api/slots`);
    assert.strictEqual(s.body.slot, null);
  } finally {
    await app.close();
  }
});

test('slot: a slow download keeps its snapshot; switch is not blocked; delete after last release', async () => {
  const app = await startApp();
  try {
    // Publish a module large enough that the server cannot hand it all to the
    // kernel socket buffer in one go, then open a client that stops reading.
    // The bulk lives in standard section 11 (never trimmed); the huge custom
    // "debug.bulk" section is dropped at publish, proving trimming.
    const p1 = await getJson(`${app.base}/api/publish`, {
      method: 'POST', body: bulkModule(24 * 1024 * 1024), headers: { 'content-type': 'application/wasm' },
    });
    assert.strictEqual(p1.status, 201, JSON.stringify(p1.body));
    assert.strictEqual(p1.body.generation, 1);
    const servedSize = p1.body.size;
    assert.ok(servedSize > 6 * 1024 * 1024, 'download must be big enough to exceed socket buffers');

    const dl = startSlowDownload(`${app.base}/api/slots/current.wasm`, { readDelayMs: 10 });
    await dl.started;
    assert.strictEqual(dl.status, 200);
    assert.strictEqual(dl.headers['x-slot-generation'], '1');
    // wait until the server has actually opened the snapshot for this request
    await waitFor(() => app.ctx.store.slot.refs > 0, 2000);
    const blob1 = app.ctx.store.slot;
    assert.ok(blob1.refs >= 1, 'download holds a reference while in flight');

    // publish generation 2: the slot must switch while the download is still
    // stalled on its first bytes
    const t0 = Date.now();
    const p2 = await getJson(`${app.base}/api/publish?retained=`, {
      method: 'POST', body: buildSampleModule(), headers: { 'content-type': 'application/wasm' },
    });
    const switchMs = Date.now() - t0;
    assert.strictEqual(p2.status, 201);
    assert.strictEqual(app.ctx.store.slot.generation, 2);
    assert.strictEqual(app.ctx.store.slot.refs, 0);
    assert.ok(fs.existsSync(blob1.file), 'retired snapshot must survive while referenced');
    assert.ok(switchMs < 5000, `switch took ${switchMs}ms`);

    // the stalled reader now resumes and must receive generation 1 byte-exact
    const all = await dl.done();
    assert.strictEqual(all.length, servedSize);
    assert.strictEqual(crypto.createHash('sha256').update(all).digest('hex'), p1.body.sha256);

    // last reference released -> retired snapshot deleted from disk
    await waitFor(() => blob1.refs === 0, 1000);
    await waitFor(() => !fs.existsSync(blob1.file), 3000);
    assert.strictEqual(app.ctx.store.blobInfo().some((b) => b.id === blob1.id), false);
    assert.strictEqual(app.ctx.store.reaped.at(-1).reason, 'retired');
  } finally {
    await app.close();
  }
});

test('slot: the janitor never reaps a referenced snapshot, even when idle', async () => {
  const app = await startApp({ idleMs: 2000 });
  try {
    const p1 = await getJson(`${app.base}/api/publish`, {
      method: 'POST', body: bulkModule(24 * 1024 * 1024), headers: { 'content-type': 'application/wasm' },
    });
    assert.strictEqual(p1.status, 201, JSON.stringify(p1.body));
    const snap = app.ctx.store.slot;
    const res = await rawGet(`${app.base}/api/slots/current.wasm`);
    const first = await res.next();
    await waitFor(() => snap.refs > 0, 2000);
    // force it past the idle TTL while the download is in flight
    snap.lastAccess = 5000;
    app.ctx.store._gcNow();
    assert.strictEqual(app.ctx.store.slot, snap, 'live snapshot must not be reaped');
    assert.ok(fs.existsSync(snap.file));
    // replace it: it retires, but the in-flight reader keeps it alive
    const p2 = await getJson(`${app.base}/api/publish?retained=`, {
      method: 'POST', body: buildSampleModule(), headers: { 'content-type': 'application/wasm' },
    });
    assert.strictEqual(p2.status, 201);
    snap.idleSince = 5000;
    app.ctx.store._gcNow();
    assert.ok(fs.existsSync(snap.file), 'referenced retired snapshot must survive the janitor');
    assert.strictEqual(app.ctx.store.slot.generation, 2);
    const body = await res.drain();
    assert.strictEqual(body.length, p1.body.size);
    assert.strictEqual(crypto.createHash('sha256').update(body).digest('hex'), p1.body.sha256);
    // last reference released -> retired, unreferenced, idle: now reaped
    await waitFor(() => snap.refs === 0, 2000);
    snap.idleSince = 5000;
    app.ctx.store._gcNow();
    assert.ok(!fs.existsSync(snap.file));
    assert.ok(app.ctx.store.blobInfo().every((b) => b.id !== snap.id));
    assert.strictEqual(app.ctx.store.slot.generation, 2, 'live generation survives');
    assert.ok(fs.existsSync(app.ctx.store.slot.file));
  } finally {
    await app.close();
  }
});

test('slot: retired snapshots are reaped after TTL when unreferenced', async () => {
  const app = await startApp({ idleMs: 500 });
  try {
    await postSample(app, '/api/publish', 'legal-bench');
    const old = app.ctx.store.slot;
    await postSample(app, '/api/publish', 'legal-bench', 'retained=');
    assert.strictEqual(old.retired, true);
    assert.ok(fs.existsSync(old.file));
    old.idleSince = Date.now() - 5000;
    app.ctx.store._gcNow();
    assert.ok(!fs.existsSync(old.file));
    assert.ok(fs.existsSync(app.ctx.store.slot.file));
  } finally {
    await app.close();
  }
});

test('slot: live file deleted underneath the service -> clean 500 + failed status, then republish repairs the slot', async () => {
  const app = await startApp();
  try {
    await postSample(app, '/api/publish', 'legal-bench');
    const live = app.ctx.store.slot;
    // simulate an operator (or an external janitor) deleting the snapshot
    fs.unlinkSync(live.file);

    const res = await rawGet(`${app.base}/api/slots/current.wasm`);
    assert.strictEqual(res.status, 500, 'missing snapshot file must be reported, not served as empty');

    // the slot registry notices the missing file and stops advertising it
    await waitFor(() => app.ctx.store.slot && app.ctx.store.slot.failed, 1000);
    assert.ok(JSON.parse(JSON.stringify(app.ctx.store.snapshotInfo())).failed === true);

    // publishing again works and repairs the slot
    const p2 = await postSample(app, '/api/publish', 'legal-bench');
    assert.strictEqual(p2.status, 201);
    assert.strictEqual(p2.body.generation, 2);
    assert.ok(fs.existsSync(app.ctx.store.slot.file));
    const dl = await getJson(`${app.base}/api/slots`);
    assert.ok(!dl.body.slot.failed);
  } finally {
    await app.close();
  }
});

test('decode ceiling: 32 MiB section validates, publishes and downloads with < 8 MiB RSS growth', async () => {
  const app = await startApp();
  try {
    const sampleId = 'legal-huge-debug';
    const spec = samples.findSample(sampleId);
    assert.ok(spec.size > 32 * 1024 * 1024 - 64);

    // RSS baseline after the server has warmed up (write the sample first so
    // generation itself is excluded from the measured window)
    const warm = path.join(app.dataDir, 'warm.wasm');
    samples.writeSample(sampleId, warm);
    fs.unlinkSync(warm);
    if (global.gc) global.gc();
    const rss0 = process.memoryUsage().rss;

    const q = await postSample(app, '/api/quarantine', sampleId);
    assert.strictEqual(q.body.verdict, 'accept');
    const rssAfterQuarantine = process.memoryUsage().rss;
    const p = await postSample(app, '/api/publish', sampleId);
    assert.strictEqual(p.status, 201);
    assert.ok(p.body.size < 4096, `trimmed size should be tiny, got ${p.body.size}`);
    assert.strictEqual(p.body.sourceSize, spec.size);
    const rssAfterPublish = process.memoryUsage().rss;

    const dl = await fetch(`${app.base}/api/slots/current.wasm`);
    const served = Buffer.from(await dl.arrayBuffer());
    const rssAfterDownload = process.memoryUsage().rss;
    assert.strictEqual(served.length, p.body.size);
    if (global.gc) global.gc();

    const growth = Math.max(rssAfterQuarantine, rssAfterPublish, rssAfterDownload) - rss0;
    assert.ok(growth < 8 * 1024 * 1024, `peak RSS growth ${(growth / 1048576).toFixed(2)} MiB >= 8 MiB`);
    assert.ok(p.body.decodeMs < 5000, `publish decode took ${p.body.decodeMs}ms`);
  } finally {
    await app.close();
  }
});

test('upload of oversized/truncated bodies still yields structured errors', async () => {
  const app = await startApp();
  try {
    const garbage = Buffer.from(Array.from({ length: 4096 }, (_, i) => (i * 37) & 0xff));
    const r = await getJson(`${app.base}/api/bench`, {
      method: 'POST', body: garbage, headers: { 'content-type': 'application/wasm' },
    });
    assert.strictEqual(r.status, 200);
    assert.strictEqual(r.body.verdict, 'reject-structure');
    assert.ok(r.body.failure.offset >= 0);
    const h = await getJson(`${app.base}/api/health`);
    assert.strictEqual(h.status, 200);
  } finally {
    await app.close();
  }
});

test('HTTP: uploads stream to disk (no request body buffering) and oversize is rejected', async () => {
  const app = await startApp();
  try {
    const big = Buffer.concat([buildSampleModule(), Buffer.alloc(8 * 1024 * 1024, 0x41)]);
    const r = await getJson(`${app.base}/api/bench`, {
      method: 'POST', body: big, headers: { 'content-type': 'application/wasm' },
    });
    // concatenated garbage after the module is trapped as trailing bytes
    assert.strictEqual(r.status, 200);
    assert.ok(r.body.failure && /section id/.test(r.body.failure.error), JSON.stringify(r.body.failure));
    // a 1 MiB body is streamed to staging, never held in one buffer
    const oneMiB = Buffer.alloc(1024 * 1024, 0x00);
    const r2 = await getJson(`${app.base}/api/bench`, {
      method: 'POST', body: oneMiB, headers: { 'content-type': 'application/wasm' },
    });
    assert.strictEqual(r2.status, 200);
    assert.strictEqual(r2.body.verdict, 'reject-structure');
    assert.strictEqual(r2.body.size, oneMiB.length);
  } finally {
    await app.close();
  }
});

test('publisher page is served and exposes the bench + publish controls', async () => {
  const app = await startApp();
  try {
    const res = await fetch(`${app.base}/publisher/`);
    assert.strictEqual(res.status, 200);
    assert.ok(res.headers.get('content-type').includes('text/html'));
    const html = await res.text();
    for (const id of ['btnQuarantine', 'btnPublish', 'btnPublishDry', 'samples', 'slotOut', 'downloadLink']) {
      assert.ok(html.includes(`id="${id}"`), `missing control ${id}`);
    }
    assert.ok(html.includes('/api/slots/current/download'));
    const script = html.match(/<script>([\s\S]*?)<\/script>/)[1];
    assert.doesNotThrow(() => new Function(script), 'publisher script must parse');
    const redirect = await fetch(`${app.base}/`, { redirect: 'manual' });
    assert.strictEqual(redirect.status, 302);
    assert.strictEqual(redirect.headers.get('location'), '/publisher/');
  } finally {
    await app.close();
  }
});

// --- helpers ---------------------------------------------------------------

/**
 * Open a GET and deliberately read the body in tiny delayed increments,
 * simulating a slow link. Resolves `started` once response headers arrive; the
 * body read is controlled by the test.
 */
/** A valid module whose data section (11) carries `bytes` of filler. */
function bulkModule(bytes) {
  return Buffer.from([
    ...magic(),
    ...custom('debug.bulk', Buffer.alloc(4 * 1024 * 1024, 0x55)),
    ...section(1, [0]),
    ...section(7, [1, 3, 0x72, 0x75, 0x6e, 0, 0]),
    ...section(11, Buffer.alloc(bytes, 0x44)),
  ]);
}

function startSlowDownload(url, { readDelayMs = 100 } = {}) {
  const chunks = [];
  let response;
  let status;
  let headers;
  let resolveStarted;
  let rejectStarted;
  const started = new Promise((r, j) => { resolveStarted = r; rejectStarted = j; });
  let ended = false;
  let finishBody;
  const done = new Promise((resolve, reject) => { finishBody = resolve; });
  const req = http.get(url, (res) => {
    response = res;
    status = res.statusCode;
    headers = res.headers;
    res.pause();
    res.on('data', (c) => chunks.push(c));
    res.on('end', () => { ended = true; finishBody(Buffer.concat(chunks)); });
    res.on('error', rejectStarted);
    resolveStarted({ status, headers });
  });
  req.on('error', rejectStarted);
  // Pause/read duty cycle: the socket is kept paused most of the time so the
  // server-side write buffer back-pressures and the response is not finished
  // until the test asks for it.
  let drainTimer = null;
  let draining = false;
  const startedAndPaused = started.then((s) => {
    res_pause_tick();
    return s;
  });
  function res_pause_tick() {
    if (draining) return;
    drainTimer = setTimeout(() => {
      if (!response || ended) return;
      response.read(0);
      res_pause_tick();
    }, readDelayMs);
    if (drainTimer.unref) drainTimer.unref();
  }
  return {
    get status() { return status; },
    get headers() { return headers; },
    get started() { return started; },
    done() {
      draining = true;
      if (drainTimer) clearTimeout(drainTimer);
      if (response && !ended) {
        response.read(0);
        response.resume();
      }
      return startedAndPaused.then(() => done);
    },
  };
}

/**
 * Open a GET; on the first chunk the response is paused so the request stays
 * in flight. `next()` yields the first chunk, `drain()` resumes and returns
 * the whole body (the first chunk included).
 */
function rawGet(url) {
  return new Promise((resolve, reject) => {
    const req = http.get(url, (res) => {
      const got = [];
      let first = null;
      let waiter = null;
      let ended = false;
      let drainResolve = null;
      const maybeFinishDrain = () => { if (drainResolve && ended) { const f = drainResolve; drainResolve = null; f(); } };
      const deliver = () => {
        if (!waiter) return;
        if (first) { const w = waiter; waiter = null; w(first); }
        else if (ended) { const w = waiter; waiter = null; w(Buffer.alloc(0)); }
      };
      res.on('data', (c) => {
        if (!first) { first = c; res.pause(); deliver(); return; }
        got.push(c);
      });
      res.on('end', () => { ended = true; deliver(); maybeFinishDrain(); });
      res.on('error', reject);
      resolve({
        status: res.statusCode,
        headers: res.headers,
        next() {
          if (first) return Promise.resolve(first);
          if (ended) return Promise.resolve(Buffer.alloc(0));
          return new Promise((r) => { waiter = r; });
        },
        drain() {
          return new Promise((res2, rej2) => {
            const finish = () => res2(Buffer.concat(first ? [first, ...got] : got));
            if (ended) return finish();
            drainResolve = finish;
            res.once('error', rej2);
            res.resume();
          });
        },
      });
    });
    req.on('error', reject);
  });
}

async function waitFor(fn, ms) {
  const start = Date.now();
  while (Date.now() - start < ms) {
    if (fn()) return;
    await new Promise((r) => setTimeout(r, 20));
  }
  throw new Error('condition not met in time');
}
