'use strict';

/**
 * Immutable derived rule-package snapshots with reference-locked streaming.
 *
 * A derivation is written to its own file under `derived/` and registered here.
 * A download takes a reference on the snapshot; switching or reaping the main
 * slot store never touches these files, and a slow derived download keeps its
 * exact bytes until the response closes. Unreferenced snapshots are removed
 * after an idle TTL (or immediately when idleMs === 0 on GC).
 */

const fs = require('fs');
const crypto = require('crypto');

const DEFAULT_DERIVED_TTL_MS = 30 * 60 * 1000;

class DerivedError extends Error {
  constructor(code, message, extra = {}) {
    super(message);
    this.name = 'DerivedError';
    this.code = code;
    this.status = extra.status || 404;
    Object.assign(this, extra);
  }
}

class DerivedStore {
  constructor(opts = {}) {
    this.dir = opts.dir;
    this.idleMs = opts.idleMs === undefined ? DEFAULT_DERIVED_TTL_MS : opts.idleMs;
    this.log = opts.log || (() => {});
    this.snapshots = new Map();
    this.seq = 0;
    this.timer = null;
    fs.mkdirSync(this.dir, { recursive: true });
    // Derived artifacts are per-process temp products; drop stale files.
    for (const name of fs.readdirSync(this.dir)) {
      try { fs.unlinkSync(path_join(this.dir, name)); } catch (e) {
        this.log({ event: 'derived-startup-cleanup-failed', file: name, error: e.message });
      }
    }
  }

  create(opts) {
    const snapshot = {
      id: `der-${crypto.randomBytes(8).toString('hex')}`,
      seq: ++this.seq,
      file: opts.file,
      size: opts.size,
      sha256: opts.sha256,
      filename: opts.filename || 'derived-rule-package.wasm',
      report: opts.report || null,
      createdAt: Date.now(),
      lastAccess: Date.now(),
      refs: 0,
      failed: false,
    };
    this.snapshots.set(snapshot.id, snapshot);
    return snapshot;
  }

  get(id) {
    const s = this.snapshots.get(String(id));
    if (!s) throw new DerivedError('derived-not-found', `derived package ${id} not found`, { status: 404 });
    return s;
  }

  info(id) {
    const s = this.get(id);
    return this._describe(s);
  }

  _describe(s) {
    return {
      id: s.id,
      size: s.size,
      sha256: s.sha256,
      filename: s.filename,
      createdAt: s.createdAt,
      openRequests: s.refs,
      failed: s.failed,
      report: s.report,
      downloadUrl: `/api/derived/${s.id}/download`,
    };
  }

  list() {
    return [...this.snapshots.values()].map((s) => this._describe(s));
  }

  blobInfo() {
    return [...this.snapshots.values()].map((s) => ({
      id: s.id, size: s.size, refs: s.refs, fileExists: fs.existsSync(s.file), file: s.file,
    }));
  }

  acquire(id) {
    const snapshot = this.get(id);
    snapshot.refs += 1;
    snapshot.lastAccess = Date.now();
    let released = false;
    return {
      snapshot,
      release: () => {
        if (released) return;
        released = true;
        snapshot.refs -= 1;
        snapshot.lastAccess = Date.now();
        if (snapshot.refs === 0 && this.idleMs === 0) this._delete(snapshot);
      },
    };
  }

  _delete(snapshot) {
    if (!this.snapshots.has(snapshot.id)) return;
    this.snapshots.delete(snapshot.id);
    try { fs.unlinkSync(snapshot.file); } catch (e) {
      if (e.code !== 'ENOENT') this.log({ event: 'derived-unlink-failed', id: snapshot.id, error: e.message });
    }
    this.log({ event: 'derived-reaped', id: snapshot.id, size: snapshot.size });
  }

  /** Stream one derived snapshot as an attachment (or inline). */
  handle(req, res, id, { attachment = true } = {}) {
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      res.status(405).json({ ok: false, error: 'method not allowed' });
      return;
    }
    let handle;
    try {
      handle = this.acquire(id);
    } catch (e) {
      res.status(e.status || 404).json({ ok: false, error: e.message, code: e.code });
      return;
    }
    this._stream(handle.snapshot, req, res, attachment, () => handle.release());
  }

  /**
   * Stream a snapshot the caller just created (e.g. a POST derive with
   * ?download=1). Takes its own reference for the duration of the response.
   */
  streamCreated(snapshot, req, res, { attachment = true } = {}) {
    const handle = this.acquire(snapshot.id);
    this._stream(handle.snapshot, req, res, attachment, () => handle.release());
  }

  _stream(snapshot, req, res, attachment, done) {
    let closed = false;
    const finish = () => { if (!closed) { closed = true; done(); } };

    if (!fs.existsSync(snapshot.file)) {
      snapshot.failed = true;
      this.log({ event: 'derived-missing', id: snapshot.id, file: snapshot.file });
      res.status(500).json({ ok: false, error: 'derived snapshot missing from disk' });
      finish();
      return;
    }

    res.setHeader('content-type', 'application/wasm');
    res.setHeader('content-length', String(snapshot.size));
    res.setHeader('x-derived-id', snapshot.id);
    res.setHeader('x-derived-sha256', snapshot.sha256);
    res.setHeader('cache-control', 'no-store');
    if (attachment) {
      const fn = snapshot.filename || 'derived-rule-package.wasm';
      res.setHeader('content-disposition', `attachment; filename="${asciiFilename(fn)}"; filename*=UTF-8''${encodeURIComponent(fn)}`);
    }
    if (req.method === 'HEAD') { res.end(); finish(); return; }

    const stream = fs.createReadStream(snapshot.file, { highWaterMark: 64 * 1024 });
    stream.on('error', (e) => {
      snapshot.failed = true;
      this.log({ event: 'derived-read-error', id: snapshot.id, error: e.message });
      res.destroy(e);
      finish();
    });
    res.once('close', finish);
    res.once('finish', finish);
    res.once('error', finish);
    stream.on('data', (chunk) => {
      if (!res.write(chunk)) {
        stream.pause();
        res.once('drain', () => stream.resume());
      }
    });
    stream.on('end', () => res.end());
  }

  gcNow() {
    if (!this.idleMs) return;
    const now = Date.now();
    for (const s of [...this.snapshots.values()]) {
      if (s.refs > 0) continue;
      if (now - s.lastAccess >= this.idleMs) this._delete(s);
    }
  }

  startJanitor(intervalMs) {
    if (this.timer || !this.idleMs) return;
    this.timer = setInterval(() => {
      try { this.gcNow(); } catch (e) { this.log({ event: 'derived-gc-error', error: e.message }); }
    }, intervalMs || Math.max(1000, Math.min(this.idleMs, 60000)));
    if (this.timer.unref) this.timer.unref();
  }

  stopJanitor() {
    if (this.timer) clearInterval(this.timer);
    this.timer = null;
  }

  close() {
    this.stopJanitor();
    for (const s of [...this.snapshots.values()]) this._delete(s);
  }
}

function path_join(dir, name) {
  return `${dir}/${name}`;
}

function asciiFilename(name) {
  return String(name).replace(/[^\x20-\x7e]+/g, '_').replace(/"/g, '_') || 'derived-rule-package.wasm';
}

module.exports = { DerivedStore, DerivedError, DEFAULT_DERIVED_TTL_MS };
