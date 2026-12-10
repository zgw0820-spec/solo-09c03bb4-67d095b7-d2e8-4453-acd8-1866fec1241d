'use strict';

/**
 * Gatekeeper-side strict Wasm 1.0 *structural* decoder.
 *
 * This never compiles or instantiates a module: it only walks the binary and
 * re-encodes the sections a slot is allowed to publish. All work is streamed
 * through small (64 KiB) windows so a 32 MiB section does not inflate the
 * process RSS.
 *
 * Accepted layout:
 *   00 61 73 6d 01 00 00 00
 *   sections in strictly increasing, non-duplicated standard order 1..11,
 *   with custom sections (id 0) allowed anywhere and any number of times.
 *
 * Every rejection is a WasmError with the offending byte offset and a reason.
 */

const fs = require('fs');
const crypto = require('crypto');

const MAGIC = [0x00, 0x61, 0x73, 0x6d];
const VERSION = [0x01, 0x00, 0x00, 0x00];
const MAX_LEB_BYTES = 5;
const WINDOW = 64 * 1024;
const MAX_CUSTOM_NAME = 4096;
const MAX_EXPORT_NAME = 4096;
const MAX_LISTED_EXPORTS = 4096;
const MAX_SECTION_BYTES = 32 * 1024 * 1024;
const MAX_EXPORT_NAME_BYTES = 4 * 1024 * 1024;

const STANDARD_NAMES = {
  1: 'type',
  2: 'import',
  3: 'function',
  4: 'table',
  5: 'memory',
  6: 'global',
  7: 'export',
  8: 'start',
  9: 'element',
  10: 'code',
  11: 'data',
};

class WasmError extends Error {
  constructor(offset, reason, details) {
    super(`at byte ${offset}: ${reason}`);
    this.name = 'WasmError';
    this.offset = offset;
    this.reason = reason;
    this.details = details || null;
  }
}

/** A Buffer-backed source, used by generated samples and unit tests. */
class BufferSource {
  constructor(buf) {
    this.buf = Buffer.isBuffer(buf) ? buf : Buffer.from(buf);
    this.size = this.buf.length;
  }
  read(pos, len) {
    return this.buf.subarray(pos, Math.min(pos + len, this.size));
  }
}

/** A file-backed source with one reusable 64 KiB scratch buffer. */
class FileSource {
  constructor(fd, size) {
    this.fd = fd;
    this.size = size;
    this.scratch = Buffer.allocUnsafe(WINDOW);
  }
  read(pos, len) {
    const want = Math.min(len, this.scratch.length, this.size - pos);
    if (want <= 0) return this.scratch.subarray(0, 0);
    let got = 0;
    while (got < want) {
      const n = fs.readSync(this.fd, this.scratch, got, want - got, pos + got);
      if (n <= 0) break;
      got += n;
    }
    return this.scratch.subarray(0, got);
  }
  static open(path) {
    const fd = fs.openSync(path, 'r');
    const size = fs.fstatSync(fd).size;
    return { source: new FileSource(fd, size), fd };
  }
}

/**
 * Byte reader restricted to [start, end). `end` is either the module size or
 * the end of the enclosing section, so "runs past the section" is naturally
 * reported instead of silently reading the next section.
 */
class Reader {
  constructor(source, start = 0, end = source.size) {
    this.source = source;
    this.pos = start;
    this.start = start;
    this.end = Math.min(end, source.size);
    this.buf = null;
    this.base = start;
  }

  _reload() {
    if (this.pos >= this.end) {
      throw new WasmError(this.pos, 'unexpected end of input');
    }
    const want = Math.min(WINDOW, this.end - this.pos);
    const data = this.source.read(this.pos, want);
    if (data.length === 0) throw new WasmError(this.pos, 'unexpected end of input');
    this.buf = data;
    this.base = this.pos;
  }

  _rawByte() {
    if (this.pos >= this.end) throw new WasmError(this.pos, 'unexpected end of input');
    if (!this.buf || this.pos < this.base || this.pos >= this.base + this.buf.length) this._reload();
    return this.buf[this.pos++ - this.base];
  }

  byte(what) {
    if (this.pos >= this.end) throw new WasmError(this.pos, `unexpected end of input (expected ${what})`);
    return this._rawByte();
  }

  /** u32 LEB128: at most 5 bytes, no continuation on byte 5, no bits above 32. */
  u32Leb() {
    let value = 0;
    for (let i = 0; i < MAX_LEB_BYTES; i++) {
      if (this.pos >= this.end) throw new WasmError(this.pos, 'unexpected end of input in u32 LEB128');
      const b = this._rawByte();
      if (i === MAX_LEB_BYTES - 1) {
        if (b & 0x80) throw new WasmError(this.pos - 1, 'u32 LEB128 exceeds 5 bytes');
        if (b > 0x0f) throw new WasmError(this.pos - 1, 'u32 LEB128 overflow (5th byte exceeds 4 bits)');
        return value + b * 2 ** 28;
      }
      value += (b & 0x7f) * 2 ** (7 * i);
      if ((b & 0x80) === 0) return value;
    }
    /* istanbul ignore next */
    throw new WasmError(this.pos - 1, 'u32 LEB128 exceeds 5 bytes');
  }

  /**
   * Signed s32 LEB128 (i32.const immediates). At most 5 bytes; the decoded
   * value is returned as a JS signed integer in [-2^31, 2^31-1].
   */
  s32Leb() {
    let value = 0;
    for (let i = 0; i < MAX_LEB_BYTES; i++) {
      if (this.pos >= this.end) throw new WasmError(this.pos, 'unexpected end of input in s32 LEB128');
      const b = this._rawByte();
      if (i === MAX_LEB_BYTES - 1) {
        if (b & 0x80) throw new WasmError(this.pos - 1, 's32 LEB128 exceeds 5 bytes');
        value += (b & 0x7f) * 2 ** (7 * i);
        return (value >>> 0) | 0;
      }
      value += (b & 0x7f) * 2 ** (7 * i);
      if ((b & 0x80) === 0) {
        // Short signed encoding: sign-extend from the group's sign bit.
        if (b & 0x40) value -= 2 ** (7 * (i + 1));
        return value;
      }
    }
    /* istanbul ignore next */
    throw new WasmError(this.pos - 1, 's32 LEB128 exceeds 5 bytes');
  }

  /** Advance over `len` bytes without materialising them (large segments). */
  skip(len) {
    if (!Number.isInteger(len) || len < 0) throw new WasmError(this.pos, `invalid skip length ${len}`);
    if (len > this.end - this.pos) throw new WasmError(this.pos, `truncated bytes (need ${len}, ${this.end - this.pos} remain)`);
    this.pos += len;
    this.buf = null;
  }

  readRaw(len, what = 'bytes') {
    if (len > this.end - this.pos) throw new WasmError(this.pos, `truncated ${what}`);
    const out = Buffer.allocUnsafe(len);
    let off = 0;
    while (off < len) {
      if (!this.buf || this.pos < this.base || this.pos >= this.base + this.buf.length) this._reload();
      const available = Math.min(this.buf.length - (this.pos - this.base), len - off);
      this.buf.copy(out, off, this.pos - this.base, this.pos - this.base + available);
      this.pos += available;
      off += available;
    }
    return out;
  }

  /**
   * A name = byte-length + UTF-8 bytes. Bounded by the enclosing section,
   * by `maxBytes`, and by strict UTF-8 validity.
   */
  name(maxBytes, what) {
    const lenAt = this.pos;
    const len = this.u32Leb();
    if (len > maxBytes) {
      throw new WasmError(lenAt, `${what} length ${len} exceeds limit ${maxBytes}`);
    }
    const textAt = this.pos;
    if (len > this.end - this.pos) throw new WasmError(textAt, `${what} runs past section end`);
    const raw = this.readRaw(len, what);
    if (!isUtf8(raw)) throw new WasmError(textAt, `${what} is not valid UTF-8`);
    return { text: raw.toString('utf8'), length: len, offset: textAt };
  }

  seek(pos) {
    if (pos < this.start || pos > this.end) throw new WasmError(this.pos, `cannot seek to ${pos} outside section`);
    this.pos = pos;
  }
}

/** Strict UTF-8 validity via encode/decode round-trip (no lone surrogates). */
function isUtf8(raw) {
  const text = raw.toString('utf8');
  const back = Buffer.from(text, 'utf8');
  return back.length === raw.length && back.equals(raw);
}

function hexBytes(buf, at, n) {
  return Array.from(buf.subarray(at, at + n), (b) => b.toString(16).padStart(2, '0')).join(' ');
}

/** Unsigned u32 LEB128 as a Buffer (minimal encoding). */
function u32LebBytes(value) {
  if (!Number.isInteger(value) || value < 0 || value > 0xffffffff) {
    throw new RangeError(`u32 LEB128 value out of range: ${value}`);
  }
  const out = [];
  do {
    let b = value % 128;
    value = Math.floor(value / 128);
    if (value !== 0) b |= 0x80;
    out.push(b);
  } while (value !== 0);
  return Buffer.from(out);
}

/**
 * Fixed-width 5-byte *signed* s32 LEB128 for an i32.const immediate.
 *
 * Every first-four group carries the continuation bit so the operand is
 * exactly five bytes; arithmetic shifts keep negative values canonical
 * (e.g. -1 -> ff ff ff ff 7f). Values must be in the signed i32 range;
 * the emitted form never overflows s32 LEB128.
 */
function s32Leb5(value) {
  if (!Number.isInteger(value) || value < -0x80000000 || value > 0x7fffffff) {
    throw new RangeError(`s32 LEB128 value out of range: ${value}`);
  }
  const out = Buffer.alloc(5);
  let v = value;
  for (let i = 0; i < 5; i++) {
    let b = v & 0x7f;
    v >>= 7; // arithmetic shift preserves sign
    if (i < 4) b |= 0x80;
    out[i] = b;
  }
  return out;
}

/**
 * Full structural validation of a module.
 *
 * Returns:
 *   size, sections[] (id/name/offset/bodyStart/bodyEnd/size, exports for id 7),
 *   exportCount, exports[] (first MAX_LISTED_EXPORTS for display),
 *   required{} mapping each requested export name to {kind,index,offset} or
 *   undefined.
 */
function analyze(source, opts = {}) {
  const requiredNames = opts.requiredNames || [];
  const requiredSet = new Set(requiredNames);
  const required = Object.create(null);
  for (const n of requiredNames) required[n] = null;

  if (source.size < 8) checkHeader(source);
  // read the header explicitly for precise magic/version offsets
  const head = source.read(0, 8);
  for (let i = 0; i < 4; i++) {
    if (i >= head.length) throw new WasmError(i, 'truncated magic number');
    if (head[i] !== MAGIC[i]) throw new WasmError(i, `bad magic number (expected 00 61 73 6d)`);
  }
  for (let i = 0; i < 4; i++) {
    if (i >= head.length) throw new WasmError(4 + i, 'truncated version');
    if (head[4 + i] !== VERSION[i]) {
      throw new WasmError(4 + i, `unsupported version (expected 01 00 00 00, got ${hexBytes(head, 4, head.length - 4)})`);
    }
  }

  const r = new Reader(source, 8);
  const sections = [];
  let lastStandard = 0;
  let exports = null;
  let exportCount = 0;
  let exportNameBytes = 0;

  while (r.pos < source.size) {
    const offset = r.pos;
    const id = r.byte('section id');
    if (id > 11) throw new WasmError(offset, `invalid section id ${id}`);
    const sizeAt = r.pos;
    const size = r.u32Leb();
    const bodyStart = r.pos;
    if (size > MAX_SECTION_BYTES) {
      throw new WasmError(sizeAt, `section ${id} size ${size} exceeds the ${MAX_SECTION_BYTES} byte ceiling`);
    }
    if (size > source.size - bodyStart) {
      throw new WasmError(sizeAt, `section ${id} declares ${size} bytes but only ${source.size - bodyStart} remain (truncated)`);
    }
    const bodyEnd = bodyStart + size;
    const section = { id, offset, sizeAt, bodyStart, bodyEnd, size };

    if (id === 0) {
      // Read the name inside its own section bounds: a name that spills past
      // the declared section size is a truncation even if the module has more
      // bytes after it.
      const name = new Reader(source, bodyStart, bodyEnd).name(MAX_CUSTOM_NAME, 'custom section name');
      section.name = name.text;
    } else {
      if (id <= lastStandard) {
        const reason = id === lastStandard
          ? `duplicate standard section ${id} (${STANDARD_NAMES[id]})`
          : `standard section ${id} (${STANDARD_NAMES[id]}) out of order after ${lastStandard} (${STANDARD_NAMES[lastStandard]})`;
        throw new WasmError(offset, reason);
      }
      lastStandard = id;
    }

    if (id === 7) {
      const parsed = parseExportSection(source, bodyStart, bodyEnd, {
        requiredSet,
        required,
        onNameBytes: (n) => {
          exportNameBytes += n;
          if (exportNameBytes > MAX_EXPORT_NAME_BYTES) {
            throw new WasmError(bodyStart, `export names exceed aggregate limit ${MAX_EXPORT_NAME_BYTES} bytes`);
          }
        },
      });
      section.exportCount = parsed.count;
      section.exports = parsed.listed;
      exports = parsed.listed;
      exportCount = parsed.count;
      if (!parsed.exact) {
        /* istanbul ignore next */
        throw new WasmError(parsed.pos, 'export section was not read to its exact end');
      }
      if (parsed.pos !== bodyEnd) {
        throw new WasmError(parsed.pos, `export section has ${bodyEnd - parsed.pos} trailing byte(s)`);
      }
    }
    r.seek(bodyEnd);
    sections.push(section);
  }

  return {
    size: source.size,
    sections,
    exports: exports || [],
    exportCount,
    required,
  };
}

function checkHeader(source) {
  const head = source.read(0, Math.min(8, source.size));
  for (let i = 0; i < head.length && i < 4; i++) {
    if (head[i] !== MAGIC[i]) throw new WasmError(i, 'bad magic number (expected 00 61 73 6d)');
  }
  if (head.length < 4) throw new WasmError(head.length, 'truncated magic number');
  for (let i = 4; i < head.length; i++) {
    if (head[i] !== VERSION[i - 4]) {
      throw new WasmError(i, `unsupported version (expected 01 00 00 00, got ${hexBytes(head, 4, head.length - 4)})`);
    }
  }
  throw new WasmError(head.length, 'truncated version');
}

/**
 * Section 7 body: vector of {name: UTF-8, kind: 0..3, index: u32}. Names must
 * be unique and the section must be consumed exactly.
 */
function parseExportSection(source, bodyStart, bodyEnd, hooks) {
  const r = new Reader(source, bodyStart, bodyEnd);
  const count = r.u32Leb();
  const seen = new Set();
  const listed = [];
  for (let i = 0; i < count; i++) {
    const entryOffset = r.pos;
    const name = r.name(MAX_EXPORT_NAME, 'export name');
    hooks.onNameBytes(name.length);
    const kindAt = r.pos;
    const kind = r.byte('export kind');
    if (kind > 3) throw new WasmError(kindAt, `export kind ${kind} is not in 0..3`);
    const index = r.u32Leb();
    if (seen.has(name.text)) throw new WasmError(entryOffset, `duplicate export name ${JSON.stringify(name.text)}`);
    seen.add(name.text);
    const entry = { name: name.text, kind, index, offset: entryOffset };
    if (hooks.requiredSet.has(name.text)) hooks.required[name.text] = entry;
    if (listed.length < MAX_LISTED_EXPORTS) listed.push(entry);
  }
  if (r.pos > bodyEnd) throw new WasmError(bodyEnd, 'export section runs past its declared size');
  if (r.pos !== bodyEnd) {
    throw new WasmError(r.pos, `export section has ${bodyEnd - r.pos} trailing byte(s)`);
  }
  return { count, listed, pos: r.pos, exact: true };
}

/** Enforce the slot's mandatory exports: present and of kind 0 (function). */
function checkRequired(result, requiredNames) {
  for (const name of requiredNames) {
    const hit = result.required[name];
    if (!hit) {
      throw new WasmError(result.size, `required export ${JSON.stringify(name)} not found`);
    }
    if (hit.kind !== 0) {
      throw new WasmError(hit.offset, `required export ${JSON.stringify(name)} has kind ${hit.kind}, expected function (0)`);
    }
  }
}

/**
 * Copy the module from `source` to `destPath`, dropping every custom section
 * whose name is not retained. Standard sections 1..11 and retained custom
 * sections are copied byte-for-byte in their original order, so the result is
 * a valid module whose bytes are unchanged except for removed sections.
 *
 * Returns {size, sha256}. Memory use is one 64 KiB copy buffer.
 */
function writeTrimmed(source, sections, retainedNames, destPath) {
  const retained = new Set(retainedNames || []);
  const destFd = fs.openSync(destPath, 'w');
  const copy = Buffer.allocUnsafe(WINDOW);
  const hash = crypto.createHash('sha256');
  let outSize = 0;

  const writeChunk = (start, end) => {
    let pos = start;
    while (pos < end) {
      const want = Math.min(copy.length, end - pos);
      const data = source.read(pos, want);
      if (data.length === 0) throw new WasmError(pos, 'unexpected end of input while copying');
      let written = 0;
      while (written < data.length) {
        written += fs.writeSync(destFd, data, written, data.length - written);
      }
      hash.update(data);
      outSize += data.length;
      pos += data.length;
    }
  };

  try {
    writeChunk(0, 8);
    for (const s of sections) {
      if (s.id === 0 && !retained.has(s.name)) continue;
      writeChunk(s.offset, s.bodyEnd);
    }
    fs.fsyncSync(destFd);
  } finally {
    fs.closeSync(destFd);
  }
  return { size: outSize, sha256: hash.digest('hex') };
}

/** Convenience: analyze a module stored on disk (file is closed on all paths). */
function analyzeFile(file, opts = {}) {
  const { source, fd } = FileSource.open(file);
  try {
    return analyze(source, opts);
  } finally {
    fs.closeSync(fd);
  }
}

/** Convenience: stream-trim `file` into `destPath`. */
function writeTrimmedFile(file, sections, retainedNames, destPath) {
  const { source, fd } = FileSource.open(file);
  try {
    return writeTrimmed(source, sections, retainedNames, destPath);
  } finally {
    fs.closeSync(fd);
  }
}

module.exports = {
  MAGIC,
  VERSION,
  MAX_LEB_BYTES,
  MAX_CUSTOM_NAME,
  MAX_EXPORT_NAME,
  MAX_LISTED_EXPORTS,
  MAX_EXPORT_NAME_BYTES,
  MAX_SECTION_BYTES,
  STANDARD_NAMES,
  WasmError,
  BufferSource,
  FileSource,
  Reader,
  analyze,
  analyzeFile,
  parseExportSection,
  checkRequired,
  writeTrimmed,
  writeTrimmedFile,
  isUtf8,
  hexBytes,
  u32LebBytes,
  s32Leb5,
};
