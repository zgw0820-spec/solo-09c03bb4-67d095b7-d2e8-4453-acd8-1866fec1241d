'use strict';

/**
 * Minimal streaming `multipart/form-data` parser (no third-party deps).
 *
 * Text fields are buffered up to `maxFieldBytes`; file parts are streamed to
 * spool files under `fileDir` in 64 KiB writes so large rule packages never
 * land in the heap. Only the subset the console needs is understood:
 * `Content-Disposition: form-data; name="..."; filename="..."` and an optional
 * `Content-Type`.
 */

const fs = require('fs');
const crypto = require('crypto');

class MultipartError extends Error {
  constructor(message, status = 400) {
    super(message);
    this.name = 'MultipartError';
    this.status = status;
  }
}

class ChunkReader {
  constructor(stream) {
    this.stream = stream;
    this.iter = stream[Symbol.asyncIterator] ? stream[Symbol.asyncIterator]() : null;
    this.buf = Buffer.alloc(0);
    this.eof = false;
  }

  async pull() {
    if (this.eof) return false;
    let next;
    if (this.iter) next = await this.iter.next();
    else {
      // Fallback for plain EventEmitters.
      next = await new Promise((resolve, reject) => {
        this.stream.once('data', (chunk) => resolve({ value: chunk, done: false }));
        this.stream.once('end', () => resolve({ value: null, done: true }));
        this.stream.once('error', reject);
      });
    }
    if (next.done || next.value == null) { this.eof = true; return false; }
    this.buf = this.buf.length ? Buffer.concat([this.buf, Buffer.from(next.value)]) : Buffer.from(next.value);
    return true;
  }

  /** Read one CR/LF-terminated line; returns the line without its EOL. */
  async readLine() {
    for (;;) {
      const idx = this.buf.indexOf(0x0a);
      if (idx >= 0) {
        let line = this.buf.subarray(0, idx);
        this.buf = this.buf.subarray(idx + 1);
        if (line.length && line[line.length - 1] === 0x0d) line = line.subarray(0, line.length - 1);
        return line.toString('utf8');
      }
      if (this.eof) {
        const rest = this.buf;
        this.buf = Buffer.alloc(0);
        return rest.length ? rest.toString('utf8') : null;
      }
      const got = await this.pull();
      if (!got) return null;
    }
  }

  /**
   * Stream a part body until the framing marker CRLF `--boundary`. Bytes
   * before the marker go to `onChunk`. Handles markers split across chunks by
   * holding back `marker.length - 1` tail bytes. Returns the byte count.
   */
  async drainBody(marker, onChunk, maxBytes) {
    let held = Buffer.alloc(0);
    let total = 0;
    for (;;) {
      if (this.buf.length === 0) {
        const got = await this.pull();
        if (!got) throw new MultipartError('truncated multipart body (unexpected end of input)');
      }
      const data = held.length ? Buffer.concat([held, this.buf]) : this.buf;
      this.buf = Buffer.alloc(0);
      const idx = data.indexOf(marker);
      if (idx >= 0) {
        const body = data.subarray(0, idx);
        if (body.length) { await onChunk(body); total += body.length; }
        if (maxBytes != null && total > maxBytes) throw new MultipartError(`multipart part exceeds ${maxBytes} bytes`, 413);
        // Everything after the marker is the boundary line tail.
        this.buf = data.subarray(idx + marker.length);
        return total;
      }
      const keep = Math.min(marker.length - 1, data.length);
      held = data.subarray(data.length - keep);
      const emit = data.subarray(0, data.length - keep);
      if (emit.length) {
        await onChunk(emit);
        total += emit.length;
        if (maxBytes != null && total > maxBytes) throw new MultipartError(`multipart part exceeds ${maxBytes} bytes`, 413);
      }
    }
  }
}

function parseHeaderValue(line, name) {
  const m = new RegExp(`${name}\\s*:\\s*(.+)$`, 'i').exec(line);
  return m ? m[1].trim() : null;
}

function parseDisposition(line) {
  const out = { name: null, filename: null };
  const cd = parseHeaderValue(line, 'content-disposition');
  if (!cd) return out;
  const nameMatch = /name="([^"]*)"/.exec(cd);
  if (nameMatch) out.name = nameMatch[1];
  const fnStar = /filename\*=(?:UTF-8'')?([^;]+)/i.exec(cd);
  if (fnStar) {
    try { out.filename = decodeURIComponent(fnStar[1].trim().replace(/^"|"$/g, '')); } catch (_) { out.filename = fnStar[1]; }
  }
  if (!out.filename) {
    const fn = /filename="([^"]*)"/.exec(cd);
    if (fn) out.filename = fn[1];
  }
  return out;
}

function boundaryFromContentType(contentType) {
  if (!contentType) return null;
  const m = /boundary=(?:"([^"]+)"|([^;]+))/i.exec(contentType);
  return m ? (m[1] || m[2]).trim() : null;
}

async function parseMultipart(req, options = {}) {
  const boundary = options.boundary || boundaryFromContentType(req.headers['content-type']);
  if (!boundary) throw new MultipartError('multipart request missing boundary');
  const fileDir = options.fileDir;
  const filePrefix = options.filePrefix || 'mp-';
  const maxFieldBytes = options.maxFieldBytes || 1024 * 1024;
  const maxFileBytes = options.maxFileBytes || 64 * 1024 * 1024;
  if (fileDir) require('fs').mkdirSync(fileDir, { recursive: true });

  const reader = new ChunkReader(req);
  const marker = Buffer.from(`\r\n--${boundary}`, 'utf8');
  const fields = {};
  const files = {};

  // First boundary line (skip any preamble lines that do not match).
  let firstLine = await reader.readLine();
  const firstMarker = `--${boundary}`;
  while (firstLine !== null && firstLine !== firstMarker) firstLine = await reader.readLine();
  if (firstLine === null) throw new MultipartError('multipart body does not start with the expected boundary');

  for (;;) {
    // Part headers.
    let disposition = null;
    let contentType = null;
    for (;;) {
      const line = await reader.readLine();
      if (line === null) throw new MultipartError('truncated multipart part headers');
      if (line === '') break;
      const lower = line.toLowerCase();
      if (lower.startsWith('content-disposition')) disposition = parseDisposition(line);
      else if (lower.startsWith('content-type')) contentType = parseHeaderValue(line, 'content-type');
    }
    if (!disposition || !disposition.name) throw new MultipartError('multipart part is missing a name');
    const fieldName = disposition.name;
    const isFile = disposition.filename != null;

    if (isFile) {
      if (!fileDir) throw new MultipartError('file part received but no spool directory configured');
      const id = crypto.randomBytes(12).toString('hex');
      const path = `${fileDir}/${filePrefix}${id}.part`;
      const fd = fs.openSync(path, 'w');
      let size = 0;
      try {
        size = await reader.drainBody(marker, (chunk) => {
          let off = 0;
          while (off < chunk.length) {
            const n = fs.writeSync(fd, chunk, off, chunk.length - off);
            if (n <= 0) throw new MultipartError('failed to spool multipart file', 500);
            off += n;
          }
        }, maxFileBytes);
        fs.fsyncSync(fd);
      } finally {
        fs.closeSync(fd);
      }
      const record = { field: fieldName, filename: disposition.filename, contentType: contentType || 'application/octet-stream', path, size };
      (files[fieldName] || (files[fieldName] = [])).push(record);
    } else {
      const chunks = [];
      let size = 0;
      await reader.drainBody(marker, (chunk) => {
        size += chunk.length;
        if (size > maxFieldBytes) throw new MultipartError(`multipart field ${fieldName} exceeds ${maxFieldBytes} bytes`, 413);
        chunks.push(chunk);
      }, maxFieldBytes);
      fields[fieldName] = Buffer.concat(chunks).toString('utf8');
    }

    // Boundary line tail: '' for another part, '--' for the closing delimiter.
    const tail = await reader.readLine();
    if (tail === '--') break;
    if (tail !== '' && tail !== null) {
      // Some encoders leave the boundary suffix on the same line handled above;
      // a non-empty tail here means the next boundary line was consumed oddly.
      // Put it back by ignoring — readLine already consumed it; treat as error
      // only if it does not look like a boundary start.
      if (!tail.startsWith(firstMarker)) throw new MultipartError(`unexpected multipart boundary tail ${JSON.stringify(tail)}`);
    }
    // When the tail read consumed the NEXT boundary line itself (it can happen
    // because the marker only included up to `--boundary` and the following
    // readLine reads the remainder of THIS line — which is just CRLF), the
    // loop continues with header reads. Correct for the standard encoding.
  }

  return { fields, files };
}

module.exports = { parseMultipart, MultipartError, boundaryFromContentType };
