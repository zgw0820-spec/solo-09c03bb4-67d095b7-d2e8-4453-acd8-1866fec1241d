'use strict';

/**
 * Synchronous u32 LEB128 writer plus a small module assembler, used to
 * generate the built-in legal / malformed / truncated samples.
 */

function u32Leb(value) {
  if (!Number.isInteger(value) || value < 0 || value > 0xffffffff) {
    throw new RangeError(`u32 out of range: ${value}`);
  }
  const out = [];
  do {
    let b = value % 128;
    value = Math.floor(value / 128);
    if (value !== 0) b |= 0x80;
    out.push(b);
  } while (value !== 0);
  return out;
}

function section(id, bodyBytes) {
  const body = Buffer.from(bodyBytes);
  return [id, ...u32Leb(body.length), ...body];
}

function custom(name, payload) {
  return section(0, [...u32Leb(Buffer.from(name).length), ...Buffer.from(name), ...payload]);
}

function magic() {
  return [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
}

/** Minimal signed s32 LEB128 writer (correct sign extension for offsets). */
function s32Leb(value) {
  if (!Number.isInteger(value) || value < -0x80000000 || value > 0x7fffffff) {
    throw new RangeError(`s32 out of range: ${value}`);
  }
  const out = [];
  let v = value;
  for (;;) {
    const b = v & 0x7f;
    v >>= 7;
    if ((v === 0 && (b & 0x40) === 0) || (v === -1 && (b & 0x40) !== 0)) {
      out.push(b);
      return out;
    }
    out.push(b | 0x80);
  }
}

/** Encode one active memory-0 data segment (flags 0) with an i32.const offset. */
function encodeDataSegment(seg) {
  const bytes = Buffer.isBuffer(seg.bytes) ? seg.bytes : Buffer.from(seg.bytes || []);
  return [
    0x00, // flags = 0: active, memory 0
    0x41, ...s32Leb(seg.offset || 0), 0x0b,
    ...u32Leb(bytes.length),
    ...bytes,
  ];
}

/**
 * Build the canonical *rule-package base*: the exact structural contract the
 * injector accepts. It is a real, engine-valid, import-free plugin module with
 * one memory, one immutable i32 global, a `memory` export (plus a trivial
 * `run` function) and one non-empty original data segment so patch tests can
 * prove original bytes survive.
 *
 * opts:
 *   minPages/maxPages  memory limits (maxPages=null -> no max)
 *   segments           [{ offset, bytes }] original data segments
 *   globals            [{ type, mut, value }] existing globals
 *   exports            [{ name, kind, index }]
 *   importBody         raw section-2 body bytes/array (default: zero imports)
 */
function buildRuleBase(opts = {}) {
  const minPages = opts.minPages === undefined ? 1 : opts.minPages;
  const maxPages = opts.maxPages === undefined ? null : opts.maxPages;
  const flags = maxPages === null || maxPages === undefined ? 0x00 : 0x01;
  const segments = opts.segments || [{ offset: 0, bytes: Buffer.from('ORIGINAL-SEGMENT-00') }];
  const globals = opts.globals || [{ type: 0x7f, mut: 0, value: 0 }];
  const exportsList = opts.exports || [
    { name: opts.memoryName || 'memory', kind: 2, index: 0 },
    { name: opts.runName || 'run', kind: 0, index: 0 },
  ];
  const importBody = opts.importBody === undefined ? [u32Leb(0)[0]] : opts.importBody;

  const typeBody = [...u32Leb(1), 0x60, 0x00, 0x00];
  const functionBody = [...u32Leb(1), 0x00];
  const memoryBody = [
    ...u32Leb(1), 0x00 | flags, ...u32Leb(minPages),
    ...(maxPages === null || maxPages === undefined ? [] : u32Leb(maxPages)),
  ];
  const globalBody = [...u32Leb(globals.length)];
  for (const g of globals) {
    globalBody.push(g.type === undefined ? 0x7f : g.type, g.mut === undefined ? 0x00 : g.mut, 0x41, ...s32Leb(g.value || 0), 0x0b);
  }
  const exportBody = [...u32Leb(exportsList.length)];
  for (const e of exportsList) {
    exportBody.push(...u32Leb(Buffer.from(e.name).length), ...Buffer.from(e.name), e.kind, ...u32Leb(e.index));
  }
  const codeEntry = [0x00, 0x0b];
  const codeBody = [...u32Leb(1), ...u32Leb(codeEntry.length), ...codeEntry];
  const dataBody = [...u32Leb(segments.length)];
  for (const seg of segments) dataBody.push(...encodeDataSegment(seg));

  return Buffer.from([
    ...magic(),
    ...section(1, typeBody),
    ...section(2, importBody),
    ...section(3, functionBody),
    ...section(5, memoryBody),
    ...section(6, globalBody),
    ...section(7, exportBody),
    ...section(10, codeBody),
    ...section(11, dataBody),
  ]);
}

/** Structurally valid base whose import section imports a memory (for rejection). */
function buildMemoryImportBase() {
  const imp = [
    ...u32Leb(1),
    ...u32Leb(3), ...Buffer.from('env'),
    ...u32Leb(3), ...Buffer.from('mem'),
    0x02, // import kind: memory
    0x00, ...u32Leb(1), // limits flags 0, min 1 page
  ];
  const memoryBody = [...u32Leb(1), 0x00, ...u32Leb(1)];
  const globalBody = [...u32Leb(1), 0x7f, 0x00, 0x41, 0x00, 0x0b];
  const exportBody = [...u32Leb(1), ...u32Leb(6), ...Buffer.from('memory'), 0x02, 0x00];
  const dataBody = [...u32Leb(1), 0x00, 0x41, 0x00, 0x0b, ...u32Leb(0)];
  return Buffer.from([
    ...magic(),
    ...section(2, imp),
    ...section(5, memoryBody),
    ...section(6, globalBody),
    ...section(7, exportBody),
    ...section(11, dataBody),
  ]);
}


/** Build the canonical "quarantine bench" module: every standard section. */
function buildSampleModule(opts = {}) {
  const main = opts.main || 'run';
  const exportExtra = opts.extraExports || [];
  const exports = [
    { name: main, kind: 0, index: 0 },
    { name: 'memory', kind: 2, index: 0 },
    ...exportExtra,
  ];

  const typeBody = [...u32Leb(1), 0x60, 0x00, 0x00];
  const functionBody = [...u32Leb(1), 0x00];
  const tableBody = [...u32Leb(1), 0x70, 0x00, ...u32Leb(1)];
  const memoryBody = [...u32Leb(1), 0x00, ...u32Leb(1)];
  const globalBody = [...u32Leb(1), 0x7f, 0x00, 0x41, 0x00, 0x0b];
  const exportBody = [...u32Leb(exports.length)];
  for (const e of exports) {
    exportBody.push(...u32Leb(Buffer.from(e.name).length), ...Buffer.from(e.name), e.kind, ...u32Leb(e.index));
  }
  const startBody = [...u32Leb(0)];
  // function 0: no locals, just end (type () -> ())
  const codeEntry = [0x00, 0x0b];
  const elementBody = [...u32Leb(1), ...u32Leb(0), 0x41, 0x00, 0x0b, ...u32Leb(1), ...u32Leb(0)];
  const codeBody = [...u32Leb(1), ...u32Leb(codeEntry.length), ...codeEntry];
  const dataBody = [...u32Leb(1), ...u32Leb(0), 0x41, 0x00, 0x0b, ...u32Leb(0)];

  const bytes = [
    ...magic(),
    ...custom('gate.debug', [0x47, 0x41, 0x54, 0x45]),
    ...section(1, typeBody),
    ...custom('producers', [...u32Leb(0)]),
    ...section(2, [...u32Leb(0)]),
    ...section(3, functionBody),
    ...custom('vendor.telemetry', [0x00, 0x01]),
    ...section(4, tableBody),
    ...section(5, memoryBody),
    ...section(6, globalBody),
    ...section(7, exportBody),
    ...custom('slot.meta', [...u32Leb(0)]),
    ...section(8, startBody),
    ...section(9, elementBody),
    ...custom('retain.edge.gateway', [...u32Leb(Buffer.from('retain.edge.gateway').length), ...Buffer.from('retain.edge.gateway')]),
    ...section(10, codeBody),
    ...custom('name', [0x00]),
    ...section(11, dataBody),
    ...custom('trailing.notes', [...u32Leb(0)]),
  ];
  return Buffer.from(bytes);
}

module.exports = { u32Leb, s32Leb, encodeDataSegment, section, custom, magic, buildSampleModule, buildRuleBase, buildMemoryImportBase };
