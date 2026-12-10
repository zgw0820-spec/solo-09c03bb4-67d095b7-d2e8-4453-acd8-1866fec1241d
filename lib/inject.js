'use strict';

/**
 * Local rule-package injection ("派生包") for edge Wasm plugins.
 *
 * The site must embed a local rule package in the plugin's linear memory but
 * recompiling the plugin is too slow. This module performs a surgical,
 * deterministic patch of a *base* module that already satisfies the strict
 * platform contract:
 *
 *   - magic/version + the strict structural decoder in ./wasm;
 *   - section 2 (import) exists and imports NO memory (kind 2);
 *   - exactly one 32-bit memory in section 5 (memory index 0);
 *   - section 6 (global) exists;
 *   - section 11 (data) targets memory 0; every existing active segment has
 *     a non-negative i32 offset and fits inside the declared initial pages;
 *   - sections 2/5/6/11 are consumed exactly.
 *
 * The patch only:
 *   1. re-encodes section 5 with the initial page count grown in 64 KiB steps
 *      (never past the declared max, the 65536-page Wasm hard cap or the
 *      32 MiB per-section ceiling);
 *   2. appends two immutable i32.const globals to section 6 — address and
 *      length, each encoded as a fixed 5-byte signed s32 LEB128;
 *   3. appends two kind-3 (global) exports with operator-chosen, distinct
 *      names pointing at those two globals;
 *   4. appends the rule payload as one active memory-0 data segment in
 *      section 11 (existing segments and every other section stay byte-for-byte
 *      untouched).
 *
 * Non-empty segments may not overlap. Every rejection is a WasmError with a
 * byte offset into the base module and a human-readable reason; no derived
 * artifact is produced on failure.
 *
 * Two entry points share one plan:
 *   - derivePackage(baseBuffer, payloadBuffer, opts) -> Buffer (tests/UI);
 *   - derivePackageFiles(baseFile, payloadFile, opts, destFile) -> report,
 *     streaming every copied range and the payload through 64 KiB buffers so
 *     a 32 MiB section does not inflate RSS.
 */

const fs = require('fs');
const crypto = require('crypto');
const wasm = require('./wasm');

const {
  WasmError,
  Reader,
  BufferSource,
  FileSource,
  MAX_SECTION_BYTES,
  u32LebBytes,
  s32Leb5,
} = wasm;

const PAGE_SIZE = 64 * 1024; // WebAssembly page size
const MAX_PAGES = 65536; // 32-bit memory hard cap (65536 * 64 KiB = 4 GiB)
const MAX_PAYLOAD_BYTES = 64 * 1024 * 1024;
const COPY_WINDOW = 64 * 1024;
const MAX_BIND_VALUE = 0x7fffffff; // non-negative s32 range for the 5-byte binding

const ADDR_NAME_KEYS = ['addrName', 'addressName', 'addrExport', 'addressExport', 'addr_name', 'addressExportName', 'address'];
const LEN_NAME_KEYS = ['lenName', 'lengthName', 'lenExport', 'lengthExport', 'len_name', 'lengthExportName', 'length'];
const OFFSET_KEYS = ['offset', 'addrOffset', 'addressOffset', 'ruleOffset', 'dataOffset'];
const PAYLOAD_KEYS = ['payload', 'rulePackage', 'rules', 'data', 'package'];

class InjectError extends WasmError {
  constructor(offset, reason, details) {
    super(offset == null ? 0 : offset, reason);
    this.name = 'InjectError';
    this.details = details || null;
  }
}

/** Parameter-level problem (no single base byte to point at). */
function paramError(reason, details) {
  const err = new InjectError(null, reason, details);
  err.offset = null;
  err.status = 400;
  return err;
}

function pickKey(obj, keys) {
  for (const k of keys) {
    const v = obj[k];
    if (v !== undefined && v !== null) return v;
  }
  return undefined;
}

/**
 * Normalise request options. Accepts the several naming styles used by the
 * HTTP/UI layer and direct callers.
 */
function normalizeOptions(opts = {}) {
  if (!opts || typeof opts !== 'object') throw paramError('options must be an object');

  const addrName = pickKey(opts, ADDR_NAME_KEYS);
  const lenName = pickKey(opts, LEN_NAME_KEYS);
  if (addrName === undefined) throw paramError('address export name is required (addrName)');
  if (lenName === undefined) throw paramError('length export name is required (lenName)');
  const addr = typeof addrName === 'string' ? addrName : String(addrName);
  const len = typeof lenName === 'string' ? lenName : String(lenName);
  if (addr.length === 0) throw paramError('address export name must not be empty');
  if (len.length === 0) throw paramError('length export name must not be empty');
  if (Buffer.byteLength(addr, 'utf8') > wasm.MAX_EXPORT_NAME) {
    throw paramError(`address export name exceeds ${wasm.MAX_EXPORT_NAME} UTF-8 bytes`);
  }
  if (Buffer.byteLength(len, 'utf8') > wasm.MAX_EXPORT_NAME) {
    throw paramError(`length export name exceeds ${wasm.MAX_EXPORT_NAME} UTF-8 bytes`);
  }
  if (addr === len) {
    throw paramError(`address and length export names must be different (both are ${JSON.stringify(addr)})`);
  }

  const offsetRaw = pickKey(opts, OFFSET_KEYS);
  let offset = 0;
  if (offsetRaw !== undefined) {
    if (typeof offsetRaw === 'number') {
      offset = offsetRaw;
    } else {
      const s = String(offsetRaw).trim();
      if (/^-0+$/.test(s)) offset = 0;
      else if (/^0x[0-9a-fA-F]+$/.test(s)) offset = Number.parseInt(s, 16);
      else if (/^\d+$/.test(s)) offset = Number.parseInt(s, 10);
      else throw paramError(`offset must be a non-negative integer, got ${JSON.stringify(String(offsetRaw))}`);
    }
    if (!Number.isSafeInteger(offset) || offset < 0) {
      throw paramError(`offset must be a non-negative integer, got ${JSON.stringify(String(offsetRaw))}`);
    }
    if (offset > MAX_BIND_VALUE) {
      throw new InjectError(
        null,
        `offset ${offset} exceeds the non-negative s32 range (${MAX_BIND_VALUE}) required by the 5-byte i32.const binding`,
        { code: 'offset-s32-overflow', offset },
      );
    }
  }

  return { addrName: addr, lenName: len, offset };
}

// --- contract parsing ------------------------------------------------------

function expectEnd(r, section, what) {
  if (r.pos !== r.end) {
    throw new WasmError(r.pos, `${what} (section ${section}) has ${r.end - r.pos} trailing byte(s) and was not read exactly`);
  }
}

/** Section 2: vector of imports; reject any memory import (kind 2). */
function parseImports(source, sec) {
  const r = new Reader(source, sec.bodyStart, sec.bodyEnd);
  const countAt = r.pos;
  const count = r.u32Leb();
  const countEnd = r.pos;
  let importedGlobals = 0;
  let importedMemories = 0;
  const imports = [];
  for (let i = 0; i < count; i++) {
    const entryAt = r.pos;
    const module = r.name(MAX_SECTION_BYTES, 'import module name');
    const field = r.name(MAX_SECTION_BYTES, 'import field name');
    const kindAt = r.pos;
    const kind = r.byte('import kind');
    if (kind > 3) throw new WasmError(kindAt, `import ${i} kind ${kind} is not in 0..3`);
    const entry = { index: i, module: module.text, field: field.text, kind, offset: entryAt, kindOffset: kindAt };
    if (kind === 0) {
      entry.typeIndex = r.u32Leb();
    } else if (kind === 1) {
      entry.elementType = r.byte('table element type');
      const flagsAt = r.pos;
      const flags = r.byte('table limits flags');
      const min = r.u32Leb();
      const max = (flags & 1) !== 0 ? r.u32Leb() : null;
      entry.limits = { flags, min, max, flagsAt };
    } else if (kind === 2) {
      importedMemories += 1;
      // The contract forbids memory imports; point at the kind byte.
      throw new WasmError(
        kindAt,
        `base module imports memory ${JSON.stringify(`${module.text}.${field.text}`)} at import #${i}; a rule-package base must have no memory import`,
      );
    } else if (kind === 3) {
      entry.valueType = r.byte('global value type');
      entry.mut = r.byte('global mutability');
      importedGlobals += 1;
    }
    imports.push(entry);
  }
  expectEnd(r, 2, 'import section');
  return { count, countAt, countEnd, imports, importedGlobals, importedMemories };
}

/** Section 5: exactly one 32-bit memory with min (and optional max). */
function parseMemory(source, sec) {
  const r = new Reader(source, sec.bodyStart, sec.bodyEnd);
  const countAt = r.pos;
  const count = r.u32Leb();
  const countEnd = r.pos;
  if (count !== 1) {
    throw new WasmError(countAt, `memory section declares ${count} memories; rule-package base requires exactly one memory (index 0)`);
  }
  const flagsAt = r.pos;
  const flags = r.byte('memory limits flags');
  if ((flags & ~0x01) !== 0) {
    throw new WasmError(flagsAt, `unsupported memory limits flags 0x${flags.toString(16)}; only 32-bit min/max limits (0x00/0x01) are accepted`);
  }
  const minAt = r.pos;
  const minPages = r.u32Leb();
  let maxPages = null;
  let maxAt = null;
  if ((flags & 0x01) !== 0) {
    maxAt = r.pos;
    maxPages = r.u32Leb();
  }
  expectEnd(r, 5, 'memory section');
  if (minPages > MAX_PAGES) {
    throw new WasmError(minAt, `declared initial memory ${minPages} pages exceeds the ${MAX_PAGES}-page Wasm cap`);
  }
  if (maxPages !== null) {
    if (maxPages > MAX_PAGES) throw new WasmError(maxAt, `declared memory max ${maxPages} pages exceeds the ${MAX_PAGES}-page cap`);
    if (minPages > maxPages) throw new WasmError(minAt, `memory min pages ${minPages} exceeds declared max ${maxPages}`);
  }
  return { count, countEnd, flags, flagsAt, minPages, minAt, maxPages, maxAt, bodyEnd: sec.bodyEnd };
}

/** Walk one constant init expression (i32/i64/f32/f64 const, global.get, ref). */
function readConstExpr(r, what) {
  const opAt = r.pos;
  const op = r.byte(`${what} init opcode`);
  let value = null;
  if (op === 0x0b) return { opcode: op, offset: opAt, end: r.pos, value: null };
  if (op === 0x41) {
    value = r.s32Leb();
  } else if (op === 0x42) {
    // i64.const: signed LEB up to 10 bytes; skip via a bounded loop.
    for (let i = 0; i < 10; i++) {
      const b = r.byte('i64 LEB byte');
      if ((b & 0x80) === 0) break;
    }
  } else if (op === 0x43) {
    r.readRaw(4, 'f32 constant');
  } else if (op === 0x44) {
    r.readRaw(8, 'f64 constant');
  } else if (op === 0x23) {
    value = r.u32Leb(); // global.get index
  } else if (op === 0xd0) {
    r.byte('ref.null type');
  } else if (op === 0xd2) {
    value = r.u32Leb(); // ref.func index
  } else {
    throw new WasmError(opAt, `unsupported global init opcode 0x${op.toString(16)} in ${what}`);
  }
  const endAt = r.pos;
  const endOp = r.byte(`${what} init expression end`);
  if (endOp !== 0x0b) throw new WasmError(endAt, `${what} init expression must end with 0x0b (got 0x${endOp.toString(16)})`);
  return { opcode: op, offset: opAt, end: r.pos, value };
}

/** Section 6: parse every global so the vector is read exactly and indices count. */
function parseGlobals(source, sec) {
  const r = new Reader(source, sec.bodyStart, sec.bodyEnd);
  const count = r.u32Leb();
  const countEnd = r.pos;
  const globals = [];
  for (let i = 0; i < count; i++) {
    const entryAt = r.pos;
    const typeAt = r.pos;
    const type = r.byte('global value type');
    const mutAt = r.pos;
    const mut = r.byte('global mutability');
    if (mut > 1) throw new WasmError(mutAt, `global #${i} mutability ${mut} is not 0 (const) or 1 (var)`);
    const expr = readConstExpr(r, `global #${i}`);
    globals.push({ index: i, offset: entryAt, type, mut, typeOffset: typeAt, mutOffset: mutAt, expr });
  }
  expectEnd(r, 6, 'global section');
  return { count, countEnd, globals };
}

/** Section 11: parse all data segments, resolving memory-0 active ranges. */
function parseData(source, sec, memory) {
  const r = new Reader(source, sec.bodyStart, sec.bodyEnd);
  const count = r.u32Leb();
  const countEnd = r.pos;
  const segments = [];
  for (let i = 0; i < count; i++) {
    const segStart = r.pos;
    const flagsAt = r.pos;
    const flags = r.byte('data segment flags');
    const seg = { index: i, segStart, flagsAt, flags, memory: 0, offset: null, offsetAt: null, length: 0, dataAt: null };

    if (flags === 0) {
      seg.memory = 0;
      const opAt = r.pos;
      const op = r.byte('data offset opcode');
      if (op !== 0x41) throw new WasmError(opAt, `data segment #${i} offset must be an i32.const expression (got opcode 0x${op.toString(16)})`);
      seg.offsetAt = opAt;
      seg.offset = r.s32Leb();
      const endAt = r.pos;
      const endOp = r.byte('data offset end');
      if (endOp !== 0x0b) throw new WasmError(endAt, `data segment #${i} offset expression must end with 0x0b`);
    } else if (flags === 1) {
      seg.memory = null; // passive
    } else if (flags === 2) {
      const memIdxAt = r.pos;
      seg.memory = r.u32Leb();
      if (seg.memory !== 0) {
        throw new WasmError(memIdxAt, `data segment #${i} targets memory ${seg.memory}; rule-package base requires memory 0`);
      }
      const opAt = r.pos;
      const op = r.byte('data offset opcode');
      if (op !== 0x41) throw new WasmError(opAt, `data segment #${i} offset must be an i32.const expression (got opcode 0x${op.toString(16)})`);
      seg.offsetAt = opAt;
      seg.offset = r.s32Leb();
      const endAt = r.pos;
      const endOp = r.byte('data offset end');
      if (endOp !== 0x0b) throw new WasmError(endAt, `data segment #${i} offset expression must end with 0x0b`);
    } else {
      throw new WasmError(flagsAt, `unsupported data segment flags ${flags} in segment #${i}`);
    }

    const lenAt = r.pos;
    seg.length = r.u32Leb();
    seg.lengthOffset = lenAt;
    seg.dataAt = r.pos;
    r.skip(seg.length);
    segments.push(seg);
  }
  expectEnd(r, 11, 'data section');

  // Contract: active segments are non-negative and fit the initial pages.
  const initialBytes = memory.minPages * PAGE_SIZE;
  for (const seg of segments) {
    if (seg.offset === null) continue;
    if (seg.offset < 0) {
      throw new WasmError(seg.offsetAt, `data segment #${seg.index} offset ${seg.offset} is negative; segment offsets must be non-negative`);
    }
    const end = seg.offset + seg.length;
    seg.end = end;
    if (end > initialBytes) {
      throw new WasmError(
        seg.offsetAt,
        `data segment #${seg.index} range [${seg.offset}, ${end}) (${seg.length} bytes) does not fit initial memory of ${memory.minPages} page(s) (${initialBytes} bytes)`,
      );
    }
  }
  return { count, countEnd, segments };
}

/** Full contract inspection for an already-analysed module. */
function inspectContract(source, analysis) {
  const byId = new Map();
  for (const s of analysis.sections) {
    if (s.id !== 0 && !byId.has(s.id)) byId.set(s.id, s);
  }
  const importSec = byId.get(2);
  const memorySec = byId.get(5);
  const globalSec = byId.get(6);
  const exportSec = byId.get(7);
  const dataSec = byId.get(11);

  if (!importSec) throw new WasmError(analysis.size, 'base module is missing the required import section (section id 2)');
  if (!memorySec) throw new WasmError(analysis.size, 'base module is missing the required memory section (section id 5)');
  if (!globalSec) throw new WasmError(analysis.size, 'base module is missing the required global section (section id 6)');
  if (!exportSec) throw new WasmError(analysis.size, 'base module is missing the required export section (section id 7)');
  if (!dataSec) throw new WasmError(analysis.size, 'base module is missing the required data section (section id 11)');

  const imports = parseImports(source, importSec);
  const memory = parseMemory(source, memorySec);
  const globals = parseGlobals(source, globalSec);
  const data = parseData(source, dataSec, memory);

  // The analyser parsed section 7 already; recover its count-LEB end so the
  // original export entries can be copied verbatim while the vector grows.
  const exportCount = analysis.exportCount;
  const expReader = new Reader(source, exportSec.bodyStart, exportSec.bodyEnd);
  expReader.u32Leb();
  const exportCountEnd = expReader.pos;

  return { importSec, memorySec, globalSec, exportSec, dataSec, imports, memory, globals, data, exportCount, exportCountEnd };
}

// --- planning --------------------------------------------------------------

function sanitizeFilenamePart(name) {
  return String(name).replace(/[^A-Za-z0-9._-]+/g, '_').slice(0, 64) || 'export';
}

/**
 * Build the patch plan. `payloadLength` is the exact rule-package size; the
 * plan's ops describe how to assemble the output from `source` and the
 * payload stream/buffer. All validation happens here, before any output byte
 * is written or any attachment header sent.
 */
function planDerive(source, analysis, payloadLength, options) {
  if (!Number.isInteger(payloadLength) || payloadLength < 0) {
    throw paramError('payload length must be a non-negative integer');
  }
  if (payloadLength > MAX_PAYLOAD_BYTES) {
    throw new InjectError(null, `rule payload ${payloadLength} bytes exceeds the ${MAX_PAYLOAD_BYTES}-byte limit`, { code: 'payload-too-large' });
  }
  const params = normalizeOptions(options);
  const { addrName, lenName, offset } = params;
  const contract = inspectContract(source, analysis);
  const { memory, globals, data, imports } = contract;

  // Export-name uniqueness against the base.
  for (const e of analysis.exports) {
    if (e.name === addrName) {
      throw new WasmError(e.offset, `address export name ${JSON.stringify(addrName)} already exists in the base module`);
    }
    if (e.name === lenName) {
      throw new WasmError(e.offset, `length export name ${JSON.stringify(lenName)} already exists in the base module`);
    }
  }

  // Page growth in whole 64 KiB pages.
  const newEnd = offset + payloadLength;
  const afterPages = Math.max(memory.minPages, Math.ceil(newEnd / PAGE_SIZE));
  if (afterPages > MAX_PAGES) {
    throw new WasmError(
      memory.minAt,
      `rule segment ends at byte ${newEnd}, requiring ${afterPages} memory pages; the Wasm hard cap is ${MAX_PAGES} pages`,
    );
  }
  if (memory.maxPages !== null && afterPages > memory.maxPages) {
    throw new WasmError(
      memory.maxAt,
      `growing initial memory to ${afterPages} pages exceeds the declared memory maximum of ${memory.maxPages} page(s)`,
      { code: 'memory-max-exceeded', afterPages, maxPages: memory.maxPages },
    );
  }
  const expanded = afterPages > memory.minPages;

  // Overlap with existing ACTIVE, NON-EMPTY segments.
  for (const seg of data.segments) {
    if (seg.offset === null || seg.length === 0) continue;
    const s = seg.offset;
    const e = seg.end;
    if (offset < e && s < newEnd) {
      throw new WasmError(
        seg.offsetAt,
        `new rule segment [${offset}, ${newEnd}) overlaps existing data segment #${seg.index} [${s}, ${e})`,
        { code: 'segment-overlap', existing: { index: seg.index, offset: s, length: seg.length }, requested: { offset, length: payloadLength } },
      );
    }
  }

  // Indices of the two new globals (imported globals occupy the first indices).
  const addrGlobalIndex = imports.importedGlobals + globals.count;
  const lenGlobalIndex = addrGlobalIndex + 1;

  // Encoded pieces.
  const addrGlobalEntry = Buffer.concat([
    Buffer.from([0x7f, 0x00, 0x41]), // i32, immutable, i32.const
    s32Leb5(offset),
    Buffer.from([0x0b]),
  ]);
  const lenGlobalEntry = Buffer.concat([
    Buffer.from([0x7f, 0x00, 0x41]),
    s32Leb5(payloadLength),
    Buffer.from([0x0b]),
  ]);

  const nameBytes = (s) => Buffer.concat([u32LebBytes(Buffer.byteLength(s, 'utf8')), Buffer.from(s, 'utf8')]);
  const addrExportEntry = Buffer.concat([nameBytes(addrName), Buffer.from([0x03]), u32LebBytes(addrGlobalIndex)]); // kind 3 = global
  const lenExportEntry = Buffer.concat([nameBytes(lenName), Buffer.from([0x03]), u32LebBytes(lenGlobalIndex)]);

  // Rebuilt section 5 body: one memory, original flags/max, new min pages.
  const memBody = Buffer.concat([
    u32LebBytes(1),
    Buffer.from([memory.flags]),
    u32LebBytes(afterPages),
    memory.maxPages !== null ? u32LebBytes(memory.maxPages) : Buffer.alloc(0),
  ]);
  const memSection = Buffer.concat([Buffer.from([5]), u32LebBytes(memBody.length), memBody]);

  // Rebuilt section 6: new count LEB + original global entries verbatim + 2.
  const newGlobalCount = globals.count + 2;
  const newGlobalBodySize = u32LebBytes(newGlobalCount).length
    + (contract.globalSec.bodyEnd - globals.countEnd)
    + addrGlobalEntry.length + lenGlobalEntry.length;
  const globalHeader = Buffer.concat([Buffer.from([6]), u32LebBytes(newGlobalBodySize), u32LebBytes(newGlobalCount)]);

  // Rebuilt section 7: new count LEB + original export entries verbatim + 2.
  const newExportCount = contract.exportCount + 2;
  const newExportBodySize = u32LebBytes(newExportCount).length
    + (contract.exportSec.bodyEnd - contract.exportCountEnd)
    + addrExportEntry.length + lenExportEntry.length;
  const exportHeader = Buffer.concat([Buffer.from([7]), u32LebBytes(newExportBodySize), u32LebBytes(newExportCount)]);

  // New data segment (flags 0 -> active memory 0, i32.const offset, end, len, payload).
  const newSegmentHead = Buffer.concat([
    Buffer.from([0x00, 0x41]),
    s32Leb5(offset),
    Buffer.from([0x0b]),
    u32LebBytes(payloadLength),
  ]);
  const newDataCount = data.count + 1;
  const newDataBodySize = u32LebBytes(newDataCount).length
    + (contract.dataSec.bodyEnd - data.countEnd)
    + newSegmentHead.length + payloadLength;
  if (newDataBodySize > MAX_SECTION_BYTES) {
    throw new WasmError(
      contract.dataSec.sizeAt,
      `derived data section body is ${newDataBodySize} bytes, exceeding the ${MAX_SECTION_BYTES} (32 MiB) single-section ceiling`,
      { code: 'section-too-large', size: newDataBodySize, limit: MAX_SECTION_BYTES },
    );
  }
  const dataHeader = Buffer.concat([Buffer.from([11]), u32LebBytes(newDataBodySize), u32LebBytes(newDataCount)]);

  // Ordered assembly ops over the original section layout.
  const ops = [{ t: 'copy', start: 0, end: 8 }]; // magic + version
  for (const s of analysis.sections) {
    if (s.id === 5) {
      ops.push({ t: 'buf', buf: memSection, label: 'section-5' });
    } else if (s.id === 6) {
      ops.push({ t: 'buf', buf: globalHeader, label: 'section-6-header' });
      ops.push({ t: 'copy', start: globals.countEnd, end: s.bodyEnd, label: 'section-6-original-globals' });
      ops.push({ t: 'buf', buf: addrGlobalEntry, label: 'global-address' });
      ops.push({ t: 'buf', buf: lenGlobalEntry, label: 'global-length' });
    } else if (s.id === 7) {
      ops.push({ t: 'buf', buf: exportHeader, label: 'section-7-header' });
      ops.push({ t: 'copy', start: contract.exportCountEnd, end: s.bodyEnd, label: 'section-7-original-exports' });
      ops.push({ t: 'buf', buf: addrExportEntry, label: 'export-address' });
      ops.push({ t: 'buf', buf: lenExportEntry, label: 'export-length' });
    } else if (s.id === 11) {
      ops.push({ t: 'buf', buf: dataHeader, label: 'section-11-header' });
      ops.push({ t: 'copy', start: data.countEnd, end: s.bodyEnd, label: 'section-11-original-segments' });
      ops.push({ t: 'buf', buf: newSegmentHead, label: 'data-segment-head' });
      ops.push({ t: 'payload', label: 'rule-package-payload' });
    } else {
      ops.push({ t: 'copy', start: s.offset, end: s.bodyEnd, label: `section-${s.id}` });
    }
  }

  const segments = data.segments.map((seg) => ({
    index: seg.index,
    kind: 'original',
    flags: seg.flags,
    memory: seg.memory,
    offset: seg.offset,
    length: seg.length,
    end: seg.end == null ? null : seg.end,
    empty: seg.length === 0,
  }));
  segments.push({
    index: data.count,
    kind: 'rule-package',
    new: true,
    flags: 0,
    memory: 0,
    offset,
    length: payloadLength,
    end: newEnd,
    empty: payloadLength === 0,
  });

  const report = {
    params: { addrName, lenName, offset, payloadSize: payloadLength },
    pages: {
      pageSize: PAGE_SIZE,
      before: memory.minPages,
      after: afterPages,
      expanded,
      addedPages: afterPages - memory.minPages,
      declaredMax: memory.maxPages,
      hardMax: MAX_PAGES,
    },
    binds: [
      {
        role: 'address',
        exportName: addrName,
        exportKind: 3,
        globalIndex: addrGlobalIndex,
        globalType: 'i32',
        mutable: false,
        value: offset,
        encoding: s32Leb5(offset).toString('hex'),
        lebBytes: Array.from(s32Leb5(offset)),
      },
      {
        role: 'length',
        exportName: lenName,
        exportKind: 3,
        globalIndex: lenGlobalIndex,
        globalType: 'i32',
        mutable: false,
        value: payloadLength,
        encoding: s32Leb5(payloadLength).toString('hex'),
        lebBytes: Array.from(s32Leb5(payloadLength)),
      },
    ],
    segments,
    dataSection: { originalCount: data.count, newCount: newDataCount, bodySize: newDataBodySize, ceiling: MAX_SECTION_BYTES },
    globals: { originalCount: globals.count, importedCount: imports.importedGlobals, newCount: globals.count + 2 },
    exports: { originalCount: contract.exportCount, newCount: newExportCount },
    memory: { flags: memory.flags, minPages: memory.minPages, maxPages: memory.maxPages },
    filename: `derived-${sanitizeFilenamePart(addrName)}-${sanitizeFilenamePart(lenName)}-off${offset}.wasm`,
    ops,
  };
  return report;
}

// --- materialisation --------------------------------------------------------

function writeAll(fd, buf) {
  let written = 0;
  while (written < buf.length) {
    const n = fs.writeSync(fd, buf, written, buf.length - written);
    if (n <= 0) throw new WasmError(0, 'short write while assembling derived module');
    written += n;
  }
}

/**
 * Buffer-to-buffer derivation. Accepted call styles:
 *   derivePackage(baseBuffer, payloadBuffer, { addrName, lenName, offset })
 *   derivePackage({ base|wasm|module, payload|rules|data, addrName, lenName, offset })
 * Returns the derived Buffer (as `.bytes`/`.wasm`) plus the flattened report.
 */
function derivePackage(base, payload, options = {}) {
  // Single-options-object call style (common in tests/integrations).
  if (base !== null && typeof base === 'object' && !Buffer.isBuffer(base) && !ArrayBuffer.isView(base) && !Array.isArray(base)) {
    const o = base;
    const b = o.base !== undefined ? o.base
      : o.wasm !== undefined ? o.wasm
      : o.module !== undefined ? o.module
      : o.baseBytes !== undefined ? o.baseBytes
      : o.input !== undefined ? o.input
      : o.bytes !== undefined ? o.bytes : undefined;
    const p = o.payload !== undefined ? o.payload
      : o.rules !== undefined ? o.rules
      : o.rulePackage !== undefined ? o.rulePackage
      : o.payloadBytes !== undefined ? o.payloadBytes
      : o.rule !== undefined ? o.rule
      : o.data !== undefined ? o.data : Buffer.alloc(0);
    const merged = { ...o, ...(options && typeof options === 'object' ? options : {}) };
    return derivePackage(b, p, merged);
  }

  const baseBuf = Buffer.isBuffer(base) ? base : Buffer.from(base);
  const payloadBuf = Buffer.isBuffer(payload) ? payload : Buffer.from(payload || []);
  if (baseBuf.length < 8) throw new WasmError(baseBuf.length, 'base module is truncated (fewer than 8 header bytes)');
  const source = new BufferSource(baseBuf);
  const analysis = wasm.analyze(source);
  if (analysis.size !== baseBuf.length) throw new Error('base source size changed during decode');
  const plan = planDerive(source, analysis, payloadBuf.length, options);

  const chunks = [];
  let total = 0;
  for (const op of plan.ops) {
    if (op.t === 'buf') {
      chunks.push(op.buf);
      total += op.buf.length;
    } else if (op.t === 'payload') {
      chunks.push(payloadBuf);
      total += payloadBuf.length;
    } else {
      const part = source.read(op.start, op.end - op.start);
      if (part.length !== op.end - op.start) {
        throw new WasmError(op.start, 'unexpected end of base while assembling derived module');
      }
      chunks.push(Buffer.from(part));
      total += part.length;
    }
  }
  const out = Buffer.concat(chunks, total);

  // Strict re-validation of the derived bytes (same decoder + 32 MiB ceiling).
  const outAnalysis = wasm.analyze(new BufferSource(out));
  if (typeof WebAssembly !== 'undefined' && typeof WebAssembly.validate === 'function' && !WebAssembly.validate(new Uint8Array(out))) {
    throw new WasmError(out.length, 'derived module failed WebAssembly engine validation');
  }
  const meta = stripOps(plan);
  const sha256 = crypto.createHash('sha256').update(out).digest('hex');
  // Flatten the report onto the result as well so direct callers can use
  // result.pages / result.binds / result.segments without touching .report.
  return { ...meta, bytes: out, wasm: out, buffer: out, output: out, size: out.length, sha256, report: meta };
}

function stripOps(plan) {
  const { ops, ...meta } = plan;
  return meta;
}

/**
 * Streaming file-to-file derivation. Copies base ranges and the payload with
 * one reusable 64 KiB window; never materialises the output. The destination
 * is fsynced and re-decoded strictly before the caller publishes the path.
 *
 * Returns the report (without ops) plus `size` and `sha256`.
 */
function derivePackageFiles(baseFile, payloadFile, options, destFile) {
  const { source, fd: baseFd } = FileSource.open(baseFile);
  let payloadFd = null;
  let destFd = null;
  const copy = Buffer.allocUnsafe(COPY_WINDOW);
  const hash = crypto.createHash('sha256');
  let outSize = 0;
  try {
    const analysis = wasm.analyze(source);
    payloadFd = fs.openSync(payloadFile, 'r');
    const payloadStat = fs.fstatSync(payloadFd);
    const plan = planDerive(source, analysis, payloadStat.size, options);

    destFd = fs.openSync(destFile, 'w');
    const emitBuf = (buf) => {
      writeAll(destFd, buf);
      hash.update(buf);
      outSize += buf.length;
    };
    const copyBaseRange = (start, end) => {
      let pos = start;
      while (pos < end) {
        const want = Math.min(copy.length, end - pos);
        const data = source.read(pos, want);
        if (data.length === 0) throw new WasmError(pos, 'unexpected end of base while copying');
        let off = 0;
        while (off < data.length) {
          const n = fs.writeSync(destFd, data, off, data.length - off);
          if (n <= 0) throw new WasmError(pos, 'short write while copying base section');
          off += n;
        }
        hash.update(data);
        outSize += data.length;
        pos += data.length;
      }
    };
    const copyPayload = () => {
      let pos = 0;
      for (;;) {
        const n = fs.readSync(payloadFd, copy, 0, copy.length, pos);
        if (n <= 0) break;
        let off = 0;
        while (off < n) {
          const w = fs.writeSync(destFd, copy, off, n - off);
          if (w <= 0) throw new WasmError(pos, 'short write while copying payload');
          off += w;
        }
        hash.update(copy.subarray(0, n));
        outSize += n;
        pos += n;
      }
    };

    for (const op of plan.ops) {
      if (op.t === 'buf') emitBuf(op.buf);
      else if (op.t === 'copy') copyBaseRange(op.start, op.end);
      else if (op.t === 'payload') copyPayload();
      else throw new Error(`unknown plan op ${op.t}`);
    }
    fs.fsyncSync(destFd);
    fs.closeSync(destFd);
    destFd = null;

    // Re-validate the produced file through the same strict decoder.
    const re = wasm.analyzeFile(destFile);
    if (re.size !== outSize) throw new Error('derived file size mismatch after write');

    return { ...stripOps(plan), size: outSize, sha256: hash.digest('hex'), destFile };
  } finally {
    if (destFd !== null) { try { fs.closeSync(destFd); } catch (_) { /* already closed */ } }
    if (payloadFd !== null) { try { fs.closeSync(payloadFd); } catch (_) { /* ignore */ } }
    try { fs.closeSync(baseFd); } catch (_) { /* ignore */ }
  }
}

/**
 * Verify a derived Buffer by actually instantiating it (no imports required
 * for the platform base) and reading the payload through the two bound global
 * exports plus the memory export. Used by tests and optionally by callers.
 */
function readBackPayload(derivedBytes, opts = {}) {
  const bytes = Buffer.isBuffer(derivedBytes) ? derivedBytes : Buffer.from(derivedBytes);
  const { addrName, lenName } = normalizeOptions(opts);
  const memoryName = opts.memoryName || 'memory';
  const mod = new WebAssembly.Module(new Uint8Array(bytes));
  const instance = new WebAssembly.Instance(mod, opts.imports || {});
  const exports = instance.exports;
  const addrGlobal = exports[addrName];
  const lenGlobal = exports[lenName];
  if (!addrGlobal || typeof addrGlobal.value !== 'number') {
    throw new WasmError(0, `address export ${JSON.stringify(addrName)} is not an instantiated global`);
  }
  if (!lenGlobal || typeof lenGlobal.value !== 'number') {
    throw new WasmError(0, `length export ${JSON.stringify(lenName)} is not an instantiated global`);
  }
  const memory = exports[memoryName];
  if (!memory || !(memory instanceof WebAssembly.Memory)) {
    throw new WasmError(0, `memory export ${JSON.stringify(memoryName)} is missing or not a memory`);
  }
  const addr = addrGlobal.value >>> 0;
  const len = lenGlobal.value >>> 0;
  const view = new Uint8Array(memory.buffer);
  if (addr + len > view.length) throw new WasmError(addr, 'bound payload range lies outside instantiated memory');
  return { address: addr, length: len, bytes: Buffer.from(view.subarray(addr, addr + len)), memoryPages: memory.buffer.byteLength / PAGE_SIZE };
}

module.exports = {
  PAGE_SIZE,
  MAX_PAGES,
  MAX_SECTION_BYTES,
  MAX_PAYLOAD_BYTES,
  MAX_BIND_VALUE,
  InjectError,
  planDerive,
  normalizeOptions,
  inspectContract,
  derivePackage,
  derivePackageFiles,
  readBackPayload,
  // descriptive aliases for integrations/tests that prefer these names
  injectRulePackage: derivePackage,
  injectRules: derivePackage,
  deriveRulePackage: derivePackage,
  buildDerivedPackage: derivePackage,
  patchRulePackage: derivePackage,
  createDerivedPackage: derivePackage,
  derive: derivePackage,
  injectRulePackageFiles: derivePackageFiles,
  injectRulesFiles: derivePackageFiles,
  deriveRulePackageFiles: derivePackageFiles,
  patchRulePackageFiles: derivePackageFiles,
};
