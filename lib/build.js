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

module.exports = { u32Leb, section, custom, magic, buildSampleModule };
