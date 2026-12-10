'use strict';

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const wasm = require('../lib/wasm');
const { buildSampleModule, section, custom, magic } = require('../lib/build');

function analyzeBuf(buf, opts) {
  return wasm.analyze(new wasm.BufferSource(buf), opts);
}

test('legal bench module exposes all standard sections and exports', () => {
  const buf = buildSampleModule();
  const r = analyzeBuf(buf, { requiredNames: ['run'] });
  const ids = r.sections.map((s) => s.id);
  assert.deepStrictEqual(ids, [0, 1, 0, 2, 3, 0, 4, 5, 6, 7, 0, 8, 9, 0, 10, 0, 11, 0]);
  const s7 = r.sections.find((s) => s.id === 7);
  assert.strictEqual(s7.exportCount, 2);
  assert.deepStrictEqual(
    s7.exports.map((e) => [e.name, e.kind, e.index]),
    [['run', 0, 0], ['memory', 2, 0]],
  );
  assert.strictEqual(r.required.run.kind, 0);
  assert.strictEqual(r.size, buf.length);
});

test('bad magic reports offset 0', () => {
  const b = Buffer.from(buildSampleModule());
  b[0] = 1;
  assert.throws(() => analyzeBuf(b), (e) => e instanceof wasm.WasmError && e.offset === 0 && /magic/.test(e.reason));
});

test('bad version reports offset 4', () => {
  const b = Buffer.from(buildSampleModule());
  b[4] = 2;
  assert.throws(() => analyzeBuf(b), (e) => e instanceof wasm.WasmError && e.offset === 4 && /version/.test(e.reason));
});

test('truncated header variants report offsets', () => {
  const good = buildSampleModule();
  for (let n = 0; n < 8; n++) {
    assert.throws(() => analyzeBuf(good.subarray(0, n)), (e) => e instanceof wasm.WasmError && e.offset >= n - 1);
  }
});

test('duplicate and out-of-order sections are rejected at the id byte', () => {
  const dup = Buffer.from([...magic(), ...section(1, [0]), ...section(1, [0])]);
  assert.throws(() => analyzeBuf(dup), (e) => e instanceof wasm.WasmError && /duplicate standard section 1/.test(e.reason) && e.offset === 11);
  const order = Buffer.from([...magic(), ...section(1, [0]), ...section(5, [0]), ...section(2, [0])]);
  assert.throws(() => analyzeBuf(order), (e) => e instanceof wasm.WasmError && /out of order/.test(e.reason));
});

test('invalid section id 12 rejected', () => {
  const b = Buffer.from([...magic(), 12, 0]);
  assert.throws(() => analyzeBuf(b), (e) => e instanceof wasm.WasmError && /invalid section id 12/.test(e.reason));
});

test('u32 LEB128 accepts max and rejects 6 bytes / overflow', () => {
  // section 0 custom, size encoded as 5-byte LEB of 0xffffffff -> truncated body
  const six = Buffer.from([...magic(), 1, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01]);
  assert.throws(() => analyzeBuf(six), (e) => e instanceof wasm.WasmError && /exceeds 5 bytes/.test(e.reason));
  const ovf = Buffer.from([...magic(), 1, 0x80, 0x80, 0x80, 0x80, 0x1f]);
  assert.throws(() => analyzeBuf(ovf), (e) => e instanceof wasm.WasmError && /overflow/.test(e.reason));
  // valid 5-byte encoding of a huge but in-range value: value = 0xFFFFFFFF
  const r = new wasm.Reader(new wasm.BufferSource(Buffer.from([0xff, 0xff, 0xff, 0xff, 0x0f]))); // 5th byte 0x0f ok
  assert.strictEqual(r.u32Leb(), 0xffffffff);
});

test('export kinds outside 0..3 rejected', () => {
  const b = Buffer.from([...magic(), ...section(1, [0]), ...section(7, [1, 3, 0x72, 0x75, 0x6e, 4, 0])]);
  assert.throws(() => analyzeBuf(b), (e) => e instanceof wasm.WasmError && /export kind 4/.test(e.reason));
});

test('duplicate export names rejected', () => {
  const b = Buffer.from([...magic(), ...section(1, [0]), ...section(7, [2, 3, 0x72, 0x75, 0x6e, 0, 0, 3, 0x72, 0x75, 0x6e, 0, 1])]);
  assert.throws(() => analyzeBuf(b), (e) => e instanceof wasm.WasmError && /duplicate export name/.test(e.reason));
});

test('export section must be read exactly', () => {
  const b = Buffer.from([...magic(), ...section(1, [0]), ...section(7, [1, 3, 0x72, 0x75, 0x6e, 0, 0, 0xaa])]);
  assert.throws(() => analyzeBuf(b), (e) => e instanceof wasm.WasmError && /trailing byte/.test(e.reason));
});

test('invalid UTF-8 custom section name rejected with offset', () => {
  const b = Buffer.from([...magic(), 0, 3, 2, 0xe4, 0xb8]);
  assert.throws(() => analyzeBuf(b), (e) => e instanceof wasm.WasmError && /not valid UTF-8/.test(e.reason));
});

test('required export missing / wrong kind', () => {
  const good = analyzeBuf(buildSampleModule(), { requiredNames: ['run'] });
  wasm.checkRequired(good, ['run']);
  const missing = analyzeBuf(buildSampleModule(), { requiredNames: ['boot'] });
  assert.throws(() => wasm.checkRequired(missing, ['boot']), (e) => e instanceof wasm.WasmError && /not found/.test(e.reason));
  const wrong = analyzeBuf(buildSampleModule({ extraExports: [{ name: 'boot', kind: 2, index: 0 }] }), { requiredNames: ['boot'] });
  assert.throws(() => wasm.checkRequired(wrong, ['boot']), (e) => e instanceof wasm.WasmError && /expected function/.test(e.reason));
});

test('writeTrimmed keeps standard + retained custom bytes verbatim', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'wasm-trim-'));
  const src = buildSampleModule();
  const out = path.join(dir, 'out.wasm');
  const result = wasm.analyze(new wasm.BufferSource(src), { requiredNames: ['run'] });
  wasm.writeTrimmed(new wasm.BufferSource(src), result.sections, ['retain.edge.gateway'], out);
  const trimmed = fs.readFileSync(out);
  const reparsed = wasm.analyze(new wasm.BufferSource(trimmed));
  const kept = reparsed.sections.filter((s) => s.id === 0).map((s) => s.name);
  assert.deepStrictEqual(kept, ['retain.edge.gateway']);
  // every kept section's bytes match the source slice (standard sections by
  // order, custom sections by name since their offsets shift after trimming)
  let stdIdx = 0;
  for (const s of reparsed.sections) {
    if (s.id === 0) {
      const original = result.sections.find((o) => o.id === 0 && o.name === s.name);
      assert.ok(original, `custom ${s.name} should exist in source`);
      assert.ok(src.subarray(original.offset, original.bodyEnd).equals(trimmed.subarray(s.offset, s.bodyEnd)));
    } else {
      const standard = result.sections.filter((o) => o.id !== 0)[stdIdx++];
      assert.strictEqual(standard.id, s.id);
      assert.ok(src.subarray(standard.offset, standard.bodyEnd).equals(trimmed.subarray(s.offset, s.bodyEnd)));
    }
  }
  assert.strictEqual(stdIdx, 11);
  fs.rmSync(dir, { recursive: true, force: true });
});
