'use strict';

/**
 * Built-in samples for the quarantine bench.
 *
 * Large samples (>= 256 KiB of custom payload) are *generated straight to
 * disk* in 64 KiB chunks, so neither the server nor the test harness ever
 * materialises a 32 MiB buffer in memory. Small samples are a few hundred
 * bytes and are built once, in memory, at startup.
 */

const fs = require('fs');

const { buildSampleModule, buildRuleBase, buildMemoryImportBase, u32Leb, section, custom, magic } = require('./build');

const MAX_SECTION_BYTES = 32 * 1024 * 1024;
const CHUNK = 64 * 1024;
const SAMPLE_EXPORTS = ['run', 'memory'];

const SPECS = [];

function bytes(...parts) {
  return Buffer.from(parts.flat());
}

function small(spec, buffer) {
  if (buffer.length >= 256 * 1024) throw new Error(`${spec.id}: use streamed generation for large samples`);
  SPECS.push({ ...spec, requiredNames: spec.requiredNames || ['run'], retained: spec.retained || ['retain.edge.gateway'], size: buffer.length, build: () => buffer, generate: (dest) => fs.writeFileSync(dest, buffer) });
}

function customHeader(name, payloadSize) {
  const nameBuf = Buffer.from(name);
  const bodySize = u32Leb(nameBuf.length).length + nameBuf.length + payloadSize;
  return Buffer.from([...magic(), 0x00, ...u32Leb(bodySize), ...u32Leb(nameBuf.length), ...nameBuf]);
}

function writeDebugSample(dest, payloadSize, name) {
  const tail = buildSampleModule().subarray(8);
  const header = customHeader(name, payloadSize);
  const fd = fs.openSync(dest, 'w');
  try {
    fs.writeSync(fd, header);
    const filler = Buffer.alloc(CHUNK, 0x44);
    let left = payloadSize;
    while (left > 0) {
      const n = Math.min(left, filler.length);
      fs.writeSync(fd, filler, 0, n);
      left -= n;
    }
    fs.writeSync(fd, tail);
  } finally {
    fs.closeSync(fd);
  }
  return header.length + payloadSize + tail.length;
}

function debugSampleSize(payloadSize, name) {
  return customHeader(name, payloadSize).length + payloadSize + buildSampleModule().subarray(8).length;
}

function streamed(spec) {
  SPECS.push({ ...spec, requiredNames: spec.requiredNames || ['run'], retained: spec.retained || ['retain.edge.gateway'], size: spec.size, build: null, generate: spec.generate });
}

(function define() {
  const good = buildSampleModule();

  small({
    id: 'legal-bench',
    label: 'Bench module (all sections 1..11, interleaved custom sections)',
    expect: 'valid',
    injectable: true,
    note: 'Required export run is a function (kind 0); retained custom section is retain.edge.gateway. All other custom sections are dropped on publish. Also satisfies the rule-package base contract.',
  }, good);

  // --- Rule-package injection bases ---------------------------------------
  // Contract-compliant, import-free, engine-valid bases used by the 派生包 flow.
  const ruleBase = buildRuleBase();
  small({
    id: 'rule-base',
    label: '规则包基座 · 单内存 1 页 + 原数据段（可注入）',
    expect: 'valid',
    injectable: true,
    requiredNames: ['run'],
    retained: [],
    note: 'Sections 2 (empty imports), 5 (one memory, 1 initial page), 6 (one immutable i32 global), 7 (run + memory) and 11 (one original segment "ORIGINAL-SEGMENT-00") exactly consumed. Inject a rule package with distinct address/length export names.',
  }, ruleBase);

  const ruleBaseMax1 = buildRuleBase({ minPages: 1, maxPages: 1 });
  small({
    id: 'rule-base-max1',
    label: '规则包基座 · 内存上限 1 页（扩页越限应拒绝）',
    expect: 'valid',
    injectable: true,
    requiredNames: ['run'],
    retained: [],
    note: 'Memory declares min=max=1 page; a rule segment that needs a second page must be rejected with the declared-max reason.',
  }, ruleBaseMax1);

  const ruleBaseTwoSeg = buildRuleBase({
    segments: [
      { offset: 0, bytes: Buffer.from('ORIG-SEG-0') },
      { offset: 0x0100, bytes: Buffer.from('ORIG-SEG-1-AT-256') },
    ],
  });
  small({
    id: 'rule-base-two-segments',
    label: '规则包基座 · 两个原数据段（重叠校验）',
    expect: 'valid',
    injectable: true,
    requiredNames: ['run'],
    retained: [],
    note: 'Original active segments at [0,10) and [256,274); a new segment overlapping either is rejected with a byte offset.',
  }, ruleBaseTwoSeg);

  small({
    id: 'rule-base-mem-import',
    label: '规则包基座畸形 · 导入了内存（无内存导入约束）',
    expect: 'valid',
    injectable: false,
    requiredNames: [],
    retained: [],
    note: 'Structurally decodable by the quarantine scanner, but section 2 imports env.mem (kind 2); the injector rejects it at the import-kind byte.',
  }, buildMemoryImportBase());


  for (const [id, payload, name, label] of [
    ['legal-debug-256k', 256 * 1024 - 32, 'gate.debug', 'Single 256 KiB debug custom section'],
    ['legal-large-debug', 4 * 1024 * 1024 - 32, 'gate.debug', 'Single 4 MiB debug custom section'],
  ]) {
    streamed({
      id,
      label,
      expect: 'valid',
      note: 'Oversized debug payload; publish must trim it. Sample generation is streamed to disk in 64 KiB chunks.',
      size: debugSampleSize(payload, name),
      generate: (dest) => writeDebugSample(dest, payload, name),
    });
  }

  // A custom section of exactly 32 MiB: the documented per-section ceiling.
  const huge = MAX_SECTION_BYTES - (1 + Buffer.from('debug.payload').length);
  streamed({
    id: 'legal-huge-debug',
    label: 'Single 32 MiB debug custom section (size ceiling)',
    expect: 'valid',
    note: 'Validation, publish and download must keep peak RSS growth under 8 MiB while this section is present.',
    size: debugSampleSize(huge, 'debug.payload'),
    generate: (dest) => writeDebugSample(dest, huge, 'debug.payload'),
  });

  // declares 32 MiB + 1: over the per-section ceiling, reported at the size LEB
  streamed({
    id: 'section-too-large',
    label: 'Section size exceeds the 32 MiB ceiling',
    expect: 'invalid',
    size: 8 + 1 + u32Leb(32 * 1024 * 1024 + 1).length,
    generate: (dest) => fs.writeFileSync(dest, Buffer.from([...magic(), 0, ...u32Leb(32 * 1024 * 1024 + 1)])),
  });

  small({
    id: 'legal-custom-only',
    label: 'Custom sections only, no standard sections',
    expect: 'valid-no-export',
    note: 'Structurally valid Wasm 1.0, but the slot requires export run; publishing it must be refused without touching the live slot.',
  }, bytes(magic(), custom('meta', []), custom('retain.edge.gateway', [1, 2, 3])));

  const badMagic = Buffer.from(good);
  badMagic[0] = 0x01;
  small({ id: 'bad-magic', label: 'Bad magic number', expect: 'invalid', expectOffset: 0 }, badMagic);

  const badVersion = Buffer.from(good);
  badVersion[4] = 0x02;
  small({ id: 'bad-version', label: 'Unsupported version (02 00 00 00)', expect: 'invalid', expectOffset: 4 }, badVersion);

  small({
    id: 'section-order', label: 'Standard sections out of order (5 then 2)', expect: 'invalid',
  }, bytes(magic(), section(1, [0]), section(5, [0]), section(2, [0]), section(7, [1, 3, 0x72, 0x75, 0x6e, 0, 0])));

  small({ id: 'section-dup', label: 'Duplicate standard section 1', expect: 'invalid' },
    bytes(magic(), section(1, [0]), section(1, [0])));

  small({ id: 'section-id', label: 'Invalid section id 12', expect: 'invalid' },
    bytes(magic(), section(1, [0]), section(12, [0])));

  small({ id: 'leb6', label: 'u32 LEB128 longer than 5 bytes', expect: 'invalid' },
    bytes(magic(), [1, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01]));

  small({ id: 'leb-overflow', label: 'u32 LEB128 overflow (5th byte 0x1f)', expect: 'invalid' },
    bytes(magic(), [1, 0x80, 0x80, 0x80, 0x80, 0x1f]));

  small({ id: 'export-kind', label: 'Export kind 4 (outside 0..3)', expect: 'invalid' },
    bytes(magic(), section(1, [0]), section(7, [1, 3, 0x72, 0x75, 0x6e, 4, 0])));

  small({ id: 'export-duplicate', label: 'Duplicate export name', expect: 'invalid' },
    bytes(magic(), section(1, [0]), section(7, [2, 3, 0x72, 0x75, 0x6e, 0, 0, 3, 0x72, 0x75, 0x6e, 0, 1])));

  small({ id: 'export-trailing', label: 'Export section has trailing bytes', expect: 'invalid' },
    bytes(magic(), section(1, [0]), section(7, [1, 3, 0x72, 0x75, 0x6e, 0, 0, 0xaa])));

  small({ id: 'custom-name-utf8', label: 'Custom section name is invalid UTF-8', expect: 'invalid' },
    bytes(magic(), [0, 3, 2, 0xe4, 0xb8]));

  // declared section size covers only the name-length byte, so the name runs
  // past the section boundary although more module bytes follow it
  small({ id: 'custom-name-overrun', label: 'Custom section name runs past its section', expect: 'invalid' },
    Buffer.from([...magic(), 0, 1, 5, 0x41, 0x42, 0x43, 0x44, 0x45]));

  // export name length claims 9 bytes inside a section that only holds 6
  small({ id: 'export-name-overrun', label: 'Export name runs past the export section', expect: 'invalid' },
    Buffer.from([...magic(), ...section(1, [0]), ...section(7, [1, 9, 0x72, 0x75, 0x6e, 0x6e, 0x6e, 0x6e])]));

  small({ id: 'required-wrong-kind', label: 'Required export exists but has wrong kind', expect: 'publish-rejected' },
    bytes(magic(), section(1, [0]), section(5, [1, 0, 1]), section(7, [1, 3, 0x72, 0x75, 0x6e, 2, 0])));

  // engine-valid module exporting only `write`; publishing with required
  // export `run` must be refused
  small({ id: 'required-missing', label: 'Required export is missing', expect: 'publish-rejected' },
    bytes(
      magic(),
      section(1, [1, 0x60, 0, 0]),
      section(3, [1, 0]),
      section(7, [1, 5, 0x77, 0x72, 0x69, 0x74, 0x65, 0, 0]),
      section(10, [1, 2, 0, 0x0b]),
    ));

  small({ id: 'trunc-magic', label: 'Truncated magic (3 bytes)', expect: 'invalid', retained: [] }, good.subarray(0, 3));

  small({ id: 'trunc-version', label: 'Truncated version (7 bytes)', expect: 'invalid', retained: [] }, good.subarray(0, 7));

  const cutAt = 8 + 1 + 1 + 9 + 2;
  small({ id: 'trunc-section', label: 'Section body truncated mid-payload', expect: 'invalid', retained: [] }, good.subarray(0, cutAt));

  small({ id: 'trunc-leb', label: 'Section size LEB128 truncated', expect: 'invalid', retained: [] },
    bytes(magic(), [1, 0x80]));

  small({ id: 'empty-module', label: 'Empty valid module (header only)', expect: 'valid-no-export', retained: [] }, good.subarray(0, 8));
}());

const BY_ID = new Map(SPECS.map((s) => [s.id, s]));

function publicMeta(s) {
  return {
    id: s.id,
    label: s.label,
    expect: s.expect,
    note: s.note || '',
    requiredNames: s.requiredNames || [],
    retained: s.retained || [],
    size: s.size,
    expectOffset: s.expectOffset,
    injectable: !!s.injectable,
  };
}

function allSamples() {
  return SPECS.map(publicMeta);
}

function findSample(id) {
  const s = BY_ID.get(id);
  return s ? publicMeta(s) : null;
}

/** Materialise a sample into `dest`, streamed for large payloads. */
function writeSample(id, dest) {
  const s = BY_ID.get(id);
  if (!s) throw new Error(`unknown sample ${id}`);
  if (s.build) fs.writeFileSync(dest, s.build());
  else s.generate(dest);
  return fs.statSync(dest).size;
}

module.exports = {
  SAMPLE_EXPORTS,
  MAX_SECTION_BYTES,
  allSamples,
  findSample,
  writeSample,
  writeDebugSample,
  debugSampleSize,
  specExists: (id) => BY_ID.has(id),
  _specs: SPECS,
};
