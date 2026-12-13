'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path'), crypto = require('node:crypto');
const { createHiveReader, LAYER } = require('../lib/system-inventory/windows/hive');
const { openRegistry } = require('../lib/system-inventory/windows/registry');

// Hives written by test/fixtures/windows-registry/make-fixtures.py: a base hive and two
// differencing hives carrying every layered-key mark.
const fixture = name => path.join(__dirname, 'fixtures', 'windows-registry', name);
const BASE = fixture('base.hive'), DELTA1 = fixture('delta1.hive'), DELTA2 = fixture('delta2.hive'), DELTA3 = fixture('delta3.hive');
const hivexDir = path.join(__dirname, '..', 'lib', 'system-inventory', 'windows', 'hivex');
const values = key => Object.fromEntries([...key.values.values()].map(v => [v.name, v.value]));
async function registry(t, files, options) { const r = await openRegistry(files, options); t.after(() => r.close()); return r; }

test('the committed hivex build is the one its record describes', () => {
	const build = require(path.join(hivexDir, 'BUILD.json'));
	for (const [name, expected] of Object.entries(build.files))
		assert.equal(crypto.createHash('sha256').update(fs.readFileSync(path.join(hivexDir, name))).digest('hex'), expected, `${name}: rebuild with scripts/build-hivex-wasm.sh`);
	assert.deepEqual(Object.keys(build.files).sort(), ['hivex.js', 'hivex.wasm']);
	assert.match(build.sourceSha256, /^[0-9a-f]{64}$/); assert.match(build.image, /@sha256:[0-9a-f]{64}$/);
	// The module has no filesystem and opens nothing by itself.
	assert.match(build.flags, /-sFILESYSTEM=0\b/);
	assert.ok(fs.existsSync(path.join(__dirname, '..', 'licenses', 'hivex', 'LICENSE')));
});

test('one hive: keys case-insensitively, value types, names outside ASCII', async t => {
	const reader = await createHiveReader(), hive = reader.open(BASE); t.after(() => hive.close());
	const root = hive.root();
	assert.deepEqual(hive.children(root).map(n => hive.name(n)).sort(), ['Deleted', 'Keep', 'Local', 'Microsoft', 'Reborn', 'Tree', 'Types', 'Values']);
	assert.equal(hive.child(root, 'MICROSOFT'), hive.child(root, 'microsoft'));
	assert.equal(hive.child(root, 'Absent'), 0);
	assert.equal(hive.layerSemantics(hive.child(root, 'Keep')), LAYER.MERGE);
	const types = Object.fromEntries(hive.values(hive.child(root, 'Types')).map(v => [v.name, v]));
	assert.equal(types.expand.type, 'REG_EXPAND_SZ'); assert.equal(types.expand.value, '%SystemRoot%\\x');
	assert.equal(types.binary.type, 'REG_BINARY'); assert.deepEqual([...types.binary.value], [1, 2, 3]);
	assert.deepEqual(types.multi.value, ['one', 'two']);
	assert.equal(types.qword.value, 2 ** 40);
	assert.equal(types[''].value, 'default value');
	assert.equal(types['Été'].value, 'accentué');
	assert.equal(hive.dirty, false); assert.equal(hive.format.major, 1);
	hive.close(); hive.close();
	assert.throws(() => hive.root(), /closed/);
});

test('base hive alone is the registry of a one-layer image', async t => {
	const r = await registry(t, [BASE]);
	const current = r.key('Microsoft\\Windows NT\\CurrentVersion');
	assert.equal(current.value('ProductName'), 'Windows Server 2019 Datacenter');
	assert.equal(current.value('ubr'), 100);
	assert.equal(current.value('Absent'), undefined);
	assert.equal(r.key('Microsoft\\Absent'), null);
	assert.equal(r.key('\\Microsoft\\Windows NT\\').key('CurrentVersion').value('CurrentBuild'), '17763');
	assert.deepEqual(r.key('Deleted').subkeys(), ['Child']);
	assert.deepEqual(r.warnings, []);
});

test('a more recent layer replaces a value; older values of the key remain', async t => {
	const one = await registry(t, [BASE, DELTA1]), two = await registry(t, [BASE, DELTA1, DELTA2]);
	assert.equal(one.key('Microsoft\\Windows NT\\CurrentVersion').value('UBR'), 200);
	const current = two.key('Microsoft\\Windows NT\\CurrentVersion');
	assert.equal(current.value('UBR'), 300);
	assert.equal(current.value('InstallationType'), 'Server Core');
	assert.equal(current.values.size, 7);
});

test('tombstone values delete, a replaced value keeps one spelling, later layers can delete again', async t => {
	const one = await registry(t, [BASE, DELTA1]), two = await registry(t, [BASE, DELTA1, DELTA2]);
	assert.deepEqual(values(one.key('Values')), { V3: 'new', v4: 'four', v1: 'one' });
	assert.deepEqual(values(two.key('Values')), { V3: 'new', v1: 'one' });
});

test('a tombstone key deletes the key and its subtree; a later layer can create it again, empty of the old content', async t => {
	const one = await registry(t, [BASE, DELTA1]), two = await registry(t, [BASE, DELTA1, DELTA2]);
	assert.equal(one.key('Deleted'), null);
	assert.equal(one.key('Deleted\\Child'), null);
	assert.equal(one.key('Reborn'), null);
	assert.ok(!one.key('').subkeys().includes('Deleted'));
	const reborn = two.key('Reborn');
	assert.deepEqual(values(reborn), { again: 1 });
	assert.deepEqual(reborn.subkeys(), []);
	assert.equal(two.key('Reborn\\OldChild'), null);
	assert.deepEqual(two.key('').subkeys(), ['Added', 'Keep', 'Local', 'Microsoft', 'Reborn', 'Tree', 'Types', 'Values']);
	// A subkey deleted by the most recent layer disappears from its parent's list.
	assert.deepEqual(one.key('Keep').subkeys(), ['Sub1', 'SUB2']);
	assert.deepEqual(two.key('Keep').subkeys(), ['SUB2']);
});

test('supersede-local hides older values and keeps older subkeys; supersede-tree hides both', async t => {
	const r = await registry(t, [BASE, DELTA1, DELTA2]);
	assert.deepEqual(values(r.key('Local')), { c: 3 });
	assert.deepEqual(r.key('Local').subkeys(), ['Under']);
	assert.deepEqual(values(r.key('Local\\Under')), { still: 1 });
	assert.deepEqual(values(r.key('Tree')), { x: 9 });
	assert.deepEqual(r.key('Tree').subkeys(), ['New']);
	assert.equal(r.key('Tree\\Old2'), null);
	assert.deepEqual(values(r.key('Tree\\New')), { n: 1 });
});

test('a supersede-local node hides older values even across an older plain node, tombstone or supersede-tree', async t => {
	// Reborn: values {first} in the base, tombstone in delta1, plain {again} in delta2, supersede-local {local} in delta3.
	const stacked = await registry(t, [BASE, DELTA1, DELTA2, DELTA3]);
	assert.deepEqual(values(stacked.key('Reborn')), { local: 1 }, 'the plain node between the tombstone and the supersede-local node gives no value');
	assert.deepEqual(stacked.key('Reborn').subkeys(), [], 'the tombstone still hides the subkeys of the base');
	// Tree: {a} and Old1, Old2 in the base, supersede-tree {x} with New in delta1, supersede-local {local} in delta3.
	const tree = await registry(t, [BASE, DELTA1, DELTA3]);
	assert.deepEqual(values(tree.key('Tree')), { local: 1 }, 'the values of the supersede-tree node are hidden too');
	assert.deepEqual(tree.key('Tree').subkeys(), ['New'], 'its subtree remains, the base stays hidden');
	// Without the tombstone below, the supersede-local node hides the base values and keeps its subkeys.
	const direct = await registry(t, [BASE, DELTA3]);
	assert.deepEqual(values(direct.key('Reborn')), { local: 1 });
	assert.deepEqual(direct.key('Reborn').subkeys(), ['OldChild']);
	assert.deepEqual(direct.key('Tree').subkeys(), ['Old1', 'Old2']);
});

test('subkeys merge across layers under either spelling', async t => {
	const r = await registry(t, [BASE, DELTA1]);
	assert.deepEqual(values(r.key('keep\\sub2')), { y: 'delta', x: 'base' });
	assert.deepEqual(values(r.key('Added\\Key')), { new: 1 });
	assert.deepEqual(values(r.key('Keep')), { kept: 1 });
});

test('unreadable input is an error, never an empty registry', async t => {
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-hive-')); t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
	const write = (name, data) => { const file = path.join(dir, name); fs.writeFileSync(file, data); return file; };
	const base = fs.readFileSync(BASE);
	await assert.rejects(openRegistry([]), /no registry hive/);
	await assert.rejects(openRegistry([write('empty', Buffer.alloc(0))]), /registry base hive: not a registry hive file/);
	await assert.rejects(openRegistry([write('text', Buffer.alloc(8192, 0x41))]), /not a registry hive file/);
	await assert.rejects(openRegistry([write('truncated', base.subarray(0, 6000))]), /registry base hive: not a readable registry hive/);
	const broken = Buffer.from(base); broken.fill(0xff, 4096, 4096 + 64);
	await assert.rejects(openRegistry([write('broken', broken)]), /not a readable registry hive/);
	await assert.rejects(openRegistry([BASE, write('bad-delta', Buffer.alloc(8192))]), /registry delta hive of layer entry 1: not a registry hive file/);
	await assert.rejects(openRegistry([BASE], { maxHiveBytes: 8192 }), /exceeds byte limit/);
	await assert.rejects(openRegistry([BASE], { maxHiveBytes: 12 }), /invalid registry hive byte limit/);
	await assert.rejects(openRegistry([path.join(dir, 'missing')]), /ENOENT/);
});

test('one key cannot make the reader list or copy without bound', async t => {
	const open = async options => { const hive = (await createHiveReader(options)).open(BASE); t.after(() => hive.close()); return hive; };
	const few = await open({ maxRegistryKeyEntries: 3 });
	assert.throws(() => few.children(few.root()), /subkey list exceeds entry limit/);
	// Values are listed without their data; the data is read, within the limit, when asked for.
	const small = await open({ maxRegistryValueBytes: 8 }), keep = hive => hive.child(hive.child(hive.root(), 'Keep'), 'Sub2');
	const [x] = small.values(keep(small));
	assert.equal(x.name, 'x'); assert.equal(x.type, 'REG_SZ'); assert.equal(x.size, 10);
	assert.throws(() => x.value, /registry value exceeds byte limit: x/);
	const roomy = await open(), [value] = roomy.values(keep(roomy));
	assert.equal(value.value, 'base'); assert.equal(value.data.length, 10);
	roomy.close();
	assert.equal(value.data.length, 10, 'data already read stays available');
	assert.throws(() => roomy.values(roomy.root()), /closed/);
	await assert.rejects(createHiveReader({ maxRegistryValueBytes: 0 }), /invalid registry key or value limit/);
	await assert.rejects(createHiveReader({ maxRegistryKeyEntries: 1.5 }), /invalid registry key or value limit/);
	// Reading one value of a key does not copy the others: here every other value is over the limit.
	const r = await openRegistry([BASE], { maxRegistryValueBytes: 4 }); t.after(() => r.close());
	assert.equal(r.key('Microsoft\\Windows NT\\CurrentVersion').value('UBR'), 100);
	assert.throws(() => r.key('Microsoft\\Windows NT\\CurrentVersion').value('ProductName'), /exceeds byte limit/);
	assert.equal(r.key('Types').values.size, 6);
});

test('a hive with changes left in its transaction log is read and reported', async t => {
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-hive-')); t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
	const dirty = Buffer.from(fs.readFileSync(BASE));
	dirty.writeUInt32LE(dirty.readUInt32LE(4) + 1, 4);
	// The header checksum is the XOR of its first 127 little-endian words.
	let sum = 0; for (let i = 0; i < 508; i += 4) sum ^= dirty.readUInt32LE(i);
	dirty.writeUInt32LE(sum >>> 0, 508);
	const file = path.join(dir, 'dirty'); fs.writeFileSync(file, dirty);
	const r = await registry(t, [file]);
	assert.equal(r.key('Microsoft\\Windows NT\\CurrentVersion').value('UBR'), 100);
	assert.equal(r.warnings.length, 1); assert.match(r.warnings[0], /transaction log/);
});

test('many registries can be opened one after the other', async () => {
	for (let i = 0; i < 20; i++) { const r = await openRegistry([BASE, DELTA1, DELTA2]); assert.equal(r.key('Microsoft\\Windows NT\\CurrentVersion').value('UBR'), 300); r.close(); }
});
