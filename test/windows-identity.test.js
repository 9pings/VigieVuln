'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
const { collectSystemInventory } = require('../lib/system-inventory/collect');
const { collectWindowsIdentity } = require('../lib/system-inventory/windows/identity');

const fixture = name => path.join(__dirname, 'fixtures', 'windows-registry', name);
// A system drive holding the fixture hive at the place Windows keeps its SOFTWARE hive.
function drive(t, parts = ['Windows', 'System32', 'config', 'SOFTWARE'], hive = 'base.hive') {
	const root = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-windows-'));
	t.after(() => fs.rmSync(root, { recursive: true, force: true }));
	if (parts) { fs.mkdirSync(path.join(root, ...parts.slice(0, -1)), { recursive: true }); fs.copyFileSync(fixture(hive), path.join(root, ...parts)); }
	return root;
}
const windows = version => ({ os: 'windows', architecture: 'amd64', ...(version ? { 'os.version': version } : {}) });

test('a system drive is identified by its registry, with the directory that belongs to Windows', async t => {
	const result = await collectSystemInventory(drive(t));
	assert.deepEqual(result.distribution, { id: 'windows', versionId: '10.0.17763.100', codename: null, idLike: null, name: 'Windows Server 2019',
		versionSource: 'registry', productName: 'Windows Server 2019 Datacenter', installationType: 'Server Core', editionId: 'ServerDatacenter' });
	assert.deepEqual(result.packages, []);
	assert.deepEqual(result.warnings, []);
	assert.deepEqual(result.coverage.filter(c => c.collector === 'windows-registry'), [{ collector: 'windows-registry', status: 'complete', layers: 1 }]);
	assert.deepEqual(result.ownedDirectories, ['Windows']);
});

test('the delta hives of later image layers give the update revision; a layer that rewrote the hive is the new base', async t => {
	const root = drive(t), layer = (index, hive, full = []) => ({ layer: index, hives: hive ? { Software_Delta: fixture(hive) } : {}, fullHives: Object.fromEntries(full.map(name => [name, fixture('base.hive')])) });
	const identify = layers => collectSystemInventory(root, { imagePlatform: windows('10.0.17763.300'), windowsRegistry: { layers } });
	const stacked = await identify([layer(0, null, ['SOFTWARE', 'SYSTEM']), layer(2, 'delta2.hive'), layer(1, 'delta1.hive')]);
	assert.equal(stacked.distribution.versionId, '10.0.17763.300');
	assert.equal(stacked.coverage[0].layers, 3);
	assert.equal(stacked.distribution.configuredVersion, undefined);
	assert.equal((await identify([layer(0, null, ['SOFTWARE']), layer(1, 'delta1.hive')])).distribution.versionId, '10.0.17763.200');
	// Layer 2 wrote a whole SOFTWARE hive: the delta of layer 1 belongs to the hive it replaced.
	const rewritten = await identify([layer(0, null, ['SOFTWARE']), layer(1, 'delta1.hive'), layer(2, null, ['software'])]);
	assert.equal(rewritten.distribution.versionId, '10.0.17763.100');
	// The image configuration named another version: the registry is kept, the other is shown beside it.
	assert.equal(rewritten.distribution.configuredVersion, '10.0.17763.300');
	// Other delta hives of a layer (System_Delta...) are not the SOFTWARE registry.
	const other = await identify([{ layer: 1, hives: { System_Delta: fixture('delta1.hive') }, fullHives: {} }]);
	assert.equal(other.distribution.versionId, '10.0.17763.100');
});

test('a later layer whites the hive file out of the drive: the hive kept at extraction is read', async t => {
	// What Microsoft's images look like once extracted: no SOFTWARE file left in Windows/System32/config.
	const root = drive(t); fs.rmSync(path.join(root, 'Windows', 'System32', 'config', 'SOFTWARE'));
	const result = await collectSystemInventory(root, { imagePlatform: windows('10.0.17763.300'), windowsRegistry: { layers: [
		{ layer: 0, hives: {}, fullHives: { SOFTWARE: fixture('base.hive') } }, { layer: 1, hives: { Software_Delta: fixture('delta1.hive') }, fullHives: {} }, { layer: 2, hives: { Software_Delta: fixture('delta2.hive') }, fullHives: {} }] } });
	assert.equal(result.distribution.versionId, '10.0.17763.300');
	assert.equal(result.distribution.versionSource, 'registry');
	assert.deepEqual(result.warnings, []);
	assert.deepEqual(result.ownedDirectories, ['Windows']);
	// A layer that wrote the hive as a link kept no file: the hive is the one on the drive.
	const linked = await collectSystemInventory(drive(t), { imagePlatform: windows('10.0.17763.100'), windowsRegistry: { layers: [
		{ layer: 0, hives: {}, fullHives: { SOFTWARE: fixture('delta2.hive') } }, { layer: 1, hives: { Software_Delta: fixture('delta1.hive') }, fullHives: {} }, { layer: 2, hives: {}, fullHives: { SOFTWARE: null } }] } });
	assert.equal(linked.distribution.versionId, '10.0.17763.100');
	// The same, once a later layer whited that link out: nothing left to read, and it is said.
	const gone = drive(t); fs.rmSync(path.join(gone, 'Windows', 'System32', 'config', 'SOFTWARE'));
	const unread = await collectSystemInventory(gone, { imagePlatform: windows('10.0.17763.300'), windowsRegistry: { layers: [{ layer: 0, hives: {}, fullHives: { SOFTWARE: null } }] } });
	assert.equal(unread.distribution.versionSource, 'image-configuration');
	assert.match(unread.warnings[0], /registry .* is absent/);
});

test('names are found whatever their letter case; an ambiguous or linked path is not followed', async t => {
	const upper = await collectSystemInventory(drive(t, ['WINDOWS', 'system32', 'Config', 'software']));
	assert.equal(upper.distribution.versionId, '10.0.17763.100');
	assert.deepEqual(upper.ownedDirectories, ['WINDOWS']);
	if (process.platform !== 'win32') {
		const twice = drive(t); fs.mkdirSync(path.join(twice, 'windows'));
		assert.equal((await collectSystemInventory(twice)).distribution.id, 'windows', 'the exact spelling wins');
		const ambiguous = drive(t, ['WINDOWS', 'System32', 'config', 'SOFTWARE']); fs.mkdirSync(path.join(ambiguous, 'windows'));
		assert.equal(await collectWindowsIdentity(ambiguous), null);
		const linked = drive(t, ['Elsewhere', 'System32', 'config', 'SOFTWARE']); fs.symlinkSync('Elsewhere', path.join(linked, 'Windows'));
		assert.equal(await collectWindowsIdentity(linked), null);
	}
});

test('a server installation is named by its build, a recent build keeping an old product name included', async t => {
	// The fixture says "Windows Server 2019 Datacenter" for build 17763; the registry of a
	// Windows Server 2022 says "Windows Server 2016": the name follows the build.
	const { SERVER_BUILDS } = require('../lib/system-inventory/windows/identity');
	assert.deepEqual(SERVER_BUILDS, { 14393: 'Windows Server 2016', 17763: 'Windows Server 2019', 20348: 'Windows Server 2022', 26100: 'Windows Server 2025' });
	assert.equal((await collectSystemInventory(drive(t))).distribution.name, 'Windows Server 2019');
});

test('an image declared as Windows without a readable registry keeps the configured version and says so', async t => {
	const empty = await collectSystemInventory(drive(t, null), { imagePlatform: windows('10.0.20348.6019'), windowsRegistry: { layers: [] } });
	assert.deepEqual(empty.distribution, { id: 'windows', versionId: '10.0.20348.6019', codename: null, idLike: null, name: null, versionSource: 'image-configuration' });
	assert.deepEqual(empty.coverage, [{ collector: 'windows-registry', status: 'incomplete', reason: 'the registry (Windows/System32/config/SOFTWARE) is absent' }]);
	assert.match(empty.warnings[0], /^Windows identity: the registry .* is absent; the version 10\.0\.20348\.6019 comes from the image configuration$/);
	assert.deepEqual(empty.ownedDirectories, []);

	const corrupt = drive(t); fs.writeFileSync(path.join(corrupt, 'Windows', 'System32', 'config', 'SOFTWARE'), Buffer.alloc(8192, 0x41));
	const unread = await collectSystemInventory(corrupt, { imagePlatform: windows(), windowsRegistry: { layers: [] } });
	assert.equal(unread.distribution.versionId, null);
	assert.equal(unread.coverage[0].status, 'incomplete');
	assert.match(unread.warnings[0], /^Windows identity: the registry cannot be read \(registry base hive: not a registry hive file\)$/);
	assert.deepEqual(unread.ownedDirectories, ['Windows']);

	const badDelta = await collectSystemInventory(drive(t), { imagePlatform: windows('10.0.17763.300'), windowsRegistry: { layers: [{ layer: 1, hives: { Software_Delta: path.join(corrupt, 'Windows', 'System32', 'config', 'SOFTWARE') }, fullHives: {} }] } });
	assert.equal(badDelta.distribution.versionId, '10.0.17763.300');
	assert.equal(badDelta.distribution.versionSource, 'image-configuration');
	assert.match(badDelta.warnings[0], /registry delta hive of layer entry 1/);

	// A hive without the identity key (a delta hive is one) is not an identity.
	const noKey = await collectSystemInventory(drive(t, undefined, 'delta2.hive'));
	assert.equal(noKey.distribution.versionId, null);
	assert.match(noKey.warnings[0], /does not give the Windows (build number|version)|has no /);
});

test('a registry with changes left in its log, or without an update revision, is an incomplete identity', async t => {
	// Pending transaction log: the hive is read, and the identity says it may be behind.
	const dirty = drive(t), file = path.join(dirty, 'Windows', 'System32', 'config', 'SOFTWARE'), bytes = fs.readFileSync(file);
	bytes.writeUInt32LE(bytes.readUInt32LE(4) + 1, 4);
	let sum = 0; for (let i = 0; i < 508; i += 4) sum ^= bytes.readUInt32LE(i);
	bytes.writeUInt32LE(sum >>> 0, 508); fs.writeFileSync(file, bytes);
	const pending = await collectSystemInventory(dirty);
	assert.equal(pending.distribution.versionId, '10.0.17763.100');
	assert.deepEqual(pending.coverage.filter(c => c.collector === 'windows-registry'), [{ collector: 'windows-registry', status: 'incomplete', layers: 1 }]);
	assert.match(pending.warnings[0], /^Windows identity: .*transaction log/);
	// A Windows older than 10: version from the CurrentVersion string, no update revision in the registry.
	const old = await collectSystemInventory(drive(t, undefined, 'delta3.hive'));
	assert.deepEqual(old.distribution, { id: 'windows', versionId: '6.3.9600', codename: null, idLike: null, name: 'Windows Server 2012 R2 Standard', versionSource: 'registry',
		productName: 'Windows Server 2012 R2 Standard', installationType: 'Server' });
	assert.equal(old.coverage[0].status, 'incomplete');
	assert.match(old.coverage[0].reason, /update revision/);
	assert.match(old.warnings[0], /does not give the update revision/);
});

test('a system that is not Windows is collected as before', async t => {
	const root = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-linux-')); t.after(() => fs.rmSync(root, { recursive: true, force: true }));
	fs.mkdirSync(path.join(root, 'etc')); fs.writeFileSync(path.join(root, 'etc', 'os-release'), 'ID=debian\nVERSION_ID="12"\nVERSION_CODENAME=bookworm\n');
	// Neither a directory named Windows nor a registry hive carried by a Linux system makes a Windows system.
	fs.mkdirSync(path.join(root, 'Windows', 'System32', 'config'), { recursive: true });
	assert.equal(await collectWindowsIdentity(root), null);
	fs.copyFileSync(fixture('base.hive'), path.join(root, 'Windows', 'System32', 'config', 'SOFTWARE'));
	assert.equal(await collectWindowsIdentity(root), null);
	// The platform of an index descriptor does not make a Windows image either: only the image configuration
	// does, and extraction then hands over the registry of the layers.
	assert.equal(await collectWindowsIdentity(root, { platform: windows('10.0.17763.100') }), null);
	assert.equal((await collectSystemInventory(root, { imagePlatform: windows('10.0.17763.100') })).distribution.id, 'debian');
	assert.equal((await collectWindowsIdentity(root, { platform: windows('10.0.17763.100'), windowsRegistry: { layers: [] } })).distribution.id, 'windows');
	const result = await collectSystemInventory(root);
	assert.equal(result.distribution.id, 'debian');
	assert.equal(result.ownedDirectories, undefined);
	assert.ok(result.coverage.some(c => c.collector === 'system'));
});
