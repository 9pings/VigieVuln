'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { collectPackageDatabases } = require('../lib/system-inventory/collect');
const { splicePackages, settle } = require('../lib/watch/packages');
const { validateSnapshot, createSnapshot } = require('../lib/artifacts/scan');

// A system read through the reader interface only: what a remote reader (SSH) would implement.
function memoryReader(files) {
	const dirs = new Set(Object.keys(files).flatMap(f => { const parts = f.split('/'); return parts.slice(1, -1).map((_, i) => parts.slice(0, i + 2).join('/')); }));
	return {
		readFile(name, limit) { if (!(name in files)) return null; if (files[name].length > limit) throw new Error(`system metadata is not a bounded regular file: ${name}`); return files[name]; },
		stat(name) { return name in files ? { isFile: true, isDirectory: false, size: files[name].length, mtimeMs: 0 } : dirs.has(name) ? { isFile: false, isDirectory: true, size: 0, mtimeMs: 0 } : null; },
		list(name) { if (!dirs.has(name)) return null; return Object.keys(files).filter(f => path.posix.dirname(f) === name).map(f => ({ name: path.posix.basename(f), isFile: true, isSymbolicLink: false })); },
		localPath() { return null; },
	};
}

test('the package databases are read through a reader, and spliced into the host of the last full inventory', async t => {
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-watch-packages-'));
	t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
	const root = path.join(dir, 'root');
	for (const [name, content] of Object.entries({ 'etc/os-release': 'ID=debian\nVERSION_ID=12\n',
		'var/lib/dpkg/status': 'Package: specimen\nStatus: install ok installed\nVersion: 1.0-1\nArchitecture: amd64\n\n',
		'opt/app/package-lock.json': JSON.stringify({ name: 'app', lockfileVersion: 3, packages: { '': { dependencies: { lodash: '4.17.20' } }, 'node_modules/lodash': { version: '4.17.20' } } }),
		'opt/app/package.json': JSON.stringify({ name: 'app', dependencies: { lodash: '4.17.20' } }) })) {
		fs.mkdirSync(path.dirname(path.join(root, name)), { recursive: true }); fs.writeFileSync(path.join(root, name), content);
	}
	const inventory = path.join(dir, 'inventory.json');
	const collected = spawnSync(process.execPath, [path.join(__dirname, '../vigievuln.js'), 'system', 'collect', root, '-o', inventory], { encoding: 'utf8', env: { ...process.env, HOME: dir } });
	assert.equal(collected.status, 0, collected.stderr);
	const targets = validateSnapshot(JSON.parse(fs.readFileSync(inventory, 'utf8')));
	const before = targets[0];
	const others = before.deps.filter(d => d.ecosystem !== 'system');
	assert.ok(others.length > 0, 'the full collection found the application lock file');

	const reader = memoryReader({ '/etc/os-release': 'ID=debian\nVERSION_ID=13\nVERSION_CODENAME=trixie\n',
		'/var/lib/dpkg/status': 'Package: specimen\nStatus: install ok installed\nVersion: 1.0-2\nArchitecture: amd64\n\nPackage: added\nStatus: install ok installed\nVersion: 2\nArchitecture: all\n\n',
		'/var/lib/dpkg/status.d/extra': 'Package: distroless-pkg\nVersion: 3\nArchitecture: amd64\n' });
	const system = await collectPackageDatabases('/', { reader });
	assert.deepEqual(system.packages.map(p => [p.name, p.version]).sort(), [['added', '2'], ['distroless-pkg', '3'], ['specimen', '1.0-2']]);
	const after = splicePackages(targets, system, { at: '2026-12-21T09:00:00.000Z' })[0];
	assert.equal(after.id, before.id);
	assert.equal(after.distribution.versionId, '13');
	assert.deepEqual(after.deps.filter(d => d.ecosystem === 'system').map(d => `${d.name}@${d.version}`).sort(), ['added@2', 'distroless-pkg@3', 'specimen@1.0-2']);
	assert.deepEqual(after.deps.filter(d => d.ecosystem !== 'system').map(d => d.coordKey), others.map(d => d.coordKey), 'applications and binaries stay as collected');
	assert.equal(after.metadata.packagesInventoryAt, '2026-12-21T09:00:00.000Z');
	assert.equal(after.metadata.runningKernel, undefined, 'no kernel evidence in this reader');
	// A reboot since the full collection: the running kernel is read again with the packages.
	const rebooted = await collectPackageDatabases('/', { reader: memoryReader({ '/etc/os-release': 'ID=debian\nVERSION_ID=13\n', '/proc/sys/kernel/osrelease': '6.12.63+deb13-amd64\n' }) });
	assert.deepEqual(splicePackages([{ ...before, metadata: { ...before.metadata, runningKernel: { release: '6.12.57+deb13-amd64', source: 'proc/version' } } }], rebooted)[0].metadata.runningKernel,
		{ release: '6.12.63+deb13-amd64', source: 'proc/sys/kernel/osrelease' });
	assert.equal(after.coverage.filter(c => c.collector === 'dpkg').length, 1);
	validateSnapshot(createSnapshot([after]));
	assert.throws(() => splicePackages([{ ...before, metadata: { acquisition: { kind: 'archive' } } }], system), /host targets/);
});

test('settle waits until the databases have been quiet long enough, and no longer than its limit', async () => {
	let clock = 0, sleeps = 0;
	const reader = { stat: () => ({ isFile: true, mtimeMs: 5000 }) };
	await settle({ quietMs: 60000, pollMs: 5000, reader, now: () => clock, sleep: async ms => { sleeps++; clock += ms; } });
	assert.equal(clock, 65000); assert.equal(sleeps, 13);
	clock = 0;
	const busy = { stat: () => ({ isFile: true, mtimeMs: clock }) };
	await settle({ quietMs: 60000, maxMs: 20000, pollMs: 5000, reader: busy, now: () => clock, sleep: async ms => { clock += ms; } });
	assert.equal(clock, 20000);
});

test('a package refresh keeps the date of the full collection; the refresh has its own date', async t => {
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-watch-packages-'));
	t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
	const { refreshHostInventory } = require('../lib/watch/packages');
	const { inventoryDate, inventoryPackagesDate } = require('../lib/watch/runner');
	const full = path.join(dir, 'inventory-full.json'), refreshed = path.join(dir, 'inventory.json');
	const collectedAt = '2026-08-01T10:00:00.000Z';
	const { integrity, ...content } = createSnapshot([{ id: 'rootfs-inventory:sha256:x', kind: 'rootfs', metadata: { acquisition: { kind: 'rootfs-directory', source: '/' } },
		distribution: { id: 'debian', versionId: '12' }, packages: [], deps: [], coverage: [], warnings: [] }]);
	void integrity;
	content.generatedAt = collectedAt;
	fs.writeFileSync(full, JSON.stringify({ ...content, integrity: { algorithm: 'sha256', digest: require('node:crypto').createHash('sha256').update(JSON.stringify(content)).digest('hex') } }));
	const reader = memoryReader({ '/etc/os-release': 'ID=debian\nVERSION_ID=12\n', '/var/lib/dpkg/status': 'Package: specimen\nStatus: install ok installed\nVersion: 1.0-2\nArchitecture: amd64\n\n' });
	const before = Date.now();
	await refreshHostInventory(full, refreshed, { reader });
	assert.equal(inventoryDate(refreshed), collectedAt, 'an assessment of the refreshed inventory states the full collection');
	assert.ok(Date.parse(inventoryPackagesDate(refreshed)) >= before - 1000, 'and when the packages were read again');
	assert.equal(inventoryPackagesDate(full), null);
});

test('an inventory read from a tree of the shell collector is dated by that collection', t => {
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-watch-shell-date-'));
	t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
	const file = path.join(dir, 'inventory.json');
	fs.writeFileSync(file, JSON.stringify({ schema: 'vigievuln-artifact-inventory/1', generatedAt: '2026-12-24T13:37:00.000Z',
		targets: [{ id: 'rootfs', inventoryAt: '2026-12-24T12:36:21.000Z', metadata: { collectedAt: '2026-12-24T12:36:21.000Z' } }] }));
	assert.equal(require('../lib/watch/runner').inventoryDate(file), '2026-12-24T12:36:21.000Z');
});
