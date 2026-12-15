const isolatedTestCache = require('./helpers/isolated-cache')('cache-shared-map');
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs'), path = require('node:path');
const { load, save, allEntries } = require('../lib/cache/json');

// Scans running at the same time on one cache each load a shared registry map, add their lookups
// and save it. Each used to save only its own copy, and the last one dropped the others' answers:
// in the bench, a concurrent PyPI scan erased the 404s poetry's fixtures had saved for its private
// packages, and the offline replay of poetry asked OSV about them.
function fixture(t) {
	const cacheDir = fs.mkdtempSync(path.join(isolatedTestCache, 'map-'));
	t.after(() => { require('../lib/cache/db').closeCacheDbs(); fs.rmSync(cacheDir, { recursive: true, force: true }); });
	return cacheDir;
}
const read = cacheDir => require('../lib/cache/repository').createCacheRepository(cacheDir).get('auxiliary', 'pypi')?.value;

test('two scans saving one map keep each other\'s lookups', t => {
	const cacheDir = fixture(t), now = Date.now();
	save(cacheDir, 'pypi', { meta: { fetchedAt: now - 1000 }, entries: { 'shared@1.0': { latest: '1.0' } } });
	const first = load(cacheDir, 'pypi', null), second = load(cacheDir, 'pypi', null);
	first.entries['bazz@1'] = { absent: true };
	second.entries['certifi@2024.8.30'] = { latest: '2025.1.31' };
	save(cacheDir, 'pypi', first);
	save(cacheDir, 'pypi', second);
	assert.deepEqual(Object.keys(read(cacheDir).entries).sort(), ['bazz@1', 'certifi@2024.8.30', 'shared@1.0']);
	assert.deepEqual(read(cacheDir).entries['bazz@1'], { absent: true });
});

test('the keys a scan holds are its own, including entries it changed in place', t => {
	const cacheDir = fixture(t), now = Date.now();
	save(cacheDir, 'pypi', { meta: { fetchedAt: now - 1000 }, entries: { 'a@1': { latest: '1', fetchedAt: now } } });
	const first = load(cacheDir, 'pypi', null), second = load(cacheDir, 'pypi', null);
	first.entries['a@1'].fetchedAt = 1;
	second.entries['b@1'] = { latest: '3' };
	save(cacheDir, 'pypi', second);
	save(cacheDir, 'pypi', first);
	assert.deepEqual(read(cacheDir).entries, { 'a@1': { latest: '1', fetchedAt: 1 }, 'b@1': { latest: '3' } });
});

test('a key a scan deleted stays deleted, unless another scan saved a new value meanwhile', t => {
	const cacheDir = fixture(t), now = Date.now();
	save(cacheDir, 'pypi', { meta: { fetchedAt: now - 1000 }, entries: { 'gone@1': { error: 'HTTP 503' }, 'renewed@1': { error: 'HTTP 503' } } });
	const cleaner = load(cacheDir, 'pypi', null), other = load(cacheDir, 'pypi', null);
	delete cleaner.entries['gone@1'];
	delete cleaner.entries['renewed@1'];
	other.entries['renewed@1'] = { latest: '2' };
	save(cacheDir, 'pypi', other);
	save(cacheDir, 'pypi', cleaner);
	assert.deepEqual(read(cacheDir).entries, { 'renewed@1': { latest: '2' } });
});

test('a map that keeps older entries of another scan keeps their date', t => {
	const cacheDir = fixture(t), now = Date.now(), old = now - 3 * 3600e3;
	save(cacheDir, 'pypi', { meta: { fetchedAt: old }, entries: { 'old@1': { latest: '1' } } });
	// A scan that found the map stale starts an empty one, dated now (registries: cache.entries = {}).
	const fresh = load(cacheDir, 'pypi', null);
	fresh.meta = { fetchedAt: now };
	fresh.entries = {};
	fresh.entries['new@1'] = { latest: '1' };
	save(cacheDir, 'pypi', fresh);
	const saved = read(cacheDir);
	assert.deepEqual(Object.keys(saved.entries).sort(), ['new@1', 'old@1']);
	assert.equal(saved.meta.fetchedAt, old, 'the map is as old as its oldest entry');
	assert.equal(Object.keys(allEntries(load(cacheDir, 'pypi', null).entries)).length, 2);
});

test('a map built whole by its caller replaces the saved one', t => {
	const cacheDir = fixture(t);
	save(cacheDir, 'pypi', { meta: { fetchedAt: Date.now() }, entries: { 'old@1': { latest: '1' } } });
	save(cacheDir, 'pypi', { meta: { fetchedAt: Date.now() }, entries: {} });
	assert.deepEqual(read(cacheDir).entries, {});
});

test('concurrent registry passes keep every private package for the offline replay', async t => {
	// The registry module keeps the cache directory it was loaded with: the isolated root.
	const { checkPypiRegistryDeps } = require('../lib/codecs/pypi/registry');
	const dep = name => ({ ecosystem: 'pypi', name, version: '1.0', scope: 'compile' });
	const previous = globalThis.fetch;
	t.after(() => { globalThis.fetch = previous; });
	globalThis.fetch = async () => { await new Promise(resolve => setTimeout(resolve, 5)); return new Response('not found', { status: 404 }); };
	const [a, b] = await Promise.all([checkPypiRegistryDeps(new Map([['a', dep('internal-a')]])), checkPypiRegistryDeps(new Map([['b', dep('internal-b')]]))]);
	assert.equal(a.private.length + b.private.length, 2);
	globalThis.fetch = () => assert.fail('offline');
	const offline = await checkPypiRegistryDeps(new Map([['a', dep('internal-a')], ['b', dep('internal-b')]]), { offline: true });
	assert.deepEqual(offline.private.map(p => p.dep.name).sort(), ['internal-a', 'internal-b']);
});
