const root = require('./helpers/isolated-cache')('cargo-registry');
const { test } = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const { checkCargoRegistryDeps, parseIndex } = require('../lib/codecs/cargo/registry');
const { indexPath } = require('../lib/providers/cargo');
const { makeDepRecord } = require('../lib/inventory/dep-record');
const providers = require('../lib/providers');
const rows = [{ name: 'serde', vers: '1.0.0', yanked: true }, { name: 'serde', vers: '1.1.0', yanked: false }, { name: 'serde', vers: '1.2.0', yanked: true }, { name: 'serde', vers: '2.0.0-rc.1', yanked: false }];
const index = rows.map(r => JSON.stringify(r)).join('\n');
const dep = makeDepRecord({ ecosystem: 'cargo', name: 'serde', version: '1.0.0' }); dep.versions.push('1.1.0');
const deps = new Map([[dep.coordKey, dep]]);

test('Cargo sparse paths, request validation and latest non-yanked stable version', () => {
	for (const [name, expected] of [['a', '1/a'], ['Ab', '2/ab'], ['AbC', '3/a/abc'], ['Serde', 'se/rd/serde']]) assert.equal(indexPath(name), expected);
	for (const bad of ['', '../etc', 'a/b', 'a?b', 'a'.repeat(65)]) assert.throws(() => indexPath(bad));
	assert.deepEqual(parseIndex(index, 'serde'), { latest: '1.1.0', yanked: ['1.0.0', '1.2.0'] });
	assert.throws(() => parseIndex('<html>oops</html>', 'serde'));
	assert.throws(() => parseIndex(index, 'wrong'));
	const { validateResource } = require('../lib/cache/resource/validate');
	assert.equal(validateResource({ provider: 'cargo', type: 'crate-index', params: { name: 'serde' } }).provider, 'cargo');
	assert.throws(() => validateResource({ provider: 'cargo', type: 'crate-index', params: { name: '../../etc' } }));
});

test('Cargo metadata caches per crate, checks each version, and never fetches or refreshes timestamps offline', async () => {
	const cacheDir = path.join(root, 'cache'); let calls = 0;
	const fetcher = async url => { calls++; assert.equal(url, 'https://index.crates.io/se/rd/serde'); return new Response(index); };
	const live = await checkCargoRegistryDeps(deps, { cacheDir, fetcher });
	assert.equal(calls, 1);
	assert.equal(live.deprecated[0].dep.version, '1.0.0');
	assert.match(live.deprecated[0].reason, /yanked/);
	assert.equal(live.outdated.length, 1); assert.equal(live.outdated[0].latest, '1.1.0');
	const cache = require('../lib/cache/json');
	const before = cache.load(cacheDir, 'crates-io', {});
	const warm = await checkCargoRegistryDeps(deps, { offline: true, cacheDir, fetcher: () => assert.fail('offline network') });
	assert.deepEqual(warm, live);
	assert.deepEqual(cache.load(cacheDir, 'crates-io', {}), before);
	const warnings = [];
	const cold = await checkCargoRegistryDeps(deps, { offline: true, cacheDir: path.join(root, 'empty'), onWarning: w => warnings.push(w), fetcher: () => assert.fail('offline network') });
	assert.equal(cold.outdated.length, 0); assert.equal(warnings.length, 1);
	const noLatest = await checkCargoRegistryDeps(deps, { offline: true, allLibs: false, cacheDir });
	assert.equal(noLatest.outdated.length, 0); assert.equal(noLatest.deprecated.length, 1);
});

test('Cargo metadata follows the relay route and preserves stale data on failed refresh', async () => {
	const cacheDir = path.join(root, 'relay'); let calls = 0;
	providers.configureResourceRoute({ proxyUrl: 'https://relay.example.test', hosted: false, store: null, health: null });
	try {
		await checkCargoRegistryDeps(deps, { cacheDir, fetcher: async (url, init) => {
			calls++; assert.equal(url, 'https://relay.example.test/v1/resource');
			assert.deepEqual(JSON.parse(init.body).params, { name: 'serde' });
			assert.equal(JSON.parse(init.body).provider, 'cargo');
			return new Response(index);
		} });
		assert.equal(calls, 1);
	} finally { providers.configureResourceRoute({ proxyUrl: null, hosted: false, store: null, health: null }); }
	const cache = require('../lib/cache/json'), data = cache.load(cacheDir, 'crates-io', {});
	data.entries.serde.fetchedAt = 1; cache.save(cacheDir, 'crates-io', data);
	const warnings = [];
	const result = await checkCargoRegistryDeps(deps, { cacheDir, onWarning: w => warnings.push(w), fetcher: async () => new Response('', { status: 503 }) });
	assert.equal(result.outdated.length, 1); assert.equal(warnings.length, 1);
	assert.equal(cache.load(cacheDir, 'crates-io', {}).entries.serde.fetchedAt, 1);
	assert.equal(result.private.length, 0, 'an outage must not classify a public crate as private');
});

test('Cargo sparse NDJSON survives the actual relay validator and persistent resource cache', async () => {
	const { createCacheStore, startProxyCacheServer } = require('../lib/cache/proxy-cache');
	let hits = 0;
	const relay = await startProxyCacheServer({ port: 0, host: '127.0.0.1', store: createCacheStore(path.join(root, 'server')), fetcher: async url => {
		hits++; assert.equal(url, 'https://index.crates.io/se/rd/serde');
		return new Response(index, { headers: { 'content-type': 'text/plain' } });
	} });
	try {
		providers.configureResourceRoute({ proxyUrl: relay.url, store: null, health: null, fetcher: globalThis.fetch });
		for (let i = 0; i < 2; i++) assert.equal(await (await providers.getResource('cargo', 'crate-index', { name: 'serde' })).text(), index);
		assert.equal(hits, 1);
	} finally {
		providers.configureResourceRoute({ proxyUrl: null, store: null, health: null, fetcher: null });
		await new Promise(resolve => relay.server.close(resolve));
	}
});

test('Cargo stale relay replies keep their upstream timestamp instead of becoming fresh offline data', async () => {
	const cacheDir = path.join(root, 'stale-reply'), at = '2020-01-01T00:00:00Z';
	const warnings = [];
	await checkCargoRegistryDeps(deps, { cacheDir, onWarning: w => warnings.push(w), fetcher: async () => new Response(index, {
		headers: { 'x-fad-proxy': 'stale', 'x-fad-proxy-fetched-at': at },
	}) });
	assert.equal(warnings.length, 1);
	assert.equal(require('../lib/cache/json').load(cacheDir, 'crates-io', {}).entries.serde.fetchedAt, Date.parse(at));
});
