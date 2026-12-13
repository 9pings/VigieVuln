'use strict';
const { test, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
const codec = require('../lib/codecs/cpp.codec');
const { parseLock } = require('../lib/codecs/cpp/conan-lock');
const { makeSourceDependency, repositoryQuery, coverageWarning } = require('../lib/codecs/cpp/identity');
const { recipe } = require('../lib/providers/conancenter/recipe');
const { configureResourceRoute } = require('../lib/providers');
const { createCacheStore } = require('../lib/cache/resource/sqlite-store');
const { validateResource } = require('../lib/cache/resource/validate');
const root = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-conancenter-review-'));
const fixtures = path.join(__dirname, 'fixtures/conancenter');
const source = fs.readFileSync(path.join(fixtures, 'recipes/expat.yml'));
after(() => { require('../lib/cache/db').closeCacheDbs(); fs.rmSync(root, { recursive: true, force: true }); });

test('bundled relay accepts a recipe, caches it and rejects invalid coordinates before upstream', async () => {
	const payload = { provider: 'conancenter', type: 'recipe', params: { name: 'expat' } };
	assert.deepEqual(validateResource(payload).params, payload.params);
	for (const name of ['../expat', 'x/y', 'ExpAT', 'a'.repeat(101)])
		assert.throws(() => validateResource({ ...payload, params: { name } }));
	assert.throws(() => validateResource({ ...payload, params: { name: 'expat', url: 'https://example.org' } }));
	let calls = 0;
	const server = require('../lib/cache/proxy-cache').createProxyCacheServer({
		store: createCacheStore(path.join(root, 'relay')), fetcher: async url => {
			calls++;
			assert.equal(url, 'https://raw.githubusercontent.com/conan-io/conan-center-index/master/recipes/expat/all/conandata.yml');
			return new Response(source, { headers: { 'content-type': 'text/plain' } });
		} });
	await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
	configureResourceRoute({ proxyUrl: `http://127.0.0.1:${server.address().port}`, hosted: false, store: null, health: null, fetcher: null });
	try {
		const resourceStore = createCacheStore(path.join(root, 'client'));
		const online = await recipe('expat', { resourceStore });
		assert.equal(online.reason, null);
		assert.equal((await recipe('expat', { resourceStore: createCacheStore(path.join(root, 'second-client')) })).reason, null);
		const offline = await recipe('expat', { resourceStore, offline: true, fetcher: () => assert.fail('offline request') });
		assert.deepEqual(offline.data, online.data);
		assert.equal(calls, 1);
	} finally {
		configureResourceRoute({ proxyUrl: null, fetcher: null });
		await new Promise(resolve => server.close(resolve));
	}
});

test('an old relay rejection has its own reason and remedy, unlike an upstream outage', async () => {
	const resourceStore = createCacheStore(path.join(root, 'old-relay'));
	configureResourceRoute({ proxyUrl: 'https://relay.example', hosted: false, health: null,
		fetcher: async () => Response.json({ error: 'unknown resource conancenter/recipe', field: 'type' }, { status: 400 }) });
	try {
		const dep = makeSourceDependency({ ...parseLock(JSON.stringify({ version: '0.5', requires: ['expat/2.4.8'] }))[0], manifestPath: '/project/conan.lock' });
		const warnings = [];
		await codec.checkRegistry(new Map([[dep.coordKey, dep]]), { resourceStore, onWarning: w => warnings.push(w) });
		assert.equal(dep.packageMetadata.cpp.assessment.reason, 'conancenter-relay-operation-unsupported');
		assert.equal(repositoryQuery(dep), null);
		assert.match(warnings[0].message, /[Uu]pdate.*relay/);
		assert.doesNotMatch(warnings[0].message, /Retry online/);
		configureResourceRoute({ proxyUrl: null });
		assert.equal((await recipe('expat', { resourceStore })).reason, 'conancenter-provider-unavailable');
		configureResourceRoute({ proxyUrl: 'https://relay.example', fetcher: async () => Response.json({ error: 'invalid request' }, { status: 400 }) });
		assert.equal((await recipe('expat', { resourceStore })).reason, 'conancenter-provider-unavailable');
	} finally { configureResourceRoute({ proxyUrl: null, fetcher: null }); }
});

test('lock remote tables resolve a single source and explicit names while keeping ambiguity and foreign URLs blocked', async () => {
	const center = { name: 'conancenter', url: 'https://center2.conan.io' };
	const foreign = { name: 'private', url: 'https://private.example' };
	for (const version of ['0.4', '0.5']) {
		for (const [remotes, remote, allowed] of [
			[[center], undefined, true], [[center, foreign], 'conancenter', true],
			[[center, foreign], { name: 'conancenter' }, true],
			[{ conancenter: center.url }, 'conancenter', true],
			[[center, foreign], undefined, false], [[foreign], undefined, false],
			[[{ ...center, url: foreign.url }], 'conancenter', false],
			[[center], 'missing', false], [[center, { ...center, url: foreign.url }], 'conancenter', false],
			[[center], { name: 'conancenter', url: foreign.url }, false],
		]) {
			const entry = { ref: 'expat/2.4.8', ...(remote ? { remote } : {}) };
			const lock = version === '0.5' ? { version, remotes, requires: [remote ? entry : entry.ref] }
				: { version, remotes, graph_lock: { nodes: { '0': { requires: ['1'] }, '1': entry } } };
			const dep = makeSourceDependency({ ...parseLock(JSON.stringify(lock))[0], manifestPath: '/project/conan.lock' });
			let calls = 0;
			await codec.checkRegistry(new Map([[dep.coordKey, dep]]), {
				resourceStore: createCacheStore(fs.mkdtempSync(path.join(root, 'remote-' + version + '-'))),
				fetcher: async () => { calls++; assert.equal(allowed, true); return new Response(source); },
			});
			assert.equal(calls, allowed ? 1 : 0, JSON.stringify(lock));
			assert.equal(repositoryQuery(dep)?.tag || null, allowed ? 'R_2_4_8' : null);
			if (!allowed) assert.equal(dep.packageMetadata.cpp.assessment.reason, 'conancenter-remote-provenance-unverified');
		}
	}
});

test('local collection surfaces every Conan coverage gap without a registry pass', async () => {
	const { deps, warnings } = await codec.collect(path.join(fixtures, 'text'), { offline: true });
	assert.equal(deps.size, 8);
	assert.equal(warnings.filter(w => w.type === 'dependency-coverage').length, 8);
	assert.ok(warnings.every(w => /inventoried but not matchable/.test(w.message)));
	assert.ok(warnings.some(w => w.reason === 'conancenter-evidence-not-loaded'));
	assert.equal(require('../lib/scan/reliability').publication(warnings.filter(w => w.reason === 'conancenter-evidence-not-loaded'), { inventoryCount: deps.size }).incomplete, false,
		'pending evidence notices must not override a subsequent successful assessment');
	assert.ok(warnings.filter(w => w.reason === 'conancenter-user-channel-provenance-unverified').every(w => !/Retry online/.test(w.message)));
	const messages = [];
	await require('../lib/cli-watch').runWatch([path.join(fixtures, 'text'), '--ecosystem', 'cpp', '--export', path.join(root, 'descriptor.json')],
		{ warn: message => messages.push(message), log() {} });
	assert.equal(messages.filter(message => /inventoried but not matchable/.test(message)).length, 8);
});

test('custom provenance warnings ask for source evidence rather than a network retry', () => {
	for (const reason of ['conancenter-user-channel-provenance-unverified', 'conancenter-remote-provenance-unverified']) {
		const dep = makeSourceDependency({ name: 'expat', version: '2.4.8', package: { manager: 'conan' }, reason, manifestPath: '/project/conan.lock' });
		assert.doesNotMatch(coverageWarning(dep).message, /Retry online/);
		assert.match(coverageWarning(dep).message, /upstream.*source|source.*upstream/);
	}
});
