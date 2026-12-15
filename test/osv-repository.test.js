'use strict';
const { test, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs'), path = require('node:path'), os = require('node:os');
const root = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-cpp-osv-'));
require('../lib/cache/directory').setActiveCacheDir(root);
const { configureResourceRoute, getProvider } = require('../lib/providers');
const { openAdvisoryStore } = require('../lib/advisories/store');
const { makeSourceDependency } = require('../lib/codecs/cpp/identity');
const { queryOsvForDeps } = require('../lib/providers/osv/query');
const { queryTuple } = require('../lib/providers/osv/repository-query');
const { validateResource } = require('../lib/cache/resource/validate');
after(() => { require('../lib/cache/db').closeCacheDbs(); fs.rmSync(root, { recursive: true, force: true }); });
const repository = 'https://github.com/madler/zlib';
const commit = 'cacf7f1d4e3d44d871b605da3b647f07d718623f';
const tagObject = '7085a61bce3ed39d5e56ca4d01d80f4338c8a4a6';
const advisory = { id: 'CVE-2022-37434', modified: '2026-01-01T00:00:00Z', aliases: ['GHSA-fixture'], affected: [
	{ ranges: [{ type: 'GIT', repo: repository, events: [{ introduced: '0' }, { fixed: 'f'.repeat(40) }] }], versions: ['v1.2.11'] },
	{ ranges: [{ type: 'GIT', repo: 'https://github.com/nodejs/node', events: [{ introduced: '0' }] }], versions: ['v18.0.0'] },
] };
function setup(t, overrides = {}) {
	const cacheDir = fs.mkdtempSync(path.join(root, 'case-'));
	configureResourceRoute({ proxyUrl: null, hosted: false, token: null, store: null, hostedStore: null, health: null, fetcher: null });
	const store = openAdvisoryStore({ cacheDir });
	t.after(() => { store.close(); configureResourceRoute({ proxyUrl: null }); });
	const dep = makeSourceDependency({ name: 'zlib', format: 'meson-wrap', manifestPath: '/project/subprojects/zlib.wrap', repository, tag: 'v1.2.11', ...overrides });
	const warnings = [], consulted = [];
	const opts = { store, cacheDir, onWarning: w => warnings.push(w), onConsulted: d => consulted.push(d) };
	return { dep, store, warnings, consulted, opts, run: extra => queryOsvForDeps(new Map([[dep.coordKey, dep]]), { ...opts, ...extra }) };
}
const fetcher = async url => Response.json(url.endsWith('/query') ? { vulns: [{ id: advisory.id }] } : advisory);

test('typed provider requests and resource validation keep package queries unchanged', () => {
	const provider = getProvider('osv');
	assert.deepEqual(JSON.parse(provider.build('repository-commit', { repository, commit }).init.body), { commit });
	assert.deepEqual(JSON.parse(provider.build('repository-tag', { repository, tag: 'v1.2.11' }).init.body), { package: { ecosystem: 'GIT', name: repository }, version: 'v1.2.11' });
	assert.deepEqual(JSON.parse(provider.build('package-version', { ecosystem: 'npm', name: 'foo', version: '1' }).init.body), { queries: [{ package: { ecosystem: 'npm', name: 'foo' }, version: '1' }] });
	assert.notEqual(provider.key('repository-tag', { repository, tag: commit }), provider.key('repository-commit', { repository, commit }));
	assert.notEqual(provider.key('repository-tag', { repository, tag: 'V1' }), provider.key('repository-tag', { repository, tag: 'v1' }));
	for (const params of [{ repository, commit, tag: 'v1' }, { repository: '../local', commit }, { repository, commit: 'a123' }, { repository, commit, page_token: '\n' }]) {
		assert.throws(() => provider.build('repository-commit', params));
		assert.throws(() => validateResource({ provider: 'osv', type: 'repository-commit', params }));
	}
	assert.equal(validateResource({ provider: 'osv', type: 'repository-tag', params: { repository: repository + '.git', tag: 'v1' } }).params.repository, repository);
});

test('repository matches replay offline, scope entries, preserve provenance and never order Git fixes', async t => {
	const s = setup(t);
	const live = await s.run({ fetcher });
	const offline = await s.run({ offline: true, fetcher: () => assert.fail('offline network') });
	assert.equal(live.length, 1); assert.equal(offline.length, 1);
	assert.equal(live[0].dep.provenance, 'declared');
	assert.equal(live[0].cve.fixVersion, null);
	assert.equal(live[0].cve.applicabilityEvidence[0].evidence.affected.length, 1);
	assert.equal(offline[0].cve.applicabilityEvidence[0].evidence.repository, repository);
	assert.equal(s.consulted.length, 2);
	assert.deepEqual(s.warnings, []);
});

test('tag-object SHA is not silently peeled or treated as the tagged commit', async t => {
	const s = setup(t, { tag: null, commit });
	assert.equal((await s.run({ fetcher: async (url, init) => {
		if (url.endsWith('/query')) { assert.equal(JSON.parse(init.body).commit, commit); return Response.json({ vulns: [{ id: advisory.id }] }); }
		return Response.json(advisory);
	} })).length, 1);
	const other = makeSourceDependency({ name: 'zlib', format: 'meson-wrap', manifestPath: '/p/w.wrap', repository, commit: tagObject });
	assert.equal((await queryOsvForDeps(new Map([[other.coordKey, other]]), { ...s.opts, offline: true, fetcher: () => assert.fail('network') })).length, 0);
	assert.equal(other.packageMetadata.cpp.assessment.status, 'unknown');
	assert.equal(s.store.getQuery(queryTuple('repository-commit', { repository, commit: tagObject })), null);
});

test('forks, unknown identities and unrelated entries cannot produce findings', async t => {
	for (const overrides of [{ repository: 'https://github.com/fork/zlib' }, { repository: null }, { modifications: { patch: 'overlay' } }]) {
		const s = setup(t, overrides);
		assert.equal((await s.run({ fetcher })).length, 0);
		assert.ok(s.warnings.length);
	}
});

test('empty query remains unknown, failed pages/details cannot replace complete evidence', async t => {
	const empty = setup(t);
	assert.equal((await empty.run({ fetcher: async () => Response.json({}) })).length, 0);
	assert.equal(empty.dep.packageMetadata.cpp.assessment.status, 'unknown');
	assert.equal(empty.dep.packageMetadata.cpp.assessment.consultationComplete, true);
	for (const failure of ['page', 'detail', 'invalid', 'token']) {
		const s = setup(t); await s.run({ fetcher });
		const tuple = queryTuple('repository-tag', { repository, tag: 'v1.2.11' });
		const before = s.store.getQuery(tuple);
		await s.run({ forceUpdate: true, fetcher: async url => {
			if (failure === 'page' || failure === 'detail' && !url.endsWith('/query')) return new Response('', { status: 503 });
			if (failure === 'invalid') return Response.json({ vulns: null });
			return Response.json({ vulns: [{ id: advisory.id }], ...(failure === 'token' ? { next_page_token: 'same' } : {}) });
		} });
		assert.equal(s.store.getQuery(tuple).fetchedAt, before.fetchedAt);
		assert.equal(s.dep.packageMetadata.cpp.assessment.consultationComplete, false);
		assert.ok(s.warnings.some(w => w.type === 'source-unavailable'));
	}
});

test('newer revisions require fresh query proof; withdrawals suppress replayed findings', async t => {
	const s = setup(t); await s.run({ fetcher });
	s.store.commit({ records: [{ source: 'osv', document: { ...advisory, modified: '2026-02-01T00:00:00Z' }, fetchedAt: Date.now() }] });
	assert.equal((await s.run({ offline: true })).length, 0);
	assert.ok(s.warnings.some(w => /changed after/.test(w.message)));
	s.store.commit({ records: [{ source: 'osv', document: { ...advisory, modified: '2026-03-01T00:00:00Z', withdrawn: '2026-03-01T00:00:00Z' }, fetchedAt: Date.now() }] });
	assert.equal((await s.run({ offline: true })).length, 0);
});

test('relay route validates typed requests and retains source timestamps for offline use', async t => {
	const s = setup(t); const requests = [], stamp = new Date(Date.now() - 60000).toISOString();
	configureResourceRoute({ proxyUrl: 'https://relay.example' });
	assert.equal((await s.run({ fetcher: async (url, init) => {
		assert.equal(url, 'https://relay.example/v1/resource');
		const req = validateResource(JSON.parse(init.body)); requests.push(req);
		return Response.json(req.type === 'repository-tag' ? { vulns: [{ id: advisory.id }] } : advisory,
			{ headers: { 'x-fad-proxy': 'hit', 'x-fad-proxy-fetched-at': stamp } });
	} })).length, 1);
	assert.deepEqual(requests.map(r => r.type), ['repository-tag', 'vuln']);
	assert.equal(s.dep.packageMetadata.cpp.assessment.fetchedAt, Date.parse(stamp));
	assert.equal((await s.run({ offline: true, fetcher: () => assert.fail('offline relay') })).length, 1);
});

test('saved zlib/OpenSSL/curl record projections stay repository scoped through fake API and offline replay', async t => {
	const cases = [
		['https://github.com/madler/zlib', 'v1.2.11', ['osv-CVE-2022-37434']],
		['https://github.com/openssl/openssl', 'openssl-3.0.6', ['osv-CVE-2022-3602']],
		['https://github.com/curl/curl', 'curl-8_3_0', ['osv-CVE-2023-38545', 'curl-official-osv']],
	];
	for (const [repo, tag, names] of cases) {
		const s = setup(t, { repository: repo, tag });
		const records = names.map(name => require(`./fixtures/cpp/advisories/${name}.json`));
		const fake = async url => Response.json(url.endsWith('/query') ? { vulns: records.map(v => ({ id: v.id })) } : records.find(v => url.split('/').pop() === v.id));
		const live = await s.run({ fetcher: fake }), offline = await s.run({ offline: true, fetcher: () => assert.fail('network') });
		assert.equal(live.length, names.length); assert.equal(offline.length, names.length);
		for (const m of offline) for (const a of m.cve.applicabilityEvidence[0].evidence.affected) for (const r of a.ranges) assert.equal(r.repo.replace(/\.git$/, ''), repo);
		const merged = require('../lib/findings/merge').mergeBySource([], offline);
		assert.equal(merged.length, 1);
		assert.equal(merged[0].cve.applicabilityEvidence.length, names.length);
		assert.equal(merged[0].cve.fixVersion, null);
	}
});

test('successful pagination commits one complete query and typed resource requests share cache entries', async t => {
	const s = setup(t), requests = [];
	assert.equal((await s.run({ fetcher: async (url, init) => {
		if (!url.endsWith('/query')) return Response.json(advisory);
		const q = JSON.parse(init.body); requests.push(q);
		return Response.json(q.page_token ? { vulns: [{ id: advisory.id }] } : { next_page_token: 'second' });
	} })).length, 1);
	assert.deepEqual(requests.map(q => q.page_token), [undefined, 'second']);
	const { createCacheStore } = require('../lib/cache/resource/fs-store');
	const resourceStore = createCacheStore(path.join(s.opts.cacheDir, 'resources'));
	configureResourceRoute({ store: resourceStore });
	t.after(() => configureResourceRoute({ store: null }));
	let calls = 0;
	const options = { fetcher: async () => { calls++; return Response.json({}); } };
	const { getResource } = require('../lib/providers');
	await getResource('osv', 'repository-tag', { repository, tag: 'v1.2.11' }, options);
	await getResource('osv', 'repository-tag', { repository: repository + '.git', tag: 'v1.2.11' }, { offline: true, fetcher: () => assert.fail('offline HTTP cache') });
	assert.equal(calls, 1);
});

test('stale or undated relay proof and max-age policy never count as a fresh assessment', async t => {
	const s = setup(t);
	configureResourceRoute({ proxyUrl: 'https://relay.example' });
	await s.run({ fetcher: async (url, init) => Response.json(JSON.parse(init.body).type === 'repository-tag' ? { vulns: [{ id: advisory.id }] } : advisory) });
	assert.equal(s.consulted.length, 0);
	assert.ok(s.warnings.some(w => w.type === 'source-stale'));
	const fresh = setup(t); await fresh.run({ fetcher });
	fresh.consulted.length = 0;
	// The saved answer must be older than the 1 ms limit: a fast machine reruns within the same millisecond.
	await new Promise(resolve => setTimeout(resolve, 5));
	await fresh.run({ offline: true, maxAdvisoryAgeMs: 1 });
	assert.equal(fresh.consulted.length, 0);
});
