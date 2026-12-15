'use strict';
const { test, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
const { build } = require('../lib/providers/conancenter');
const { recipe, parseRecipe, versionEvidence, sourceSelector } = require('../lib/providers/conancenter/recipe');
const { configureResourceRoute } = require('../lib/providers');
const { createCacheStore } = require('../lib/cache/resource/sqlite-store');
const root = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-conancenter-provider-'));
const fixture = name => fs.readFileSync(path.join(__dirname, 'fixtures/conancenter/recipes', name + '.yml'), 'utf8');
after(() => { require('../lib/cache/db').closeCacheDbs(); fs.rmSync(root, { recursive: true, force: true }); });

test('bounded source metadata establishes only recorded selectors and blocks patches and aliases', () => {
	const expected = {
		'conancenter-version-entry-missing': 'version-missing', 'conancenter-upstream-repository-unmapped': 'repository-unmapped',
		'conancenter-patched-source-applicability-unknown': 'patched', 'conancenter-upstream-version-alias-unverified': 'version-alias-unverified',
	};
	let identities = 0, matchable = 0;
	for (const row of require('./fixtures/conancenter/measure.json').rows.filter(r => r.outcome !== 'recipe-missing')) {
		const mapping = versionEvidence(parseRecipe(fixture(row.name)), row.version);
		assert.equal(mapping.reason ? expected[mapping.reason] : 'matchable', row.outcome, `${row.name}/${row.version}`);
		if (mapping.repository) identities++;
		if (!mapping.reason) matchable++;
	}
	assert.equal(identities, 8);
	assert.equal(matchable, 4);
	const proof = versionEvidence(parseRecipe(fixture('expat')), '2.4.8');
	assert.equal(proof.repository, 'https://github.com/libexpat/libexpat');
	assert.equal(proof.tag, 'R_2_4_8');
	assert.equal(proof.commit, null);
	assert.equal(proof.evidence.sha256, 'f79b8f904b749e3e0d20afeadecf8249c55b2e32d4ebb089ae378df479dcaf25');
});

test('invalid coordinates, YAML and conflicting source evidence never become matches', () => {
	for (const name of ['../openssl', 'x/y', 'x?url=y', 'https://example.org', 'a'.repeat(101)]) assert.throws(() => build('recipe', { name }));
	assert.throws(() => build('recipe', { name: 'expat', url: 'https://example.org' }));
	for (const text of ['<html>error</html>', 'sources: {}\nsources: {}', 'sources: &x {"1": *x}', 'sources: !!js/function x', ' '.repeat(262145)]) assert.throws(() => parseRecipe(text));
	for (const url of ['https://user:pass@github.com/a/b/archive/v1.0.tar.gz', 'https://github.com/a/b/../c/archive/v1.0.tar.gz',
		'https://github.com/a/b/archive/v1.0.tar.gz?token=x', 'file:///a/b', 'https://github.com.evil/a/b/archive/v1.0.tar.gz']) assert.equal(sourceSelector(url), null);
	const data = parseRecipe(fixture('expat'));
	data.sources['2.4.8'].url = [data.sources['2.4.8'].url, 'https://github.com/fork/libexpat/archive/R_2_4_8.tar.gz'];
	assert.equal(versionEvidence(data, '2.4.8').reason, 'conancenter-conflicting-source-selectors');
	delete data.sources['2.4.8'].sha256;
	assert.equal(versionEvidence(data, '2.4.8').reason, 'conancenter-source-checksum-missing');
	const sha = parseRecipe(fixture('expat'));
	sha.sources['2.4.8'].url = 'https://github.com/libexpat/libexpat/archive/' + 'a'.repeat(40) + '.tar.gz';
	assert.equal(versionEvidence(sha, '2.4.8').reason, 'conancenter-upstream-version-alias-unverified');
	assert.equal(versionEvidence(sha, '2.4.8').commit, null);
});

test('recipe transport caches one text per package, replays offline and preserves failures', async () => {
	const resourceStore = createCacheStore(path.join(root, 'cache'));
	let calls = 0;
	configureResourceRoute({ proxyUrl: null, hosted: false, store: null, health: null, fetcher: null });
	const opts = { resourceStore, fetcher: async url => {
		calls++;
		assert.equal(url, build('recipe', { name: 'expat' }).url);
		return new Response(fixture('expat'));
	} };
	const first = await recipe('expat', opts);
	assert.equal(first.reason, null);
	assert.equal(first.evidence.recipeRevisionVerified, false);
	const replay = await recipe('expat', { ...opts, offline: true, fetcher: () => { throw Error('offline network'); } });
	assert.deepEqual(replay.data, first.data);
	assert.ok(Math.abs(replay.evidence.fetchedAt - first.evidence.fetchedAt) < 1000);
	assert.equal(calls, 1);
	await assert.rejects(recipe('zlib', { ...opts, offline: true }), /no cached/);
	const stale = await recipe('expat', { ...opts, forceUpdate: true, fetcher: async () => new Response('', { status: 503 }) });
	assert.equal(stale.reason, 'conancenter-evidence-stale');
	assert.equal(stale.evidence.metadataSha256, first.evidence.metadataSha256);
	const key = require('../lib/providers').providerKey('conancenter', 'recipe', { name: 'expat' });
	resourceStore.touch(key, resourceStore.get(key), { fetchedAt: Date.now() - 86400000, ttlMs: 14400000 });
	const dated = await recipe('expat', { ...opts, offline: true });
	assert.equal(dated.reason, null);
	assert.equal(dated.evidence.stale, true);
	assert.equal(calls, 1);
	assert.equal((await recipe('openssl', { resourceStore, fetcher: async () => new Response('', { status: 404 }) })).reason, 'conancenter-recipe-missing');
	assert.equal((await recipe('zlib', { resourceStore, fetcher: async () => new Response('', { status: 503 }) })).reason, 'conancenter-provider-unavailable');
});

test('a recipe ConanCenter does not have is replayed offline as such, until a later recipe replaces the answer', async () => {
	// Online, a 404 states that ConanCenter has no recipe under that name: the product lane assesses the
	// package and the report is complete. Without that answer saved, the offline replay had no evidence.
	const resourceStore = createCacheStore(path.join(root, 'not-found'));
	configureResourceRoute({ proxyUrl: null, hosted: false, store: null, health: null, fetcher: null });
	const online = await recipe('openssl', { resourceStore, fetcher: async () => new Response('', { status: 404 }) });
	assert.deepEqual(online, { reason: 'conancenter-recipe-missing', status: 404 });
	const offline = await recipe('openssl', { resourceStore, offline: true, fetcher: () => assert.fail('offline network') });
	assert.deepEqual(offline, online);
	// A transient failure is not an answer: nothing is saved for it.
	assert.equal((await recipe('zlib', { resourceStore, fetcher: async () => new Response('', { status: 503 }) })).reason, 'conancenter-provider-unavailable');
	await assert.rejects(recipe('zlib', { resourceStore, offline: true }), /no cached/);
	// The recipe published later is the answer from then on, online and offline.
	await new Promise(resolve => setTimeout(resolve, 5));
	const published = await recipe('openssl', { resourceStore, forceUpdate: true, fetcher: async () => new Response(fixture('expat')) });
	assert.equal(published.reason, null);
	const replay = await recipe('openssl', { resourceStore, offline: true });
	assert.equal(replay.reason, null);
	assert.equal(replay.evidence.metadataSha256, published.evidence.metadataSha256);
});

test('typed relay transport retains dated evidence for a subsequent offline process', async () => {
	const resourceStore = createCacheStore(path.join(root, 'portable'));
	const hostedStore = createCacheStore(path.join(root, 'hosted'));
	let calls = 0;
	const fetchedAt = Date.now() - 60000;
	configureResourceRoute({ proxyUrl: 'https://relay.example', hosted: true, hostedStore, health: null,
		fetcher: async (url, init) => {
			calls++;
			assert.equal(url, 'https://relay.example/v1/resource');
			const request = JSON.parse(init.body);
			assert.equal(request.provider, 'conancenter');
			assert.equal(request.type, 'recipe');
			assert.deepEqual(request.params, { name: 'expat' });
			return new Response(fixture('expat'), { headers: { 'x-fad-proxy-fetched-at': new Date(fetchedAt).toISOString() } });
		} });
	try {
		const online = await recipe('expat', { resourceStore });
		assert.equal(online.evidence.fetchedAt, fetchedAt);
		configureResourceRoute({ proxyUrl: null, hosted: false, hostedStore: null, fetcher: () => assert.fail('offline relay access') });
		const offline = await recipe('expat', { resourceStore, offline: true });
		assert.equal(offline.evidence.metadataSha256, online.evidence.metadataSha256);
		assert.equal(offline.evidence.fetchedAt, fetchedAt);
		assert.equal(calls, 1);
	} finally { configureResourceRoute({ proxyUrl: null, hosted: false, hostedStore: null, store: null, fetcher: null }); }
});

test('undated relay answers and malformed YAML cannot become trusted cache hits', async () => {
	const resourceStore = createCacheStore(path.join(root, 'untrusted'));
	let calls = 0;
	configureResourceRoute({ proxyUrl: 'https://relay.example', hosted: false, store: null, health: null,
		fetcher: async () => { calls++; return new Response(fixture('expat')); } });
	try {
		assert.equal((await recipe('expat', { resourceStore })).reason, 'conancenter-relay-observation-date-missing');
		await assert.rejects(recipe('expat', { resourceStore, offline: true }), /no cached/);
		assert.equal((await recipe('expat', { resourceStore })).reason, 'conancenter-relay-observation-date-missing');
		assert.equal(calls, 2);
		configureResourceRoute({ proxyUrl: null, fetcher: async () => new Response('<html>unavailable</html>') });
		await assert.rejects(recipe('expat', { resourceStore }), /invalid ConanCenter/);
		await assert.rejects(recipe('expat', { resourceStore, offline: true }), /no cached/);
	} finally { configureResourceRoute({ proxyUrl: null, hosted: false, store: null, health: null, fetcher: null }); }
});
