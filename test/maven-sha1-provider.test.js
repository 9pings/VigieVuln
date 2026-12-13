require('./helpers/isolated-cache')('maven-sha1');
const { test, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const { getProvider, configureResourceRoute } = require('../lib/providers');
const { lookupSha1, parseSha1Response } = require('../lib/providers/maven/sha1');
const fixture = require('./fixtures/maven-central-sha1/junit-4.11.json');
const sha1 = '4e031bb61df09069aeb2bffb4019e7a5034a4ee0';
function memoryStore() {
	const entries = new Map();
	return { get: key => entries.get(key), readBody: entry => entry.body,
		put: (key, body, meta) => entries.set(key, { ...meta, body }) };
}
afterEach(() => configureResourceRoute({ proxyUrl: null, hosted: false, store: null, hostedStore: null, fetcher: null, health: null }));

test('Maven SHA-1 request and the captured public JUnit response', () => {
	assert.equal(getProvider('maven').build('sha1', { sha1 }).url,
		`https://search.maven.org/solrsearch/select?q=1:%22${sha1}%22&rows=20&wt=json`);
	assert.throws(() => getProvider('maven').build('sha1', { sha1: '../private' }));
	assert.deepEqual(parseSha1Response(fixture), { status: 'unique', numFound: 1,
		candidates: [{ groupId: 'junit', artifactId: 'junit', version: '4.11' }] });
});

test('relay schema accepts only a lowercase SHA-1 and no archive metadata', () => {
	const { validateResource } = require('../lib/cache/resource/validate');
	const request = params => ({ provider: 'maven', type: 'sha1', params });
	assert.deepEqual(validateResource(request({ sha1 })).params, { sha1 });
	for (const params of [{}, { sha1: sha1.toUpperCase() }, { sha1: 'a'.repeat(39) },
		{ sha1: 'g'.repeat(40) }, { sha1: '../private' }, { sha1, path: 'private.jar' }])
		assert.throws(() => validateResource(request(params)));
});

test('zero, ambiguous, truncated and malformed answers never establish a unique coordinate', () => {
	const body = (numFound, docs) => ({ responseHeader: { status: 0 }, response: { start: 0, numFound, docs } });
	assert.equal(parseSha1Response(body(0, [])).status, 'none');
	assert.equal(parseSha1Response(body(2, [fixture.response.docs[0], fixture.response.docs[0]])).status, 'ambiguous');
	assert.equal(parseSha1Response(body(21, Array(20).fill(fixture.response.docs[0]))).status, 'ambiguous');
	for (const value of [{}, body(1, []), body(0, [{}]), body(1, [{}]), { ...fixture, responseHeader: { status: 1 } }])
		assert.throws(() => parseSha1Response(value));
});

test('direct answers are cached by hash; offline hits and misses make no request', async () => {
	const resourceStore = memoryStore();
	let calls = 0;
	const fetcher = async () => { calls++; return Response.json(fixture); };
	assert.equal((await lookupSha1(sha1, { resourceStore, fetcher })).status, 'unique');
	assert.equal((await lookupSha1(sha1, { resourceStore, fetcher, offline: true })).status, 'unique');
	assert.equal((await lookupSha1('a'.repeat(40), { resourceStore, fetcher, offline: true })).status, 'failed');
	assert.equal(calls, 1);
});

test('HTTP, transport and malformed failures are distinct from no match', async () => {
	for (const fetcher of [async () => new Response('', { status: 503 }), async () => { throw Error('timeout'); }, async () => Response.json({})]) {
		const resourceStore = memoryStore();
		assert.equal((await lookupSha1(sha1, { resourceStore, fetcher })).status, 'failed');
		assert.equal((await lookupSha1(sha1, { resourceStore, offline: true })).status, 'failed');
	}
});

test('relay carries only the hash and hosted responses replay offline', async () => {
	const resourceStore = memoryStore();
	let calls = 0;
	configureResourceRoute({ proxyUrl: 'https://relay.example', hosted: true, hostedStore: memoryStore(),
		fetcher: async (url, init) => {
			calls++;
			assert.equal(url, 'https://relay.example/v1/resource');
			assert.deepEqual(JSON.parse(init.body), { provider: 'maven', type: 'sha1', params: { sha1 }, headers: {} });
			require('../lib/cache/resource/validate').validateResource(JSON.parse(init.body));
			return Response.json(fixture, { headers: { 'x-fad-proxy-fetched-at': new Date().toISOString() } });
		} });
	const relayed = await lookupSha1(sha1, { resourceStore });
	assert.equal(relayed.status, 'unique', JSON.stringify(relayed));
	configureResourceRoute({ proxyUrl: null, hosted: false, hostedStore: null, fetcher: async () => { throw Error('offline network'); } });
	assert.equal((await lookupSha1(sha1, { resourceStore, offline: true })).status, 'unique');
	assert.equal(calls, 1);
});

test('the persistent resource cache reopens for offline identity replay', async () => {
	const online = await lookupSha1(sha1, { fetcher: async () => Response.json(fixture) });
	assert.equal(online.status, 'unique');
	const offline = await lookupSha1(sha1, { offline: true, fetcher: async () => { throw Error('unexpected network'); } });
	assert.deepEqual(offline, online);
});

test('a stale identity survives refresh failure without presenting a successful refresh', async () => {
	const resourceStore = memoryStore();
	const { providerKey } = require('../lib/providers');
	resourceStore.put(providerKey('maven', 'sha1', { sha1 }), Buffer.from(JSON.stringify(fixture)),
		{ fetchedAt: 1, ttlMs: 1, contentType: 'application/json' });
	const result = await lookupSha1(sha1, { resourceStore, fetcher: async () => { throw Error('timeout'); } });
	assert.equal(result.status, 'unique');
	assert.equal(result.refreshFailed, true);
});
