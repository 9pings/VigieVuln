'use strict';
// Two answers of the proxy that are not plain fresh records: a stale answer (its refresh failed,
// it serves what it saved, dated) and a remembered absence (HTTP 410 with the source_not_found
// code: the source answered that it holds no such entry). The first is dated stale evidence,
// never current data; the second is an answer, never a failed lookup.
const root = require('./helpers/isolated-cache')('proxy-stale-absence');
const {test, afterEach} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const providers = require('../lib/providers');
const policy = require('../lib/cache/policy');
const {createProxyThrottle} = require('../lib/providers/proxy-throttle');
const {createSourceHealth, setActiveLedger} = require('../lib/scan/source-health');
const {createSourceCircuits} = require('../lib/providers/source-circuit');

const DAY = 86400000;
let serial = 0;
const cacheDir = () => fs.mkdtempSync(path.join(root, `c${++serial}-`));
function route({fetcher, hosted = false}) {
	const health = createSourceHealth();
	setActiveLedger(health);
	const store = require('../lib/cache/resource/sqlite-store').createCacheStore(path.join(root, `resources-${++serial}`));
	providers.configureResourceRoute({proxyUrl: 'https://proxy.example', hosted, token: 'k', resetRateLimit: true, health, fetcher,
		store: hosted ? null : store, hostedStore: hosted ? store : null,
		proxyThrottle: createProxyThrottle({intervalMs: 0, sleep: async () => {}, warn: () => {}, subscribeSkip: () => null}),
		circuits: createSourceCircuits({notify: () => {}}), notify: () => {}, directFallback: false});
	return health;
}
afterEach(() => {
	providers.configureResourceRoute({proxyUrl: null, hosted: false, token: null, store: null, hostedStore: null, health: null, fetcher: null, proxyThrottle: null, circuits: null, notify: null, directFallback: false, resumeWatch: null, resetRateLimit: true});
	policy.setRefreshPolicy({});
	setActiveLedger(null);
});

function epssFetcher(headers) {
	const f = async (url, init) => {
		const q = JSON.parse(init.body);
		f.calls++;
		return Response.json({total: q.params.ids.length, data: q.params.ids.map(cve => ({cve, epss: '0.5', percentile: '0.9'}))}, {headers});
	};
	f.calls = 0;
	return f;
}

test('EPSS: a stale answer of the proxy is dated stale evidence, and the EPSS lane says so', async () => {
	const at = new Date(Date.now() - 3 * DAY).toISOString();
	const fetcher = epssFetcher({'x-fad-proxy': 'stale', 'x-fad-proxy-fetched-at': at, 'x-fad-proxy-reason': 'refresh-failed'});
	route({fetcher});
	const dir = cacheDir();
	const matches = [{source: 'osv', cve: {id: 'CVE-2024-60001', severity: 'HIGH'}}];
	const {coverage, warnings} = await require('../lib/artifacts/enrichment').enrichArtifactFindings(matches, {enrich: ['epss'], fetcher, cacheDir: dir});
	const epss = coverage.find(c => c.collector === 'epss');
	assert.equal(fetcher.calls, 1);
	assert.notEqual(epss.execution, 'completed', 'a stale proxy answer was taken as a current EPSS observation');
	assert.match(epss.reason, /stale/i);
	assert.ok(warnings.some(w => w.source === 'epss' && /stale/i.test(w.message)));
	assert.equal(matches[0].cve.epssPercentile, 0.9, 'the dated score is still shown');
});

test('EPSS: a proxy answer without a collection date is not saved as fresh', async () => {
	const fetcher = epssFetcher({'x-fad-proxy': 'stale'});
	route({fetcher});
	const dir = cacheDir();
	const {enrichEpss} = require('../lib/providers/epss/enrich');
	await enrichEpss([{cve: {id: 'CVE-2024-60002'}}], {fetcher, cacheDir: dir});
	await enrichEpss([{cve: {id: 'CVE-2024-60002'}}], {fetcher, cacheDir: dir});
	assert.equal(fetcher.calls, 2, 'an undated stale answer was reused from the cache as a current one');
});

test('EPSS: a fresh proxy answer is still complete', async () => {
	const fetcher = epssFetcher({'x-fad-proxy': 'hit', 'x-fad-proxy-fetched-at': new Date().toISOString()});
	route({fetcher});
	const {coverage} = await require('../lib/artifacts/enrichment').enrichArtifactFindings([{source: 'osv', cve: {id: 'CVE-2024-60003'}}], {enrich: ['epss'], fetcher, cacheDir: cacheDir()});
	assert.equal(coverage.find(c => c.collector === 'epss').execution, 'completed');
});

test('NVD: an absence the proxy remembers (HTTP 410, source_not_found) is an answer, not a failed lookup', async () => {
	const fetcher = async (url, init) => {
		const q = JSON.parse(init.body);
		if (q.provider === 'nvd' && q.type === 'cve')
			return Response.json({code: 'source_not_found', error: 'not found upstream'}, {status: 410, headers: {'x-fad-proxy': 'negative'}});
		return new Response('', {status: 404});
	};
	route({fetcher, hosted: true});
	const nvd = require('../lib/providers/nvd/enrich');
	const absent = [], failures = [], evidence = [];
	const id = 'CVE-2024-60004';
	const result = await nvd.fetchOne(id, {fetcher, cacheDir: cacheDir(), onAbsent: x => absent.push(x), onFailure: (x, r) => failures.push(r), onRecordEvidence: (x, e) => evidence.push(e)});
	assert.equal(result, null);
	assert.deepEqual(failures, [], 'a remembered absence was reported as a failed NVD lookup');
	assert.deepEqual(absent, [id]);
	assert.equal(evidence.at(-1).status, 'no-match');
});

test('ConanCenter: an absence the proxy remembers (HTTP 410, source_not_found) is a missing recipe, not an unavailable provider', async () => {
	const fetcher = async () => Response.json({code: 'source_not_found'}, {status: 410, headers: {'x-fad-proxy': 'negative'}});
	route({fetcher, hosted: true});
	const {recipe} = require('../lib/providers/conancenter/recipe');
	const result = await recipe('no-such-recipe', {fetcher, cacheDir: cacheDir()});
	assert.equal(result.reason, 'conancenter-recipe-missing');
});

// V9 (1.6.0 review): the lanes that read a 404 as "no such entry" read the proxy's remembered absence the
// same way, without each lane knowing the proxy's code.
test('a remembered absence reaches every lane as the 404 a direct lookup gives: OSV record, EUVD, Packagist', async () => {
	const absent = async () => Response.json({code: 'source_not_found', error: 'not found upstream'}, {status: 410, headers: {'x-fad-proxy': 'negative'}});
	const health = route({fetcher: absent, hosted: true});
	for (const [provider, type, params] of [['osv', 'vuln', {id: 'GHSA-xxxx-xxxx-xxxx'}], ['euvd', 'vulnerability', {id: 'EUVD-2024-60010'}], ['packagist', 'package', {name: 'a/b'}]]) {
		const response = await providers.getResource(provider, type, params);
		assert.equal(response.status, 404, `${provider} ${type}`);
		assert.equal(response.vigievulnFailure.class, 'source-not-found');
	}
	assert.deepEqual(health.degraded(), [], 'no outage recorded');
	// A bulk download the proxy no longer relays (410 bulk_unavailable) stays what it is.
	route({fetcher: async () => Response.json({code: 'bulk_unavailable'}, {status: 410}), hosted: true});
	assert.equal((await providers.getResource('kev', 'catalog', {})).status, 410);
});
