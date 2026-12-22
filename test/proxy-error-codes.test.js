'use strict';
// The hosted proxy names every refusal and error with a machine-readable `code`
// (docs/SPEC-vigievuln-server.md §7.1 of the server). What the CLI makes of each one: the cause
// and remedy it prints, whether it waits (Retry-After), whether the source's circuit opens and
// whether the source is reported as failing. Fake proxy answers and clocks only, no network.
const root = require('./helpers/isolated-cache')('proxy-error-codes');
const {test, afterEach} = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const providers = require('../lib/providers');
const {createProxyThrottle} = require('../lib/providers/proxy-throttle');
const {createSourceHealth, setActiveLedger} = require('../lib/scan/source-health');
const {createSourceCircuits} = require('../lib/providers/source-circuit');
const fc = require('../lib/providers/failure-cause');

const HOSTED = 'https://api.vigievuln.fr';
let serial = 0;
const cve = () => `CVE-2097-${String(100000 + ++serial)}`;
const fresh = () => ({'x-fad-proxy-fetched-at': new Date().toISOString()});
function fakeClock() {
	const clock = {time: 0, waits: [], warnings: []};
	clock.throttle = () => createProxyThrottle({intervalMs: 0, now: () => clock.time, sleep: async ms => { clock.waits.push(ms); clock.time += ms; }, warn: m => clock.warnings.push(m), subscribeSkip: () => null});
	return clock;
}
function hosted({fetcher, ...rest}) {
	const clock = fakeClock(), notices = [], health = createSourceHealth();
	const circuits = createSourceCircuits({notify: m => notices.push(m)});
	setActiveLedger(health);
	const hostedStore = require('../lib/cache/resource/sqlite-store').createCacheStore(path.join(root, 'hosted-resources', 'b'.repeat(64)));
	providers.configureResourceRoute({proxyUrl: HOSTED, hosted: true, token: 'test-key', resetRateLimit: true, health, fetcher, store: null, hostedStore,
		proxyThrottle: clock.throttle(), circuits, notify: m => notices.push(m), directFallback: false, ...rest});
	return {health, clock, notices, circuits};
}
function resourceFetcher(handler) {
	const calls = [];
	const f = async (url, init) => { const q = JSON.parse(init.body); calls.push(q); return handler(q); };
	f.count = predicate => calls.filter(predicate).length;
	return f;
}
const coded = (status, code, headers = {}, error = 'server text') => Response.json({error, code}, {status, headers});
const epss = () => Response.json({data: []}, {headers: fresh()});
afterEach(() => {
	providers.configureResourceRoute({proxyUrl: null, hosted: false, token: null, store: null, hostedStore: null, health: null, fetcher: null, proxyThrottle: null, circuits: null, notify: null, directFallback: false, resumeWatch: null, resetRateLimit: true});
	setActiveLedger(null);
});

test('each code of the service gives its own cause and remedy, in one line', async () => {
	const r = (status, headers = {}) => new Response('', {status, headers});
	const cases = [
		// [status, tag, code, class, cause, remedy, flags]
		[401, null, 'unauthorized', 'proxy-key', /invalid, expired or revoked/, /--set-proxy-cache-token/],
		[403, null, 'terms_required', 'proxy-terms', /current terms/, /vigievuln login/],
		[403, null, 'key_scope', 'proxy-key-scope', /other than the proxy API/, /only as the proxy key/],
		[403, null, 'session_scope', 'proxy-key-scope', /session token/, /create a proxy key/],
		[403, null, 'verified_key_required', 'proxy-key-scope', /verified account/, /verify your account/],
		[401, null, 'verified_key_required', 'proxy-key-scope', /verified account/, /verify your account/],
		[403, null, 'account_required', 'proxy-key-scope', /tied to no account/, /vigievuln login/],
		[401, null, 'session_required', 'proxy-key', /account session is required/, /vigievuln login/],
		[429, null, 'rate_limited', 'proxy-quota', /quota of this proxy key.*30s/, /several scans/],
		[503, 'denied', 'upstream_quota', 'proxy-upstream-quota', /hourly allowance.*renewed in 30s.*still come/, /wait 30s and run again.*--set-nvd-key/, {noCircuit: true}],
		[503, 'denied', 'budget_exhausted', 'proxy-source-budget', /budget towards NVD \(NIST\) is exhausted.*not your key/, /--no-nvd/],
		[503, 'denied', 'source_rate_limited', 'proxy-source-pacing', /NVD \(NIST\) rate-limited the proxy moments ago.*30s/, /retry later/, {noCircuit: true}],
		[429, null, 'capacity_reached', 'proxy-capacity', /capacity of concurrent requests \(HTTP 429, retry after 30s\)/, /retry later/, {pacing: true}],
		[502, 'error', 'capacity_reached', 'proxy-capacity', /capacity of concurrent requests \(HTTP 502/, /retry later/, {pacing: true}],
		[503, null, 'overloaded', 'proxy-overloaded', /overloaded \(HTTP 503, retry after 30s\)/, /retry later/, {pacing: true}],
		[410, null, 'bulk_unavailable', 'proxy-bulk-unavailable', /no longer relays this bulk download/, /update VigieVuln.*npm install -g vigievuln@latest.*targeted lookups/],
		[503, 'mirror', 'mirror_not_ready', 'proxy-mirror-not-ready', /own copy of NVD \(NIST\) is not ready yet.*30s/, /retry later/],
		[502, 'error', 'source_unavailable', 'source-outage', /NVD \(NIST\) gave the proxy no usable answer \(HTTP 502\); the proxy asks it again in 30s/, /retry later.*--no-nvd/],
		[426, null, 'CLI_UPGRADE_REQUIRED', 'proxy-upgrade', /older than the proxy accepts/, /npm install -g vigievuln@latest/],
	];
	for (const [status, tag, code, cls, cause, remedy, flags = {}] of cases) {
		const response = r(status, {'retry-after': '30', ...(tag ? {'x-fad-proxy': tag} : {})});
		const f = fc.classifyFailure({response, viaProxy: true, body: {code, error: 'whatever the server wrote'}, sourceId: 'nvd'});
		assert.equal(f.class, cls, code);
		assert.match(f.cause, cause, code);
		assert.match(f.remedy, remedy, code);
		for (const [k, v] of Object.entries(flags)) assert.equal(f[k], v, `${code}.${k}`);
		assert.doesNotMatch(fc.describe('nvd', f), /\n|whatever the server wrote/, 'the server text is never rendered');
	}
	// Absences the proxy answered: not failures.
	const absent = fc.classifyFailure({response: r(410, {'x-fad-proxy': 'negative'}), viaProxy: true, body: {code: 'source_not_found'}, sourceId: 'npm'});
	assert.equal(absent.answered, true); assert.match(absent.cause, /npm registry has no such entry \(HTTP 410/);
	assert.equal(fc.classifyFailure({response: r(404, {'x-fad-proxy': 'negative'}), viaProxy: true, sourceId: 'npm'}).answered, true, 'by its tag, without a body');
	assert.equal(fc.classifyFailure({response: r(503, {'x-fad-proxy': 'mirror'}), viaProxy: true, body: {code: 'not_in_mirror'}, sourceId: 'nvd'}).answered, true);
	// An internal error names the reference the service logged.
	assert.match(fc.classifyFailure({response: r(500), viaProxy: true, body: {code: 'internal_error', rid: 'a1b2c3'}}).cause, /HTTP 500, reference a1b2c3/);
	// 426 stays recognised by its status alone.
	assert.equal(fc.classifyFailure({response: r(426), viaProxy: true}).class, 'proxy-upgrade');
	// A body tagged `pass` is the source's: its code is never taken for the service's.
	assert.equal(fc.classifyFailure({response: r(429, {'x-fad-proxy': 'pass'}), viaProxy: true, body: {code: 'upstream_quota'}, sourceId: 'osv'}).class, 'source-rate-limit');
});

test('the code is matched first; the texts of a server that predates codes stay recognised', () => {
	const r = new Response('', {status: 403});
	const old = [
		['current terms acceptance required', 'proxy-terms'],
		['this key is limited to the proxy API', 'proxy-key-scope'],
		['this account session is limited to project monitoring', 'proxy-key-scope'],
		['a verified account proxy key is required', 'proxy-key-scope'],
		['sign in to download bundles', 'proxy-key'],
	];
	for (const [error, cls] of old) assert.equal(fc.classifyFailure({response: r, viaProxy: true, body: {error}}).class, cls, error);
	const both = fc.classifyFailure({response: r, viaProxy: true, body: {code: 'session_scope', error: 'current terms acceptance required'}});
	assert.match(both.cause, /session token/, 'the code wins over the text');
	assert.equal(fc.classifyFailure({response: r, viaProxy: true, body: {code: 'some_new_code'}}).class, 'proxy-refused', 'an unknown code is a generic refusal');
});

test('error bodies are read for 410, 429, 502 and 503 too, tagged denied, error, negative or mirror, never pass', async () => {
	const json = (status, tag) => Response.json({error: 'x', code: 'overloaded', rid: 'r-1'}, {status, headers: tag ? {'x-fad-proxy': tag} : {}});
	for (const [status, tag] of [[401], [403], [426], [410], [429], [500], [502], [503], [503, 'denied'], [502, 'error'], [410, 'negative'], [503, 'mirror']])
		assert.equal(fc.hasServiceBody(json(status, tag)), true, `${status} ${tag || 'untagged'}`);
	for (const [status, tag] of [[429, 'pass'], [503, 'pass'], [403, 'denied'], [404], [200]])
		assert.equal(fc.hasServiceBody(json(status, tag)), false, `${status} ${tag || 'untagged'}`);
	const response = json(503, 'denied');
	assert.deepEqual(await fc.proxyErrorBody(response), {code: 'overloaded', error: 'x', rid: 'r-1'});
	assert.equal(await fc.proxyErrorBody(response), await fc.proxyErrorBody(response), 'read once per answer');
	assert.equal((await response.json()).code, 'overloaded', 'the body is left whole for the caller');
	assert.deepEqual(await fc.proxyErrorBody(Response.json({code: 'CLI_UPGRADE_REQUIRED'}, {status: 426})), {code: 'CLI_UPGRADE_REQUIRED'});
	assert.deepEqual(await fc.proxyErrorBody(Response.json({code: 'Bad Code!'}, {status: 503})), {}, 'a code of another shape is ignored');
});

test('upstream_quota: the key\'s hourly allowance holds back no other lookup and never opens the source\'s circuit', async () => {
	const fetcher = resourceFetcher(q => q.provider === 'nvd'
		? coded(503, 'upstream_quota', {'x-fad-proxy': 'denied', 'retry-after': '1800'}, 'upstream request quota exhausted')
		: epss());
	const {clock, notices, circuits, health} = hosted({fetcher});
	for (let i = 0; i < 5; i++) {
		const response = await providers.getResource('nvd', 'cve', {id: cve()});
		assert.equal(response.status, 503);
		assert.equal(response.vigievulnFailure.class, 'proxy-upstream-quota');
	}
	assert.equal(fetcher.count(q => q.provider === 'nvd'), 5, 'each lookup is asked once: the proxy may hold its answer');
	assert.equal(circuits.check('nvd'), null, 'the source is not failing: its circuit stays closed');
	assert.equal(clock.time, 0, 'a renewal beyond the wait budget is not waited for');
	assert.equal(notices.filter(m => /hourly allowance/.test(m)).length, 1, notices.join('\n'));
	assert.match(notices.find(m => /hourly allowance/.test(m)), /renewed in 30 min.*the scan goes on/);
	assert.match(health.degraded()[0].codes.join(), /hourly allowance/, 'the lookups without data name the key\'s allowance, not the source');
	assert.equal((await providers.getResource('epss', 'scores', {ids: [cve()]})).status, 200);
	assert.equal(clock.time, 0, 'another source does not wait');
});

test('upstream_quota with a short Retry-After: the request waits alone, then gets its answer', async () => {
	let first = true;
	const fetcher = resourceFetcher(q => q.provider === 'nvd' && first && !(first = false)
		? coded(503, 'upstream_quota', {'x-fad-proxy': 'denied', 'retry-after': '10'})
		: Response.json({totalResults: 0, vulnerabilities: []}, {headers: fresh()}));
	const {clock} = hosted({fetcher});
	assert.equal((await providers.getResource('nvd', 'cve', {id: cve()})).status, 200);
	assert.deepEqual(clock.waits, [10000]);
});

test('source_rate_limited (503 denied): the source waits for its Retry-After, its circuit never opens', async () => {
	const fetcher = resourceFetcher(q => q.provider === 'freexian'
		? coded(503, 'source_rate_limited', {'x-fad-proxy': 'denied', 'retry-after': '120'}, 'upstream rate limited — retry later')
		: epss());
	const {circuits, clock} = hosted({fetcher});
	const first = await providers.getResource('freexian', 'vulnerability', {id: cve()});
	assert.equal(first.vigievulnFailure.class, 'proxy-source-pacing');
	for (let i = 0; i < 4; i++) await assert.rejects(providers.getResource('freexian', 'vulnerability', {id: cve()}), e => e.code === 'SOURCE_DEFERRED');
	assert.equal(fetcher.count(q => q.provider === 'freexian'), 1, 'not asked again before its Retry-After');
	assert.equal(circuits.check('freexian'), null, 'pacing, not a failure');
	const before = clock.time;
	assert.equal((await providers.getResource('epss', 'scores', {ids: [cve()]})).status, 200);
	assert.equal(clock.time, before);
});

test('source_unavailable (502): Retry-After honoured for that source only, also by the next lookups', async () => {
	const fetcher = resourceFetcher(q => q.provider === 'freexian'
		? coded(502, 'source_unavailable', {'x-fad-proxy': 'error', 'retry-after': '30'}, 'upstream request failed')
		: epss());
	const {clock} = hosted({fetcher});
	const response = await providers.getResource('freexian', 'vulnerability', {id: cve()});
	assert.equal(response.status, 502);
	assert.match(response.vigievulnFailure.cause, /gave the proxy no usable answer.*again in 30s/);
	assert.deepEqual(clock.waits, [30000], 'one retry after its Retry-After; a second does not fit the 45 s budget');
	assert.equal(fetcher.count(q => q.provider === 'freexian'), 2);
	const before = clock.time;
	assert.equal((await providers.getResource('epss', 'scores', {ids: [cve()]})).status, 200);
	assert.equal(clock.time, before, 'another source does not wait for the outage of this one');
	await providers.getResource('freexian', 'vulnerability', {id: cve()});
	assert.equal(clock.waits[1], 30000, 'the next lookup of the source waits for the Retry-After first');
});

test('capacity_reached: a 502 of one source and a 429 of the service both wait for their Retry-After', async () => {
	const seen = {};
	const fetcher = resourceFetcher(q => (seen[q.provider] = (seen[q.provider] || 0) + 1) > 1 ? epss()
		: q.provider === 'freexian' ? coded(502, 'capacity_reached', {'x-fad-proxy': 'error', 'retry-after': '20'}, 'upstream concurrency limit reached')
		: coded(429, 'capacity_reached', {'retry-after': '7'}, 'download capacity reached'));
	const {clock, circuits} = hosted({fetcher});
	assert.equal((await providers.getResource('freexian', 'vulnerability', {id: cve()})).status, 200);
	assert.deepEqual(clock.waits, [20000]);
	assert.equal((await providers.getResource('epss', 'scores', {ids: [cve()]})).status, 200);
	assert.deepEqual(clock.waits, [20000, 7000]);
	assert.equal(circuits.stats().find(s => s.key === 'epss').failed, 0, 'a wait that ended answered is no failure');
});

test('a 502 capacity_reached the lookup does not wait for still holds back the next lookups of its source', async () => {
	const fetcher = resourceFetcher(() => coded(502, 'capacity_reached', {'x-fad-proxy': 'error', 'retry-after': '20'}));
	const {clock} = hosted({fetcher});
	await providers.getResource('epss', 'scores', {ids: [cve()]}, {retryProxyDenied: false, noSourceRetry: true});
	assert.equal(fetcher.count(() => true), 1, 'not retried');
	await providers.getResource('epss', 'scores', {ids: [cve()]}, {noSourceRetry: true});
	assert.equal(clock.waits[0], 20000, 'the next one waits for the Retry-After before it is sent');
});

test('overloaded and mirror_not_ready are temporary: retried after their Retry-After', async () => {
	let n = 0;
	const fetcher = resourceFetcher(q => ++n === 1 ? coded(503, 'overloaded', {'retry-after': '5'}, 'server overloaded')
		: n === 3 ? coded(503, 'mirror_not_ready', {'x-fad-proxy': 'mirror', 'retry-after': '30'}, 'KEV data is not ready') : epss());
	const {clock} = hosted({fetcher});
	assert.equal((await providers.getResource('epss', 'scores', {ids: [cve()]})).status, 200);
	assert.deepEqual(clock.waits, [5000]);
	assert.equal((await providers.getResource('kev', 'cves', {ids: [cve()]})).status, 200);
	assert.deepEqual(clock.waits, [5000, 30000]);
});

test('source_not_found and not_in_mirror are answers: no retry, no outage, no circuit failure', async () => {
	const fetcher = resourceFetcher(q => q.type === 'cve-mirror'
		? coded(503, 'not_in_mirror', {'x-fad-proxy': 'mirror', 'retry-after': '30'}, 'not in mirror')
		: coded(410, 'source_not_found', {'x-fad-proxy': 'negative'}, 'not found upstream (remembered)'));
	const {health, circuits, clock} = hosted({fetcher});
	const gone = await providers.getResource('npm', 'package', {name: 'left-pad-gone'});
	assert.equal(gone.status, 404, 'the 404 the source gave, as every lane reads a direct one');
	assert.equal(gone.vigievulnFailure.answered, true);
	const mirror = await providers.getResource('nvd', 'cve-mirror', {id: cve()}, {noSourceRetry: true, retryProxyDenied: false});
	assert.equal(mirror.vigievulnFailure.class, 'mirror-absent');
	assert.equal(fetcher.count(() => true), 2, 'neither is retried');
	assert.equal(clock.time, 0);
	assert.deepEqual(health.degraded(), []);
	assert.ok(circuits.stats().every(s => !s.failed), JSON.stringify(circuits.stats()));
	const N = require('../lib/providers/nvd/enrich');
	assert.equal(await N.fetchOne(cve(), {fetcher, mirror: true}).catch(() => 'threw'), null, 'an NVD lookup whose mirror holds nothing ends without a record');
});

test('bulk_unavailable (410): the caller is told to update VigieVuln', async () => {
	const fetcher = resourceFetcher(() => coded(410, 'bulk_unavailable', {}, 'bulk data downloads are unavailable through the hosted proxy; update VigieVuln'));
	const {circuits} = hosted({fetcher});
	const response = await providers.getResource('kev', 'catalog', {});
	assert.equal(response.status, 410);
	assert.match(providers.failureText(response), /HTTP 410 — the proxy no longer relays this bulk download \(remedy: update VigieVuln/);
	assert.equal(circuits.check('kev'), null);
});

test('the key refusals named by code stop the proxy at the first answer, with their own remedy', async () => {
	for (const [status, code, cause] of [[403, 'session_scope', /session token/], [403, 'verified_key_required', /verified account/], [403, 'account_required', /tied to no account/], [401, 'unauthorized', /revoked/], [403, 'key_scope', /other than the proxy API/]]) {
		const fetcher = resourceFetcher(() => coded(status, code, {}, 'text of a newer server'));
		const {notices} = hosted({fetcher});
		await providers.getResource('epss', 'scores', {ids: [cve()]});
		await assert.rejects(providers.getResource('kev', 'cves', {ids: [cve()]}), e => e.code === 'PROXY_REFUSED' && cause.test(e.message), code);
		assert.equal(fetcher.count(() => true), 1, code);
		assert.match(notices.join('\n'), cause, code);
	}
});

test('an NVD record the proxy answered from its mirror names the release it comes from, dated by the release', async () => {
	const N = require('../lib/providers/nvd/enrich');
	const release = new Date(Date.now() - 2 * 86400000).toISOString().replace(/\.\d+Z$/, '.000Z');
	const origin = 'fkie-cad/nvd-json-data-feeds@v2026.12.19-010015';
	const id = cve();
	const body = {resultsPerPage: 1, startIndex: 0, totalResults: 1, vulnerabilities: [{cve: {id, published: '2020-01-01T00:00:00.000', lastModified: '2020-02-01T00:00:00.000',
		descriptions: [{lang: 'en', value: 'x'}], metrics: {cvssMetricV31: [{cvssData: {baseScore: 7.5, baseSeverity: 'HIGH', vectorString: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N'}}]}, references: [], configurations: []}}]};
	const fetcher = resourceFetcher(() => Response.json(body, {headers: {'x-fad-proxy': 'mirror', 'x-fad-proxy-fetched-at': release, 'x-fad-proxy-origin': origin}}));
	hosted({fetcher});
	const matches = [{cve: {id, severity: 'UNKNOWN'}}];
	await N.enrichMatches(matches, {fetcher, onProgress() {}, hasKey: true});
	assert.equal(matches[0].cve.severity, 'HIGH');
	assert.deepEqual(matches[0].cve.nvdRecordEvidence, {status: 'available', stale: false, via: origin, fetchedAt: release});
	assert.equal(N.readCache(id, true).via, origin);
	const nvd = require('../lib/scan/provenance').collectDataSources({cacheDir: root}).find(s => s.id === 'nvd');
	assert.match(nvd.detail, new RegExp(`1 from the NVD mirror release of ${release.replace(/[.]/g, '\\.')}$`));
	assert.equal(nvd.asOf, release, 'the data age is the release time');
	// An origin of another shape is not recorded.
	const other = cve();
	const forged = resourceFetcher(() => Response.json({...body, vulnerabilities: [{cve: {...body.vulnerabilities[0].cve, id: other}}]}, {headers: {'x-fad-proxy': 'mirror', 'x-fad-proxy-fetched-at': release, 'x-fad-proxy-origin': '<b>evil</b>'}}));
	hosted({fetcher: forged});
	assert.equal((await N.fetchOne(other, {fetcher: forged})).via, undefined);
	// The report says it in its own words, in French too.
	const {generateHtmlReport} = require('../lib/reports/cve-report');
	const provenance = {dataSources: [nvd], configuration: {}, runtime: {}};
	for (const [locale, text] of [['en', /from the NVD mirror release of/], ['fr', /de la publication du miroir NVD du/]]) {
		const html = generateHtmlReport({cveMatches: [], eolResults: [], obsoleteResults: [], outdatedResults: [], projectInfo: {name: 'p', src: '/p', generatedAt: '2026-12-21', provenance}, locale});
		assert.match(html, text, locale);
	}
});

test('the proxy check at start names a refusal by its code', async () => {
	const {checkHostedProxy} = require('../lib/service/hosted-proxy');
	const throttle = fakeClock().throttle();
	await assert.rejects(checkHostedProxy(HOSTED, 'k', async () => coded(403, 'terms_required'), {throttle}), /current terms of service.*vigievuln login/);
	await assert.rejects(checkHostedProxy(HOSTED, 'k', async () => coded(403, 'session_scope'), {throttle}), /session token/);
	await assert.rejects(checkHostedProxy(HOSTED, 'k', async () => new Response('', {status: 401}), {throttle}), /invalid, expired or revoked/);
	await assert.rejects(checkHostedProxy(HOSTED, 'k', async () => coded(503, 'overloaded'), {throttle, waitBudgetMs: 0}), /proxy is overloaded/);
});
