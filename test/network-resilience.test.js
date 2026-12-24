'use strict';
// How a scan behaves when a source, or the hosted proxy in front of it, does not answer:
// the circuit per source, cached answers served at once, pacing from Retry-After, the
// proxy's own refusals, time budgets and a suspended machine. Fake fetchers and clocks only.
const root = require('./helpers/isolated-cache')('network-resilience');
const {test, afterEach} = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const providers = require('../lib/providers');
const {createProxyThrottle} = require('../lib/providers/proxy-throttle');
const {createSourceHealth, setActiveLedger} = require('../lib/scan/source-health');
const {createSourceCircuits, createResumeWatch, parseDuration, parseSourceBudgets} = require('../lib/providers/source-circuit');
const {classifyFailure, proxyErrorBody, describe: describeFailure} = require('../lib/providers/failure-cause');
const policy = require('../lib/cache/policy');

const HOSTED = 'https://api.vigievuln.fr';
let serial = 0;
const ids = n => Array.from({length: n}, () => `CVE-2098-${String(100000 + ++serial)}`);
function fakeClock() {
	const clock = {time: 0, waits: []};
	clock.throttle = (extra = {}) => createProxyThrottle({intervalMs: 0, now: () => clock.time, sleep: async ms => { clock.waits.push(ms); clock.time += ms; }, warn: () => {}, subscribeSkip: () => null, ...extra});
	return clock;
}
function store() { return require('../lib/cache/resource/sqlite-store').createCacheStore(path.join(root, 'hosted-resources', 'a'.repeat(64))); }
function hosted({fetcher, clock = fakeClock(), notices = [], ...rest}) {
	const health = createSourceHealth();
	setActiveLedger(health);
	providers.configureResourceRoute({proxyUrl: HOSTED, hosted: true, token: 'test-key', resetRateLimit: true, health, fetcher, store: null, hostedStore: store(),
		proxyThrottle: clock.throttle(), circuits: createSourceCircuits({notify: m => notices.push(m)}), notify: m => notices.push(m), directFallback: false, ...rest});
	return {health, clock, notices};
}
function resourceFetcher(handler) {
	const calls = [];
	const f = async (url, init) => {
		const u = new URL(String(url));
		if (u.pathname === '/v1/resource') { const q = JSON.parse(init.body); calls.push({...q, via: 'proxy'}); return handler(q, init); }
		calls.push({via: 'direct', url: String(url)});
		return handler({direct: true, url: String(url)}, init);
	};
	f.calls = calls;
	f.count = predicate => calls.filter(predicate).length;
	return f;
}
const denied = () => Response.json({error: 'upstream request budget exhausted — retry later'}, {status: 503, headers: {'x-fad-proxy': 'denied', 'retry-after': '1'}});
const nvdRecord = id => ({resultsPerPage: 1, startIndex: 0, totalResults: 1, vulnerabilities: [{cve: {id, descriptions: [{lang: 'en', value: 'x'}],
	metrics: {cvssMetricV31: [{cvssData: {baseScore: 7.5, baseSeverity: 'HIGH', vectorString: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N'}}]}, references: [], configurations: []}}]});
afterEach(() => {
	providers.configureResourceRoute({proxyUrl: null, hosted: false, token: null, store: null, hostedStore: null, health: null, fetcher: null, proxyThrottle: null, circuits: null, notify: null, directFallback: false, resumeWatch: null, resetRateLimit: true});
	policy.setRefreshPolicy({});
	setActiveLedger(null);
});

test('a source the hosted proxy keeps refusing is not asked again after three failed lookups, at once and with its remedy', async () => {
	const fetcher = resourceFetcher(q => q.provider === 'nvd' ? denied() : new Response('', {status: 404}));
	const {notices} = hosted({fetcher});
	const list = ids(20), matches = list.map(id => ({source: 'debian', cve: {id, severity: 'UNKNOWN'}}));
	const result = await require('../lib/artifacts/enrichment').enrichArtifactFindings(matches, {enrich: ['nvd'], fetcher});
	const sent = fetcher.count(c => c.provider === 'nvd' && c.type === 'cve');
	assert.ok(sent <= 12, `NVD was asked ${sent} times for 20 CVEs; the circuit must stop it after three failed lookups`);
	const notice = notices.find(m => /NVD/.test(m) && /not asked again/.test(m));
	assert.ok(notice, notices.join('\n'));
	assert.match(notice, /budget towards NVD \(NIST\) is exhausted/);
	assert.match(notice, /--no-nvd/);
	assert.match(notice, /--set-nvd-key/);
	const nvd = result.coverage.find(c => c.collector === 'nvd');
	assert.equal(nvd.execution, 'partial');
	assert.match(nvd.reason, /not asked again/);
	assert.ok(matches.every(m => m.cve.severity === 'UNKNOWN'), 'no rating is invented');
});

test('with direct access allowed, the lookups of a source whose proxy circuit opened go to the source itself', async () => {
	const fetcher = resourceFetcher(q => {
		if (q.direct) { const id = /(CVE-\d{4}-\d+)(?:\.json)?$/.exec(q.url)[1]; return q.url.includes('fkie-cad') ? Response.json(nvdRecord(id).vulnerabilities[0].cve) : Response.json(nvdRecord(id)); }
		return q.provider === 'nvd' ? denied() : new Response('', {status: 404});
	});
	hosted({fetcher, directFallback: true});
	const list = ids(30), matches = list.map(id => ({source: 'debian', cve: {id, severity: 'UNKNOWN'}}));
	await require('../lib/artifacts/enrichment').enrichArtifactFindings(matches, {enrich: ['nvd'], fetcher});
	const rated = matches.filter(m => m.cve.severity === 'HIGH').length;
	assert.ok(rated >= 20, `${rated} of 30 CVEs rated after the switch to direct access`);
	assert.ok(fetcher.count(c => c.via === 'direct') > 0);
	assert.ok(fetcher.count(c => c.provider === 'nvd' && c.type === 'cve') <= 12);
});

test('a proxy answer holding saved data whose refresh was denied is used at once, dated', async () => {
	const old = new Date(Date.now() - 10 * 86400000).toISOString();
	const fetcher = resourceFetcher(q => q.provider === 'nvd' ? Response.json(nvdRecord(q.params.id), {headers: {'x-fad-proxy': 'stale', 'x-fad-proxy-reason': 'refresh-failed',
		'x-fad-proxy-refresh-status': '503', 'x-fad-proxy-refresh-cause': 'admission', 'retry-after': '1', 'x-fad-proxy-fetched-at': old}}) : new Response('', {status: 404}));
	const {health, clock} = hosted({fetcher});
	const list = ids(12), matches = list.map(id => ({source: 'debian', cve: {id, severity: 'UNKNOWN'}}));
	await require('../lib/artifacts/enrichment').enrichArtifactFindings(matches, {enrich: ['nvd'], fetcher});
	assert.equal(fetcher.count(c => c.provider === 'nvd' && c.type === 'cve'), 12, 'one request per CVE, no retry of a usable answer');
	assert.equal(clock.time, 0, 'no waiting');
	assert.ok(matches.every(m => m.cve.severity === 'HIGH'));
	const stale = health.stale().find(s => s.id === 'nvd');
	assert.equal(new Date(stale.at).toISOString(), old);
});

test('an expired cached answer is served after one refresh attempt when the source is unhealthy', async () => {
	const fetcher = resourceFetcher(() => denied());
	const key = providers.providerKey('epss', 'scores', {ids: ['CVE-2021-44228']});
	const hostedStore = store();
	hostedStore.put(key, Buffer.from('{"data":[{"cve":"CVE-2021-44228","epss":"0.9"}]}'), {fetchedAt: Date.now() - 2 * 86400000, ttlMs: 3600000, contentType: 'application/json', responseHeaders: {}, bytes: 50});
	const {clock} = hosted({fetcher, hostedStore});
	const response = await providers.getResource('epss', 'scores', {ids: ['CVE-2021-44228']});
	assert.equal(response.status, 200);
	assert.equal(response.headers.get('x-fad-proxy'), 'stale');
	assert.equal(fetcher.calls.length, 1, 'one refresh attempt');
	assert.equal(clock.time, 0, 'never blocked on the refresh');
});

test('--reuse-cache serves cached answers of any age without asking; --max-advisory-age bounds them', async () => {
	const fetcher = resourceFetcher(() => Response.json({data: []}, {headers: {'x-fad-proxy-fetched-at': new Date().toISOString()}}));
	const key = providers.providerKey('epss', 'scores', {ids: ['CVE-2020-0001']});
	const hostedStore = store();
	hostedStore.put(key, Buffer.from('{"data":[]}'), {fetchedAt: Date.now() - 3 * 86400000, ttlMs: 3600000, contentType: 'application/json', responseHeaders: {}, bytes: 11});
	const {health} = hosted({fetcher, hostedStore});
	policy.setRefreshPolicy({noRefresh: true});
	const cached = await providers.getResource('epss', 'scores', {ids: ['CVE-2020-0001']});
	assert.equal(cached.status, 200);
	assert.equal(fetcher.calls.length, 0, 'no request under --reuse-cache');
	const age = health.stale().find(s => s.id === 'epss');
	assert.ok(age && !age.blocking, 'the age of the cached answer is recorded as a limit');
	policy.setRefreshPolicy({noRefresh: true, maxAgeMs: 86400000});
	await providers.getResource('epss', 'scores', {ids: ['CVE-2020-0001']});
	assert.equal(fetcher.calls.length, 1, 'an answer older than --max-advisory-age is asked again');
});

test('a rate-limited source is paced from its Retry-After without holding back the other sources', async () => {
	const fetcher = resourceFetcher(q => q.provider === 'freexian'
		? Response.json({error: 'upstream returned 429'}, {status: 429, headers: {'x-fad-proxy': 'pass', 'retry-after': '120'}})
		: Response.json({data: []}, {headers: {'x-fad-proxy-fetched-at': new Date().toISOString()}}));
	const {clock} = hosted({fetcher});
	const first = await providers.getResource('freexian', 'vulnerability', {id: 'CVE-2024-0001'}).catch(e => e);
	assert.equal(fetcher.count(c => c.provider === 'freexian'), 1, 'a Retry-After beyond the wait budget is not retried');
	assert.ok(first.status === 429 || first.code, 'the refusal is returned');
	const second = await providers.getResource('freexian', 'vulnerability', {id: 'CVE-2024-0002'}).catch(e => e);
	assert.equal(fetcher.count(c => c.provider === 'freexian'), 1, 'a source in its Retry-After period is not asked again');
	assert.match(String(second.message || second.status), /429|Retry-After|rate/i);
	const before = clock.time;
	assert.equal((await providers.getResource('epss', 'scores', {ids: ['CVE-2020-0002']})).status, 200);
	assert.equal(clock.time, before, 'another source does not wait for the rate-limited one');
});

test('a short Retry-After of one source delays that source only', async () => {
	let freexian = 0;
	const fetcher = resourceFetcher(q => q.provider === 'freexian' && ++freexian === 1
		? Response.json({error: 'upstream returned 429'}, {status: 429, headers: {'x-fad-proxy': 'pass', 'retry-after': '10'}})
		: Response.json({data: []}, {headers: {'x-fad-proxy-fetched-at': new Date().toISOString()}}));
	const releases = [];
	const clock = {time: 0};
	clock.throttle = () => createProxyThrottle({intervalMs: 0, now: () => clock.time, sleep: ms => new Promise(resolve => releases.push({ms, resolve})), warn: () => {}, subscribeSkip: () => null});
	hosted({fetcher, clock});
	const pending = providers.getResource('freexian', 'vulnerability', {id: 'CVE-2024-0003'});
	await new Promise(setImmediate); await new Promise(setImmediate);
	const other = await providers.getResource('epss', 'scores', {ids: ['CVE-2020-0003']});
	assert.equal(other.status, 200, 'answered while Freexian waits for its Retry-After');
	assert.ok(releases.some(r => r.ms === 10000), 'Retry-After honoured');
	clock.time = 10000; releases.splice(0).forEach(r => r.resolve());
	assert.equal((await pending).status, 200);
});

test('a refusal by the hosted proxy itself stops every proxied lookup at the first answer and names its cause', async () => {
	const fetcher = resourceFetcher(() => Response.json({error: 'current terms acceptance required', code: 'terms_required'}, {status: 403}));
	const {notices} = hosted({fetcher});
	const first = await providers.getResource('osv', 'packages', {queries: [{ecosystem: 'Debian:13', name: 'openssl', version: '3.0.0-1'}]});
	assert.equal(first.status, 403);
	await assert.rejects(providers.getResource('nvd', 'cve', {id: 'CVE-2021-44228'}), e => /terms of service/.test(e.message) && e.code === 'PROXY_REFUSED');
	assert.equal(fetcher.calls.length, 1, 'no second request through a proxy that refused the key');
	const line = notices.find(m => /terms/.test(m));
	assert.ok(line, notices.join('\n'));
	assert.match(line, /vigievuln login/);
});

test('OSV refused for every package of a system is asked once', async () => {
	const fetcher = resourceFetcher(() => Response.json({error: 'current terms acceptance required', code: 'terms_required'}, {status: 403}));
	hosted({fetcher});
	const inventory = {distribution: {id: 'debian', versionId: '13', codename: 'trixie'}, packages: Array.from({length: 534}, (_, i) => ({manager: 'dpkg', name: 'pkg' + i, version: '1.0-1', sourceName: 'pkg' + i, sourceVersion: '1.0-1', architecture: 'amd64'}))};
	const out = await require('../lib/system-inventory/targeted').assessTargetedSystemInventory(inventory, {cacheDir: root});
	assert.equal(fetcher.calls.length, 1);
	assert.match(out.warnings.join('\n'), /terms of service/);
});

test('each error class has one line of probable cause and remedy', async () => {
	const terms = await proxyErrorBody(Response.json({error: 'current terms acceptance required', code: 'terms_required'}, {status: 403}));
	assert.deepEqual(terms, {code: 'terms_required', error: 'current terms acceptance required'});
	const cases = [
		[{response: new Response('', {status: 403}), viaProxy: true, body: terms, sourceId: 'osv'}, 'proxy-terms', /terms of service/, /vigievuln login/],
		[{response: new Response('', {status: 403}), viaProxy: true, body: {error: 'this key is limited to the proxy API'}, sourceId: 'osv'}, 'proxy-key-scope', /proxy API/, /--set-proxy-cache-token/],
		[{response: new Response('', {status: 401}), viaProxy: true, body: {error: 'unauthorized'}, sourceId: 'osv'}, 'proxy-key', /invalid, expired or revoked/, /--set-proxy-cache-token/],
		[{response: new Response('', {status: 429, headers: {'retry-after': '30'}}), viaProxy: true, sourceId: 'osv'}, 'proxy-quota', /quota of this proxy key.*30s/, /several scans/],
		[{response: new Response('', {status: 503, headers: {'x-fad-proxy': 'denied', 'retry-after': '30'}}), viaProxy: true, sourceId: 'nvd'}, 'proxy-source-budget', /budget towards NVD/, /--no-nvd.*--set-nvd-key|--set-nvd-key.*--no-nvd/],
		[{response: new Response('', {status: 502, headers: {'x-fad-proxy': 'error'}}), viaProxy: true, sourceId: 'npm'}, 'source-outage', /npm registry \(through the proxy\) is unavailable \(HTTP 502\)/, /retry later/],
		[{response: new Response('', {status: 429, headers: {'x-fad-proxy': 'pass', 'retry-after': '10'}}), viaProxy: true, sourceId: 'osv'}, 'source-rate-limit', /rate-limits.*10s/, /retry later/],
		[{response: new Response('', {status: 403}), viaProxy: false, sourceId: 'nvd'}, 'source-refused', /public rate limit/, /--set-nvd-key/],
		[{response: new Response('', {status: 426}), viaProxy: true, sourceId: 'osv'}, 'proxy-upgrade', /older than the proxy accepts/, /npm install -g vigievuln@latest/],
		[{error: Object.assign(new Error('fetch failed'), {code: 'ECONNREFUSED'}), viaProxy: false, sourceId: 'osv'}, 'network', /ECONNREFUSED/, /--proxy/],
	];
	for (const [input, cls, cause, remedy] of cases) {
		const f = classifyFailure(input);
		assert.equal(f.class, cls, JSON.stringify(input.body || input.response?.status));
		assert.match(f.cause, cause);
		assert.match(f.remedy, remedy);
		assert.doesNotMatch(describeFailure(input.sourceId, f), /\n/);
	}
	const stale = require('../lib/providers/failure-cause').staleCause(new Response('', {headers: {'x-fad-proxy': 'stale', 'x-fad-proxy-refresh-status': '503', 'x-fad-proxy-refresh-cause': 'admission', 'x-fad-proxy-fetched-at': '2026-12-01T00:00:00Z'}}), 'osv');
	assert.match(stale.cause, /saved data from 2026-12-01 because the proxy's request budget/);
	assert.equal(await proxyErrorBody(new Response('x'.repeat(10000), {status: 403, headers: {'content-type': 'application/json'}})), null, 'an oversized body is not read');
	assert.equal(classifyFailure({response: new Response('', {status: 403}), viaProxy: true, body: {error: '<script>arbitrary</script>'}}).cause, 'the proxy refused this key (HTTP 403)', 'unknown text is never rendered');
});

test('the scan time budget stops lookups, serving the cache when it can', async () => {
	let fire;
	const fetcher = resourceFetcher(() => Response.json({data: []}, {headers: {'x-fad-proxy-fetched-at': new Date().toISOString()}}));
	const circuits = createSourceCircuits({deadlineMs: 1000, setTimer: fn => { fire = fn; return {unref() {}}; }});
	hosted({fetcher, circuits});
	assert.equal((await providers.getResource('epss', 'scores', {ids: ['CVE-2020-0004']})).status, 200);
	fire();
	await assert.rejects(providers.getResource('epss', 'scores', {ids: ['CVE-2020-0005']}), e => e.code === 'SCAN_TIME_BUDGET' && /--timeout/.test(e.message));
	assert.equal(fetcher.calls.length, 1, 'no request once the budget is spent');
	const cached = await providers.getResource('epss', 'scores', {ids: ['CVE-2020-0004']}, {forceRefresh: true});
	assert.equal(cached.status, 200, 'a cached answer is still served');
});

test('a per-source time budget stops that source only', async () => {
	const timers = [];
	const fetcher = resourceFetcher(() => Response.json({data: []}, {headers: {'x-fad-proxy-fetched-at': new Date().toISOString()}}));
	const circuits = createSourceCircuits({sourceBudgets: parseSourceBudgets('epss=2m'), setTimer: (fn, ms) => { timers.push({fn, ms}); return {unref() {}}; }});
	hosted({fetcher, circuits});
	await providers.getResource('epss', 'scores', {ids: ['CVE-2020-0006']});
	assert.deepEqual(timers.map(t => t.ms), [120000]);
	timers[0].fn();
	await assert.rejects(providers.getResource('epss', 'scores', {ids: ['CVE-2020-0007']}), e => e.code === 'SOURCE_TIME_BUDGET');
	assert.equal((await providers.getResource('kev', 'cves', {ids: ['CVE-2020-0007']})).status, 200);
});

test('durations are parsed strictly', () => {
	assert.equal(parseDuration('15m'), 900000);
	assert.equal(parseDuration('90'), 90000);
	assert.equal(parseDuration('2h'), 7200000);
	assert.throws(() => parseDuration('soon'), /--timeout/);
	assert.throws(() => parseDuration('0s'), /--timeout/);
	assert.deepEqual(parseSourceBudgets('nvd=5m, freexian=90s'), {nvd: 300000, freexian: 90000});
	assert.throws(() => parseSourceBudgets('nvd'), /--source-timeout/);
});

test('a request in flight across a suspend is aborted and sent again once', async () => {
	let wall = 0, mono = 0, attempts = 0;
	const watch = createResumeWatch({wallNow: () => wall, now: () => mono, setTimer: () => ({unref() {}})});
	const fetcher = resourceFetcher((q, init) => {
		if (++attempts === 1) return new Promise((_, reject) => init.signal.addEventListener('abort', () => reject(init.signal.reason), {once: true}));
		return Response.json({data: []}, {headers: {'x-fad-proxy-fetched-at': new Date().toISOString()}});
	});
	hosted({fetcher, resumeWatch: watch});
	const pending = providers.getResource('epss', 'scores', {ids: ['CVE-2020-0008']});
	await new Promise(setImmediate); await new Promise(setImmediate);
	wall += 3600000; mono += 5000; watch.tick();
	const response = await Promise.race([pending, new Promise((_, reject) => setTimeout(() => reject(new Error('hung across the suspend')), 2000))]);
	assert.equal(response.status, 200);
	assert.equal(attempts, 2);
});

test('network counters give the requests done per source for progress lines', async () => {
	const fetcher = resourceFetcher(q => q.provider === 'nvd' ? denied() : Response.json({data: []}, {headers: {'x-fad-proxy-fetched-at': new Date().toISOString()}}));
	hosted({fetcher});
	await providers.getResource('epss', 'scores', {ids: ['CVE-2020-0009']});
	await providers.getResource('nvd', 'cve', {id: 'CVE-2020-0009'}).catch(() => {});
	const line = providers.networkSummary();
	assert.match(line, /epss 1 answered/);
	assert.match(line, /nvd 0 answered, 1 failed/);
});

test('what was fetched before an interruption is cached: the next run asks only for the rest', async () => {
	const N = require('../lib/providers/nvd/enrich');
	const list = ids(6);
	let first = true;
	const fetcher = resourceFetcher(q => first && list.indexOf(q.params?.id) >= 3 ? Promise.reject(new Error('interrupted')) : Response.json(nvdRecord(q.params.id), {headers: {'x-fad-proxy-fetched-at': new Date().toISOString()}}));
	hosted({fetcher});
	await N.enrichMatches(list.map(id => ({cve: {id, severity: 'UNKNOWN'}})), {fetcher, onProgress() {}, mirror: false});
	first = false;
	const before = fetcher.count(c => c.provider === 'nvd' && c.type === 'cve');
	hosted({fetcher});
	await N.enrichMatches(list.map(id => ({cve: {id, severity: 'UNKNOWN'}})), {fetcher, onProgress() {}, mirror: false});
	const asked = fetcher.calls.slice(before).filter(c => c.provider === 'nvd' && c.type === 'cve').map(c => c.params.id).sort();
	assert.deepEqual(asked, list.slice(3).sort());
});

test('a source taken out of the run by a refusal keeps that cause for its later lookups, never "no network"', async () => {
	const health = createSourceHealth();
	const guarded = require('../lib/scan/source-health').guardedFetch({health, fetch: async () => new Response('', {status: 403}), sleep: async () => {}, retries: 2});
	const url = 'https://euvdservices.enisa.europa.eu/api/enisaid?id=EUVD-2026-1';
	const first = await guarded(url);
	assert.equal(first.status, 403);
	assert.ok(health.isDown('euvd'));
	const error = await guarded(url).then(() => null, e => e);
	assert.ok(error, 'the next lookup is not sent');
	const failure = classifyFailure({error, sourceId: 'euvd'});
	assert.equal(failure.class, 'source-refused');
	assert.equal(failure.cause, 'ENISA EUVD refused the request (HTTP 403)');
	assert.doesNotMatch(describeFailure('euvd', failure), /network|connection/);
});

test('a system scan without any network says it once, not one line per source (the run health of the direct route)', async () => {
	const health = createSourceHealth(), notices = [];
	health.noteNoNetwork('EAI_AGAIN', 'endoflife.date'); health.noteNoNetwork('EAI_AGAIN', 'api.osv.dev');
	assert.ok(health.networkDown());
	// lib/images/network.js: the direct route of a system scan, its health given for this verdict only.
	providers.configureResourceRoute({proxyUrl: null, hosted: false, token: null, store: null, hostedStore: null, health: null, fetcher: null, networkHealth: health,
		circuits: createSourceCircuits({notify: m => notices.push(m)}), notify: m => notices.push(m), directFallback: false});
	const down = async () => { throw Object.assign(new TypeError('fetch failed'), {cause: {code: 'EAI_AGAIN'}}); };
	for (const name of ['a', 'b', 'c', 'd']) await providers.getResource('eol', 'product', {product: name}, {fetcher: down}).catch(() => null);
	for (const name of ['x', 'y', 'z']) await providers.getResource('epss', 'scores', {cves: ['CVE-2099-' + name]}, {fetcher: down}).catch(() => null);
	assert.equal(notices.filter(m => /No network/.test(m)).length, 1, notices.join('\n'));
	assert.equal(notices.filter(m => /no network answer from/.test(m)).length, 0, notices.join('\n'));
	providers.configureResourceRoute({networkHealth: null});
});

test('a source out of the run since a network failure names that failure, not an internal code', () => {
	const failure = classifyFailure({error: Object.assign(new Error('EPSS (FIRST.org) already unreachable this run (EAI_AGAIN) (--no-epss to scan without it)'), {code: 'SOURCE_ALREADY_DOWN', original: 'EAI_AGAIN'}), sourceId: 'epss'});
	assert.equal(failure.class, 'network');
	assert.match(failure.cause, /\(EAI_AGAIN\)$/);
});
