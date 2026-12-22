'use strict';
// A lookup the throttle does not send because its source asked to wait (Retry-After) longer than
// the lookup may wait (SOURCE_DEFERRED) is a lookup VigieVuln did not make: reported, with its
// cause and remedy, never as an unnamed code nor as an outage of the source.
const root = require('./helpers/isolated-cache')('source-deferred');
const {test, afterEach} = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const providers = require('../lib/providers');
const {createProxyThrottle} = require('../lib/providers/proxy-throttle');
const {createSourceHealth, setActiveLedger} = require('../lib/scan/source-health');
const {createSourceCircuits} = require('../lib/providers/source-circuit');

afterEach(() => { providers.configureResourceRoute({proxyUrl: null, hosted: false, token: null, store: null, hostedStore: null, health: null, fetcher: null, proxyThrottle: null, circuits: null, notify: null, resetRateLimit: true}); setActiveLedger(null); });

test('a deferred lookup is recorded with its cause and remedy, and counted as not made', async () => {
	let time = 0;
	const health = createSourceHealth(), circuits = createSourceCircuits({notify: () => {}, now: () => time});
	setActiveLedger(health);
	const fetcher = async (url, init) => JSON.parse(init.body).provider === 'nvd'
		? Response.json({error: 'upstream returned 429'}, {status: 429, headers: {'x-fad-proxy': 'pass', 'retry-after': '120'}})
		: Response.json({data: []});
	providers.configureResourceRoute({proxyUrl: 'https://api.example', hosted: true, token: 'k', resetRateLimit: true, health, fetcher, store: null,
		hostedStore: require('../lib/cache/resource/sqlite-store').createCacheStore(path.join(root, 'h')),
		proxyThrottle: createProxyThrottle({intervalMs: 0, now: () => time, sleep: async ms => { time += ms; }, warn: () => {}, subscribeSkip: () => null}),
		circuits, notify: () => {}, directFallback: false});
	await providers.getResource('nvd', 'cve', {id: 'CVE-2024-10001'}).catch(e => e);
	const second = await providers.getResource('nvd', 'cve', {id: 'CVE-2024-10002'}).catch(e => e);
	assert.equal(second.code, 'SOURCE_DEFERRED');
	const codes = health.degraded().flatMap(e => e.codes);
	assert.ok(!codes.includes('SOURCE_DEFERRED'), `an unnamed code is reported: ${codes.join(', ')}`);
	assert.ok(codes.some(c => /Retry-After/.test(c)), JSON.stringify(health.degraded()));
	const stats = circuits.stats().find(s => s.key === 'nvd');
	assert.equal(stats.deferred, 1, JSON.stringify(stats));
	assert.match(providers.networkSummary(), /nvd.*1 deferred/);
});
