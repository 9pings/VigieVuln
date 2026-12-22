'use strict';
// The service answers `result_limit` when the answer to one lookup exceeds its result cap. That is
// a cap of the service truncating what the scan needed (the lookup has no answer: the lane that
// needed it is incomplete), never an outage of the source, and it never opens the source's circuit.
const root = require('./helpers/isolated-cache')('proxy-result-limit');
const {test, afterEach} = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const providers = require('../lib/providers');
const {classifyFailure} = require('../lib/providers/failure-cause');
const {createProxyThrottle} = require('../lib/providers/proxy-throttle');
const {createSourceCircuits} = require('../lib/providers/source-circuit');

const limitAnswer = () => Response.json({error: 'CVE package response limit exceeded', code: 'result_limit'}, {status: 503, headers: {'x-fad-proxy': 'mirror', 'retry-after': '30'}});
afterEach(() => providers.configureResourceRoute({proxyUrl: null, hosted: false, token: null, store: null, hostedStore: null, health: null, fetcher: null, proxyThrottle: null, circuits: null, notify: null, resetRateLimit: true}));

test('result_limit is classified as a result cap of the service, not an outage', () => {
	const failure = classifyFailure({response: limitAnswer(), viaProxy: true, body: {code: 'result_limit'}, sourceId: 'nvd'});
	assert.equal(failure.class, 'proxy-result-limit');
	assert.equal(failure.noCircuit, true);
	assert.doesNotMatch(failure.cause, /unavailable|outage/i);
	assert.match(failure.cause, /limit/i);
});

test('result_limit answers never open the circuit of the source', async () => {
	const notices = [], circuits = createSourceCircuits({notify: m => notices.push(m)});
	const fetcher = async () => limitAnswer();
	providers.configureResourceRoute({proxyUrl: 'https://api.example', hosted: true, token: 'k', resetRateLimit: true, fetcher, store: null,
		hostedStore: require('../lib/cache/resource/sqlite-store').createCacheStore(path.join(root, 'hosted')),
		proxyThrottle: createProxyThrottle({intervalMs: 0, sleep: async () => {}, warn: () => {}, subscribeSkip: () => null}), circuits, notify: m => notices.push(m)});
	let sent = 0; const counted = async () => { sent++; return limitAnswer(); };
	for (const id of ['CVE-2024-10001', 'CVE-2024-10002', 'CVE-2024-10003', 'CVE-2024-10004'])
		await providers.getResource('nvd', 'cve', {id}, {fetcher: counted}).catch(() => null);
	assert.ok(sent >= 4, `only ${sent} lookups were sent`);
	assert.equal(circuits.check('nvd'), null, `the circuit opened on result caps: ${notices.join(' | ')}`);
});
