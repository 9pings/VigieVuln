'use strict';
// A private registry (a lookup sent to another URL with urlOverride) has its own circuit: its
// refusals never stop the public registry of the same ecosystem, and never blame it.
const root = require('./helpers/isolated-cache')('private-registry-circuit');
const {test, afterEach} = require('node:test');
const assert = require('node:assert/strict');
const providers = require('../lib/providers');
const {createSourceCircuits} = require('../lib/providers/source-circuit');

afterEach(() => providers.configureResourceRoute({circuits: null, notify: null, fetcher: null}));

test('a private registry refusing every lookup does not stop the public registry', async () => {
	void root;
	const notices = [], circuits = createSourceCircuits({notify: m => notices.push(m)});
	providers.configureResourceRoute({circuits, notify: m => notices.push(m)});
	const sent = [];
	const fetcher = async url => { sent.push(String(url)); return String(url).startsWith('https://npm.corp.example/') ? new Response('', {status: 401}) : Response.json({name: 'left-pad'}); };
	for (const name of ['a', 'b', 'c', 'd'])
		await providers.getResource('npm', 'package', {name}, {fetcher, urlOverride: `https://npm.corp.example/${name}`, direct: true}).catch(() => null);
	const response = await providers.getResource('npm', 'package', {name: 'left-pad'}, {fetcher});
	assert.equal(response.status, 200, 'the public registry was not asked after the private one refused');
	assert.ok(sent.includes('https://registry.npmjs.org/left-pad'));
	assert.ok(!notices.some(m => /npm/i.test(m) && /not asked again/.test(m) && !/npm\.corp\.example/.test(m)), `a notice blames the public registry: ${notices.join(' | ')}`);
});

test('a private registry that keeps refusing gets its own circuit', async () => {
	const circuits = createSourceCircuits({notify: () => {}});
	providers.configureResourceRoute({circuits, notify: () => {}});
	let sent = 0;
	const fetcher = async () => { sent++; return new Response('', {status: 503}); };
	for (const name of ['a', 'b', 'c', 'd', 'e'])
		await providers.getResource('npm', 'package', {name}, {fetcher, urlOverride: `https://npm.corp.example/${name}`, direct: true}).catch(() => null);
	assert.ok(sent <= 3, `the failing private registry was asked ${sent} times`);
	assert.equal(circuits.check('npm'), null, 'the circuit of the public registry opened');
});
