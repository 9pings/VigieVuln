'use strict';
// C6: a component not reported at end of life (still supported, or security-only support without
// --eol-support) whose end-of-life date is near is kept apart (eolUpcoming), so that a watch warns
// in advance (eol-soon); it is never an end-of-life finding.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { checkEolDeps } = require('../lib/maintenance/outdated');
const { evaluateRuntimeEol } = require('../lib/maintenance/runtime-versions');
const { eolEvents } = require('../lib/watch/compare');
const { buildFindings } = require('../lib/reports/json-export');

const NOW = Date.parse('2026-12-22T00:00:00Z');
const day = n => new Date(NOW + n * 86400000).toISOString().slice(0, 10);
const cycles = [
	{ cycle: '20', eol: day(24), support: day(-200), latest: '20.19.0' },   // security only, end of life in 24 days
	{ cycle: '22', eol: day(30), support: day(10), latest: '22.12.0' },     // supported, end of life in 30 days (test data)
	{ cycle: '24', eol: day(500), support: day(200), latest: '24.2.0' },    // far
];
const dep = version => ({ ecosystem: 'npm', name: 'node', groupId: '', artifactId: 'node', version, coordKey: 'npm:node:' + version, manifestPaths: ['package.json'] });

test('C6: checkEolDeps keeps near end-of-life dates of cycles it does not report', async () => {
	const upcoming = [];
	const deps = new Map([['a', dep('20.11.0')], ['b', dep('22.1.0')], ['c', dep('24.0.0')]]);
	const found = await checkEolDeps(deps, { now: NOW, cycles: { nodejs: cycles }, productFor: () => ({ product: 'nodejs', label: 'Node.js' }), upcoming });
	assert.deepEqual(found, [], 'no end-of-life finding (no --eol-support)');
	assert.deepEqual(upcoming.map(e => [e.cycle, e.status, e.eol]), [['20', 'unsupported', day(24)], ['22', 'supported', day(30)]]);
});

test('C6: declared runtimes too', () => {
	const upcoming = [];
	const found = evaluateRuntimeEol([{ runtime: 'nodejs', version: '20.11.0', source: '.nvmrc', manifestPath: '.nvmrc' }], { nodejs: cycles }, { now: NOW, upcoming });
	assert.deepEqual(found, []);
	assert.deepEqual(upcoming.map(e => [e.cycle, e.status]), [['20', 'unsupported']]);
});

test('C6: findings.json carries them apart, and the watch warns before the date', async () => {
	const upcoming = [];
	await checkEolDeps(new Map([['a', dep('20.11.0')]]), { now: NOW, cycles: { nodejs: cycles }, productFor: () => ({ product: 'nodejs', label: 'Node.js' }), upcoming });
	const doc = buildFindings({ cveMatches: [], eolResults: [], eolUpcoming: upcoming, projectInfo: { name: 'p' } });
	assert.deepEqual(doc.eol, []);
	assert.equal(doc.summary.eol, 0);
	assert.deepEqual(doc.eolUpcoming.map(e => [e.product, e.cycle, e.status, e.supportPhase]), [['Node.js', '20', 'unsupported', 'security-only']]);
	const r = eolEvents({ current: doc, eolAlerted: {}, today: day(0) });
	assert.deepEqual(r.events.map(e => [e.type, e.since]), [['eol-soon', day(24)]]);
	assert.equal(buildFindings({ cveMatches: [], eolResults: [], projectInfo: { name: 'p' } }).eolUpcoming, undefined, 'absent when there is none');
});
