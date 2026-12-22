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

test('C6: scan writes them into findings.json (a declared runtime, offline, from the saved lifecycle data)', t => {
	const fs = require('node:fs'), os = require('node:os'), path = require('node:path'), { spawnSync } = require('node:child_process');
	const home = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-eol-upcoming-'));
	t.after(() => fs.rmSync(home, { recursive: true, force: true }));
	const src = path.join(home, 'src'), out = path.join(home, 'out'), trap = path.join(home, 'offline.cjs');
	fs.mkdirSync(src); fs.mkdirSync(path.join(home, '.vigie-vuln'));
	fs.writeFileSync(path.join(src, '.nvmrc'), '20\n');
	fs.writeFileSync(path.join(src, 'package.json'), JSON.stringify({ name: 'x', version: '1.0.0' }));
	const now = Date.now(), soon = new Date(now + 24 * 86400000).toISOString().slice(0, 10);
	require('../lib/cache/json').save(path.join(home, '.vigie-vuln'), 'eol-cache.json', { meta: { fetchedAt: now }, fetchedAt: { nodejs: now },
		entries: { nodejs: [{ cycle: '20', eol: soon, support: '2025-10-20', latest: '20.19.0' }, { cycle: '24', eol: '2028-04-30', support: '2026-10-20', latest: '24.2.0' }] } });
	require('../lib/cache/db').closeCacheDbs();
	fs.writeFileSync(trap, `require("node:os").homedir = () => ${JSON.stringify(home)};\nglobalThis.fetch = () => { throw Error("unexpected network"); };\n`);
	const run = spawnSync(process.execPath, ['--require', trap, path.join(__dirname, '../vigievuln.js'), 'scan', src, '--offline', '-r', 'json', '-o', out],
		{ encoding: 'utf8', env: { ...process.env, HOME: home, USERPROFILE: home, FORCE_COLOR: '0' }, timeout: 90000 });
	assert.equal(run.status, 0, run.stdout + run.stderr);
	const doc = JSON.parse(fs.readFileSync(path.join(out, 'findings.json'), 'utf8'));
	assert.deepEqual(doc.eol, [], 'not an end-of-life finding (no --eol-support)');
	assert.deepEqual((doc.eolUpcoming || []).map(e => [e.productSlug, e.cycle, e.eol]), [['nodejs', '20', soon]]);
});
