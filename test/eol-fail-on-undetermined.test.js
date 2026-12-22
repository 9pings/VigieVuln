'use strict';
// scan --fail-on eol: a declared runtime whose end of life cannot be established (no lifecycle
// data, even cached) is a limit stated in the report, and the gate cannot pass: exit 2, as
// system scan does. Never exit 0 as if the runtime had been checked.
const {test} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const {spawnSync} = require('node:child_process');

test('scan --fail-on eol, offline, no lifecycle data: a limit in the report and exit 2', t => {
	const home = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-eol-gate-'));
	t.after(() => fs.rmSync(home, {recursive: true, force: true}));
	const src = path.join(home, 'src'), out = path.join(home, 'out'), trap = path.join(home, 'offline.cjs');
	fs.mkdirSync(src);
	fs.writeFileSync(path.join(src, '.nvmrc'), '14\n');
	fs.writeFileSync(path.join(src, 'package.json'), JSON.stringify({name: 'x', version: '1.0.0'}));
	fs.writeFileSync(trap, `require("node:os").homedir = () => ${JSON.stringify(home)};\nglobalThis.fetch = () => { throw Error("unexpected network"); };\n`);
	const scan = (...extra) => spawnSync(process.execPath, ['--require', trap, path.join(__dirname, '../vigievuln.js'), 'scan', src, '--offline', '-r', 'json', '-o', out, ...extra],
		{encoding: 'utf8', env: {...process.env, HOME: home, USERPROFILE: home, FORCE_COLOR: '0'}, timeout: 90000});
	const run = scan('--fail-on', 'eol');
	assert.ifError(run.error);
	assert.equal(run.status, 2, run.stdout + run.stderr);
	assert.match(run.stdout + run.stderr, /--fail-on eol: the end of life of nodejs could not be established/);
	const json = JSON.parse(fs.readFileSync(path.join(out, 'findings.json'), 'utf8'));
	const text = JSON.stringify(json);
	assert.match(text, /End of life: no lifecycle data for nodejs/);
	assert.equal(json.summary.scanReliable, true, 'a missing end-of-life lookup is a limit, never incompleteness');
	assert.equal(scan().status, 0, 'without --fail-on eol the scan passes');
});

// V6 (1.6.0 review): the same for a framework or library dependency (Express here: endoflife.date
// unreachable, no saved list), and for the PHP runtime a Composer constraint bounds; a development
// dependency is stated, outside the gate.
test('scan --fail-on eol, no lifecycle data for a framework dependency: exit 2; a development one is stated only', t => {
	const home = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-eol-gate-'));
	t.after(() => fs.rmSync(home, {recursive: true, force: true}));
	const hook = path.join(home, 'hook.cjs');
	fs.writeFileSync(hook, `
		globalThis.fetch = async (url, init) => {
			const u = new URL(url);
			if (u.hostname === 'api.osv.dev' && u.pathname.endsWith('/querybatch')) return Response.json({results: JSON.parse(init.body).queries.map(() => ({}))});
			if (u.hostname === 'registry.npmjs.org') return Response.json({name: 'express', versions: {'4.17.1': {}}, 'dist-tags': {latest: '4.17.1'}});
			if (u.hostname === 'repo.packagist.org') return Response.json({packages: {}});
			throw Error('unreachable ' + u.hostname);
		};`);
	// The other advisory source of npm packages: a saved, complete CVE list lookup.
	const store = require('../lib/advisories/store').openAdvisoryStore({cacheDir: path.join(home, '.cache', 'vigie-vuln')});
	store.commit({queries: [{source: 'cveproject', ecosystem: 'npm', name: 'express', version: '*', ids: [], complete: true, fetchedAt: Date.now()}]});
	store.close();
	const project = (name, dev) => {
		const src = path.join(home, name), key = dev ? 'devDependencies' : 'dependencies';
		fs.mkdirSync(src);
		fs.writeFileSync(path.join(src, 'package.json'), JSON.stringify({name, version: '1.0.0', [key]: {express: '4.17.1'}}));
		fs.writeFileSync(path.join(src, 'package-lock.json'), JSON.stringify({name, version: '1.0.0', lockfileVersion: 3, packages: {
			'': {name, version: '1.0.0', [key]: {express: '4.17.1'}}, 'node_modules/express': {version: '4.17.1', ...(dev ? {dev: true} : {})}}}));
		return src;
	};
	const scan = (src, ...extra) => spawnSync(process.execPath, ['--require', hook, path.join(__dirname, '../vigievuln.js'), 'scan', src,
		'-d', 'nvd,euvd,epss,kev,certfr,retire,transitive,all-libs,gcve,nvd-mirror', '--cve-offline', '--no-osv-db', '--no-binaries', '--no-certs', '--retries', '0',
		'-r', 'json', '-o', path.join(src, 'out'), ...extra],
		{encoding: 'utf8', cwd: home, env: {PATH: process.env.PATH, HOME: home, USERPROFILE: home, FORCE_COLOR: '0'}, timeout: 90000});
	const prod = project('prod', false), run = scan(prod, '--fail-on', 'eol');
	assert.ifError(run.error);
	assert.equal(run.status, 2, run.stdout + run.stderr);
	assert.match(run.stdout + run.stderr, /--fail-on eol: the end of life of [^\n]*Express[^\n]* could not be established/i);
	const json = JSON.parse(fs.readFileSync(path.join(prod, 'out', 'findings.json'), 'utf8'));
	assert.match(JSON.stringify(json), /End of life: no lifecycle data for [^"]*Express[^"]*; the end of life of the component is not established/i);
	assert.equal(json.summary.scanReliable, true, 'a limit, not incompleteness');
	assert.equal(scan(prod).status, 0, 'without --fail-on eol the scan passes');
	const devOnly = project('devonly', true), devRun = scan(devOnly, '--fail-on', 'eol');
	assert.equal(devRun.status, 0, devRun.stdout + devRun.stderr);
	assert.match(JSON.stringify(JSON.parse(fs.readFileSync(path.join(devOnly, 'out', 'findings.json'), 'utf8'))), /the end of life of the development component is not established/);
});

test('scan --fail-on eol, offline, a Composer constraint that bounds PHP and no lifecycle data: exit 2', t => {
	const home = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-eol-gate-'));
	t.after(() => fs.rmSync(home, {recursive: true, force: true}));
	const php = path.join(home, 'php'), trap = path.join(home, 'offline.cjs');
	fs.mkdirSync(php);
	fs.writeFileSync(trap, `globalThis.fetch = () => { throw Error("unexpected network"); };\n`);
	fs.writeFileSync(path.join(php, 'composer.json'), JSON.stringify({name: 'a/b', require: {php: '~7.4.0'}}));
	fs.writeFileSync(path.join(php, 'composer.lock'), JSON.stringify({packages: [], 'packages-dev': [], platform: {php: '~7.4.0'}}));
	const scan = (...extra) => spawnSync(process.execPath, ['--require', trap, path.join(__dirname, '../vigievuln.js'), 'scan', php, '--offline', '-r', 'json', '-o', path.join(php, 'out'), ...extra],
		{encoding: 'utf8', env: {PATH: process.env.PATH, HOME: home, USERPROFILE: home, FORCE_COLOR: '0'}, timeout: 90000});
	const run = scan('--fail-on', 'eol');
	assert.equal(run.status, 2, run.stdout + run.stderr);
	assert.match(run.stdout + run.stderr, /the end of life of php could not be established/);
	assert.equal(scan().status, 0);
});
