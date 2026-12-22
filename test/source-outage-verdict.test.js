'use strict';
// V15 (1.6.0 review): a source the scan asked that did not answer, with no other warning saying it (the
// network ledger's unreported outage), is said, and the banner agrees with the strict gate. Under the
// freshness policy (lib/freshness/requirements.js) EPSS is complementary: its silence is a note, never a
// gap, so the report is complete, the warning a limit, and --fail-on-incomplete passes.
const {test} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const {spawnSync} = require('node:child_process');

test('a complementary enrichment source down online, nothing saved: the report says it and stays complete', t => {
	const root = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-outage-verdict-'));
	t.after(() => fs.rmSync(root, {recursive: true, force: true}));
	const project = path.join(root, 'project'), hook = path.join(root, 'hook.cjs'), out = path.join(root, 'out');
	fs.mkdirSync(project);
	fs.writeFileSync(path.join(project, 'package.json'), JSON.stringify({name: 'fixture', dependencies: {widget: '1.0.0'}}));
	fs.writeFileSync(path.join(project, 'package-lock.json'), JSON.stringify({lockfileVersion: 3, packages: {'': {name: 'fixture', dependencies: {widget: '1.0.0'}}, 'node_modules/widget': {version: '1.0.0'}}}));
	fs.writeFileSync(hook, `
		globalThis.fetch = async (url, init) => {
			const u = new URL(url);
			if (u.hostname === 'registry.npmjs.org') return Response.json({name: 'widget', versions: {'1.0.0': {}}, 'dist-tags': {latest: '1.0.0'}});
			if (u.hostname === 'api.osv.dev') {
				if (u.pathname.endsWith('/querybatch')) return Response.json({results: JSON.parse(init.body).queries.map(() => ({vulns: [{id: 'CVE-2024-12345'}]}))});
				return Response.json({id: 'CVE-2024-12345', summary: 'Example', database_specific: {severity: 'HIGH'},
					affected: [{package: {ecosystem: 'npm', name: 'widget'}, ranges: [{type: 'SEMVER', events: [{introduced: '0'}, {fixed: '2.0.0'}]}]}]});
			}
			if (u.hostname === 'api.first.org') return new Response('down', {status: 503});
			throw Error('Unexpected URL ' + u.hostname);
		};`);
	const store = require('../lib/advisories/store').openAdvisoryStore({cacheDir: path.join(root, '.cache', 'vigie-vuln')});
	store.commit({queries: [{source: 'cveproject', ecosystem: 'npm', name: 'widget', version: '*', ids: [], complete: true, fetchedAt: Date.now()}]});
	store.close();
	const r = spawnSync(process.execPath, ['--require', hook, path.join(__dirname, '..', 'vigievuln.js'), 'scan', project, '--ecosystem', 'npm',
		'-d', 'nvd,euvd,eol,kev,certfr,retire,transitive,all-libs,gcve,nvd-mirror', '--cve-offline', '--no-osv-db', '--no-binaries', '--no-certs', '--retries', '0', '--report-json', '-o', out],
		{cwd: root, env: {HOME: root, USERPROFILE: root, PATH: process.env.PATH}, encoding: 'utf8', timeout: 60000});
	assert.ifError(r.error);
	const report = JSON.parse(fs.readFileSync(path.join(out, 'findings.json'), 'utf8'));
	assert.deepEqual(report.cve.map(f => f.id), ['CVE-2024-12345'], r.stdout + r.stderr);
	const outage = report.warnings.find(w => /^epss: requested source data could not be retrieved/.test(w.message || ''));
	assert.ok(outage, JSON.stringify(report.warnings));
	assert.equal(outage.kind, 'limit');
	assert.equal(outage.affectsCompleteness, false);
	assert.equal(report.verification.state, 'complete');
	assert.deepEqual(report.verification.coordinates, {total: 1, verified: 1, unverified: 0, notCheckable: 0});
	assert.equal(report.summary.scanReliable, true, 'the banner agrees with the strict gate');
	assert.equal(r.status, 0, r.stdout + r.stderr);
	assert.match(r.stdout, /Sources unavailable: epss\./);
	assert.match(r.stdout, /Complete as of \d{4}-\d{2}-\d{2} · 1 package checked/);
	// The strict gate reads the same verification: it passes.
	const strict = spawnSync(process.execPath, ['--require', hook, path.join(__dirname, '..', 'vigievuln.js'), 'scan', project, '--ecosystem', 'npm',
		'-d', 'nvd,euvd,eol,kev,certfr,retire,transitive,all-libs,gcve,nvd-mirror', '--cve-offline', '--no-osv-db', '--no-binaries', '--no-certs', '--retries', '0', '--report-json', '-o', out, '--fail-on-incomplete'],
		{cwd: root, env: {HOME: root, USERPROFILE: root, PATH: process.env.PATH}, encoding: 'utf8', timeout: 60000});
	assert.equal(strict.status, 0, strict.stdout + strict.stderr);
});
