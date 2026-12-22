'use strict';
// The command-line side of the network budgets and switches: `--timeout` still writes the
// report, `-d` leaves out one source, Freexian through a proxy is not retried twice over.
// Removed and invalid freshness options are refused.
const {test} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const {spawn} = require('node:child_process');
const cli = path.join(__dirname, '..', 'vigievuln.js');

function launch(args, home, extraEnv = {}) {
	return new Promise((resolve, reject) => {
		const started = performance.now();
		const child = spawn(process.execPath, [cli, ...args], {cwd: home, env: {...process.env, HOME: home, USERPROFILE: home, NO_COLOR: '1', FAD_CHECKER_ENV: '', VIGIEVULN_ENV: '', ...extraEnv}});
		let output = '';
		child.stdout.on('data', x => output += x); child.stderr.on('data', x => output += x);
		child.on('error', reject);
		child.on('close', status => resolve({status, output, seconds: (performance.now() - started) / 1000}));
	});
}

test('system scan --timeout writes the report, saying what was not done, when a required source is too slow', async t => {
	const d = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-timeout-'));
	t.after(() => fs.rmSync(d, {recursive: true, force: true}));
	const sbom = path.join(d, 'npm.cdx.json');
	fs.writeFileSync(sbom, JSON.stringify({bomFormat: 'CycloneDX', specVersion: '1.5', components: [{type: 'library', name: 'left-pad', version: '1.3.0', purl: 'pkg:npm/left-pad@1.3.0'}]}));
	const timers = new Set();
	const server = http.createServer((req, res) => {
		let bytes = ''; req.on('data', c => bytes += c);
		req.on('end', () => {
			let body; try { body = JSON.parse(bytes); } catch { res.writeHead(400).end(); return; }
			if (body.provider !== 'osv') { res.writeHead(404).end(); return; }
			// OSV, the one required source of an npm package, answers far too late for the budget.
			const timer = setTimeout(() => { timers.delete(timer); if (!res.destroyed) res.writeHead(404).end(); }, 8000);
			timers.add(timer);
		});
	});
	await new Promise(r => server.listen(0, '127.0.0.1', r));
	t.after(() => { for (const timer of timers) clearTimeout(timer); server.closeAllConnections?.(); return new Promise(r => server.close(r)); });
	const url = `http://127.0.0.1:${server.address().port}`, cfg = path.join(d, 'config.json'), out = path.join(d, 'report');
	fs.writeFileSync(cfg, JSON.stringify({sourceProfile: 'proxy', proxyCache: url}));
	const run = await launch(['system', 'scan', sbom, '--sbom', '--config', cfg, '--allow-insecure-http', '--cache-dir', path.join(d, 'cache'),
		'--timeout', '3s', '-r', 'json', '-o', out], d);
	// Nothing at all could be checked: the report is written all the same, and the exit code is 2.
	assert.equal(run.status, 2, run.output);
	assert.match(run.output, /Exit code 2: no package could be checked/);
	assert.doesNotMatch(run.output, /Scan cancelled|Scan annulé/);
	assert.ok(run.seconds < 8, `the scan stopped at its budget (${run.seconds.toFixed(1)} s)`);
	assert.match(run.output, /Time budget: the scan time budget \(--timeout 3s\) is spent/);
	const doc = JSON.parse(fs.readFileSync(path.join(out, 'findings.json'), 'utf8'));
	assert.equal(doc.verification.state, 'partial');
	assert.equal(doc.verification.nothingChecked, true);
	assert.equal(doc.summary.complete, false);
	const unit = doc.verification.units.find(u => u.id === 'left-pad@1.3.0');
	assert.deepEqual([unit.state, unit.cause], ['unverified', 'time-budget'], JSON.stringify(doc.verification.units));
	assert.match(run.output, /Not checked: 1 of 1 package .*time budget spent/);
	const budget = doc.warnings.find(w => w.reason === 'time-budget');
	assert.ok(budget, JSON.stringify(doc.warnings));
	assert.match(budget.message, /lookup\(s\) were not made \((?:[a-z]+ \d+, )*osv \d+/);
});

test('system scan refuses an unknown -d source and invalid durations', async t => {
	const d = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-switch-'));
	t.after(() => fs.rmSync(d, {recursive: true, force: true}));
	const sbom = path.join(d, 'npm.cdx.json');
	fs.writeFileSync(sbom, JSON.stringify({bomFormat: 'CycloneDX', specVersion: '1.5', components: []}));
	const unknown = await launch(['system', 'scan', sbom, '--sbom', '--offline', '--no-report', '-d', 'freexain'], d);
	assert.notEqual(unknown.status, 0);
	assert.match(unknown.output, /unknown -d\/--disable source "freexain"/);
	const duration = await launch(['system', 'scan', sbom, '--sbom', '--no-report', '--timeout', 'soon'], d);
	assert.notEqual(duration.status, 0);
	assert.match(duration.output, /--timeout expects a duration/);
	const unit = await launch(['system', 'scan', sbom, '--sbom', '--offline', '--no-report', '--max-age', '30'], d);
	assert.notEqual(unit.status, 0);
	assert.match(unit.output, /--max-age: "30" is not a duration: write it with its unit/);
	// --reuse-cache was never released: it is gone (the cached strategy is --freshness cached).
	const removed = await launch(['scan', d, '--reuse-cache', '--no-report'], d);
	assert.notEqual(removed.status, 0);
	assert.match(removed.output, /unknown option '--reuse-cache'/);
	const both = await launch(['scan', d, '--offline', '--force-update', '--no-report'], d);
	assert.notEqual(both.status, 0);
	assert.match(both.output, /--force-update requires an online scan/);
});

test('-d freexian leaves out the Freexian consultations only, as a limit', async () => {
	const {applySystemDisable} = require('../lib/system-inventory/source-switches');
	const options = applySystemDisable({disable: 'freexian,epss'});
	assert.deepEqual(options.disabledSources.sort(), ['freexian-ela', 'freexian-release-evidence', 'freexian-tracker']);
	assert.equal(options.epss, false);
	const {assessDistributionSources} = require('../lib/system-inventory/distribution-sources');
	const ran = [];
	const adapter = id => ({id, supports: () => true, async assess() { ran.push(id); return {matches: [], observations: [], coverage: [{source: id, execution: 'completed', result: 'consulted'}], warnings: []}; }});
	const result = await assessDistributionSources({distribution: {id: 'debian', versionId: '11', codename: 'bullseye'}, packages: []},
		{...options, distributionSourceAdapters: [adapter('freexian-tracker'), adapter('freexian-ela'), adapter('debian-security-tracker-history')]});
	assert.deepEqual(ran, ['debian-security-tracker-history']);
	const skipped = result.coverage.filter(c => c.result === 'not-consulted');
	assert.deepEqual(skipped.map(c => c.source).sort(), ['freexian-ela', 'freexian-tracker']);
	assert.ok(skipped.every(c => c.kind === 'limit' && c.expected === false && require('../lib/scan/reliability').checkKind(c) !== 'failure'));
	const refined = await require('../lib/system-inventory/distribution-sources').refineFreexianEvidence({assessments: [], observations: []}, {distribution: {id: 'debian'}}, options);
	assert.equal(refined.coverage[0].result, 'not-consulted');
});
