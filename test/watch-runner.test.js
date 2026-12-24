'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { runCli } = require('../lib/watch/runner');

test('a scan child that ignores SIGTERM past its time is killed, and the step fails', async t => {
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-watch-runner-'));
	t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
	const stubborn = path.join(dir, 'stubborn.js');
	fs.writeFileSync(stubborn, "process.on('SIGTERM', () => {}); console.log('ignoring SIGTERM'); setInterval(() => {}, 1000);\n");
	const started = Date.now();
	const result = await runCli(['scan', '.'], { log: path.join(dir, 'check.log'), timeoutMs: 300, graceMs: 300, command: [process.execPath, stubborn] });
	// Windows has no SIGTERM a process could ignore: child.kill('SIGTERM') ends it at once.
	const signal = process.platform === 'win32' ? 'SIGTERM' : 'SIGKILL';
	assert.equal(result.signal, signal);
	assert.equal(result.error, `no result within 1 s (stopped by ${signal})`);
	assert.ok(Date.now() - started < 10000, 'not waited for ever');
});

test('the scans of a check carry the entry\'s report language and template', async t => {
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-watch-runner-lang-'));
	t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
	const fake = path.join(dir, 'fake-cli.js'), argsFile = path.join(dir, 'args.json');
	fs.writeFileSync(fake, `const fs = require('node:fs'), args = process.argv.slice(2);
fs.writeFileSync(${JSON.stringify(argsFile)}, JSON.stringify(args));
const json = args[args.indexOf('--report-json') + 1];
fs.writeFileSync(json, JSON.stringify({ schema: 'fad-findings/1', cve: [], summary: { scanReliable: true } }));`);
	const project = path.join(dir, 'p'); fs.mkdirSync(project);
	const { runScan } = require('../lib/watch/runner');
	const settings = { name: 'p', kind: 'project', source: project, watch: {}, lang: 'fr', reportTemplate: 'atelier-exemple', reportVars: { client: 'ACME' } };
	const r = await runScan(settings, { out: path.join(dir, 'out'), entryDir: dir, command: [process.execPath, fake] });
	assert.equal(r.failure, null);
	const args = JSON.parse(fs.readFileSync(argsFile, 'utf8'));
	const after = flag => args[args.indexOf(flag) + 1];
	assert.equal(after('--lang'), 'fr'); assert.equal(after('--report-template'), 'atelier-exemple'); assert.equal(after('--report-var'), 'client=ACME');
	await runScan({ ...settings, lang: undefined, reportTemplate: undefined, reportVars: undefined }, { out: path.join(dir, 'out'), entryDir: dir, command: [process.execPath, fake] });
	assert.ok(!JSON.parse(fs.readFileSync(argsFile, 'utf8')).some(a => ['--lang', '--report-template', '--report-var'].includes(a)));
});
