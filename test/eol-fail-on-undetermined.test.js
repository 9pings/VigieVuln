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
