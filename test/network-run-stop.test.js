'use strict';
// V10 (1.6.0 review): the project scan stops its network run (resume watch, circuits) when it ends, as
// system scan does; before, only cli-image.js called stop().
const {test} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const {spawnSync} = require('node:child_process');

test('scan stops its network run when it ends', t => {
	const home = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-network-stop-'));
	t.after(() => fs.rmSync(home, {recursive: true, force: true}));
	const src = path.join(home, 'src'), hook = path.join(home, 'hook.cjs');
	fs.mkdirSync(src);
	fs.writeFileSync(path.join(src, 'package.json'), JSON.stringify({name: 'x', version: '1.0.0'}));
	fs.writeFileSync(hook, `
		const run = require(${JSON.stringify(path.join(__dirname, '..', 'lib', 'scan', 'network-run.js'))});
		const start = run.startNetworkRun;
		run.startNetworkRun = (...args) => { const r = start(...args), stop = r.stop; r.stop = () => { process.stderr.write('NETWORK-RUN-STOPPED\\n'); return stop(); }; return r; };
		globalThis.fetch = async () => { throw Error('network'); };`);
	const r = spawnSync(process.execPath, ['--require', hook, path.join(__dirname, '..', 'vigievuln.js'), 'scan', src, '-r', 'json', '-o', path.join(home, 'out'), '--retries', '0'],
		{encoding: 'utf8', env: {PATH: process.env.PATH, HOME: home, USERPROFILE: home, FORCE_COLOR: '0'}, timeout: 90000});
	assert.ifError(r.error);
	assert.match(r.stderr, /NETWORK-RUN-STOPPED/, r.stdout + r.stderr);
});
