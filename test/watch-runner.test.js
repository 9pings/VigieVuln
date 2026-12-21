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
	assert.equal(result.signal, 'SIGKILL');
	assert.match(result.error, /^no result within 1 s \(stopped by SIGKILL\)$/);
	assert.ok(Date.now() - started < 10000, 'not waited for ever');
});
