'use strict';
// An unset CI variable expands to an empty value (`--fail-on "$LEVEL"`): a usage error, never a gate or a
// bound silently switched off (third review, finding 20).
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const CLI = path.join(__dirname, '..', 'vigievuln.js');
function project(t) {
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-empty-option-'));
	t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
	fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'p', dependencies: {} }));
	return dir;
}
const run = args => spawnSync(process.execPath, [CLI, ...args], { encoding: 'utf8', env: { ...process.env, NO_COLOR: '1' }, timeout: 60000 });

for (const [option, pattern] of [['--fail-on', /--fail-on/], ['--max-advisory-age', /--max-advisory-age/]]) {
	test(`scan ${option} "" is a usage error`, t => {
		const dir = project(t);
		const r = run(['scan', dir, '--offline', '--no-report', option, '']);
		assert.equal(r.status, 2, r.stdout + r.stderr);
		assert.match(r.stderr, pattern);
		assert.match(r.stderr, /empty/);
	});
	test(`system scan ${option} "" is a usage error`, t => {
		const dir = project(t);
		const r = run(['system', 'scan', dir, '--offline', option, '']);
		assert.equal(r.status, 2, r.stdout + r.stderr);
		assert.match(r.stderr, pattern);
	});
}
