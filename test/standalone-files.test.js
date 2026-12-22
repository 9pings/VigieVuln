'use strict';
// F1: the standalone executable (bun build --compile) reads no package file through __dirname, which
// names the build machine there: what it needs is required (bundled) or embedded (import … with { type: 'file' }).
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const root = path.join(__dirname, '..');

test('the completion scripts are embedded, every one of them', () => {
	const listed = [...fs.readFileSync(path.join(root, 'completions', 'files.mjs'), 'utf8').matchAll(/from '\.\/(vigievuln\.[a-z]+)'/g)].map(m => m[1]).sort();
	assert.deepEqual(listed, fs.readdirSync(path.join(root, 'completions')).filter(f => f.startsWith('vigievuln.')).sort());
	const source = fs.readFileSync(path.join(root, 'vigievuln.js'), 'utf8');
	assert.match(source, /require\("\.\/completions\/files\.mjs"\)/);
});

test('the typosquat list is required, not read through __dirname (it was empty in the executable)', () => {
	const source = fs.readFileSync(path.join(root, 'lib', 'findings', 'malware.js'), 'utf8');
	assert.doesNotMatch(source.replace(/\/\/.*$/gm, ''), /__dirname/);
	const { loadPopular } = require('../lib/findings/malware');
	assert.ok(loadPopular().npm.has('express'));
});

test('--completion prints the script, refuses an unknown or path-like shell', () => {
	const { spawnSync } = require('node:child_process');
	const run = args => spawnSync(process.execPath, [path.join(root, 'vigievuln.js'), ...args], { encoding: 'utf8', env: { ...process.env, NO_COLOR: '1' } });
	assert.match(run(['--completion', 'bash']).stdout, /complete/);
	for (const shell of ['fish', '../package']) { const r = run(['--completion', shell]); assert.equal(r.status, 1); assert.match(r.stderr, /not available/); }
});

test('F16: the completion scripts offer the options of 1.6 (bash: every scan and system scan option)', () => {
	const src = fs.readFileSync(path.join(root, 'vigievuln.js'), 'utf8') + fs.readFileSync(path.join(root, 'lib', 'cli-image.js'), 'utf8');
	const options = new Set([...src.matchAll(/(?:\.option|new Option)\(\s*["'](?:-\w, )?(--[a-z0-9-]+)/g)].map(m => m[1]));
	const bash = fs.readFileSync(path.join(root, 'completions', 'vigievuln.bash'), 'utf8'), zsh = fs.readFileSync(path.join(root, 'completions', 'vigievuln.zsh'), 'utf8');
	const words = new Set(bash.match(/opts="([^"]*)"/)[1].split(/\s+/));
	assert.deepEqual([...options].filter(o => !words.has(o)), []);
	for (const o of ['--timeout', '--source-timeout', '--reuse-cache', '--report-template', '--report-var', '--report-url', '--report-html-legacy']) assert.ok(zsh.includes(`'${o}[`), o);
});
