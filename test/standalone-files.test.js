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
	for (const o of ['--timeout', '--source-timeout', '--freshness', '--refresh-after', '--max-age', '--report-template', '--report-var', '--report-url', '--report-html-legacy']) assert.ok(zsh.includes(`'${o}[`), o);
});

// V1 (1.6.0 review): every module and data file the executable needs is named by a literal require() or
// import(), which bun build --compile bundles; a computed path is missing from the executable (the CWE
// names were, silently). And __dirname, the build machine's path there, is only used where the code
// knows it: the asset door of lib/reports/, or a branch for the executable.
function sourceFiles(dir, out = []) {
	for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
		const file = path.join(dir, entry.name);
		if (entry.isDirectory()) sourceFiles(file, out);
		else if (/\.(c|m)?js$/.test(entry.name) && entry.name !== 'hivex.js') out.push(file);
	}
	return out;
}
const codeOf = file => fs.readFileSync(file, 'utf8').split('\n').map(line => /^\s*(\/\/|\*|\/\*)/.test(line) ? '' : line.replace(/\s\/\/ .*$/, '')).join('\n');
const shipped = () => [path.join(root, 'vigievuln.js'), ...sourceFiles(path.join(root, 'lib')), ...sourceFiles(path.join(root, 'completions'))];

test('V1: every require() and import() of the shipped code names its module literally', () => {
	// The one exception: Node resolves sax beside xml2js; the executable takes the literal require('sax').
	const allowed = [['lib/inventory/package-metadata.js', /process\.versions\.bun \? require\('sax'\) : require\(require\.resolve\('sax'/]];
	const computed = [];
	for (const file of shipped()) {
		const code = codeOf(file), rel = path.relative(root, file).split(path.sep).join('/');
		for (const m of code.matchAll(/(require|import)\s*\(\s*/g)) {
			const before = code.slice(Math.max(0, m.index - 3), m.index);
			if (/[\w$'"`]$/.test(before) || (/\.$/.test(before) && !/\.\.\.$/.test(before))) continue; // x.require(, myrequire(, "require ("
			const rest = code.slice(m.index + m[0].length);
			if (/^(['"])[^'"\n]+\1\s*[,)]/.test(rest)) continue;
			const line = code.slice(0, m.index).split('\n').length, text = code.split('\n')[line - 1];
			if (allowed.some(([f, re]) => f === rel && re.test(text))) continue;
			computed.push(`${rel}:${line}: ${text.trim()}`);
		}
	}
	assert.deepEqual(computed, []);
});

test('V1: __dirname only where the executable is handled (the asset door, a compiled branch)', () => {
	const known = new Set([
		'vigievuln.js', // completions: embedded scripts in the executable
		'lib/artifacts/disk.js', 'lib/watch/runner.js', 'lib/cli-collect.js', // isCompiled() branches
		'lib/providers/retire/scan.js', // the executable runs its bundled retire (chooseRetireLauncher)
		'lib/system-inventory/windows/hive.js', // the WASM file is imported under bun
		// lib/reports/: read through lib/reports/assets.js, embedded in the executable
		'lib/reports/assets.js', 'lib/reports/delta/view.js', 'lib/reports/fleet/index.js', 'lib/reports/html/index.js',
		'lib/reports/status/index.js', 'lib/reports/templates/index.js', 'lib/reports/text/index.js',
	]);
	const users = shipped().filter(file => /\b__dirname\b/.test(codeOf(file))).map(file => path.relative(root, file).split(path.sep).join('/'));
	assert.deepEqual(users.filter(f => !known.has(f)), []);
	// The reports read their files through the door, never fs directly.
	for (const rel of [...known].filter(f => f.startsWith('lib/reports/') && f !== 'lib/reports/assets.js'))
		assert.doesNotMatch(codeOf(path.join(root, rel)), /\bfs\.(readFileSync|existsSync|statSync|readdirSync)\(/, rel);
});

