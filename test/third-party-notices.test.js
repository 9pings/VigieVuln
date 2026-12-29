'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
const { spawnSync } = require('node:child_process');
const { collectThirdPartyNotices } = require('../scripts/gen-third-party-notices');
const { renderThirdPartyNotices } = require('../lib/reports/third-party-notices');
const data = require('../data/third-party-notices.json');
const cli = path.join(__dirname, '..', 'vigievuln.js');

test('the committed notices match the lockfile and the installed packages', () => {
	assert.deepEqual(collectThirdPartyNotices(), data, 'dependencies changed: run `npm run notices` and commit data/third-party-notices.json');
});

test('every runtime package of the lockfile is listed with a license text, and no development package', () => {
	const lock = require('../package-lock.json').packages;
	const runtime = Object.entries(lock).filter(([location, entry]) => location && !entry.dev).map(([location, entry]) => `${location.split('node_modules/').pop()}@${entry.version}`).sort();
	// hivex is built into the repository (lib/system-inventory/windows/hivex/), not installed by npm.
	// So is the subset of Noto Color Emoji that draws the signs of the severity scale (tools/sign-font/build.py).
	const hivex = require('../lib/system-inventory/windows/hivex/BUILD.json'), signs = require('../lib/reports/templates/sign-font.BUILD.json'), moved = require('../data/maven-relocations.json');
	assert.deepEqual(data.packages.map(p => `${p.name}@${p.version}`).sort(), [...runtime, `hivex@${hivex.version}`, `${signs.name}@${signs.version}`, `${moved.name}@${moved.version}`].sort());
	assert.equal(data.packages.find(p => p.name === signs.name).license, 'OFL-1.1');
	assert.equal(data.packages.find(p => p.name === 'hivex').license, 'LGPL-2.1-only');
	assert.ok(runtime.length > 20);
	for (const [location, entry] of Object.entries(lock)) if (entry.dev) assert.ok(!data.packages.some(p => p.name === location.split('node_modules/').pop()), location);
	const used = new Set();
	for (const pkg of data.packages) {
		assert.ok(pkg.license && pkg.files.length, pkg.name);
		for (const file of pkg.files) { assert.ok(typeof data.texts[file.text] === 'string' && data.texts[file.text].trim().length > 40, `${pkg.name}/${file.name}`); used.add(file.text); }
	}
	assert.equal(used.size, data.texts.length, 'no text without a package');
});

test('the rendered text names each package above its own license text', () => {
	const text = renderThirdPartyNotices('9.9.9');
	assert.match(text, /^VigieVuln 9\.9\.9 — third-party notices\n/);
	for (const pkg of data.packages) for (const file of pkg.files) {
		const heading = text.indexOf(`${pkg.name} ${pkg.version} (${pkg.license}) — ${file.name}`), body = text.indexOf(data.texts[file.text].trimEnd());
		assert.ok(heading >= 0 && body > heading, `${pkg.name}/${file.name}`);
		// Nothing but package headings and the rule separate a heading from its text.
		assert.doesNotMatch(text.slice(heading, body), /\n\n\S/, `${pkg.name}/${file.name}`);
	}
	// A text shared by several packages is printed once.
	const apache = data.texts.findIndex(t => /Apache License\s+Version 2\.0/.test(t) && data.packages.filter(p => p.files.some(f => f.text === data.texts.indexOf(t))).length > 1);
	assert.ok(apache >= 0);
	assert.equal(text.split(data.texts[apache].trimEnd()).length - 1, 1);
	for (const phrase of [/Redistributions in binary form must reproduce/, /Permission is hereby granted, free of charge/, /Blue Oak Model License/, /GNU LESSER GENERAL PUBLIC LICENSE/, /unRAR/i, /Bun runtime/])
		assert.match(text, phrase);
});

test('--third-party-notices prints the text and exits without touching the cache or configuration', t => {
	const home = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-notices-'));
	t.after(() => fs.rmSync(home, { recursive: true, force: true }));
	const env = { ...process.env, HOME: home, USERPROFILE: home };
	const version = require('../package.json').version;
	for (const args of [['--third-party-notices'], ['scan', '--third-party-notices'], ['system', 'scan', '--third-party-notices']]) {
		const run = spawnSync(process.execPath, [cli, ...args], { env, encoding: 'utf8', maxBuffer: 16 * 1024 * 1024 });
		assert.equal(run.status, 0, run.stderr);
		assert.equal(run.stderr, '');
		assert.equal(run.stdout, renderThirdPartyNotices(version) + '\n', args.join(' '));
	}
	assert.deepEqual(fs.readdirSync(home), [], 'no cache or configuration directory is created');
	// It manages the tool, not a scan: listed by --help-all, like --completion.
	assert.match(spawnSync(process.execPath, [cli, '--help-all'], { env, encoding: 'utf8' }).stdout, /--third-party-notices\s+print the licenses and notices/);
});
