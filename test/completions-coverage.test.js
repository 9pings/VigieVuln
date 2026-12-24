'use strict';
// The shell completions name every long option the commands show in their help (third review, finding 20:
// zsh lacked most of them), and the zsh specification names each option once (_arguments refuses a doubled one).
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const CLI = path.join(__dirname, '..', 'vigievuln.js');
const read = shell => fs.readFileSync(path.join(__dirname, '..', 'completions', `vigievuln.${shell}`), 'utf8');
const HELPS = [['--help-all'], ['system', 'scan', '--help'], ['system', 'collect', '--help'], ['diff', '--help'], ['report', 'render', '--help'], ['serve-cache', '--help'],
	// The watch commands (review r4: none of their options was completed).
	...['list', 'add', 'update', 'rm', 'check', 'show', 'schedule', 'defaults', 'serve'].map(c => ['watch', c, '--help']),
	...['list', 'add', 'update', 'rm', 'check', 'collect', 'show', 'schedule', 'defaults', 'hooks', 'serve'].map(c => ['system', 'watch', c, '--help'])];
// Accepted without being shown: the options 1.5 published, for this minor version (lib/freshness/options.js), the
// internal source argument, and `project push` (its own parser).
const HIDDEN = new Set(['--advisory-query-ttl', '--cve-offline', '--cve-refresh', '--force-update', '--gcve-offline', '--max-advisory-age', '--no-reuse-stable-advisories',
	'--osv-db-refresh', '--retire-refresh', '--reuse-stable-advisories', '--stable-advisory-age-days', '--src', '--id', '--name']);

test('bash and zsh complete every long option of the help texts', () => {
	const shown = new Set();
	for (const args of HELPS) {
		const r = spawnSync(process.execPath, [CLI, ...args], { encoding: 'utf8', env: { ...process.env, COLUMNS: '400', NO_COLOR: '1' } });
		assert.equal(r.status, 0, args.join(' ') + r.stderr);
		for (const m of r.stdout.matchAll(/^\s+(?:-[a-zA-Z], )?(--[a-z0-9-]+)/gm)) shown.add(m[1]);
	}
	assert.ok(shown.size > 150, `${shown.size} options read from the help texts`);
	for (const shell of ['bash', 'zsh']) {
		const named = new Set(read(shell).match(/--[a-z0-9-]+/g));
		assert.deepEqual([...shown].filter(o => !named.has(o)).sort(), [], `${shell} lacks them`);
		// Never an option no command has (bash offered --export, removed with the one-shot watch upload).
		assert.deepEqual([...named].filter(o => !shown.has(o) && !HIDDEN.has(o)).sort(), [], `${shell} offers options that do not exist`);
	}
});

test('each zsh option specification is well formed and names its options once', () => {
	const specs = read('zsh').split('\n').filter(l => /^\t\t['(]/.test(l)).map(l => l.trim());
	const count = new Map();
	for (const s of specs) {
		// A description may hold brackets only escaped (`\[family|source=\]duration`): zsh reads them as text.
		const brace = /^'\([^)]*\)'\{([^}]*)\}'\[(?:[^[\]'\\]|\\[[\]])*\][^']*'$/.exec(s), one = /^'(-{1,2}[a-zA-Z0-9-]+)\[(?:[^[\]'\\]|\\[[\]])*\][^']*'$/.exec(s);
		assert.ok(brace || one, `malformed: ${s}`);
		for (const name of brace ? brace[1].split(',') : [one[1]]) count.set(name, (count.get(name) || 0) + 1);
	}
	assert.deepEqual([...count].filter(([, n]) => n > 1), []);
	// Without a rest specification _arguments completes no option after a command word (`vigievuln scan . --<Tab>`).
	assert.match(read('zsh'), /_arguments \$opts '\*:path:_files'/);
});
