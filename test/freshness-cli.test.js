'use strict';
// The freshness policy end to end, through the CLI, offline (no request is made):
// - a saved cache gives "Complete as of <date>", exit 0, whatever its age;
// - nothing checked gives exit 2 and a written report;
// - an explicit --max-age keeps the results, dates them, and says the user's limit was exceeded;
// - strict makes a partial report exit 2; a package OSV answered "nothing known" for is checked.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { cacheDirOf } = require('./helpers/home-dirs');

const CLI = path.resolve(__dirname, '../vigievuln.js');
const DAY = 864e5;
const QUIET = ['--no-nvd', '--no-epss', '--no-kev', '--no-euvd', '--no-certfr', '--no-gcve', '--no-eol', '--no-retire', '--no-binaries', '--no-certs',
	'--no-hidden-text', '--no-all-libs', '--cve-offline', '--retries', '0'];

function project(t) {
	const root = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-freshness-cli-'));
	const home = path.join(root, 'home'), src = path.join(root, 'project'), out = path.join(root, 'out');
	t.after(() => { require('../lib/cache/db').closeCacheDbs(); fs.rmSync(root, { recursive: true, force: true }); });
	fs.mkdirSync(src, { recursive: true });
	fs.writeFileSync(path.join(src, 'package.json'), JSON.stringify({ name: 'demo', version: '1.0.0', dependencies: { lodahs: '1.0.0', 'left-pad': '1.3.0' } }));
	fs.writeFileSync(path.join(src, 'package-lock.json'), JSON.stringify({ name: 'demo', version: '1.0.0', lockfileVersion: 3, requires: true, packages: {
		'': { name: 'demo', version: '1.0.0', dependencies: { lodahs: '1.0.0', 'left-pad': '1.3.0' } },
		'node_modules/lodahs': { version: '1.0.0', resolved: 'https://registry.npmjs.org/lodahs/-/lodahs-1.0.0.tgz' },
		'node_modules/left-pad': { version: '1.3.0', resolved: 'https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz' } } }));
	// What OSV answered earlier: nothing known for either version (a misspelt package included).
	const save = (names, at) => {
		const store = require('../lib/advisories/store').openAdvisoryStore({ cacheDir: cacheDirOf(home) });
		try { store.commit({ queries: names.map(name => ({ source: 'osv', ecosystem: 'npm', name, version: name === 'lodahs' ? '1.0.0' : '1.3.0', ids: [], fetchedAt: at, complete: true })) }); }
		finally { store.close(); }
	};
	const run = (...args) => {
		fs.rmSync(out, { recursive: true, force: true });
		const env = { ...process.env, HOME: home, USERPROFILE: home };
		for (const k of ['XDG_CONFIG_HOME', 'XDG_CACHE_HOME', 'VIGIEVULN_CONFIG_DIR', 'VIGIEVULN_CACHE_DIR', 'APPDATA', 'LOCALAPPDATA']) delete env[k];
		const r = spawnSync(process.execPath, [CLI, 'scan', src, '--offline', ...QUIET, '-o', out, ...args], { cwd: root, env, encoding: 'utf8', timeout: 60000 });
		assert.ifError(r.error);
		const file = path.join(out, 'findings.json');
		return { ...r, text: (r.stdout + r.stderr).replace(/\x1b\[[0-9;]*m/g, ''), doc: fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, 'utf8')) : null };
	};
	return { save, run };
}

test('offline, nothing saved: nothing checked, exit 2, the report is written and says so', t => {
	const p = project(t);
	const r = p.run();
	assert.equal(r.status, 2, r.text);
	assert.ok(r.doc, 'the report is written');
	assert.equal(r.doc.verification.state, 'partial');
	assert.equal(r.doc.verification.nothingChecked, true);
	assert.equal(r.doc.summary.complete, false);
	assert.match(r.text, /Not checked: 2 of 2 packages \(npm\) — not in the saved data — an absence of findings proves nothing for them/);
	assert.doesNotMatch(r.text, /cancelled|vulnerabilities may be missing|stale/i);
});

test('offline with a saved cache, 25 days old: "Complete as of <date>", exit 0; a misspelt package OSV knows nothing of is checked', t => {
	const p = project(t), at = Date.now() - 25 * DAY;
	p.save(['lodahs', 'left-pad'], at);
	const r = p.run();
	assert.equal(r.status, 0, r.text);
	assert.equal(r.doc.verification.state, 'complete');
	assert.equal(r.doc.verification.coordinates.verified, 2);
	assert.match(r.text, new RegExp(`Complete as of ${new Date(at).toISOString().slice(0, 10)} · 2 packages checked`));
	// Three lines at most, and none of the words withdrawn.
	const statement = r.text.split('\n').filter(l => /Complete as of|Checked as of|Not checked|Not checkable|Complementary/.test(l));
	assert.ok(statement.length >= 1 && statement.length <= 3, statement.join('\n'));
	assert.doesNotMatch(r.text, /\bstale\b|incomplete|may be missing/i);
});

test('an explicit --max-age keeps the results and dates them; the report says the limit asked for was exceeded', t => {
	const p = project(t), at = Date.now() - 2 * DAY;
	p.save(['lodahs', 'left-pad'], at);
	const r = p.run('--max-age', '1d');
	assert.equal(r.status, 0, r.text);
	assert.equal(r.doc.verification.state, 'partial');
	assert.ok(r.doc.verification.unverified.every(g => g.cause === 'expired' && g.explicit));
	assert.match(r.text, /Beyond the limit asked for \(1 h|Beyond the limit asked for \(24 h\)/);
	assert.match(r.text, /results given from the data of/);
	const failing = p.run('--max-age', '1d', '--fail-on-incomplete');
	assert.equal(failing.status, 2, 'the CI recipe: a limit and --fail-on-incomplete');
	assert.ok(failing.doc, 'the report is still written');
	assert.throws(() => require('../lib/freshness/policy').parseDuration('30', '--max-age'));
	const bare = p.run('--max-age', '30');
	assert.equal(bare.status, 2);
	assert.match(bare.text, /--max-age: "30" is not a duration/);
});

test('strict: a partial report exits 2; a complete one exits 0', t => {
	const p = project(t);
	p.save(['left-pad'], Date.now() - 60e3);
	const partial = p.run('--freshness', 'offline', '--fail-on-incomplete');
	assert.equal(partial.status, 2);
	assert.equal(partial.doc.verification.coordinates.unverified, 1);
	p.save(['lodahs'], Date.now() - 60e3);
	const complete = p.run('--fail-on-incomplete');
	assert.equal(complete.status, 0, complete.text);
	assert.equal(complete.doc.verification.state, 'complete');
	// --offline and another strategy contradict each other.
	const both = p.run('--freshness', 'strict');
	assert.equal(both.status, 2);
	assert.match(both.text, /--offline contradicts --freshness strict/);
});
