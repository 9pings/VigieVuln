'use strict';
// The home migration (lib/cache/migration.js) never moves a folder into itself nor deletes the
// directory the overrides chose, never runs for a home whose old folders belong to another user (root
// with the user's HOME), and a start-up that cannot use its directories says which variable to set.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const dirs = require('../lib/cache/directory');
const { migrateHome } = require('../lib/cache/migration');

const CLI = path.join(__dirname, '..', 'vigievuln.js');
const posix = { skip: process.platform === 'win32' && 'POSIX paths and modes' };
const asRoot = { skip: (process.platform === 'win32' && 'POSIX paths and modes') || (process.getuid?.() === 0 && 'permissions do not apply to root') };

function home(t) {
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-home-guards-'));
	t.after(() => { dirs.resetPostponed(); fs.chmodSync(dir, 0o700); fs.rmSync(dir, { recursive: true, force: true }); });
	return dir;
}
const write = (file, text, mode) => { fs.mkdirSync(path.dirname(file), { recursive: true }); fs.writeFileSync(file, text, mode ? { mode } : undefined); };
const read = file => fs.readFileSync(file, 'utf8');
function snapshot(dir) {
	const out = {};
	const walk = rel => { for (const name of fs.readdirSync(path.join(dir, rel))) { const key = path.join(rel, name), file = path.join(dir, key); if (fs.lstatSync(file).isDirectory()) walk(key); else out[key] = read(file); } };
	walk('');
	return out;
}
// What a user who wants the old place keeps there: the 1.6 layout inside ~/.vigie-vuln.
function oldPlaceInUse(h) {
	const root = path.join(h, '.vigie-vuln');
	write(path.join(root, 'config.json'), '{"nvd_api_key":"k"}', 0o600);
	write(path.join(root, 'cache.sqlite'), 'sqlite-main');
	write(path.join(root, 'watch', 'projects', 'web', 'settings.json'), '{"name":"web"}');
	write(path.join(root, 'session', 'account-session.json'), '{"token":"t"}', 0o600);
	write(path.join(root, 'proxy-scopes', 'abc', 'origin.json'), '{"origin":"https://proxy.example"}');
	write(path.join(root, 'serve-cache', 'cache.sqlite'), 'served');
	return root;
}

test('R6: both overrides on ~/.vigie-vuln: nothing moved onto itself, nothing deleted, at every run', posix, t => {
	const h = home(t), root = oldPlaceInUse(h), before = snapshot(root), lines = [];
	const env = { VIGIEVULN_CONFIG_DIR: root, VIGIEVULN_CACHE_DIR: root };
	for (let run = 0; run < 3; run++) {
		const result = migrateHome({ homeDir: h, env, platform: 'linux', notify: l => lines.push(l) });
		assert.deepEqual([result.moved, result.removed, result.setAside], [[], [], []], `run ${run}`);
	}
	assert.deepEqual(snapshot(root), before, 'the session and the proxy caches are still there');
	assert.ok(!fs.existsSync(root + '.migrating'));
	assert.deepEqual(lines, []);
});

test('R6: the cache override on ~/.vigie-vuln: the configuration moves out, the cache and its proxy caches stay', posix, t => {
	const h = home(t), root = oldPlaceInUse(h), lines = [];
	fs.rmSync(path.join(root, 'session'), { recursive: true });
	const env = { VIGIEVULN_CACHE_DIR: root }, config = path.join(h, '.config', 'vigie-vuln');
	migrateHome({ homeDir: h, env, platform: 'linux', notify: l => lines.push(l) });
	assert.equal(read(path.join(config, 'config.json')), '{"nvd_api_key":"k"}');
	assert.equal(read(path.join(config, 'watch', 'projects', 'web', 'settings.json')), '{"name":"web"}');
	assert.equal(read(path.join(root, 'cache.sqlite')), 'sqlite-main');
	assert.equal(read(path.join(root, 'proxy-scopes', 'abc', 'origin.json')), '{"origin":"https://proxy.example"}');
	assert.equal(read(path.join(root, 'serve-cache', 'cache.sqlite')), 'served');
	assert.ok(!fs.existsSync(root + '.migrating'));
	assert.doesNotMatch(lines.join('\n'), /removed/);
	const again = snapshot(root), later = [];
	const result = migrateHome({ homeDir: h, env, platform: 'linux', notify: l => later.push(l) });
	assert.deepEqual([result.moved, result.removed], [[], []]);
	assert.deepEqual(snapshot(root), again);
	assert.deepEqual(later, []);
});

test('R6: an override on another old folder (the session folder, the proxy folders, ~/.fad-checker) keeps it', posix, t => {
	const h = home(t);
	write(path.join(h, '.vigievuln', 'session', 'account-session.json'), '{"token":"t"}', 0o600);
	write(path.join(h, '.vigievuln', 'config.json'), '{"a":1}');
	write(path.join(h, '.vigie-vuln-proxy-cache', 'serve-cache', 'cache.sqlite'), 'served');
	write(path.join(h, '.vigie-vuln-proxy-cache', 'cache.sqlite'), 'mine');
	const env = { VIGIEVULN_CONFIG_DIR: path.join(h, '.vigievuln'), VIGIEVULN_CACHE_DIR: path.join(h, '.vigie-vuln-proxy-cache') };
	const before = snapshot(h);
	migrateHome({ homeDir: h, env, platform: 'linux', notify: () => {} });
	assert.deepEqual(snapshot(h), before);
	const fad = home(t);
	write(path.join(fad, '.fad-checker', 'config.json'), '{"b":2}');
	const fadBefore = snapshot(fad);
	migrateHome({ homeDir: fad, env: { VIGIEVULN_CONFIG_DIR: path.join(fad, '.fad-checker') }, platform: 'linux', notify: () => {} });
	assert.equal(read(path.join(fad, '.fad-checker', 'config.json')), '{"b":2}');
	assert.deepEqual(Object.keys(snapshot(fad)).filter(k => k.startsWith('.fad-checker')), Object.keys(fadBefore));
});

test('R10: old folders that belong to another user (root with the user\'s HOME): nothing moved, nothing created', posix, t => {
	const h = home(t), lines = [];
	write(path.join(h, '.vigie-vuln', 'config.json'), '{"nvd_api_key":"k"}', 0o600);
	write(path.join(h, '.vigie-vuln', 'cache.sqlite'), 'sqlite-main');
	const owner = fs.statSync(path.join(h, '.vigie-vuln')).uid;
	const result = migrateHome({ homeDir: h, env: {}, platform: 'linux', uid: owner + 1, notify: l => lines.push(l) });
	assert.deepEqual([result.moved, result.removed], [[], []]);
	assert.ok(result.postponed.length);
	assert.deepEqual(fs.readdirSync(h), ['.vigie-vuln'], 'no directory created in that home');
	assert.match(lines.join('\n'), /belongs? to another user/);
	// This run reads them where they are.
	assert.equal(dirs.configFile({ home: h, env: {}, platform: 'linux' }), path.join(h, '.vigie-vuln', 'config.json'));
});

test('R10, R20: a directory that cannot be used stops the start-up with a message naming the variables, never a raw stack', asRoot, t => {
	const h = home(t);
	const env = { ...process.env, HOME: h, USERPROFILE: h, NO_COLOR: '1' };
	for (const key of [...dirs.ENV_KEYS, 'VIGIEVULN_STATE_DIR', 'XDG_STATE_HOME']) delete env[key];
	// The cache directory unreadable (created by root at mode 0700).
	fs.mkdirSync(path.join(h, '.cache', 'vigie-vuln'), { recursive: true });
	fs.chmodSync(path.join(h, '.cache', 'vigie-vuln'), 0o000);
	t.after(() => { try { fs.chmodSync(path.join(h, '.cache', 'vigie-vuln'), 0o700); } catch { /* replaced by the test */ } });
	let r = spawnSync(process.execPath, [CLI, 'config', 'show'], { env, encoding: 'utf8' });
	assert.equal(r.status, 2, r.stderr);
	assert.match(r.stderr, /VIGIEVULN_CACHE_DIR/);
	assert.doesNotMatch(r.stderr, /\n\s+at /, 'no stack');
	fs.chmodSync(path.join(h, '.cache', 'vigie-vuln'), 0o700);
	// A link in place of the cache directory.
	fs.rmSync(path.join(h, '.cache', 'vigie-vuln'), { recursive: true });
	fs.mkdirSync(path.join(h, 'elsewhere'));
	fs.symlinkSync(path.join(h, 'elsewhere'), path.join(h, '.cache', 'vigie-vuln'));
	r = spawnSync(process.execPath, [CLI, 'config', 'show'], { env, encoding: 'utf8' });
	assert.equal(r.status, 2, r.stderr);
	assert.match(r.stderr, /VIGIEVULN_CACHE_DIR/);
	assert.doesNotMatch(r.stderr, /\n\s+at /);
	fs.rmSync(path.join(h, '.cache', 'vigie-vuln'));
	// The configuration unreadable: said, not read as empty.
	fs.mkdirSync(path.join(h, '.config', 'vigie-vuln'), { recursive: true });
	write(path.join(h, '.config', 'vigie-vuln', 'config.json'), '{"nvd_api_key":"k"}', 0o600);
	fs.chmodSync(path.join(h, '.config', 'vigie-vuln', 'config.json'), 0o000);
	t.after(() => { try { fs.chmodSync(path.join(h, '.config', 'vigie-vuln', 'config.json'), 0o600); } catch { /* removed */ } });
	r = spawnSync(process.execPath, [CLI, 'config', 'show'], { env, encoding: 'utf8' });
	assert.equal(r.status, 2, r.stdout + r.stderr);
	assert.match(r.stderr, /VIGIEVULN_CONFIG_DIR/);
	assert.doesNotMatch(r.stdout, /^\{\}/m);
	// An unwritable home: the directories cannot be created.
	const h2 = home(t);
	fs.chmodSync(h2, 0o500);
	r = spawnSync(process.execPath, [CLI, 'config', 'show'], { env: { ...env, HOME: h2, USERPROFILE: h2 }, encoding: 'utf8' });
	fs.chmodSync(h2, 0o700);
	assert.equal(r.status, 2, r.stderr);
	assert.match(r.stderr, /VIGIEVULN_CACHE_DIR/);
	assert.doesNotMatch(r.stderr, /\n\s+at /);
});

// Review r4, finding 10.
test('a home reached through a link, the overrides given by its real path: the folder in use is kept, at every run', posix, t => {
	const h = home(t), real = path.join(h, 'var-home'), link = path.join(h, 'home');
	fs.mkdirSync(real); fs.symlinkSync(real, link);
	const root = oldPlaceInUse(real), before = snapshot(root), lines = [];
	const env = { VIGIEVULN_CONFIG_DIR: root, VIGIEVULN_CACHE_DIR: root };
	for (let run = 0; run < 2; run++) {
		const result = migrateHome({ homeDir: link, env, platform: 'linux', notify: l => lines.push(l) });
		assert.deepEqual([result.moved, result.removed, result.setAside], [[], [], []], `run ${run}`);
	}
	assert.deepEqual(snapshot(root), before, 'the session and the proxy caches are still there');
	assert.deepEqual(lines, [], 'no "moved" line at every run');
});

test('overrides on ~/.vigie-vuln one run, gone the next (cron, an IDE): the session and the proxy caches kept there move, never deleted', posix, t => {
	const h = home(t), root = oldPlaceInUse(h);
	migrateHome({ homeDir: h, env: { VIGIEVULN_CONFIG_DIR: root, VIGIEVULN_CACHE_DIR: root }, platform: 'linux', notify: () => {} });
	const result = migrateHome({ homeDir: h, env: {}, platform: 'linux', notify: () => {} });
	const config = path.join(h, '.config', 'vigie-vuln'), cache = path.join(h, '.cache', 'vigie-vuln');
	assert.equal(read(path.join(config, 'session', 'account-session.json')), '{"token":"t"}');
	assert.equal(fs.statSync(path.join(config, 'session')).mode & 0o777, 0o700);
	assert.equal(read(path.join(cache, 'proxy-scopes', 'abc', 'origin.json')), '{"origin":"https://proxy.example"}');
	assert.equal(read(path.join(cache, 'serve-cache', 'cache.sqlite')), 'served');
	assert.equal(read(path.join(cache, 'cache.sqlite')), 'sqlite-main');
	assert.ok(!fs.existsSync(root) && !fs.existsSync(root + '.migrating'));
	assert.deepEqual(result.removed, [root]);
});

test('VIGIEVULN_CACHE_DIR=~/.vigievuln: that folder is never moved nor deleted; only its account session moves', posix, t => {
	const h = home(t), folder = path.join(h, '.vigievuln');
	write(path.join(folder, 'account-session.json'), '{"token":"t"}', 0o600);
	write(path.join(folder, 'other-cache-file'), 'cache');
	const env = { VIGIEVULN_CACHE_DIR: folder };
	for (let run = 0; run < 2; run++) {
		migrateHome({ homeDir: h, env, platform: 'linux', notify: () => {} });
		write(path.join(folder, 'proxy-scopes', 'scope-db'), 's');
		assert.equal(read(path.join(folder, 'other-cache-file')), 'cache', `run ${run}`);
		assert.equal(read(path.join(folder, 'proxy-scopes', 'scope-db')), 's');
	}
	const session = path.join(h, '.config', 'vigie-vuln', 'session', 'account-session.json');
	assert.equal(read(session), '{"token":"t"}');
	assert.equal(fs.statSync(session).mode & 0o777, 0o600);
	assert.ok(!fs.existsSync(path.join(folder, 'account-session.json')));
});

test('a relative link (stow) is written again from its new place; one into the folder the move removes is refused, said, and still read', posix, t => {
	const h = home(t);
	write(path.join(h, 'dotfiles', 'vv.json'), '{"nvd_api_key":"k"}');
	fs.mkdirSync(path.join(h, '.vigie-vuln'));
	fs.symlinkSync('../dotfiles/vv.json', path.join(h, '.vigie-vuln', 'config.json'));
	write(path.join(h, 'shared', 's.json'), '{"s":1}');
	fs.mkdirSync(path.join(h, '.vigie-vuln', 'watch', 'projects'), { recursive: true });
	fs.symlinkSync('../../../shared/s.json', path.join(h, '.vigie-vuln', 'watch', 'projects', 's.json'));
	migrateHome({ homeDir: h, env: {}, platform: 'linux', notify: () => {} });
	const config = path.join(h, '.config', 'vigie-vuln');
	assert.equal(read(path.join(config, 'config.json')), '{"nvd_api_key":"k"}', 'the link still reaches its file');
	assert.ok(!path.isAbsolute(fs.readlinkSync(path.join(config, 'config.json'))), 'relative still');
	assert.equal(read(path.join(config, 'watch', 'projects', 's.json')), '{"s":1}');
	const other = home(t), lines = [];
	write(path.join(other, '.vigie-vuln', 'real.json'), '{"k":1}');
	fs.symlinkSync('real.json', path.join(other, '.vigie-vuln', 'config.json'));
	const result = migrateHome({ homeDir: other, env: {}, platform: 'linux', notify: l => lines.push(l) });
	assert.ok(result.postponed.some(p => p.name === 'config'));
	assert.match(lines.join('\n'), /is a relative link to .*real\.json, inside a folder this move removes/);
	assert.equal(read(dirs.configFile({ home: other, env: {}, platform: 'linux' })), '{"k":1}', 'this run reads it where it is');
	assert.ok(!fs.existsSync(path.join(other, '.config', 'vigie-vuln', 'config.json')), 'never a dangling link');
});

test('old folders of another user: the startup creates nothing in that home, the cache directory included', posix, t => {
	const h = home(t);
	write(path.join(h, '.vigie-vuln', 'config.json'), '{}');
	const uid = process.getuid;
	process.getuid = () => fs.statSync(path.join(h, '.vigie-vuln')).uid + 1;
	t.after(() => { process.getuid = uid; });
	const errors = [], write2 = process.stderr.write;
	process.stderr.write = line => { errors.push(String(line)); return true; };
	try { require('../lib/cache/startup').prepareDirectCache({ homeDir: h, env: {}, platform: 'linux' }); }
	finally { process.stderr.write = write2; }
	assert.deepEqual(fs.readdirSync(h), ['.vigie-vuln']);
	assert.match(errors.join(''), /belongs to another user/);
});
