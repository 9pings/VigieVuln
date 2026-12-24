'use strict';
// Where VigieVuln keeps its files (lib/cache/directory.js): a configuration directory (config.json,
// session, templates, watch state) and a cache directory, per platform; and the move of what releases
// up to 1.5 kept in the home directory (lib/cache/migration.js), after which ~/.vigie-vuln is gone.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const dirs = require('../lib/cache/directory');
const { migrateHome } = require('../lib/cache/migration');

const CLI = path.join(__dirname, '..', 'vigievuln.js');
const posix = { skip: process.platform === 'win32' && 'POSIX paths and modes' };

function home(t) {
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-home-migration-'));
	t.after(() => { dirs.resetPostponed(); fs.rmSync(dir, { recursive: true, force: true }); });
	return dir;
}
const write = (file, text, mode) => { fs.mkdirSync(path.dirname(file), { recursive: true }); fs.writeFileSync(file, text, mode ? { mode } : undefined); };
const read = file => fs.readFileSync(file, 'utf8');
const exists = file => fs.existsSync(file);
const linux = h => ({ homeDir: h, env: {}, platform: 'linux' });
const at = h => ({ config: path.join(h, '.config', 'vigie-vuln'), cache: path.join(h, '.cache', 'vigie-vuln') });
const scopeId = origin => crypto.createHash('sha256').update(origin).digest('hex');

// A home as vigievuln 1.5 (and the 1.6 development builds) left it.
function legacyHome(h) {
	const root = path.join(h, '.vigie-vuln');
	write(path.join(root, 'config.json'), '{"nvd_api_key":"k"}', 0o600);
	write(path.join(root, 'cache.sqlite'), 'sqlite-main');
	write(path.join(root, 'cache.sqlite-wal'), 'sqlite-wal');
	write(path.join(root, 'cache.sqlite-shm'), 'sqlite-shm');
	write(path.join(root, 'osv-cache', 'old.json'), 'pre-1.2');
	write(path.join(root, 'watch', 'projects', 'web', 'settings.json'), '{"name":"web"}');
	write(path.join(root, 'watch', 'projects', 'web', 'history.jsonl'), '{"id":"a1"}\n');
	write(path.join(root, 'watch', 'status.json'), '{"schema":"vigievuln-watch-status/1"}');
	fs.mkdirSync(path.join(h, '.vigievuln'), { mode: 0o700 });
	write(path.join(h, '.vigievuln', 'account-session.json'), '{"token":"t","expiresAt":1}\n', 0o600);
	const scope = path.join(h, '.vigie-vuln-proxy-scopes', scopeId('https://proxy.example'));
	write(path.join(scope, 'origin.json'), JSON.stringify({ version: 1, origin: 'https://proxy.example' }), 0o600);
	write(path.join(scope, '.vigie-vuln', 'cache.sqlite'), 'scoped');
	write(path.join(h, '.vigie-vuln-proxy-cache', 'cache.sqlite'), 'served');
	// The 1.6 development builds: the templates in ~/.config/vigievuln/templates.
	write(path.join(h, '.config', 'vigievuln', 'templates', 'brand', 'template.json'), '{"name":"brand"}');
	return root;
}
// cleanRoot of vigievuln 1.5.1 (lib/cache/startup.js at tag 1.5.1), run by its startup, even for --version.
function cleanRoot151(root) {
	fs.mkdirSync(root, { recursive: true, mode: 0o700 });
	const keep = new Set(['cache.sqlite', 'cache.sqlite-wal', 'cache.sqlite-shm', 'config.json']);
	for (const name of fs.readdirSync(root)) if (!keep.has(name) && !/^\.?cveproject-refresh/.test(name)) fs.rmSync(path.join(root, name), { recursive: true, force: true });
}
// Every file under dir with its content: what must not change.
function snapshot(dir) {
	const out = {};
	const walk = rel => { for (const name of fs.readdirSync(path.join(dir, rel))) { const key = path.join(rel, name), file = path.join(dir, key); if (fs.lstatSync(file).isDirectory()) walk(key); else out[key] = read(file); } };
	walk('');
	return out;
}

test('the directories of each platform, the overrides, and never a dot-folder of the home', () => {
	assert.deepEqual(dirs.appDirs({ env: {}, home: '/home/u', platform: 'linux' }),
		{ config: '/home/u/.config/vigie-vuln', cache: '/home/u/.cache/vigie-vuln', session: '/home/u/.config/vigie-vuln/session', configOverride: false, cacheOverride: false });
	assert.deepEqual(dirs.appDirs({ env: { XDG_CONFIG_HOME: '/c', XDG_CACHE_HOME: '/k' }, home: '/home/u', platform: 'freebsd' }),
		{ config: '/c/vigie-vuln', cache: '/k/vigie-vuln', session: '/c/vigie-vuln/session', configOverride: false, cacheOverride: false });
	// Relative XDG values are ignored (XDG Base Directory specification).
	assert.equal(dirs.appDirs({ env: { XDG_CACHE_HOME: 'rel' }, home: '/home/u', platform: 'linux' }).cache, '/home/u/.cache/vigie-vuln');
	assert.equal(dirs.appDirs({ env: {}, home: '/root', platform: 'linux' }).config, '/root/.config/vigie-vuln');
	assert.deepEqual(dirs.appDirs({ env: { XDG_CONFIG_HOME: '/c' }, home: '/Users/u', platform: 'darwin' }),
		{ config: '/Users/u/Library/Application Support/VigieVuln', cache: '/Users/u/Library/Caches/VigieVuln', session: '/Users/u/Library/Application Support/VigieVuln/session', configOverride: false, cacheOverride: false });
	assert.deepEqual(dirs.appDirs({ env: { APPDATA: 'C:\\Users\\u\\AppData\\Roaming', LOCALAPPDATA: 'D:\\Local' }, home: 'C:\\Users\\u', platform: 'win32' }),
		{ config: 'C:\\Users\\u\\AppData\\Roaming\\VigieVuln', cache: 'D:\\Local\\VigieVuln\\Cache', session: 'D:\\Local\\VigieVuln\\session', configOverride: false, cacheOverride: false });
	assert.deepEqual(dirs.appDirs({ env: {}, home: 'C:\\Users\\u', platform: 'win32' }),
		{ config: 'C:\\Users\\u\\AppData\\Roaming\\VigieVuln', cache: 'C:\\Users\\u\\AppData\\Local\\VigieVuln\\Cache', session: 'C:\\Users\\u\\AppData\\Local\\VigieVuln\\session', configOverride: false, cacheOverride: false });
	for (const platform of ['linux', 'darwin'])
		assert.deepEqual(dirs.appDirs({ env: { VIGIEVULN_CONFIG_DIR: '/etc/vv', VIGIEVULN_CACHE_DIR: '/var/cache/vv', XDG_CONFIG_HOME: '/c' }, home: '/home/u', platform }),
			{ config: '/etc/vv', cache: '/var/cache/vv', session: '/etc/vv/session', configOverride: true, cacheOverride: true });
	assert.equal(dirs.appDirs({ env: { VIGIEVULN_CONFIG_DIR: 'E:\\vv' }, home: 'C:\\Users\\u', platform: 'win32' }).session, 'E:\\vv\\session');
	for (const platform of ['linux', 'darwin', 'win32']) for (const dir of Object.values(dirs.appDirs({ env: {}, home: '/h', platform })))
		if (typeof dir === 'string') assert.doesNotMatch(dir, /[\\/]\.vigie-vuln|[\\/]\.vigievuln/);
	// What a unit must carry: only what differs from the defaults of its home, resolved.
	assert.deepEqual(dirs.pinnedEnv({ env: {}, home: '/home/u', platform: 'linux' }), {});
	assert.deepEqual(dirs.pinnedEnv({ env: { XDG_CONFIG_HOME: '/data/cfg' }, home: '/home/u', platform: 'linux' }), { VIGIEVULN_CONFIG_DIR: '/data/cfg/vigie-vuln' });
	assert.deepEqual(dirs.pinnedEnv({ env: { VIGIEVULN_CACHE_DIR: '/var/cache/vv' }, home: '/root', platform: 'linux' }), { VIGIEVULN_CACHE_DIR: '/var/cache/vv' });
});

test('migration of a 1.5 home: every file in its new place, the old folders removed, one line', posix, t => {
	const h = home(t), lines = [], target = at(h);
	legacyHome(h);
	const result = migrateHome({ ...linux(h), notify: l => lines.push(l) });
	assert.deepEqual(result.postponed, []);
	assert.deepEqual(result.setAside, []);
	assert.equal(read(path.join(target.config, 'config.json')), '{"nvd_api_key":"k"}');
	assert.equal(fs.statSync(path.join(target.config, 'config.json')).mode & 0o777, 0o600);
	assert.equal(read(path.join(target.config, 'watch', 'projects', 'web', 'settings.json')), '{"name":"web"}');
	assert.equal(read(path.join(target.config, 'watch', 'status.json')), '{"schema":"vigievuln-watch-status/1"}');
	assert.equal(read(path.join(target.config, 'templates', 'brand', 'template.json')), '{"name":"brand"}');
	assert.equal(read(path.join(target.config, 'session', 'account-session.json')), '{"token":"t","expiresAt":1}\n');
	assert.equal(fs.statSync(path.join(target.config, 'session')).mode & 0o777, 0o700);
	assert.equal(fs.statSync(path.join(target.config, 'session', 'account-session.json')).mode & 0o777, 0o600);
	assert.equal(read(path.join(target.cache, 'cache.sqlite')), 'sqlite-main');
	assert.equal(read(path.join(target.cache, 'cache.sqlite-wal')), 'sqlite-wal');
	assert.equal(read(path.join(target.cache, 'serve-cache', 'cache.sqlite')), 'served');
	// The transient files of the old folder are obsolete: not carried over.
	assert.ok(!exists(path.join(target.cache, 'osv-cache')));
	for (const gone of ['.vigie-vuln', '.vigie-vuln.migrating', '.vigievuln', '.vigie-vuln-proxy-scopes', '.vigie-vuln-proxy-cache', path.join('.config', 'vigievuln')])
		assert.ok(!exists(path.join(h, gone)), gone);
	assert.deepEqual(fs.readdirSync(h).sort(), ['.cache', '.config']);
	assert.deepEqual(fs.readdirSync(target.config).sort(), ['config.json', 'session', 'templates', 'watch'], 'the migration lock is gone');
	assert.equal(lines.length, 1, lines.join('\n'));
	assert.match(lines[0], new RegExp(`^VigieVuln: files moved out of the home directory: .*config\\.json.*watch state.*→ ${target.config.replace(/[.\\/]/g, '\\$&')}; .*cache.*→ ${target.cache.replace(/[.\\/]/g, '\\$&')}; removed .*\\.vigie-vuln`));
	// The scope of a proxy origin keeps its cache, in the new layout.
	const scoped = require('../lib/cache/proxy-scope').proxyScope('https://proxy.example', { homeDir: h });
	assert.equal(scoped, path.join(target.cache, 'proxy-scopes', scopeId('https://proxy.example'), 'cache'));
	assert.equal(read(path.join(scoped, 'cache.sqlite')), 'scoped');
	// Nothing left to do: a second run says nothing.
	assert.deepEqual(migrateHome({ ...linux(h), notify: l => lines.push(l) }), { moved: [], removed: [], setAside: [], postponed: [] });
	assert.equal(lines.length, 1);
});

test('the 1.5.1 startup cleanup can no longer touch anything that matters; its recreated folder is cleared again', posix, t => {
	const h = home(t), target = at(h);
	legacyHome(h);
	migrateHome({ ...linux(h), notify: () => {} });
	const before = { config: snapshot(target.config), cache: snapshot(target.cache) };
	// vigievuln 1.5.1 run afterwards: its startup recreates and clears its own ~/.vigie-vuln, and nothing else.
	cleanRoot151(path.join(h, '.vigie-vuln'));
	assert.deepEqual({ config: snapshot(target.config), cache: snapshot(target.cache) }, before);
	// It saves a key and fills a cache there; 1.6 sets the configuration aside (never merged) and drops
	// the second cache (1.6 has one), then removes the folder.
	write(path.join(h, '.vigie-vuln', 'config.json'), '{"nvd_api_key":"newer"}', 0o600);
	write(path.join(h, '.vigie-vuln', 'cache.sqlite'), 'sqlite-1.5');
	const lines = [], result = migrateHome({ ...linux(h), notify: l => lines.push(l) });
	assert.equal(read(path.join(target.config, 'config.json')), '{"nvd_api_key":"k"}', 'the configuration of 1.6 is kept');
	assert.equal(result.setAside.length, 1);
	assert.match(path.basename(result.setAside[0].to), /^config\.json\.from-vigie-vuln-\d{8}T\d{6}$/);
	assert.equal(read(result.setAside[0].to), '{"nvd_api_key":"newer"}');
	assert.equal(read(path.join(target.cache, 'cache.sqlite')), 'sqlite-main');
	assert.ok(!exists(path.join(h, '.vigie-vuln')));
	assert.match(lines.join('\n'), /warning: .*config\.json already existed and was kept, nothing was merged: the config\.json found in .* is now .*config\.json\.from-vigie-vuln-/);
	assert.match(lines.join('\n'), /warning: .*\.vigie-vuln\.migrating\/cache\.sqlite \(a cache of vigievuln 1\.5\) was deleted/);
	// A recreated folder with only its own cache, when 1.6 has none: the cache moves.
	fs.rmSync(path.join(target.cache, 'cache.sqlite'));
	write(path.join(h, '.vigie-vuln', 'cache.sqlite'), 'sqlite-1.5');
	migrateHome({ ...linux(h), notify: () => {} });
	assert.equal(read(path.join(target.cache, 'cache.sqlite')), 'sqlite-1.5');
	assert.ok(!exists(path.join(h, '.vigie-vuln')));
});

test('an identical copy already in place (an interrupted copy) is not a conflict', posix, t => {
	const h = home(t), target = at(h);
	legacyHome(h);
	write(path.join(target.config, 'config.json'), '{"nvd_api_key":"k"}', 0o600);
	fs.cpSync(path.join(h, '.vigie-vuln', 'watch'), path.join(target.config, 'watch'), { recursive: true });
	const result = migrateHome({ ...linux(h), notify: () => {} });
	assert.deepEqual(result.setAside, []);
	assert.ok(!exists(path.join(h, '.vigie-vuln')));
	assert.equal(fs.readdirSync(target.config).filter(n => /from-/.test(n)).length, 0);
});

test('a cache or an account session already in place is kept, the old one deleted with a warning', posix, t => {
	const h = home(t), target = at(h), lines = [];
	legacyHome(h);
	write(path.join(target.config, 'session', 'account-session.json'), 'newer session', 0o600);
	write(path.join(target.cache, 'serve-cache', 'cache.sqlite'), 'newer store');
	const result = migrateHome({ ...linux(h), notify: l => lines.push(l) });
	assert.deepEqual(result.postponed, []);
	assert.equal(read(path.join(target.config, 'session', 'account-session.json')), 'newer session');
	assert.equal(read(path.join(target.cache, 'serve-cache', 'cache.sqlite')), 'newer store');
	assert.ok(!exists(path.join(h, '.vigievuln')) && !exists(path.join(h, '.vigie-vuln-proxy-cache')));
	assert.match(lines.join('\n'), /warning: .*\.vigievuln was deleted: .*session already holds the account session of this version \(sign in again if it is not yours/);
	assert.match(lines.join('\n'), /warning: .*\.vigie-vuln-proxy-cache was deleted/);
});

test('--cache-dir with a proxy: the scope of a root before 1.6 is renamed into <root>/proxy-scopes/<id>/cache', posix, t => {
	const h = home(t), root = path.join(h, 'custom'), id = scopeId('https://proxy.example');
	write(path.join(root, '.vigie-vuln-proxy-scopes', id, 'origin.json'), JSON.stringify({ version: 1, origin: 'https://proxy.example' }), 0o600);
	write(path.join(root, '.vigie-vuln-proxy-scopes', id, '.vigie-vuln', 'cache.sqlite'), 'custom scoped');
	const scoped = require('../lib/cache/proxy-scope').proxyScope('https://proxy.example', { root });
	assert.equal(scoped, path.join(root, 'proxy-scopes', id, 'cache'));
	assert.equal(read(path.join(scoped, 'cache.sqlite')), 'custom scoped');
	assert.ok(!exists(path.join(root, '.vigie-vuln-proxy-scopes')));
});

test('migration across file systems: copied, verified, renamed into place, then the old one removed', posix, t => {
	const h = home(t), lines = [], target = at(h);
	legacyHome(h);
	fs.symlinkSync('settings.json', path.join(h, '.vigie-vuln', 'watch', 'projects', 'web', 'link'));
	const exdev = (from, to) => { if (!/\.vigie-vuln\.migrating$/.test(to)) { const e = new Error('EXDEV: cross-device link not permitted'); e.code = 'EXDEV'; throw e; } fs.renameSync(from, to); };
	// A copy a crashed migration left beside the destination is cleared first.
	write(path.join(`${target.config}/watch.migrating-1-deadbeef`, 'junk'), 'x');
	const result = migrateHome({ ...linux(h), notify: l => lines.push(l), rename: exdev });
	assert.deepEqual(result.postponed, []);
	assert.ok(result.moved.every(m => m.how === 'copied'), JSON.stringify(result.moved));
	assert.equal(read(path.join(target.config, 'watch', 'projects', 'web', 'history.jsonl')), '{"id":"a1"}\n');
	assert.equal(fs.readlinkSync(path.join(target.config, 'watch', 'projects', 'web', 'link')), 'settings.json');
	assert.equal(read(path.join(target.cache, 'cache.sqlite')), 'sqlite-main');
	assert.equal(read(path.join(target.cache, 'cache.sqlite-wal')), 'sqlite-wal');
	assert.equal(fs.statSync(path.join(target.config, 'session')).mode & 0o777, 0o700);
	assert.equal(fs.statSync(path.join(target.config, 'session', 'account-session.json')).mode & 0o777, 0o600);
	assert.deepEqual(fs.readdirSync(h).sort(), ['.cache', '.config']);
	assert.ok(!exists(`${target.config}/watch.migrating-1-deadbeef`));
	assert.equal(lines.length, 1, lines.join('\n'));
	// The verification compares contents, not only names.
	const { sameContent } = require('../lib/cache/migration');
	write(path.join(h, 'a', 'f'), 'one'); write(path.join(h, 'b', 'f'), 'two'); write(path.join(h, 'c', 'f'), 'one');
	assert.equal(sameContent(path.join(h, 'a'), path.join(h, 'b')), false);
	assert.equal(sameContent(path.join(h, 'a'), path.join(h, 'c')), true);
});

test('a failed step keeps the old folder, this process reads from it, the next run resumes and finishes', posix, t => {
	const h = home(t), lines = [], target = at(h);
	legacyHome(h);
	const failing = (from, to) => { if (/cache\.sqlite$/.test(from)) { const e = new Error('EIO: i/o error'); e.code = 'EIO'; throw e; } fs.renameSync(from, to); };
	const result = migrateHome({ ...linux(h), notify: l => lines.push(l), rename: failing });
	const staging = path.join(h, '.vigie-vuln.migrating');
	assert.deepEqual(result.postponed.map(p => p.name), ['cache']);
	assert.ok(exists(path.join(staging, 'cache.sqlite')), 'kept where it is');
	assert.equal(dirs.getCacheDir({ home: h, env: {}, platform: 'linux' }), staging);
	assert.match(lines.join('\n'), /the cache stays in .*\.vigie-vuln\.migrating for now: not moved to .* \(EIO: i\/o error\); the next run tries again/);
	assert.equal(read(path.join(target.config, 'config.json')), '{"nvd_api_key":"k"}', 'what could move did');
	// The next run finishes.
	const next = migrateHome({ ...linux(h), notify: () => {} });
	assert.deepEqual(next.postponed, []);
	assert.equal(read(path.join(target.cache, 'cache.sqlite')), 'sqlite-main');
	assert.ok(!exists(staging) && !exists(path.join(h, '.vigie-vuln')));
	assert.equal(dirs.getCacheDir({ home: h, env: {}, platform: 'linux' }), target.cache);
});

test('postponed while a check holds an entry or a CVE list refresh runs: nothing moved, the old paths read', posix, t => {
	const h = home(t), lines = [], target = at(h);
	const root = legacyHome(h);
	const store = require('../lib/watch/store');
	const lock = path.join(root, 'watch', 'projects', 'web', 'lock');
	fs.writeFileSync(lock, JSON.stringify({ pid: process.pid, boot: store.bootIdentity(), at: new Date().toISOString() }));
	const result = migrateHome({ ...linux(h), notify: l => lines.push(l) });
	assert.deepEqual(result.postponed.map(p => p.name).sort(), ['cache', 'config', 'watch']);
	assert.match(lines.join('\n'), /the files of .*\.vigie-vuln stay there for now: a check of web is running \(pid \d+\)/);
	assert.ok(exists(path.join(root, 'config.json')) && exists(path.join(root, 'osv-cache', 'old.json')), 'the old folder untouched');
	const where = { home: h, env: {}, platform: 'linux' };
	assert.equal(dirs.watchDir(where), path.join(root, 'watch'));
	assert.equal(dirs.configFile(where), path.join(root, 'config.json'));
	assert.equal(dirs.getCacheDir(where), root);
	// The startup of that process neither clears the old folder nor uses the new cache directory.
	assert.equal(require('../lib/cache/startup').prepareDirectCache({ homeDir: h, env: {}, platform: 'linux' }), root);
	assert.ok(exists(path.join(root, 'osv-cache', 'old.json')));
	// The other items moved anyway.
	assert.ok(exists(path.join(target.config, 'templates', 'brand', 'template.json')));
	assert.ok(exists(path.join(target.config, 'session', 'account-session.json')));
	// The check ended: the next run moves the rest.
	fs.rmSync(lock); dirs.resetPostponed();
	assert.deepEqual(migrateHome({ ...linux(h), notify: () => {} }).postponed, []);
	assert.ok(!exists(root));
	assert.equal(dirs.watchDir(where), path.join(target.config, 'watch'));
	// A CVE list refresh running in the folder (its lock fresh) postpones the same way.
	write(path.join(h, '.vigie-vuln', '.cve-refresh.lock'), '{}');
	write(path.join(h, '.vigie-vuln', 'config.json'), '{}');
	lines.length = 0;
	migrateHome({ ...linux(h), notify: l => lines.push(l) });
	assert.match(lines.join(), /stay there for now: a CVE list refresh is running there/);
	assert.ok(exists(path.join(h, '.vigie-vuln', 'config.json')));
});

test('another vigievuln migrating: this process waits a little, then reads the old places', posix, t => {
	const h = home(t), lines = [];
	const root = legacyHome(h);
	write(path.join(at(h).config, '.migration.lock'), JSON.stringify({ pid: process.pid, at: new Date().toISOString() }));
	const result = migrateHome({ ...linux(h), notify: l => lines.push(l), wait: 50 });
	assert.ok(result.postponed.some(p => p.name === 'config' && p.from === path.join(root, 'config.json')));
	assert.ok(result.postponed.some(p => p.name === 'session' && p.from === path.join(h, '.vigievuln')));
	assert.ok(result.postponed.some(p => p.name === 'templates' && p.from === path.join(h, '.config', 'vigievuln', 'templates')));
	assert.match(lines.join('\n'), /another vigievuln \(pid \d+\) is moving them/);
	assert.ok(exists(root));
});

test('startup cleanup: only the transient files of the default cache directory, never the configuration', posix, t => {
	const h = home(t), target = at(h), startup = require('../lib/cache/startup');
	for (const name of ['cache.sqlite', 'proxy-scopes/x/origin.json', 'serve-cache/cache.sqlite', '.cve-refresh.lock', '_bulk/a', 'gcve-data/index.json']) write(path.join(target.cache, name), name);
	write(path.join(target.config, 'config.json'), '{}');
	assert.equal(startup.prepareDirectCache({ homeDir: h, env: {}, platform: 'linux' }), target.cache);
	assert.deepEqual(fs.readdirSync(target.cache).sort(), ['.cve-refresh.lock', 'cache.sqlite', 'proxy-scopes', 'serve-cache']);
	assert.ok(exists(path.join(target.config, 'config.json')));
	// A directory the user chose is never cleared.
	const chosen = path.join(h, 'chosen');
	write(path.join(chosen, 'their-file'), 'x');
	assert.equal(startup.prepareDirectCache({ homeDir: h, env: { VIGIEVULN_CACHE_DIR: chosen }, platform: 'linux' }), chosen);
	assert.ok(exists(path.join(chosen, 'their-file')));
	// The configuration inside the cache directory (or the reverse): the cache is not cleared.
	const nested = path.join(target.cache, 'conf');
	write(path.join(nested, 'config.json'), '{}');
	startup.prepareDirectCache({ homeDir: h, env: { VIGIEVULN_CONFIG_DIR: nested }, platform: 'linux' });
	assert.ok(exists(path.join(nested, 'config.json')));
	const cacheInConfig = { XDG_CACHE_HOME: path.join(h, '.config', 'vigie-vuln', 'c') };
	write(path.join(h, '.config', 'vigie-vuln', 'c', 'vigie-vuln', 'junk'), 'x');
	startup.prepareDirectCache({ homeDir: h, env: cacheInConfig, platform: 'linux' });
	assert.ok(exists(path.join(h, '.config', 'vigie-vuln', 'c', 'vigie-vuln', 'junk')));
});

test('the CLI moves a 1.5 home on its first run, --version included; the commands read the new places', posix, t => {
	const h = home(t);
	legacyHome(h);
	const run = (args, extra = {}) => spawnSync(process.execPath, [CLI, ...args], { cwd: h, encoding: 'utf8', timeout: 60000,
		env: { PATH: process.env.PATH, HOME: h, USERPROFILE: h, NO_COLOR: '1', ...extra } });
	const r = run(['--version']);
	assert.equal(r.status, 0, r.stderr);
	assert.match(r.stdout, /^\d+\.\d+\.\d+/);
	assert.equal(r.stderr.trim().split('\n').length, 1, r.stderr);
	assert.match(r.stderr, /^VigieVuln: files moved out of the home directory: /);
	assert.deepEqual(fs.readdirSync(h).sort(), ['.cache', '.config']);
	const list = run(['watch', 'list']);
	assert.equal(list.status, 0, list.stderr);
	assert.match(list.stdout, /web/);
	assert.equal(list.stderr, '');
	assert.match(run(['report', 'templates', 'list']).stdout, /brand\s+user/);
	assert.match(run(['--show-config']).stdout, new RegExp(path.join(h, '.config', 'vigie-vuln', 'config.json').replace(/[.\\/]/g, '\\$&')));
	// VIGIEVULN_CONFIG_DIR: another configuration directory.
	const other = path.join(h, 'elsewhere');
	write(path.join(other, 'templates', 'other', 'template.json'), '{"name":"other"}');
	assert.match(run(['report', 'templates', 'list'], { VIGIEVULN_CONFIG_DIR: other }).stdout, /other\s+user/);
	// The watch commands move a 1.5 home themselves (a timer may run before any scan).
	const h2 = home(t);
	legacyHome(h2);
	const list2 = spawnSync(process.execPath, [CLI, 'watch', 'list'], { cwd: h2, encoding: 'utf8', timeout: 60000, env: { PATH: process.env.PATH, HOME: h2, NO_COLOR: '1' } });
	assert.equal(list2.status, 0, list2.stderr);
	assert.match(list2.stdout, /web/);
	assert.match(list2.stderr, /files moved out of the home directory/);
});

test('template lookup: a name is found in templates/ of the configuration directory', t => {
	const h = home(t);
	const tpl = require('../lib/reports/templates');
	const saved = { HOME: process.env.HOME, XDG_CONFIG_HOME: process.env.XDG_CONFIG_HOME, VIGIEVULN_CONFIG_DIR: process.env.VIGIEVULN_CONFIG_DIR };
	t.after(() => { for (const [k, v] of Object.entries(saved)) if (v === undefined) delete process.env[k]; else process.env[k] = v; });
	delete process.env.VIGIEVULN_CONFIG_DIR; delete process.env.XDG_CONFIG_HOME; process.env.HOME = h;
	const config = dirs.getConfigDir();
	tpl.initTemplate(path.join(config, 'templates', 'house'));
	assert.equal(tpl.resolveTemplate('house'), path.join(config, 'templates', 'house'));
	// Not in the cache directory.
	fs.mkdirSync(path.join(dirs.getCacheRoot(), 'templates'), { recursive: true });
	fs.renameSync(path.join(config, 'templates', 'house'), path.join(dirs.getCacheRoot(), 'templates', 'house'));
	assert.throws(() => tpl.resolveTemplate('house'), /report template not found: house .*templates/);
	process.env.VIGIEVULN_CONFIG_DIR = path.join(h, 'cfg');
	tpl.initTemplate(path.join(h, 'cfg', 'templates', 'house'));
	assert.equal(tpl.resolveTemplate('house'), path.join(h, 'cfg', 'templates', 'house'));
});

test('schedule: units, crontab lines and hooks carry the directories the commands use', () => {
	const schedule = require('../lib/watch/schedule');
	const command = ['/usr/local/bin/vigievuln'];
	// The default directories: the account home is enough, nothing pinned.
	const plain = schedule.units('project', '6h', { scope: 'user', command, env: {} });
	assert.doesNotMatch(plain.files['vigievuln-watch.service'], /VIGIEVULN_|XDG_/);
	assert.deepEqual(schedule.scheduleProblems('project', 'user', { platform: 'linux', env: {}, command, home: '/home/u', storeRoot: '/home/u/.config/vigie-vuln/watch', entries: ['web'] }), { errors: [], warnings: [] });
	// An entry kept in the old place (a migration postponed) is said: the unit would not look there.
	assert.match(schedule.scheduleProblems('project', 'user', { platform: 'linux', env: {}, command, home: '/home/u', storeRoot: '/home/u/.vigie-vuln/watch', entries: ['web'] }).errors.join(),
		/kept in \/home\/u\/\.vigie-vuln\/watch, but the user units run with HOME=\/home\/u and would look in \/home\/u\/\.config\/vigie-vuln\/watch/);
	// Directories other than the home's defaults are carried, resolved, by every unit and line.
	const env = dirs.pinnedEnv({ env: { VIGIEVULN_CONFIG_DIR: '/var/lib/vigievuln', XDG_CACHE_HOME: '/var/cache' }, home: '/root', platform: 'linux' });
	assert.deepEqual(env, { VIGIEVULN_CONFIG_DIR: '/var/lib/vigievuln', VIGIEVULN_CACHE_DIR: '/var/cache/vigie-vuln' });
	const system = schedule.units('system', '1d', { scope: 'system', home: '/root', command, env });
	for (const name of ['vigievuln-system-watch.service', 'vigievuln-system-watch-collect.service']) {
		assert.match(system.files[name], /^Environment=VIGIEVULN_CONFIG_DIR=\/var\/lib\/vigievuln$/m, name);
		assert.match(system.files[name], /^Environment=VIGIEVULN_CACHE_DIR=\/var\/cache\/vigie-vuln$/m, name);
	}
	assert.match(system.cron, /^17 3 \* \* \* VIGIEVULN_CONFIG_DIR=\/var\/lib\/vigievuln VIGIEVULN_CACHE_DIR=\/var\/cache\/vigie-vuln \/usr\/local\/bin\/vigievuln system watch check --quiet$/);
	assert.match(schedule.hookUnits({ home: '/root', databases: ['/var/lib/dpkg/status'], env }).files['vigievuln-system-watch-packages.service'], /^Environment=VIGIEVULN_CONFIG_DIR=\/var\/lib\/vigievuln$/m);
	assert.match(schedule.packageManagerHooks({ env }), /VIGIEVULN_CONFIG_DIR=\/var\/lib\/vigievuln VIGIEVULN_CACHE_DIR=\/var\/cache\/vigie-vuln /);
	const spaced = schedule.units('project', '6h', { scope: 'user', command, env: { VIGIEVULN_CONFIG_DIR: '/data/config dir' } });
	assert.match(spaced.files['vigievuln-watch.service'], /^Environment="VIGIEVULN_CONFIG_DIR=\/data\/config dir"$/m);
	assert.match(spaced.cron, / VIGIEVULN_CONFIG_DIR='\/data\/config dir' \/usr\/local\/bin\/vigievuln watch check/);
	const root = { uid: 0, mode: 0o040755, isDirectory: () => true };
	assert.deepEqual(schedule.scheduleProblems('system', 'system', { platform: 'linux', env, command, home: '/root', storeRoot: '/var/lib/vigievuln/watch', configRoot: '/var/lib/vigievuln', cacheRoot: '/var/cache/vigie-vuln', entries: ['web'], stat: () => root, realpath: p => p }), { errors: [], warnings: [] });
	// A root unit never reads a configuration or a cache another account can change.
	const stat = p => p.startsWith('/home/u') ? { uid: 1000, mode: 0o040755, isDirectory: () => true } : root;
	const problems = schedule.scheduleProblems('system', 'system', { platform: 'linux', env: {}, command, home: '/root', storeRoot: '/root/.config/vigie-vuln/watch', configRoot: '/root/.config/vigie-vuln', cacheRoot: '/home/u/.cache/vigie-vuln', entries: ['web'], stat, realpath: p => p }).errors.join();
	assert.match(problems, /\(the cache directory\) is owned by uid 1000/);
	assert.match(problems, /root-owned VIGIEVULN_CONFIG_DIR and VIGIEVULN_CACHE_DIR/);
});

// The 1.6.0 review (V2, V3, V7, V11, V12).
const linuxOnly = { skip: process.platform !== 'linux' && 'Linux /proc' };
const deadPid = () => { const r = spawnSync(process.execPath, ['-e', 'process.stdout.write(String(process.pid))'], { encoding: 'utf8' }); return Number(r.stdout); };
// A child process that runs code (string) and stays until killed; resolves once it printed "ready".
function holder(t, code) {
	const { spawn } = require('node:child_process');
	const child = spawn(process.execPath, ['-e', code + ';process.stdout.write("ready");setInterval(()=>{},1000)'], { stdio: ['ignore', 'pipe', 'inherit'] });
	t.after(() => child.kill('SIGKILL'));
	return new Promise((resolve, reject) => { child.stdout.on('data', d => /ready/.test(d) && resolve(child)); child.on('exit', reject); });
}

test('V2: a ~/.vigie-vuln that is a link is read through, never abandoned, never moved or deleted', posix, t => {
	const h = home(t), lines = [], target = at(h);
	const elsewhere = path.join(h, 'big-disk', 'vigie');
	const real = legacyHome(path.join(h, 'big-disk', 'h'));
	fs.renameSync(real, elsewhere);
	fs.symlinkSync(elsewhere, path.join(h, '.vigie-vuln'));
	const before = snapshot(elsewhere);
	const result = migrateHome({ ...linux(h), notify: l => lines.push(l) });
	assert.deepEqual(result.postponed.map(p => p.name).sort(), ['cache', 'config', 'watch']);
	assert.match(lines.join('\n'), /\.vigie-vuln is a link to .*big-disk\/vigie: its files are not moved and this run reads them there\. To finish the move, move config\.json, watch\/ and templates\/ into .*then remove the link/);
	assert.deepEqual(snapshot(elsewhere), before, 'nothing moved or deleted in the link target');
	assert.ok(fs.lstatSync(path.join(h, '.vigie-vuln')).isSymbolicLink());
	const where = { home: h, env: {}, platform: 'linux' };
	assert.equal(dirs.configFile(where), path.join(h, '.vigie-vuln', 'config.json'));
	assert.equal(dirs.watchDir(where), path.join(h, '.vigie-vuln', 'watch'));
	assert.equal(dirs.getCacheDir(where), path.join(h, '.vigie-vuln'));
	// The startup neither clears the folder nor uses the new, empty cache.
	assert.equal(require('../lib/cache/startup').prepareDirectCache({ homeDir: h, env: {}, platform: 'linux' }), path.join(h, '.vigie-vuln'));
	assert.deepEqual(snapshot(elsewhere), before);
	assert.ok(!exists(path.join(target.cache, 'cache.sqlite')));
	// The CLI: the configuration and the watch entries of the link are those used.
	const r = spawnSync(process.execPath, [CLI, 'watch', 'list'], { cwd: h, encoding: 'utf8', timeout: 60000, env: { PATH: process.env.PATH, HOME: h, NO_COLOR: '1' } });
	assert.equal(r.status, 0, r.stderr);
	assert.match(r.stdout, /web/);
	assert.match(r.stderr, /is a link to/);
	const shown = spawnSync(process.execPath, [CLI, '--show-config'], { cwd: h, encoding: 'utf8', timeout: 60000, env: { PATH: process.env.PATH, HOME: h, NO_COLOR: '1' } });
	assert.match(shown.stdout, /\.vigie-vuln\/config\.json/);
	assert.deepEqual(snapshot(elsewhere), before);
	// A dangling link: said, nothing read there.
	const h2 = home(t), lines2 = [];
	fs.symlinkSync(path.join(h2, 'gone'), path.join(h2, '.vigie-vuln'));
	assert.deepEqual(migrateHome({ ...linux(h2), notify: l => lines2.push(l) }).postponed, []);
	assert.match(lines2.join('\n'), /is a link to .*gone, not to a directory: left as it is/);
});

test('V3: the startup of another command never removes the copy a migration is making', posix, t => {
	const h = home(t), target = at(h), startup = require('../lib/cache/startup');
	const live = path.join(target.cache, `cache.sqlite.migrating-${process.pid}-abcd1234`);
	const dead = path.join(target.cache, `cache.sqlite.migrating-${deadPid()}-0123abcd`);
	write(path.join(live, 'x'), 'copying'); write(dead, 'leftover');
	startup.prepareDirectCache({ homeDir: h, env: {}, platform: 'linux' });
	assert.ok(exists(path.join(live, 'x')), 'the live copy stays');
	assert.ok(!exists(dead), 'the leftover of a dead process goes');
});

test('V3: an item postponed while another process moves it is read where it is at each read, never as missing', posix, async t => {
	const h = home(t), target = at(h), lines = [];
	const root = legacyHome(h);
	write(path.join(root, 'config.json'), '{"nvd_api_key":"from-old"}', 0o600);
	const store = require('../lib/watch/store');
	// Another vigievuln holds the migration lock (alive, renewing it): this one gives up waiting.
	const lockPath = path.join(target.config, '.migration.lock');
	await holder(t, `require(${JSON.stringify(path.join(__dirname, '..', 'lib', 'watch', 'store.js'))}).lockFile(${JSON.stringify(lockPath)},{timer:false})`);
	const result = migrateHome({ ...linux(h), notify: l => lines.push(l), wait: 300 });
	assert.ok(result.postponed.some(p => p.name === 'config'));
	assert.ok(store.readOwner(lockPath)?.pid !== process.pid, 'a live owner is never taken over');
	const where = { home: h, env: {}, platform: 'linux' }, config = require('../lib/config');
	assert.equal(config.get('nvd_api_key'), 'from-old');
	// The other process renames the folder aside, then moves the file to its new place.
	fs.renameSync(root, path.join(h, '.vigie-vuln.migrating'));
	assert.equal(dirs.configFile(where), path.join(h, '.vigie-vuln.migrating', 'config.json'));
	assert.equal(config.get('nvd_api_key'), 'from-old');
	assert.equal(dirs.getCacheDir(where), path.join(h, '.vigie-vuln.migrating'));
	fs.mkdirSync(target.config, { recursive: true });
	fs.renameSync(path.join(h, '.vigie-vuln.migrating', 'config.json'), path.join(target.config, 'config.json'));
	fs.renameSync(path.join(h, '.vigie-vuln.migrating', 'cache.sqlite'), path.join(h, 'moved.sqlite'));
	assert.equal(dirs.configFile(where), path.join(target.config, 'config.json'));
	assert.equal(JSON.parse(read(dirs.configFile(where))).nvd_api_key, 'from-old');
	assert.equal(dirs.getCacheDir(where), target.cache, 'the cache database gone from the old place: the new one');
});

test('V7: the migration lock: a live owner is waited for and never taken over; a dead one is; the lock is renewed during copies', posix, async t => {
	const store = require('../lib/watch/store');
	// A live owner that stopped renewing its lock (an old mtime): not taken over, not waited for.
	{
		const h = home(t), lines = [], target = at(h), lockPath = path.join(target.config, '.migration.lock');
		legacyHome(h);
		await holder(t, `require(${JSON.stringify(path.join(__dirname, '..', 'lib', 'watch', 'store.js'))}).lockFile(${JSON.stringify(lockPath)},{timer:false})`);
		const owner = fs.readFileSync(lockPath, 'utf8'), old = new Date(Date.now() - 20 * 60000);
		fs.utimesSync(lockPath, old, old);
		const started = Date.now(), result = migrateHome({ ...linux(h), notify: l => lines.push(l) });
		assert.ok(Date.now() - started < 5000, 'a silent owner is not waited for');
		assert.equal(fs.readFileSync(lockPath, 'utf8'), owner, 'never taken over while its owner lives');
		assert.ok(result.postponed.length && !result.moved.length);
		assert.match(lines.join('\n'), /another vigievuln \(pid \d+\) is moving them but has not progressed for 20 min/);
	}
	// A dead owner, its lock fresh: taken over at once, the migration done.
	{
		const h = home(t), target = at(h), lockPath = path.join(target.config, '.migration.lock');
		legacyHome(h);
		write(lockPath, JSON.stringify({ pid: deadPid(), boot: store.bootIdentity(), heartbeat: 60000, token: 'x', at: new Date().toISOString() }));
		const result = migrateHome({ ...linux(h), notify: () => {}, wait: 100 });
		assert.deepEqual(result.postponed, []);
		assert.ok(!exists(lockPath) && !exists(path.join(h, '.vigie-vuln')));
	}
	// A live owner renewing its lock: waited for, then this process migrates (nothing left half-read).
	{
		const h = home(t), lines = [], target = at(h), lockPath = path.join(target.config, '.migration.lock');
		legacyHome(h);
		const child = await holder(t, `const r=require(${JSON.stringify(path.join(__dirname, '..', 'lib', 'watch', 'store.js'))}).lockFile(${JSON.stringify(lockPath)},{timer:false});setTimeout(r,1500)`);
		const result = migrateHome({ ...linux(h), notify: l => lines.push(l) });
		child.kill();
		assert.match(lines.join('\n'), /waiting for another vigievuln \(pid \d+\) moving the files/);
		assert.deepEqual(result.postponed, []);
		assert.equal(read(path.join(target.config, 'config.json')), '{"nvd_api_key":"k"}');
	}
	// The owner renews its lock while it copies (across file systems), chunk by chunk.
	{
		const h = home(t), target = at(h), lockPath = path.join(target.config, '.migration.lock');
		const root = legacyHome(h);
		fs.writeFileSync(path.join(root, 'cache.sqlite'), Buffer.alloc(3 * (1 << 20) + 5, 7));
		const exdev = (from, to) => { if (!/\.vigie-vuln\.migrating$/.test(to)) { const e = new Error('EXDEV'); e.code = 'EXDEV'; throw e; } fs.renameSync(from, to); };
		const renewals = [], utimes = fs.utimesSync;
		fs.utimesSync = (file, ...rest) => { if (file === lockPath) renewals.push(file); return utimes(file, ...rest); };
		try { assert.deepEqual(migrateHome({ ...linux(h), notify: () => {}, rename: exdev, beatMs: 0 }).postponed, []); }
		finally { fs.utimesSync = utimes; }
		assert.ok(renewals.length >= 6, `renewed ${renewals.length} times`);
		assert.equal(fs.statSync(path.join(target.cache, 'cache.sqlite')).size, 3 * (1 << 20) + 5);
	}
});

test('V11: two set-asides of one item within a second keep both', posix, t => {
	const h = home(t), target = at(h);
	write(path.join(target.config, 'config.json'), '{"new":1}');
	for (const v of ['a', 'b']) { write(path.join(h, '.vigie-vuln', 'config.json'), `{"old":"${v}"}`); migrateHome({ ...linux(h), notify: () => {} }); }
	const asides = fs.readdirSync(target.config).filter(n => n.startsWith('config.json.from-vigie-vuln-'));
	assert.equal(asides.length, 2, asides.join());
	assert.deepEqual(asides.map(n => read(path.join(target.config, n))).sort(), ['{"old":"a"}', '{"old":"b"}']);
});

test('V12: a process with the old cache open (a vigievuln 1.5 scan) postpones the move', linuxOnly, async t => {
	const h = home(t), lines = [];
	const root = legacyHome(h);
	const child = await holder(t, `require('fs').openSync(${JSON.stringify(path.join(root, 'cache.sqlite'))},'r')`);
	const result = migrateHome({ ...linux(h), notify: l => lines.push(l) });
	assert.match(lines.join('\n'), new RegExp(`stay there for now: a process \\(pid ${child.pid}\\) has its cache open`));
	assert.ok(result.postponed.some(p => p.name === 'cache') && exists(path.join(root, 'cache.sqlite')));
	child.kill('SIGKILL');
	await new Promise(resolve => child.on('exit', resolve));
	dirs.resetPostponed();
	assert.deepEqual(migrateHome({ ...linux(h), notify: () => {} }).postponed, []);
	assert.ok(!exists(root));
});
