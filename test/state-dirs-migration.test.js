'use strict';
// The watch state and the report templates live outside ~/.vigie-vuln/ (lib/cache/state-dirs.js):
// the startup of vigievuln 1.5.x erases everything there but cache.sqlite and config.json. The 1.6
// development builds kept them there: lib/cache/state-migration.js moves them.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const dirs = require('../lib/cache/state-dirs');
const { migrateLegacyState } = require('../lib/cache/state-migration');

const CLI = path.join(__dirname, '..', 'vigievuln.js');

function home(t) {
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-state-dirs-'));
	t.after(() => { dirs.resetPostponed(); fs.rmSync(dir, { recursive: true, force: true }); });
	return dir;
}
const write = (file, text) => { fs.mkdirSync(path.dirname(file), { recursive: true }); fs.writeFileSync(file, text); };
const read = file => fs.readFileSync(file, 'utf8');
// A 1.6 state directory as the development builds left it.
function legacyState(h) {
	const root = path.join(h, '.vigie-vuln');
	write(path.join(root, 'config.json'), '{}');
	write(path.join(root, 'cache.sqlite'), 'sqlite');
	write(path.join(root, 'watch', 'projects', 'web', 'settings.json'), '{"name":"web"}');
	write(path.join(root, 'watch', 'projects', 'web', 'history.jsonl'), '{"id":"a1"}\n');
	write(path.join(root, 'watch', 'status.json'), '{"schema":"vigievuln-watch-status/1"}');
	write(path.join(root, 'templates', 'brand', 'template.json'), '{"name":"brand"}');
	return root;
}
// cleanRoot of vigievuln 1.5.1 (lib/cache/startup.js at tag 1.5.1), run by its startup, even for --version.
function cleanRoot151(root) {
	const keep = new Set(['cache.sqlite', 'cache.sqlite-wal', 'cache.sqlite-shm', 'config.json']);
	for (const name of fs.readdirSync(root)) if (!keep.has(name) && !/^\.?cveproject-refresh/.test(name)) fs.rmSync(path.join(root, name), { recursive: true, force: true });
}

test('the directories follow each platform, and VIGIEVULN_STATE_DIR overrides them all', () => {
	assert.deepEqual(dirs.stateDirs({ env: {}, home: '/home/u', platform: 'linux' }),
		{ watch: '/home/u/.local/state/vigievuln/watch', templates: '/home/u/.config/vigievuln/templates', override: false });
	assert.deepEqual(dirs.stateDirs({ env: { XDG_STATE_HOME: '/s', XDG_CONFIG_HOME: '/c' }, home: '/home/u', platform: 'linux' }),
		{ watch: '/s/vigievuln/watch', templates: '/c/vigievuln/templates', override: false });
	// Relative XDG values are ignored (XDG Base Directory specification).
	assert.equal(dirs.stateDirs({ env: { XDG_STATE_HOME: 'rel' }, home: '/home/u', platform: 'linux' }).watch, '/home/u/.local/state/vigievuln/watch');
	assert.equal(dirs.stateDirs({ env: {}, home: '/root', platform: 'linux' }).watch, '/root/.local/state/vigievuln/watch');
	assert.deepEqual(dirs.stateDirs({ env: {}, home: '/Users/u', platform: 'darwin' }),
		{ watch: '/Users/u/Library/Application Support/VigieVuln/watch', templates: '/Users/u/Library/Application Support/VigieVuln/templates', override: false });
	assert.deepEqual(dirs.stateDirs({ env: { LOCALAPPDATA: 'C:\\Users\\u\\AppData\\Local' }, home: 'C:\\Users\\u', platform: 'win32' }),
		{ watch: 'C:\\Users\\u\\AppData\\Local\\VigieVuln\\watch', templates: 'C:\\Users\\u\\AppData\\Local\\VigieVuln\\templates', override: false });
	assert.equal(dirs.stateDirs({ env: {}, home: 'C:\\Users\\u', platform: 'win32' }).watch, 'C:\\Users\\u\\AppData\\Local\\VigieVuln\\watch');
	for (const platform of ['linux', 'darwin'])
		assert.deepEqual(dirs.stateDirs({ env: { VIGIEVULN_STATE_DIR: '/var/lib/vigievuln', XDG_STATE_HOME: '/s' }, home: '/home/u', platform }),
			{ watch: '/var/lib/vigievuln/watch', templates: '/var/lib/vigievuln/templates', override: true });
	// Never under ~/.vigie-vuln/.
	for (const platform of ['linux', 'darwin', 'win32']) for (const dir of Object.values(dirs.stateDirs({ env: {}, home: '/h', platform })))
		if (typeof dir === 'string') assert.doesNotMatch(dir, /\.vigie-vuln/);
});

test('migration, old only: moved by one rename, said in one line; the watch store and the templates follow', t => {
	const h = home(t), env = {}, lines = [];
	legacyState(h);
	const result = migrateLegacyState({ homeDir: h, env, platform: 'linux', notify: l => lines.push(l) });
	const target = dirs.stateDirs({ env, home: h, platform: 'linux' });
	assert.deepEqual(result.moved.map(m => [m.name, m.how]), [['watch', 'renamed'], ['templates', 'renamed']]);
	assert.equal(read(path.join(target.watch, 'projects', 'web', 'settings.json')), '{"name":"web"}');
	assert.equal(read(path.join(target.watch, 'status.json')), '{"schema":"vigievuln-watch-status/1"}');
	assert.equal(read(path.join(target.templates, 'brand', 'template.json')), '{"name":"brand"}');
	assert.ok(!fs.existsSync(path.join(h, '.vigie-vuln', 'watch')) && !fs.existsSync(path.join(h, '.vigie-vuln', 'templates')));
	assert.equal(lines.length, 2);
	assert.match(lines[0], /watch state moved from .*\.vigie-vuln\/watch to .*\.local\/state\/vigievuln\/watch/);
	assert.match(lines[1], /report templates moved from .*\.vigie-vuln\/templates to .*\.config\/vigievuln\/templates/);
	assert.equal(fs.statSync(path.dirname(target.watch)).mode & 0o777, 0o700);
	// The migration lock is gone, and a second run has nothing to do.
	assert.deepEqual(fs.readdirSync(path.dirname(target.watch)), ['watch']);
	assert.deepEqual(migrateLegacyState({ homeDir: h, env, platform: 'linux', notify: l => lines.push(l) }), { moved: [], conflicts: [], postponed: [] });
	assert.equal(lines.length, 2);
});

test('migration, new only: nothing moved, nothing said', t => {
	const h = home(t), lines = [];
	const target = dirs.stateDirs({ env: {}, home: h, platform: 'linux' });
	write(path.join(target.watch, 'projects', 'web', 'settings.json'), '{}');
	assert.deepEqual(migrateLegacyState({ homeDir: h, env: {}, platform: 'linux', notify: l => lines.push(l) }), { moved: [], conflicts: [], postponed: [] });
	assert.deepEqual(lines, []);
	assert.ok(fs.existsSync(path.join(target.watch, 'projects', 'web', 'settings.json')));
});

test('migration, both: nothing merged, the new one used, a warning naming both at every run', t => {
	const h = home(t), lines = [];
	legacyState(h);
	const target = dirs.stateDirs({ env: {}, home: h, platform: 'linux' });
	write(path.join(target.watch, 'projects', 'api', 'settings.json'), '{"name":"api"}');
	// An empty new directory holds nothing to keep: the templates move into it.
	fs.mkdirSync(target.templates, { recursive: true });
	for (const run of [1, 2]) {
		const result = migrateLegacyState({ homeDir: h, env: {}, platform: 'linux', notify: l => lines.push(l) });
		assert.deepEqual(result.conflicts.map(c => c.name), ['watch'], `run ${run}`);
	}
	assert.equal(lines.filter(l => /warning: .*\.vigie-vuln\/watch and .*\.local\/state\/vigievuln\/watch both exist; .* is used and nothing was merged/.test(l)).length, 2);
	assert.ok(fs.existsSync(path.join(h, '.vigie-vuln', 'watch', 'projects', 'web', 'settings.json')), 'the old one untouched');
	assert.ok(!fs.existsSync(path.join(target.watch, 'projects', 'web')), 'not merged');
	assert.ok(fs.existsSync(path.join(target.templates, 'brand', 'template.json')));
	assert.equal(dirs.watchDir({ env: {}, home: h, platform: 'linux' }), target.watch);
});

test('migration across file systems: copied, verified, renamed into place, then the old one removed', t => {
	const h = home(t), lines = [];
	legacyState(h);
	fs.symlinkSync('settings.json', path.join(h, '.vigie-vuln', 'watch', 'projects', 'web', 'link'));
	const exdev = (from, to) => { if (/\.vigie-vuln/.test(from)) { const e = new Error('EXDEV: cross-device link not permitted'); e.code = 'EXDEV'; throw e; } fs.renameSync(from, to); };
	// A copy a crashed migration left behind is cleared first.
	const target = dirs.stateDirs({ env: {}, home: h, platform: 'linux' });
	write(path.join(`${target.watch}.migrating-1-deadbeef`, 'junk'), 'x');
	const result = migrateLegacyState({ homeDir: h, env: {}, platform: 'linux', notify: l => lines.push(l), rename: exdev });
	assert.deepEqual(result.moved.map(m => [m.name, m.how]), [['watch', 'copied'], ['templates', 'copied']]);
	assert.equal(read(path.join(target.watch, 'projects', 'web', 'history.jsonl')), '{"id":"a1"}\n');
	assert.equal(fs.readlinkSync(path.join(target.watch, 'projects', 'web', 'link')), 'settings.json');
	assert.equal(read(path.join(target.templates, 'brand', 'template.json')), '{"name":"brand"}');
	assert.ok(!fs.existsSync(path.join(h, '.vigie-vuln', 'watch')));
	assert.deepEqual(fs.readdirSync(path.dirname(target.watch)), ['watch']);
	assert.equal(lines.length, 2);
	// The verification compares contents, not only names.
	const { sameTree } = require('../lib/cache/state-migration');
	write(path.join(h, 'a', 'f'), 'one'); write(path.join(h, 'b', 'f'), 'two');
	assert.equal(sameTree(path.join(h, 'a'), path.join(h, 'b')), false);
});

test('migration waits for a running check: this process keeps the old directory, the next run moves it', t => {
	const h = home(t), lines = [];
	legacyState(h);
	const store = require('../lib/watch/store');
	const lock = path.join(h, '.vigie-vuln', 'watch', 'projects', 'web', 'lock');
	fs.writeFileSync(lock, JSON.stringify({ pid: process.pid, boot: store.bootIdentity(), at: new Date().toISOString() }));
	const result = migrateLegacyState({ homeDir: h, env: {}, platform: 'linux', notify: l => lines.push(l) });
	assert.deepEqual(result.postponed.map(p => p.name), ['watch']);
	assert.match(lines.join('\n'), /watch state stays in .*\.vigie-vuln\/watch for now: a check of web is running \(pid \d+\)/);
	assert.equal(dirs.watchDir({ env: {}, home: h, platform: 'linux' }), path.join(h, '.vigie-vuln', 'watch'));
	assert.deepEqual(result.moved.map(m => m.name), ['templates']);
	// The check ended (its lock gone): the next run moves the state.
	fs.rmSync(lock); dirs.resetPostponed();
	assert.deepEqual(migrateLegacyState({ homeDir: h, env: {}, platform: 'linux', notify: () => {} }).moved.map(m => m.name), ['watch']);
	assert.equal(dirs.watchDir({ env: {}, home: h, platform: 'linux' }), dirs.stateDirs({ env: {}, home: h, platform: 'linux' }).watch);
});

test('the 1.5.1 startup cleanup erases ~/.vigie-vuln/watch and templates, never the moved state', t => {
	// Before the move: what 1.5.1 does to a 1.6 directory (the bug).
	const before = home(t);
	cleanRoot151(legacyState(before));
	assert.deepEqual(fs.readdirSync(path.join(before, '.vigie-vuln')).sort(), ['cache.sqlite', 'config.json']);
	// After the move: the 1.5.1 cleanup runs, every file of the state and the templates is still there.
	const h = home(t);
	const root = legacyState(h);
	migrateLegacyState({ homeDir: h, env: {}, platform: 'linux', notify: () => {} });
	cleanRoot151(root);
	const target = dirs.stateDirs({ env: {}, home: h, platform: 'linux' });
	assert.equal(read(path.join(target.watch, 'projects', 'web', 'settings.json')), '{"name":"web"}');
	assert.equal(read(path.join(target.watch, 'projects', 'web', 'history.jsonl')), '{"id":"a1"}\n');
	assert.equal(read(path.join(target.templates, 'brand', 'template.json')), '{"name":"brand"}');
	// So does an override.
	const o = home(t), env = { VIGIEVULN_STATE_DIR: path.join(o, 'state') }, old = legacyState(o);
	migrateLegacyState({ homeDir: o, env, platform: 'linux', notify: () => {} });
	cleanRoot151(old);
	assert.ok(fs.existsSync(path.join(o, 'state', 'watch', 'projects', 'web', 'settings.json')));
});

test('startup moves the state on the first run of any command, --version included, and keeps the old paths until then', t => {
	const h = home(t);
	legacyState(h);
	const run = (args, extra = {}) => spawnSync(process.execPath, [CLI, ...args], { cwd: h, encoding: 'utf8', timeout: 60000,
		env: { PATH: process.env.PATH, HOME: h, USERPROFILE: h, NO_COLOR: '1', ...extra } });
	const r = run(['--version']);
	assert.equal(r.status, 0, r.stderr);
	assert.match(r.stdout, /^\d+\.\d+\.\d+/);
	assert.match(r.stderr, /watch state moved from .*\.vigie-vuln\/watch to .*\.local\/state\/vigievuln\/watch/);
	assert.ok(fs.existsSync(path.join(h, '.local', 'state', 'vigievuln', 'watch', 'projects', 'web', 'settings.json')));
	assert.ok(fs.existsSync(path.join(h, '.config', 'vigievuln', 'templates', 'brand', 'template.json')));
	assert.deepEqual(fs.readdirSync(path.join(h, '.vigie-vuln')).sort(), ['cache.sqlite', 'config.json']);
	// The watch commands and the template lookup read the new place.
	const list = run(['watch', 'list']);
	assert.equal(list.status, 0, list.stderr);
	assert.match(list.stdout, /web/);
	assert.doesNotMatch(list.stderr, /moved/);
	assert.match(run(['report', 'templates', 'list']).stdout, /brand\s+user/);
	// VIGIEVULN_STATE_DIR: one directory for both.
	const state = path.join(h, 'elsewhere');
	write(path.join(state, 'templates', 'other', 'template.json'), '{"name":"other"}');
	assert.match(run(['report', 'templates', 'list'], { VIGIEVULN_STATE_DIR: state }).stdout, /other\s+user/);
});

test('template lookup: a name is found in the templates directory of the platform', t => {
	const h = home(t);
	const tpl = require('../lib/reports/templates');
	const saved = { HOME: process.env.HOME, XDG_CONFIG_HOME: process.env.XDG_CONFIG_HOME, VIGIEVULN_STATE_DIR: process.env.VIGIEVULN_STATE_DIR };
	t.after(() => { for (const [k, v] of Object.entries(saved)) if (v === undefined) delete process.env[k]; else process.env[k] = v; });
	delete process.env.VIGIEVULN_STATE_DIR; delete process.env.XDG_CONFIG_HOME; process.env.HOME = h;
	tpl.initTemplate(path.join(h, '.config', 'vigievuln', 'templates', 'house'));
	assert.equal(tpl.resolveTemplate('house'), path.join(h, '.config', 'vigievuln', 'templates', 'house'));
	// Not under ~/.vigie-vuln/ any more.
	fs.mkdirSync(path.join(h, '.vigie-vuln', 'templates'), { recursive: true });
	fs.renameSync(path.join(h, '.config', 'vigievuln', 'templates', 'house'), path.join(h, '.vigie-vuln', 'templates', 'house'));
	assert.throws(() => tpl.resolveTemplate('house'), /report template not found: house .*\.config\/vigievuln\/templates/);
	process.env.XDG_CONFIG_HOME = path.join(h, 'cfg');
	tpl.initTemplate(path.join(h, 'cfg', 'vigievuln', 'templates', 'house'));
	assert.equal(tpl.resolveTemplate('house'), path.join(h, 'cfg', 'vigievuln', 'templates', 'house'));
});

test('schedule: units, crontab lines and hooks look in the directories the commands use', () => {
	const schedule = require('../lib/watch/schedule');
	const command = ['/usr/local/bin/vigievuln'];
	// The default directories: the account home is enough, nothing pinned.
	const plain = schedule.units('project', '6h', { scope: 'user', command, env: {} });
	assert.doesNotMatch(plain.files['vigievuln-watch.service'], /VIGIEVULN_STATE_DIR|XDG_/);
	assert.deepEqual(schedule.scheduleProblems('project', 'user', { env: {}, command, home: '/home/u', storeRoot: '/home/u/.local/state/vigievuln/watch', entries: ['web'] }), { errors: [], warnings: [] });
	// An entry kept in the old place (a migration postponed) is said: the unit would not look there.
	assert.match(schedule.scheduleProblems('project', 'user', { env: {}, command, home: '/home/u', storeRoot: '/home/u/.vigie-vuln/watch', entries: ['web'] }).errors.join(),
		/kept in \/home\/u\/\.vigie-vuln\/watch, but the user units run with HOME=\/home\/u and would look in \/home\/u\/\.local\/state\/vigievuln\/watch/);
	// Variables set when the units are written are carried by every unit and line.
	const env = { VIGIEVULN_STATE_DIR: '/var/lib/vigievuln' };
	const system = schedule.units('system', '1d', { scope: 'system', home: '/root', command, env });
	for (const name of ['vigievuln-system-watch.service', 'vigievuln-system-watch-collect.service'])
		assert.match(system.files[name], /^Environment=VIGIEVULN_STATE_DIR=\/var\/lib\/vigievuln$/m, name);
	assert.match(system.files['vigievuln-system-watch-collect.service'], /^ReadWritePaths=/m);
	assert.match(system.cron, /^17 3 \* \* \* VIGIEVULN_STATE_DIR=\/var\/lib\/vigievuln \/usr\/local\/bin\/vigievuln system watch check --quiet$/);
	assert.match(schedule.hookUnits({ home: '/root', databases: ['/var/lib/dpkg/status'], env }).files['vigievuln-system-watch-packages.service'], /^Environment=VIGIEVULN_STATE_DIR=\/var\/lib\/vigievuln$/m);
	assert.match(schedule.packageManagerHooks({ env }), /VIGIEVULN_STATE_DIR=\/var\/lib\/vigievuln /);
	const xdg = schedule.units('project', '6h', { scope: 'user', command, env: { XDG_STATE_HOME: '/data/state dir' } });
	assert.match(xdg.files['vigievuln-watch.service'], /^Environment="XDG_STATE_HOME=\/data\/state dir"$/m);
	assert.match(xdg.cron, / XDG_STATE_HOME='\/data\/state dir' \/usr\/local\/bin\/vigievuln watch check/);
	const root = { uid: 0, mode: 0o040755, isDirectory: () => true };
	assert.deepEqual(schedule.scheduleProblems('system', 'system', { env, command, home: '/root', storeRoot: '/var/lib/vigievuln/watch', templatesRoot: '/var/lib/vigievuln/templates', entries: ['web'], stat: () => root, realpath: p => p }), { errors: [], warnings: [] });
	// A root unit never reads templates another account can change.
	const stat = p => p.startsWith('/home/u') ? { uid: 1000, mode: 0o040755, isDirectory: () => true } : root;
	assert.match(schedule.scheduleProblems('system', 'system', { env: {}, command, home: '/root', storeRoot: '/root/.local/state/vigievuln/watch', templatesRoot: '/home/u/.config/vigievuln/templates', entries: ['web'], stat, realpath: p => p }).errors.join(),
		/\(the report templates directory\) is owned by uid 1000/);
});
