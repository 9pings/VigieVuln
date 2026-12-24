'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const schedule = require('../lib/watch/schedule');

test('ExecStart arguments: $ and % are literal for systemd; control characters are refused', () => {
	// Checked with systemd 257: ${BUILD} in a later argument is expanded even quoted, $${BUILD} stays
	// literal; the program's own path is never expanded (there, $$ would stay doubled).
	const command = ['/opt/${BUILD}/bin/node', '/opt/${BUILD}/100%/vigievuln.js'];
	// env {}: the directories of the default layout (XDG_CONFIG_HOME set in the test's environment pins them otherwise).
	const unit = schedule.units('project', '6h', { scope: 'user', command, env: {} }).files['vigievuln-watch.service'];
	const exec = unit.split('\n').find(line => line.startsWith('ExecStart='));
	assert.equal(exec, 'ExecStart="/opt/${BUILD}/bin/node" "/opt/$${BUILD}/100%%/vigievuln.js" watch check --quiet');
	// Environment= and ReadWritePaths= expand specifiers, not variables.
	assert.equal(schedule.unitArg('/home/a$b'), '"/home/a$b"');
	assert.equal(schedule.execArg('$HOME'), '"$$HOME"');
	for (const value of ['/opt/a\nExecStartPre=/bin/sh', '/opt/a\rb', '/opt/\x00']) {
		assert.throws(() => schedule.unitArg(value), /control character/);
		assert.throws(() => schedule.execArg(value), /control character/);
	}
	assert.throws(() => schedule.units('project', '6h', { scope: 'user', command: ['/opt/a\nb'] }), /control character/);
	// A crontab turns an unescaped % into a new line.
	const { cron } = schedule.units('project', '6h', { scope: 'user', command, env: {} });
	assert.equal(cron, "17 */6 * * * '/opt/${BUILD}/bin/node' '/opt/${BUILD}/100\\%/vigievuln.js' watch check --quiet");
});

test('a crontab line only for intervals cron keeps; otherwise the nearest ones it can', () => {
	const cron = every => schedule.parseEvery(every).cron;
	assert.deepEqual(['15m', '20m', '30m', '60m', '1h', '2h', '8h', '12h', '24h', '1d', '7d', '2d'].map(cron),
		['*/15 * * * *', '*/20 * * * *', '*/30 * * * *', '17 * * * *', '17 * * * *', '17 */2 * * *', '17 */8 * * *', '17 */12 * * *', '17 3 * * *', '17 3 * * *', '17 3 * * 0', '17 3 */2 * *']);
	for (const [every, nearest] of [['90m', /1h or 2h/], ['45m', /30m or 1h/], ['5h', /4h or 6h/], ['36h', /1d or 2d/], ['25m', /20m or 30m/]]) {
		const interval = schedule.parseEvery(every);
		assert.equal(interval.cron, null, every);
		assert.match(interval.cronError, new RegExp(`cron cannot run a check every ${interval.text}`));
		assert.match(interval.cronError, nearest);
	}
	assert.equal(schedule.parseEvery('90m').systemd, '90min', 'a systemd timer keeps any interval');
	assert.match(schedule.parseEvery('3d').cronNote, /restarts on the 1st of each month/);
});

test('a failed install leaves nothing behind, and an interrupted one stays removable by schedule off', async t => {
	const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
	const store = require('../lib/watch/store');
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-watch-schedule-'));
	store.setRoot(path.join(dir, 'watch'));
	t.after(() => { store.setRoot(null); fs.rmSync(dir, { recursive: true, force: true }); });
	const units = path.join(dir, 'units'), generated = schedule.units('project', '6h', { scope: 'user' });
	const calls = [];
	const failing = (cmd, args) => { calls.push(args.join(' ')); if (args.includes('enable')) { const e = new Error('Failed to enable unit'); e.stderr = 'Failed to connect to bus'; throw e; } return ''; };
	assert.throws(() => schedule.install('project', { scope: 'user', files: generated.files, enable: generated.timer }, { run: failing, dir: units }), /Failed to enable/);
	assert.deepEqual(fs.readdirSync(units), [], 'the unit files are removed');
	assert.equal(schedule.readRecord().project, undefined);
	assert.ok(calls.includes('--user disable --now vigievuln-watch.timer'));
	// Stopped between writing the units and enabling them (a crash): the record already names them.
	let recorded = null;
	schedule.install('project', { scope: 'user', files: generated.files, enable: generated.timer }, { run: (cmd, args) => { if (args.includes('daemon-reload')) recorded = schedule.readRecord().project?.files || null; return ''; }, dir: units });
	assert.deepEqual([...recorded].sort(), Object.keys(generated.files).map(f => path.join(units, f)).sort(), 'recorded before systemd is asked');
	const removed = schedule.uninstall('project', { run: () => '' });
	assert.equal(removed.files.length, 2);
	assert.deepEqual(fs.readdirSync(units), []);
});

test('systemd is used only when the manager of the scope answers; projects are user units only', () => {
	const answers = (cmd, args) => { if (args.join(' ') === '--user show --property=Version') return 'Version=257.13\n'; throw new Error('Failed to connect to bus: No medium found'); };
	assert.equal(schedule.hasSystemd('user', { run: answers, booted: () => true }), true);
	assert.equal(schedule.hasSystemd('system', { run: answers, booted: () => true }), false);
	assert.equal(schedule.hasSystemd('user', { run: answers, booted: () => false }), false, 'not booted with systemd');
	assert.equal(schedule.defaultScope('project'), 'user');
	assert.throws(() => schedule.units('project', '6h', { scope: 'system' }), /user units only/);
});

test('F1: the standalone executable runs itself, never the build machine script', () => {
	const { selfCommand, isCompiled, CLI } = require('../lib/watch/runner');
	// What bun build --compile gives at run time (checked with bun 1.3): argv[1] in the embedded file
	// system, __filename still the build machine's path.
	assert.deepEqual(selfCommand({ versions: { bun: '1.3.0' }, argv1: '/$bunfs/root/vigievuln', execPath: '/usr/local/bin/vigievuln' }), ['/usr/local/bin/vigievuln']);
	assert.equal(isCompiled({ versions: { bun: '1.3.0' }, argv1: 'B:\\~BUN\\root\\vigievuln.exe' }), true);
	assert.equal(isCompiled({ versions: { bun: '1.3.0' }, argv1: '/home/u/cli/vigievuln.js' }), false);
	assert.deepEqual(selfCommand({ versions: { node: '22' }, argv1: '/x/vigievuln.js', execPath: '/usr/bin/node' }), ['/usr/bin/node', CLI]);
	const unit = schedule.units('system', '1d', { scope: 'system', home: '/root', command: ['/usr/local/bin/vigievuln'] }).files['vigievuln-system-watch.service'];
	assert.match(unit, /^ExecStart=\/usr\/local\/bin\/vigievuln system watch check --quiet --collected$/m);
});

test('V18/F8: the units look where the entries are, and root runs only root-owned code', () => {
	const stats = new Map();
	const stat = p => { if (!stats.has(p)) { const e = new Error('ENOENT'); e.code = 'ENOENT'; throw e; } return stats.get(p); };
	const dir = (uid, mode = 0o755) => ({ uid, mode: 0o040000 | mode, isDirectory: () => true });
	const file = (uid, mode = 0o755) => ({ uid, mode: 0o100000 | mode, isDirectory: () => false });
	// Entries written under the user's HOME (sudo -E) while the unit runs with root's home: refused, said.
	const elsewhere = schedule.scheduleProblems('system', 'system', { platform: 'linux', env: {}, command: ['/bin/sh'], home: '/root', storeRoot: '/home/u/.config/vigie-vuln/watch', entries: ['web'], stat: () => dir(0) });
	assert.match(elsewhere.errors.join(), /kept in \/home\/u\/\.config\/vigie-vuln\/watch, but the system units run with HOME=\/root/);
	// Nothing watched where the unit looks: said, not refused.
	const empty = schedule.scheduleProblems('project', 'user', { platform: 'linux', env: {}, command: ['/bin/sh'], home: '/home/u', storeRoot: '/home/u/.config/vigie-vuln/watch', entries: [] });
	assert.deepEqual(empty.errors, []);
	assert.match(empty.warnings.join(), /no project is watched in \/home\/u\/\.config\/vigie-vuln\/watch yet/);
	// macOS: a crontab line runs with the account's home and finds the entries in its Library.
	assert.deepEqual(schedule.scheduleProblems('project', 'user', { platform: 'darwin', env: {}, command: ['/bin/sh'], home: '/Users/u', storeRoot: '/Users/u/Library/Application Support/VigieVuln/watch', entries: ['web'] }), { errors: [], warnings: [] });
	assert.match(schedule.scheduleProblems('project', 'user', { platform: 'darwin', env: {}, command: ['/bin/sh'], home: '/Users/u', storeRoot: '/Users/u/.config/vigie-vuln/watch', entries: ['web'] }).errors.join(),
		/would look in \/Users\/u\/Library\/Application Support\/VigieVuln\/watch/);
	// A root unit running a user's nvm Node and checkout: refused.
	for (const p of ['/', '/home', '/root', '/root/.config', '/root/.config/vigie-vuln', '/root/.config/vigie-vuln/watch', '/root/.cache', '/root/.cache/vigie-vuln', '/usr', '/usr/bin', '/usr/bin/node']) stats.set(p, p === '/usr/bin/node' ? file(0) : dir(0, p === '/root' ? 0o700 : 0o755));
	stats.set('/home/u', dir(1000)); stats.set('/home/u/cli', dir(1000)); stats.set('/home/u/cli/vigievuln.js', file(1000, 0o644)); stats.set('/home/u/cli/lib', dir(1000));
	const user = schedule.scheduleProblems('system', 'system', { platform: 'linux', env: {}, command: ['/usr/bin/node', '/home/u/cli/vigievuln.js'], home: '/root', storeRoot: '/root/.config/vigie-vuln/watch', configRoot: '/root/.config/vigie-vuln', cacheRoot: '/root/.cache/vigie-vuln', entries: ['web'], stat, realpath: p => p });
	assert.match(user.errors.join(), /\/home\/u\/cli\/vigievuln\.js \(the CLI\) is owned by uid 1000/);
	// A group- or world-writable directory on the way: refused too.
	stats.set('/opt', dir(0, 0o777)); stats.set('/opt/vigievuln', file(0));
	assert.match(schedule.scheduleProblems('system', 'system', { platform: 'linux', env: {}, command: ['/opt/vigievuln'], home: '/root', storeRoot: '/root/.config/vigie-vuln/watch', configRoot: '/root/.config/vigie-vuln', cacheRoot: '/root/.cache/vigie-vuln', entries: ['web'], stat, realpath: p => p }).errors.join(), /\/opt \(the program\) is writable by others/);
	// Root-owned all the way: nothing to say.
	stats.set('/usr/local', dir(0)); stats.set('/usr/local/bin', dir(0)); stats.set('/usr/local/bin/vigievuln', file(0));
	assert.deepEqual(schedule.scheduleProblems('system', 'system', { platform: 'linux', env: {}, command: ['/usr/local/bin/vigievuln'], home: '/root', storeRoot: '/root/.config/vigie-vuln/watch', configRoot: '/root/.config/vigie-vuln', cacheRoot: '/root/.cache/vigie-vuln', entries: ['web'], stat, realpath: p => p }), { errors: [], warnings: [] });
});

test('Windows has neither systemd nor cron: schedule says so and gives the command for the Task Scheduler', () => {
	for (const platform of ['linux', 'darwin', 'freebsd']) assert.equal(schedule.unsupportedHere('project', { platform }), null, platform);
	const command = ['C:\\Program Files\\nodejs\\node.exe', 'C:\\Users\\u\\AppData\\Roaming\\npm\\node_modules\\vigievuln\\vigievuln.js'];
	assert.equal(schedule.unsupportedHere('project', { platform: 'win32', command }),
		'watch schedule installs systemd units or prints a crontab line, and Windows has neither: nothing installed. Schedule this command with the Task Scheduler (taskschd.msc, or schtasks /Create) instead: ' +
		'"C:\\Program Files\\nodejs\\node.exe" "C:\\Users\\u\\AppData\\Roaming\\npm\\node_modules\\vigievuln\\vigievuln.js" watch check --quiet');
	assert.match(schedule.unsupportedHere('system', { platform: 'win32', command: ['C:\\vv\\vigievuln.exe'] }), /^system watch schedule .*: "C:\\vv\\vigievuln\.exe" system watch check --quiet$/);
});
