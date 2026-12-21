'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const schedule = require('../lib/watch/schedule');

test('ExecStart arguments: $ and % are literal for systemd; control characters are refused', () => {
	// Checked with systemd 257: ${BUILD} in a later argument is expanded even quoted, $${BUILD} stays
	// literal; the program's own path is never expanded (there, $$ would stay doubled).
	const command = ['/opt/${BUILD}/bin/node', '/opt/${BUILD}/100%/vigievuln.js'];
	const unit = schedule.units('project', '6h', { scope: 'user', command }).files['vigievuln-watch.service'];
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
	const { cron } = schedule.units('project', '6h', { scope: 'user', command });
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
