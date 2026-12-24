'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');
const store = require('../lib/watch/store');

function root(t) {
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-watch-store-'));
	store.setRoot(dir);
	t.after(() => { store.setRoot(null); fs.rmSync(dir, { recursive: true, force: true }); });
	return dir;
}
const lockFile = () => path.join(store.entryDir('system', 'db'), 'lock');
// A pid no process has: above the kernel's pid_max.
const DEAD = 2 ** 30;
const age = (file, ms) => { const at = new Date(Date.now() - ms); fs.utimesSync(file, at, at); };
// Linux reads the start time of a process (/proc): a live owner is known by it, whatever its lock's age.
// Elsewhere (macOS, Windows, hidepid) the heartbeat decides (V9).
const startTimeReadable = (() => { try { return !!fs.readFileSync(`/proc/${process.pid}/stat`, 'utf8'); } catch { return false; } })();

test('the lock of an entry: a fresh lock is never taken over, even empty or of a dead process; a stale one is', async t => {
	root(t);
	fs.mkdirSync(path.dirname(lockFile()), { recursive: true });
	// Another check has just created the lock and not written its owner yet.
	fs.writeFileSync(lockFile(), '');
	assert.equal(store.lock('system', 'db'), null, 'an empty lock is being written');
	assert.ok(fs.existsSync(lockFile()), 'and stays');
	// A lock whose owner is gone, but just created: still held for the grace period.
	fs.writeFileSync(lockFile(), JSON.stringify({ pid: DEAD, token: 'a'.repeat(32) }));
	assert.equal(store.lock('system', 'db'), null);
	// Older than the grace period, its owner gone: taken over.
	age(lockFile(), 10 * 60000);
	const release = store.lock('system', 'db');
	assert.equal(typeof release, 'function');
	const owner = JSON.parse(fs.readFileSync(lockFile(), 'utf8'));
	assert.equal(owner.pid, process.pid); assert.match(owner.token, /^[0-9a-f]{32}$/);
	// A live owner keeps its lock, however old; without a start time, one that has not renewed it for
	// 24 hours is not its owner any more (its pid was given to another process).
	age(lockFile(), 24 * 3600000);
	if (startTimeReadable) assert.equal(store.lock('system', 'db'), null);
	else { const taken = store.lock('system', 'db'); assert.equal(typeof taken, 'function', 'not renewed: taken over'); taken(); }
	// Releasing removes only the lock this check holds.
	fs.writeFileSync(lockFile(), JSON.stringify({ ...owner, token: 'b'.repeat(32) }));
	release();
	assert.ok(fs.existsSync(lockFile()), 'another owner\'s lock is not removed');
	fs.rmSync(lockFile());
	const again = store.lock('system', 'db'); again();
	assert.ok(!fs.existsSync(lockFile()));
	// An empty lock left long ago by a crash is not held forever.
	fs.writeFileSync(lockFile(), ''); age(lockFile(), 10 * 60000);
	const after = store.lock('system', 'db');
	assert.equal(typeof after, 'function'); after();
});

test('checks racing for a stale lock: exactly one holds it', async t => {
	const dir = root(t);
	fs.mkdirSync(path.dirname(lockFile()), { recursive: true });
	fs.writeFileSync(lockFile(), JSON.stringify({ pid: DEAD, token: 'c'.repeat(32) }));
	age(lockFile(), 10 * 60000);
	const script = `const store = require(${JSON.stringify(require.resolve('../lib/watch/store'))}); store.setRoot(${JSON.stringify(dir)});
		const release = store.lock('system', 'db');
		setTimeout(() => { process.stdout.write(release ? 'held' : 'busy'); if (release) release(); }, 400);`;
	const runs = Array.from({ length: 8 }, () => new Promise(resolve => {
		const child = spawn(process.execPath, ['-e', script]);
		let out = ''; child.stdout.on('data', d => { out += d; }); child.on('exit', () => resolve(out));
	}));
	const results = await Promise.all(runs);
	assert.equal(results.filter(r => r === 'held').length, 1, results.join(' '));
	assert.equal(results.filter(r => r === 'busy').length, 7);
});

test('a lock written during another boot is taken over, even when its pid now names a live process', async t => {
	root(t);
	fs.mkdirSync(path.dirname(lockFile()), { recursive: true });
	// After a reboot, the pid of the check that held the lock is this test's (no start time recorded:
	// macOS, Windows or hidepid, where /proc cannot tell the processes apart).
	// Another boot, told the way this machine tells its boots: a boot_id (Linux), else a boot time a day earlier.
	const here = store.bootIdentity();
	const other = /^at:\d+$/.test(here || '') ? `at:${Number(here.slice(3)) - 86400}` : '00000000-0000-4000-8000-000000000000';
	fs.writeFileSync(lockFile(), JSON.stringify({ pid: process.pid, boot: other, token: 'd'.repeat(32), at: new Date(Date.now() - 3600000).toISOString() }));
	age(lockFile(), 10 * 60000);
	const release = store.lock('system', 'db');
	assert.equal(typeof release, 'function', 'another boot: its owner is gone');
	assert.equal(JSON.parse(fs.readFileSync(lockFile(), 'utf8')).boot, store.bootIdentity());
	// Written during this boot by a live process: kept.
	age(lockFile(), 10 * 60000);
	assert.equal(store.lock('system', 'db'), null);
	release();
	// Boot times read from the uptime are one boot within a few minutes of clock adjustment.
	assert.equal(store.sameBoot('at:1000000', 'at:1000120'), true);
	assert.equal(store.sameBoot('at:1000000', 'at:1090000'), false);
	assert.equal(store.sameBoot(undefined, 'at:1'), true, 'a lock of an earlier release: unknown, judged by its pid');
});

test('a damaged state file is set aside with a warning instead of failing every reader', async t => {
	const dir = root(t);
	store.writeSettings('system', 'db', { name: 'db', kind: 'system' });
	fs.writeFileSync(path.join(store.entryDir('system', 'db'), 'state.json'), '{"lastCheck": {"at"');
	fs.writeFileSync(path.join(dir, 'defaults.json'), '[1, 2');
	store.takeWarnings();
	assert.deepEqual(store.readState('system', 'db'), {});
	assert.equal(store.readDefaults().sendmail, '/usr/sbin/sendmail');
	const warnings = store.takeWarnings();
	assert.equal(warnings.length, 2, warnings.join('\n'));
	assert.match(warnings[0], /state\.json could not be read .*set aside as state\.json\.damaged-/);
	assert.ok(fs.readdirSync(store.entryDir('system', 'db')).some(f => f.startsWith('state.json.damaged-')), 'kept for inspection');
	assert.ok(!fs.existsSync(path.join(store.entryDir('system', 'db'), 'state.json')));
	// settings.json is never set aside: the entry would silently stop being watched.
	fs.writeFileSync(path.join(store.entryDir('system', 'db'), 'settings.json'), '{');
	assert.throws(() => store.readSettings('system', 'db'), /cannot read .*settings\.json/);
	assert.ok(store.exists('system', 'db'));
});

test('history: written whole and renamed; a torn line is skipped with a warning', async t => {
	root(t);
	store.writeSettings('system', 'db', { name: 'db', kind: 'system' });
	store.appendHistory('system', 'db', { id: 'a' });
	const file = path.join(store.entryDir('system', 'db'), 'history.jsonl');
	// A line cut by a crash during a write in place (earlier releases).
	fs.appendFileSync(file, '{"id":"b","events":[{"ty');
	store.takeWarnings();
	assert.deepEqual(store.readHistory('system', 'db').map(a => a.id), ['a']);
	assert.match(store.takeWarnings()[0], /1 line that could not be read was skipped/);
	store.appendHistory('system', 'db', { id: 'c' });
	assert.equal(fs.readFileSync(file, 'utf8'), '{"id":"a"}\n{"id":"c"}\n', 'the torn line is dropped at the next write');
	assert.deepEqual(fs.readdirSync(store.entryDir('system', 'db')).filter(f => f.endsWith('.tmp')), []);
});

test('V9: without a process start time, the heartbeat decides: a reused pid is not an owner, a clock step does not kill one', t => {
	root(t);
	fs.mkdirSync(path.dirname(lockFile()), { recursive: true });
	// macOS/Windows: no start time; boot from the uptime, moved 20 minutes by a clock step; renewed a minute ago.
	const owner = { pid: process.pid, boot: 'at:1000000', heartbeat: 60000, token: 'f'.repeat(32), at: new Date().toISOString() };
	const now = Date.now();
	assert.equal(store.ownerAlive({ ...owner, boot: 'at:1001200' }, { heartbeatAt: now - 60000, now }), true, 'a clock step does not make a live owner another boot');
	// The pid given to another process after a crash: no heartbeat for 20 minutes.
	assert.equal(store.ownerAlive(owner, { heartbeatAt: now - 20 * 60000, now }), false);
	// Through lock(): the stale lock is taken over.
	fs.writeFileSync(lockFile(), JSON.stringify(owner));
	age(lockFile(), 20 * 60000);
	const release = store.lock('system', 'db');
	assert.equal(typeof release, 'function');
	release();
});

test('V12: the time a lock is held is monotonic within one boot, boot_id or boot time; the wall clock otherwise', () => {
	const mono = Number(process.hrtime.bigint() / 1000000n), now = Date.now();
	const owner = boot => ({ pid: process.pid, boot, mono: mono - 60000, at: new Date(now - 14 * 3600000).toISOString() });
	const uuid = '11111111-1111-4111-8111-111111111111';
	const about = (ms, expected) => Math.abs(ms - expected) < 5000;
	assert.ok(about(store.heldMs(owner(uuid), now, uuid), 60000), 'one boot_id: monotonic');
	assert.ok(about(store.heldMs(owner('at:1000000'), now, 'at:1000120'), 60000), 'boot times within the slack (macOS, Windows): monotonic');
	assert.ok(about(store.heldMs(owner('at:1000000'), now, 'at:1090000'), 14 * 3600000), 'another boot time: the wall clock');
	assert.ok(about(store.heldMs(owner(uuid), now, '22222222-2222-4222-8222-222222222222'), 14 * 3600000), 'another boot_id: the wall clock');
	assert.ok(about(store.heldMs(owner('at:1000000'), now, uuid), 14 * 3600000), 'boots told apart differently: the wall clock');
	assert.ok(about(store.heldMs(owner(undefined), now, uuid), 14 * 3600000), 'a lock of an earlier release: the wall clock');
});

test('V9: a held lock is renewed (heartbeat) while its owner lives', async t => {
	root(t);
	const timers = [];
	const original = global.setInterval;
	global.setInterval = (fn, ms) => { const timer = original(fn, 1e9); timers.push({ fn, ms }); return timer; };
	let release;
	try { release = store.lock('system', 'db'); } finally { global.setInterval = original; }
	assert.equal(timers.length, 1); assert.equal(timers[0].ms, store.HEARTBEAT_MS);
	age(lockFile(), 30 * 60000);
	timers[0].fn();
	assert.ok(Date.now() - fs.statSync(lockFile()).mtimeMs < 5000, 'renewed');
	release();
});

test('V10: a stale lock replaced while it is being taken over is put back, never removed', t => {
	root(t);
	fs.mkdirSync(path.dirname(lockFile()), { recursive: true });
	fs.writeFileSync(lockFile(), JSON.stringify({ pid: DEAD, token: 'a'.repeat(32) }));
	age(lockFile(), 10 * 60000);
	const original = fs.renameSync;
	// Between the judgement and the claim, the dead owner's lock is replaced by a new owner's.
	fs.renameSync = (from, to) => {
		if (String(to).includes('.stale.')) { fs.rmSync(from); fs.writeFileSync(from, JSON.stringify({ pid: process.pid, token: 'n'.repeat(32) })); }
		return original(from, to);
	};
	let got;
	try { got = store.lock('system', 'db'); } finally { fs.renameSync = original; }
	assert.equal(got, null, 'not taken');
	assert.equal(JSON.parse(fs.readFileSync(lockFile(), 'utf8')).token, 'n'.repeat(32), 'the new owner keeps its lock');
	assert.deepEqual(fs.readdirSync(path.dirname(lockFile())).filter(f => f.includes('.stale.') || f.endsWith('.reclaim')), []);
});

test('V10: deliver.lock: a dead delivery is taken over at once, a lock being written is not', t => {
	root(t);
	const file = path.join(store.entryDir('system', 'db'), 'deliver.lock');
	fs.mkdirSync(path.dirname(file), { recursive: true });
	fs.writeFileSync(file, '');
	assert.equal(store.lock('system', 'db', { file: 'deliver.lock', graceMs: 5000, deadGraceMs: 0 }), null, 'empty: being written');
	fs.writeFileSync(file, JSON.stringify({ pid: DEAD, token: 'b'.repeat(32) }));
	const release = store.lock('system', 'db', { file: 'deliver.lock', graceMs: 5000, deadGraceMs: 0 });
	assert.equal(typeof release, 'function', 'its owner is gone');
	release();
	// Written in the millisecond Date.now() is still in: a modification time a fraction of a millisecond
	// past it (a file system with fine-grained timestamps, CI runners) is no younger than "at once".
	const now = Date.now(), at = (now + 0.75) / 1000;
	fs.writeFileSync(file, JSON.stringify({ pid: DEAD, token: 'c'.repeat(32) }));
	fs.utimesSync(file, at, at);
	const realNow = Date.now;
	Date.now = () => now;
	let again;
	try { again = store.lock('system', 'db', { file: 'deliver.lock', graceMs: 5000, deadGraceMs: 0 }); } finally { Date.now = realNow; }
	assert.equal(typeof again, 'function', 'a dead owner\'s lock of this very millisecond is taken over too');
	again();
	// An unreadable lock of that millisecond is still being written: kept for its grace period.
	fs.writeFileSync(file, ''); fs.utimesSync(file, at, at);
	Date.now = () => now;
	try { assert.equal(store.lock('system', 'db', { file: 'deliver.lock', graceMs: 5000, deadGraceMs: 0 }), null); } finally { Date.now = realNow; }
});

test('damaged copies are kept for inspection, the last five only', t => {
	root(t);
	store.writeSettings('system', 'db', { name: 'db', kind: 'system' });
	const dir = store.entryDir('system', 'db');
	for (let i = 0; i < 8; i++) { fs.writeFileSync(path.join(dir, 'state.json'), '{'); fs.writeFileSync(path.join(dir, `state.json.damaged-2026-01-0${i}`), 'old'); store.readJson(path.join(dir, 'state.json'), null, { quarantine: true }); }
	assert.equal(fs.readdirSync(dir).filter(f => f.startsWith('state.json.damaged-')).length, 5);
	store.takeWarnings();
});
