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
	// A live owner keeps its lock, however old.
	age(lockFile(), 24 * 3600000);
	assert.equal(store.lock('system', 'db'), null);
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
	fs.writeFileSync(lockFile(), JSON.stringify({ pid: process.pid, boot: '00000000-0000-4000-8000-000000000000', token: 'd'.repeat(32), at: new Date(Date.now() - 3600000).toISOString() }));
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
	assert.match(store.takeWarnings()[0], /1 line\(s\) that could not be read were skipped/);
	store.appendHistory('system', 'db', { id: 'c' });
	assert.equal(fs.readFileSync(file, 'utf8'), '{"id":"a"}\n{"id":"c"}\n', 'the torn line is dropped at the next write');
	assert.deepEqual(fs.readdirSync(store.entryDir('system', 'db')).filter(f => f.endsWith('.tmp')), []);
});
