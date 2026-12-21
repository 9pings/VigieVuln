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
