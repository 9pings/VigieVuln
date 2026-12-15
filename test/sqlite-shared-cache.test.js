'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
const { spawn } = require('node:child_process');
const { openSqlite } = require('../lib/cache/sqlite-driver');

// Two scans sharing a cache: the second writer used to give up after five seconds ("database is locked").
test('a writer waits for another process holding the cache for more than five seconds', async t => {
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-sqlite-shared-'));
	let db, holder;
	// One hook, in this order: Windows cannot remove a database file the other process or this one still holds.
	t.after(async () => {
		if (holder && holder.exitCode === null && holder.signalCode === null) {
			const exited = new Promise(resolve => holder.once('exit', resolve));
			holder.kill();
			await exited;
		}
		db?.close();
		fs.rmSync(dir, { recursive: true, force: true });
	});
	const file = path.join(dir, 'cache.sqlite');
	db = openSqlite(file);
	db.exec('CREATE TABLE t (v TEXT)');
	holder = spawn(process.execPath, ['-e', `
		const { openSqlite } = require(${JSON.stringify(path.resolve(__dirname, '../lib/cache/sqlite-driver'))});
		const db = openSqlite(${JSON.stringify(file)});
		db.exec('BEGIN IMMEDIATE'); db.exec("INSERT INTO t VALUES ('holder')");
		console.log('holding');
		setTimeout(() => { db.exec('COMMIT'); db.close(); }, 6500);
	`], { stdio: ['ignore', 'pipe', 'inherit'] });
	await new Promise((resolve, reject) => { holder.stdout.once('data', resolve); holder.once('error', reject); });
	const started = Date.now();
	db.exec("INSERT INTO t VALUES ('waiter')");
	assert.ok(Date.now() - started >= 5000, 'the write waited for the other process');
	await new Promise(resolve => holder.once('exit', resolve));
	assert.deepEqual(db.prepare('SELECT v FROM t ORDER BY v').all().map(r => r.v), ['holder', 'waiter']);
});
