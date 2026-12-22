'use strict';
/**
 * lib/cache/state-migration.js — moves the watch state and the user's report templates out of
 * ~/.vigie-vuln/ (where the 1.6 development builds kept them, and where the startup of vigievuln 1.5.x
 * erases them) to their own directories (lib/cache/state-dirs.js). Run at startup, before any command.
 *
 * For each of watch/ and templates/, when the old directory exists:
 * - the new one does not exist (or is an empty directory): moved, by one rename on the same file
 *   system, else copied beside the destination, verified file by file (size and SHA-256), renamed into
 *   place, and only then the old one removed; one line on standard error says so;
 * - the new one holds something: nothing is merged; the new one is used and a warning names both,
 *   at every run, until the old one is removed by hand;
 * - a check holds an entry's lock in the old directory (a process started before the upgrade):
 *   not moved this time, this process keeps the old directory (state-dirs postpone), the next run
 *   moves it.
 * One migration at a time: an exclusive lock file beside the new directories (a 1.6 process started
 * meanwhile waits for it, then finds the directory moved). A failure never stops the command: it is
 * said, and the old directory stays in use.
 */
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const dirs = require('./state-dirs');

const LOCK_STALE_MS = 10 * 60000, LOCK_WAIT_MS = 30000;
const statOrNull = file => { try { return fs.lstatSync(file); } catch (error) { if (error.code === 'ENOENT') return null; throw error; } };
const sleep = ms => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
const pidAlive = pid => { try { process.kill(pid, 0); return true; } catch (error) { return error.code === 'EPERM'; } };

// The migration lock: created exclusively; taken over when its owner is gone or it is older than LOCK_STALE_MS.
function acquire(file, { wait = LOCK_WAIT_MS } = {}) {
	fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
	const until = Date.now() + wait;
	for (;;) {
		try {
			const fd = fs.openSync(file, 'wx', 0o600);
			try { fs.writeSync(fd, JSON.stringify({ pid: process.pid, at: new Date().toISOString() })); } finally { fs.closeSync(fd); }
			return () => fs.rmSync(file, { force: true });
		} catch (error) { if (error.code !== 'EEXIST') throw error; }
		const seen = statOrNull(file);
		let owner = null;
		try { owner = JSON.parse(fs.readFileSync(file, 'utf8')); } catch { /* being written, or gone */ }
		if (seen && (Date.now() - seen.mtimeMs > LOCK_STALE_MS || (owner && Number.isSafeInteger(owner.pid) && !pidAlive(owner.pid)))) { fs.rmSync(file, { force: true }); continue; }
		if (Date.now() >= until) return null;
		sleep(200);
	}
}

// A check (or a delivery) of an entry in the old watch directory whose process is alive.
function runningCheck(watchRoot) {
	const store = require('../watch/store');
	for (const kind of Object.values(store.KINDS)) {
		let names = [];
		try { names = fs.readdirSync(path.join(watchRoot, kind)); } catch { continue; }
		for (const name of names) for (const base of ['lock', 'deliver.lock']) {
			const file = path.join(watchRoot, kind, name, base), seen = fs.statSync(file, { throwIfNoEntry: false });
			if (!seen) continue;
			let owner = null;
			try { owner = JSON.parse(fs.readFileSync(file, 'utf8')); } catch { /* unreadable: being written */ }
			// An unreadable lock younger than the grace period is a lock being written: alive.
			if (owner ? store.ownerAlive(owner, { heartbeatAt: seen.mtimeMs }) : Date.now() - seen.mtimeMs < store.LOCK_GRACE_MS) return { name, pid: owner?.pid || null };
		}
	}
	return null;
}

// Every file, directory and link under root, relative: { type, size, hash | target }.
function tree(root) {
	const out = new Map();
	const walk = rel => {
		for (const name of fs.readdirSync(path.join(root, rel)).sort()) {
			const file = path.join(root, rel, name), key = path.join(rel, name), stat = fs.lstatSync(file);
			if (stat.isSymbolicLink()) out.set(key, { type: 'link', target: fs.readlinkSync(file) });
			else if (stat.isDirectory()) { out.set(key, { type: 'dir' }); walk(key); }
			else if (stat.isFile()) out.set(key, { type: 'file', size: stat.size, hash: crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex') });
			else out.set(key, { type: 'other' });
		}
	};
	walk('');
	return out;
}
function sameTree(a, b) {
	const x = tree(a), y = tree(b);
	if (x.size !== y.size) return false;
	for (const [key, value] of x) if (JSON.stringify(value) !== JSON.stringify(y.get(key))) return false;
	return true;
}

// Moves from to to: a rename, or across file systems a verified copy then the removal of the source.
function move(from, to, { rename = fs.renameSync } = {}) {
	try { rename(from, to); return 'renamed'; }
	catch (error) { if (error.code !== 'EXDEV') throw error; }
	const temp = `${to}.migrating-${process.pid}-${crypto.randomBytes(4).toString('hex')}`;
	try {
		fs.cpSync(from, temp, { recursive: true, errorOnExist: true, force: false, preserveTimestamps: true, verbatimSymlinks: true });
		fs.chmodSync(temp, 0o700);
		if (!sameTree(from, temp)) throw new Error('the copy differs from the original');
		fs.renameSync(temp, to);
	} catch (error) {
		fs.rmSync(temp, { recursive: true, force: true });
		throw new Error(`copy to ${to} failed: ${error.message}`);
	}
	// In place and verified: the new directory is the one used from now on, even if the old one stays.
	try { fs.rmSync(from, { recursive: true, force: true }); }
	catch (error) { return { how: 'copied', leftover: error.message }; }
	return 'copied';
}

const LABEL = { watch: 'watch state', templates: 'report templates' };

/**
 * → { moved: [{ name, from, to, how }], conflicts: [{ name, old, current }], postponed: [{ name, reason }] }
 * notify(line): the one-line notices and warnings (standard error by default).
 */
function migrateLegacyState({ homeDir = os.homedir(), env = process.env, platform = process.platform, notify = line => process.stderr.write(line + '\n'), rename = fs.renameSync, wait = LOCK_WAIT_MS } = {}) {
	const result = { moved: [], conflicts: [], postponed: [] };
	const legacy = dirs.legacyDirs({ home: homeDir }), target = dirs.stateDirs({ env, home: homeDir, platform });
	const keep = (name, reason) => { dirs.postpone(name); result.postponed.push({ name, reason }); notify(`VigieVuln: the ${LABEL[name]} stay${name === 'watch' ? 's' : ''} in ${legacy[name]} for now: ${reason}`); };
	const pending = ['watch', 'templates'].filter(name => {
		if (path.resolve(legacy[name]) === path.resolve(target[name])) return false;
		const old = statOrNull(legacy[name]);
		return old && old.isDirectory() && !old.isSymbolicLink();
	});
	if (!pending.length) return result;
	let release;
	try { release = acquire(path.join(path.dirname(target.watch), '.vigievuln-migration.lock'), { wait }); }
	catch (error) { for (const name of pending) keep(name, `cannot create ${path.dirname(target[name])} (${error.message})`); return result; }
	if (!release) { for (const name of pending) keep(name, 'another vigievuln is moving it'); return result; }
	try {
		for (const name of pending) {
			const from = legacy[name], to = target[name];
			try {
				// Seen again under the lock: another process may have moved it meanwhile.
				if (!statOrNull(from)) continue;
				const current = statOrNull(to);
				if (current) {
					let empty = false;
					try { empty = current.isDirectory() && !current.isSymbolicLink() && !fs.readdirSync(to).length; } catch { /* unreadable: not empty */ }
					if (!empty) {
						result.conflicts.push({ name, old: from, current: to });
						notify(`VigieVuln: warning: ${from} and ${to} both exist; ${to} is used and nothing was merged: move what you need from ${from}, then remove it (vigievuln 1.5 would erase it)`);
						continue;
					}
					fs.rmdirSync(to);
				}
				const running = name === 'watch' && runningCheck(from);
				if (running) { keep(name, `a check of ${running.name} is running${running.pid ? ` (pid ${running.pid})` : ''}; it moves to ${to} at the next run`); continue; }
				fs.mkdirSync(path.dirname(to), { recursive: true, mode: 0o700 });
				// Copies a crashed migration left beside the destination.
				for (const entry of fs.readdirSync(path.dirname(to))) if (entry.startsWith(path.basename(to) + '.migrating-')) fs.rmSync(path.join(path.dirname(to), entry), { recursive: true, force: true });
				const moved = move(from, to, { rename }), how = typeof moved === 'string' ? moved : moved.how;
				result.moved.push({ name, from, to, how });
				notify(`VigieVuln: the ${LABEL[name]} moved from ${from} to ${to} (vigievuln 1.5 erases ${path.dirname(from)} at startup)`);
				if (moved.leftover) notify(`VigieVuln: warning: ${from} could not be removed after its copy (${moved.leftover}); ${to} is used: remove ${from} by hand`);
			} catch (error) {
				keep(name, `not moved to ${to} (${error.message}); the next run tries again`);
			}
		}
	} finally { release(); }
	return result;
}

module.exports = { migrateLegacyState, move, sameTree };
