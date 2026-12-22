'use strict';
/**
 * lib/cache/migration.js — moves what VigieVuln kept in the home directory up to 1.5 (and in the
 * 1.6 development builds) into the configuration and cache directories (lib/cache/directory.js).
 * Run at the start of every command (lib/cache/startup.js, the watch commands), never by library use.
 *
 *   ~/.vigie-vuln/config.json          → <config>/config.json
 *   ~/.vigie-vuln/watch/, templates/   → <config>/watch/, <config>/templates/
 *   ~/.vigie-vuln/cache.sqlite(-wal)   → <cache>/cache.sqlite(-wal)
 *   ~/.vigie-vuln/ anything else       obsolete (what every startup since 1.2 erased there)
 *   ~/.vigievuln/ (account session)    → the session directory
 *   ~/.vigie-vuln-proxy-scopes/        → <cache>/proxy-scopes/
 *   ~/.vigie-vuln-proxy-cache/         → <cache>/serve-cache/
 *   $XDG_STATE_HOME/vigievuln/watch, $XDG_CONFIG_HOME/vigievuln/templates (1.6 development builds;
 *   %LOCALAPPDATA%\VigieVuln\{watch,templates} on Windows, VIGIEVULN_STATE_DIR/{watch,templates})
 *                                      → <config>/watch/, <config>/templates/
 *   ~/.fad-checker/config.json         → <config>/config.json when there is none, then removed with
 *                                        ~/.fad-checker-proxy-cache/ (names before 1.2)
 *
 * ~/.vigie-vuln/ is first renamed to ~/.vigie-vuln.migrating (one rename), its items moved from there,
 * and the folder removed when every item is moved or obsolete: a crash leaves the items either in the
 * new directories or in ~/.vigie-vuln.migrating, which the next run resumes. Each move is a rename,
 * or across file systems a copy beside the destination verified file by file (size and SHA-256),
 * renamed into place, and only then the source removed.
 * The destination already holds something: an identical copy (a migration interrupted after its copy)
 * removes the source; a cache (cache.sqlite, the proxy scopes, the serve-cache store) or an account
 * session already there is kept and the old one deleted; anything else (config.json, watch,
 * templates) is never merged: the destination is kept and the old item set aside beside it as
 * <name>.from-<old folder>-<date>, with a warning naming both.
 * Postponed, the old folder kept as it is for this run: a watch check (or a delivery) started before
 * the upgrade holds an entry's lock there, a CVE list refresh is running there, another vigievuln is
 * migrating (lock wait over). A failure is said and never stops the command; this process then reads
 * each item where it still is (directory.js postpone), and the next run tries again.
 * One line on standard error says where things went; warnings have their own lines.
 * A vigievuln 1.5.x run later recreates its ~/.vigie-vuln/: the next run of 1.6 moves its config.json
 * (set aside when 1.6 has one), moves its cache.sqlite when 1.6 has none, else deletes it, and removes
 * the folder.
 */
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const dirs = require('./directory');

const LOCK_STALE_MS = 10 * 60000, LOCK_WAIT_MS = 5000, REFRESH_STALE_MS = 30 * 60000;
const STAGING_SUFFIX = '.migrating';

const statOrNull = file => { try { return fs.lstatSync(file); } catch (error) { if (error.code === 'ENOENT' || error.code === 'ENOTDIR') return null; throw error; } };
const isDir = stat => !!stat && stat.isDirectory() && !stat.isSymbolicLink();
const sleep = ms => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
const pidAlive = pid => { try { process.kill(pid, 0); return true; } catch (error) { return error.code === 'EPERM'; } };
const stamp = () => new Date().toISOString().slice(0, 19).replace(/[-:]/g, '');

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
		sleep(100);
	}
}

// A check (or a delivery) of an entry of this watch directory whose process is alive.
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
// Why a folder cannot be moved now: a check holds an entry there, a CVE list refresh runs there.
function busy(root) {
	const check = runningCheck(path.join(root, 'watch'));
	if (check) return `a check of ${check.name} is running${check.pid ? ` (pid ${check.pid})` : ''}`;
	const { REFRESH_LOCK } = require('../providers/cveproject/refresh-files');
	const refresh = statOrNull(path.join(root, REFRESH_LOCK));
	if (refresh && Date.now() - refresh.mtimeMs < REFRESH_STALE_MS) return 'a CVE list refresh is running there';
	return null;
}

function hashFile(file) {
	const hash = crypto.createHash('sha256'), buffer = Buffer.alloc(1 << 20), fd = fs.openSync(file, 'r');
	try { for (let n; (n = fs.readSync(fd, buffer, 0, buffer.length, null)) > 0;) hash.update(buffer.subarray(0, n)); }
	finally { fs.closeSync(fd); }
	return hash.digest('hex');
}
// Every file, directory and link under root (root itself included): relative path → what it is.
function fingerprint(root) {
	const out = new Map();
	const visit = (file, key) => {
		const stat = fs.lstatSync(file);
		if (stat.isSymbolicLink()) out.set(key, 'link:' + fs.readlinkSync(file));
		else if (stat.isDirectory()) { out.set(key, 'dir'); for (const name of fs.readdirSync(file).sort()) visit(path.join(file, name), path.join(key, name)); }
		else if (stat.isFile()) out.set(key, `file:${stat.size}:${hashFile(file)}`);
		else out.set(key, 'other');
	};
	visit(root, '.');
	return out;
}
function sameContent(a, b) {
	const x = fingerprint(a), y = fingerprint(b);
	if (x.size !== y.size) return false;
	for (const [key, value] of x) if (y.get(key) !== value) return false;
	return true;
}

// Moves from to to (absent): a rename, or across file systems a verified copy then the removal of the source.
// copy false: a rename only (an EXDEV error is thrown as it is).
function move(from, to, { rename = fs.renameSync, copy = true } = {}) {
	fs.mkdirSync(path.dirname(to), { recursive: true, mode: 0o700 });
	// Copies a crashed migration left beside the destination.
	for (const entry of fs.readdirSync(path.dirname(to))) if (entry.startsWith(path.basename(to) + '.migrating-')) fs.rmSync(path.join(path.dirname(to), entry), { recursive: true, force: true });
	try { rename(from, to); return { how: 'renamed' }; }
	catch (error) { if (error.code !== 'EXDEV' || !copy) throw error; }
	const temp = `${to}.migrating-${process.pid}-${crypto.randomBytes(4).toString('hex')}`;
	try {
		fs.cpSync(from, temp, { recursive: true, errorOnExist: true, force: false, preserveTimestamps: true, verbatimSymlinks: true });
		if (isDir(statOrNull(temp))) fs.chmodSync(temp, 0o700);
		if (!sameContent(from, temp)) throw new Error('the copy differs from the original');
		fs.renameSync(temp, to);
	} catch (error) {
		fs.rmSync(temp, { recursive: true, force: true });
		throw new Error(`copy to ${to} failed: ${error.message}`);
	}
	// In place and verified: the new copy is the one used from now on, even if the old one stays.
	try { fs.rmSync(from, { recursive: true, force: true }); }
	catch (error) { return { how: 'copied', leftover: error.message }; }
	return { how: 'copied' };
}

const isEmptyDir = file => { try { return isDir(fs.lstatSync(file)) && !fs.readdirSync(file).length; } catch { return false; } };

/**
 * → { moved: [{ name, from, to, how }], removed: [paths], setAside: [{ name, from, to, kept }], postponed: [{ name, from, reason }] }
 * notify(line): the notice and the warnings (standard error by default).
 */
function migrateHome({ homeDir = os.homedir(), env = process.env, platform = process.platform, notify = line => process.stderr.write(line + '\n'), rename = fs.renameSync, wait = LOCK_WAIT_MS } = {}) {
	const result = { moved: [], removed: [], setAside: [], postponed: [] };
	// What an earlier run of this process postponed is decided again.
	dirs.resetPostponed();
	const target = dirs.appDirs({ env, home: homeDir, platform });
	const L = dirs.LAYOUT;
	const to = {
		config: path.join(target.config, L.configFile), watch: path.join(target.config, L.watch), templates: path.join(target.config, L.templates),
		cache: target.cache, session: target.session, proxyScopes: path.join(target.cache, L.proxyScopes), serveCache: path.join(target.cache, L.serveCache),
	};
	const old = {
		root: path.join(homeDir, '.vigie-vuln'), session: path.join(homeDir, '.vigievuln'), proxyScopes: path.join(homeDir, '.vigie-vuln-proxy-scopes'),
		serveCache: path.join(homeDir, '.vigie-vuln-proxy-cache'), fad: path.join(homeDir, '.fad-checker'), fadServe: path.join(homeDir, '.fad-checker-proxy-cache'),
	};
	const staging = old.root + STAGING_SUFFIX;
	// Where the 1.6 development builds put the watch state and the templates (commit 4a5b002).
	const dev = [];
	{
		const xdg = value => typeof value === 'string' && path.isAbsolute(value) ? value : null;
		if (env.VIGIEVULN_STATE_DIR) for (const name of ['watch', 'templates']) dev.push({ name, from: path.join(path.resolve(env.VIGIEVULN_STATE_DIR), name) });
		if (platform === 'win32') {
			const local = path.join(xdg(env.LOCALAPPDATA) || path.join(homeDir, 'AppData', 'Local'), 'VigieVuln');
			for (const name of ['watch', 'templates']) dev.push({ name, from: path.join(local, name) });
		} else if (platform !== 'darwin') {
			dev.push({ name: 'watch', from: path.join(xdg(env.XDG_STATE_HOME) || path.join(homeDir, '.local', 'state'), 'vigievuln', 'watch') });
			dev.push({ name: 'templates', from: path.join(xdg(env.XDG_CONFIG_HOME) || path.join(homeDir, '.config'), 'vigievuln', 'templates') });
		}
	}
	const devPending = dev.filter(d => path.resolve(d.from) !== path.resolve(to[d.name]) && isDir(statOrNull(d.from)));
	const sources = [old.root, staging, old.session, old.proxyScopes, old.serveCache, old.fad, old.fadServe];
	if (!devPending.length && !sources.some(file => statOrNull(file))) return result;

	const LABEL = { config: 'config.json', watch: 'watch state', templates: 'report templates', session: 'account session', cache: 'cache', proxyScopes: 'proxy caches', serveCache: 'serve-cache store' };
	const warn = text => notify(`VigieVuln: warning: ${text}`);
	// This process reads an item where it still is; the next run tries again.
	const keep = (name, from, reason) => { dirs.postpone(name, from); result.postponed.push({ name, from, reason }); };
	// The items of ~/.vigie-vuln (or of its renamed copy) not moved yet, read from there by this process.
	function keepRoot(reason) {
		const root = statOrNull(staging) ? staging : isDir(statOrNull(old.root)) ? old.root : null;
		if (!root) return;
		for (const name of ['config', 'watch', 'templates']) {
			const file = path.join(root, name === 'config' ? L.configFile : L[name]);
			if (statOrNull(file) && !statOrNull(to[name])) keep(name, file, reason);
		}
		if (statOrNull(path.join(root, 'cache.sqlite')) && !statOrNull(path.join(to.cache, 'cache.sqlite'))) keep('cache', root, reason);
		warn(`the files of ${root} stay there for now: ${reason}; the next run moves them to ${target.config} and ${target.cache}`);
	}
	// The migration cannot run at all: every item still in an old place is read from there.
	function keepAll(reason) {
		keepRoot(reason);
		for (const d of devPending) if (!statOrNull(to[d.name])) keep(d.name, d.from, reason);
		for (const name of ['session', 'proxyScopes', 'serveCache']) if (isDir(statOrNull(old[name])) && !statOrNull(to[name])) keep(name, old[name], reason);
		if (devPending.length || ['session', 'proxyScopes', 'serveCache'].some(name => isDir(statOrNull(old[name]))))
			warn(`the files of VigieVuln in ${homeDir} stay where they are for now: ${reason}`);
	}

	/**
	 * One item: from → to[name]. kind 'state' (never merged: set aside), 'cache' or 'session' (the
	 * destination's is kept, the old one deleted). → false when it could not be moved (kept for this run).
	 */
	function item(name, from, kind, { tag = path.basename(path.dirname(from)) } = {}) {
		const dest = to[name];
		try {
			if (!statOrNull(from)) return true;
			if (statOrNull(dest) && isEmptyDir(dest)) fs.rmdirSync(dest);
			if (statOrNull(dest)) {
				// A cache or a session already there is the one of this version: the old one is not read.
				if (kind !== 'state') {
					fs.rmSync(from, { recursive: true, force: true });
					result.removed.push(from);
					warn(`${from} was deleted: ${dest} already holds the ${LABEL[name]} of this version${kind === 'session' ? ' (sign in again if it is not yours: vigievuln login)' : ''}`);
					return true;
				}
				if (sameContent(from, dest)) { fs.rmSync(from, { recursive: true, force: true }); return true; }
				const aside = `${dest}.from-${tag.replace(/^\./, '')}-${stamp()}`;
				move(from, aside, { rename });
				result.setAside.push({ name, from, to: aside, kept: dest });
				warn(`${dest} already existed and was kept, nothing was merged: the ${LABEL[name]} found in ${from} is now ${aside}; compare, then remove it`);
				return true;
			}
			let moved;
			// Windows keeps the private ACL of a session only through a rename: across volumes, a new sign-in.
			const renameOnly = kind === 'session' && platform === 'win32';
			try { moved = move(from, dest, { rename, copy: !renameOnly }); }
			catch (error) {
				if (!renameOnly || error.code !== 'EXDEV') throw error;
				fs.rmSync(from, { recursive: true, force: true });
				warn(`the account session in ${from} could not be moved to ${dest} and was deleted: sign in again (vigievuln login)`);
				return true;
			}
			if (kind === 'session' && platform !== 'win32') { fs.chmodSync(dest, 0o700); }
			result.moved.push({ name, from, to: dest, how: moved.how });
			if (moved.leftover) warn(`${from} could not be removed after its copy (${moved.leftover}); ${dest} is used: remove ${from} by hand`);
			return true;
		} catch (error) {
			keep(name, from, error.message);
			warn(`the ${LABEL[name]} stay${/s$/.test(LABEL[name]) ? '' : 's'} in ${from} for now: not moved to ${dest} (${error.message}); the next run tries again`);
			return false;
		}
	}

	// The cache database with its write-ahead log: the log first, so that an interruption never
	// leaves the database without it. The shared-memory index is rebuilt by SQLite, never copied.
	function cacheDb(root) {
		const file = path.join(root, 'cache.sqlite'), dest = path.join(to.cache, 'cache.sqlite');
		try {
			if (!statOrNull(file)) return true;
			if (statOrNull(dest)) {
				for (const suffix of ['', '-wal', '-shm']) fs.rmSync(file + suffix, { force: true });
				result.removed.push(file);
				warn(`${file} (a cache of vigievuln 1.5) was deleted: ${dest} is the cache of this version`);
				return true;
			}
			if (statOrNull(file + '-wal')) { fs.rmSync(dest + '-wal', { force: true }); move(file + '-wal', dest + '-wal', { rename }); }
			fs.rmSync(dest + '-shm', { force: true });
			try { rename(file + '-shm', dest + '-shm'); } catch { fs.rmSync(file + '-shm', { force: true }); }
			const moved = move(file, dest, { rename });
			result.moved.push({ name: 'cache', from: file, to: dest, how: moved.how });
			return true;
		} catch (error) {
			keep('cache', root, error.message);
			warn(`the cache stays in ${root} for now: not moved to ${to.cache} (${error.message}); the next run tries again`);
			return false;
		}
	}

	// ~/.vigie-vuln: renamed aside, its items moved out, removed when nothing is left to keep.
	function homeFolder() {
		for (let round = 0; round < 2; round++) {
			let source = staging;
			if (!statOrNull(staging)) {
				const seen = statOrNull(old.root);
				if (!seen) return;
				if (!isDir(seen)) { warn(`${old.root} is not a directory: left as it is`); return; }
				const why = busy(old.root);
				if (why) return keepRoot(why);
				try { rename(old.root, staging); }
				catch (error) { return keepRoot(`${old.root} cannot be renamed (${error.message})`); }
			} else if (!isDir(statOrNull(staging))) { warn(`${staging} is not a directory: left as it is`); return; }
			let ok = item('config', path.join(source, L.configFile), 'state', { tag: '.vigie-vuln' });
			ok = item('watch', path.join(source, L.watch), 'state', { tag: '.vigie-vuln' }) && ok;
			ok = item('templates', path.join(source, L.templates), 'state', { tag: '.vigie-vuln' }) && ok;
			ok = cacheDb(source) && ok;
			// Everything else is what every startup since 1.2 erased there: obsolete.
			if (!ok) return;
			try { fs.rmSync(source, { recursive: true, force: true }); result.removed.push(old.root); }
			catch (error) { warn(`${source} could not be removed (${error.message}); the next run tries again`); return; }
		}
	}

	let release;
	try { release = acquire(path.join(target.config, '.migration.lock'), { wait }); }
	catch (error) { keepAll(`cannot create ${target.config} (${error.message})`); return result; }
	if (!release) { keepAll('another vigievuln is moving them'); return result; }
	try {
		// The 1.6 development builds: newer than ~/.vigie-vuln, moved first.
		for (const d of devPending) {
			if (d.name === 'watch') {
				const check = runningCheck(d.from);
				if (check) {
					keep('watch', d.from, 'check running');
					warn(`the watch state stays in ${d.from} for now: a check of ${check.name} is running${check.pid ? ` (pid ${check.pid})` : ''}; it moves to ${to.watch} at the next run`);
					continue;
				}
			}
			if (item(d.name, d.from, 'state')) {
				const parent = path.dirname(d.from);
				fs.rmSync(path.join(parent, '.vigievuln-migration.lock'), { force: true });
				if (isEmptyDir(parent)) { try { fs.rmdirSync(parent); } catch { /* another file appeared: left */ } }
			}
		}
		item('session', old.session, 'session');
		homeFolder();
		item('proxyScopes', old.proxyScopes, 'cache');
		item('serveCache', old.serveCache, 'cache');
		// Before 1.2: the configuration only, when there is none yet; the rest is obsolete.
		const fad = statOrNull(old.fad);
		if (isDir(fad)) {
			const file = path.join(old.fad, 'config.json'), seen = statOrNull(file);
			try {
				if (seen && !statOrNull(to.config)) {
					if (!seen.isFile() || seen.nlink !== 1) throw new Error(`${file} is not a plain file`);
					fs.mkdirSync(target.config, { recursive: true, mode: 0o700 });
					fs.copyFileSync(file, to.config, fs.constants.COPYFILE_EXCL); fs.chmodSync(to.config, 0o600);
					result.moved.push({ name: 'config', from: file, to: to.config, how: 'copied' });
				}
				fs.rmSync(old.fad, { recursive: true, force: true }); result.removed.push(old.fad);
			} catch (error) { warn(`${old.fad} was left as it is: ${error.message}`); }
		}
		if (isDir(statOrNull(old.fadServe))) { fs.rmSync(old.fadServe, { recursive: true, force: true }); result.removed.push(old.fadServe); }
	} finally { release(); }

	if (result.moved.length || result.removed.length) {
		const toConfig = [...new Set(result.moved.filter(m => m.to.startsWith(target.config + path.sep) || m.to === target.session).map(m => LABEL[m.name]))];
		const toCache = [...new Set(result.moved.filter(m => m.to.startsWith(target.cache + path.sep)).map(m => LABEL[m.name]))];
		const sessionApart = result.moved.some(m => m.name === 'session') && !target.session.startsWith(target.config + path.sep);
		const gone = [...new Set(result.removed.filter(f => sources.includes(f)))];
		const parts = [toConfig.length && `${toConfig.join(', ')} → ${target.config}${sessionApart ? ` (account session → ${target.session})` : ''}`, toCache.length && `${toCache.join(', ')} → ${target.cache}`].filter(Boolean);
		notify(`VigieVuln: files moved out of the home directory: ${parts.join('; ') || 'nothing to keep'}${gone.length ? `; removed ${gone.join(', ')}` : ''}.`);
	}
	return result;
}

module.exports = { migrateHome, move, sameContent, STAGING_SUFFIX };
