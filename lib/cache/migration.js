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
 * the upgrade holds an entry's lock there, a CVE list refresh is running there, a process has its
 * cache open (Linux), another vigievuln is migrating and did not finish within LOCK_WAIT_MS or stopped
 * renewing its lock (a live owner is waited for, never taken over). A failure is said and never stops
 * the command; this process then reads each item where it still is (directory.js postpone: the old
 * place while it exists, then where the other process moved it), and the next run tries again.
 * A ~/.vigie-vuln that is a link (the user put it on another disk) is never moved nor deleted: every
 * run reads its files through it and says how to finish the move.
 * A directory the overrides chose (VIGIEVULN_CONFIG_DIR, VIGIEVULN_CACHE_DIR) that is, or lies inside, an
 * old folder (a user who keeps ~/.vigie-vuln): that folder is in use, never renamed nor deleted; only its
 * items whose new place lies elsewhere move, an item already in its place stays. The items of
 * ~/.vigie-vuln include what a 1.6 run kept there under such overrides (session/, proxy-scopes/,
 * serve-cache/): moved as the others when the overrides are gone, never deleted as obsolete. A
 * ~/.vigievuln in use (VIGIEVULN_CACHE_DIR=~/.vigievuln) gives only its account-session.json.
 * Old folders that belong to another user (root run with the user's HOME, sudo -E): nothing is moved
 * and nothing is created in that home at startup (lib/cache/startup.js: no cache directory either); this
 * run reads them where they are. (A command that then writes a cache, a scan, creates it as any run would.)
 * Paths are compared by their real paths (a home reached through a link). A relative link that would point
 * elsewhere once moved (stow) is written again from its new place; one into a folder the move removes is
 * refused, the item kept where it is with a warning.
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

// The migration lock (lib/watch/store.js lockFile): never taken over while its owner lives. A process that
// finds it held waits while the owner renews it (BEAT_MS during copies and hashes), up to LOCK_WAIT_MS;
// an owner silent for OWNER_SILENT_MS is not waited for (this run then reads the old places).
const LOCK_WAIT_MS = 15 * 60000, BEAT_MS = 5000, OWNER_SILENT_MS = 60000, REFRESH_STALE_MS = 30 * 60000;
const STAGING_SUFFIX = '.migrating';
// The account session's file (lib/service/account-session.js), moved alone out of a folder still in use.
const SESSION_FILE = 'account-session.json';
// The copy a move across file systems makes beside its destination: <name>.migrating-<pid>-<8 hex>.
const TEMP_COPY = /\.migrating-(\d+)-[0-9a-f]{8}$/;

const statOrNull = file => { try { return fs.lstatSync(file); } catch (error) { if (error.code === 'ENOENT' || error.code === 'ENOTDIR') return null; throw error; } };
const isDir = stat => !!stat && stat.isDirectory() && !stat.isSymbolicLink();
const sleep = ms => Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
const pidAlive = pid => { try { process.kill(pid, 0); return true; } catch (error) { return error.code === 'EPERM'; } };
const stamp = () => new Date().toISOString().slice(0, 19).replace(/[-:]/g, '');
// A name beside file that nothing holds yet: two set-asides within one second never meet.
function freeName(file) {
	if (!statOrNull(file)) return file;
	for (;;) { const other = `${file}-${crypto.randomBytes(3).toString('hex')}`; if (!statOrNull(other)) return other; }
}

// Renews the migration lock during long copies and hashes (a synchronous migration: no timer runs).
let heartbeat = () => {};

/**
 * The migration lock. → { release } when this process holds it, else { reason }: another vigievuln
 * holds it and is alive (never taken over then), and either did not finish within `wait` or stopped
 * renewing it. A lock whose owner is gone is taken over atomically (lib/watch/store.js reclaimStale).
 */
function acquire(file, { wait = LOCK_WAIT_MS, notify = () => {}, beatMs = BEAT_MS } = {}) {
	const store = require('../watch/store');
	const since = Date.now();
	let told = false;
	for (;;) {
		const release = store.lockFile(file, { deadGraceMs: 0, timer: false });
		if (release) {
			let last = Date.now();
			heartbeat = () => { if (Date.now() - last >= beatMs) { last = Date.now(); release.beat(); } };
			return { release: () => { heartbeat = () => {}; release(); } };
		}
		const seen = statOrNull(file), owner = store.readOwner(file);
		if (!seen) continue;
		const who = `another vigievuln${Number.isSafeInteger(owner?.pid) ? ` (pid ${owner.pid})` : ''}`;
		if (Date.now() - seen.mtimeMs > OWNER_SILENT_MS) return { reason: `${who} is moving them but has not progressed for ${Math.round((Date.now() - seen.mtimeMs) / 60000)} min` };
		if (Date.now() - since >= wait) return { reason: `${who} is moving them` };
		if (!told && Date.now() - since >= 1000) { told = true; notify(`VigieVuln: waiting for ${who} moving the files out of the home directory`); }
		sleep(200);
	}
}

// Linux: a process of this account that holds file open (a vigievuln 1.5 scan using its cache), else null.
// Elsewhere null: there the move fails while the file is open (Windows), or the open file keeps working.
function openedBy(file, platform) {
	if (platform !== 'linux' || process.platform !== 'linux') return null;
	let real;
	try { real = fs.realpathSync(file); } catch { return null; }
	const wanted = new Set([real, real + '-wal']);
	let pids = [];
	try { pids = fs.readdirSync('/proc').filter(n => /^\d+$/.test(n) && Number(n) !== process.pid); } catch { return null; }
	for (const pid of pids) {
		let fds;
		try { fds = fs.readdirSync(`/proc/${pid}/fd`); } catch { continue; }
		for (const fd of fds) { try { if (wanted.has(fs.readlinkSync(`/proc/${pid}/fd/${fd}`))) return Number(pid); } catch { /* closed meanwhile */ } }
	}
	return null;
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
// Why a folder cannot be moved now: a check holds an entry there, a CVE list refresh runs there, a
// process has its cache open (Linux).
function busy(root, platform) {
	const check = runningCheck(path.join(root, 'watch'));
	if (check) return `a check of ${check.name} is running${check.pid ? ` (pid ${check.pid})` : ''}`;
	const { REFRESH_LOCK } = require('../providers/cveproject/refresh-files');
	const refresh = statOrNull(path.join(root, REFRESH_LOCK));
	if (refresh && Date.now() - refresh.mtimeMs < REFRESH_STALE_MS) return 'a CVE list refresh is running there';
	const user = openedBy(path.join(root, 'cache.sqlite'), platform);
	if (user) return `a process (pid ${user}) has its cache open`;
	return null;
}

function hashFile(file) {
	const hash = crypto.createHash('sha256'), buffer = Buffer.alloc(1 << 20), fd = fs.openSync(file, 'r');
	try { for (let n; (n = fs.readSync(fd, buffer, 0, buffer.length, null)) > 0;) { hash.update(buffer.subarray(0, n)); heartbeat(); } }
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

// A copy of a file, a directory tree or a link, as fs.cpSync with preserved modes and times would make
// it, renewing the migration lock as it goes (a cache of several GB takes minutes).
function copyTree(from, to) {
	const stat = fs.lstatSync(from);
	if (stat.isSymbolicLink()) { fs.symlinkSync(fs.readlinkSync(from), to); return; }
	if (stat.isDirectory()) {
		fs.mkdirSync(to, { mode: 0o700 });
		for (const name of fs.readdirSync(from)) copyTree(path.join(from, name), path.join(to, name));
		fs.chmodSync(to, stat.mode & 0o7777);
	} else if (stat.isFile()) {
		const buffer = Buffer.alloc(1 << 20), input = fs.openSync(from, 'r');
		try {
			const output = fs.openSync(to, 'wx', 0o600);
			try { for (let n; (n = fs.readSync(input, buffer, 0, buffer.length, null)) > 0;) { for (let at = 0; at < n;) at += fs.writeSync(output, buffer, at, n - at); heartbeat(); } }
			finally { fs.closeSync(output); }
		} finally { fs.closeSync(input); }
		fs.chmodSync(to, stat.mode & 0o7777);
	} else throw new Error(`${from} is neither a file, a directory nor a link`);
	fs.utimesSync(to, stat.atime, stat.mtime);
}

// Moves from to to (absent): a rename, or across file systems a verified copy then the removal of the source.
// copy false: a rename only (an EXDEV error is thrown as it is).
function move(from, to, { rename = fs.renameSync, copy = true, doomed = [] } = {}) {
	// A relative link that points out of what moves is written again from its new place (never left dangling).
	const links = outsideLinks(from, doomed);
	fs.mkdirSync(path.dirname(to), { recursive: true, mode: 0o700 });
	// Copies a crashed migration left beside the destination (this process holds the migration lock:
	// no other one is copying).
	for (const entry of fs.readdirSync(path.dirname(to))) if (entry.startsWith(path.basename(to) + '.migrating-')) fs.rmSync(path.join(path.dirname(to), entry), { recursive: true, force: true });
	try { rename(from, to); relink(to, links); return { how: 'renamed' }; }
	catch (error) { if (error.code !== 'EXDEV' || !copy) throw error; }
	const temp = `${to}.migrating-${process.pid}-${crypto.randomBytes(4).toString('hex')}`;
	try {
		copyTree(from, temp);
		if (isDir(statOrNull(temp))) fs.chmodSync(temp, 0o700);
		if (!sameContent(from, temp)) throw new Error('the copy differs from the original');
		fs.renameSync(temp, to);
		relink(to, links);
	} catch (error) {
		fs.rmSync(temp, { recursive: true, force: true });
		throw new Error(`copy to ${to} failed: ${error.message}`);
	}
	// In place and verified: the new copy is the one used from now on, even if the old one stays.
	try { fs.rmSync(from, { recursive: true, force: true }); }
	catch (error) { return { how: 'copied', leftover: error.message }; }
	return { how: 'copied' };
}

// The real path of a place that may not exist yet: its nearest existing ancestor resolved, the rest appended.
function realPath(file) {
	let at = path.resolve(file), rest = [];
	for (;;) {
		try { return path.join(fs.realpathSync(at), ...rest); }
		catch (error) {
			if (!['ENOENT', 'ENOTDIR', 'ELOOP'].includes(error.code)) return path.join(at, ...rest);
			const up = path.dirname(at);
			if (up === at) return path.join(at, ...rest);
			rest.unshift(path.basename(at)); at = up;
		}
	}
}

/**
 * The relative links of a tree about to move from `from` to `to` (the item itself, or links inside it) that
 * point outside the tree: a rename would leave them dangling (a `config.json` linked by stow to
 * `../dotfiles/vv.json`). → [{ rel, target }] to write again from the new place, with the absolute target.
 * Throws when a link points into a folder this migration removes (`doomed`): its target would disappear.
 */
function outsideLinks(from, doomed = []) {
	const out = [], root = path.resolve(from);
	const within = (child, parent) => { const rel = path.relative(parent, child); return rel === '' || (!!rel && !rel.startsWith('..') && !path.isAbsolute(rel)); };
	const visit = (file, rel) => {
		const stat = fs.lstatSync(file);
		if (stat.isSymbolicLink()) {
			const link = fs.readlinkSync(file);
			if (path.isAbsolute(link)) return;
			const target = path.resolve(path.dirname(file), link);
			if (rel !== '.' && within(target, root)) return;
			if (doomed.some(dir => within(target, path.resolve(dir)))) throw new Error(`${file} is a relative link to ${target}, inside a folder this move removes: replace the link with that file, or with a link by absolute path, then run again`);
			out.push({ rel, target });
		} else if (stat.isDirectory()) for (const name of fs.readdirSync(file)) visit(path.join(file, name), path.join(rel, name));
	};
	visit(root, '.');
	return out;
}
// The links outsideLinks() found, written again from their new place, relative still.
function relink(to, links) {
	for (const { rel, target } of links) {
		const file = rel === '.' ? to : path.join(to, rel);
		fs.unlinkSync(file);
		fs.symlinkSync(path.relative(path.dirname(file), target) || '.', file);
	}
}

const isEmptyDir = file => { try { return isDir(fs.lstatSync(file)) && !fs.readdirSync(file).length; } catch { return false; } };

/**
 * → { moved: [{ name, from, to, how }], removed: [paths], setAside: [{ name, from, to, kept }], postponed: [{ name, from, reason }] }
 * notify(line): the notice and the warnings (standard error by default).
 */
function migrateHome({ homeDir = os.homedir(), env = process.env, platform = process.platform, notify = line => process.stderr.write(line + '\n'), rename = fs.renameSync, wait = LOCK_WAIT_MS, beatMs = BEAT_MS,
	uid = typeof process.getuid === 'function' ? process.getuid() : null } = {}) {
	const result = { moved: [], removed: [], setAside: [], postponed: [] };
	// What an earlier run of this process postponed is decided again.
	dirs.resetPostponed();
	const target = dirs.appDirs({ env, home: homeDir, platform });
	const L = dirs.LAYOUT;
	const to = {
		config: path.join(target.config, L.configFile), watch: path.join(target.config, L.watch), templates: path.join(target.config, L.templates),
		cache: target.cache, session: target.session, proxyScopes: path.join(target.cache, L.proxyScopes), serveCache: path.join(target.cache, L.serveCache),
		sessionFile: path.join(target.session, SESSION_FILE),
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
	// A place and an item that are one another, or one inside the other: nothing to move. Compared by their
	// real paths: a home reached through a link (/home → /var/home) and an override given by the real path
	// name the same folder.
	const inside = (child, parent) => { const rel = path.relative(realPath(parent), realPath(child)); return rel === '' || (!!rel && !rel.startsWith('..') && !path.isAbsolute(rel)); };
	const overlap = (a, b) => inside(a, b) || inside(b, a);
	// An old folder that is, or holds, a directory of this version (an override pointing there) is in use.
	const inUse = root => [target.config, target.cache, target.session].some(dir => inside(dir, root));
	const devPending = dev.filter(d => !overlap(d.from, to[d.name]) && isDir(statOrNull(d.from)));
	const sources = [old.root, staging, old.session, old.proxyScopes, old.serveCache, old.fad, old.fadServe];
	if (!devPending.length && !sources.some(file => statOrNull(file))) return result;

	const LABEL = { config: 'config.json', watch: 'watch state', templates: 'report templates', session: 'account session', sessionFile: 'account session', cache: 'cache', proxyScopes: 'proxy caches', serveCache: 'serve-cache store' };
	// The folders a move removes once emptied: a relative link into them is refused, never left dangling (move).
	let doomed = [];
	// The items of ~/.vigie-vuln: those of 1.5, and those a 1.6 run kept there when overrides pointed at it
	// (VIGIEVULN_CONFIG_DIR / VIGIEVULN_CACHE_DIR=~/.vigie-vuln, on one run and not the next): the account
	// session, the caches of each proxy origin, the serve-cache store. Nothing of them is obsolete.
	const ROOT_ITEMS = [['config', 'state'], ['watch', 'state'], ['templates', 'state'], ['session', 'session'], ['proxyScopes', 'cache'], ['serveCache', 'cache']];
	const rootItem = name => ({ config: L.configFile, session: 'session' })[name] || L[name];
	const warn = text => notify(`VigieVuln: warning: ${text}`);
	// This process reads an item where it still is; the next run tries again.
	// alternates: where the item may be by the time it is read (another process moving it): the first
	// that exists is read, else the new place (lib/cache/directory.js).
	const keep = (name, from, reason, { alternates = [], probe } = {}) => {
		dirs.postpone(name, from, { alternates, probe });
		result.postponed.push({ name, from, reason });
	};
	// A directory, or a link to one (a ~/.vigie-vuln the user placed on another disk).
	const dirOrLink = file => { const seen = statOrNull(file); if (isDir(seen)) return true; if (!seen?.isSymbolicLink()) return false; try { return fs.statSync(file).isDirectory(); } catch { return false; } };
	// The items of ~/.vigie-vuln (or of its renamed copy) not moved yet, read from there by this process.
	// note: the warning, when it is not the default one.
	function keepRoot(reason, { note } = {}) {
		const root = statOrNull(staging) ? staging : dirOrLink(old.root) ? old.root : null;
		if (!root) return;
		// Read from ~/.vigie-vuln, the item may be in the renamed copy by the time it is read.
		const also = rel => root === old.root ? [path.join(staging, rel)] : [];
		for (const [name] of ROOT_ITEMS) {
			const rel = rootItem(name), file = path.join(root, rel);
			if (statOrNull(file) && !statOrNull(to[name])) keep(name, file, reason, { alternates: also(rel) });
		}
		if (statOrNull(path.join(root, 'cache.sqlite')) && !statOrNull(path.join(to.cache, 'cache.sqlite')))
			keep('cache', root, reason, { alternates: root === old.root ? [staging] : [], probe: 'cache.sqlite' });
		warn(note || `the files of ${root} stay there for now: ${reason}; the next run moves them to ${target.config} and ${target.cache}`);
	}
	// ~/.vigie-vuln (or its renamed copy) is a link: its files are wherever the user put them. Nothing is
	// moved or deleted there; this run, and every run until the user moves them, reads them through it.
	function linkedRoot(link) {
		let real = link;
		try { real = fs.realpathSync(link); } catch { try { real = path.resolve(path.dirname(link), fs.readlinkSync(link)); } catch { /* gone meanwhile */ } }
		if (!dirOrLink(link)) { warn(`${link} is a link to ${real}, not to a directory: left as it is, nothing read there`); return; }
		keepRoot(`${link} is a link`, { note: `${link} is a link to ${real}: its files are not moved and this run reads them there. To finish the move, move config.json, watch/ and templates/ into ${target.config} and cache.sqlite into ${target.cache} (or keep the cache there with VIGIEVULN_CACHE_DIR=${real}), then remove the link` });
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
		heartbeat();
		try {
			// The item is already where this version reads it (or holds that place): nothing to move.
			if (!statOrNull(from) || overlap(from, dest)) return true;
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
				const aside = freeName(`${dest}.from-${tag.replace(/^\./, '')}-${stamp()}`);
				move(from, aside, { rename, doomed });
				result.setAside.push({ name, from, to: aside, kept: dest });
				warn(`${dest} already existed and was kept, nothing was merged: the ${LABEL[name]} found in ${from} is now ${aside}; compare, then remove it`);
				return true;
			}
			let moved;
			// Windows keeps the private ACL of a session only through a rename: across volumes, a new sign-in.
			const renameOnly = kind === 'session' && platform === 'win32';
			try { moved = move(from, dest, { rename, copy: !renameOnly, doomed }); }
			catch (error) {
				if (!renameOnly || error.code !== 'EXDEV') throw error;
				fs.rmSync(from, { recursive: true, force: true });
				warn(`the account session in ${from} could not be moved to ${dest} and was deleted: sign in again (vigievuln login)`);
				return true;
			}
			if (kind === 'session' && platform !== 'win32') { fs.chmodSync(dest, isDir(statOrNull(dest)) ? 0o700 : 0o600); }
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
			if (!statOrNull(file) || overlap(file, dest)) return true;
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
				if (seen.isSymbolicLink()) return linkedRoot(old.root);
				if (!isDir(seen)) { warn(`${old.root} is not a directory: left as it is`); return; }
				const why = busy(old.root, platform);
				if (why) return keepRoot(why);
				// In use (an override points there): its items move out from where they are, the folder stays.
				if (inUse(old.root)) {
					doomed = [];
					for (const [name, kind] of ROOT_ITEMS) item(name, path.join(old.root, rootItem(name)), kind, { tag: '.vigie-vuln' });
					cacheDb(old.root);
					return;
				}
				try { rename(old.root, staging); }
				catch (error) { return keepRoot(`${old.root} cannot be renamed (${error.message})`); }
			} else if (statOrNull(staging).isSymbolicLink()) return linkedRoot(staging);
			else if (!isDir(statOrNull(staging))) { warn(`${staging} is not a directory: left as it is`); return; }
			// Moved out of the renamed copy, before it is removed: a relative link into it would dangle.
			doomed = [staging];
			let ok = true;
			for (const [name, kind] of ROOT_ITEMS) ok = item(name, path.join(source, rootItem(name)), kind, { tag: '.vigie-vuln' }) && ok;
			ok = cacheDb(source) && ok;
			doomed = [];
			// Everything else is what every startup since 1.2 erased there: obsolete.
			if (!ok) return;
			try { fs.rmSync(source, { recursive: true, force: true }); result.removed.push(old.root); }
			catch (error) { warn(`${source} could not be removed (${error.message}); the next run tries again`); return; }
		}
	}

	// Old folders of another user (root with the user's HOME): moving them would leave that user's files
	// in directories it cannot open. Nothing moved and nothing created; this run reads them where they are.
	if (Number.isSafeInteger(uid)) {
		const foreign = [...sources, ...devPending.map(d => d.from)].map(file => [file, statOrNull(file)]).find(([, seen]) => seen && seen.uid !== uid);
		if (foreign) {
			keepAll(`${foreign[0]} belongs to another user (uid ${foreign[1].uid}), not to this one (uid ${uid}); run vigievuln as that user to move them`);
			result.foreign = foreign[0];
			return result;
		}
	}

	let lock;
	try { lock = acquire(path.join(target.config, '.migration.lock'), { wait, notify, beatMs }); }
	catch (error) { keepAll(`cannot create ${target.config} (${error.message})`); return result; }
	if (!lock.release) { keepAll(lock.reason); return result; }
	const release = lock.release;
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
		// ~/.vigievuln (1.5's account session) in use as a directory of this version (VIGIEVULN_CACHE_DIR=~/.vigievuln):
		// never moved nor deleted as a whole; its session file alone moves to the session directory.
		if (inUse(old.session)) item('sessionFile', path.join(old.session, SESSION_FILE), 'session');
		else item('session', old.session, 'session');
		homeFolder();
		if (!inUse(old.proxyScopes)) item('proxyScopes', old.proxyScopes, 'cache');
		if (!inUse(old.serveCache)) item('serveCache', old.serveCache, 'cache');
		// Before 1.2: the configuration only, when there is none yet; the rest is obsolete.
		const fad = inUse(old.fad) ? null : statOrNull(old.fad);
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
		if (!inUse(old.fadServe) && isDir(statOrNull(old.fadServe))) { fs.rmSync(old.fadServe, { recursive: true, force: true }); result.removed.push(old.fadServe); }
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

module.exports = { migrateHome, move, sameContent, STAGING_SUFFIX, TEMP_COPY, pidAlive, openedBy };
