'use strict';
/**
 * lib/cache/directory.js — where VigieVuln keeps its files: two directories, one per role.
 *
 * The configuration directory, never disposable: config.json (keys, proxy key, registries), the
 * account session (session/), the user's report templates (templates/), the watch entries and
 * their state (watch/: settings, findings generations, queued alerts, history, status.json, locks).
 * The cache directory, disposable: cache.sqlite and everything downloaded or derived, the caches
 * of each proxy origin (proxy-scopes/) and the store of `serve-cache` (serve-cache/).
 *
 *                    configuration                              cache
 *   Linux, Unix      $XDG_CONFIG_HOME/vigie-vuln                $XDG_CACHE_HOME/vigie-vuln
 *                    (~/.config/vigie-vuln)                     (~/.cache/vigie-vuln)
 *   macOS            ~/Library/Application Support/VigieVuln    ~/Library/Caches/VigieVuln
 *   Windows          %APPDATA%\VigieVuln                        %LOCALAPPDATA%\VigieVuln\Cache
 *   override         VIGIEVULN_CONFIG_DIR                       VIGIEVULN_CACHE_DIR (and --cache-dir, which wins)
 *
 * The account session is session/ of the configuration directory, except on Windows without
 * VIGIEVULN_CONFIG_DIR: %LOCALAPPDATA%\VigieVuln\session. Its DPAPI store requires a local NTFS
 * path, and a roaming profile may redirect %APPDATA% to a network share; a session is per machine.
 * An XDG variable that is not an absolute path is ignored (XDG Base Directory specification).
 * Root is no exception: its own home (/root/.config/vigie-vuln).
 * Until 1.6 all of this was in ~/.vigie-vuln/, ~/.vigievuln/ (the session), ~/.vigie-vuln-proxy-scopes/
 * and ~/.vigie-vuln-proxy-cache/: lib/cache/migration.js moves them at the first run.
 * setActiveCacheDir() (--cache-dir, a proxy scope) and the watch store's setRoot() stay the
 * injection points of library use and tests.
 */
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

// The variables that choose the directories: a scheduled unit or a crontab line resolves them the same way.
const ENV_KEYS = ['VIGIEVULN_CONFIG_DIR', 'VIGIEVULN_CACHE_DIR', 'XDG_CONFIG_HOME', 'XDG_CACHE_HOME', 'APPDATA', 'LOCALAPPDATA'];

const pathsOf = platform => platform === 'win32' ? path.win32 : path.posix;
const absolute = (p, value) => typeof value === 'string' && value !== '' && p.isAbsolute(value) ? value : null;

/** → { config, cache, session, configOverride, cacheOverride } for this environment (homeDir: same as home). */
function appDirs({ env = process.env, home = null, homeDir = null, platform = process.platform } = {}) {
	home = home || homeDir || os.homedir();
	const p = pathsOf(platform);
	const configOverride = typeof env.VIGIEVULN_CONFIG_DIR === 'string' && env.VIGIEVULN_CONFIG_DIR !== '';
	const cacheOverride = typeof env.VIGIEVULN_CACHE_DIR === 'string' && env.VIGIEVULN_CACHE_DIR !== '';
	let config, cache, session;
	if (platform === 'win32') {
		const local = p.join(absolute(p, env.LOCALAPPDATA) || p.join(home, 'AppData', 'Local'), 'VigieVuln');
		config = p.join(absolute(p, env.APPDATA) || p.join(home, 'AppData', 'Roaming'), 'VigieVuln');
		cache = p.join(local, 'Cache');
		session = p.join(local, 'session');
	} else if (platform === 'darwin') {
		config = p.join(home, 'Library', 'Application Support', 'VigieVuln');
		cache = p.join(home, 'Library', 'Caches', 'VigieVuln');
	} else {
		config = p.join(absolute(p, env.XDG_CONFIG_HOME) || p.join(home, '.config'), 'vigie-vuln');
		cache = p.join(absolute(p, env.XDG_CACHE_HOME) || p.join(home, '.cache'), 'vigie-vuln');
	}
	if (configOverride) config = p.resolve(env.VIGIEVULN_CONFIG_DIR);
	if (cacheOverride) cache = p.resolve(env.VIGIEVULN_CACHE_DIR);
	if (!session || configOverride) session = p.join(config, 'session');
	return { config, cache, session, configOverride, cacheOverride };
}

// What lives where, relative to its directory.
const LAYOUT = Object.freeze({ configFile: 'config.json', watch: 'watch', templates: 'templates', proxyScopes: 'proxy-scopes', serveCache: 'serve-cache' });

// A migration that could not finish (lib/cache/migration.js): this process keeps reading the item
// where it still is, and the next run tries again. name → the places to try, in order: where it was,
// then where another process moving it may have put it meanwhile (alternates). Each is used only while
// it exists (probe: the file inside a directory that tells it, the cache database); once none does,
// the item is in its new place, read from there. Never a vanished old path read as an empty one.
const postponed = new Map();
function postpone(name, where, { alternates = [], probe = null } = {}) { postponed.set(name, { places: [where, ...alternates], probe }); }
function resetPostponed() { postponed.clear(); }
function postponedPlace(name) {
	const entry = postponed.get(name);
	if (!entry) return null;
	for (const place of entry.places) if (fs.existsSync(entry.probe ? path.join(place, entry.probe) : place)) return place;
	return null;
}

// --cache-dir, a proxy scope or a test: the cache directory of this process.
let activeCacheDir = null;
const setActiveCacheDir = value => { activeCacheDir = value; };

// The cache root may be emptied of transient files at startup (lib/cache/startup.js): never a link
// or a file in its place.
function checkedCacheRoot(root) {
	try {
		const stat = fs.lstatSync(root);
		if (!stat.isDirectory() || stat.isSymbolicLink()) throw Error('unsafe VigieVuln cache directory');
	} catch (error) { if (error.code !== 'ENOENT') throw error; }
	return root;
}

const getConfigDir = (options = {}) => appDirs(options).config;
const getCacheDir = (options = {}) => activeCacheDir || postponedPlace('cache') || checkedCacheRoot(appDirs(options).cache);
/** The cache directory of this account, whatever --cache-dir or a proxy scope chose for this run. */
const getCacheRoot = (options = {}) => checkedCacheRoot(appDirs(options).cache);
const configFile = (options = {}) => postponedPlace('config') || path.join(getConfigDir(options), LAYOUT.configFile);
const watchDir = (options = {}) => postponedPlace('watch') || path.join(getConfigDir(options), LAYOUT.watch);
const templatesDir = (options = {}) => postponedPlace('templates') || path.join(getConfigDir(options), LAYOUT.templates);
const sessionDir = (options = {}) => postponedPlace('session') || appDirs(options).session;
// The caches of each proxy origin (lib/cache/proxy-scope.js) and the store of `serve-cache`.
const proxyScopesDir = (options = {}) => postponedPlace('proxyScopes') || path.join(getCacheRoot(options), LAYOUT.proxyScopes);
const getProxyCacheDir = (options = {}) => postponedPlace('serveCache') || path.join(getCacheRoot(options), LAYOUT.serveCache);

/**
 * What a unit or a crontab line running with HOME=home must carry to find the directories this
 * process uses: VIGIEVULN_CONFIG_DIR / VIGIEVULN_CACHE_DIR, resolved, when they differ from that
 * home's defaults (an override, an XDG variable). Empty when the defaults agree.
 */
function pinnedEnv({ env = process.env, home = os.homedir(), platform = process.platform } = {}) {
	const current = appDirs({ env, home, platform }), defaults = appDirs({ env: {}, home, platform }), out = {};
	if (current.config !== defaults.config) out.VIGIEVULN_CONFIG_DIR = current.config;
	if (current.cache !== defaults.cache) out.VIGIEVULN_CACHE_DIR = current.cache;
	return out;
}

module.exports = {
	ENV_KEYS, LAYOUT, appDirs, getConfigDir, getCacheDir, getCacheRoot, getProxyCacheDir, setActiveCacheDir,
	configFile, watchDir, templatesDir, sessionDir, proxyScopesDir, pinnedEnv, postpone, resetPostponed,
};
