'use strict';
/**
 * lib/cache/state-dirs.js — where VigieVuln keeps what is not cache: the watch state (entries,
 * their state, queued alerts, status.json) and the user's report templates.
 *
 * Never under ~/.vigie-vuln/: the startup of vigievuln 1.5.x (still run from a CI image, a second
 * PATH entry or an old standalone executable) erases everything there but cache.sqlite and
 * config.json. Platform conventions:
 *
 *   VIGIEVULN_STATE_DIR=<dir>   both, in one directory: <dir>/watch and <dir>/templates
 *   Linux and other Unix        $XDG_STATE_HOME/vigievuln/watch   (~/.local/state/vigievuln/watch)
 *                               $XDG_CONFIG_HOME/vigievuln/templates (~/.config/vigievuln/templates)
 *   macOS                       ~/Library/Application Support/VigieVuln/watch, …/templates
 *   Windows                     %LOCALAPPDATA%\VigieVuln\watch, …\templates
 *
 * Root is no exception: its own home (/root/.local/state/vigievuln/watch), as ~/.vigie-vuln/ was.
 * An XDG variable that is not an absolute path is ignored (XDG Base Directory specification).
 * The 1.6 development builds kept both in ~/.vigie-vuln/: lib/cache/state-migration.js moves them.
 */
const os = require('node:os');
const path = require('node:path');

// The variables that choose these directories: a scheduled unit or crontab line gets the ones set.
const ENV_KEYS = ['VIGIEVULN_STATE_DIR', 'XDG_STATE_HOME', 'XDG_CONFIG_HOME'];

const xdg = value => typeof value === 'string' && path.isAbsolute(value) ? value : null;

/** → { watch, templates, override } for this environment. */
function stateDirs({ env = process.env, home = os.homedir(), platform = process.platform } = {}) {
	const p = platform === 'win32' ? path.win32 : path.posix;
	if (env.VIGIEVULN_STATE_DIR) {
		const dir = p.resolve(env.VIGIEVULN_STATE_DIR);
		return { watch: p.join(dir, 'watch'), templates: p.join(dir, 'templates'), override: true };
	}
	if (platform === 'win32') {
		const dir = p.join(env.LOCALAPPDATA && p.isAbsolute(env.LOCALAPPDATA) ? env.LOCALAPPDATA : p.join(home, 'AppData', 'Local'), 'VigieVuln');
		return { watch: p.join(dir, 'watch'), templates: p.join(dir, 'templates'), override: false };
	}
	if (platform === 'darwin') {
		const dir = p.join(home, 'Library', 'Application Support', 'VigieVuln');
		return { watch: p.join(dir, 'watch'), templates: p.join(dir, 'templates'), override: false };
	}
	return {
		watch: p.join(xdg(env.XDG_STATE_HOME) || p.join(home, '.local', 'state'), 'vigievuln', 'watch'),
		templates: p.join(xdg(env.XDG_CONFIG_HOME) || p.join(home, '.config'), 'vigievuln', 'templates'),
		override: false,
	};
}

/** Where the 1.6 development builds kept them: ~/.vigie-vuln/watch and ~/.vigie-vuln/templates. */
function legacyDirs({ home = os.homedir() } = {}) {
	return { watch: path.join(home, '.vigie-vuln', 'watch'), templates: path.join(home, '.vigie-vuln', 'templates') };
}

// A migration that could not run this time (a check running on the old directory, a copy that
// failed): this process keeps using the old directory, and the next run tries again.
const postponed = new Set();
function postpone(name) { postponed.add(name); }
function resetPostponed() { postponed.clear(); }

const watchDir = (options = {}) => postponed.has('watch') ? legacyDirs(options).watch : stateDirs(options).watch;
const templatesDir = (options = {}) => postponed.has('templates') ? legacyDirs(options).templates : stateDirs(options).templates;

/** The variables of ENV_KEYS set in env: what a unit or a crontab line must carry to find the same directories. */
function pinnedEnv(env = process.env) {
	return Object.fromEntries(ENV_KEYS.filter(k => typeof env[k] === 'string' && env[k] !== '').map(k => [k, k === 'VIGIEVULN_STATE_DIR' ? path.resolve(env[k]) : env[k]]));
}

module.exports = { ENV_KEYS, stateDirs, legacyDirs, watchDir, templatesDir, pinnedEnv, postpone, resetPostponed };
