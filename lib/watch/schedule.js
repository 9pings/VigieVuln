'use strict';
/**
 * lib/watch/schedule.js — run the checks on their own: systemd timers, a crontab line, package hooks.
 *
 * As a user: systemd user units (enable lingering for checks without a session). Projects are
 * user units only: their scans need no root and are not run as root. Systems, as root: system
 * units; the collection of this host runs in its own unit without any network (PrivateNetwork=yes)
 * and with a read-only view of the system, then the check runs. The local Docker Engine socket
 * stays reachable there (--images): a Unix socket in the filesystem is not in the network namespace,
 * and connecting to it is allowed on a read-only mount (checked with systemd 257, ProtectSystem=strict
 * and PrivateNetwork=yes: /_ping answered, the network did not).
 * Without systemd, or with --print, the units and a crontab line are printed, nothing installed; an
 * interval cron cannot keep (90m) gets no crontab line, but the nearest intervals it can.
 */
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const store = require('./store');
const { selfCommand } = require('./runner');
const { PACKAGE_DATABASES } = require('./packages');
const dirs = require('../cache/directory');

const UNIT = { project: 'vigievuln-watch', system: 'vigievuln-system-watch' };
const COLLECT_UNIT = 'vigievuln-system-watch-collect';
const PACKAGES_UNIT = 'vigievuln-system-watch-packages';

// Intervals cron keeps exactly, in minutes: steps of the minute that divide an hour, of the hour that
// divide a day, then whole days (a step of the day of month, which restarts on the 1st; 7 days: weekly).
const CRON_INTERVALS = [15, 20, 30, 60, 120, 180, 240, 360, 480, 720, ...Array.from({ length: 31 }, (_, i) => (i + 1) * 1440)];
const intervalText = minutes => minutes % 1440 === 0 ? `${minutes / 1440}d` : minutes % 60 === 0 ? `${minutes / 60}h` : `${minutes}m`;
function cronSchedule(minutes) {
	if (minutes < 60) return 60 % minutes === 0 ? { cron: `*/${minutes} * * * *` } : null;
	if (minutes < 1440) return minutes % 60 === 0 && 24 % (minutes / 60) === 0 ? { cron: minutes === 60 ? '17 * * * *' : `17 */${minutes / 60} * * *` } : null;
	if (minutes % 1440) return null;
	const days = minutes / 1440;
	return days === 1 ? { cron: '17 3 * * *' } : days === 7 ? { cron: '17 3 * * 0' }
		: { cron: `17 3 */${days} * *`, note: `on days 1, ${1 + days}, ${1 + 2 * days}… of each month: the interval restarts on the 1st of each month` };
}

function parseEvery(value) {
	const m = /^(\d{1,4})(m|min|h|d)$/.exec(String(value || '').trim());
	if (!m) throw new Error(`invalid interval "${String(value).slice(0, 20)}": write it like 30m, 6h or 1d`);
	const n = Number(m[1]), unit = m[2] === 'min' ? 'm' : m[2];
	const minutes = n * ({ m: 1, h: 60, d: 1440 })[unit];
	if (minutes < 15) throw new Error('check at most every 15 minutes: a check runs a whole scan');
	if (minutes > 31 * 1440) throw new Error('check at least once a month');
	const text = `${n}${unit}`, cron = cronSchedule(minutes);
	let cronError = null;
	if (!cron) {
		const lower = CRON_INTERVALS.filter(c => c < minutes).pop(), upper = CRON_INTERVALS.find(c => c > minutes);
		cronError = `cron cannot run a check every ${text}; the nearest intervals it keeps are ${[lower, upper].filter(Boolean).map(intervalText).join(' or ')}`;
	}
	return { text, systemd: `${n}${unit === 'm' ? 'min' : unit}`, cron: cron?.cron || null, cronNote: cron?.note || null, cronError };
}

// A value written into a unit file: a control character would end the line and start another directive.
function checkUnitValue(value) {
	if (/[\x00-\x1f\x7f]/.test(String(value))) throw new Error(`a control character in "${String(value).replace(/[\x00-\x1f\x7f]/g, '?').slice(0, 80)}" cannot be written into a systemd unit or a crontab`);
	return String(value);
}
// One argument of a directive (Environment=, ReadWritePaths=): quoted when needed, % and \ escaped (systemd.syntax).
function unitArg(value) {
	const text = checkUnitValue(value), escaped = text.replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/%/g, '%%');
	return /[\s"'\\;$]/.test(text) ? `"${escaped}"` : escaped;
}
// One ExecStart argument after the program: systemd expands ${VAR} there, even quoted, and $VAR as a
// word: $ becomes $$ (systemd.service). The program's own path is not expanded: it keeps its $.
function execArg(value) { return unitArg(value).replace(/\$/g, '$$$$'); }
function shellArg(value) { checkUnitValue(value); return /^[A-Za-z0-9_./:=@%+-]+$/.test(value) ? value : `'${String(value).replace(/'/g, `'\\''`)}'`; }
const execLine = (args, command = selfCommand()) => [...command, ...args].map((arg, i) => i ? execArg(arg) : unitArg(arg)).join(' ');
const shellLine = (args, command = selfCommand(), env = {}) => [...Object.entries(env).map(([k, v]) => `${k}=${shellArg(v)}`), ...[...command, ...args].map(shellArg)].join(' ');
// cron turns an unescaped % of a command into a new line.
const cronLine = (args, command, env) => shellLine(args, command, env).replace(/%/g, '\\%');
// The configuration and cache directories the commands use (lib/cache/directory.js), pinned in a unit or a
// crontab line when they differ from the defaults of the unit's home (VIGIEVULN_CONFIG_DIR, VIGIEVULN_CACHE_DIR).
const envDirectives = env => Object.entries(env).map(([k, v]) => `Environment=${unitArg(`${k}=${v}`)}\n`).join('');

const isRoot = () => typeof process.getuid === 'function' && process.getuid() === 0;
// systemd runs this machine (sd_booted: /run/systemd/system) and the manager of the scope answers:
// as a user, the user manager (absent in a session without one: su, a container, ssh without lingering).
function hasSystemd(scope = isRoot() ? 'system' : 'user', { run = execFileSync, booted = () => fs.existsSync('/run/systemd/system') } = {}) {
	if (!booted()) return false;
	try { return /^Version=\S/m.test(systemctl(scope, ['show', '--property=Version'], (cmd, args, options) => run(cmd, args, { ...options, timeout: 10000 }))); }
	catch { return false; }
}
function unitDir(scope) { return scope === 'system' ? '/etc/systemd/system' : path.join(process.env.XDG_CONFIG_HOME || path.join(os.homedir(), '.config'), 'systemd', 'user'); }

// Read-only view of the system, no network, no privilege gain: the collector only reads.
const COLLECT_HARDENING = (writable) => `PrivateNetwork=yes
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=read-only
ReadWritePaths=${unitArg(writable)}
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictSUIDSGID=yes
RestrictRealtime=yes
RestrictNamespaces=yes
LockPersonality=yes
RestrictAddressFamilies=AF_UNIX
CapabilityBoundingSet=CAP_DAC_READ_SEARCH
SystemCallArchitectures=native`;

// The check needs the network and may hand mail to sendmail, which writes its spool and can use
// a setgid helper (Postfix's postdrop): no ProtectSystem or NoNewPrivileges there.
const CHECK_HARDENING = `PrivateTmp=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes`;

// Projects are checked by user units only: a project scan needs no root, and is not run as root.
const defaultScope = kind => kind === 'system' && isRoot() ? 'system' : 'user';
// The home a unit runs with: the account's own (passwd), never $HOME of the shell that installs it
// (sudo keeps the user's with -E or by policy): a system unit set there would read that user's watch
// directory, its alert commands and sendmail, as root. A user unit gets it from the user manager.
const accountHome = () => { try { return os.userInfo().homedir || os.homedir(); } catch { return os.homedir(); } };

/**
 * What stops the units of `kind` from working as installed. → { errors: [...], warnings: [...] }
 * - the entries: the unit looks in the watch directory of <account home> (lib/cache/directory.js, with
 *   the VIGIEVULN_CONFIG_DIR / VIGIEVULN_CACHE_DIR the unit carries); entries written under another home
 *   ($HOME of this shell) would never be checked (the timer would run, check nothing, exit 0);
 * - system units run as root: the program, the script and the package around it, and the watch
 *   configuration directory (watch state, templates, config.json) and the cache directory must be owned
 *   by root and writable by no one else (a user's nvm Node, a checkout in a home directory, would be
 *   code the user can change and root runs; a user's configuration or cache, data it can change).
 */
function scheduleProblems(kind, scope, { command = selfCommand(), home = accountHome(), env = dirs.pinnedEnv({ home }), storeRoot = store.root(), configRoot = dirs.getConfigDir(), cacheRoot = dirs.getCacheRoot(), stat = fs.statSync, realpath = fs.realpathSync, entries = null, platform = process.platform } = {}) {
	const errors = [], warnings = [];
	// The layout the scheduled command finds with that home: the platform's (on macOS a crontab line runs
	// with ~/Library/Application Support/VigieVuln), with the paths of that platform.
	const P = platform === 'win32' ? path.win32 : path.posix;
	const expected = P.join(dirs.appDirs({ env, home, platform }).config, dirs.LAYOUT.watch);
	const names = entries || (() => { try { return store.list(kind); } catch { return []; } })();
	if (P.resolve(storeRoot) !== P.resolve(expected)) {
		errors.push(`the ${kind === 'system' ? 'systems' : 'projects'} watched here are kept in ${storeRoot}, but the ${scope} units run with HOME=${home} and would look in ${expected}: ` +
			(scope === 'system' ? 'run the watch commands as root with root\'s home (sudo -H, or a root login)' : 'run without overriding HOME'));
	} else if (!names.length) {
		warnings.push(`no ${kind} is watched in ${expected} yet: the timer will check nothing until one is added (${kind === 'system' ? 'sudo vigievuln system watch add' : 'vigievuln watch add'})`);
	}
	if (scope === 'system') {
		const program = command[0], script = command[1];
		const data = new Map([[storeRoot, 'the watch directory'], ...(configRoot ? [[configRoot, 'the configuration directory']] : []), ...(cacheRoot ? [[cacheRoot, 'the cache directory']] : [])]);
		const paths = new Set([program, ...(script ? [script, P.join(P.dirname(script), 'lib'), P.join(P.dirname(script), 'node_modules')] : []), ...data.keys()]);
		for (const target of paths) {
			let current = P.resolve(target);
			try { current = realpath(current); } catch { /* not there yet (the watch directory) */ }
			const optional = data.has(target) || target.endsWith('node_modules');
			for (let dir = current, seen = new Set(); !seen.has(dir); seen.add(dir), dir = P.dirname(dir)) {
				let info;
				try { info = stat(dir); } catch { if (dir === current && !optional) { errors.push(`${target} cannot be read`); break; } continue; }
				if (info.uid !== 0 || (info.mode & 0o022 && !(info.isDirectory() && info.mode & 0o1000 && dir !== current))) {
					errors.push(`${dir} (${data.get(target) || (target === program ? 'the program' : 'the CLI')}) is ${info.uid !== 0 ? `owned by uid ${info.uid}` : 'writable by others'}: ` + (data.has(target)
						? 'a root unit would read what another account can change. Keep it in root\'s own directories (run as root with root\'s home and without XDG_CONFIG_HOME / XDG_CACHE_HOME of another account), or in root-owned VIGIEVULN_CONFIG_DIR and VIGIEVULN_CACHE_DIR such as /var/lib/vigievuln and /var/cache/vigievuln'
						: 'a root unit would run what another account can change. Install vigievuln for root (a root-owned prefix such as /usr/local, or the standalone executable in a root-owned directory)'));
					break;
				}
			}
		}
	}
	return { errors: [...new Set(errors)], warnings };
}

// Windows has neither systemd nor cron. → why nothing is scheduled there, with the command line to give
// the Task Scheduler instead; null on the other platforms.
function unsupportedHere(kind, { platform = process.platform, command = selfCommand() } = {}) {
	if (platform !== 'win32') return null;
	const prefix = kind === 'system' ? ['system', 'watch'] : ['watch'];
	const line = [...command.map(arg => `"${arg}"`), ...prefix, 'check', '--quiet'].join(' ');
	return `${prefix.join(' ')} schedule installs systemd units or prints a crontab line, and Windows has neither: nothing installed. ` +
		`Schedule this command with the Task Scheduler (taskschd.msc, or schtasks /Create) instead: ${line}`;
}

function units(kind, every, { scope = defaultScope(kind), home = accountHome(), command = selfCommand(), env = dirs.pinnedEnv({ home }) } = {}) {
	if (kind === 'project' && scope !== 'user') throw new Error('project checks are scheduled as user units only');
	const interval = parseEvery(every), base = UNIT[kind], files = {};
	const prefix = kind === 'system' ? ['system', 'watch'] : ['watch'];
	const environment = (scope === 'system' ? `Environment=HOME=${unitArg(home)}\n` : '') + envDirectives(env);
	const collect = kind === 'system' && scope === 'system';
	files[`${base}.service`] = `[Unit]
Description=VigieVuln: check the watched ${kind === 'system' ? 'systems' : 'projects'}
Documentation=https://www.npmjs.com/package/vigievuln
${collect ? `Wants=${COLLECT_UNIT}.service\nAfter=${COLLECT_UNIT}.service network-online.target\n` : 'After=network-online.target\n'}
[Service]
Type=oneshot
${environment}ExecStart=${execLine([...prefix, 'check', '--quiet', ...(collect ? ['--collected'] : [])], command)}
# Exit 1 means alerts were sent: the check itself succeeded.
SuccessExitStatus=1
Nice=10
IOSchedulingClass=idle
${scope === 'system' ? CHECK_HARDENING + '\n' : ''}`;
	if (collect) files[`${COLLECT_UNIT}.service`] = `[Unit]
Description=VigieVuln: collect this host for the system watch (no network)
Documentation=https://www.npmjs.com/package/vigievuln

[Service]
Type=oneshot
${environment}ExecStart=${execLine(['system', 'watch', 'check', '--collect-only'], command)}
Nice=10
IOSchedulingClass=idle
${COLLECT_HARDENING(store.kindDir('system'))}
`;
	files[`${base}.timer`] = `[Unit]
Description=VigieVuln: check the watched ${kind === 'system' ? 'systems' : 'projects'} every ${interval.text}

[Timer]
OnBootSec=10min
OnUnitActiveSec=${interval.systemd}
RandomizedDelaySec=5min
Unit=${base}.service

[Install]
WantedBy=timers.target
`;
	const cron = interval.cron ? `${interval.cron} ${cronLine([...prefix, 'check', '--quiet'], command, env)}` : null;
	return { scope, files, timer: `${base}.timer`, cron, interval };
}

function hookUnits({ home = accountHome(), databases = PACKAGE_DATABASES.filter(f => fs.existsSync(f)), env = dirs.pinnedEnv({ home }) } = {}) {
	if (!databases.length) throw new Error('no dpkg, APK or RPM database on this host');
	const files = {};
	files[`${PACKAGES_UNIT}.path`] = `[Unit]
Description=VigieVuln: watch the package databases of this host

[Path]
${databases.map(f => `PathChanged=${f}`).join('\n')}
Unit=${PACKAGES_UNIT}.service

[Install]
WantedBy=paths.target
`;
	files[`${PACKAGES_UNIT}.service`] = `[Unit]
Description=VigieVuln: check the watched host after a package change
After=network-online.target

[Service]
Type=oneshot
Environment=HOME=${unitArg(home)}
${envDirectives(env)}# Waits until the package databases have been quiet for a minute, then reads only them.
ExecStart=${execLine(['system', 'watch', 'check', '--packages-only', '--settle', '60', '--quiet'])}
SuccessExitStatus=1
Nice=10
IOSchedulingClass=idle
${CHECK_HARDENING}
`;
	return { files, path: `${PACKAGES_UNIT}.path`, databases };
}

// The package managers' own hooks, for a host without systemd: printed, never installed.
function packageManagerHooks({ env = dirs.pinnedEnv({ home: accountHome() }) } = {}) {
	const line = `${shellLine(['system', 'watch', 'check', '--packages-only', '--settle', '60', '--quiet'], selfCommand(), env)} >/dev/null 2>&1`;
	return `# apt (Debian, Ubuntu): /etc/apt/apt.conf.d/80vigievuln-watch
DPkg::Post-Invoke { "(${line.replace(/"/g, '\\"')} &)"; };

# apk (Alpine): /etc/apk/commit_hooks.d/vigievuln-watch.sh (executable)
#!/bin/sh
[ "$1" = post-commit ] || exit 0
(${line} &)

# dnf (Fedora, RHEL; python3-dnf-plugin-post-transaction-actions):
# /etc/dnf/plugins/post-transaction-actions.d/vigievuln-watch.action
# The action runs once per package changed; the check waits for the databases to settle and
# runs one at a time, but a systemd path unit (system watch hooks on) is the better choice there.
*:any:/bin/sh -c '(${line.replace(/'/g, `'\\''`)} &)'
`;
}

function render(files) {
	return Object.entries(files).map(([name, content]) => `# ${name}\n${content}`).join('\n');
}

function systemctl(scope, args, run = execFileSync) {
	return run('systemctl', [...(scope === 'user' ? ['--user'] : []), ...args], { stdio: ['ignore', 'pipe', 'pipe'], encoding: 'utf8' });
}

const recordFile = () => path.join(store.root(), 'schedule.json');
const readRecord = () => store.readJson(recordFile(), {}, { quarantine: true }) || {};
function writeRecord(record) { store.writeJson(recordFile(), record); }

// Write the units, reload, enable: what `schedule <every>` and `hooks on` do with systemd. Recorded
// before anything is written, so that `schedule off` always finds what an interrupted install left;
// a failed install removes its files (and its record) before saying why.
function install(key, { scope, files, enable, every = null }, { run = execFileSync, dir = unitDir(scope) } = {}) {
	const written = Object.keys(files).map(name => path.join(dir, name));
	const record = readRecord(), before = record[key];
	// What an earlier install of this key left and this one does not rewrite is removed by `off` too.
	const kept = (before?.files || []).filter(file => !written.includes(file));
	record[key] = { scope, files: [...written, ...kept], enabled: enable, at: new Date().toISOString(), ...(every ? { every } : {}) };
	writeRecord(record);
	try {
		fs.mkdirSync(dir, { recursive: true });
		for (const [name, content] of Object.entries(files)) fs.writeFileSync(path.join(dir, name), content, { mode: 0o644 });
		systemctl(scope, ['daemon-reload'], run);
		systemctl(scope, ['enable', '--now', enable], run);
	} catch (error) {
		try { uninstall(key, { run }); } catch { /* the record stays: schedule off retries */ }
		throw error;
	}
	return written;
}

function uninstall(key, { run = execFileSync } = {}) {
	const record = readRecord(), item = record[key];
	if (!item) return null;
	try { systemctl(item.scope, ['disable', '--now', item.enabled], run); } catch { /* already stopped or removed by hand */ }
	for (const file of item.files) fs.rmSync(file, { force: true });
	try { systemctl(item.scope, ['daemon-reload'], run); } catch { /* nothing left to reload */ }
	delete record[key];
	writeRecord(record);
	return item;
}

module.exports = { scheduleProblems, unsupportedHere, accountHome, defaultScope, parseEvery, units, hookUnits, packageManagerHooks, render, install, uninstall, readRecord, hasSystemd, isRoot, unitDir, unitArg, execArg, UNIT, COLLECT_UNIT, PACKAGES_UNIT };
