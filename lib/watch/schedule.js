'use strict';
/**
 * lib/watch/schedule.js — run the checks on their own: systemd timers, a crontab line, package hooks.
 *
 * As a user: systemd user units (enable lingering for checks without a session). As root:
 * system units; for systems, the collection of this host runs in its own unit without any
 * network (PrivateNetwork=yes) and with a read-only view of the system, then the check runs.
 * Without systemd, or with --print, the units and a crontab line are printed, nothing installed.
 */
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const store = require('./store');
const { selfCommand } = require('./runner');
const { PACKAGE_DATABASES } = require('./packages');

const UNIT = { project: 'vigievuln-watch', system: 'vigievuln-system-watch' };
const COLLECT_UNIT = 'vigievuln-system-watch-collect';
const PACKAGES_UNIT = 'vigievuln-system-watch-packages';

function parseEvery(value) {
	const m = /^(\d{1,4})(m|min|h|d)$/.exec(String(value || '').trim());
	if (!m) throw new Error(`invalid interval "${String(value).slice(0, 20)}": write it like 30m, 6h or 1d`);
	const n = Number(m[1]), unit = m[2] === 'min' ? 'm' : m[2];
	const minutes = n * ({ m: 1, h: 60, d: 1440 })[unit];
	if (minutes < 15) throw new Error('check at most every 15 minutes: a check runs a whole scan');
	if (minutes > 31 * 1440) throw new Error('check at least once a month');
	const cron = unit === 'm' ? (n < 60 && 60 % n === 0 ? `*/${n} * * * *` : `*/${Math.min(n, 59)} * * * *`)
		: unit === 'h' ? (n < 24 ? `17 */${n} * * *` : `17 3 */${Math.max(1, Math.round(n / 24))} * *`)
		: n === 1 ? '17 3 * * *' : `17 3 */${n} * *`;
	return { text: `${n}${unit}`, systemd: `${n}${unit === 'm' ? 'min' : unit}`, cron, exactCron: !(unit === 'm' && 60 % n) && !(unit === 'h' && 24 % n) };
}

// One ExecStart argument: quoted when needed, % and \ escaped (systemd.syntax, systemd.service).
function unitArg(value) {
	const escaped = String(value).replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/%/g, '%%');
	return /[\s"'\\;$]/.test(value) ? `"${escaped}"` : escaped;
}
function shellArg(value) { return /^[A-Za-z0-9_./:=@%+-]+$/.test(value) ? value : `'${String(value).replace(/'/g, `'\\''`)}'`; }
const execLine = args => [...selfCommand(), ...args].map(unitArg).join(' ');
const shellLine = args => [...selfCommand(), ...args].map(shellArg).join(' ');

const isRoot = () => typeof process.getuid === 'function' && process.getuid() === 0;
const hasSystemd = () => fs.existsSync('/run/systemd/system');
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

function units(kind, every, { scope = isRoot() ? 'system' : 'user', home = os.homedir() } = {}) {
	const interval = parseEvery(every), base = UNIT[kind], files = {};
	const prefix = kind === 'system' ? ['system', 'watch'] : ['watch'];
	const env = scope === 'system' ? `Environment=HOME=${unitArg(home)}\n` : '';
	const collect = kind === 'system' && scope === 'system';
	files[`${base}.service`] = `[Unit]
Description=VigieVuln: check the watched ${kind === 'system' ? 'systems' : 'projects'}
Documentation=https://www.npmjs.com/package/vigievuln
${collect ? `Wants=${COLLECT_UNIT}.service\nAfter=${COLLECT_UNIT}.service network-online.target\n` : 'After=network-online.target\n'}
[Service]
Type=oneshot
${env}ExecStart=${execLine([...prefix, 'check', '--quiet', ...(collect ? ['--collected'] : [])])}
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
${env}ExecStart=${execLine(['system', 'watch', 'check', '--collect-only'])}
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
	const cron = `${interval.cron} ${shellLine([...prefix, 'check', '--quiet'])}`;
	return { scope, files, timer: `${base}.timer`, cron, interval };
}

function hookUnits({ home = os.homedir(), databases = PACKAGE_DATABASES.filter(f => fs.existsSync(f)) } = {}) {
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
# Waits until the package databases have been quiet for a minute, then reads only them.
ExecStart=${execLine(['system', 'watch', 'check', '--packages-only', '--settle', '60', '--quiet'])}
SuccessExitStatus=1
Nice=10
IOSchedulingClass=idle
${CHECK_HARDENING}
`;
	return { files, path: `${PACKAGES_UNIT}.path`, databases };
}

// The package managers' own hooks, for a host without systemd: printed, never installed.
function packageManagerHooks() {
	const line = `${shellLine(['system', 'watch', 'check', '--packages-only', '--settle', '60', '--quiet'])} >/dev/null 2>&1`;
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
const readRecord = () => store.readJson(recordFile(), {}) || {};
function writeRecord(record) { store.writeJson(recordFile(), record); }

// Write the units, reload, enable: what `schedule <every>` and `hooks on` do with systemd.
function install(key, { scope, files, enable }, { run = execFileSync, dir = unitDir(scope) } = {}) {
	fs.mkdirSync(dir, { recursive: true });
	const written = [];
	for (const [name, content] of Object.entries(files)) {
		fs.writeFileSync(path.join(dir, name), content, { mode: 0o644 });
		written.push(path.join(dir, name));
	}
	systemctl(scope, ['daemon-reload'], run);
	systemctl(scope, ['enable', '--now', enable], run);
	const record = readRecord();
	record[key] = { scope, files: written, enabled: enable, at: new Date().toISOString() };
	writeRecord(record);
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

module.exports = { parseEvery, units, hookUnits, packageManagerHooks, render, install, uninstall, readRecord, hasSystemd, isRoot, unitDir, unitArg, UNIT, COLLECT_UNIT, PACKAGES_UNIT };
