'use strict';
/**
 * lib/watch/store.js — where the watch keeps its entries.
 *
 * The watch directory: watch/ of the configuration directory (lib/cache/directory.js), by default
 * ~/.config/vigie-vuln/watch on Linux, ~/Library/Application Support/VigieVuln/watch on macOS,
 * %APPDATA%\VigieVuln\watch on Windows, VIGIEVULN_CONFIG_DIR/watch when set. Not disposable: never
 * in the cache directory.
 *   defaults.json                 alert options for new entries, sendmail program, sender
 *   schedule.json                 what `watch schedule` / `hooks` installed
 *   projects/<name>/ systems/<name>/
 *     settings.json               what to watch and how to alert; `id`: the entry's own random id
 *     state.json                  last check, alerted findings, failures, hosted project; its
 *                                 `generation` names the data/ directory that goes with it
 *     data/<generation>/          written whole before state.json names it, so that an interrupted
 *                                 check leaves the previous one in force:
 *       findings.json             findings of the last check that produced a result
 *       base.json                 what the next check compares with, when it differs: those findings
 *                                 and the followed ones they did not show (watch/compare.js carryForward)
 *       inventory.json            systems: the inventory later assessments read
 *       inventory-full.json       hosts: the last full collection, base of a package refresh
 *     report/                     HTML report and findings of the last check
 *     history.jsonl               the last alerts (bounded), rewritten whole and renamed into place
 *     lock                        the check running: { pid, start, boot, token, at }
 *     deliver.lock                the delivery running (outside the check's lock)
 *     pending/<alert id>.json     alerts some channel has not accepted yet
 *
 * A state file that cannot be parsed (state.json, pending/*.json, defaults.json, schedule.json) is
 * renamed <file>.damaged-<date> and read as absent, with a warning (takeWarnings): one damaged
 * file never stops the checks of the other entries. settings.json is never set aside: an entry
 * whose settings cannot be read fails its checks and says why.
 */
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const NAME = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const LEVELS = ['kev', 'critical', 'high', 'medium', 'low'];
const WEBHOOK_FORMATS = ['json', 'slack', 'ntfy'];
const KINDS = { project: 'projects', system: 'systems' };
const HISTORY_LIMIT = 200;
const ALERT_DEFAULTS = Object.freeze({ level: 'high', mail: [], command: null, webhook: null, webhookFormat: 'json', hosted: false });

// The state root: the watch directory above by default, whatever cache directory the scan uses;
// a caller running the engine for others (a server, a test) sets its own with setRoot().
let rootOverride = null;
function setRoot(dir) { rootOverride = dir ? path.resolve(dir) : null; }
const root = () => rootOverride || require('../cache/directory').watchDir();
const kindDir = kind => { if (!KINDS[kind]) throw new Error('invalid watch kind'); return path.join(root(), KINDS[kind]); };

function checkName(name) {
	if (typeof name !== 'string' || !NAME.test(name))
		throw new Error(`invalid name "${String(name).slice(0, 80)}": use 1 to 64 lowercase letters, digits, ".", "_" or "-", starting with a letter or digit`);
	return name;
}
function entryDir(kind, name) { return path.join(kindDir(kind), checkName(name)); }

// What was set aside or skipped while reading: printed by the command (takeWarnings empties it).
const warnings = [];
function takeWarnings() { return warnings.splice(0); }

// quarantine: a file whose content cannot be parsed (or is not a JSON object) is renamed
// <file>.damaged-<date>, and `fallback` returned, with a warning; other read errors still throw.
function readJson(file, fallback = null, { quarantine = false } = {}) {
	let text;
	try { text = fs.readFileSync(file, 'utf8'); }
	catch (error) { if (error.code === 'ENOENT') return fallback; throw new Error(`cannot read ${file}: ${error.message}`); }
	let value, problem = null;
	try { value = JSON.parse(text); if (quarantine && (!value || typeof value !== 'object' || Array.isArray(value))) problem = 'not a JSON object'; }
	catch (error) { problem = error.message; }
	if (!problem) return value;
	if (!quarantine) throw new Error(`cannot read ${file}: ${problem}`);
	setAside(file, problem);
	return fallback;
}
// A damaged file, renamed <file>.damaged-<date> for inspection, with a warning.
function setAside(file, problem) {
	const aside = `${file}.damaged-${new Date().toISOString().replace(/[:.]/g, '-')}`;
	try { fs.renameSync(file, aside); }
	catch (error) { if (error.code !== 'ENOENT') throw new Error(`cannot read ${file} (${problem}) nor set it aside: ${error.message}`); }
	warnings.push(`${file} could not be read (${problem}); set aside as ${path.basename(aside)} and read as absent`);
	// The last DAMAGED_KEPT copies are kept for inspection, not one per damage for ever.
	try {
		const base = path.basename(file) + '.damaged-', dir = path.dirname(file);
		const copies = fs.readdirSync(dir).filter(f => f.startsWith(base)).sort();
		for (const old of copies.slice(0, Math.max(0, copies.length - DAMAGED_KEPT))) fs.rmSync(path.join(dir, old), { force: true });
	} catch { /* inspection copies only */ }
}
const DAMAGED_KEPT = 5;
// Written next to the target, flushed to the disk, renamed, and the rename flushed: neither a crash
// nor a power loss leaves half a file or an empty one (a rename without the data flushed first can
// reach the disk before the data does).
function syncDir(dir) {
	let fd;
	try { fd = fs.openSync(dir, 'r'); fs.fsyncSync(fd); }
	catch (error) { if (!['EISDIR', 'EPERM', 'EINVAL', 'EBADF', 'EACCES'].includes(error.code)) throw error; /* Windows: no directory handle */ }
	finally { if (fd !== undefined) fs.closeSync(fd); }
}
function writeDurable(file, text) {
	fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
	const temp = `${file}.${process.pid}.${Date.now()}.${crypto.randomBytes(4).toString('hex')}.tmp`;
	try {
		const fd = fs.openSync(temp, 'w', 0o600);
		try { fs.writeSync(fd, text); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
		fs.renameSync(temp, file);
		syncDir(path.dirname(file));
	} finally { fs.rmSync(temp, { force: true }); }
}
function writeJson(file, value) { writeDurable(file, JSON.stringify(value, null, 2) + '\n'); }

// The data of the last check with a result: data/<state.generation>/ (the entry directory itself
// for an entry written before generations).
const GENERATION = /^[0-9a-z]{8,13}-[0-9a-f]{12}$/;
const newGeneration = () => `${Date.now().toString(36)}-${crypto.randomBytes(6).toString('hex')}`;
function dataDir(kind, name, state = readState(kind, name)) {
	const dir = entryDir(kind, name);
	return GENERATION.test(state?.generation || '') ? path.join(dir, 'data', state.generation) : dir;
}

function exists(kind, name) { return fs.existsSync(path.join(entryDir(kind, name), 'settings.json')); }
function list(kind) {
	let names = [];
	try { names = fs.readdirSync(kindDir(kind), { withFileTypes: true }).filter(e => e.isDirectory() && NAME.test(e.name)).map(e => e.name); }
	catch (error) { if (error.code !== 'ENOENT') throw error; }
	return names.filter(name => exists(kind, name)).sort();
}
function readSettings(kind, name) {
	const settings = readJson(path.join(entryDir(kind, name), 'settings.json'));
	if (!settings) throw new Error(`no ${kind} named "${name}" is watched (see vigievuln ${kind === 'system' ? 'system ' : ''}watch list)`);
	return settings;
}
const writeSettings = (kind, name, settings) => writeJson(path.join(entryDir(kind, name), 'settings.json'), settings);
// state.json and its copy state.json.bak, written before it: a state file damaged on disk (a sync
// tool, a disk error) is read from the copy, never taken for a first check (which would record every
// finding as known without a word). Neither readable: {} with `lost` set, when the entry had results
// (lib/watch/check.js recovers its last findings and says so).
function readState(kind, name) {
	const file = path.join(entryDir(kind, name), 'state.json');
	const state = readJson(file, null, { quarantine: true });
	if (state) return state;
	const copy = readJson(`${file}.bak`, null, { quarantine: true });
	if (copy) {
		warnings.push(`${file} could not be read; its copy state.json.bak (${copy.lastCheck?.at || 'undated'}) is used`);
		return copy;
	}
	return hadResults(kind, name) ? { lost: true } : {};
}
// `lost` stays until a check with a result has recovered (a failed check in between keeps it).
function writeState(kind, name, state) {
	const file = path.join(entryDir(kind, name), 'state.json');
	writeJson(`${file}.bak`, state);
	writeJson(file, state);
}
// The entry has recorded a result: its data generations, its report, or the files of an entry
// written before generations.
function hadResults(kind, name) {
	const dir = entryDir(kind, name);
	let generations = [];
	try { generations = fs.readdirSync(path.join(dir, 'data')).filter(g => GENERATION.test(g)); } catch { /* none */ }
	return generations.length > 0 || fs.existsSync(path.join(dir, 'report', 'findings.json')) || fs.existsSync(path.join(dir, 'findings.json'));
}
// The findings of the newest result kept on disk, for a state that was lost: → file or null.
function lastResultFile(kind, name) {
	const dir = entryDir(kind, name);
	const candidates = [];
	try { for (const g of fs.readdirSync(path.join(dir, 'data'))) if (GENERATION.test(g)) candidates.push(path.join(dir, 'data', g, 'findings.json')); } catch { /* none */ }
	candidates.push(path.join(dir, 'report', 'findings.json'), path.join(dir, 'findings.json'));
	const dated = candidates.map(file => ({ file, at: fs.statSync(file, { throwIfNoEntry: false })?.mtimeMs })).filter(c => c.at);
	return dated.sort((a, b) => b.at - a.at)[0]?.file || null;
}
// The entry's own random id, given at creation (an entry written before ids gets one when it needs it).
// It tells two entries of one name apart on the hosted service (watch/hosted.js).
const newEntryId = () => crypto.randomBytes(8).toString('hex');
function ensureId(kind, name) {
	const settings = readSettings(kind, name);
	if (!/^[0-9a-f]{16}$/.test(settings.id || '')) { settings.id = newEntryId(); writeSettings(kind, name, settings); }
	return settings;
}
function remove(kind, name) { fs.rmSync(entryDir(kind, name), { recursive: true, force: true }); }

function readDefaults() {
	const stored = readJson(path.join(root(), 'defaults.json'), {}, { quarantine: true }) || {};
	const alerts = kind => ({ ...ALERT_DEFAULTS, ...(stored[kind] || {}) });
	return { project: alerts('project'), system: alerts('system'), sendmail: stored.sendmail || '/usr/sbin/sendmail', mailFrom: stored.mailFrom || null, statusTitle: stored.statusTitle || null, stored };
}
function writeDefaults(stored) { writeJson(path.join(root(), 'defaults.json'), stored); }

// The kept lines of history.jsonl; a line that cannot be parsed (a torn write of an earlier
// release, a damaged disk) is skipped with a warning.
function historyLines(file) {
	let text;
	try { text = fs.readFileSync(file, 'utf8'); } catch (error) { if (error.code === 'ENOENT') return []; throw error; }
	const lines = [];
	let skipped = 0;
	for (const line of text.split('\n')) {
		if (!line) continue;
		try { const alert = JSON.parse(line); if (alert && typeof alert === 'object' && !Array.isArray(alert)) lines.push({ line, alert }); else skipped++; }
		catch { skipped++; }
	}
	if (skipped) warnings.push(`${file}: ${skipped} ${skipped === 1 ? 'line that could not be read was' : 'lines that could not be read were'} skipped`);
	return lines;
}
// Rewritten whole beside the file and renamed into place: never a torn line.
function appendHistory(kind, name, alert) {
	const file = path.join(entryDir(kind, name), 'history.jsonl');
	const lines = historyLines(file).map(l => l.line);
	lines.push(JSON.stringify(alert));
	writeDurable(file, lines.slice(-HISTORY_LIMIT).join('\n') + '\n');
}
function readHistory(kind, name) { return historyLines(path.join(entryDir(kind, name), 'history.jsonl')).map(l => l.alert); }

// One check of an entry at a time: a timer and a package hook can fire together.
// The lock file is written whole beside it, then linked into place (exclusive): it is never seen
// empty. It is taken over only when its owner is gone (written during another boot, pid not running,
// or running another program started since) and it is older than LOCK_GRACE_MS; a fresh lock is
// never, an unreadable one only past that age. The removal of a stale lock is itself serialised, and
// checks the lock is still the one judged stale. Releasing removes the lock only when it still
// carries this check's token.
const LOCK_GRACE_MS = 60000;

// This boot: a lock written before a reboot names a pid another process may have now, and the start
// time of a process (/proc) is not readable on macOS, Windows or under hidepid. Linux: boot_id;
// elsewhere the boot time from the uptime (macOS: kern.boottime; Windows: the tick count), in seconds.
let bootCache;
function bootIdentity() {
	if (bootCache !== undefined) return bootCache;
	try { const id = fs.readFileSync('/proc/sys/kernel/random/boot_id', 'utf8').trim(); if (/^[0-9a-f-]{36}$/.test(id)) return (bootCache = id); } catch { /* not Linux */ }
	const uptime = os.uptime();
	return (bootCache = uptime > 0 ? `at:${Math.round(Date.now() / 1000 - uptime)}` : null);
}
// Two boot times read from the uptime differ by the clock's adjustments: within BOOT_SLACK_S they are one boot.
const BOOT_SLACK_S = 300;
// → false only when both are known, of one kind, and name different boots.
function sameBoot(a, b) {
	if (typeof a !== 'string' || typeof b !== 'string') return true;
	const at = /^at:(\d+)$/, x = at.exec(a), y = at.exec(b);
	if (x && y) return Math.abs(Number(x[1]) - Number(y[1])) <= BOOT_SLACK_S;
	return !!x !== !!y || a === b;
}

// The start time of a process (Linux, /proc/<pid>/stat field 22): a pid given again is another process.
function processStart(pid) {
	try { const stat = fs.readFileSync(`/proc/${pid}/stat`, 'utf8'); return stat.slice(stat.lastIndexOf(')') + 2).split(' ')[19] || null; }
	catch { return null; }
}
// A live owner renews the lock's modification time every HEARTBEAT_MS. Where the start time of a
// process cannot be read (macOS, Windows, hidepid), a pid given again to another process after a crash
// would otherwise look alive for ever, and a boot time read from the uptime moves with every clock
// step: there the heartbeat decides, a lock not renewed for HEARTBEAT_STALE_MS has no owner.
const HEARTBEAT_MS = 60000, HEARTBEAT_STALE_MS = 15 * 60000;
const BOOT_ID = /^[0-9a-f-]{36}$/;
// Monotonic milliseconds since boot, one clock for every process of a boot (Linux, macOS, Windows):
// unlike the wall clock, never stepped by NTP.
const monotonicMs = () => Number(process.hrtime.bigint() / 1000000n);
function ownerAlive(owner, { heartbeatAt = null, now = Date.now() } = {}) {
	if (!Number.isSafeInteger(owner?.pid) || owner.pid <= 0) return false;
	const here = bootIdentity();
	if (BOOT_ID.test(owner.boot || '') && BOOT_ID.test(here || '') && owner.boot !== here) return false;
	try { process.kill(owner.pid, 0); } catch (error) { if (error.code !== 'EPERM') return false; }
	const start = owner.start ? processStart(owner.pid) : null;
	if (start) return start === owner.start;
	if (owner.heartbeat && Number.isFinite(heartbeatAt)) return now - heartbeatAt < HEARTBEAT_STALE_MS;
	// A lock of an earlier release, without heartbeat: as it was judged then.
	return sameBoot(owner.boot, here);
}
// The lock was written during this boot: the same boot_id (Linux), or boot times read from the uptime
// (macOS, Windows) that are one boot within BOOT_SLACK_S.
function thisBoot(boot, here = bootIdentity()) {
	if (typeof boot !== 'string' || typeof here !== 'string') return false;
	if (BOOT_ID.test(boot) || BOOT_ID.test(here)) return boot === here;
	return /^at:\d+$/.test(boot) && /^at:\d+$/.test(here) && sameBoot(boot, here);
}
/**
 * How long the holder of a lock has held it: monotonic time when the lock was written in this boot
 * (a machine that slept does not count its sleep where that clock stops: Linux, macOS), else the wall clock.
 * here: this boot's identity (bootIdentity(); tests).
 */
function heldMs(owner, now = Date.now(), here = bootIdentity()) {
	if (Number.isFinite(owner?.mono) && thisBoot(owner.boot, here) && monotonicMs() >= owner.mono) return monotonicMs() - owner.mono;
	const since = Date.parse(owner?.at || '');
	return Number.isFinite(since) ? now - since : NaN;
}
function readOwner(file) {
	try { const owner = JSON.parse(fs.readFileSync(file, 'utf8')); return owner && typeof owner === 'object' ? owner : null; }
	catch { return null; }
}
// Creates `file` holding `content`, only when it does not exist. → false when it does.
function createExclusive(file, content) {
	const temp = `${file}.${process.pid}.${crypto.randomBytes(6).toString('hex')}.tmp`;
	try {
		fs.writeFileSync(temp, content, { mode: 0o600 });
		try { fs.linkSync(temp, file); return true; }
		catch (error) {
			if (error.code === 'EEXIST') return false;
			if (!['EPERM', 'ENOTSUP', 'EOPNOTSUPP', 'ENOSYS', 'EXDEV'].includes(error.code)) throw error;
		}
		// A filesystem without hard links: exclusive creation; a reader may then see it empty for a
		// moment, which is never taken for a stale lock (LOCK_GRACE_MS).
		let fd;
		try { fd = fs.openSync(file, 'wx', 0o600); } catch (error) { if (error.code === 'EEXIST') return false; throw error; }
		try { fs.writeSync(fd, content); } finally { fs.closeSync(fd); }
		return true;
	} finally { fs.rmSync(temp, { force: true }); }
}
// → true when the lock is gone (removed here or by its owner), false when it is held.
// graceMs: the age before a lock that cannot be read (being written) is taken over; deadGraceMs: before
// one whose owner is known and gone, 0 for at once. The age compares the file's modification time (to the
// microsecond or finer) with Date.now() (whole milliseconds, another clock read): a lock written in this
// millisecond can look a fraction of one younger than 0, so 0 never looks at the age.
function reclaimStale(file, graceMs, deadGraceMs = graceMs) {
	const seen = fs.statSync(file, { throwIfNoEntry: false });
	if (!seen) return true;
	const owner = readOwner(file), age = Date.now() - seen.mtimeMs, grace = owner ? deadGraceMs : graceMs;
	if (grace > 0 && age < grace) return false;
	if (owner && ownerAlive(owner, { heartbeatAt: seen.mtimeMs })) return false;
	const guard = `${file}.reclaim`;
	if (!createExclusive(guard, JSON.stringify({ pid: process.pid, start: processStart(process.pid) }))) {
		// A check that stopped while removing a stale lock: its guard goes after the grace period.
		const stat = fs.statSync(guard, { throwIfNoEntry: false });
		if (stat && Date.now() - stat.mtimeMs >= graceMs && !ownerAlive(readOwner(guard))) fs.rmSync(guard, { force: true });
		return false;
	}
	try {
		// Moved aside in one step, then checked: never a check and a removal with a gap where a new
		// owner's lock could be taken for the stale one. Not the one judged stale: put back.
		const aside = `${file}.stale.${crypto.randomBytes(6).toString('hex')}`;
		try { fs.renameSync(file, aside); } catch (error) { if (error.code === 'ENOENT') return true; throw error; }
		const moved = fs.statSync(aside, { throwIfNoEntry: false });
		const same = moved && moved.ino === seen.ino && moved.mtimeMs === seen.mtimeMs && moved.size === seen.size && readOwner(aside)?.token === owner?.token;
		if (!same) {
			try { fs.linkSync(aside, file); } catch { /* another owner since: this one's lock stays aside, its release finds none */ }
			fs.rmSync(aside, { force: true });
			return false;
		}
		fs.rmSync(aside, { force: true });
		return true;
	} finally { fs.rmSync(guard, { force: true }); }
}
// → a release function, or null when another check holds the lock.
// file: 'lock' (a check), 'deliver.lock' (a delivery).
function lock(kind, name, { graceMs = LOCK_GRACE_MS, deadGraceMs = graceMs, file: base = 'lock' } = {}) {
	return lockFile(path.join(entryDir(kind, name), base), { graceMs, deadGraceMs });
}
/**
 * The lock of any file, by the rules above: → a release function (release.beat() renews the heartbeat
 * now, for a synchronous holder that a timer cannot interrupt), or null when a live owner holds it.
 */
function lockFile(file, { graceMs = LOCK_GRACE_MS, deadGraceMs = graceMs, timer = true } = {}) {
	fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
	const owner = { pid: process.pid, start: processStart(process.pid), boot: bootIdentity(), mono: monotonicMs(), heartbeat: HEARTBEAT_MS,
		token: crypto.randomBytes(16).toString('hex'), at: new Date().toISOString() };
	let beat = null;
	const renew = () => { try { if (readOwner(file)?.token === owner.token) { const t = new Date(); fs.utimesSync(file, t, t); } } catch { /* gone */ } };
	const release = () => {
		clearInterval(beat);
		try { if (readOwner(file)?.token === owner.token) fs.rmSync(file, { force: true }); } catch { /* already gone */ }
	};
	release.beat = renew;
	for (let attempt = 0; attempt < 2; attempt++) {
		if (createExclusive(file, JSON.stringify(owner))) {
			if (timer) { beat = setInterval(renew, HEARTBEAT_MS); beat.unref?.(); }
			return release;
		}
		if (!reclaimStale(file, graceMs, deadGraceMs)) return null;
	}
	return null;
}
/** Whether the holder of an entry's lock is alive, by the same rules as a takeover. */
function holderAlive(kind, name, base = 'lock') {
	const file = path.join(entryDir(kind, name), base), seen = fs.statSync(file, { throwIfNoEntry: false });
	const owner = readOwner(file);
	return !!(seen && owner && ownerAlive(owner, { heartbeatAt: seen.mtimeMs }));
}
/** Runs fn holding the entry's check lock (watch update, rm): never beside a running check. */
async function withLock(kind, name, fn) {
	const release = lock(kind, name);
	if (!release) throw new Error(`a check of ${name} is running${lockHolder(kind, name)?.pid ? ` (pid ${lockHolder(kind, name).pid})` : ''}: try again when it ends`);
	try { return await fn(); } finally { release(); }
}
// Who holds the lock of an entry: { pid, at, token } as it wrote them, or null.
function lockHolder(kind, name, base = 'lock') { return readOwner(path.join(entryDir(kind, name), base)); }

module.exports = { NAME, LEVELS, WEBHOOK_FORMATS, KINDS, ALERT_DEFAULTS, HISTORY_LIMIT, root, setRoot, kindDir, entryDir, checkName, readJson, writeJson,
	exists, list, readSettings, writeSettings, readState, writeState, hadResults, lastResultFile, writeDurable, remove, newEntryId, ensureId, readDefaults, writeDefaults, appendHistory, readHistory, lock, lockFile, readOwner, lockHolder, LOCK_GRACE_MS, dataDir, newGeneration, GENERATION,
	takeWarnings, setAside, bootIdentity, sameBoot, ownerAlive, holderAlive, heldMs, withLock, HEARTBEAT_MS, HEARTBEAT_STALE_MS };
