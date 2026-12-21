'use strict';
/**
 * lib/watch/store.js — where the watch keeps its entries.
 *
 * ~/.vigie-vuln/watch/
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
 *     history.jsonl               the last alerts (bounded)
 *     lock                        the check running: { pid, start, token, at }
 *     pending/<alert id>.json     alerts some channel has not accepted yet
 */
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const NAME = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const LEVELS = ['kev', 'critical', 'high', 'medium', 'low'];
const WEBHOOK_FORMATS = ['json', 'slack', 'ntfy'];
const KINDS = { project: 'projects', system: 'systems' };
const HISTORY_LIMIT = 200;
const ALERT_DEFAULTS = Object.freeze({ level: 'high', mail: [], command: null, webhook: null, webhookFormat: 'json', hosted: false });

// The state root: ~/.vigie-vuln/watch by default; a caller running the engine for others
// (a server, a test) sets its own with setRoot().
let rootOverride = null;
function setRoot(dir) { rootOverride = dir ? path.resolve(dir) : null; }
const root = () => rootOverride || path.join(require('../cache/directory').getCacheDir(), 'watch');
const kindDir = kind => { if (!KINDS[kind]) throw new Error('invalid watch kind'); return path.join(root(), KINDS[kind]); };

function checkName(name) {
	if (typeof name !== 'string' || !NAME.test(name))
		throw new Error(`invalid name "${String(name).slice(0, 80)}": use 1 to 64 lowercase letters, digits, ".", "_" or "-", starting with a letter or digit`);
	return name;
}
function entryDir(kind, name) { return path.join(kindDir(kind), checkName(name)); }

function readJson(file, fallback = null) {
	try { return JSON.parse(fs.readFileSync(file, 'utf8')); }
	catch (error) { if (error.code === 'ENOENT') return fallback; throw new Error(`cannot read ${file}: ${error.message}`); }
}
// Written next to the target, then renamed: a crash never leaves half a file.
function writeJson(file, value) {
	fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
	const temp = `${file}.${process.pid}.${Date.now()}.tmp`;
	try { fs.writeFileSync(temp, JSON.stringify(value, null, 2) + '\n', { mode: 0o600 }); fs.renameSync(temp, file); }
	finally { fs.rmSync(temp, { force: true }); }
}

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
const readState = (kind, name) => readJson(path.join(entryDir(kind, name), 'state.json'), {}) || {};
const writeState = (kind, name, state) => writeJson(path.join(entryDir(kind, name), 'state.json'), state);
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
	const stored = readJson(path.join(root(), 'defaults.json'), {}) || {};
	const alerts = kind => ({ ...ALERT_DEFAULTS, ...(stored[kind] || {}) });
	return { project: alerts('project'), system: alerts('system'), sendmail: stored.sendmail || '/usr/sbin/sendmail', mailFrom: stored.mailFrom || null, stored };
}
function writeDefaults(stored) { writeJson(path.join(root(), 'defaults.json'), stored); }

function appendHistory(kind, name, alert) {
	const file = path.join(entryDir(kind, name), 'history.jsonl');
	let lines = [];
	try { lines = fs.readFileSync(file, 'utf8').split('\n').filter(Boolean); } catch (error) { if (error.code !== 'ENOENT') throw error; }
	lines.push(JSON.stringify(alert));
	fs.writeFileSync(file, lines.slice(-HISTORY_LIMIT).join('\n') + '\n', { mode: 0o600 });
}
function readHistory(kind, name) {
	try { return fs.readFileSync(path.join(entryDir(kind, name), 'history.jsonl'), 'utf8').split('\n').filter(Boolean).map(line => JSON.parse(line)); }
	catch (error) { if (error.code === 'ENOENT') return []; throw error; }
}

// One check of an entry at a time: a timer and a package hook can fire together.
// The lock file is written whole beside it, then linked into place (exclusive): it is never seen
// empty. It is taken over only when its owner is gone (pid not running, or running another program
// started since) and it is older than LOCK_GRACE_MS; a fresh lock is never, an unreadable one only
// past that age. The removal of a stale lock is itself serialised, and checks the lock is still the
// one judged stale. Releasing removes the lock only when it still carries this check's token.
const LOCK_GRACE_MS = 60000;

// The start time of a process (Linux, /proc/<pid>/stat field 22): a pid given again is another process.
function processStart(pid) {
	try { const stat = fs.readFileSync(`/proc/${pid}/stat`, 'utf8'); return stat.slice(stat.lastIndexOf(')') + 2).split(' ')[19] || null; }
	catch { return null; }
}
function ownerAlive(owner) {
	if (!Number.isSafeInteger(owner?.pid) || owner.pid <= 0) return false;
	try { process.kill(owner.pid, 0); } catch (error) { if (error.code !== 'EPERM') return false; }
	const start = owner.start ? processStart(owner.pid) : null;
	return !(start && start !== owner.start);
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
function reclaimStale(file, graceMs) {
	const seen = fs.statSync(file, { throwIfNoEntry: false });
	if (!seen) return true;
	if (Date.now() - seen.mtimeMs < graceMs) return false;
	const owner = readOwner(file);
	if (owner && ownerAlive(owner)) return false;
	const guard = `${file}.reclaim`;
	if (!createExclusive(guard, JSON.stringify({ pid: process.pid, start: processStart(process.pid) }))) {
		// A check that stopped while removing a stale lock: its guard goes after the grace period.
		const stat = fs.statSync(guard, { throwIfNoEntry: false });
		if (stat && Date.now() - stat.mtimeMs >= graceMs && !ownerAlive(readOwner(guard))) fs.rmSync(guard, { force: true });
		return false;
	}
	try {
		const now = fs.statSync(file, { throwIfNoEntry: false });
		if (!now) return true;
		const same = now.ino === seen.ino && now.mtimeMs === seen.mtimeMs && now.size === seen.size && readOwner(file)?.token === owner?.token;
		if (!same) return false;
		fs.rmSync(file, { force: true });
		return true;
	} finally { fs.rmSync(guard, { force: true }); }
}
// → a release function, or null when another check holds the lock.
function lock(kind, name, { graceMs = LOCK_GRACE_MS } = {}) {
	const file = path.join(entryDir(kind, name), 'lock');
	fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
	const owner = { pid: process.pid, start: processStart(process.pid), token: crypto.randomBytes(16).toString('hex'), at: new Date().toISOString() };
	const release = () => { try { if (readOwner(file)?.token === owner.token) fs.rmSync(file, { force: true }); } catch { /* already gone */ } };
	for (let attempt = 0; attempt < 2; attempt++) {
		if (createExclusive(file, JSON.stringify(owner))) return release;
		if (!reclaimStale(file, graceMs)) return null;
	}
	return null;
}

module.exports = { NAME, LEVELS, WEBHOOK_FORMATS, KINDS, ALERT_DEFAULTS, HISTORY_LIMIT, root, setRoot, kindDir, entryDir, checkName, readJson, writeJson,
	exists, list, readSettings, writeSettings, readState, writeState, remove, newEntryId, ensureId, readDefaults, writeDefaults, appendHistory, readHistory, lock, LOCK_GRACE_MS, dataDir, newGeneration, GENERATION };
