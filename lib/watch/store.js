'use strict';
/**
 * lib/watch/store.js — where the watch keeps its entries.
 *
 * ~/.vigie-vuln/watch/
 *   defaults.json                 alert options for new entries, sendmail program, sender
 *   schedule.json                 what `watch schedule` / `hooks` installed
 *   projects/<name>/ systems/<name>/
 *     settings.json               what to watch and how to alert
 *     state.json                  last check, alerted findings, failures, hosted project
 *     findings.json               findings of the last check that produced a result
 *     report/                     HTML report and findings of the last check
 *     inventory.json              systems: the inventory of the last check
 *     history.jsonl               the last alerts (bounded)
 *     pending/<alert id>.json     alerts some channel has not accepted yet
 */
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
function lock(kind, name) {
	const file = path.join(entryDir(kind, name), 'lock');
	fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
	for (let attempt = 0; attempt < 2; attempt++) {
		try {
			const fd = fs.openSync(file, 'wx', 0o600);
			fs.writeSync(fd, String(process.pid)); fs.closeSync(fd);
			return () => { try { if (fs.readFileSync(file, 'utf8') === String(process.pid)) fs.rmSync(file, { force: true }); } catch { /* already gone */ } };
		} catch (error) {
			if (error.code !== 'EEXIST') throw error;
			const pid = Number(fs.readFileSync(file, 'utf8'));
			let alive = false;
			try { if (Number.isSafeInteger(pid) && pid > 0) { process.kill(pid, 0); alive = true; } } catch (e) { alive = e.code === 'EPERM'; }
			if (alive) return null;
			fs.rmSync(file, { force: true });
		}
	}
	return null;
}

module.exports = { NAME, LEVELS, WEBHOOK_FORMATS, KINDS, ALERT_DEFAULTS, HISTORY_LIMIT, root, setRoot, kindDir, entryDir, checkName, readJson, writeJson,
	exists, list, readSettings, writeSettings, readState, writeState, remove, readDefaults, writeDefaults, appendHistory, readHistory, lock };
