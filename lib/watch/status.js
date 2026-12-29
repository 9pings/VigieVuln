'use strict';
/**
 * lib/watch/status.js — status.json at the root of the watch state: every entry, projects and
 * systems together, in one document a status screen can read (schema vigievuln-watch-status/1).
 * Written again, atomically, after each check, collection and change of the entries.
 *
 * { schema, generatedAt,
 *   machine: { title, hostname }   the watching machine: its host name, or the title of watch defaults --status-title,
 *   schedule: { project, system, hooks: { scope, enabled, at, every, next } | null }   next: the timer's next run, when systemd says it,
 *   entries: [ {
 *     name, kind, tags, source, sourceType, level, collect,
 *     lastCheck: { at, mode, result: "ok"|"alerts"|"not-assessed"|"incomplete"|"failed", reason, report } | null,
 *     collection: { collectedAt, ageDays, packagesAt, maxAgeDays, tooOld } | null,
 *     open: { total, bySeverity: { CRITICAL, HIGH, MEDIUM, LOW, UNKNOWN }, kev, fixAvailable } | null,
 *     notifications, hosted: { enabled, projectId, name, error, skippedAt }, pendingNotifications,
 *     lastAlerts: [ { id, checkedAt, subject, alerts, maxSeverity, types } ],
 *     eol: [ { product, cycle, date, state: "eol"|"soon" } ] | null   (what the findings of the last check say; null without them) } ] }
 */
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const store = require('./store');
const { eolOfDoc } = require('../reports/status/eol');

const LAST_ALERTS = 5;

// A source as it may be shown: a URL loses its password and query (none today; ssh:// later).
function sanitizedSource(source) {
	if (typeof source !== 'string' || !/^[a-z][a-z0-9+.-]*:\/\//i.test(source)) return source;
	try { const url = new URL(source); url.password = ''; url.search = ''; url.hash = ''; return url.href; } catch { return '(unreadable URL)'; }
}

// The findings of the last checks, read again only when the file changed.
const findingsCache = new Map();
function lastFindings(kind, name, state) {
	const file = path.join(store.dataDir(kind, name, state), 'findings.json');
	let stat;
	try { stat = fs.statSync(file); } catch { findingsCache.delete(file); return null; }
	const hit = findingsCache.get(file);
	if (hit && hit.mtimeMs === stat.mtimeMs && hit.size === stat.size) return hit.doc;
	let doc = null;
	try { const parsed = JSON.parse(fs.readFileSync(file, 'utf8')); doc = parsed?.schema === 'fad-findings/1' ? { eol: Array.isArray(parsed.eol) ? parsed.eol : [] } : null; } catch { doc = null; }
	findingsCache.set(file, { mtimeMs: stat.mtimeMs, size: stat.size, doc });
	return doc;
}

function entryStatus(kind, name, now) {
	const s = store.readSettings(kind, name), state = store.readState(kind, name), c = state.lastCheck;
	const { webhookLabel, readPending } = require('./notify');
	// What the last check counted (the platforms of one image once: lib/watch/compare.js openCounts), else the followed findings.
	const counted = c?.openCounts || require('./compare').openCounts(state.alerted || {});
	const maxAgeDays = s.watch?.maxAgeDays ?? 30;
	const collectedAt = state.collection?.collectedAt || null;
	const ageDays = collectedAt ? Math.floor((now - Date.parse(collectedAt)) / 86400000) : null;
	const { subject } = require('./alert'), texts = require('./notify').textOptions(s);
	const findings = state.lastResult ? lastFindings(kind, name, state) : null;
	return {
		name, kind, tags: s.tags || [], source: sanitizedSource(s.source), sourceType: s.sourceType, level: s.level,
		collect: kind === 'project' || s.sourceType === 'inventory' ? 're-read' : s.watch?.collect || 'each-check',
		// not-assessed: complete, but a target's packages were never checked by a source covering them (never "ok").
		// With a verification (lib/freshness/verification.js): partly checked, nothing checked, or complete as of its date; its one statement.
		// A check the verification calls complete can still be incomplete otherwise (a partial collection of a host): both are read.
		lastCheck: c ? { at: c.at, mode: c.mode || 'full', result: c.failure ? 'failed' : c.verification
				? (c.verification.state === 'partial' ? (c.verification.coordinates?.verified || c.verification.nothingChecked === false ? 'incomplete' : 'not-assessed') : !c.complete ? 'incomplete' : c.alerts ? 'alerts' : 'ok')
				: !c.complete ? 'incomplete' : c.alerts ? 'alerts' : c.notAssessed?.length ? 'not-assessed' : 'ok',
			reason: c.failure || (c.verification ? (c.verification.state === 'partial' ? require('../freshness/statement').statement(c.verification).lines.filter(l => l.level === 'warn').map(l => l.text).join(' · ') : !c.complete ? (c.incomplete || []).join('; ') || null : null)
				: !c.complete ? (c.incomplete || []).join('; ') : c.notAssessed?.length ? `not assessed: ${c.notAssessed.join('; ')}` : null), report: c.report || null,
			...(c.verification ? { verification: { state: c.verification.state, asOf: c.verification.asOf, asOfSource: c.verification.asOfSource || null, coordinates: c.verification.coordinates,
				statement: require('../freshness/statement').statement(c.verification).short,
				statements: Object.fromEntries(['fr', 'en'].map(lang => [lang, require('../freshness/statement').statement(c.verification, { lang }).short])) } } : {}) } : null,
		collection: kind === 'system' && collectedAt ? { collectedAt, ageDays, packagesAt: state.collection.packagesAt || null, maxAgeDays, tooOld: ageDays > maxAgeDays } : null,
		open: state.lastResult ? { total: counted.open, bySeverity: counted.bySeverity, kev: counted.kev, fixAvailable: counted.fixAvailable } : null,
		notifications: { mail: (s.mail || []).length, command: !!s.command, webhook: s.webhook ? `${s.webhookFormat || 'json'} ${webhookLabel(s.webhook)}` : null },
		hosted: { enabled: !!s.hosted, projectId: state.hosted?.projectId || null, name: state.hosted?.name || null, error: state.hosted?.error || null, retryAt: state.hosted?.retryAt || null, skippedAt: state.hosted?.skippedAt || null },
		failedChecksInARow: state.failures || 0,
		pendingNotifications: readPending(kind, name).length,
		lastAlerts: store.readHistory(kind, name).slice(-LAST_ALERTS).reverse().map(a => ({ id: a.id, checkedAt: a.checkedAt, subject: subject(a, texts),
			alerts: require('../reports/delta').alertCounts(a.events).alerts, resolved: require('../reports/delta').alertCounts(a.events).resolved, maxSeverity: a.summary.maxSeverity, types: [...new Set(a.events.map(e => e.type))] })),
		eol: findings ? eolOfDoc(findings, new Date(now).toISOString().slice(0, 10)) : null,
	};
}

// When the timer a schedule installed runs next, as systemd says it; null when it cannot say (no systemd,
// another user's manager, an older systemctl). Asked at most once a minute per timer.
const nextCache = new Map();
function systemdNextRun(item, now = Date.now()) {
	const key = `${item.scope} ${item.enabled}`, hit = nextCache.get(key);
	if (hit && now - hit.at < 60000) return hit.next;
	let next = null;
	try {
		const out = require('node:child_process').execFileSync('systemctl', [...(item.scope === 'user' ? ['--user'] : []), 'show', item.enabled, '--property=NextElapseUSecRealtime', '--value', '--timestamp=unix'],
			{ encoding: 'utf8', timeout: 2000, stdio: ['ignore', 'pipe', 'ignore'] }).trim();
		const seconds = /^@(\d+)$/.exec(out)?.[1];
		if (seconds && Number(seconds) > 0) next = new Date(Number(seconds) * 1000).toISOString();
	} catch { next = null; }
	nextCache.set(key, { at: now, next });
	return next;
}

function machine() {
	const hostname = os.hostname();
	return { title: store.readDefaults().statusTitle || hostname, hostname };
}

function buildStatus({ now = Date.now(), nextRun = item => systemdNextRun(item, now) } = {}) {
	const record = require('./schedule').readRecord();
	const scheduled = (item, timer = true) => item ? { scope: item.scope, enabled: item.enabled, at: item.at, ...(timer ? { every: item.every || null, next: item.enabled ? nextRun(item) : null } : {}) } : null;
	const entries = [];
	for (const kind of Object.keys(store.KINDS)) for (const name of store.list(kind)) {
		try { entries.push(entryStatus(kind, name, now)); }
		catch (error) { entries.push({ name, kind, error: `unreadable state: ${error.message}` }); }
	}
	return { schema: 'vigievuln-watch-status/1', generatedAt: new Date(now).toISOString(), machine: machine(),
		schedule: { project: scheduled(record.project), system: scheduled(record.system), hooks: scheduled(record.hooks, false) }, entries };
}

// Never fails the command that changed something: the status is a view of the state.
function writeStatus(options) {
	try { store.writeJson(path.join(store.root(), 'status.json'), buildStatus(options)); return true; }
	catch { return false; }
}

module.exports = { buildStatus, writeStatus, sanitizedSource };
