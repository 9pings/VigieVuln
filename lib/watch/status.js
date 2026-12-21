'use strict';
/**
 * lib/watch/status.js — status.json at the root of the watch state: every entry, projects and
 * systems together, in one document a status screen can read (schema vigievuln-watch-status/1).
 * Written again, atomically, after each check, collection and change of the entries.
 *
 * { schema, generatedAt, schedule: { project, system, hooks }, entries: [ {
 *     name, kind, tags, source, sourceType, level, collect,
 *     lastCheck: { at, mode, result: "ok"|"alerts"|"incomplete"|"failed", reason, report } | null,
 *     collection: { collectedAt, ageDays, packagesAt, maxAgeDays, tooOld } | null,
 *     open: { total, bySeverity: { CRITICAL, HIGH, MEDIUM, LOW, UNKNOWN }, kev, fixAvailable } | null,
 *     notifications, hosted: { enabled, projectId, name, error, skippedAt }, pendingNotifications,
 *     lastAlerts: [ { id, checkedAt, subject, alerts, maxSeverity, types } ] } ] }
 */
const path = require('node:path');
const store = require('./store');

const LAST_ALERTS = 5;

// A source as it may be shown: a URL loses its password and query (none today; ssh:// later).
function sanitizedSource(source) {
	if (typeof source !== 'string' || !/^[a-z][a-z0-9+.-]*:\/\//i.test(source)) return source;
	try { const url = new URL(source); url.password = ''; url.search = ''; url.hash = ''; return url.href; } catch { return '(unreadable URL)'; }
}

function entryStatus(kind, name, now) {
	const s = store.readSettings(kind, name), state = store.readState(kind, name), c = state.lastCheck;
	const { webhookLabel, readPending } = require('./notify');
	const open = Object.values(state.alerted || {});
	const bySeverity = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, UNKNOWN: 0 };
	for (const f of open) bySeverity[Object.hasOwn(bySeverity, f.severity) ? f.severity : 'UNKNOWN']++;
	const maxAgeDays = s.watch?.maxAgeDays ?? 30;
	const collectedAt = state.collection?.collectedAt || null;
	const ageDays = collectedAt ? Math.floor((now - Date.parse(collectedAt)) / 86400000) : null;
	const { subject } = require('./alert');
	return {
		name, kind, tags: s.tags || [], source: sanitizedSource(s.source), sourceType: s.sourceType, level: s.level,
		collect: kind === 'project' || s.sourceType === 'inventory' ? 're-read' : s.watch?.collect || 'each-check',
		lastCheck: c ? { at: c.at, mode: c.mode || 'full', result: c.failure ? 'failed' : !c.complete ? 'incomplete' : c.alerts ? 'alerts' : 'ok',
			reason: c.failure || (!c.complete ? (c.incomplete || []).join('; ') : null), report: c.report || null } : null,
		collection: kind === 'system' && collectedAt ? { collectedAt, ageDays, packagesAt: state.collection.packagesAt || null, maxAgeDays, tooOld: ageDays > maxAgeDays } : null,
		open: state.lastResult ? { total: open.length, bySeverity, kev: open.filter(f => f.kev).length, fixAvailable: open.filter(f => f.fixedIn).length } : null,
		notifications: { mail: (s.mail || []).length, command: !!s.command, webhook: s.webhook ? `${s.webhookFormat || 'json'} ${webhookLabel(s.webhook)}` : null },
		hosted: { enabled: !!s.hosted, projectId: state.hosted?.projectId || null, name: state.hosted?.name || null, error: state.hosted?.error || null, retryAt: state.hosted?.retryAt || null, skippedAt: state.hosted?.skippedAt || null },
		failedChecksInARow: state.failures || 0,
		pendingNotifications: readPending(kind, name).length,
		lastAlerts: store.readHistory(kind, name).slice(-LAST_ALERTS).reverse().map(a => ({ id: a.id, checkedAt: a.checkedAt, subject: subject(a),
			alerts: a.summary.alerts, maxSeverity: a.summary.maxSeverity, types: [...new Set(a.events.map(e => e.type))] })),
	};
}

function buildStatus({ now = Date.now() } = {}) {
	const record = require('./schedule').readRecord();
	const scheduled = item => item ? { scope: item.scope, enabled: item.enabled, at: item.at } : null;
	const entries = [];
	for (const kind of Object.keys(store.KINDS)) for (const name of store.list(kind)) {
		try { entries.push(entryStatus(kind, name, now)); }
		catch (error) { entries.push({ name, kind, error: `unreadable state: ${error.message}` }); }
	}
	return { schema: 'vigievuln-watch-status/1', generatedAt: new Date(now).toISOString(),
		schedule: { project: scheduled(record.project), system: scheduled(record.system), hooks: scheduled(record.hooks) }, entries };
}

// Never fails the command that changed something: the status is a view of the state.
function writeStatus(options) {
	try { store.writeJson(path.join(store.root(), 'status.json'), buildStatus(options)); return true; }
	catch { return false; }
}

module.exports = { buildStatus, writeStatus, sanitizedSource };
