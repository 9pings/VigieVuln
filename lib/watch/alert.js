'use strict';
/**
 * lib/watch/alert.js — the alert of one check, and how each channel shows it.
 *
 * vigievuln-watch-alert/1 (standard input of --command, body of --webhook-format json):
 * {
 *   schema: "vigievuln-watch-alert/1", id: "<stable id: retries of one alert keep it>",
 *   generator: "vigievuln <version>",
 *   entry: { name, kind: "project"|"system", source, tags: [...] },
 *   checkedAt: "<ISO date>", level: "kev"|"critical"|"high"|"medium"|"low",
 *   check: { complete: true|false, incomplete: ["<what failed>"...] },
 *   collection: { collectedAt: "<ISO date of the inventory assessed>"|null, packagesAt: "<later package refresh>"|null },
 *   summary: { alerts, maxSeverity, critical, high, medium, low, kev, resolved },
 *   events: [ { entry: "<entry name>", type: "new"|"worse"|"fix-available"|"resolved"|"check-failing"|"stale-inventory",
 *     id, aliases, package, version, ecosystem, distribution, target, severity, score, kev,
 *     malicious, fixedIn, link, previous? , message? } ],
 *   report: "<path of the HTML report>" | null
 * }
 */
const crypto = require('node:crypto');

const ORDER = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'];
const TYPE_TEXT = { new: 'New', worse: 'Worse', 'fix-available': 'Fix available', resolved: 'Resolved', 'check-failing': 'Check failing', 'stale-inventory': 'Old inventory' };
// Events about the watch itself, not about a finding.
const NOTICES = ['resolved', 'check-failing', 'stale-inventory'];

function buildAlert({ settings, checkedAt, level, complete, incomplete = [], events, report = null, collection = null }) {
	const active = events.filter(e => !NOTICES.includes(e.type));
	const count = severity => active.filter(e => e.severity === severity).length;
	const maxSeverity = ORDER.find(s => active.some(e => e.severity === s)) || null;
	const body = {
		schema: 'vigievuln-watch-alert/1',
		generator: `vigievuln ${require('../../package.json').version}`,
		entry: { name: settings.name, kind: settings.kind, source: settings.source },
		checkedAt, level,
		check: { complete: !!complete, incomplete: [...incomplete] },
		collection: { collectedAt: collection?.collectedAt || null, packagesAt: collection?.packagesAt || null },
		summary: { alerts: events.length, maxSeverity, critical: count('CRITICAL'), high: count('HIGH'), medium: count('MEDIUM'), low: count('LOW'),
			kev: active.filter(e => e.kev).length, resolved: events.filter(e => e.type === 'resolved').length },
		// Each event names its entry: events of several entries can be grouped in one message later.
		events: events.map(({ key, ...event }) => ({ entry: settings.name, ...event })),
		report,
	};
	const id = crypto.createHash('sha256').update(JSON.stringify([settings.kind, settings.name, checkedAt, events.map(e => [e.type, e.key || e.message])])).digest('hex').slice(0, 32);
	return { schema: body.schema, id, ...body, entry: { ...body.entry, tags: settings.tags || [] } };
}

function subject(alert) {
	const s = alert.summary, only = s.alerts === 1 ? alert.events[0].type : null;
	const parts = [s.critical ? `${s.critical} critical` : null, s.kev ? `${s.kev} KEV` : null].filter(Boolean);
	const others = s.alerts - s.resolved;
	const what = only === 'check-failing' ? 'checks are failing' : only === 'stale-inventory' ? 'its inventory is old'
		: [others ? `${others} alert${others === 1 ? '' : 's'}` : null, s.resolved ? `${s.resolved} resolved` : null].filter(Boolean).join(', ');
	return `[VigieVuln] ${alert.entry.name}: ${what}${parts.length ? ` (${parts.join(', ')})` : ''}`.replace(/[\r\n]+/g, ' ');
}

function eventLine(e) {
	if (e.type === 'check-failing' || e.type === 'stale-inventory') return `- ${TYPE_TEXT[e.type]}: ${e.message}`;
	const where = [e.ecosystem, e.distribution].filter(Boolean).join(' · ');
	const severity = [e.severity, e.score != null ? e.score.toFixed(1) : null].filter(Boolean).join(' ');
	const lines = [`- ${TYPE_TEXT[e.type]}: ${e.id}${e.kev ? ' [KEV: known exploited]' : ''}${e.malicious ? ' [malicious package]' : ''} — ${severity}`,
		`  ${e.package || '?'} ${e.version || ''}${where ? ` (${where})` : ''}${e.target && e.target !== 'host' ? ` in ${e.target}` : ''}`.trimEnd(),
		e.type === 'resolved' ? '  No longer reported.' : `  Fixed in: ${e.fixedIn || 'no fix published yet'}`];
	if (e.type === 'worse' && e.previous) lines.push(`  Before: ${e.previous.severity}${e.previous.kev ? ', KEV' : ''}`);
	if (e.link) lines.push(`  ${e.link}`);
	return lines.join('\n');
}

function text(alert) {
	const s = alert.summary;
	const head = [`${alert.entry.kind === 'system' ? 'System' : 'Project'} ${alert.entry.name} (${alert.entry.source}), checked ${alert.checkedAt}.`,
		`${s.alerts} alert${s.alerts === 1 ? '' : 's'} at level ${alert.level} or above${s.kev ? `, ${s.kev} known exploited` : ''}.`];
	if (alert.collection?.collectedAt && alert.entry.kind === 'system') head.push(`Inventory ${collectionText(alert.collection, alert.checkedAt)}.`);
	if (!alert.check.complete) head.push(`This check is incomplete: ${alert.check.incomplete.join('; ') || 'see the report'}. Nothing is reported resolved from it.`);
	return [...head, '', ...alert.events.map(eventLine), '', alert.report ? `Report: ${alert.report}` : null,
		'', 'Sent by vigievuln watch. Change what is sent with `vigievuln ' + (alert.entry.kind === 'system' ? 'system ' : '') + `watch update ${alert.entry.name}\`.`]
		.filter(line => line !== null).join('\n');
}

function when(iso) { return iso.replace('T', ' ').replace(/:\d\d(?:\.\d+)?Z$/, ' UTC'); }
// "collected 2026-12-21 08:14 UTC, 3 days ago" (and a later package refresh).
function collectionText(collection, now = new Date().toISOString()) {
	if (!collection?.collectedAt) return 'collection date unknown';
	const days = Math.floor((Date.parse(now) - Date.parse(collection.collectedAt)) / 86400000);
	const ago = days <= 0 ? 'today' : days === 1 ? '1 day ago' : `${days} days ago`;
	return `collected ${when(collection.collectedAt)}, ${ago}${collection.packagesAt ? `; packages read again ${when(collection.packagesAt)}` : ''}`;
}

function slack(alert) { return { text: `*${subject(alert)}*\n${text(alert)}` }; }

function ntfy(alert) {
	const urgent = alert.summary.critical > 0 || alert.summary.kev > 0;
	return { body: text(alert), headers: { Title: subject(alert), Priority: urgent ? 'high' : 'default', Tags: urgent ? 'rotating_light' : 'warning' } };
}

module.exports = { buildAlert, subject, text, slack, ntfy, eventLine, collectionText, NOTICES };
