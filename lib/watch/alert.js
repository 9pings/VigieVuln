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
 *     alerts: the events that call for attention (every type but resolved), as every channel counts them;
 *     resolved: the resolved events, counted apart (lib/reports/delta alertCounts);
 *   events: [ { entry: "<entry name>", type: "new"|"worse"|"fix-available"|"resolved"|"check-failing"|"stale-inventory",
 *     id, aliases, package, version, ecosystem, distribution, target, severity, score, kev,
 *     malicious, fixedIn, link, previous? , message? }
 *   | { entry, type: "eol"|"eol-soon", product, cycle, since: "<YYYY-MM-DD>"|null, moveTo, package, version, target, message } ],
 *   report: "<path of the HTML report>" | null
 * }
 *
 * The alert is a projection of the check's delta (vigievuln-delta/1, lib/reports/delta). Mail, Slack and
 * ntfy are rendered by the logic-free text templates of lib/reports/text, with the marks of the severity
 * scale; the JSON above is a contract and is never templated. Each rendering takes optional options
 * { lang: 'en'|'fr', templateDir: <report template directory with an alerts/ folder>, brand: { name }, ascii }.
 */
const delta = require('../reports/delta');
const channels = require('../reports/text');
const view = require('../reports/text/view');
const S = require('../reports/html/app/severity.js');

const { NOTICES } = delta;
// The event names of the other channels (lib/reports/text/view.js).
const TYPE_TEXT = view.WORDS.en.event;

function buildAlert(args) { return delta.alertFromDelta(delta.deltaFromWatch(args)); }

const subject = (alert, options) => channels.renderChannel('mail.subject', alert, options);
const text = (alert, options) => channels.renderChannel('mail.body', alert, options);
function slack(alert, options) { return { text: channels.renderChannel('slack', alert, options).replace(/\n$/, '') }; }
// ntfy takes its title in an HTTP header: one line, RFC 2047 encoded-words when it is not ASCII.
function ntfy(alert, options) {
	const { ntfy: n } = channels.renderAlert(alert, options);
	return { body: n.body, headers: { Title: channels.headerValue(n.title), Priority: n.priority, Tags: n.tags.join(',') } };
}

/** One event as the terminal of `watch check` prints it, with the signs of the severity scale (ascii: their ASCII forms). */
function eventLine(e, { ascii = false } = {}) {
	if (e.type === 'check-failing' || e.type === 'stale-inventory') return `- ${TYPE_TEXT[e.type]}: ${e.message}`;
	if (e.type === 'eol' || e.type === 'eol-soon') return `- ${S.text('eol', 'en', { ascii })} ${TYPE_TEXT[e.type]}: ${e.message}${e.target && e.target !== 'host' ? ` (${e.target})` : ''}`.replace(/[\u0000-\u0008\u000b-\u001f\u007f\u2028\u2029\u202a-\u202e\u2066-\u2069]/g, '');
	const where = [e.ecosystem, e.distribution].filter(Boolean).join(' · ');
	const severity = [e.severity ? S.text(e.severity, 'en', { ascii }) : null, e.score != null ? e.score.toFixed(1) : null].filter(Boolean).join(' ');
	const lines = [`- ${TYPE_TEXT[e.type]}: ${e.id}${e.kev ? ` ${S.text('kev', 'en', { ascii })} (known exploited)` : ''}${e.malicious ? ` ${S.text('mal', 'en', { ascii })} (malicious package)` : ''} — ${severity}`,
		`  ${e.package || '?'} ${e.version || ''}${where ? ` (${where})` : ''}${e.target && e.target !== 'host' ? ` in ${e.target}` : ''}`.trimEnd(),
		e.type === 'resolved' ? '  No longer reported.' : `  Fixed in: ${e.fixedIn || 'no fix published yet'}`];
	if (e.type === 'worse' && e.previous) lines.push(`  Before: ${S.text(e.previous.severity, 'en', { ascii })}${e.previous.kev ? ', KEV' : ''}`);
	if (e.link) lines.push(`  ${e.link}`);
	return lines.join('\n').replace(/[\u0000-\u0008\u000b-\u001f\u007f\u2028\u2029\u202a-\u202e\u2066-\u2069]/g, '');
}

// "collected 2026-12-21 08:14 UTC, 3 days ago" (and a later package refresh).
const collectionText = (collection, now = new Date().toISOString(), lang = 'en') => view.collectionText(collection, now, lang);

module.exports = { buildAlert, subject, text, slack, ntfy, eventLine, collectionText, NOTICES };
