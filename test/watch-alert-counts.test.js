'use strict';
// One alert, every channel: the mail subject, the mail body, Slack, ntfy, the terminal of `watch check`
// and the alert JSON (summary) count the same way, in French and in English. An alert is an event of
// the check that calls for attention (new, worse, fix available, end of life, a check failing, an
// inventory too old); what was resolved is counted apart.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const channels = require('../lib/reports/text');
const alerts = require('../lib/watch/alert');
const { reportCheck } = require('../lib/cli-watch');

const settings = { name: 'prod-1', kind: 'system', source: '/', tags: ['prod'], level: 'high' };
const finding = (i, o = {}) => ({ type: 'new', key: 'k' + i, id: `CVE-2026-${1000 + i}`, aliases: [], package: 'openssl', version: '3.0.1', ecosystem: 'deb', distribution: 'debian 12', target: 'host',
	severity: 'HIGH', score: 7.5, kev: false, malicious: false, fixedIn: null, link: null, ...o });
const alertOf = events => alerts.buildAlert({ settings, checkedAt: '2026-12-21T08:00:00.000Z', level: 'high', complete: true, events, report: '/r/cve-report.html',
	collection: { collectedAt: '2026-12-18T07:14:00.000Z', packagesAt: null } });
const FIXTURE = [
	{ type: 'stale-inventory', key: 'stale-inventory', message: 'the inventory assessed was collected 40 days ago (more than 30); collect it again: vigievuln system watch collect prod-1' },
	{ type: 'eol', key: 'eol:debian', product: 'Debian', cycle: '11', since: '2026-08-31', moveTo: '12', package: null, version: null, target: 'host', message: 'Debian 11 reached end of life on 2026-08-31' },
	finding(1, { severity: 'CRITICAL', score: 9.8, kev: true }),
	finding(2),
	finding(3, { type: 'worse', previous: { severity: 'MEDIUM' } }),
	finding(4, { type: 'fix-available', fixedIn: '3.0.2', previous: { severity: 'HIGH' } }),
	finding(5, { type: 'resolved', severity: 'HIGH' }),
];
const WORD = { en: { alert: /(\d+) alerts?\b/g, resolved: /(\d+) resolved\b/g }, fr: { alert: /(\d+) alertes?\b/g, resolved: /(\d+) résolues?\b/g } };
// Every "<n> alert(s)" and "<n> resolved" a text says.
function said(text, lang) {
	const all = re => [...text.matchAll(re)].map(m => Number(m[1]));
	return { alerts: all(WORD[lang].alert), resolved: all(WORD[lang].resolved) };
}
// The line that breaks the alerts down by kind ("2 new, 1 worse, …, 1 resolved"): its parts add up.
function breakdown(line, lang) {
	const parts = line.replace(/\.$/, '').split(', ').map(p => /^(\d+) (.+)$/.exec(p)).filter(Boolean);
	const isResolved = word => (lang === 'fr' ? /^résolues?$/ : /^resolved$/).test(word);
	return { alerts: parts.filter(m => !isResolved(m[2])).reduce((n, m) => n + Number(m[1]), 0), resolved: parts.filter(m => isResolved(m[2])).reduce((n, m) => n + Number(m[1]), 0) };
}

test('every channel of one alert counts its alerts and what was resolved the same way, in both languages', () => {
	const alert = alertOf(FIXTURE);
	// The JSON: the contract of --command and of the webhook.
	assert.equal(alert.summary.alerts, 6, 'every event but the resolved one');
	assert.equal(alert.summary.resolved, 1);
	const expected = { alerts: 6, resolved: 1 };
	for (const lang of ['en', 'fr']) {
		const out = channels.renderAlert(alert, { lang });
		const subjectSays = said(out.subject, lang);
		assert.deepEqual(subjectSays, { alerts: [6], resolved: [1] }, `${lang} subject: ${out.subject}`);
		const bodyLine = out.text.split('\n')[1];
		assert.deepEqual(said(bodyLine, lang), { alerts: [6], resolved: [1] }, `${lang} body: ${bodyLine}`);
		assert.deepEqual(said(out.text, lang), { alerts: [6], resolved: [1] }, `${lang} body says one count: ${out.text}`);
		const [slackHead, slackSummary] = out.slack.text.split('\n');
		assert.deepEqual(said(slackHead, lang), { alerts: [6], resolved: [1] }, `${lang} Slack: ${slackHead}`);
		assert.deepEqual(breakdown(slackSummary.split(' · ')[0], lang), expected, `${lang} Slack breakdown: ${slackSummary}`);
		assert.deepEqual(said(out.ntfy.title, lang), { alerts: [6], resolved: [1] }, `${lang} ntfy title: ${out.ntfy.title}`);
		assert.deepEqual(breakdown(out.ntfy.body.split('\n')[0], lang), expected, `${lang} ntfy breakdown: ${out.ntfy.body}`);
	}
	// The terminal of `watch check`: the subject's line, then one line per event.
	const printed = [];
	const io = { log: line => printed.push(line), warn: line => printed.push(line) };
	reportCheck({ name: 'prod-1', kind: 'system', status: 'checked', complete: true, incomplete: [], alert, events: alert.events, collection: alert.collection,
		deliveries: { delivered: [], failed: [] } }, settings, { quiet: true }, io);
	const head = printed.find(line => line.startsWith('prod-1: '));
	assert.deepEqual(said(head, 'en'), { alerts: [6], resolved: [1] }, head);
	const eventLines = printed.filter(line => /^ {2}- /.test(line));
	assert.equal(eventLines.length, alert.events.length);
	assert.equal(eventLines.filter(line => !/^ {2}- Resolved:/.test(line)).length, 6, eventLines.join('\n'));
	assert.ok(eventLines.some(line => /^ {2}- Inventory too old: /.test(line)), 'the event names of the other channels');
});

test('counts take their plural: one alert, one resolved; several of each', () => {
	const one = alertOf([finding(1), finding(2, { type: 'resolved' })]);
	assert.match(alerts.subject(one, { lang: 'en' }), /: 1 alert, 1 resolved$/);
	assert.match(alerts.subject(one, { lang: 'fr' }), /\u00a0: 1 alerte, 1 résolue$/);
	assert.match(alerts.text(one, { lang: 'fr' }), /^1 alerte, 1 résolue \(seuil suivi/m);
	const many = alertOf([finding(1), finding(2), finding(3, { type: 'resolved' }), finding(4, { type: 'resolved' })]);
	assert.match(alerts.subject(many, { lang: 'en' }), /: 2 alerts, 2 resolved$/);
	assert.match(alerts.subject(many, { lang: 'fr' }), /\u00a0: 2 alertes, 2 résolues$/);
	assert.match(alerts.text(many, { lang: 'en' }), /^2 alerts, 2 resolved \(level followed/m);
	assert.match(alerts.slack(many, { lang: 'fr' }).text, /\n2 nouvelles, 2 résolues · /);
	// Only resolved: no alert to count, the resolved still are.
	const resolved = alertOf([finding(1, { type: 'resolved' })]);
	assert.equal(resolved.summary.alerts, 0);
	assert.match(alerts.subject(resolved, { lang: 'fr' }), /\u00a0: 1 résolue$/);
	assert.match(alerts.text(resolved, { lang: 'en' }), /^1 resolved \(level followed/m);
});
