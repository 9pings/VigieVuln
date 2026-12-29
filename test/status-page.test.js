'use strict';
// The status page of a watching machine (lib/reports/status): one card per entry, title first and
// nine fixed rows in the same order on every card; systems that share tags folded into one group card
// from five, counted in systems; end of life from each entry's last findings; a page that loads nothing.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { statusPage, enrichStatus } = require('../lib/reports/status');
const View = require('../lib/reports/status/view.js');
const STRINGS = require('../lib/reports/status/strings.js');
const { systemDoc } = require('./fixtures/watch-pages/docs.js');

const NOW = Date.parse('2026-12-21T12:00:00Z');
const at = minutes => new Date(NOW - minutes * 60e3).toISOString();
const bySeverity = (c, h, m = 0, l = 0) => ({ CRITICAL: c, HIGH: h, MEDIUM: m, LOW: l, UNKNOWN: 0 });
function entry(name, o = {}) {
	return { name, kind: o.kind || 'system', tags: o.tags || [], source: o.source || name, sourceType: 'image', level: o.level || 'high', collect: 'each-check',
		lastCheck: o.result === null ? null : { at: at(o.minutes ?? 5), mode: 'full', result: o.result || 'ok', reason: o.reason || null, report: o.report || null },
		collection: o.kind === 'project' ? null : { collectedAt: at(o.collectedMinutes ?? 60), ageDays: 0, packagesAt: null, maxAgeDays: 30, tooOld: !!o.tooOld },
		open: o.open === null ? null : { total: 0, bySeverity: o.sev || bySeverity(0, 0), kev: o.kev || 0, fixAvailable: o.fix || 0 },
		notifications: { mail: 0, command: false, webhook: null }, hosted: { enabled: false }, failedChecksInARow: o.failures || 0, pendingNotifications: 0,
		lastAlerts: o.alerts || [], ...(o.eol ? { eol: o.eol } : {}) };
}
const status = entries => ({ schema: 'vigievuln-watch-status/1', generatedAt: at(0), schedule: { project: null, system: null, hooks: null }, entries });
const text = html => html.replace(/<script[\s\S]*?<\/script>/g, ' ').replace(/<style[\s\S]*?<\/style>/g, ' ').replace(/<[^>]+>/g, ' ').replace(/&#39;/g, "'").replace(/&amp;/g, '&').replace(/\s+/g, ' ');

test('the texts of the watch pages exist in French and English with the same keys', () => {
	assert.deepEqual(Object.keys(STRINGS.fr).sort(), Object.keys(STRINGS.en).sort());
	for (const lang of ['fr', 'en']) for (const [k, v] of Object.entries(STRINGS[lang])) {
		const vars = s => [...String(s).matchAll(/\{(\w+)\}/g)].map(m => m[1]).sort().join();
		assert.equal(vars(v), vars(STRINGS.en[k]), `${lang} ${k}: same placeholders`);
	}
});

test('every watch event type has a label on the status page, in French and English (never the raw key)', () => {
	// The event types of the alerts (lib/reports/text/view.js names every one for the other channels).
	const types = Object.keys(require('../lib/reports/text/view').WORDS.en.event);
	assert.ok(types.includes('eol') && types.includes('eol-soon'));
	for (const lang of ['fr', 'en']) for (const type of types)
		assert.equal(typeof STRINGS[lang]['type.' + type], 'string', `${lang}: type.${type} has a label`);
	const s = status([entry('old', { result: 'alerts', alerts: [{ id: 'a1', checkedAt: at(3), subject: 's', alerts: types.length - 1, maxSeverity: 'HIGH', types }] })]);
	for (const lang of ['fr', 'en']) {
		const page = text(View.render(s, { lang, now: NOW, mode: 'live' }).toString());
		assert.doesNotMatch(page, /type\.[a-z-]+/, `${lang}: no raw key`);
		assert.match(page, lang === 'en' ? /end of life, end of life soon/ : /fin de vie, fin de vie proche/);
	}
});

test('cards: most urgent first, title then the same nine rows in a fixed order', () => {
	const s = status([entry('quiet', { result: 'ok' }), entry('broken', { result: 'failed', reason: 'registry unreachable', failures: 3 }),
		entry('alerting', { result: 'alerts', sev: bySeverity(2, 1), kev: 1, fix: 2 }), entry('partial', { result: 'incomplete', reason: 'one source failed' }),
		entry('app', { kind: 'project', result: 'alerts', sev: bySeverity(0, 4) })]);
	const html = View.render(s, { lang: 'en', now: NOW, mode: 'live' }).toString();
	const names = [...html.matchAll(/<article class="card entry[^"]*">\s*<header class="e-title">[\s\S]*?<h2>([^<]+)<\/h2>/g)].map(m => m[1]);
	assert.deepEqual(names, ['broken', 'partial', 'alerting', 'app', 'quiet']);
	for (const card of html.split('<article').slice(1)) {
		const rows = [...card.matchAll(/class="(e-title|e-row[^"]*)"/g)].map(m => m[1]);
		assert.deepEqual(rows, ['e-title', 'e-row e-statebar', 'e-row ', 'e-row ', 'e-row ', 'e-row ', 'e-row ', 'e-row ', 'e-row ', 'e-row e-note'], 'title + 9 rows, one subgrid of 10');
		const labels = [...card.matchAll(/<span class="e-k">([^<]+)/g)].map(m => m[1].trim());
		assert.deepEqual(labels, ['Open', 'Exploited', 'Fixes', 'End of life', 'Checked', 'Inventory', 'Last alert']);
	}
	const alerting = html.split('<article').find(c => c.includes('<h2>alerting</h2>'));
	assert.match(text(alerting), /2 critical/); assert.match(text(alerting), /1 high/);
	assert.match(alerting, /class="pill kev n"/, 'KEV badge');
	assert.match(text(alerting), /0 medium/, 'four fixed slots, zeros included');
	assert.match(text(html.split('<article').find(c => c.includes('<h2>broken</h2>'))), /registry unreachable.*$/);
});

test('systems that share tags fold from five into one card that counts systems, never summed findings', () => {
	const web = [5, 3, 0, 0, 0].map((c, i) => entry(`web-0${i + 1}`, { tags: ['prod', 'web'], result: c ? 'alerts' : 'ok', sev: bySeverity(c, c ? 10 : 2), kev: i === 0 ? 1 : 0, fix: c ? 1 : 0 }));
	const db = [1, 1, 1, 1].map((c, i) => entry(`db-0${i + 1}`, { tags: ['prod', 'db'], result: 'alerts', sev: bySeverity(c, 0) }));
	const list = View.units(status([...web, ...db]).entries, { foldFrom: 5 });
	assert.equal(list.filter(u => u.entries).length, 1, 'five web systems fold, four db systems do not');
	assert.equal(list.find(u => u.entries).key, 'prod/web');
	assert.equal(list.filter(u => u.entry).length, 4);
	const facts = View.groupFacts(web);
	assert.deepEqual(facts.bySystem, [2, 0, 0, 0, 0].map((n, i) => i === 0 ? 2 : i === 1 ? 3 : 0), 'two systems at worst critical, three at worst high');
	const html = View.render(status([...web, ...db]), { lang: 'fr', now: NOW, mode: 'live', fleetLinks: true }).toString();
	const group = html.split('<article').find(c => c.includes('<h2>prod/web</h2>'));
	assert.match(text(group), /2 critiques/); assert.match(text(group), /3 majeures/);
	assert.doesNotMatch(text(group), /\b8 critiques\b/, 'never the sum of the hosts');
	assert.match(group, /href="fleet\.html\?group=prod%2Fweb"/);
});

test('notices: a failed reading keeps the dated state under a banner; from disk, a snapshot', () => {
	const s = status([entry('a')]);
	assert.match(text(View.render(s, { lang: 'en', now: NOW, mode: 'live', failures: 2 }).toString()), /status\.json could not be read \(2 attempts\)\..*written 0 s ago/);
	assert.match(text(View.render(s, { lang: 'fr', now: NOW, mode: 'disk', every: 60 }).toString()), /Page ouverte depuis le disque : instantané/);
	const live = text(View.render(s, { lang: 'en', now: NOW, mode: 'live', failures: 0 }).toString());
	assert.doesNotMatch(live, /could not be read|snapshot/i);
	// A report is a file of the watching machine: a link only from disk.
	const withReport = status([entry('a', { report: '/var/lib/x/cve-report.html' })]);
	assert.match(View.render(withReport, { lang: 'en', now: NOW, mode: 'disk' }).toString(), /href="file:\/\/\/var\/lib\/x\/cve-report\.html"/);
	assert.doesNotMatch(View.render(withReport, { lang: 'en', now: NOW, mode: 'live' }).toString(), /href="file:/);
});

test('end of life: each entry carries what its last findings say; the card shows it with its badge', () => {
	const docs = { old: systemDoc({ eol: { date: '2026-08-31', moveTo: '13' } }), soon: systemDoc({ eol: { date: '2027-06-30' } }) };
	const s = enrichStatus(status([entry('old'), entry('soon'), entry('none')]), { findingsOf: e => docs[e.name] || null, now: NOW });
	assert.deepEqual(s.entries[0].eol, [{ product: 'Debian GNU/Linux 11 (bullseye)', cycle: '11', date: '2026-08-31', state: 'eol' }]);
	assert.equal(s.entries[1].eol[0].state, 'soon');
	assert.equal(s.entries[2].eol, undefined, 'no findings: nothing invented');
	const html = View.render(s, { lang: 'en', now: NOW, mode: 'live' }).toString();
	const old = html.split('<article').find(c => c.includes('<h2>old</h2>'));
	assert.match(old, /class="pill eol "/); assert.match(text(old), /End of life Debian GNU\/Linux 11 \(bullseye\) · 2026-08-31/);
	assert.match(html.split('<article').find(c => c.includes('<h2>soon</h2>')), /class="pill eol soon"/);
});

test('the page: self-contained, hashed policy, nothing loadable, values escaped, both languages', () => {
	const hostile = entry('<img src=x onerror=alert(1)>', { result: 'failed', reason: '</script><script>alert(2)</script>' });
	for (const lang of ['fr', 'en']) {
		const { html, csp } = statusPage(status([hostile, entry('b')]), { lang, title: 'veille-01', now: NOW });
		assert.match(csp, /^default-src 'none'; connect-src 'self'; script-src 'sha256-[^']+'; style-src 'sha256-[^']+' 'sha256-[^']+'; img-src data:; font-src data:; base-uri 'none'; form-action 'none'$/);
		assert.ok(html.includes(`content="${csp}"`));
		const scripts = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)].map(m => m[1]);
		assert.equal(scripts.length, 1);
		assert.ok(csp.includes("'sha256-" + crypto.createHash('sha256').update(scripts[0]).digest('base64') + "'"), 'script hash');
		for (const [, style] of html.matchAll(/<style>([\s\S]*?)<\/style>/g)) assert.ok(csp.includes("'sha256-" + crypto.createHash('sha256').update(style).digest('base64') + "'"), 'style hash');
		assert.doesNotMatch(html, /<img src=x|<script>alert/);
		assert.doesNotMatch(html.replace(/<script[\s\S]*?<\/script>/g, ''), /\ssrc="(?!data:)|url\(\s*['"]?(?!data:|#)|@import/);
		assert.doesNotMatch(html, /\sstyle="/, 'no style attribute: the policy forbids them');
		assert.match(html, /id="vv-snapshot"/);
		assert.match(html, new RegExp(`<html lang="${lang}">`));
	}
	assert.match(text(statusPage(status([]), { lang: 'en', now: NOW }).html), /Nothing is watched/);
	assert.throws(() => statusPage({ schema: 'x' }), /vigievuln-watch-status\/1/);
});

test('a card counts what its rows are: the subgrid of the stylesheet has as many rows as a card, single or group', () => {
	const css = require('node:fs').readFileSync(require('node:path').join(__dirname, '../lib/reports/status/status.css'), 'utf8');
	const span = Number(/\.entry \{[^}]*grid-row: span (\d+)/.exec(css)[1]);
	const checked = entry('app', { kind: 'project' });
	checked.lastCheck.verification = { state: 'complete', statement: 'Complete', statements: { fr: 'Complet', en: 'Complete' } };
	const fleet = [1, 2, 3, 4, 5].map(i => entry('web' + i, { tags: ['prod'] }));
	for (const card of View.render(status([entry('host'), checked, ...fleet]), { lang: 'en', now: NOW, mode: 'live' }).toString().split('<article').slice(1))
		assert.equal([...card.matchAll(/class="(e-title|e-row[^"]*)"/g)].length, span);
});

test('the page speaks its language, says resolved findings apart from alerts, and is not green when findings are open', () => {
	const e = entry('app', { kind: 'project', result: 'ok', sev: bySeverity(0, 3), alerts: [{ id: 'a', checkedAt: at(3), subject: 's', alerts: 0, resolved: 2, maxSeverity: null, types: ['resolved'] }] });
	e.lastCheck.verification = { state: 'complete', statement: 'Complete as of 2026-12-21', statements: { fr: 'Complet au 2026-12-21', en: 'Complete as of 2026-12-21' } };
	const html = lang => View.render(status([e]), { lang, now: NOW, mode: 'live' }).toString();
	const fr = text(html('fr'));
	assert.match(fr, /Complet au 2026-12-21/); assert.doesNotMatch(fr, /Complete as of/);
	assert.match(fr, /2 résolues/); assert.doesNotMatch(fr, /0 alerte/);
	assert.match(fr, /Rien de nouveau/); assert.doesNotMatch(fr, /À jour/); assert.doesNotMatch(html('fr'), /r-ok/);
	assert.match(text(html('en')), /2 resolved/);
	assert.match(text(View.render(status([entry('clean', { result: 'ok' })]), { lang: 'fr', now: NOW, mode: 'live' }).toString()), /À jour/);
});
