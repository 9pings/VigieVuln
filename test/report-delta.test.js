'use strict';
// vigievuln-delta/1: one model of what changed between two audits; the watch alert is its projection.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { buildDelta, deltaFromWatch, alertFromDelta } = require('../lib/reports/delta');
const { deltaPage, deltaSection, STRINGS } = require('../lib/reports/delta/view');
const { buildAlert } = require('../lib/watch/alert');

// The alert as lib/watch/alert.js built it before the delta model: the projection must keep its keys and order.
// One value changed on purpose: summary.alerts counts every event but the resolved ones, as every channel does.
function legacyAlert({ settings, checkedAt, level, complete, incomplete = [], events, report = null, collection = null }) {
	const ORDER = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'], NOTICES = ['resolved', 'check-failing', 'stale-inventory'];
	const active = events.filter(e => !NOTICES.includes(e.type));
	const count = severity => active.filter(e => e.severity === severity).length;
	const maxSeverity = ORDER.find(s => active.some(e => e.severity === s)) || null;
	const body = {
		schema: 'vigievuln-watch-alert/1', generator: `vigievuln ${require('../package.json').version}`,
		entry: { name: settings.name, kind: settings.kind, source: settings.source }, checkedAt, level,
		check: { complete: !!complete, incomplete: [...incomplete] },
		collection: { collectedAt: collection?.collectedAt || null, packagesAt: collection?.packagesAt || null },
		summary: { alerts: events.filter(e => e.type !== 'resolved').length, maxSeverity, critical: count('CRITICAL'), high: count('HIGH'), medium: count('MEDIUM'), low: count('LOW'),
			kev: active.filter(e => e.kev).length, resolved: events.filter(e => e.type === 'resolved').length },
		events: events.map(({ key, ...event }) => ({ entry: settings.name, ...event })), report,
	};
	const id = crypto.createHash('sha256').update(JSON.stringify([settings.kind, settings.name, checkedAt, events.map(e => [e.type, e.key || e.message])])).digest('hex').slice(0, 32);
	return { schema: body.schema, id, ...body, entry: { ...body.entry, tags: settings.tags || [] } };
}

const ev = (type, id, o = {}) => ({ type, key: JSON.stringify(['', id, 'deb', 'pkg']), id, aliases: [], package: 'pkg', version: '1', ecosystem: 'deb', distribution: 'debian 12', target: 'host',
	severity: 'HIGH', score: 7.5, kev: false, malicious: false, fixedIn: null, link: null, ...o });

test('the watch alert is a projection of the delta, byte-identical to the alert it replaces', () => {
	const settings = { name: 'prod-1', kind: 'system', source: '/', tags: ['prod', 'db'], level: 'high' };
	const cases = [
		[ev('new', 'CVE-2026-1', { severity: 'CRITICAL', kev: true })],
		[ev('worse', 'CVE-2026-2', { previous: { id: 'CVE-2026-2', severity: 'MEDIUM', kev: false } }), ev('fix-available', 'CVE-2026-3', { fixedIn: '2' }), ev('resolved', 'CVE-2026-4')],
		[{ type: 'check-failing', message: 'three checks failed in a row' }],
		[{ type: 'stale-inventory', message: 'the inventory is 40 days old' }, ev('new', 'CVE-2026-5', { severity: 'UNKNOWN', malicious: true })],
	];
	for (const events of cases) for (const complete of [true, false]) {
		const args = { settings, checkedAt: '2026-12-21T08:00:00.000Z', level: 'high', complete, incomplete: complete ? [] : ['NVD unreachable'], events, report: '/r/cve-report.html',
			collection: { collectedAt: '2026-12-18T07:14:00.000Z', packagesAt: null } };
		assert.equal(JSON.stringify(buildAlert(args)), JSON.stringify(legacyAlert(args)));
		const delta = deltaFromWatch(args);
		assert.equal(delta.schema, 'vigievuln-delta/1');
		assert.equal(JSON.stringify(alertFromDelta(delta)), JSON.stringify(legacyAlert(args)));
	}
});

// Minimal findings documents.
const finding = (id, coord, version, o = {}) => ({ id, severity: 'HIGH', cvss: 7.5, kev: false, fixVersion: null, aliases: [], references: [],
	dep: { ecosystem: 'npm', coord, version, manifestPaths: ['web/package.json'], isDev: false }, ...o });
const doc = (cve, o = {}) => ({ schema: 'fad-findings/1', generatedAt: '2026-12-21T08:00:00.000Z', tool: { name: 'VigieVuln', version: '1.6.0' }, project: { name: 'shop', src: 'shop' },
	summary: { scanReliable: true }, cve, eol: [], obsolete: [], outdated: [], licenses: [], warnings: [], coverage: [], ...o });

test('two audits: new, worse, fix now available, resolved, unchanged; the alert keeps the level followed', () => {
	const before = doc([finding('CVE-1', 'a', '1.0'), finding('CVE-2', 'b', '1.0', { severity: 'MEDIUM' }), finding('CVE-3', 'c', '1.0', { severity: 'LOW' }), finding('CVE-5', 'e', '1.0')],
		{ generatedAt: '2026-12-01T08:00:00.000Z' });
	const after = doc([finding('CVE-1', 'a', '1.0', { fixVersion: '1.1' }), finding('CVE-2', 'b', '1.0', { severity: 'CRITICAL', kev: true }), finding('CVE-4', 'd', '1.0'),
		// The same advisory on another version of the same package: not new, not resolved.
		finding('CVE-5', 'e', '1.1')]);
	const delta = buildDelta(before, after, { level: 'high' });
	assert.deepEqual(delta.events.map(e => [e.type, e.id]), [['new', 'CVE-4'], ['worse', 'CVE-2'], ['fix-available', 'CVE-1'], ['resolved', 'CVE-3']]);
	assert.deepEqual(delta.summary, { new: 1, worse: 1, fixAvailable: 1, resolved: 1, unchanged: 1, unassessed: 0, kev: 1, maxSeverity: 'CRITICAL' });
	assert.equal(delta.events.find(e => e.type === 'worse').previous.severity, 'MEDIUM');
	assert.equal(delta.events.find(e => e.type === 'new').target, 'web/package.json');
	assert.deepEqual(delta.baseline.severity, [0, 2, 1, 1, 0]); assert.deepEqual(delta.current.severity, [1, 3, 0, 0, 0]);
	const alert = alertFromDelta(delta);
	assert.equal(alert.schema, 'vigievuln-watch-alert/1');
	// LOW is under the level followed: its resolution is in the delta, not in the alert.
	assert.deepEqual(alert.events.map(e => [e.entry, e.type, e.id]), [['shop', 'new', 'CVE-4'], ['shop', 'worse', 'CVE-2'], ['shop', 'fix-available', 'CVE-1']]);
	assert.deepEqual(alert.summary, { alerts: 3, maxSeverity: 'CRITICAL', critical: 1, high: 2, medium: 0, low: 0, kev: 1, resolved: 0 });
});

test('an incomplete current audit announces nothing resolved; an incomplete baseline nothing new', () => {
	const before = doc([finding('CVE-1', 'a', '1.0'), finding('CVE-3', 'c', '1.0')]);
	const failure = { warnings: [{ type: 'source-unavailable', kind: 'failure', message: 'OSV unreachable, no saved data' }] };
	const after = doc([finding('CVE-1', 'a', '1.0'), finding('CVE-4', 'd', '1.0')], { summary: { scanReliable: false }, ...failure });
	const d1 = buildDelta(before, after);
	assert.equal(d1.summary.resolved, 0);
	assert.ok(d1.unassessed.some(e => e.id === 'CVE-3' && e.side === 'baseline'));
	assert.equal(d1.current.complete, false); assert.deepEqual(d1.current.incomplete, ['OSV unreachable, no saved data']);
	assert.equal(alertFromDelta(d1).check.complete, false);
	const d2 = buildDelta({ ...before, summary: { scanReliable: false } }, doc([finding('CVE-1', 'a', '1.0'), finding('CVE-4', 'd', '1.0')]));
	assert.equal(d2.summary.new, 0);
	assert.deepEqual(d2.unassessed.map(e => [e.id, e.side]), [['CVE-4', 'current']]);
	assert.equal(d2.summary.unassessed, 1);
});

test('end of life: became end of life, soon, already; only the first two reach the alert', () => {
	const eol = (product, date, coord) => ({ product, cycle: '5.3', eol: date, latest: '7.1', supportedCycle: '7.1', status: 'eol', dep: { ecosystem: 'maven', coord, version: '5.3.20', manifestPaths: ['pom.xml'] } });
	const old = eol('Spring Framework', '2024-08-31', 'org.springframework:spring-web');
	const before = doc([], { eol: [old] });
	const after = doc([], { generatedAt: '2026-12-21T08:00:00.000Z', eol: [old, eol('Drupal', '2026-06-16', 'drupal/core'), eol('Symfony', '2027-01-31', 'symfony/symfony'), eol('Node.js', '2028-04-30', 'node')] });
	const delta = buildDelta(before, after);
	assert.deepEqual(delta.endOfLife.map(e => [e.type, e.product]), [['eol-unchanged', 'Spring Framework'], ['eol', 'Drupal'], ['eol-soon', 'Symfony']]);
	assert.equal(delta.endOfLife[0].moveTo, '7.1');
	assert.deepEqual(alertFromDelta(delta).endOfLife.map(e => e.product), ['Drupal', 'Symfony']);
	assert.equal(alertFromDelta(buildDelta(before, before)).endOfLife, undefined, 'no end-of-life field when nothing changed');
	assert.deepEqual(buildDelta(before, after, { eolSoonDays: 10 }).endOfLife.map(e => e.product), ['Spring Framework', 'Drupal']);
});

test('the delta page is self-contained: CSP with the hashes of its styles, no script, values escaped', () => {
	const hostile = finding('CVE-9', '<img src=x onerror=alert(1)>', '1', { severity: 'CRITICAL', kev: true });
	const delta = buildDelta(doc([]), doc([hostile, finding('CVE-8', 'b', '2', { severity: 'UNKNOWN' })]));
	for (const lang of ['fr', 'en']) {
		const html = deltaPage(delta, { lang });
		assert.match(html, /<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'sha256-[^']+' 'sha256-[^']+'; img-src data:; font-src data:; base-uri 'none'; form-action 'none'">/);
		const styles = [...html.matchAll(/<style>([\s\S]*?)<\/style>/g)].map(m => "'sha256-" + crypto.createHash('sha256').update(m[1], 'utf8').digest('base64') + "'");
		for (const hash of styles) assert.ok(html.includes(hash));
		assert.doesNotMatch(html, /<script|<[a-z][^>]*\s(?:style|on[a-z]+)=/i);
		assert.ok(html.includes('&lt;img src=x onerror=alert(1)&gt;'));
		assert.ok(html.includes(lang === 'fr' ? 'Nouvelles' : 'New'));
		assert.ok(html.includes(lang === 'fr' ? 'Critique' : 'Critical'));
	}
	assert.match(deltaSection({ lang: 'en' }, delta).toString(), /data-delta="new"/);
	assert.deepEqual(Object.keys(STRINGS.fr).sort(), Object.keys(STRINGS.en).sort(), 'French and English carry the same keys');
});

test('a document that does not say it is complete (another tool) settles nothing; eolUpcoming warns ahead', () => {
	const f = { id: 'CVE-2026-1', severity: 'HIGH', dep: { ecosystem: 'npm', coord: 'a', version: '1.0', isDev: false } };
	const base = { schema: 'fad-findings/1', summary: { scanReliable: true }, cve: [f], eol: [], warnings: [], coverage: [] };
	const thirdParty = { cve: [] };
	const d = buildDelta(base, thirdParty);
	assert.deepEqual(d.events.filter(e => e.type === 'resolved'), []);
	assert.equal(d.unassessed.length, 1);
	const soon = new Date(Date.now() + 20 * 86400000).toISOString().slice(0, 10);
	const up = buildDelta(base, { ...base, generatedAt: new Date().toISOString(), eolUpcoming: [{ product: 'Node.js', cycle: '20', eol: soon, status: 'unsupported', dep: { coord: 'nodejs', manifestPaths: ['.nvmrc'] } }] });
	assert.deepEqual(up.endOfLife.map(e => [e.type, e.since]), [['eol-soon', soon]]);
});
