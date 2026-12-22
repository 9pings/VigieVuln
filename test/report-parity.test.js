'use strict';
// Information parity between the previous HTML report and the new one (report design study, PARITY.md):
// on a corpus of every type of scan, in both languages, every value the previous report shows is on a
// screen of the new one, every chart of the previous report is there with the same slices, the counters
// equal the document's, the two families are never summed and a limit is never shown as a failure.
// Intentional removals would be listed in test/report-parity-allowlist.json, reviewed by the maintainer;
// the list is empty, and an entry nothing uses fails the test.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { buildCorpus } = require('./helpers/report-corpus');
const { checkParity } = require('./helpers/report-parity');
const ALLOW = require('./report-parity-allowlist.json');

let corpus;
const entries = async t => {
	if (!corpus) corpus = await buildCorpus();
	t.after(() => {});
	return corpus.entries;
};
process.on('exit', () => corpus && corpus.cleanup());

test('the allow-list of intentional removals is reviewed: each entry names a family, a reason, a date and where the information stays', () => {
	for (const a of ALLOW) for (const k of ['family', 'reason', 'date', 'stays']) assert.ok(a[k], JSON.stringify(a) + ' lacks ' + k);
});

test('parity: every fact the previous report shows is reachable on a screen of the new one, in both languages', async t => {
	const used = new Set(), summary = [];
	for (const e of await entries(t)) for (const lang of ['en', 'fr']) {
		const r = checkParity(e.payload, { lang, allow: ALLOW });
		for (const [family, f] of Object.entries(r.families)) if (f.gaps.length && ALLOW.some(a => a.family === family)) used.add(family);
		assert.deepEqual(r.gaps.slice(0, 10), [], `${e.name} (${lang}): ${r.gaps.length} fact(s) shown by the previous report and not by the new one`);
		assert.deepEqual(r.charts.slice(0, 5), [], `${e.name} (${lang}): charts of the previous report missing or different`);
		const shown = Object.values(r.families).reduce((n, f) => n + f.shown, 0);
		assert.ok(shown > 0, `${e.name}: the previous report shows facts`);
		summary.push({ entry: e.name, lang, families: Object.keys(r.families).length, shown, charts: r.oldCharts.reduce((n, x) => n + x.charts.length, 0) });
	}
	for (const a of ALLOW) assert.ok(used.has(a.family), `allow-list entry no longer used: ${a.family}`);
	// Every type of scan of the corpus took part, with charts.
	assert.ok(summary.length >= 26);
	assert.ok(summary.every(s => s.charts > 0));
});

test('counters: the families count the document’s findings once each, never summed with each other; limits are not failures', async t => {
	const { buildFindings } = require('../lib/reports/json-export');
	const { allMatches } = require('../lib/reports/model/extras');
	const { buildReportModel } = require('../lib/reports/model');
	for (const e of await entries(t)) {
		const doc = buildFindings({ ...e.payload, cveMatches: allMatches(e.payload) });
		const { core } = buildReportModel([doc]);
		const L = core.lanes;
		assert.equal(L.source.findings + L.source.dev + L.system.findings + L.system.dev, doc.findingSummary.total, e.name + ': total');
		const sev = [0, 1, 2, 3, 4].map(i => L.source.sev[i] + L.system.sev[i]);
		const expected = ['critical', 'high', 'medium', 'low'].map(k => doc.findingSummary.bySeverity[k]);
		// Development findings are counted apart from the families' production totals.
		const dev = doc.cve.filter(f => f.dep?.isDev && !f.suppressed && !f.cpeFiltered);
		const devBy = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map(s => dev.filter(f => String(f.severity).toUpperCase() === s).length);
		assert.deepEqual(sev.slice(0, 4), expected.map((n, i) => n - devBy[i]), e.name + ': per severity');
		// A target belongs to one family only; the home never shows a total of both.
		for (const tg of core.targets) assert.ok(tg.lane === 'source' || tg.lane === 'system');
		for (const scan of core.scans) {
			for (const f of scan.failures) assert.notEqual(f.kind, 'limit');
			assert.equal(scan.complete, doc.summary.scanReliable !== false, e.name + ': complete');
		}
	}
});

test('every annex section and every family of chart rows is exercised by the corpus', async t => {
	const { buildFindings } = require('../lib/reports/json-export');
	const { payloadExtras, allMatches } = require('../lib/reports/model/extras');
	const { buildReportModel } = require('../lib/reports/model');
	const seen = new Set(), rows = new Set();
	for (const e of await entries(t)) {
		const doc = buildFindings({ ...e.payload, cveMatches: allMatches(e.payload) });
		const extras = payloadExtras(e.payload, doc);
		const { core } = buildReportModel([doc], { extras: [extras] });
		for (const [k, n] of Object.entries(core.annex)) if (n) seen.add(k);
		for (const r of core.charts?.en || []) if (r.charts.length) rows.add(r.prefix || 'project');
	}
	for (const s of ['descriptors', 'excluded', 'licenses', 'unmanaged', 'applications', 'systems', 'eol', 'changes']) assert.ok(seen.has(s), 'annex not exercised: ' + s);
	for (const r of ['project', 'site-', 'image-', 'host-', 'windows-', 'android-']) assert.ok(rows.has(r), 'chart row not exercised: ' + r);
});

test('decision fields of the document are on screen: system state and gestures, source packages, distribution context, kernel role, development findings', async t => {
	const { buildFindings } = require('../lib/reports/json-export');
	const { payloadExtras, allMatches } = require('../lib/reports/model/extras');
	const { renderHtml } = require('../lib/reports/html');
	const R = require('../lib/reports/html/app/render.js');
	const { textOf } = require('./helpers/report-parity');
	let systems = 0, contexts = 0, dev = 0;
	for (const e of await entries(t)) for (const lang of ['en', 'fr']) {
		const doc = buildFindings({ ...e.payload, cveMatches: allMatches(e.payload) });
		const result = renderHtml([doc], { lang, extras: [payloadExtras(e.payload, doc)] });
		const c = result.context; c.details = result.details;
		for (const s of doc.summary.systems || []) {
			const target = result.core.targets.find(x => x.artifact === s.artifactTargetId);
			assert.ok(target && target.decision && !target.decision.derived, `${e.name}: the decision view of ${s.artifactTargetId} is the document's`);
			const page = textOf(String(R.page(c, R.parseRoute('#/t/' + target.id)))).replace(/ ?\u0001 ?/g, ' ').replace(/\s+/g, ' ');
			assert.ok(page.includes(c.t('g.state.' + s.state).replace(/\s+/g, ' ')), `${e.name}: state ${s.state}`);
			for (const [g, v] of Object.entries(s.gestures || {})) if (v.vulnerabilities) assert.ok(page.includes(`${c.t('g.' + g)}${c.colon}${c.n(v.vulnerabilities)}`.replace(/\s+/g, ' ')), `${e.name}: gesture ${g}`);
			systems++;
		}
		doc.cve.forEach((f, k) => {
			const i = result.core.F.fi.indexOf(k);
			if (i < 0) return;
			const panel = textOf(String(R.drawer(c, i)));
			if (f.sourcePackage) assert.ok(panel.includes(f.sourcePackage), `${e.name}: source package of ${f.id}`);
			const label = require('../lib/findings/distribution-context').contextLabel(f.distributionContext);
			if (label) { assert.ok(panel.includes(label), `${e.name}: distribution context of ${f.id}`); contexts++; }
			if (f.kernel?.role) assert.ok(panel.includes(c.t('d.kernel.role.' + f.kernel.role)), `${e.name}: kernel role of ${f.id}`);
			if (f.dep?.isDev && !f.suppressed && !f.cpeFiltered) { assert.ok(textOf(String(R.findingRow(c, i, 0, true))).includes(c.t('f.dev')), `${e.name}: development finding ${f.id}`); dev++; }
		});
	}
	assert.ok(systems > 0, 'the corpus has systems with a decision view');
	assert.ok(dev > 0, 'the corpus has development findings');
	t.diagnostic(`systems ${systems}, distribution contexts ${contexts}, development findings ${dev}`);
});

test('report render: the overview charts from findings.json alone are the scan\'s, by its rules; a limit is said under its chart', async t => {
	const { buildFindings } = require('../lib/reports/json-export');
	const { allMatches } = require('../lib/reports/model/extras');
	const { chartsData } = require('../lib/reports/model/charts-data');
	const { buildReportModel } = require('../lib/reports/model');
	const flat = rows => rows.flatMap(r => r.charts.map(c => [r.prefix + c.id, c.title, c.subtitle, c.centerValue ?? null, c.slices.map(s => [s.label, s.name, s.value, s.sev, s.color])]));
	let compared = 0;
	for (const e of await entries(t)) {
		const scan = chartsData(e.payload), doc = buildFindings({ ...e.payload, cveMatches: allMatches(e.payload) });
		const { core } = buildReportModel([doc]);
		assert.equal(core.charts.from, 'findings', e.name);
		for (const lang of ['en', 'fr']) {
			const own = flat(scan[lang]), fromDoc = flat(core.charts[lang]);
			assert.deepEqual(core.charts[lang].map(r => r.prefix + r.heading), scan[lang].map(r => r.prefix + r.heading), `${e.name} ${lang}: the same rows`);
			// The one chart findings.json cannot always rebuild: the direct dependency that brings an indirect CVE.
			const differ = fromDoc.filter(x => !own.some(y => JSON.stringify(y) === JSON.stringify(x))).map(x => x[0]);
			assert.ok(differ.every(id => id === 'subdeps'), `${e.name} ${lang}: ${differ.join(', ')} differ from the scan`);
			const subdeps = core.charts[lang].find(r => r.prefix === '')?.charts.find(c => c.id === 'subdeps');
			if (differ.includes('subdeps')) assert.match(subdeps.note, lang === 'fr' ? /findings\.json ne nomme pas la dépendance directe/ : /findings\.json does not name the direct dependency/);
			compared += own.length;
		}
	}
	assert.ok(compared > 50, `charts compared: ${compared}`);
});
