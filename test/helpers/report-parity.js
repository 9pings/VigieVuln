'use strict';
/**
 * Information parity between the previous HTML report and the new one (report design study,
 * PARITY.md part 2).
 *
 *   findings document + payload extras ──► facts: every text value, by its key path (family)
 *   previous report (generateHtmlReport) ──► text and attributes ──► shown?
 *   new report: every view rendered in Node (home, targets and their tabs, charts, plan with every
 *   action opened, findings list, the side panel of EVERY occurrence, maintenance, changes, what was
 *   assessed, every annex, appendix, print) ──► text and attributes ──► reachable?
 *
 * A gap is a value the previous report shows that no view of the new one shows. The new report's
 * embedded data do not count: a fact must be on a screen. Long texts are compared by their first
 * 70 characters, whitespace squashed. The families are derived from the key paths of the document
 * (cve[].dep.manifestPaths[], artifacts[].components[].name…), so nothing has to be listed by hand.
 */
const { buildFindings } = require('../../lib/reports/json-export');
const { payloadExtras, allMatches } = require('../../lib/reports/model/extras');
const { renderHtml } = require('../../lib/reports/html');
const R = require('../../lib/reports/html/app/render.js');

const ENTITIES = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ', '#39': "'", '#x27': "'" };
const decode = s => s.replace(/&(#x[0-9a-f]+|#\d+|[a-z]+|#39);/gi, (m, e) => ENTITIES[e.toLowerCase()] ?? (e[0] === '#' ? String.fromCodePoint(e[1] === 'x' || e[1] === 'X' ? parseInt(e.slice(2), 16) : Number(e.slice(1))) : m));
const squash = s => String(s).replace(/\s+/g, ' ').trim();

/** Visible text and the attributes a reader meets (titles, links, labels) of an HTML string. */
function textOf(html) {
	const body = String(html).replace(/<script[\s\S]*?<\/script>/gi, ' ').replace(/<style[\s\S]*?<\/style>/gi, ' ');
	// In-page anchors (href="#…") are navigation, not facts.
	const attributes = [...body.matchAll(/\s(?:title|href|datetime|aria-label|alt|placeholder|value|data-tip)="([^"]*)"/gi)].map(m => m[1]).filter(v => !v.startsWith('#')).join(' \u0001 ');
	return squash(decode(body.replace(/<[^>]+>/g, ' \u0001 ') + ' \u0001 ' + attributes));
}

/** Every view of the new report, rendered in Node with the details decoded. */
function renderAllViews(result) {
	const { core, details, context: c } = result;
	c.details = details;
	const out = [result.html];
	const page = hash => { try { out.push(String(R.page(c, R.parseRoute(hash)))); } catch (error) { throw new Error(`view ${hash}: ${error.stack}`); } };
	for (const hash of ['#/', '#/targets', '#/charts', '#/plan?all=1', '#/findings', '#/maintenance', '#/changes', '#/assessed', '#/annex', '#/appendix', '#/print']) page(hash);
	for (const s of c.annex.SECTIONS) page('#/annex/' + s + (s === 'unmanaged' ? '?all=1' : ''));
	for (const t of core.targets) for (const tab of ['actions', 'findings', 'charts', 'javascript', 'archives', 'binaries', 'certificates', 'maintenance', 'assessed']) page(`#/t/${t.id}/${tab}`);
	for (const a of core.actions) out.push(String(R.actionBody(c, a)));
	for (let i = 0; i < core.F.n; i++) { out.push(String(R.findingRow(c, i, i, true))); out.push(String(R.drawer(c, i))); }
	return out.map(textOf).join(' \u0001 ');
}

const LONG = 70;
/** Facts of a document: every string leaf, by normalised key path. */
function facts(doc, extras) {
	const out = new Map();
	const add = (family, value) => {
		if (typeof value !== 'string') return;
		let v = squash(value);
		if (v.length < 3 || /^(true|false|null|none|unknown|n\/a)$/i.test(v)) return;
		if (v.length > LONG) v = v.slice(0, LONG);
		if (!out.has(family)) out.set(family, new Set());
		out.get(family).add(v);
	};
	const walk = (value, pathKey) => {
		if (value == null) return;
		if (typeof value === 'string') return add(pathKey, value);
		if (Array.isArray(value)) { for (const v of value) walk(v, pathKey + '[]'); return; }
		if (typeof value === 'object') for (const [k, v] of Object.entries(value)) {
			// Keys that are identifiers (CERT-FR references, version maps) are values too.
			const mapLike = pathKey.endsWith('certfrAdvisories') || pathKey.endsWith('versionPaths') || /^[A-Z0-9-]{6,}$/.test(k) || /^\d/.test(k);
			if (mapLike) { add(pathKey + '.<key>', k); walk(v, pathKey + '.*'); } else walk(v, pathKey ? pathKey + '.' + k : k);
		}
	};
	walk(doc, '');
	// The chart rows are checked chart by chart (checkCharts), not as text.
	if (extras) { const { charts, ...rest } = extras; walk(rest, 'extras'); }
	return out;
}

/**
 * → { families: { family: { total, shown, reachable, gaps: [values] } }, gaps: [{ family, value }], newText, oldText }
 * `allow`: [{ family, reason }] — the reviewed exceptions (test/report-parity-allowlist.json).
 */
function checkParity(payload, { lang = payload.locale || 'en', allow = [] } = {}) {
	const { generateHtmlReport } = require('../../lib/reports/cve-report');
	const { captureCharts } = require('../../lib/reports/charts');
	let oldHtml;
	const oldCharts = captureCharts(() => { oldHtml = generateHtmlReport({ ...payload, locale: lang }); });
	const oldText = textOf(oldHtml);
	const merged = { ...payload, cveMatches: allMatches(payload) };
	const doc = buildFindings(merged);
	const extras = payloadExtras(payload, doc);
	const result = renderHtml([doc], { lang, extras: [extras] });
	const newText = renderAllViews(result);
	const allowed = new Set(allow.map(a => a.family));
	const families = {}, gaps = [];
	for (const [family, values] of facts(doc, extras)) {
		const row = families[family] = { total: 0, shown: 0, reachable: 0, gaps: [] };
		for (const v of values) {
			row.total++;
			const shown = oldText.includes(v), reachable = newText.includes(v);
			if (shown) row.shown++;
			if (reachable) row.reachable++;
			if (shown && !reachable) { row.gaps.push(v); if (!allowed.has(family)) gaps.push({ family, value: v }); }
		}
	}
	const charts = checkCharts(oldCharts, result, lang);
	return { families, gaps, charts, oldText, newText, oldCharts, result, doc, extras };
}

/**
 * Every chart of the previous report is in the new one: same row, same chart, same slices (label, name,
 * value, split by severity), and each slice is on the charts page (legend or data table).
 * → [{ chart, problem }]
 */
function checkCharts(oldRows, result, lang) {
	const problems = [];
	const newRows = result.core.charts?.[lang] || [];
	const c = result.context; c.details = result.details;
	const page = textOf(String(R.page(c, R.parseRoute('#/charts'))) + ['source', 'system'].map(l => c.charts.section(c, 'lane:' + l)).join(''));
	const SEG = ['critical', 'high', 'medium', 'low', 'unknown'];
	for (const row of oldRows) for (const old of row.charts) {
		// Drawn from the model: the original shows a relationship that is not established as direct.
		if (old.id === 'scope') continue;
		const id = row.prefix + old.id, mine = newRows.find(r => r.prefix === row.prefix)?.charts.find(x => x.id === old.id);
		if (!mine) { problems.push({ chart: id, problem: 'missing' }); continue; }
		const a = old.slices.filter(s => s.value > 0).map(s => [s.label, s.name || '', s.value, s.segments ? SEG.map(k => s.segments[k] || 0) : null]);
		const b = mine.slices.filter(s => s.value > 0).map(s => [s.label, s.name || '', s.value, s.sev]);
		if (JSON.stringify(a) !== JSON.stringify(b)) problems.push({ chart: id, problem: 'different slices', old: a, new: b });
		if (!page.includes(squash(old.title))) problems.push({ chart: id, problem: 'title not shown: ' + old.title });
		for (const s of old.slices) if (s.value > 0 && !page.includes(squash(String(s.label)).slice(0, 40))) problems.push({ chart: id, problem: 'slice not shown: ' + s.label });
	}
	return problems;
}

module.exports = { checkParity, checkCharts, facts, textOf, renderAllViews };
