'use strict';
/**
 * lib/reports/model/charts-data.js — the overview charts of a scan, as data, by the rules of
 * lib/reports/charts.js.
 *
 * Every chart of the previous report stays, with its question, its scope and its aggregation:
 * this module builds the chart payload exactly as the previous report did (production source
 * findings, the image findings projected per CVE, a system's host findings split by family, the
 * module names, the instances) and asks lib/reports/charts.js for its rows. The new report draws
 * them (app/charts.js); the parity test compares them with the previous report's own rows.
 * Both languages are computed, since the reader switches language in the page.
 */
const SEGMENT_KEYS = ['critical', 'high', 'medium', 'low', 'unknown'];

function chartPayload(payload) {
	const { mergeMatches } = require('../cve-report');
	const { projectImageCves } = require('../../artifacts/cve-view');
	const projectInfo = payload.projectInfo || {};
	const artifacts = projectInfo.artifacts || [];
	const systemIds = new Set(artifacts.filter(a => a.metadata?.systemApplications).map(a => a.id));
	const parsedManifests = payload.parsedManifests || [], applications = payload.applications || [], applicationInventory = payload.applicationInventory || [];
	const { resolveModuleNames } = require('../../inventory/module-names');
	const moduleNames = resolveModuleNames(parsedManifests, { srcRoot: projectInfo.src || null });
	let cveMatches = mergeMatches(payload.cveMatches || []), devCveMatches = mergeMatches(payload.devCveMatches || []), embeddedMatches = mergeMatches(payload.embeddedMatches || []);
	// A system's sections give its partition (host findings, projects found in it); their HTML helpers are not needed here.
	const none = () => '';
	const system = systemIds.size ? require('../../artifacts/system-report').buildSystemSections({
		projectInfo, matches: mergeMatches([...cveMatches, ...devCveMatches, ...embeddedMatches]), locale: 'en', systemIds, warnings: payload.warnings || [], applicationRelations: payload.applicationRelations || [],
	}, { esc: String, minorSection: none, renderCveTable: none, renderInstanceFindings: none }) : null;
	const imageArtifacts = system ? system.images : artifacts;
	const isContainer = m => m.dep?.artifactTargetId && !systemIds.has(m.dep.artifactTargetId);
	const rawImageMatches = mergeMatches([...cveMatches, ...devCveMatches, ...embeddedMatches].filter(m => isContainer(m) && !m.cpeFiltered));
	const imageView = matches => [...matches.filter(m => !isContainer(m)), ...projectImageCves(matches.filter(isContainer))];
	cveMatches = imageView(cveMatches); devCveMatches = imageView(devCveMatches); embeddedMatches = imageView(embeddedMatches);
	const prodActive = cveMatches.filter(m => !m.cpeFiltered), devActive = devCveMatches.filter(m => !m.cpeFiltered), embActive = embeddedMatches.filter(m => !m.cpeFiltered);
	const sourceMatches = system ? system.projectMatches.filter(m => !m.dep.isDev) : prodActive.filter(m => !m.dep?.artifactTargetId);
	const imageMatches = mergeMatches([...prodActive, ...devActive, ...embActive].filter(isContainer));
	const hasScannedImages = Boolean(imageArtifacts.length || rawImageMatches.length);
	const resolvedDeps = payload.resolvedDeps;
	const hasSourceProject = system ? system.chartApps.length > 0 || sourceMatches.length > 0 : !!(sourceMatches.length || parsedManifests.length || applications.length || applicationInventory.length
		|| [...(resolvedDeps?.values?.() || [])].some(d => d.provenance !== 'binary' && !d.artifactTargetId && d.manifestPaths?.length) || sourceMatches.some(m => m.dep?.provenance !== 'binary' && m.dep?.manifestPaths?.length));
	return { prodMatches: [...sourceMatches, ...imageMatches], hostMatches: system?.hostFindings, systemTargets: artifacts.filter(a => systemIds.has(a.id)),
		targetLabel: require('../../artifacts/system-report').targetName, artifacts: imageArtifacts, hasImages: system ? system.inspectImages : hasScannedImages, hasSourceProject,
		moduleNames, descriptorCount: moduleNames.size, applications: system?.chartApps || applications, applicationInventory, coverage: payload.coverage || [] };
}

/** One language: the rows the previous report drew, with their slices. */
function rowsFor(input, lang) {
	const { chartRows, MAX_ROW_CHARTS } = require('../charts');
	const { makeT } = require('../i18n');
	const cweNames = { en: safeRequire('../../../data/cwe-names.json'), fr: safeRequire('../../../data/cwe-names-fr.json') };
	const name = id => { const key = String(id || '').toUpperCase(), en = cweNames.en[key], fr = cweNames.fr[key]; const pick = v => typeof v === 'string' ? v : v?.name || ''; return lang === 'fr' && fr ? pick(fr) : pick(en); };
	const { rows } = chartRows(input, { t: makeT(lang), cweName: name });
	return rows.map(row => ({ prefix: row.prefix, heading: row.heading, none: row.none,
		charts: row.charts.filter(c => c && (c.slices || []).some(s => s.value > 0)).slice(0, MAX_ROW_CHARTS).map(c => ({ id: c.id, title: c.title, subtitle: c.subtitle || '', note: c.note || '',
			centerValue: c.centerValue ?? null, slices: c.slices.map(s => ({ key: s.key == null ? null : String(s.key), label: s.label, name: s.name || '', value: s.value, color: s.color || null, more: !!s.more,
				sev: s.segments ? SEGMENT_KEYS.map(k => s.segments[k] || 0) : null })) })) }));
}
function safeRequire(file) { try { const v = { ...require(file) }; delete v._comment; return v; } catch { return {}; } }

/** → { en: rows, fr: rows } or null without a payload. Never throws: a failure leaves the page without these rows, the browser draws its own. */
function chartsData(payload) {
	if (!payload || payload.schema === 'fad-findings/1') return null;
	try {
		const input = chartPayload(payload);
		return { en: rowsFor(input, 'en'), fr: rowsFor(input, 'fr') };
	} catch (error) {
		return { error: String(error && error.message || error) };
	}
}

module.exports = { chartsData, chartPayload };
