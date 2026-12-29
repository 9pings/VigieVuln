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

/** The scan's lists: production, development, embedded; a suppressed finding is in none, whatever list the payload has it in. */
function splitMatches(all) {
	const kept = all.filter(m => !m.suppressed), embedded = m => !m.dep?.artifactTargetId && m.dep?.provenance === 'embedded';
	return { cveMatches: kept.filter(m => !m.dep?.isDev && !embedded(m)), devCveMatches: kept.filter(m => m.dep?.isDev && !embedded(m)), embeddedMatches: kept.filter(embedded) };
}

function chartPayload(payload) {
	const { mergeMatches } = require('../cve-report');
	const { projectImageCves } = require('../../artifacts/cve-view');
	const projectInfo = payload.projectInfo || {};
	const artifacts = projectInfo.artifacts || [];
	const systemIds = new Set(artifacts.filter(a => a.metadata?.systemApplications).map(a => a.id));
	const parsedManifests = payload.parsedManifests || [], applications = payload.applications || [], applicationInventory = payload.applicationInventory || [];
	const { resolveModuleNames } = require('../../inventory/module-names');
	const moduleNames = resolveModuleNames(parsedManifests, { srcRoot: projectInfo.src || null });
	const lists = splitMatches(require('./extras').allMatches(payload));
	let cveMatches = mergeMatches(lists.cveMatches), devCveMatches = mergeMatches(lists.devCveMatches), embeddedMatches = mergeMatches(lists.embeddedMatches);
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
	const cweNames = { en: withoutComment(() => require('../../../data/cwe-names.json')), fr: withoutComment(() => require('../../../data/cwe-names-fr.json')) };
	const name = id => { const key = String(id || '').toUpperCase(), en = cweNames.en[key], fr = cweNames.fr[key]; const pick = v => typeof v === 'string' ? v : v?.name || ''; return lang === 'fr' && fr ? require('../html/app/typography').fr(pick(fr)) : pick(en); };
	const { rows } = chartRows(input, { t: makeT(lang), cweName: name });
	return rows.map(row => ({ prefix: row.prefix, heading: row.heading, none: row.none,
		charts: row.charts.filter(c => c && (c.slices || []).some(s => s.value > 0)).slice(0, MAX_ROW_CHARTS).map(c => ({ id: c.id, title: c.title, subtitle: c.subtitle || '', note: c.note || '',
			centerValue: c.centerValue ?? null, slices: c.slices.map(s => ({ key: s.key == null ? null : String(s.key), label: s.label, name: s.name || '', value: s.value, color: s.color || null, more: !!s.more,
				sev: s.segments ? SEGMENT_KEYS.map(k => s.segments[k] || 0) : null })) })) }));
}
// load() is a literal require(): bun build --compile bundles only the files a require names.
function withoutComment(load) { try { const v = { ...load() }; delete v._comment; return v; } catch { return {}; } }

/** → { en: rows, fr: rows } or null without a payload. Never throws: a failure leaves the page without these rows, the browser draws its own. */
function chartsData(payload) {
	if (!payload) return null;
	if (payload.schema === 'fad-findings/1') return chartsFromFindings([payload]);
	try {
		const input = chartPayload(payload);
		return { en: rowsFor(input, 'en'), fr: rowsFor(input, 'fr') };
	} catch (error) {
		return { error: String(error && error.message || error) };
	}
}

// ---------------------------------------------------------------- from findings.json alone (report render)

// A finding of fad-findings/1 → the match the scan's charts read. findings.json lists each finding once:
// its key (index) keeps two findings of one package apart (two components of an SBOM, two copies in an image). The finding keeps the fields of the advisory
// the charts use (severity, CWE, fixed version, the distribution's status, KEV, EPSS, the score), its place
// (application, owners) and its dependency record.
function matchFromFinding(f, index = 0) {
	const { dep = {}, ...advisory } = f;
	const cve = { ...advisory, score: f.cvss ?? null, epssScore: f.epss ?? null, euvd: f.euvd ? { id: f.euvd, exploitedSince: f.euvdExploitedSince || null } : null };
	if (!f.priority) delete cve.priority;
	// The direct dependency that brings a transitive one: its recorded paths, else the application's.
	const root = (Array.isArray(dep.via) && dep.via[0]) || dep.viaPaths?.[0]?.[0] || (f.dependencyPaths || []).map(p => Array.isArray(p) ? p[0] : null).find(x => x && x !== dep.coord) || null;
	// The package's name (and architecture) identify one installed package when its advisories are projected per CVE.
	return { dep: { ...dep, name: dep.name ?? dep.coord, architecture: dep.architecture ?? dep.packageMetadata?.architecture, coordKey: dep.coordKey || `${dep.coord || ''}#${index}`, via: root ? [root] : [] }, cve, findingId: f.findingId || null, applicationIds: f.applicationIds || [], applicationExposures: f.applicationExposures || [],
		ownerComponentIds: f.ownerComponentIds || [], applicationRelation: f.applicationRelation || null, dependencyPaths: f.dependencyPaths || [],
		cpeFiltered: !!f.cpeFiltered, suppressed: !!f.suppressed };
}

// What findings.json does not carry, said under the chart it changes (both languages).
const LIMITS = {
	en: { roots: 'findings.json does not name the direct dependency of {n} indirect CVE(s): they are not attributed.',
		modules: 'Computed from findings.json: modules are named by their descriptor file, and only those with a finding are counted.' },
	fr: { roots: 'findings.json ne nomme pas la dépendance directe de {n} CVE indirecte(s) : elles ne sont pas attribuées.',
		modules: 'Calculé depuis findings.json : les modules sont nommés par leur fichier descripteur, et seuls ceux qui ont une vulnérabilité sont comptés.' },
};

/**
 * The overview rows of one or several findings documents, by the rules of lib/reports/charts.js, as a scan
 * computes them (chartPayload), from what the documents carry. What they do not carry is said in the note of
 * the chart it concerns: the module names and the number of descriptors of a project (the modules chart is
 * drawn from the descriptors that have a finding, named by their file), and the direct dependency of an
 * indirect finding when no dependency path names it. Several documents: their findings together, each
 * descriptor named after its document. → { en, fr, from: 'findings' } or { error }.
 */
function chartsFromFindings(docs, { labels = [] } = {}) {
	try {
		const { mergeMatches } = require('../cve-report');
		const { projectImageCves } = require('../../artifacts/cve-view');
		const all = [], artifacts = [], applications = [], applicationInventory = [], coverage = [], warnings = [], applicationRelations = [];
		docs.forEach((doc, i) => {
			const prefix = docs.length > 1 ? (labels[i] || doc.project?.name || `scan ${i + 1}`) + ' · ' : '';
			for (const f of doc.cve || []) {
				const m = matchFromFinding(f, all.length);
				if (prefix && !m.dep.artifactTargetId) m.dep.manifestPaths = (m.dep.manifestPaths || []).map(p => prefix + p);
				all.push(m);
			}
			artifacts.push(...(doc.artifacts || [])); applications.push(...(doc.applications || [])); applicationInventory.push(...(doc.applicationInventory || []));
			coverage.push(...(doc.coverage || [])); warnings.push(...(doc.warnings || [])); applicationRelations.push(...(doc.applicationRelations || []));
		});
		const lists = splitMatches(all);
		let cveMatches = mergeMatches(lists.cveMatches), devCveMatches = mergeMatches(lists.devCveMatches), embeddedMatches = mergeMatches(lists.embeddedMatches);
		const systemIds = new Set(artifacts.filter(a => a.metadata?.systemApplications).map(a => a.id));
		const none = () => '';
		const projectInfo = { artifacts };
		const system = systemIds.size ? require('../../artifacts/system-report').buildSystemSections({
			projectInfo, matches: mergeMatches([...cveMatches, ...devCveMatches, ...embeddedMatches]), locale: 'en', systemIds, warnings, applicationRelations,
		}, { esc: String, minorSection: none, renderCveTable: none, renderInstanceFindings: none }) : null;
		const imageArtifacts = system ? system.images : artifacts;
		const isContainer = m => m.dep?.artifactTargetId && !systemIds.has(m.dep.artifactTargetId);
		const rawImageMatches = mergeMatches([...cveMatches, ...devCveMatches, ...embeddedMatches].filter(m => isContainer(m) && !m.cpeFiltered));
		const imageView = matches => [...matches.filter(m => !isContainer(m)), ...projectImageCves(matches.filter(isContainer))];
		cveMatches = imageView(cveMatches); devCveMatches = imageView(devCveMatches); embeddedMatches = imageView(embeddedMatches);
		const prodActive = cveMatches.filter(m => !m.cpeFiltered), devActive = devCveMatches.filter(m => !m.cpeFiltered), embActive = embeddedMatches.filter(m => !m.cpeFiltered);
		const sourceMatches = system ? system.projectMatches.filter(m => !m.dep.isDev) : prodActive.filter(m => !m.dep?.artifactTargetId);
		const imageMatches = mergeMatches([...prodActive, ...devActive, ...embActive].filter(isContainer));
		// A project scan: the descriptors are those its findings name (findings.json does not list the others).
		const descriptors = new Set(sourceMatches.filter(m => m.dep?.provenance !== 'binary').flatMap(m => m.dep?.manifestPaths || []).filter(Boolean));
		const sourceDocs = docs.filter(d => !(d.artifacts || []).length);
		const hasSourceProject = system ? system.chartApps.length > 0 || sourceMatches.length > 0
			: !!(sourceMatches.length || applications.length || applicationInventory.length || sourceDocs.some(d => (d.summary?.dependencies || 0) > 0 || (d.remediation?.owners || []).some(o => o.kind === 'project')));
		const input = { prodMatches: [...sourceMatches, ...imageMatches], hostMatches: system?.hostFindings, systemTargets: artifacts.filter(a => systemIds.has(a.id)),
			targetLabel: require('../../artifacts/system-report').targetName, artifacts: imageArtifacts, hasImages: system ? system.inspectImages : Boolean(imageArtifacts.length || rawImageMatches.length), hasSourceProject,
			moduleNames: new Map(), descriptorCount: descriptors.size, applications: system?.chartApps || applications, applicationInventory, coverage };
		const unrooted = require('../charts').unattributedSubdeps(sourceMatches.filter(m => !(m.applicationIds || []).length));
		const out = { from: 'findings' };
		for (const lang of ['en', 'fr']) out[lang] = rowsFor(input, lang).map(row => ({ ...row, charts: row.charts.map(c => {
			const limit = row.prefix === '' && c.id === 'subdeps' && unrooted ? LIMITS[lang].roots.replace('{n}', unrooted) : row.prefix === '' && c.id === 'components' ? LIMITS[lang].modules : '';
			return limit ? { ...c, note: [c.note, limit].filter(Boolean).join(' ') } : c;
		}) }));
		return out;
	} catch (error) {
		return { error: String(error && error.message || error) };
	}
}

module.exports = { chartsData, chartPayload, chartsFromFindings, matchFromFinding };
