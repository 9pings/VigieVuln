'use strict';
/**
 * lib/reports/model/extras.js — what a scan payload knows that its findings document does not.
 *
 * The findings document (fad-findings/1) is the exchange format; the report is rendered from it.
 * A few facts the report shows are not part of it: the scan's CVE data date, the names of the
 * project's own modules, the descriptors that were parsed (including those that contributed no
 * dependency), the declaration lines of an end-of-life framework (read in the manifests), and
 * per finding the evidence the export slims (reference tags, CPE configurations, KEV dates and
 * ransomware flag, CVSS version, distribution advisories, every dependency chain…).
 *
 * `payloadExtras(payload, doc)` returns them, aligned with `doc.cve` and `doc.eol`; the model
 * keeps them beside the document. Everything here is plain JSON, with locations relative to the
 * scanned root as in the document.
 */
const path = require('node:path');
const { uniqueFindings } = require('../../findings/summary');

// A guard against a runaway structure, far beyond any evidence a source publishes; lists are never cut.
const MAX_DEPTH = 40;
/** A JSON copy without functions, cycles or huge nesting; Maps and Sets become arrays and objects. */
function plain(value, depth = 0, seen = new WeakSet()) {
	if (value == null || typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean') return value;
	if (typeof value !== 'object' || depth > MAX_DEPTH) return undefined;
	if (seen.has(value)) return undefined;
	seen.add(value);
	try {
		if (value instanceof Date) return isNaN(value) ? null : value.toISOString();
		if (value instanceof Map) return Object.fromEntries([...value].map(([k, v]) => [String(k), plain(v, depth + 1, seen)]));
		if (value instanceof Set || Array.isArray(value)) return [...value].map(v => plain(v, depth + 1, seen)).filter(v => v !== undefined);
		if (Buffer.isBuffer(value)) return undefined;
		const out = {};
		for (const [k, v] of Object.entries(value)) { const p = plain(v, depth + 1, seen); if (p !== undefined && p !== null && !(Array.isArray(p) && !p.length)) out[k] = p; }
		return out;
	} finally { seen.delete(value); }
}

function relativizer(srcRoot) {
	if (typeof srcRoot !== 'string' || !path.isAbsolute(srcRoot)) return p => p;
	const root = path.resolve(srcRoot);
	return p => {
		if (typeof p !== 'string' || !path.isAbsolute(p)) return p;
		const archive = p.indexOf('!/');
		const file = archive > 0 ? p.slice(0, archive) : p;
		const rel = path.relative(root, file);
		const shown = rel.startsWith('..') || path.isAbsolute(rel) ? '[external]/' + path.basename(file) : (rel || '.').split(path.sep).join('/');
		return archive > 0 ? shown + p.slice(archive) : shown;
	};
}
const PATH_KEYS = new Set(['manifestPath', 'manifestPaths', 'pomPath', 'pomPaths', 'path', 'file', 'root', 'src', 'dir', 'location', 'archive', 'versionPaths']);
function relativize(value, rel, key) {
	if (typeof value === 'string') return PATH_KEYS.has(key) ? rel(value) : value;
	if (Array.isArray(value)) return value.map(v => relativize(v, rel, key));
	if (value && typeof value === 'object') return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, key === 'versionPaths' ? relativize(v, rel, 'manifestPaths') : relativize(v, rel, k)]));
	return value;
}

// Keys the export already carries for every finding: the extras keep the rest.
const DOC_CVE_KEYS = new Set(['id', 'aliases', 'upstream', 'upstreamOmitted', 'related', 'advisorySource', 'sourceAdvisoryId', 'distributionUrgency', 'distributionStatus', 'renamedPackageFix', 'laterBranchFix',
	'historicalEvidence', 'vendorEvidence', 'publisherEvidence', 'summary', 'published', 'modified', 'description', 'copyrightNotice', 'references', 'relatedAdvisories',
	'severity', 'severityOriginal', 'severityScheme', 'severitySource', 'descriptionSource', 'scoreSource', 'riskEvidence', 'kevEvidence', 'epssEvidence', 'score',
	'cvssVector', 'epssScore', 'epssPercentile', 'kev', 'kevDueDate', 'kevVendor', 'kevProduct', 'kevName', 'gcve', 'gcveSource', 'gcveRecordType', 'gcveRelationships',
	'priority', 'cwes', 'nvdRecordEvidence', 'fixVersion', 'fixEvidence', 'fixConflict', '_fixCandidates', '_affects', 'fixEvaluation', 'branchRelease', 'latestRelease', 'successor', 'affectedThrough', 'affectedProviders', 'osvRefs',
	// Large, and already rendered from the export: the slimmed evidence blocks.
	'nvdEvidence', 'euvdDetails']);
const DOC_DEP_KEYS = new Set(['ecosystem', 'version', 'scope', 'isDev', 'provenance', 'managerRelation', 'manifestPaths', 'versionSource', 'binaryEvidence', 'installEvidence', 'sbomEvidence',
	'artifactTargetId', 'cmsComponent', 'systemSection', 'systemApplicationIds', 'artifactPath', 'packageType', 'manager', 'distribution', 'sourceName', 'sourceVersion',
	'packageMetadata', 'packageOrigin', 'osPackageOwners',
	// Internal: the resolver's own bookkeeping, never shown.
	// (goFunctions: every function of a Go binary, megabytes repeated on each of its findings.)
	'goFunctions', 'coordKey', 'occurrences', 'children', 'parent', 'raw', 'source', 'deps', 'dependencies']);

// Join chains at the same occurrence. The same advisory and version can be
// reached through different manifests without sharing their chains.
const mergeKey = m => m.findingId ? JSON.stringify([m.dep?.artifactTargetId || '', m.findingId])
	: JSON.stringify([m.dep?.artifactTargetId || '', m.dep?.coordKey || `${m.dep?.groupId}:${m.dep?.artifactId}`, m.dep?.version,
		m.dep?.artifactPath || m.dep?.manifestPaths?.[0] || m.dep?.pomPaths?.[0], m.cve?.id]);

function findingExtras(matches, rel, { preserveRows = false } = {}) {
	// Every chain of every duplicate row, as the old report merged them.
	const chains = new Map();
	for (const m of matches) {
		const key = mergeKey(m), list = chains.get(key) || [];
		for (const p of m.dep?.viaPaths || (m.dep?.via?.length ? [m.dep.via] : [])) if (Array.isArray(p) && !list.some(q => q.join('\u0000') === p.join('\u0000'))) list.push(p.map(String));
		chains.set(key, list);
	}
	return (preserveRows ? matches : uniqueFindings(matches)).map(m => {
		const cve = {}, dep = {};
		for (const [k, v] of Object.entries(m.cve || {})) if (!DOC_CVE_KEYS.has(k)) cve[k] = v;
		for (const [k, v] of Object.entries(m.dep || {})) if (!DOC_DEP_KEYS.has(k)) dep[k] = v;
		const viaPaths = chains.get(mergeKey(m)) || [];
		if (viaPaths.length) dep.viaPaths = viaPaths; else delete dep.viaPaths;
		const out = relativize(plain({ cve, dep, ...(m.advisoryId ? { advisoryId: m.advisoryId } : {}) }) || {}, rel);
		return out;
	});
}

function descriptors(resolvedDeps, parsedManifests, rel) {
	const byPath = new Map();
	const touch = (p, eco) => { let e = byPath.get(p); if (!e) { e = { path: p, ecosystems: new Set(), count: 0 }; byPath.set(p, e); } if (eco) e.ecosystems.add(eco); return e; };
	const values = resolvedDeps?.values ? [...resolvedDeps.values()] : Array.isArray(resolvedDeps) ? resolvedDeps : [];
	for (const dep of values) {
		if (!dep || dep.scope === 'transitive' || dep.provenance === 'embedded' || dep.provenance === 'binary' || dep.artifactTargetId) continue;
		const paths = dep.manifestPaths?.length ? dep.manifestPaths : dep.pomPaths?.length ? dep.pomPaths : [];
		for (const p of paths) { const e = touch(rel(p), dep.ecosystemType || dep.ecosystem || '?'); e.count++; e.file ||= p; }
	}
	for (const pm of parsedManifests || []) if (pm?.path) touch(rel(pm.path), pm.ecosystemType).file = pm.path;
	const { moduleNameFor } = require('../../inventory/module-names');
	// The name the project gives itself (package.json, pom.xml, composer.json…), when it gives one.
	const declaredName = file => { try { return file && moduleNameFor(file) || null; } catch { return null; } };
	return [...byPath.values()].map(e => ({ ...e, name: declaredName(e.file) })).map(e => ({ path: e.path, ...(e.name ? { name: e.name } : {}), ecosystems: [...e.ecosystems].sort(), count: e.count })).sort((a, b) => a.path.localeCompare(b.path));
}

/** The declaration lines of each end-of-life entry, read in the manifests as the old report did. */
function eolDeclarations(eolResults, resolvedDeps, rel) {
	let findDeclarations;
	try { ({ findDeclarations } = require('../../inventory/descriptor-refs')); } catch { return []; }
	const cache = new Map();
	const rows = (label, version, dep, paths) => {
		const out = [];
		for (const p of paths || []) {
			let hits = [];
			try { hits = dep.artifactTargetId ? [] : findDeclarations(p, dep, { cache }); } catch { hits = []; }
			if (!hits.length) out.push({ label, version: version || null, path: rel(p), line: null, inherited: /(^|[\\/])pom\.xml$/i.test(p) && cache.get(p) != null });
			for (const h of hits) out.push({ label, version: version || null, path: rel(p), line: h.line, text: h.text });
		}
		return out;
	};
	const narrow = dep => { const vp = dep.versionPaths && dep.version && dep.versionPaths[dep.version]; return vp?.length ? vp : (dep.manifestPaths || dep.pomPaths || []); };
	const lookup = key => resolvedDeps?.get ? resolvedDeps.get(key) : null;
	return (eolResults || []).map(e => {
		const d = e.dep || {}, list = [];
		const name = d.namespace ? `${d.namespace}:${d.name}` : d.name || d.artifactId || e.product;
		if (!(e.components?.length > 1)) list.push(...rows(name, d.version, d, d.scope === 'transitive' && d.via?.length ? [] : narrow(d)));
		else {
			const sep = d.ecosystem === 'composer' ? '/' : ':';
			for (const c of e.components) {
				const i = String(c.name).indexOf(sep);
				const dep = { ecosystem: d.ecosystem, namespace: i > 0 ? c.name.slice(0, i) : '', name: i > 0 ? c.name.slice(i + 1) : c.name, version: c.version, via: c.via, artifactTargetId: d.artifactTargetId };
				const paths = c.scope === 'transitive' || (!c.manifestPaths && c.via?.length) ? [] : (c.manifestPaths || d.manifestPaths || []);
				list.push(...rows(c.name, c.version, dep, paths));
			}
		}
		const chains = d.viaPaths?.length ? d.viaPaths : d.via?.length ? [d.via] : [];
		const roots = [], seen = new Set();
		for (const ch of chains) {
			const root = ch[0];
			if (!root || seen.has(root)) continue;
			seen.add(root);
			const rec = lookup(root) || lookup(`${d.ecosystem}:${root}`);
			if (rec) roots.push(...rows(root, rec.version, rec, rec.manifestPaths || rec.pomPaths || []));
		}
		return { rows: list, chains: chains.map(ch => ch.map(String)), roots };
	});
}

function moduleLabels(parsedManifests, srcRoot, rel) {
	try {
		const { resolveModuleNames } = require('../../inventory/module-names');
		const names = resolveModuleNames(parsedManifests || [], { srcRoot: srcRoot || null });
		return [...names].map(([p, label]) => [rel(p), label]).filter(([p, label]) => label && label !== p);
	} catch { return []; }
}

/** The matches of a payload as one list: the old HTML payload splits production, development and embedded. */
function allMatches(payload = {}) {
	const seen = new Set(), out = [];
	for (const m of [...(payload.cveMatches || []), ...(payload.devCveMatches || []), ...(payload.embeddedMatches || [])]) if (m && !seen.has(m)) { seen.add(m); out.push(m); }
	return out;
}

function deltaSections(baselineDoc, doc) {
	try {
		const { buildDelta } = require('../delta');
		const { deltaSection } = require('../delta/view');
		const delta = buildDelta(baselineDoc, doc, { level: 'low' });
		return { summary: delta.summary, html: { fr: String(deltaSection({ lang: 'fr' }, delta)), en: String(deltaSection({ lang: 'en' }, delta)) } };
	} catch (error) { return { error: String(error && error.message || error) }; }
}

function payloadExtras(payload, doc) {
	if (!payload || payload.schema === 'fad-findings/1') return null;
	const info = payload.projectInfo || {};
	const rel = relativizer(info.src);
	const matches = allMatches(payload);
	return {
		cveDataDate: info.cveDataDate || null,
		modules: moduleLabels(payload.parsedManifests, info.src, rel),
		descriptors: info.src === '(artifact inventory)' ? [] : descriptors(payload.resolvedDeps, payload.parsedManifests, rel),
		eol: eolDeclarations(payload.eolResults, payload.resolvedDeps, rel),
		findings: findingExtras(matches, rel),
		retire: findingExtras(payload.retireMatches || [], rel, { preserveRows: true }),
		diff: payload.diff ? relativize(plain(payload.diff), rel) : null,
		licenses: payload.licenseResults ? relativize(plain({ flagged: payload.licenseResults.flagged, assessed: payload.licenseResults.assessed, policy: payload.licenseResults.policy }), rel) : null,
		charts: require('./charts-data').chartsData(payload),
		// With the baseline document (--baseline), the changes of the delta model (lib/reports/delta), rendered once per language.
		delta: payload.baselineDoc && doc ? deltaSections(payload.baselineDoc, doc) : null,
		aligned: doc ? (doc.cve || []).length : null,
	};
}

module.exports = { descriptors, payloadExtras, allMatches, plain, deltaSections };
