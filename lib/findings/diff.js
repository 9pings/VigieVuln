/**
 * lib/findings/diff.js — differential audit between two findings JSON documents.
 *
 * Repeat audits (retainers, CI) need "what changed since last time", and the most
 * useful CI gate is "fail on NEW findings", not an absolute threshold. This diffs two
 * documents emitted by lib/reports/json-export.js into added / removed / unchanged sets per
 * category. Pure.
 *
 * @author: N.BRAUN
 * @email: pp9ping@gmail.com
 */

const SEP = "\u0000";

/** Validate supplied report documents before using them as CI baselines. */
function validateFindingsDocument(doc) {
	if (!doc || typeof doc !== "object" || Array.isArray(doc) ||
		(doc.schema != null && doc.schema !== "fad-findings/1") || !Array.isArray(doc.cve))
		throw new Error("expected a findings document (fad-findings/1) with a cve array");
	for (const key of ["cve", "eol", "obsolete", "outdated", "licenses", "coverage", "warnings"])
		if (doc[key] != null && !Array.isArray(doc[key])) throw new Error(`invalid findings category: ${key}`);
	if (doc.cve.some(f => !f || typeof f.id !== "string" || !f.id || !f.dep || typeof f.dep !== "object"))
		throw new Error("invalid CVE finding in findings document");
	return doc;
}

function depIdentity(f) {
	const d = f.dep || {};
	return `${d.ecosystem || ""}${SEP}${d.coord || ""}${SEP}${d.version || ""}`;
}

/** Stable identity of a CVE finding: CVE id + the dep coordinate it affects. */
function findingKey(f) {
	return f.findingId || `${f.id || ""}${SEP}${depIdentity(f)}`;
}

function legacyFindingKey(f) { return `${f.id || ""}${SEP}${depIdentity(f)}`; }

// An alias is an explicit identity assertion. `upstream` and `related` are not:
// a distribution advisory can describe several distinct vulnerabilities.
function identities(f) {
	const ids = [f.id, ...(Array.isArray(f.aliases) ? f.aliases : [])].filter(x => typeof x === 'string' && x);
	// A multi-CVE advisory is evidence about a group, not an identity assertion
	// between those CVEs or between the group and an individual CVE.
	return new Set(new Set(ids.filter(x => /^CVE-\d{4}-\d{4,}$/.test(x))).size > 1 ? [f.id] : ids);
}

function artifactPairs(before, after) {
	const old = before.artifacts || [], current = after.artifacts || [], pairs = new Map();
	for (const a of old) {
		if (current.some(b => b.id === a.id)) { pairs.set(a.id, a.id); continue; }
		const keys = x => (x.metadata?.definitions || []).filter(d => d.path && d.line && (['manifest-digest', 'index-digest'].includes(d.binding) || d.match === 'exact-digest'))
			.map(d => JSON.stringify([d.path, d.line, d.role || '']));
		const ak = keys(a), platform = a.metadata?.platform;
		const candidates = current.filter(b => platform?.os && platform?.architecture && keys(b).some(k => ak.includes(k)) &&
			JSON.stringify(a.metadata?.platform || null) === JSON.stringify(b.metadata?.platform || null));
		if (candidates.length === 1 && old.filter(o => keys(o).some(k => keys(candidates[0]).includes(k))).length === 1)
			pairs.set(a.id, candidates[0].id);
		else {
			// A host's id derives from its content and changes with its packages: the same collected
			// root (or the same image repository, tag and platform) pairs when it is unique on both sides.
			const role = roleKey(a), same = x => role && roleKey(x) === role;
			const matches = current.filter(same);
			if (matches.length === 1 && old.filter(same).length === 1 && !old.some(o => o.id === matches[0].id)) pairs.set(a.id, matches[0].id);
		}
	}
	return pairs;
}

function roleKey(artifact) {
	const { targetKind, imageIdentity } = require('../inventory/system-descriptor');
	const meta = artifact.metadata || {};
	if (targetKind(artifact) === 'host') return meta.acquisition?.source ? JSON.stringify(['host', meta.acquisition.kind, meta.acquisition.source, meta.hostname || null]) : null;
	// Registry, repository, tag and platform: the label shown, without registry, is not an identity.
	const identity = imageIdentity(artifact);
	return identity ? JSON.stringify(['image', identity]) : null;
}

function occurrenceKey(f, artifactId) {
	const d = f.dep || {};
	// PURL carries package architecture and distribution qualifiers absent from coord.
	return [depIdentity(f), artifactId || '', d.artifactTargetId ? (d.purl || '') : '', d.artifactPath || ''].join(SEP);
}

const ENRICHMENT_SOURCES = new Set(['nvd', 'epss', 'kev', 'euvd', 'certfr', 'gcve-rules']);
function detectionCollectors(f) {
	const tokens = String(f.source || '').toLowerCase().split('+').filter(Boolean);
	const collectors = new Set();
	for (const source of tokens) {
		if (ENRICHMENT_SOURCES.has(source) || source === 'cache') continue;
		if (source === 'osv') collectors.add(f.dep?.ecosystem === 'system' ? 'system-osv' : 'osv-application');
		else if (source === 'gcve') collectors.add('native-gcve');
		else if (source === 'cveproject') collectors.add('native-cveproject');
		else collectors.add(source);
	}
	if (!collectors.size) collectors.add(f.dep?.ecosystem === 'system' ? 'system-osv' : 'osv-application');
	return collectors;
}

// The collectors a finding rests on, for exclusions and source limitations: its detection
// collectors and, when only an enrichment source names it (a product lane matched by NVD), that source.
function findingSources(f) {
	const tokens = String(f.source || '').toLowerCase().split('+').filter(Boolean);
	const out = detectionCollectors(f);
	if (!tokens.some(t => !ENRICHMENT_SOURCES.has(t) && t !== 'cache')) for (const t of tokens) if (ENRICHMENT_SOURCES.has(t)) out.add(t);
	return out;
}

// Provenance names (configuration switches, data-source ids, limitation sources) → detection collectors.
const SOURCE_COLLECTORS = { osv: ['osv-application', 'system-osv'], nvd: ['nvd'], cveproject: ['native-cveproject'], cve: ['native-cveproject'],
	gcve: ['native-gcve'], packagistaudit: ['packagist'], packagist: ['packagist'], rubyadvisories: ['rubysec'], rubysec: ['rubysec'],
	euvd: ['euvd'], retire: ['retire'], snyk: ['snyk'] };
function sourceCollectors(name) {
	if (!name) return ['*'];
	const key = String(name).toLowerCase().replace(/[^a-z0-9-]/g, '');
	return SOURCE_COLLECTORS[key] || [key];
}

/** Detection collectors the document's scan did not consult because its options excluded them. */
function excludedCollectors(doc) {
	const out = new Set(), provenance = doc?.provenance || {}, config = provenance.configuration || {};
	const add = name => { for (const c of sourceCollectors(name)) if (c !== '*') out.add(c); };
	for (const name of ['osv', 'nvd', 'cveProject', 'gcve', 'packagistAudit', 'rubyAdvisories', 'euvd'])
		if (config[name] === false) add(name);
	if (config.osvDb === 'disabled' && config.osv === false) add('osv');
	for (const source of provenance.dataSources || []) if (source?.status === 'disabled' && source.id && !String(source.id).startsWith('osvDb-')) add(source.id);
	return out;
}

function historicalFixProven(record, f) {
	const evidence=f.historicalEvidence, fix=f.fixVersion, dep=f.dep || {};
	if (!evidence || !fix || f.fixConflict || !dep.sourceName || !Array.isArray(evidence.fixes) ||
		!evidence.fixes.some(x => x.version === fix)) return false;
	const inventory=(record.coverage || []).filter(c => c.capability === 'inventory' && c.collector === dep.manager);
	if (!inventory.length || inventory.some(c => c.execution !== 'completed')) return false;
	const encodedArch=(dep.purl?.match(/[?&]arch=([^&]+)/)||[])[1];
	let arch;try{arch=encodedArch ? decodeURIComponent(encodedArch) : null;}catch{return false;}
	const candidates=(record.components || []).filter(c => c.name === dep.coord && c.sourceName === dep.sourceName &&
		(!dep.packageType || c.packageType === dep.packageType) && (!arch || c.architecture === arch));
	if (candidates.length !== 1 || !candidates[0].sourceVersion || candidates[0].packageOrigin?.status === 'third-party') return false;
	const cmp=require('../system-inventory/versions').debian(candidates[0].sourceVersion,fix);
	return cmp !== null && cmp >= 0;
}

function artifactSourceGap(doc, artifact, f) {
	const record = (doc.artifacts || []).find(a => a.id === artifact);
	if (!record) return true;
	if ((record.coverage || []).some(c=>c.affectsAssessment)) return true;
	const collectors=detectionCollectors(f);
	const scopedWarnings=require('../reports/notices').partitionReportNotices(doc.warnings || []).warnings;
	if(scopedWarnings.some(w=>w.affectsCompleteness !== false && w.artifactTargetId===artifact && ['source-unavailable','source-stale','dependency-coverage','osv-coverage','go-coverage','unresolved-versions','parse-error'].includes(w.type) &&
		!(String(w.source||'').toLowerCase()==='debian-security-tracker-history' && historicalFixProven(record,f)) &&
		(!w.source || w.capability === 'inventory' || collectors.has(String(w.source).toLowerCase()) ||
		(String(w.source).toLowerCase() === 'osv' && (collectors.has('system-osv') || collectors.has('osv-application'))))))return true;
	const inventoryCollectors = f.dep?.ecosystem === 'system' ? [f.dep.manager].filter(Boolean) : ['installed-applications'];
	const inventory = (record.coverage || []).filter(c => c.capability === 'inventory' && inventoryCollectors.includes(c.collector));
	if (inventory.some(c => c.execution !== 'completed')) return true;
	for (const collector of collectors) {
		const entries=(record.coverage || []).filter(c => (c.collector === collector || c.source === collector ||
			(collector === 'system-osv' && c.collector === 'system-osv-targeted')) && ['advisories', 'sources'].includes(c.capability));
		if (collector === 'debian-security-tracker-history' && historicalFixProven(record,f)) continue;
		// A collector none of whose checks ran (excluded with -d, not consulted) cannot settle anything.
		if (!entries.length || entries.some(c => c.affectsCompleteness !== false && c.execution !== 'completed') ||
			!entries.some(c => c.execution === 'completed')) return true;
		if (collector === 'debian-security-tracker-history') return true; // A historical-only snapshot cannot establish absence today.
		if (collector === 'system-osv' && entries.some(c => c.collector === 'system-osv-targeted' && c.unknown > 0)) return true;
		const ids=identities(f);
		if ((record.advisoryObservations || []).some(o => ids.has(o.cveId) && ['unknown','possible'].includes(o.status) &&
			(!o.dep?.name || o.dep.name === f.dep?.coord) && (!o.evidence?.source || o.evidence.source === collector))) return true;
	}
	return false;
}

// A package no source covering its ecosystem checked in `doc` (lib/scan/freshness.js: a target's package group
// not assessed, or the package among the never-checked ones): what became of a finding on it is unknown there.
function neverChecked(doc, artifact, f) {
	const freshness = doc?.freshness;
	if (!freshness) return false;
	const target = artifact || null, dep = f.dep || {};
	const group = dep.ecosystem === 'system' ? 'distribution' : 'application';
	if ((freshness.notAssessed || []).some(x => (x.artifactTargetId || null) === target && x.group === group)) return true;
	return (freshness.uncheckedItems || []).some(i => (i.artifactTargetId || null) === target && i.ecosystem === dep.ecosystem &&
		(i.name || String(i.id || '').replace(/@[^@]*$/, '')) === dep.coord);
}

function diffCves(before, after) {
	const pairs = artifactPairs(before, after), base = before.cve || [], cur = after.cve || [];
	const used = new Set(), added = [], unchanged = [];
	const buckets = new Map();
	for (const f of base) {
		const artifact = f.dep?.artifactTargetId;
		const key = occurrenceKey(f, artifact ? (pairs.get(artifact) || `unpaired:${artifact}`) : '');
		if (!buckets.has(key)) buckets.set(key, []);
		buckets.get(key).push(f);
	}
	for (const f of cur) {
		const candidates = (buckets.get(occurrenceKey(f, f.dep?.artifactTargetId)) || []).filter(x => !used.has(x));
		let hit = candidates.find(x => x.findingId && f.findingId && x.findingId === f.findingId);
		if (!hit) {
			const eligible = candidates.filter(x => !(x.findingId && f.findingId) || x.id !== f.id ||
				(x.dep?.artifactTargetId && f.dep?.artifactTargetId && x.dep.artifactTargetId !== f.dep.artifactTargetId));
			const exact = eligible.filter(x => x.id === f.id);
			const matches = exact.length ? exact : eligible.filter(x => [...identities(x)].some(id => identities(f).has(id)));
			// Ambiguous aliases cannot establish a one-to-one occurrence.
			if (matches.length === 1) hit = matches[0];
		}
		if (hit) { used.add(hit); unchanged.push(f); } else added.push(f);
	}
	return { added, unchanged, removed: base.filter(f => !used.has(f)), pairs };
}

/** EOL findings: the lifecycle status is part of the identity (unsupported → eol is a
 *  change worth seeing). Baselines written before `status` existed default to "eol". */
function eolKey(f) {
	return `${f.status || "eol"}${SEP}${f.product || ""}${SEP}${f.cycle || ""}${SEP}${depIdentity(f)}`;
}

// A finding of a target (a host, an image) is that target's: the same component reaching its end of
// life on a second target is added, not unchanged. Baseline targets are read as their current pair.
function diffCategory(baseArr, curArr, keyFn, pairs = new Map()) {
	const base = baseArr || [];
	const cur = curArr || [];
	const target = (f, side) => {
		const id = f?.dep?.artifactTargetId;
		if (!id) return '';
		return side === 'base' ? (pairs.get(id) || `unpaired:${id}`) : id;
	};
	const baseKey = f => `${target(f, 'base')}${SEP}${keyFn(f)}`, curKey = f => `${target(f, 'current')}${SEP}${keyFn(f)}`;
	const baseKeys = new Set(base.map(baseKey));
	const curKeys = new Set(cur.map(curKey));
	return {
		added: cur.filter(f => !baseKeys.has(curKey(f))),
		removed: base.filter(f => !curKeys.has(baseKey(f))),
		unchanged: cur.filter(f => baseKeys.has(curKey(f))),
	};
}

/** Project names are a useful mismatch hint, not a durable project identity:
 * worktrees may be renamed and old/anonymized reports may omit the name. */
function baselineProjectWarning(baseDoc, curDoc) {
	const name = doc => typeof doc?.project?.name === "string"
		? doc.project.name.trim().normalize("NFC") : null;
	const before = name(baseDoc), after = name(curDoc);
	if (!before || !after || before === after) return null;
	const printable = value => value.replace(/[\x00-\x1f\x7f-\x9f\u2028\u2029]/g, " ").slice(0, 120);
	return { type: "baseline-project-mismatch",
		message: `Baseline project "${printable(before)}" differs from current project "${printable(after)}". Check that the baseline belongs to this project; comparison continues.` };
}

/**
 * Diff two findings documents → per-category { added, removed, unchanged }.
 * Categories: cve, eol, obsolete, outdated, licenses. A missing category on either
 * side is treated as empty.
 */
function diffFindings(baseDoc = {}, curDoc = {}) {
	const cve = diffCves(baseDoc, curDoc);
	const incompleteApps = new Set((curDoc.coverage || [])
		.filter(c => c.capability === "advisories" && c.execution !== "completed" && c.execution !== "not-applicable")
		.map(c => c.applicationId));
	const baselineIncompleteApps = new Set((baseDoc.coverage || [])
		.filter(c => c.capability === 'advisories' && c.execution !== 'completed' && c.execution !== 'not-applicable')
		.map(c => c.applicationId));
	// Ordinary package findings have no applicationId. An outage or incomplete
	// inventory must not turn their disappearance into a claim of remediation.
	const gapTypes = new Set(["source-unavailable", "source-stale", "packagist-advisory-data-unknown", "dependency-coverage", "osv-coverage", "go-coverage",
		"unresolved-versions", "no-lockfile", "parse-error", "missing-include", "local-replace", "private-libs"]);
	// Current reports keep healthy cached observations in provenance and real
	// source failures in warnings. Older reports may contain actual stale or
	// failed-refresh diagnostics in freshnessNotices; retain only those clear
	// legacy gaps, never treat an ordinary cache timestamp as an outage.
	const {isInformational}=require('../scan/diagnostics');
	// A failure (a source that should have answered, a read or a lane that failed) leaves every
	// disappearance unexplained. A limit (no lockfile, unresolved versions, a source's own coverage
	// note) is a property of the input or of the sources: present on both sides, it cannot explain
	// why a finding disappeared, so it does not stop a resolution; a limit the other document does
	// not have can, and does. A source limitation concerns only the findings that source detected.
	const reliability = require('../scan/reliability');
	const limitKey = w => JSON.stringify([w.type || '', w.code || '', w.source || '', w.manifestPath || '', w.message || '']);
	const limitKeys = doc => new Set(require('../reports/notices').partitionReportNotices(doc.warnings || []).warnings
		.filter(w => reliability.warningKind(w) === reliability.LIMIT).map(limitKey));
	const sourceLimitKeys = doc => new Set((doc.provenance?.sourceLimitations || []).map(l => JSON.stringify([l.source || '', l.message || ''])));
	const hasGlobalGap = (doc, other) => {
		const provenance = doc.provenance || {};
		const legacyFreshnessGap=(provenance.freshnessNotices || []).some(n=>n?.affectsCompleteness !== false && !isInformational(n) &&
			(['warning','error'].includes(n?.severity) || (n?.type==='source-stale' && !require('../reports/notices').legacyFreshness(n)) ||
			/(?:could not be refreshed|may be outdated|unknown age|\bstale\b|older than|coverage (?:is |may be )?incomplete)/i.test(n?.message || '')));
		const activeWarnings=require('../reports/notices').partitionReportNotices(doc.warnings || []).warnings;
		const otherLimits = limitKeys(other);
		const gapWarning = w => w.affectsCompleteness !== false && !w.artifactTargetId && gapTypes.has(w.type) &&
			(reliability.warningKind(w) !== reliability.LIMIT || !otherLimits.has(limitKey(w)));
		const depthLimit = provenance.mavenDepthLimitReached === true && other.provenance?.mavenDepthLimitReached !== true;
		return [...(doc.warnings || []),...(provenance.notices || [])].some(w=>w.affectsAssessment && !w.artifactTargetId) || activeWarnings.some(gapWarning) ||
			legacyFreshnessGap || depthLimit;
	};
	// Source limitations the other document does not share, by the detection collectors they concern
	// (an unnamed source concerns every finding).
	const newSourceLimits = (doc, other) => {
		const shared = sourceLimitKeys(other), out = new Set();
		for (const l of doc.provenance?.sourceLimitations || []) if (!shared.has(JSON.stringify([l.source || '', l.message || ''])))
			for (const c of sourceCollectors(l.source)) out.add(c);
		return out;
	};
	const limitedSince = newSourceLimits(curDoc, baseDoc), limitedBefore = newSourceLimits(baseDoc, curDoc);
	const concerns = (limited, f) => limited.has('*') || [...findingSources(f)].some(c => limited.has(c));
	// A source the scan options excluded, or that was not consulted, never resolves what it detected
	// and never makes a finding new (lib/scan/source-switches, provenance.configuration).
	const excludedNow = excludedCollectors(curDoc), excludedBefore = excludedCollectors(baseDoc);
	const excluded = (set, f) => [...findingSources(f)].some(c => set.has(c));
	const globalGap = hasGlobalGap(curDoc, baseDoc);
	const baselineGap = hasGlobalGap(baseDoc, curDoc);
	cve.unassessed = cve.removed.filter(f => {
		const artifact = f.dep?.artifactTargetId;
		if (globalGap || (f.applicationIds || []).some(id => incompleteApps.has(id))) return true;
		if (excluded(excludedNow, f) || concerns(limitedSince, f)) return true;
		// Gone because nothing that covers its package checked it this time: not resolved.
		if ((!artifact || cve.pairs.has(artifact)) && neverChecked(curDoc, artifact ? cve.pairs.get(artifact) : null, f)) return true;
		if (!artifact) return false;
		const target = cve.pairs.get(artifact);
		if (!target) return true;
		return artifactSourceGap(curDoc, target, f);
	});
	const reversePairs = new Map([...cve.pairs].map(([a, b]) => [b, a]));
	cve.unassessedAdded = cve.added.filter(f => {
		if (baselineGap || (f.applicationIds || []).some(id => baselineIncompleteApps.has(id))) return true;
		if (excluded(excludedBefore, f) || concerns(limitedBefore, f)) return true;
		const artifact = f.dep?.artifactTargetId;
		if ((!artifact || reversePairs.has(artifact)) && neverChecked(baseDoc, artifact ? reversePairs.get(artifact) : null, f)) return true;
		if (!artifact) return false;
		const previous = reversePairs.get(artifact);
		return !previous || artifactSourceGap(baseDoc, previous, f);
	});
	if (cve.unassessedAdded.length) {
		const uncertain = new Set(cve.unassessedAdded);
		cve.added = cve.added.filter(f => !uncertain.has(f));
	}
	const pairs = cve.pairs;
	delete cve.pairs;
	if (cve.unassessed.length) {
		const unassessed = new Set(cve.unassessed);
		cve.removed = cve.removed.filter(f => !unassessed.has(f));
	}
	return {
		cve,
		eol: diffCategory(baseDoc.eol, curDoc.eol, eolKey, pairs),
		obsolete: diffCategory(baseDoc.obsolete, curDoc.obsolete, depIdentity, pairs),
		outdated: diffCategory(baseDoc.outdated, curDoc.outdated, depIdentity, pairs),
		licenses: diffCategory(baseDoc.licenses, curDoc.licenses, depIdentity, pairs),
	};
}

/** CVE findings that are genuinely actionable production risk (not suppressed/FP). */
function isProductionCve(f) {
	const dep = f.dep || {};
	const dev = dep.isDev ?? ["dev", "test", "provided", "development"].includes(dep.scope);
	return !f.suppressed && !f.cpeFiltered && (!dev || dep.provenance === "embedded");
}

/** Count of NEW production CVE findings — the signal a `--fail-on-new` gate uses. */
function newProductionCveCount(diff) {
	return (diff.cve?.added || []).filter(isProductionCve).length;
}

const SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE", "UNKNOWN"];

function summarizeDiff(diff) {
	const addedBySeverity = Object.fromEntries(SEVERITIES.map(s => [s, 0]));
	for (const f of diff.cve?.added || []) {
		if (!isProductionCve(f)) continue;
		const s = String(f.severity || "UNKNOWN").toUpperCase();
		addedBySeverity[addedBySeverity[s] != null ? s : "UNKNOWN"]++;
	}
	const cat = c => ({ added: (diff[c]?.added || []).length, removed: (diff[c]?.removed || []).length,
		unchanged: (diff[c]?.unchanged || []).length, unassessed: (diff[c]?.unassessed || []).length });
	return {
		cve: { ...cat("cve"), unassessedAdded: (diff.cve?.unassessedAdded || []).length, unassessedAddedProduction: (diff.cve?.unassessedAdded || []).filter(isProductionCve).length, addedProduction: newProductionCveCount(diff), addedBySeverity },
		eol: cat("eol"),
		obsolete: cat("obsolete"),
		outdated: cat("outdated"),
		licenses: cat("licenses"),
	};
}

module.exports = { diffFindings, summarizeDiff, findingKey, eolKey, depIdentity, newProductionCveCount, isProductionCve, validateFindingsDocument, baselineProjectWarning };
