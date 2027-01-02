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

const path = require('path');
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
	// An Android device's id derives from its content too; its serial number is the device.
	if (meta.acquisition?.kind === 'adb-server') return meta.acquisition.serial ? JSON.stringify(['android-device', meta.acquisition.serial]) : null;
	if (targetKind(artifact) === 'host') return meta.acquisition?.source ? JSON.stringify(['host', meta.acquisition.kind, meta.acquisition.source, meta.hostname || null]) : null;
	// Registry, repository, tag and platform: the label shown, without registry, is not an identity.
	const identity = imageIdentity(artifact);
	return identity ? JSON.stringify(['image', identity]) : null;
}

function occurrenceKey(f, artifactId) {
	const d = f.dep || {};
	// PURL carries package architecture and distribution qualifiers absent from coord.
	// Android moves an application to a new random folder at each update: its package name says which one it is.
	return [depIdentity(f), artifactId || '', d.artifactTargetId ? (d.purl || '') : '', d.manager === 'android-apk' && /^\/(?:data|mnt\/expand\/[^/]+)\/app\//.test(d.artifactPath || '') ? '' : d.artifactPath || ''].join(SEP);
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
const SOURCE_COLLECTORS = { osv: ['osv-application', 'system-osv', 'chainguard-osv'], nvd: ['nvd'], cveproject: ['native-cveproject'], cve: ['native-cveproject'],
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
	const collectors=detectionCollectors(f);
	const android = record.distribution?.id === 'android', { warningKind, LIMIT } = require('../scan/reliability');
	// What an Android inventory never holds is said as limits on every report: what was checked is in the coverage.
	const scopedWarnings=require('../reports/notices').partitionReportNotices(doc.warnings || []).warnings.filter(w => !(android && warningKind(w) === LIMIT));
	if(scopedWarnings.some(w=>w.affectsCompleteness !== false && w.artifactTargetId===artifact && ['source-unavailable','source-stale','dependency-coverage','osv-coverage','go-coverage','unresolved-versions','parse-error'].includes(w.type) &&
		!(String(w.source||'').toLowerCase()==='debian-security-tracker-history' && historicalFixProven(record,f)) &&
		(!w.source || w.capability === 'inventory' || collectors.has(String(w.source).toLowerCase()) ||
		(String(w.source).toLowerCase() === 'osv' && (collectors.has('system-osv') || collectors.has('osv-application'))))))return true;
	const inventoryCollectors = f.dep?.ecosystem === 'system' ? [f.dep.manager].filter(Boolean) : ['installed-applications'];
	const inventory = (record.coverage || []).filter(c => c.capability === 'inventory' && inventoryCollectors.includes(c.collector));
	if (inventory.some(c => c.execution !== 'completed')) return true;
	// An Android application: its own check settles it, or its absence from an inventory read without failure.
	if (android && f.dep?.ecosystem === 'system' && collectors.has('native-cveproject')) {
		const checks = (record.coverage || []).filter(c => c.collector === 'cve-record-android-application' && c.product === f.dep.coord);
		if (checks.length) return checks.some(c => c.execution !== 'completed');
		return !(record.components || []).length || record.components.some(c => c.name === f.dep.coord);
	}
	// Files without a hash were not compared: the application found before may be one of them.
	if (android && collectors.has('app-indicators') && (record.coverage || []).some(c => c.collector === 'android-known-malicious' && c.withoutHash > 0 && (!c.withoutHashNames || c.withoutHashNames.includes(f.dep?.coord))) && (record.components || []).some(c => c.name === f.dep?.coord)) return true;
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

// An Android check made against older data than the one that found it (a restored cache) does not say that it is gone.
function olderAndroidCheck(doc, target, other, otherTarget, f) {
	const at = (d, id) => {
		const record = (d?.artifacts || []).find(a => a.id === id);
		if (record?.distribution?.id !== 'android') return null;
		const collectors = detectionCollectors(f), dates = (record.coverage || []).filter(c => Number.isFinite(c.fetchedAt) && c.fetchedAt > 0 &&
			(c.collector === 'cve-record-android-application' ? collectors.has('native-cveproject') && c.product === f.dep?.coord : collectors.has(c.source) || collectors.has(c.collector)))
			// A malicious file rests on the list that names it, whatever the age of the others.
			.map(c => c.listDates?.[f.vendorEvidence?.list] ?? c.fetchedAt);
		return dates.length ? Math.min(...dates) : null;
	};
	const now = at(doc, target), then = at(other, otherTarget);
	return now !== null && then !== null && now < then;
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

// Offline (lib/scan/freshness.js): which source checked each package/version, and the date of the data it
// was checked against. key: target, ecosystem, name, version.
const coordinateKey = (target, ecosystem, name, version) => [target || '', ecosystem || '', name || '', version || ''].join(SEP);
function checkIndex(doc) {
	const out = new Map();
	for (const c of doc?.freshness?.coordinates || []) {
		const id = String(c?.id || ''), at = id.lastIndexOf('@');
		if (at <= 0) continue;
		out.set(coordinateKey(c.artifactTargetId, c.ecosystem, id.slice(0, at), id.slice(at + 1)), c.checks || {});
	}
	return out;
}
// The detection collectors whose checks the table records (lanes that report what they checked), in either document.
const tableCollectors = docs => new Set(docs.flatMap(d => Object.keys(d?.freshness?.perSource || {})).flatMap(sourceCollectors).filter(c => c !== '*'));
// The detection collectors a saved-data statement (offline: missing, stale, too old) names, by target ('' for all).
function savedDataGaps(doc) {
	const out = new Map();
	for (const n of doc?.freshness?.savedData || []) {
		const target = n?.artifactTargetId || '';
		if (!out.has(target)) out.set(target, new Set());
		for (const c of sourceCollectors(n?.source)) out.get(target).add(c);
	}
	return out;
}

/**
 * Offline, the evidence `doc` holds about a finding of `other` on the same package/version is not enough
 * to say it is gone (or new): a lane that detected it read no saved data this time (it checked nothing and
 * said its saved data was missing or set aside), did not check this package, or checked it against data
 * older than what `other` was checked against (an older imported cache, a restored backup).
 */
function offlineEvidenceGap(doc, other, f, target, otherTarget, ctx) {
	if (doc?.freshness?.mode !== 'offline') return false;
	const collectors = [...detectionCollectors(f)];
	const checkedNow = new Set(Object.keys(doc.freshness.perSource || {}).flatMap(sourceCollectors));
	const gaps = ctx.gaps;
	const silent = c => [gaps.get('') , gaps.get(target || '')].some(set => set?.has(c) || set?.has('*')) && !checkedNow.has(c);
	if (collectors.some(silent)) return true;
	const relevant = collectors.filter(c => ctx.table.has(c));
	if (!relevant.length) return false;
	const dep = f.dep || {}, key = t => coordinateKey(t, dep.ecosystem, dep.coord, dep.version);
	const checks = ctx.index.get(key(target));
	// Not checked at all: the package left the inventory, or no source checked it (neverChecked).
	if (!checks) return false;
	const newest = (entries, c) => {
		const dates = Object.entries(entries || {}).filter(([s]) => sourceCollectors(s).includes(c)).map(([, at]) => at ? Date.parse(at) : NaN);
		if (!dates.length) return undefined;
		return dates.some(d => !Number.isFinite(d)) ? NaN : Math.max(...dates);
	};
	const now = relevant.map(c => newest(checks, c));
	// A lane that detected it did not check the package this time, or checked it against data of unknown age.
	if (now.some(d => d === undefined || Number.isNaN(d))) return true;
	// Lane by lane: its data now older than its data then (or, without a date then, than the other document).
	const before = ctx.otherIndex.get(key(otherTarget)), generated = Date.parse(other?.generatedAt || '');
	return relevant.some((c, i) => {
		const then = before ? newest(before, c) : undefined, reference = Number.isFinite(then) ? then : generated;
		return Number.isFinite(reference) && now[i] < reference;
	});
}

// Undecidable advisory comparisons (lib/scan/diagnostics.js advisoryEvidenceDiagnostic, coverage entries with
// `affectsAssessment`): what became of a finding is unknown only where the document could not decide that
// advisory (or an alias) on that package, on that target. Each scope: { target (null: any), ids (null: any
// advisory), names (null: any package), version (null: any) }. A note written before 1.6 has display strings
// only ("id · name@version"), parsed here; a note without items, or an entry nothing describes, stays wide.
const normalName = s => String(s).toLowerCase().replace(/[-_.]+/g, '-');
function nameForms(raw) {
	const s = typeof raw === 'string' ? raw.trim() : '';
	if (!s) return [];
	if (!/^pkg:/i.test(s)) return [normalName(s)];
	let p = s.slice(4).replace(/[?#].*$/, '');
	const at = p.lastIndexOf('@');
	if (at > 0) p = p.slice(0, at);
	const parts = p.split('/').map(x => { try { return decodeURIComponent(x); } catch { return x; } });
	parts.shift();
	if (!parts.length) return [];
	// The whole path, the shorter module paths a Go subpath lies in, and Maven's group:artifact.
	const out = [parts.join('/'), parts[parts.length - 1]];
	for (let i = 2; i < parts.length; i++) out.push(parts.slice(0, i).join('/'));
	if (parts.length === 2) out.push(`${parts[0]}:${parts[1]}`);
	return [...new Set(out.map(normalName))];
}
function findingNames(f) {
	const d = f.dep || {};
	return new Set([d.coord, d.name, d.purl, d.binaryEvidence?.product, d.imageProduct?.id, d.sourceName].flatMap(nameForms));
}
function findingIdentityAll(f) {
	return new Set([f.id, ...(Array.isArray(f.aliases) ? f.aliases : []), ...(Array.isArray(f.upstream) ? f.upstream : [])].filter(x => typeof x === 'string' && x));
}
function noteScope(item, note) {
	const target = (item && typeof item === 'object' && item.artifactTargetId) || note.artifactTargetId || null;
	if (!item || typeof item !== 'object') item = { id: String(item || '') };
	let advisory = item.advisory, name = item.package, version = item.version;
	if (!advisory) {
		// "id · name@version" (or "id" alone): the display string, the only form of earlier documents.
		const text = String(item.id || ''), sep = text.indexOf(' · ');
		advisory = sep < 0 ? text : text.slice(0, sep);
		if (sep >= 0) {
			const rest = text.slice(sep + 3), at = rest.lastIndexOf('@');
			name = at > 0 ? rest.slice(0, at) : rest;
			version = at > 0 ? rest.slice(at + 1) : null;
		}
	}
	const ids = [advisory, ...(Array.isArray(item.aliases) ? item.aliases : [])].filter(x => typeof x === 'string' && x);
	const names = nameForms(name);
	return { target, ids: ids.length ? new Set(ids) : null, names: names.length ? new Set(names) : null, version: version && version !== '?' ? version : null };
}
function undecidableScopes(doc) {
	const scopes = [];
	for (const note of [...(doc?.warnings || []), ...(doc?.provenance?.notices || [])]) {
		if (!note?.affectsAssessment) continue;
		if (!Array.isArray(note.items) || !note.items.length) { scopes.push({ target: note.artifactTargetId || null, ids: null, names: null, version: null }); continue; }
		for (const item of note.items) scopes.push(noteScope(item, note));
	}
	const described = new Set(scopes.map(s => s.target).filter(Boolean));
	for (const a of doc?.artifacts || []) for (const c of a.coverage || []) {
		if (!c?.affectsAssessment) continue;
		if (Array.isArray(c.undecidableIds) && c.undecidableIds.length) {
			const names = nameForms(c.product);
			scopes.push({ target: a.id, ids: new Set(c.undecidableIds), names: names.length ? new Set(names) : null, version: c.version || null });
		}
		// Release evidence leaves its open verdicts as advisory observations, read one by one (artifactSourceGap).
		else if ([c.collector, c.source].includes('freexian-release-evidence')) continue;
		// The target's notes list what this entry could not decide; nothing does: the whole target.
		else if (!described.has(a.id)) scopes.push({ target: a.id, ids: null, names: null, version: null });
	}
	return scopes;
}
// Whether `doc` (its scopes) could not decide finding `f` of the other document, on `target` (an id of `doc`, or null).
// The version a scope names is the one `doc` holds: it concerns `f` when it is f's own version, or when f's
// package/version is no longer there (it was replaced, by that version as like as not).
function undecided(doc, scopes, f, target) {
	if (!scopes.length) return false;
	let ids, names, present;
	return scopes.some(s => {
		if (s.target && s.target !== target) return false;
		if (s.ids) { ids ??= findingIdentityAll(f); if (![...s.ids].some(id => ids.has(id))) return false; }
		if (s.names) { names ??= findingNames(f); if (![...s.names].some(n => names.has(n))) return false; }
		if (s.version && f.dep?.version && s.version !== f.dep.version) {
			present ??= presentPackages(doc);
			if (present.has([target || '', depIdentity(f)].join(SEP))) return false;
		}
		return true;
	});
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
		// Set aside in the baseline (suppressed, a likely false positive), counted now: added, as a new exposure
		// (a dismissed CVE that entered KEV, a fix published); the occurrence itself is the same.
		if (hit && isProductionCve(f) && !isProductionCve(hit)) { used.add(hit); added.push(f); }
		else if (hit) { used.add(hit); unchanged.push(f); } else added.push(f);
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
// The verification of a document (lib/freshness/verification.js), by unit: target, ecosystem, name, version.
function unitIndex(doc) {
	const out = new Map();
	for (const u of doc?.verification?.units || []) {
		const id = String(u?.id || ''), at = id.lastIndexOf('@');
		if (u.purl) out.set(['purl', u.artifactTargetId || '', u.purl].join(SEP), u);
		if (at <= 0) continue;
		out.set(coordinateKey(u.artifactTargetId, u.ecosystem || u.kind, id.slice(0, at), id.slice(at + 1)), u);
		// The same package at any version: what replaced a version gone (an upgrade).
		const name = ['name', coordinateKey(u.artifactTargetId, u.ecosystem || u.kind, id.slice(0, at), '')].join(SEP);
		if (!out.has(name)) out.set(name, []);
		out.get(name).push(u);
	}
	return out;
}
const unitOf = (index, target, dep) => (dep.purl && index.get(['purl', target || '', dep.purl].join(SEP))) || (dep.version ? index.get(coordinateKey(target, dep.ecosystem, dep.coord, dep.version)) : null) || null;
const unitsByName = (index, target, dep) => index.get(['name', coordinateKey(target, dep.ecosystem, dep.coord, '')].join(SEP)) || [];
// What VigieVuln itself could not read or do, by target ('' for the whole scan): no finding there is settled.
function failedTargets(doc) {
	return new Set((doc?.verification?.unverified || []).filter(g => g.unit === 'check').map(g => g.artifactTargetId || ''));
}
/**
 * The rule of the freshness policy for a finding of `other` absent from `doc` (or new in it): what became of
 * it is known only when its unit is checked in `doc`, and each source that detected it checked it this time
 * against data at least as recent as the check that established the finding. A unit not checked, a detecting
 * source that did not check it, or older data: not comparable. A package that left an inventory read without
 * failure is a removal.
 */
// A package gone from an inventory read without its lockfile, or with one behind its manifest. Two cases, in the
// project of the finding: `declared`, still in the manifest without a known version, whatever another project
// holds; `gone`, its lockfile answered last time and no longer does. Nothing says that it is fixed.
function unresolvedPackages(doc, other) {
	const notes = d => (d?.warnings || []).filter(w => w.type === 'no-lockfile');
	const at = w => path.posix.normalize(w.manifestPath || '.').replace(/\/$/, ''), key = w => [w.artifactTargetId || '', w.ecosystem || '', at(w)].join(SEP);
	const then = new Set(notes(other).map(key));
	// The note names the manifest, the lockfile or their folder.
	const all = notes(doc).map(w => ({ target: w.artifactTargetId || '', ecosystem: w.ecosystem, names: new Set(w.unresolved || []), fresh: !then.has(key(w)), folders: new Set([at(w), path.posix.dirname(at(w))]) }));
	// The lockfile of a workspace root answered for its members: once it is gone, each member says it has none.
	const below = (folder, n) => [...n.folders].some(p => folder === '.' ? !p.startsWith('../') : p.startsWith(folder + '/'));
	const here = (f, target) => {
		const folders = (f.dep?.manifestPaths || []).map(p => path.posix.dirname(path.posix.normalize(p)));
		return all.filter(n => n.target === (target || '') && (!n.ecosystem || n.ecosystem === f.dep?.ecosystem) &&
			(!folders.length || folders.some(p => n.folders.has(p) || (n.fresh && below(p, n)))));
	};
	return {
		declared: (f, target) => here(f, target).some(n => n.names.has(f.dep?.coord)),
		gone: (f, target) => (f.dep?.manifestPaths || []).length > 0 && here(f, target).some(n => n.fresh),
	};
}
// `added`: f is new in `other`; `doc` (the baseline) only has to have checked its unit with the detecting
// source: data older than the current scan's is precisely how a newly published advisory is new.
function unitGap(doc, other, f, target, otherTarget, ctx, added = false) {
	if (!doc?.verification) return null;
	const failed = ctx.failed;
	if (failed.has('') || (target && failed.has(target))) return true;
	const dep = f.dep || {};
	const exact = unitOf(ctx.units, target, dep), before = unitOf(ctx.otherUnits, otherTarget, dep);
	// The version is gone but the package is still there at another version (an upgrade), or the finding
	// carries no version (a comparison base rebuilt from the followed state): judged by those units, each of
	// which must be checked. Gone at every version from an inventory read without failure, where it was a
	// unit: removed. Neither here nor there: not this rule's.
	if (!exact && !added && ctx.unresolved.declared(f, target)) return true;
	const units = exact ? [exact] : added ? [] : unitsByName(ctx.units, target, dep);
	if (!units.length) return before ? !added && ctx.unresolved.gone(f, target) : null;
	return units.some(unit => unitGapOf(unit, before, f, added));
}
function unitGapOf(unit, before, f, added) {
	if (unit.state !== 'verified') return true;
	const R = require('../freshness/requirements');
	const date = (u, source) => { const hit = Object.entries(u?.checks || {}).filter(([s]) => R.sourceOf(s) === source).map(([, at]) => Date.parse(at)).filter(Number.isFinite); return hit.length ? Math.max(...hit) : null; };
	const detecting = [...new Set(String(f.source || '').toLowerCase().split('+').filter(t => t && t !== 'cache' && !ENRICHMENT_SOURCES.has(t)).map(R.sourceOf))]
		.filter(source => Object.keys(unit.checks || {}).some(s => R.sourceOf(s) === source) || Object.keys(before?.checks || {}).some(s => R.sourceOf(s) === source));
	if (!detecting.length) {
		const now = Date.parse(unit.at || ''), then = Date.parse(before?.at || '');
		return !added && Number.isFinite(now) && Number.isFinite(then) && now < then;
	}
	for (const source of detecting) {
		const now = date(unit, source), then = date(before, source);
		if (now == null) return true;
		if (!added && then != null && now < then) return true;
	}
	return false;
}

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
		return activeWarnings.some(gapWarning) ||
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
	const reversePairs = new Map([...cve.pairs].map(([a, b]) => [b, a]));
	const table = tableCollectors([baseDoc, curDoc]), baseIndex = checkIndex(baseDoc), curIndex = checkIndex(curDoc);
	const nowCtx = { table, index: curIndex, otherIndex: baseIndex, gaps: savedDataGaps(curDoc) };
	const thenCtx = { table, index: baseIndex, otherIndex: curIndex, gaps: savedDataGaps(baseDoc) };
	const undecidableNow = undecidableScopes(curDoc), undecidableBefore = undecidableScopes(baseDoc);
	// Documents with a verification: a removal is settled unit by unit (unitGap); the warnings no longer decide.
	const unitCtx = (doc, other) => ({ units: unitIndex(doc), otherUnits: unitIndex(other), failed: failedTargets(doc), unresolved: unresolvedPackages(doc, other) });
	const unitNow = unitCtx(curDoc, baseDoc), unitThen = unitCtx(baseDoc, curDoc);
	cve.unassessed = cve.removed.filter(f => {
		const artifact = f.dep?.artifactTargetId;
		if (curDoc.verification) {
			if ((f.applicationIds || []).some(id => incompleteApps.has(id))) return true;
			if (undecided(curDoc, undecidableNow, f, artifact ? cve.pairs.get(artifact) || null : null)) return true;
			if (excluded(excludedNow, f)) return true;
			if (artifact && !cve.pairs.has(artifact)) return true;
			const gap = unitGap(curDoc, baseDoc, f, artifact ? cve.pairs.get(artifact) : null, artifact || null, unitNow);
			if (gap !== null) return gap;
			// A finding no unit carries (a product, vendored JavaScript): the checks of its target decide.
			return artifact ? artifactSourceGap(curDoc, cve.pairs.get(artifact), f) || olderAndroidCheck(curDoc, cve.pairs.get(artifact), baseDoc, artifact, f) : false;
		}
		if (globalGap || (f.applicationIds || []).some(id => incompleteApps.has(id))) return true;
		if (undecided(curDoc, undecidableNow, f, artifact ? cve.pairs.get(artifact) || null : null)) return true;
		if (excluded(excludedNow, f) || concerns(limitedSince, f)) return true;
		if ((!artifact || cve.pairs.has(artifact)) && offlineEvidenceGap(curDoc, baseDoc, f, artifact ? cve.pairs.get(artifact) : null, artifact || null, nowCtx)) return true;
		// Gone because nothing that covers its package checked it this time: not resolved.
		if ((!artifact || cve.pairs.has(artifact)) && neverChecked(curDoc, artifact ? cve.pairs.get(artifact) : null, f)) return true;
		if (!artifact) return false;
		const target = cve.pairs.get(artifact);
		if (!target) return true;
		return artifactSourceGap(curDoc, target, f) || olderAndroidCheck(curDoc, target, baseDoc, artifact, f);
	});
	cve.unassessedAdded = cve.added.filter(f => {
		if (baseDoc.verification) {
			const artifact = f.dep?.artifactTargetId;
			if ((f.applicationIds || []).some(id => baselineIncompleteApps.has(id))) return true;
			if (undecided(baseDoc, undecidableBefore, f, artifact ? reversePairs.get(artifact) || null : null)) return true;
			if (excluded(excludedBefore, f)) return true;
			if (artifact && !reversePairs.has(artifact)) return false;
			const gap = unitGap(baseDoc, curDoc, f, artifact ? reversePairs.get(artifact) : null, artifact || null, unitThen, true);
			if (gap !== null) return gap;
			return artifact ? artifactSourceGap(baseDoc, reversePairs.get(artifact), f) : false;
		}
		if (baselineGap || (f.applicationIds || []).some(id => baselineIncompleteApps.has(id))) return true;
		if (undecided(baseDoc, undecidableBefore, f, f.dep?.artifactTargetId ? reversePairs.get(f.dep.artifactTargetId) || null : null)) return true;
		if (excluded(excludedBefore, f) || concerns(limitedBefore, f)) return true;
		const artifact = f.dep?.artifactTargetId;
		if ((!artifact || reversePairs.has(artifact)) && offlineEvidenceGap(baseDoc, curDoc, f, artifact ? reversePairs.get(artifact) : null, artifact || null, thenCtx)) return true;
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
	// The categories below read their targets as the CVEs do.
	if (cve.unassessed.length) {
		const unassessed = new Set(cve.unassessed);
		cve.removed = cve.removed.filter(f => !unassessed.has(f));
	}
	// End of life, deprecation, newer versions, licenses: a removal is a resolution only when the current
	// document could have reported it. Not when a failure left it incomplete, the lane did not run or had
	// no data (an end-of-life lookup without lifecycle data, offline included), or the same package/version
	// is still there: a version does not stop being at end of life, deprecated or outdated, nor change its
	// license, so its disappearance is a gap of the data (or of the options), not a change made.
	// A new one needs no such care: a version reaches its end of life, a newer version or a deprecation
	// comes out, while it stays where it is.
	const category = (name, keyFn) => {
		const d = diffCategory(baseDoc[name], curDoc[name], keyFn, pairs);
		const silent = categorySilent(curDoc, baseDoc, name), silentBefore = categorySilent(baseDoc, curDoc, name);
		// Still there, and not reported in this category under another key (an end of life whose status changed).
		const still = presentPackages(curDoc), shown = new Set((curDoc[name] || []).filter(f => f?.dep).map(f => [f.dep.artifactTargetId || '', depIdentity(f)].join(SEP)));
		const there = f => { const id = [f.dep?.artifactTargetId ? pairs.get(f.dep.artifactTargetId) || '' : '', depIdentity(f)].join(SEP); return still.has(id) && !shown.has(id); };
		d.unassessed = d.removed.filter(f => globalGap || silent || there(f));
		d.unassessedAdded = d.added.filter(() => baselineGap || silentBefore);
		if (d.unassessed.length) { const u = new Set(d.unassessed); d.removed = d.removed.filter(f => !u.has(f)); }
		if (d.unassessedAdded.length) { const u = new Set(d.unassessedAdded); d.added = d.added.filter(f => !u.has(f)); }
		return d;
	};
	return {
		cve,
		eol: category('eol', eolKey),
		obsolete: category('obsolete', depIdentity),
		outdated: category('outdated', depIdentity),
		licenses: category('licenses', depIdentity),
	};
}

// The package/versions a document shows (by target): every finding's, and offline or not, every
// package/version its checked-coordinates table holds.
function presentPackages(doc) {
	const out = new Set();
	for (const name of ['cve', 'eol', 'obsolete', 'outdated', 'licenses']) for (const f of doc?.[name] || []) if (f?.dep) out.add([f.dep.artifactTargetId || '', depIdentity(f)].join(SEP));
	for (const c of doc?.freshness?.coordinates || []) {
		const id = String(c?.id || ''), at = id.lastIndexOf('@');
		if (at > 0) out.add([c.artifactTargetId || '', `${c.ecosystem || ''}${SEP}${id.slice(0, at)}${SEP}${id.slice(at + 1)}`].join(SEP));
	}
	return out;
}
// A category `doc` could not report: its lane did not run (an option the other document did not have), or
// had no data (end of life: a lookup without lifecycle data, saved data missing or refused offline).
function categorySilent(doc, other, name) {
	const config = doc?.provenance?.configuration || {}, otherConfig = other?.provenance?.configuration || {};
	if (name === 'licenses' && config.licenses === false && otherConfig.licenses === true) return true;
	if (name !== 'eol') return false;
	if (config.eol === false && otherConfig.eol !== false) return true;
	const eolSource = x => /^(eol|endoflife)/i.test(String(x?.source || ''));
	return (doc?.warnings || []).some(eolSource) || (doc?.provenance?.notices || []).some(eolSource) || (doc?.provenance?.freshnessNotices || []).some(eolSource)
		|| (doc?.freshness?.savedData || []).some(eolSource);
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
		unchanged: (diff[c]?.unchanged || []).length, unassessed: (diff[c]?.unassessed || []).length, unassessedAdded: (diff[c]?.unassessedAdded || []).length });
	return {
		cve: { ...cat("cve"), unassessedAdded: (diff.cve?.unassessedAdded || []).length, unassessedAddedProduction: (diff.cve?.unassessedAdded || []).filter(isProductionCve).length, addedProduction: newProductionCveCount(diff), addedBySeverity },
		eol: cat("eol"),
		obsolete: cat("obsolete"),
		outdated: cat("outdated"),
		licenses: cat("licenses"),
	};
}

module.exports = { diffFindings, summarizeDiff, findingKey, eolKey, depIdentity, newProductionCveCount, isProductionCve, validateFindingsDocument, baselineProjectWarning };
