/**
 * lib/providers/osv/query.js — query OSV.dev for Maven-ecosystem vulnerabilities.
 *
 * OSV.dev (Google + GitHub Security Lab) aggregates CVE + GHSA data and
 * maintains a curated Maven-coordinate mapping. For Maven recall this is
 * vastly better than the raw CVEProject feed (which lacks packageName
 * fields on pre-2024 CVEs).
 *
 * API: https://google.github.io/osv.dev/post-v1-querybatch/
 *   POST /v1/querybatch  with up to 1000 queries
 *   POST /v1/query       for a single dep
 *   GET  /v1/vulns/{id}  to fetch full details
 *
 * Cached responses live in ~/.fad-checker/osv-cache/ for 4h.
 *
 * @author: N.BRAUN
 * @email: pp9ping@gmail.com
 */
const fs = require("fs");
const path = require("path");
const os = require("os");

const OSV_CACHE_DIR = path.join(require("../../cache/directory").getCacheDir(), "osv-cache");
const OSV_BASE = "https://api.osv.dev";
const BATCH_SIZE = 800;          // OSV limit is 1000; stay under for safety

/**
 * A cache FILENAME, never a path. The version was interpolated raw until a package-lock v1
 * entry for a URL-installed dep ("version": "https://registry.npmjs.org/x/-/x-0.12.5.tgz")
 * turned it into a nested path and killed the scan on ENOENT mid-step. Anything that is not
 * safe in a single segment is collapsed — which also means a version can never walk out of
 * the cache directory. `_` is not used as the replacement for `v` because a version legally
 * contains `_`; `%` keeps distinct versions distinct.
 */
function cacheKey(g, a, v, ecosystem = "maven") {
	const tuple = JSON.stringify([ecosystem, g || "", a || "", String(v == null ? "" : v)]);
	return `query-${require('node:crypto').createHash('sha256').update(tuple).digest('hex')}.json`;
}

const SEVERITY_ALIASES = { MODERATE: "MEDIUM", IMPORTANT: "HIGH", SEVERE: "HIGH", INFO: "LOW" };

function normalizeSeverity(s) {
	const up = String(s || "").toUpperCase();
	return SEVERITY_ALIASES[up] || up;
}

const severityFromScore = score => require("../../findings/severity").severityFromScore(score, "UNKNOWN");

// Compute a CVSS v3.0/3.1 base score from its vector string. Returns null for
// non-v3 vectors (v2/v4) or anything unparseable. OSV stores the *vector* in
// `severity[].score` for CVSS_V3 — there is NO bare base number to read, so the
// old "first number in the string" approach extracted the VERSION ("3.1") as the
// score, mislabelling HIGH findings as ~low everywhere downstream (SARIF
// security-severity, priority banding, SBOM/CSAF ratings).
function cvss3BaseScore(vector) {
	const v = String(vector || "");
	if (!/^CVSS:3\.[01]\//.test(v)) return null;
	const p = {};
	for (const kv of v.split("/").slice(1)) {
		const [k, val] = kv.split(":");
		if (k && val) p[k] = val;
	}
	const AV = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 }[p.AV];
	const AC = { L: 0.77, H: 0.44 }[p.AC];
	const UI = { N: 0.85, R: 0.62 }[p.UI];
	const scopeChanged = p.S === "C";
	const PR = scopeChanged
		? { N: 0.85, L: 0.68, H: 0.5 }[p.PR]
		: { N: 0.85, L: 0.62, H: 0.27 }[p.PR];
	const imp = { H: 0.56, L: 0.22, N: 0 };
	const C = imp[p.C], I = imp[p.I], A = imp[p.A];
	if ([AV, AC, UI, PR, C, I, A].some(x => x == null)) return null;
	const iss = 1 - (1 - C) * (1 - I) * (1 - A);
	const impact = scopeChanged ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15) : 6.42 * iss;
	if (impact <= 0) return 0;
	const exploit = 8.22 * AV * AC * PR * UI;
	const base = Math.min(scopeChanged ? 1.08 * (impact + exploit) : impact + exploit, 10);
	return Math.ceil(base * 10) / 10; // CVSS roundup to one decimal
}

/**
 * Best CVSS info from an OSV vuln: { score, vector, version } (version like "3.1").
 * Every entry is read: the first SCORABLE one wins (v3.x vector or bare number). Ubuntu
 * lists CVSS_V4 first, then CVSS_V3 — stopping at the unscorable v4 lost the v3 score
 * (UBUNTU-CVE-2025-6965 came out UNKNOWN). With nothing scorable, the first CVSS vector
 * is still returned as evidence, with a null score (no v4 score is invented).
 */
function cvssInfoFromVuln(vuln) {
	let unscored = null;
	for (const s of vuln.severity || []) {
		const str = String(s.score || "");
		const mver = str.match(/^CVSS:(\d\.\d)\//);
		if (mver) {
			const version = mver[1];
			const score = (version === "3.0" || version === "3.1") ? cvss3BaseScore(str) : null;
			if (score != null) return { score, vector: str, version };
			if (!unscored) unscored = { score: null, vector: str, version };
			continue;
		}
		const mnum = str.match(/^\s*(\d+(\.\d+)?)\s*$/); // a bare numeric score ("9.8")
		if (mnum) return { score: parseFloat(mnum[1]), vector: null, version: null };
	}
	return unscored || { score: null, vector: null, version: null };
}

// A distribution's own qualitative rating in severity[] (e.g. { type: "Ubuntu", score: "medium" }).
// Only the four standard bands are taken; "negligible"/"untriaged" stay UNKNOWN.
function qualitativeSeverityFromVuln(vuln) {
	for (const s of vuln.severity || []) {
		if (/^CVSS/i.test(String(s.type || ""))) continue;
		const label = normalizeSeverity(String(s.score || "").trim());
		if (["CRITICAL", "HIGH", "MEDIUM", "LOW"].includes(label)) return label;
	}
	return null;
}

/** Map an OSV vuln to { severity, score }. */
function severityFromOsv(vuln) {
	const direct = vuln.database_specific?.severity;
	const { score } = cvssInfoFromVuln(vuln);
	if (direct) return { severity: normalizeSeverity(direct), score };
	if (score != null) return { severity: severityFromScore(score), score };
	const qualitative = qualitativeSeverityFromVuln(vuln);
	if (qualitative) return { severity: qualitative, score: null };
	return { severity: "UNKNOWN", score: null };
}

function scoreFromVuln(vuln) { return cvssInfoFromVuln(vuln).score; }

/**
 * Pick the fix version to recommend from OSV's affected ranges. A multi-branch advisory
 * (e.g. Tomcat fixed in 9.0.118, 10.1.55 AND 11.0.22) lists one `fixed` per branch — the
 * old code returned the FIRST, which for an 11.0.21 dep meant "upgrade to 9.0.118", i.e. a
 * DOWNGRADE. Instead pick the smallest fix strictly ABOVE the current version: that's the
 * next patched release on the dep's own branch. If none is greater (the branch has no
 * published fix, or the dep is already patched), return null rather than suggest a downgrade.
 */
function fixVersionFromOsv(vuln, depKey, depVersion) {
	const { compareMavenVersions } = require("../../codecs/maven/version");
	const fixes = [];
	for (const a of vuln.affected || []) {
		const name = a.package?.name?.toLowerCase();
		if (name && name !== depKey.toLowerCase()) continue;
		for (const r of a.ranges || []) {
			for (const ev of r.events || []) {
				if (ev.fixed) fixes.push(String(ev.fixed));
			}
		}
	}
	if (!fixes.length) return null;
	const cmp = (x, y) => { try { return compareMavenVersions(x, y); } catch { return String(x).localeCompare(String(y)); } };
	const sorted = [...fixes].sort(cmp);
	if (!depVersion) return sorted[0]; // no current version to compare against → lowest published fix
	const upgrades = sorted.filter(f => cmp(f, depVersion) > 0);
	return upgrades.length ? upgrades[0] : null;
}

/** The fix on the dep's OWN branch (see maven-version#branchFixFromOsvEvents). → { branchFix } | {} */
function branchFixFromOsv(vuln, depKey, depVersion) {
	if (!depVersion) return {};
	const { branchFixFromOsvEvents } = require("../../codecs/maven/version");
	for (const a of vuln.affected || []) {
		const name = a.package?.name?.toLowerCase();
		if (name && name !== String(depKey).toLowerCase()) continue;
		for (const r of a.ranges || []) {
			if (r.type && r.type !== "ECOSYSTEM" && r.type !== "SEMVER") continue;
			const f = branchFixFromOsvEvents(String(depVersion), r.events);
			if (f) return { branchFix: f };
		}
	}
	return {};
}

/** The orderings used only to verify a proposed remediation; null: the ecosystem's own of ./db. */
function fixComparator(ecosystem) {
	return ecosystem === 'PyPI' ? (a,b)=>{
		const pep = require('@renovatebot/pep440');
		if ([a,b].some(v=>typeof v !== 'string' || v.length>255 || /\d{16}/.test(v) || !pep.valid(v))) return null;
		return pep.compare(a,b);
	} : ecosystem === 'Packagist' ? (a,b)=>{
		if ([a,b].some(v=>typeof v !== 'string' || v.length>255 || /\d{16}/.test(v))) return null;
		return require('../packagist/audit').cmpComposerVersions(a,b);
	} : null;
}

function fixForDependency(dep, vuln, { source } = {}) {
	const maven=dep.ecosystem === 'maven' || dep.ecosystem === 'gradle';
	const ecosystem=osvEcosystemFor(dep);
	if (!maven && !['npm','Go','RubyGems','PyPI','Packagist','crates.io'].includes(ecosystem)) return {fixVersion:null};
	const {compareSemver,vulnVerdict,rangeVerdict,packageKey}=require('./db');
	const name=osvPkgName(dep);
	const affected=(vuln.affected || []).filter(a=>a?.package?.ecosystem===ecosystem &&
		(maven ? a.package.name===name : packageKey(a.package.name,ecosystem)===packageKey(name,ecosystem)));
	// Use these additional orderings only to verify a proposed remediation.
	const compareVersion = fixComparator(ecosystem);
	const compare=maven ? (a,b)=>{
		// Maven's comparator uses Numbers for numeric components. Never replace
		// an indeterminate comparison with lexical ordering or a rounded number.
		if (!a || !b || /\$\{|\d{16}/.test(a) || /\$\{|\d{16}/.test(b)) return null;
		try { return require('../../codecs/maven/version').compareMavenVersions(a,b); } catch { return null; }
	} : compareVersion || (ecosystem === 'RubyGems' ? require('../../codecs/ruby/version').compareRubyVersions : compareSemver);
	if (!affected.length || !dep.version || compare(String(dep.version),String(dep.version)) !== 0) return {fixVersion:null};
	const candidates=[];
	for(const a of affected) for(const r of (Array.isArray(a.ranges) ? a.ranges : [])) for(const event of (Array.isArray(r?.events) ? r.events : []))
		if(['ECOSYSTEM','SEMVER'].includes(r.type) && typeof event?.fixed==='string' && compare(event.fixed,String(dep.version)) > 0) candidates.push(event.fixed);
	// Reviewed VV records may prove individual safe versions without proving a
	// continuous range. Never apply this extension to third-party OSV records.
	const exact = new Set();
	if (source === 'vigievuln') for (const a of affected) {
		if (a.database_specific?.vigievuln_partial_versions !== true) continue;
		for (const v of Array.isArray(a.database_specific.unaffected_versions) ? a.database_specific.unaffected_versions : []) {
			if (typeof v === 'string' && compare(v, String(dep.version)) > 0) { candidates.push(v); exact.add(v); }
		}
	}
	candidates.sort((a,b)=>compare(a,b));
	// A negative must cover every applicable entry, not only the entry that
	// supplied the candidate. In particular unknown/conflicting evidence fails.
	// The last affected version of the range that holds this one: what an advisory without a fixed version still says.
	const through=[...new Set(affected.flatMap(a=>Array.isArray(a.ranges) ? a.ranges : [])
		.filter(r=>['ECOSYSTEM','SEMVER'].includes(r?.type) && rangeVerdict(String(dep.version),r,ecosystem,compareVersion)===true)
		.map(r=>(r.events || []).map(e=>e?.last_affected).filter(v=>typeof v==='string' && compare(v,String(dep.version))>=0).sort((a,b)=>compare(a,b))[0]).filter(Boolean))];
	const fixed=candidates.find(v=>vulnVerdict(v,{affected},ecosystem,{source,compareVersion})===false) || null;
	const evidence = fixed && exact.has(fixed) ? {fixEvidence:'explicit-unaffected-version'} : {};
	if (!maven || !fixed) return {fixVersion:fixed,...evidence,...(!fixed && through.length ? {affectedThrough:through} : {})};
	for(const a of affected) for(const r of (Array.isArray(a.ranges) ? a.ranges : [])) {
		if (rangeVerdict(String(dep.version),r,ecosystem)!==true) continue;
		const branch=branchFixFromOsv({affected:[{...a,ranges:[r]}]},name,dep.version).branchFix;
		if (branch?.fixed && compare(branch.fixed,fixed)===0)
			return {fixVersion:fixed,branchFix:{fixed},...evidence};
	}
	// last_affected only names an affected boundary. It does not identify a
	// concrete release whose safety can be checked against all other ranges.
	return {fixVersion:fixed,...evidence};
}

/** Pick the best CVE id from an OSV vuln (prefer CVE-* aliases over GHSA-*). */
function pickPrimaryId(vuln) {
	if (vuln.id?.startsWith("CVE-")) return vuln.id;
	const cveAlias = (vuln.aliases || []).find(a => a.startsWith("CVE-"));
	return cveAlias || vuln.id;
}

// OSV ecosystem name per codec id. OSV.dev natively supports all of these.
const OSV_ECO = { maven: "Maven", npm: "npm", yarn: "npm", nuget: "NuGet", composer: "Packagist", pypi: "PyPI", go: "Go", ruby: "RubyGems", cargo: "crates.io" };

/** OSV ecosystem string for a dep, derived from its codec id. */
function osvEcosystemFor(dep) { return dep.ecosystem === "cpp" ? null : OSV_ECO[dep.ecosystem] || "Maven"; }

/** Build the OSV package-name key for a dep — delegated to the dep's codec. */
function osvPkgName(dep) {
	const { getCodec } = require("../../codecs");
	const c = getCodec(dep.ecosystem);
	if (c) return c.osvPackageName(dep);
	// Fallback historique si le codec est introuvable.
	return dep.ecosystem === "npm" ? dep.artifactId : `${dep.groupId}:${dep.artifactId}`;
}

// The affected entries of the package, kept for the questions asked later about its other versions.
function affectsOf(dep, vuln, { source, fixed } = {}) {
	const ecosystem = osvEcosystemFor(dep);
	if (!['Maven', 'npm', 'Go', 'RubyGems', 'PyPI', 'Packagist', 'crates.io', 'NuGet'].includes(ecosystem)) return {};
	const { packageKey } = require('./db'), name = osvPkgName(dep);
	const affected = (vuln.affected || []).filter(a => a?.package?.ecosystem === ecosystem && (ecosystem === 'Maven' ? a.package.name === name : packageKey(a.package.name, ecosystem) === packageKey(name, ecosystem)))
		.map(a => ({ package: a.package, versions: Array.isArray(a.versions) ? a.versions : [], ranges: (Array.isArray(a.ranges) ? a.ranges : []).filter(r => r?.type !== 'GIT'), ...(source === 'vigievuln' ? { database_specific: a.database_specific } : {}) }));
	// A Go major version is a module of its own (…/v2, …/v3): no fix for the installed one, but the advisory names it for a later one.
	const major = ecosystem === 'Go' && /^(.+?)(?:\/v(\d+))?$/.exec(name), later = [];
	if (major && !fixed) for (const a of vuln.affected || []) {
		const other = a?.package?.ecosystem === 'Go' && /^(.+?)(?:\/v(\d+))?$/.exec(a.package.name || '');
		if (!other || other[1] !== major[1] || Number(other[2] || 1) <= Number(major[2] || 1)) continue;
		const last = (a.ranges || []).flatMap(r => r?.type === 'GIT' ? [] : r?.events || []).map(e => e?.fixed).filter(v => typeof v === 'string').sort((x, y) => require('./db').compareSemver(x, y) || 0).at(-1);
		if (last) later.push({ branch: 'v' + other[2], version: last });
	}
	const elsewhere = later.length ? { laterBranchFix: { branch: 'v' + (major[2] || 1), eol: null, fixes: later } } : {};
	return affected.length ? { ...elsewhere, _affects: [{ kind: 'osv', ecosystem, affected, ...(source ? { source } : {}) }] } : {};
}

/** Convert one OSV vuln to vigievuln match shape. */
function vulnToMatch(dep, vuln, opts = {}) {
	const id = pickPrimaryId(vuln);
	const { severity, score } = severityFromOsv(vuln);
	const cvss = cvssInfoFromVuln(vuln);
	const fix = fixForDependency(dep, vuln, opts);
	// `details` (long markdown) is the substantive description; `summary` is just the title.
	// We keep them both: summary as headline, details as body.
	const summary = (vuln.summary || "").trim();
	const details = (vuln.details || "").trim();
	let description = "";
	if (summary && details && !details.toLowerCase().startsWith(summary.toLowerCase())) {
		description = `${summary}\n\n${details}`;
	} else if (details) {
		description = details;
	} else {
		description = summary;
	}
	// Keep up to 2000 chars — enough for full advisory text without bloating the report.
	if (description.length > 2000) description = description.slice(0, 2000) + "…";
	// Categorise OSV references: ADVISORY / FIX / REPORT / WEB / PACKAGE / ARTICLE / EVIDENCE
	const refs = (vuln.references || []).map(r => ({ type: String(r.type || "WEB").toUpperCase(), url: r.url }));
	const weaknessIds = vuln.database_specific?.cwe_ids;
	const cwes = Array.isArray(weaknessIds) ? [...new Set(weaknessIds
		.filter(id => typeof id === "string" && /^CWE-[1-9]\d*$/i.test(id)).map(id => id.toUpperCase()))] : [];
	return {
		dep,
		cve: {
			id,
			severity,
			score,
			...(cvss.vector ? { cvssVector: cvss.vector } : {}),
			...(cvss.version ? { cvssVersion: `CVSS:${cvss.version}` } : {}),
			description,
			summary,
			// The id of the advisory this summary comes from: NVD's text later replaces
			// the description, and the two can describe different products of one CVE.
			...(summary ? { summarySource: vuln.id } : {}),
			...fix,
			fixEvaluation: fix.fixVersion ? 'verified' : 'unknown',
			...affectsOf(dep, vuln, { ...opts, fixed: fix.fixVersion }),
			ghsa: (vuln.aliases || []).find(a => a.startsWith("GHSA-")) || (vuln.id?.startsWith("GHSA-") ? vuln.id : null),
			published: vuln.published || null,
			modified: vuln.modified || null,
			osvRefs: refs,
			...(cwes.length ? {cwes} : {}),
			aliases: id !== vuln.id ? [...new Set([...(vuln.aliases || []), vuln.id])] : vuln.aliases || [],
			sourceAdvisoryId: vuln.id,
		},
		source: "osv",
		confidence: "exact",
	};
}

const validVulnId = id => typeof id === "string" && /^[A-Za-z0-9][A-Za-z0-9._+-]{0,255}$/.test(id);
function incompleteOsv(message) {
	const error = new Error(`OSV coverage incomplete: ${message}`);
	error.code = "OSV_INCOMPLETE";
	return error;
}

// Preserve the collection time supplied by a proxy instead of presenting a
// stale snapshot as freshly observed. A proxy without a date is unknown-age.
function observation(response) {
	const headers = response?.headers;
	const status = headers?.get?.('x-fad-proxy');
	const stamp = Date.parse(headers?.get?.('x-fad-proxy-fetched-at') || '');
	const isProxy = require('..').hasProxyRoute();
	const valid = Number.isFinite(stamp) && stamp > 0 && stamp <= Date.now() + 300000;
	const reason=headers?.get?.('x-fad-proxy-reason'), rawStatus=headers?.get?.('x-fad-proxy-refresh-status'), refreshStatus=/^[45]\d\d$/.test(rawStatus||'') ? Number(rawStatus) : null;
	const refreshFailure=reason==='refresh-failed' || refreshStatus ? {reason:reason==='refresh-failed'?'refresh-failed':'http-error',...(refreshStatus?{status:refreshStatus}:{})} : null;
	return { fetchedAt: valid ? stamp : isProxy ? 1 : Date.now(), stale: status === 'stale' || (isProxy && (!valid || Date.now()-stamp >= require('../../cache/policy').DEFAULT_TTL_MS)), ...(refreshFailure?{refreshFailure}:{}) };
}

// querybatch can paginate EACH query independently. An empty object is a valid
// no-findings result; a missing result, an error or an unfinished page is not.
// savedCopy: every query of the batch has a saved consultation that answers if OSV does not (one capped attempt).
async function fetchBatchPages(batch, fetcher, onFailure, {savedCopy = false} = {}) {
	const results = batch.map(() => ({ vulns: [], fetchedAt: Date.now(), stale: false, complete: false }));
	let pending = batch.map((query, index) => ({ query, index, seen: new Set() }));
	while (pending.length) {
		let items, observed;
		try {
			const res = await require("..").getResource("osv", "packages", {
				queries: pending.map(({ query }) => ({
					ecosystem: query.package.ecosystem, name: query.package.name, version: query.version,
					...(query.page_token ? { page_token: query.page_token } : {}),
				})),
			}, { fetcher, forceRefresh:true, savedCopy, headers: { "User-Agent": "vigievuln-osv" } });
			if (!res.ok) throw incompleteOsv(`querybatch ${require("..").failureText(res)}`);
			observed = observation(res);
			items = (await res.json())?.results;
			if (!Array.isArray(items) || items.length !== pending.length)
				throw incompleteOsv("querybatch returned a missing or truncated result list");
		} catch (error) {
			onFailure(error.message);
			break;
		}
		const next = [];
		for (let i = 0; i < pending.length; i++) {
			const item = items[i], slot = pending[i], result = results[slot.index];
			if (!item || typeof item !== "object" || Array.isArray(item) || item.error
				|| (item.vulns !== undefined && (!Array.isArray(item.vulns) || !item.vulns.every(v => validVulnId(v?.id))))) {
				onFailure("querybatch returned an invalid result");
				continue;
			}
			result.fetchedAt = Math.min(result.fetchedAt, observed.fetchedAt);
			result.stale ||= observed.stale;
			if (observed.refreshFailure) result.refreshFailure = observed.refreshFailure;
			result.vulns.push(...(item.vulns || []));
			result.answered = true;
			const token = item.next_page_token;
			if (!token) {
				result.complete = true;
			} else if (typeof token !== "string" || slot.seen.has(token) || slot.seen.size >= 1000) {
				onFailure("invalid or repeated pagination token");
			} else {
				slot.seen.add(token);
				next.push({ ...slot, query: { ...slot.query, page_token: token } });
			}
		}
		pending = next;
	}
	return results;
}

function staleSeverity(observation, offline, maxAgeMs) {
	const p=observation?.provenance||observation||{};
	const failure=p.refreshFailure || p.refreshError || p.error || Number(p.status)>=400 || p.reason==='refresh-failed';
	const date=Number(observation?.fetchedAt), policyExceeded=Number.isFinite(maxAgeMs) && maxAgeMs>0 && (!Number.isFinite(date) || date<=1 || date>Date.now() || Date.now()-date>maxAgeMs);
	return !failure && !policyExceeded ? 'info' : undefined;
}
// One saved consultation per package makes one notice per package: thousands on an
// offline scan. They are summarised per source and severity, with the oldest date.
function emitStaleSummary(staleWarnings,{source,label,offline,queryTtlMs,onWarning}) {
	for(const severity of [undefined,'info']) {
		const group=staleWarnings.filter(w=>w.severity===severity);
		if(!group.length)continue;
		const dates=group.flatMap(w=>w.message.match(/\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z/g)||[]).sort();
		if(severity==='info') {
			const oldestFetchedAt=dates[0]||null, unknownAgeCount=group.filter(w=>w.message.includes('unknown age')).length;
			onWarning?.({type:'cache-freshness',severity:'info',source,count:group.length,oldestFetchedAt,unknownAgeCount,queryTtlMs,
				message:`${label}: saved consultations were used${offline ? ' offline' : ''}${oldestFetchedAt ? `; oldest known collection ${oldestFetchedAt}` : ''}${unknownAgeCount ? '; some collection dates are unknown' : ''}.`});
		// Offline the saved data is all there is: a failed refresh it records, or an age past
		// --max-advisory-age, is a limit folded into the one freshness warning (lib/scan/freshness.js).
		} else if(group.length===1)onWarning?.({...group[0],...require('../../cache/policy').savedDataNote(offline,source,'stale')});
		else {
			const age=dates.length ? ` Oldest saved data: ${dates[0]}.` : '';
			const older=group.some(w=>w.message.includes('predates')) ? ' A response predates a newer saved consultation.' : '';
			onWarning?.({type:'source-stale',source,count:group.length,...require('../../cache/policy').savedDataNote(offline,source,'stale'),message:`${label}: ${group.length} freshness notices; cached advisory data is used${offline ? ' offline' : ''}.${age}${older}`});
		}
	}
}
async function queryBatch(deps, opts = {}) {
	deps = deps.filter(d => osvPkgName(d));
	if (!deps.length) return [];
	const cpp = deps.filter(d => d.ecosystem === 'cpp');
	if (cpp.length) return [...await queryBatch(deps.filter(d => d.ecosystem !== 'cpp'), opts),
		...await require('./repository-query').queryRepositoryDeps(cpp, opts)];
	const { offline, fetcher = globalThis.fetch, onProgress, onWarning, queryTtlMs = 4 * 3600 * 1000 } = opts;
	const root = opts.cacheDir || require('../../cache/directory').getCacheDir();
	const store = opts.store || require('../../advisories/store').openAdvisoryStore({cacheDir:root});
	try {
	const tuple = d => ({source:'osv', ecosystem:osvEcosystemFor(d), name:osvPkgName(d), version:String(d.version).trim()});
	const views = [], pending = [], output = new Array(deps.length), warnings = [], reviewedFreshnessNotices = new Set(), reviewedStale = [], refused = new Map();
	const partial = new Map();
	const warn = (type, message, severity, extra) => warnings.push({type,message,...(severity ? {severity} : {}),...extra});
	// A Go standard library advisory whose functions are all absent from the binary is set aside (./go-functions).
	const absentFunctions = [], goFunctions = require('./go-functions');
	const matchOf = (dep, vuln) => {
		const verdict = goFunctions.functionVerdict(dep, vuln);
		if (verdict?.present === false) { absentFunctions.push({dep, vuln, verdict}); return null; }
		const match = vulnToMatch(dep, vuln);
		if (verdict?.present) match.cve.applicabilityEvidence = [...(match.cve.applicabilityEvidence || []),
			{kind:'go-functions', evidence:{binaryPath:dep.binaryEvidence?.binaryPath || null, functions:verdict.functions.slice(0, 20)}}];
		return match;
	};
	for (let i=0; i<deps.length; i++) {
		const q=tuple(deps[i]);
		let view=store.getPackageView(q,{ttlMs:queryTtlMs});
		// --max-advisory-age: a saved consultation older than the bound is no answer, offline or as the
		// fallback of a failed refresh: the package is as if never consulted (its saved ranges are not read).
		if(view.query && !require('../../cache/policy').withinMaxAge(view.query.fetchedAt)){refused.set(`${q.name}@${q.version}`,view.query.fetchedAt);view={query:null,coverage:null,records:[],queryRecords:[],querySuperseded:false};}
		views[i]=view;
		// --reuse-cache: a complete saved consultation past its lifetime is used (its date is stated), not asked again.
		const reused = view.query && !view.query.fresh && view.query.complete && !view.query.provenance?.stale && !view.query.provenance?.refreshFailure && require('../../cache/policy').reuseSaved(view.query.fetchedAt);
		if (!offline && (opts.forceUpdate || require('../../cache/policy').shouldForceUpdate() || !view.query || (!view.query.fresh && !reused) || require('../../cache/policy').pastMaxAge(view.query.fetchedAt,Date.now(),'osv') || view.querySuperseded)) pending.push({index:i, tuple:q});
	}
	if (pending.length) {
	  try {
		const fetched=[];
		const reportFailure = message => {
			if (!opts.allowStaleFallback) throw incompleteOsv(message);
			warn('source-unavailable', `OSV: refresh failed; coverage is incomplete (${message}).`);
		};
		for (let i=0;i<pending.length;i+=BATCH_SIZE) {
			if (onProgress) onProgress(Math.floor(i/BATCH_SIZE)+1,Math.ceil(pending.length/BATCH_SIZE));
			const part=pending.slice(i,i+BATCH_SIZE);
			const results=await fetchBatchPages(part.map(({tuple:q})=>({package:{ecosystem:q.ecosystem,name:q.name},version:q.version})),fetcher,reportFailure,
				{savedCopy:part.every(({index})=>views[index].query?.complete)});
			fetched.push(...results);
		}
		const ids=[...new Set(fetched.flatMap(x=>x.vulns.map(v=>v.id)))], details=new Map(), failures=[];
		let cursor=0,done=0;
		await Promise.all(Array.from({length:Math.min(10,ids.length)},async()=>{
			while(cursor<ids.length) {
				const id=ids[cursor++];
				try {
					const existing=store.getRecord('osv',id);
					if (existing?.provenance?.origin === require('..').resourceOrigin() && !existing.provenance.stale && !existing.document?.withdrawn && require('../../cache/policy').usableAge(existing.fetchedAt) && !require('../../cache/policy').pastMaxAge(existing.fetchedAt,Date.now(),'osv',true) && require('../../cache/record-freshness').stableRecord('osv',existing.document,opts)) { details.set(id,{body:existing.document,fetchedAt:existing.fetchedAt,stale:false,reusedStable:true}); if(onProgress)onProgress(++done,ids.length); continue; }
					const r=await require('..').getResource('osv','vuln',{id},{fetcher,forceRefresh:true,headers:{'User-Agent':'vigievuln-osv'}});
					if (!r.ok) throw Error(`HTTP ${r.status}`);
					const body=await r.json(); if (body?.id!==id) throw Error('invalid advisory detail');
					details.set(id,{body,...observation(r)});
				} catch(error) { failures.push(`${id}: ${error.message}`); }
				if(onProgress)onProgress(++done,ids.length);
			}
		}));
		if (failures.length) reportFailure(`${failures.length} advisory detail(s) unavailable (${failures.sort()[0]})`);
		const transport=require('..').hasProxyRoute()?'proxy':'direct';
		const records=[...details.values()].filter(d=>!d.reusedStable).map(d=>({source:'osv',document:d.body,fetchedAt:d.fetchedAt,provenance:{transport,origin:require('..').resourceOrigin(),stale:d.stale,...(d.refreshFailure?{refreshFailure:d.refreshFailure}:{})}}));
		// Keep revision evidence independently of the write transaction: a full
		// disk must not allow an older API payload to resurrect a known withdrawal.
		const existingRecords=new Map(ids.map(id=>[id,store.getRecord('osv',id)]));
		const incomingRecords=new Map(records.map(record=>[record.document.id,record]));
		const queries=[];
		const {documentHash}=require('../../advisories/store'), {packageKey:nameKey}=require('./db');
		const identity=(ecosystem,name)=>JSON.stringify([ecosystem,ecosystem==='Maven'?name:nameKey(name,ecosystem)]);
		// The advisories of each package read during this refresh, whichever version listed them.
		const packageRecords=new Map();
		for(const [id,detail] of details) for(const a of Array.isArray(detail.body?.affected)?detail.body.affected:[]) {
			if(typeof a?.package?.ecosystem!=='string' || typeof a.package.name!=='string')continue;
			const own=identity(a.package.ecosystem,a.package.name);
			if(!packageRecords.has(own))packageRecords.set(own,new Set());
			packageRecords.get(own).add(id);
		}
		for(let i=0;i<pending.length;i++) {
			const entry=pending[i], result=fetched[i], ids=[...new Set(result.vulns.map(v=>v.id))];
			const verifiedIds = ids.filter(id => details.has(id));
			const relevant=verifiedIds.map(id=>details.get(id));
			const fetchedAt=Math.min(result.fetchedAt,...relevant.filter(d=>!d.reusedStable).map(d=>d.fetchedAt));
			const stale=result.stale || relevant.some(d=>d.stale);
			const refreshFailure=result.refreshFailure || relevant.find(d=>d.refreshFailure)?.refreshFailure;
			// The consultation stands for the revisions this refresh read: those it lists, and those
			// of the same package it does not list (read for another version). Those are saved after
			// the consultation's date; without their fingerprint an offline replay would take them for
			// later revisions, which PyPI or Packagist ranges cannot settle (vulnVerdict), and lose
			// the answer the online scan used.
			const documentHashes={};
			for(const id of [...verifiedIds,...(packageRecords.get(identity(entry.tuple.ecosystem,entry.tuple.name))||[])])documentHashes[id]=documentHash(details.get(id).body);
			queries.push({...entry.tuple,ids:verifiedIds,fetchedAt,complete:result.complete && verifiedIds.length === ids.length,provenance:{transport,stale,...(refreshFailure?{refreshFailure}:{}),documentHashes}});
		}
		try {
			// A query is committed only after all its details are durable. Partial
			// failure leaves no new evidence of a clean package.
			if(records.length)await store.importEnvelopes(records);
			const completeQueries = queries.filter(q => q.complete);
			for(let i=0;i<completeQueries.length;i+=200)store.commit({queries:completeQueries.slice(i,i+200)});
		} catch(error) {warn('source-unavailable',`OSV: live results could not be saved for offline use (${error.message}).`);}
		const {vulnVerdict,packageKey}=require('./db');
		for(let i=0;i<pending.length;i++) {
			const entry=pending[i],query=queries[i],found=[];
			// OSV gave nothing for this package (its refresh failed): the saved consultation stands, below.
			if(!fetched[i].answered)continue;
			let savedView=views[entry.index];
			try { savedView=store.getPackageView(entry.tuple,{ttlMs:queryTtlMs}); }
			catch(error) { warn('source-unavailable',`OSV: saved consultation could not be reread (${error.message}); previously read evidence is retained.`); }
			if(savedView.query && savedView.query.fetchedAt>query.fetchedAt) {
				views[entry.index]=savedView;
				if (!savedView.query.fresh) warn('source-stale',`OSV: the response for ${entry.tuple.name}@${entry.tuple.version} predates its saved consultation; newer local evidence is used.`);
				continue;
			}
			if(query.provenance.stale)warn('source-stale',`OSV: the source response was stale or its collection date is unknown for ${entry.tuple.name}@${entry.tuple.version}.`,staleSeverity(query,offline,opts.maxAdvisoryAgeMs));
			for(const id of query.ids) {
				const fetched=details.get(id).body;
				let existing=existingRecords.get(id);
				try { existing=store.getRecord('osv',id) || existing; }
				catch(error) { warn('source-unavailable',`OSV: saved revision of ${id} could not be reread (${error.message}); previously read revision evidence is retained.`); }
				const winner=require('../../advisories/store').selectAdvisoryRecord(incomingRecords.get(id) || existing,existing).document;
				if(winner.withdrawn)continue;
				if(require('../../advisories/store').documentHash(winner)!==require('../../advisories/store').documentHash(fetched)) {
					const relevant=(winner.affected || []).filter(a=>a?.package?.ecosystem===entry.tuple.ecosystem && (entry.tuple.ecosystem === 'Maven' ? a.package.name === entry.tuple.name : packageKey(a.package.name,entry.tuple.ecosystem)===packageKey(entry.tuple.name,entry.tuple.ecosystem)));
					const verdict=relevant.length ? vulnVerdict(entry.tuple.version,{...winner,affected:relevant},entry.tuple.ecosystem) : null;
					// What a record states that cannot be evaluated is a limit of the source (lib/scan/reliability.js).
					if(verdict===null) {warn('osv-coverage',`OSV: a newer revision of ${id} cannot be evaluated for ${entry.tuple.name}@${entry.tuple.version}.`,undefined,{kind:'limit',reason:'osv-record-undecidable'});continue;}
					if(!verdict)continue;
				}
				const match=matchOf(deps[entry.index],winner);
				if(match)found.push(match);
			}
			if (query.complete) {
				output[entry.index] = found;
				// A stale answer of the proxy counts with its own date (lib/freshness/verification.js); one of unknown age does not.
				if (!query.provenance.stale || query.fetchedAt > 1) opts.onConsulted?.(deps[entry.index], 'osv', undefined, query.fetchedAt);
			}
			else {
				// Retain verified live matches. Consult previous evidence only for
				// details or pages the source could not supply during this refresh.
				partial.set(entry.index, { found, verified: new Set(query.ids),
					listed: fetched[i].complete ? new Set(fetched[i].vulns.map(v => v.id)) : null });
			}
		}
	  } catch(error) {
		if (!opts.allowStaleFallback) throw error;
		warn('source-unavailable',`OSV: refresh failed; cached advisories are used with incomplete coverage (${error.message}).`);
	  }
	}
	const {vulnVerdict,packageKey}=require('./db');
	const unverified = new Map();
	const undecidable = [];
	for(let i=0;i<deps.length;i++) {
		if(output[i])continue;
		const d=deps[i],q=tuple(d),view=views[i], query=view.query;
		if (query && !query.fresh)
			warn('source-stale',`OSV: package/version consultation for ${q.name}@${q.version} is ${query.fetchedAt>1 ? `from ${new Date(query.fetchedAt).toISOString()}` : 'of unknown age'}.`,staleSeverity(query,offline,opts.maxAdvisoryAgeMs));
		if (!query && (!view.coverage?.complete || opts.useStoredRanges === false)) {
			if (!unverified.has(q.ecosystem)) unverified.set(q.ecosystem, new Set());
			unverified.get(q.ecosystem).add(`${q.name}@${q.version}`);
		}
		// An exact consultation already covers the package/version. When a
		// newer advisory supersedes it, evaluate that advisory below; the age
		// of an unrelated older catalogue does not make the query stale.
		if (view.coverage && !view.coverage.fresh && !query) warn('source-stale',`OSV: ${q.ecosystem} seed is ${view.coverage.fetchedAt>1 ? `from ${new Date(view.coverage.fetchedAt).toISOString()}` : 'of unknown age'}.`,staleSeverity(view.coverage,offline,opts.maxAdvisoryAgeMs));
		const unknownBefore = undecidable.length;
		const live = partial.get(i);
		const ids=new Set(query?.ids || []), found=live?.found || []; let unknown=false;
		for(const item of view.records) {
			const v=item.document;if(v.withdrawn)continue;
			if (live && (live.verified.has(v.id) || (live.listed && !live.listed.has(v.id)))) continue;
			if(item.source==='osv-legacy-maven')warn('osv-coverage',`OSV: legacy Maven advisory ${v.id} does not state whether it was withdrawn.`,undefined,{kind:'limit',reason:'osv-legacy-record'});
			let affected;
			if(query && require('../../advisories/store').queryCoversRecord(query,item,{dated:true})) affected=ids.has(v.id);
			else if(opts.useStoredRanges === false) { unknown=true; continue; }
			else {
				const relevant=(v.affected || []).filter(a=>a?.package?.ecosystem===q.ecosystem && (q.ecosystem === 'Maven' ? a.package.name === q.name : packageKey(a.package.name,q.ecosystem)===packageKey(q.name,q.ecosystem)));
				affected=relevant.length ? vulnVerdict(q.version,{...v,affected:relevant},q.ecosystem) : ids.has(v.id) ? true : false;
			}
			if (affected === null) undecidable.push({id:v.id, aliases:v.aliases, package:q.name, version:q.version, ecosystem:q.ecosystem, reason:'OSV version range cannot be evaluated.'});
			else if (affected) { const match=matchOf(d,v); if(match)found.push(match); }
		}
		if(unknown)warn('osv-coverage',`OSV: at least one advisory for ${q.name}@${q.version} requires a verified package/version consultation with stored range matching disabled.`);
		const proof = query || (opts.useStoredRanges !== false && view.coverage);
		// The saved consultation (or the ecosystem's saved archive) checked the package at its own date, whatever its age:
		// the run's policy decides whether that check counts (lib/freshness/verification.js), never this lane.
		if (!live && !unknown && undecidable.length === unknownBefore && proof?.complete && proof.fetchedAt > 1) opts.onConsulted?.(d,'osv',undefined,proof.fetchedAt);
		output[i]=found;
	}
	for(const [ecosystem,packages] of unverified) {
		const examples=[...packages].slice(0,3).join(', ');
		const old=[...packages].filter(p=>refused.has(p)).length;
		warn('osv-coverage',`OSV: ${offline ? 'offline ' : ''}coverage is incomplete for ${packages.size} ${ecosystem} package/version(s) without a verified consultation (${examples}${packages.size>3?', …':''})${old?`, ${old} of them saved before --max-advisory-age and not used`:''}. Available advisory ranges were still matched; no finding does not prove those versions clean.`,undefined,
			require('../../cache/policy').savedDataNote(offline,'osv',old?'too-old':'missing'));
	}
	// VigieVuln's reviewed advisories are an independent source in the local
	// advisory journal. They remain available offline and never inherit OSV's
	// coverage claims or source identity.
	for(let i=0;i<deps.length;i++) {
		const d=deps[i],q=tuple(d);
		const ownQuery=store.getQuery({source:'vigievuln',ecosystem:q.ecosystem,name:q.name,version:'*'},{ttlMs:offline?queryTtlMs:require('../../advisories/freshness').runTtl(queryTtlMs)});
		const ownKey=`${q.ecosystem}\0${q.name}`;
		if(ownQuery&&!ownQuery.fresh&&!reviewedFreshnessNotices.has(ownKey)){reviewedFreshnessNotices.add(ownKey);const severity=staleSeverity(ownQuery,offline,opts.maxAdvisoryAgeMs);reviewedStale.push({type:'source-stale',...(severity?{severity}:{}),message:`VigieVuln: reviewed advisory consultation for ${q.name} is from ${new Date(ownQuery.fetchedAt).toISOString()}.`});}
		for(const item of store.getPackageRecords(q.ecosystem,q.name,{source:'vigievuln'})) {
			const v=item.document;
			if(v.withdrawn)continue;
			if(!require('../vigievuln/advisories').isCurrentForPackage(store,q,item))continue;
			const relevant=(v.affected||[]).filter(a=>a?.package?.ecosystem===q.ecosystem && typeof a.package.name==='string' && (q.ecosystem==='Maven' ? a.package.name===q.name : packageKey(a.package.name,q.ecosystem)===packageKey(q.name,q.ecosystem)));
			const verdict=relevant.length ? vulnVerdict(q.version,{...v,affected:relevant},q.ecosystem,{source:'vigievuln'}) : null;
			// A reviewed record names the versions it establishes; a version it does not
			// name is outside its scope and is left to the other sources, without a notice.
			if(verdict===true){
				const match=vulnToMatch(d,v,{source:'vigievuln'});match.source='vigievuln';if(/^VV:CVE-\d{4}-\d{4,}$/.test(v.id||''))match.cve.aliases=[...new Set([...match.cve.aliases,v.id])];match.cve.curation=relevant[0]?.database_specific?.vigievuln_curation || v.curation;
				output[i].push(match);
			}
		}
	}
	// One diagnostic lists every undecidable OSV comparison, kept for review.
	if (undecidable.length) onWarning?.(require('../../scan/diagnostics').advisoryEvidenceDiagnostic(undecidable));
	if (absentFunctions.length) onWarning?.(goFunctions.absentFunctionsNotice(absentFunctions));
	for(const warning of warnings)if(warning.type!=='source-stale')onWarning?.(warning);
	emitStaleSummary(warnings.filter(w=>w.type==='source-stale'),{source:'osv',label:'OSV',offline,queryTtlMs,onWarning});
	emitStaleSummary(reviewedStale,{source:'vigievuln',label:'VigieVuln reviewed advisories',offline,queryTtlMs,onWarning});
	return output.flat();
	} finally { if (!opts.store) store.close(); }
}

/** Reviewed-source matching also works when OSV is explicitly disabled. */
function queryReviewedForDeps(resolvedDeps,opts={}) {
	const store=opts.store||require('../../advisories/store').openAdvisoryStore({cacheDir:opts.cacheDir||require('../../cache/directory').getCacheDir()});
	try {
	const {vulnVerdict,packageKey}=require('./db');const matches=[],warned=new Set(),stale=[],refused=new Set();let refusedAt=null;
	for(const d of resolvedDeps.values()) {
		if(!d || d.scope==='parent' || d.provenance==='binary' || d.ecosystem==='cpp')continue;
		const ecosystem=osvEcosystemFor(d),name=osvPkgName(d);if(!name)continue;
		const ownQuery=store.getQuery({source:'vigievuln',ecosystem,name,version:'*'},{ttlMs:opts.offline?(opts.queryTtlMs ?? 4 * 3600000):require('../../advisories/freshness').runTtl(opts.queryTtlMs ?? 4 * 3600000)});
		if(ownQuery&&!ownQuery.fresh&&!warned.has(`${ecosystem}\0${name}`)){warned.add(`${ecosystem}\0${name}`);const severity=staleSeverity(ownQuery,opts.offline,opts.maxAdvisoryAgeMs);stale.push({type:'source-stale',...(severity?{severity}:{}),message:`VigieVuln: reviewed advisory consultation for ${name} is from ${new Date(ownQuery.fetchedAt).toISOString()}.`});}
		// --max-advisory-age: a reviewed consultation older than the bound is no answer: its records are not read.
		if(ownQuery&&!require('../../cache/policy').withinMaxAge(ownQuery.fetchedAt)){refused.add(name);refusedAt=Math.min(refusedAt??ownQuery.fetchedAt,ownQuery.fetchedAt);continue;}
		for(const version of d.versions?.length?d.versions:[d.version]) {
			if(!version||/\$\{|SNAPSHOT/i.test(version))continue;
			for(const item of store.getPackageRecords(ecosystem,name,{source:'vigievuln'})) {
				if(item.document.withdrawn || !require('../vigievuln/advisories').isCurrentForPackage(store,{ecosystem,name},item))continue;
				const relevant=(item.document.affected||[]).filter(a=>a?.package?.ecosystem===ecosystem && typeof a.package.name==='string' && (ecosystem==='Maven'?a.package.name===name:packageKey(a.package.name,ecosystem)===packageKey(name,ecosystem)));
				if(!relevant.length)continue;
				const verdict=vulnVerdict(String(version),{...item.document,affected:relevant},ecosystem,{source:'vigievuln'});
				if(verdict===true){const dep=version===d.version?d:{...d,version};const match=vulnToMatch(dep,item.document,{source:'vigievuln'});match.source='vigievuln';if(/^VV:CVE-\d{4}-\d{4,}$/.test(item.document.id||''))match.cve.aliases=[...new Set([...match.cve.aliases,item.document.id])];match.cve.curation=relevant[0]?.database_specific?.vigievuln_curation || item.document.curation;matches.push(match);}
			}
		}
	}
	emitStaleSummary(stale,{source:'vigievuln',label:'VigieVuln reviewed advisories',offline:opts.offline,queryTtlMs:opts.queryTtlMs ?? 4 * 3600000,onWarning:opts.onWarning});
	if(refused.size)opts.onWarning?.({type:'source-stale',source:'vigievuln',count:refused.size,...require('../../cache/policy').savedDataNote(opts.offline,'vigievuln','too-old',refusedAt),
		message:`VigieVuln reviewed advisories: ${require('../../cache/policy').tooOld(`the saved consultation of ${refused.size} package(s)`,refusedAt)}.`});
	return matches;
	} finally { if (!opts.store) store.close(); }
}

/**
 * Public: query OSV for every dep in `resolvedDeps` Map, return vigievuln-shape matches.
 */
async function queryOsvForDeps(resolvedDeps, opts = {}) {
	const deps = [], sources = [];
	for (const d of resolvedDeps.values()) {
		if (d.ecosystem === "cpp") { sources.push(d); continue; }
		if (d.scope === "parent" || d.provenance === 'binary') continue; // native metadata is not an authenticated package identity
		// Query every distinct concrete version (e.g. two profiles pinning the
		// same g:a), not just the representative highest — otherwise a vuln that
		// only affects a lower-versioned variant would be missed.
		const versions = (d.versions && d.versions.length) ? d.versions : [d.version];
		for (const ver of versions) {
			if (!ver || /\$\{|SNAPSHOT/i.test(ver)) continue;
			// npm version specifiers like "^1.0.0" can't be queried against OSV —
			// need a concrete version. Lockfiles always provide one; package.json-
			// only deps are skipped here.
			if (d.ecosystem === "npm" && /^[\^~>=<*]|^(latest|next|workspace:|git\+|file:|link:)/.test(ver)) continue;
			// Spread the whole depRecord (carries namespace/name/coordKey, which the
			// codec's osvPackageName + the report's dedup rely on) and override only
			// the version for this per-version query. Cherry-picking fields here used
			// to drop name/namespace → OSV queried `undefined` for composer/pypi/nuget.
			deps.push({ ...d, version: ver });
		}
	}
	return [...await queryBatch(deps, opts), ...await require("./repository-query").queryRepositoryDeps(sources, opts)];
}

module.exports = {
	fixComparator,
	observation,
	staleSeverity,
	queryReviewedForDeps,
	cacheKey,
	queryOsvForDeps,
	queryBatch,
	vulnToMatch,
	severityFromOsv,
	fixVersionFromOsv,
	osvEcosystemFor,
	osvPkgName,
	OSV_CACHE_DIR,
};
