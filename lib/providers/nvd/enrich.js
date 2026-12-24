/**
 * lib/providers/nvd/enrich.js — enrich already-found CVEs with the NIST NVD record.
 *
 * NVD's API doesn't expose a Maven-coord index, so we don't use it for
 * recall. Instead we look up each known CVE ID to get the canonical
 * description, full CVSS metrics (v2 / v3.1 / v4.0), CPE configurations,
 * and reference URLs.
 *
 * API: https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-YYYY-NNNN
 * Rate limit: 5 req / 30s unauthenticated, 50 req / 30s with NVD_API_KEY env var.
 *
 * Cache: ~/.fad-checker/nvd-cache/<cve-id>.json, 4-hour TTL.
 *
 * @author: N.BRAUN
 * @email: pp9ping@gmail.com
 */
const fs = require("fs");
const path = require("path");
const os = require("os");
const { getNvdApiKey } = require("../../config");

const NVD_CACHE_DIR = path.join(require("../../cache/directory").getCacheDir(), "nvd-cache");
const NVD_CACHE_TTL_MS = 4 * 3600 * 1000;
// Bump whenever `extractFromNvdRecord` adds a new field — pre-bump cache
// entries are treated as cache-miss so we re-fetch and pick up the new field.
// 2: added `cwes` (Common Weakness Enumeration list).
// 3: retain the structured CNA/ADP affected data delivered by NVD.
const NVD_CACHE_SCHEMA = 3;
const NVD_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0";

function getRateDelay() {
	// 50 req / 30s with API key, 5 req / 30s without
	return getNvdApiKey() ? 600 : 6000;
}

// NIST rate-limit policy is a rolling 30s window. Burst up to N at once then
// wait until the oldest send is older than 30s. Without a key the burst size
// stays at 5; with a key it's 50 — which lets latency overlap and avoids
// blocking on a `setTimeout` between every request.
function getBurstSize() {
	return getNvdApiKey() ? 50 : 5;
}
const NVD_WINDOW_MS = 30_000;

function cachePath(cveId) {
	return path.join(NVD_CACHE_DIR, `${cveId}.json`);
}

// The NVD records this process consulted are the ones a project archive carries.
function recordsDb(cveId, cacheDir) {
	require('../../cache/access-log').accessLog(cacheDir).cves.add(cveId);
	return require('../../cache/db').getCacheDb(cacheDir);
}

const ABSENT = Symbol('nvd-absent');
function readCache(cveId, offline = false, cacheDir = path.dirname(NVD_CACHE_DIR), options = {}) {
	try {
		const db=recordsDb(cveId,cacheDir);
		const row=db.prepare(`SELECT kind,fetched_at,body_deflate,body_bytes,metadata_json FROM nvd_records WHERE cve=?
		 ${offline ? 'ORDER BY fetched_at DESC LIMIT 1' : "AND kind='live' LIMIT 1"}`).get(cveId);
		if(!row)return null;
		const bytes=require('../../cache/advisory-compression').decompress(row.body_deflate,row.body_bytes);
		const body=JSON.parse(bytes.toString('utf8')),metadata=JSON.parse(row.metadata_json);
		if(body?.cvssVersion==='CVSS:2.0' && Number.isFinite(body.score))body.severity=body.score>=7?'HIGH':body.score>=4?'MEDIUM':'LOW';
		// Offline (air-gapped): the warmed cache is the ONLY source — never reject it
		// for age or an older schema. Dropping it would silently lose ALL NVD
		// enrichment (CWEs, CVSS vector, references, CPE configs) for that CVE, which
		// is exactly the "offline missed some CWE titles" regression. A stale/older
		// body just means a field may be missing — strictly better than nothing.
		// (Online still enforces schema + TTL so we re-fetch and upgrade.)
		// The one bound offline: --max-advisory-age. Older data is no answer, as if nothing were saved.
		if (offline) return withinMaxAge(row.fetched_at) ? body : null;
		// Schema mismatch → force re-fetch so newly-added fields (e.g. cwes) get populated.
		if ((metadata.schema || 1) < NVD_CACHE_SCHEMA) return null;
		const origin=require('..').resourceOrigin('nvd','cve');
		if (metadata.origin ? metadata.origin !== origin : origin !== 'direct') return null;
		// The source did not answer: a record of the same origin, past its lifetime but within
		// --max-advisory-age, is served as older data rather than dropped.
		if (options.staleFallback) return require('../../cache/policy').usableAge(row.fetched_at) ? body : null;
		// A saved "not in NVD" within its lifetime is an answer too (options.absence: ABSENT, else null as before).
		if (!options.forceUpdate && require('../../cache/policy').fresh(row.fetched_at,NVD_CACHE_TTL_MS)) return body === null && options.absence ? ABSENT : body;
		// A stable record outlives its lifetime, never --max-advisory-age.
		if (!metadata.stale && require('../../cache/policy').usableAge(row.fetched_at) && !require('../../cache/policy').pastMaxAge(row.fetched_at, Date.now(), 'nvd', true) && require('../../cache/record-freshness').stableRecord('nvd',body,options)) return body;
	} catch { /* ignore */ }
	return null;
}

// Within --max-advisory-age, when the run sets one (a stamp of unknown age is not, then).
function withinMaxAge(fetchedAt) {
	const policy = require('../../cache/policy');
	return !policy.refreshPolicy().maxAgeMs || policy.usableAge(fetchedAt);
}

// Why an offline scan has no record: nothing saved, or only data older than --max-advisory-age.
// Offline, either is a limit stated with its date (policy.savedDataNote), never a failure.
function offlineEvidence(cveId, cacheDir = path.dirname(NVD_CACHE_DIR)) {
	const policy = require('../../cache/policy');
	let row = null;
	if (policy.refreshPolicy().maxAgeMs) try {
		row = recordsDb(cveId, cacheDir).prepare('SELECT fetched_at FROM nvd_records WHERE cve=? ORDER BY fetched_at DESC LIMIT 1').get(cveId);
	} catch { /* nothing readable is nothing saved */ }
	return { status: 'unavailable', reason: row ? 'offline: saved record older than --max-advisory-age' : 'offline', stale: false,
		...policy.savedDataNote(true, 'nvd', row ? 'too-old' : 'missing', row?.fetched_at) };
}

function staleRecord(cveId, opts = {}) {
	if (require('..').hasHostedProxy()) return readCache(cveId, false, opts.cacheDir, {...opts, staleFallback:true});
	const policy = require('../../cache/policy');
	if (policy.refreshPolicy().maxAgeMs) {
		try {
			const row = recordsDb(cveId, opts.cacheDir || path.dirname(NVD_CACHE_DIR)).prepare('SELECT fetched_at FROM nvd_records WHERE cve=? ORDER BY fetched_at DESC LIMIT 1').get(cveId);
			if (!row || !policy.usableAge(row.fetched_at)) return null;
		} catch { return null; }
	}
	return readCache(cveId, true, opts.cacheDir);
}

function writeCache(cveId, body, fetchedAt = Date.now(), cacheDir = path.dirname(NVD_CACHE_DIR), provenance = {}) {
	const db=recordsDb(cveId,cacheDir);
	const bytes=Buffer.from(JSON.stringify(body));
	db.prepare(`INSERT INTO nvd_records(cve,kind,fetched_at,revision_ms,body_deflate,body_bytes,metadata_json) VALUES (?,?,?,?,?,?,?)
	 ON CONFLICT(cve,kind) DO UPDATE SET fetched_at=excluded.fetched_at,revision_ms=excluded.revision_ms,
	 body_deflate=excluded.body_deflate,body_bytes=excluded.body_bytes,metadata_json=excluded.metadata_json`).run(cveId,'live',fetchedAt,null,require('../../cache/advisory-compression').compress(bytes),bytes.length,JSON.stringify({schema:NVD_CACHE_SCHEMA,origin:provenance.origin || require('..').resourceOrigin('nvd','cve'),stale:provenance.stale === true,...(body?.via ? {via:body.via} : {}),...(provenance.refreshFailed ? {refreshFailed:true,reason:provenance.reason || 'refresh failed'} : {})}));
}

// "fkie-cad/nvd-json-data-feeds@v2026.12.21-010015": the mirror release an answer of the hosted
// proxy tagged `x-fad-proxy: mirror` comes from (x-fad-proxy-origin), or null.
const MIRROR_ORIGIN = /^fkie-cad\/nvd-json-data-feeds(?:@[A-Za-z0-9._-]{1,64})?$/;
function mirrorRelease(response) {
	if (response?.headers?.get?.('x-fad-proxy') !== 'mirror') return null;
	const origin = response.headers.get('x-fad-proxy-origin') || '';
	return MIRROR_ORIGIN.test(origin) ? origin : null;
}

function responseEvidence(response, status) {
	const headers = response.headers;
	const stale = headers.get('x-fad-proxy') === 'stale';
	const cause = headers.get('x-fad-proxy-reason') || headers.get('x-fad-proxy-stale-reason');
	const refreshFailed = stale && cause === 'refresh-failed';
	const code = Number(headers.get('x-fad-proxy-refresh-status'));
	const reason = refreshFailed ? (Number.isInteger(code) && code >= 400 && code <= 599 ? `HTTP ${code}` : 'refresh failed') : 'stale proxy response';
	return { status, stale, ...(stale ? {reason} : {}), ...(refreshFailed ? {refreshFailed:true} : {}) };
}

// A cached JSON null is an answered lookup with no NVD record, not a missing
// cache entry. Keep the distinction when reporting offline coverage.
function hasCachedAbsence(cveId, options = {}) {
	try {
		const db=recordsDb(cveId,options.cacheDir || path.dirname(NVD_CACHE_DIR));
		const row=db.prepare('SELECT fetched_at,body_deflate,body_bytes FROM nvd_records WHERE cve=? ORDER BY fetched_at DESC LIMIT 1').get(cveId);
		return !!row && row.fetched_at > 1 && row.fetched_at <= Date.now() && (options.offline ? withinMaxAge(row.fetched_at) : require('../../cache/policy').withinTtl(row.fetched_at, NVD_CACHE_TTL_MS)) && JSON.parse(require('../../cache/advisory-compression').decompress(row.body_deflate,row.body_bytes).toString('utf8')) === null;
	} catch { return false; }
}

// Describe the same cached row readCache/hasCachedAbsence would use, without
// changing whether that row is eligible for enrichment.
function cachedEvidence(cveId, status, opts = {}) {
	try {
		const db = recordsDb(cveId, opts.cacheDir || path.dirname(NVD_CACHE_DIR));
		const row = db.prepare(`SELECT fetched_at,body_deflate,body_bytes,metadata_json FROM nvd_records WHERE cve=? ${opts.offline ? 'ORDER BY fetched_at DESC LIMIT 1' : "AND kind='live' LIMIT 1"}`).get(cveId);
		if (!row) return { status, stale: false };
		const metadata = JSON.parse(row.metadata_json);
		const body = JSON.parse(require('../../cache/advisory-compression').decompress(row.body_deflate, row.body_bytes).toString('utf8'));
		const ageFresh = row.fetched_at > 0 && row.fetched_at <= Date.now() && Date.now() - row.fetched_at < NVD_CACHE_TTL_MS;
		const stale = metadata.stale === true || (!ageFresh && !require('../../cache/record-freshness').stableRecord('nvd', body, opts));
		// A record the hosted proxy answered from an identified mirror release keeps that release and its time.
		const release = typeof metadata.via === 'string' && metadata.via.includes('@') && row.fetched_at > 0 ? { via: metadata.via, fetchedAt: new Date(row.fetched_at).toISOString() } : {};
		return { status, stale, ...(stale ? { reason: metadata.reason || (opts.offline ? 'offline' : 'stale cached response') } : {}), ...(metadata.refreshFailed === true ? { refreshFailed: true } : {}), ...release };
	} catch { return { status, stale: false }; }
}

function bestMetric(metrics) {
	// NVD 2.0 returns metrics organised by version: cvssMetricV40, V31, V30, V2
	const order = ["cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"];
	// Proper CVSS version label — NOT "cvssMetricV31".replace(...) which yielded the
	// malformed "CVSS:V31" that downstream consumers (csaf cvssV3Version, sbom
	// cvssMethod, the report) test with .includes("3.1") and so always missed.
	const VER = { cvssMetricV40: "CVSS:4.0", cvssMetricV31: "CVSS:3.1", cvssMetricV30: "CVSS:3.0", cvssMetricV2: "CVSS:2.0" };
	for (const k of order) {
		if (Array.isArray(metrics?.[k]) && metrics[k].length) {
			const cv = metrics[k][0].cvssData;
			return {
				version: VER[k],
				score: cv.baseScore,
				severity: (cv.baseSeverity || metrics[k][0].baseSeverity || (k==='cvssMetricV2' && Number.isFinite(cv.baseScore) ? (cv.baseScore>=7?'HIGH':cv.baseScore>=4?'MEDIUM':'LOW') : severityFromScore(cv.baseScore)) || "UNKNOWN").toUpperCase(),
				vector: cv.vectorString,
			};
		}
	}
	return null;
}

const { severityFromScore } = require("../../findings/severity");

function extractFromNvdRecord(record) {
	if (!record) return null;
	const desc = (record.descriptions || []).find(d => d.lang === "en")?.value || "";
	const metric = bestMetric(record.metrics);
	// Keep each reference together with its NVD tags (Patch, Exploit, Vendor Advisory, Third Party Advisory, Mailing List, ...)
	const refs = (record.references || []).map(r => ({
		url: r.url,
		source: r.source || null,
		tags: r.tags || [],
	}));
	const cpes = [];
	for (const c of record.configurations || []) {
		for (const n of c.nodes || []) {
			for (const m of n.cpeMatch || []) cpes.push(m.criteria);
		}
	}
	// Preserve the full configurations tree so cve-match / cpe.js can evaluate
	// AND/OR nodes and version ranges (versionStartIncluding, etc.). We strip
	// `matchCriteriaId` and other UUID-only fields to keep the cache compact.
	const configurations = (record.configurations || []).map(c => ({
		operator: c.operator || "OR",
		negate: c.negate || false,
		nodes: (c.nodes || []).map(slimNode),
	}));
	// CWE identifiers (Common Weakness Enumeration). NVD shape:
	//   weaknesses: [{ source, type, description: [{ lang, value: "CWE-79" }] }]
	const cwes = [];
	const seenCwe = new Set();
	for (const w of record.weaknesses || []) {
		for (const d of w.description || []) {
			const v = (d.value || "").trim();
			if (/^CWE-\d+$/i.test(v) && !seenCwe.has(v.toUpperCase())) {
				seenCwe.add(v.toUpperCase());
				cwes.push(v.toUpperCase());
			}
		}
	}
	return {
		id: record.id,
		sourceIdentifier: record.sourceIdentifier || null,
		vulnStatus: record.vulnStatus || null,
		// Keep provider boundaries and the complete native entries: packageName,
		// modules, platforms, defaultStatus, versionType, bounds and changes all
		// contribute to identity/applicability. CPE configurations are independent.
		affected: Array.isArray(record.affected) ? structuredClone(record.affected) : [],
		description: desc,
		severity: metric?.severity || "UNKNOWN",
		score: metric?.score ?? null,
		cvssVector: metric?.vector || null,
		cvssVersion: metric?.version || null,
		published: record.published || null,
		modified: record.lastModified || null,
		references: refs,
		cpes,
		cwes,
		configurations,
	};
}

function slimNode(n) {
	return {
		operator: n.operator || "OR",
		negate: n.negate || false,
		cpeMatch: (n.cpeMatch || []).map(m => ({
			vulnerable: m.vulnerable !== false,
			criteria: m.criteria,
			versionStartIncluding: m.versionStartIncluding,
			versionStartExcluding: m.versionStartExcluding,
			versionEndIncluding: m.versionEndIncluding,
			versionEndExcluding: m.versionEndExcluding,
		})),
		children: Array.isArray(n.children) ? n.children.map(slimNode) : undefined,
	};
}

function sleep(ms) { return new Promise(r => setTimeout(r, ms)); }

const MIRROR_TIMEOUT_MS = 30000;
const MIRROR_NAME = "fkie-cad/nvd-json-data-feeds";
const MIRROR_CONCURRENCY = 16;
// A batch needing more than this many NVD rate windows (4 × 30 s with a key) reads the mirror first.
const LARGE_BATCH_WINDOWS = 4;

/**
 * Read one CVE from the fkie-cad mirror. → { record } (already extracted + cached),
 * { absent: true } (404: not mirrored yet — a brand-new CVE), or { failed: true }.
 * Carries its own deadline, so the source-health guard hands the outcome straight back:
 * the caller decides what a miss means (NVD must then answer).
 */
async function fetchFromMirror(cveId, opts = {}) {
	const { fetcher = globalThis.fetch } = opts;
	try {
		const providers = require("..");
		const m = await providers.getResource("nvd", "cve-mirror", { id: cveId },
			{ fetcher, headers: { "User-Agent": "vigievuln-nvd-enrich" }, ...(providers.hasHostedProxy() ? {requestTimeoutMs:MIRROR_TIMEOUT_MS, retryProxyDenied:false, noSourceRetry:true} : {signal:AbortSignal.timeout(MIRROR_TIMEOUT_MS)}) });
		// A 404, or the hosted proxy's own mirror answering that it does not hold the record (not_in_mirror).
		if (m.status === 404 || m.vigievulnFailure?.answered) return { absent: true };
		if (!m.ok) return { failed: true };
		const raw = await m.json();
		const record=raw && raw.id ? raw : raw?.vulnerabilities?.[0]?.cve;
		if (String(record?.id||'').toUpperCase()!==String(cveId).toUpperCase()) return { failed: true };
		const extracted = extractFromNvdRecord(record);
		if (!extracted) return { failed: true };
		extracted.via = MIRROR_NAME;
		const evidence = responseEvidence(m, 'available');
		writeCache(cveId, extracted, require('../common').responseFetchedAt(m), opts.cacheDir, {...evidence, origin: providers.resourceOrigin('nvd', 'cve-mirror')});
		return { record: extracted, evidence };
	} catch { return { failed: true }; }
}

/**
 * One CVE's NVD record. NVD first; when NVD does not ANSWER (throttled 403/429, 5xx, no
 * transport) the same record is read from the fkie-cad git mirror, and only when both fail
 * is the hole reported (lib/scan/source-health.js#noteFanoutExhausted → the run stops before
 * writing anything). A definitive NVD 404 is an answer — the CVE is not in NVD — and is
 * never sent to the mirror.
 *
 * With the mirror on (default), the NVD request carries its own deadline, which makes the
 * source-health guard hand it straight back instead of running its 5-retry schedule: a
 * throttled NVD then costs one request, not ~40 s of backoff, because a host that has the
 * same data with no rate limit is right there. `--no-nvd-mirror` restores NVD-only with
 * the full retry schedule.
 *
 * Last resort, online: a cached record past its TTL is served rather than dropped (stale
 * enrichment beats no CWE/CVSS at all — the offline path already does exactly this).
 */
async function fetchOne(cveId, opts = {}) {
	const { fetcher = globalThis.fetch, verbose, offline, mirror = true } = opts;
	const note = evidence => opts.onRecordEvidence?.(cveId, evidence);
	const cached = readCache(cveId, offline, opts.cacheDir, {...opts, absence: !offline});
	// Online, a CVE NVD answered it does not hold is not asked again within the record lifetime (it was asked at every scan).
	if (cached === ABSENT) { opts.onAbsent?.(cveId); note(cachedEvidence(cveId, 'no-match', opts)); return null; }
	if (cached !== null && cached !== undefined) { note(cachedEvidence(cveId, 'available', opts)); return cached; }
	if (offline && hasCachedAbsence(cveId,{cacheDir:opts.cacheDir,offline:true})) {opts.onAbsent?.(cveId);note(cachedEvidence(cveId, 'no-match', opts));return null;}
	if (offline) { note(offlineEvidence(cveId, opts.cacheDir)); return null; }
	const headers = { "User-Agent": "vigievuln-nvd-enrich" };
	const key = getNvdApiKey();
	if (key) headers["apiKey"] = key;
	const url = `${NVD_BASE}?cveId=${encodeURIComponent(cveId)}`;
	const providers = require("..");
	const health = require("../../scan/source-health");
	const deadline = () => providers.hasHostedProxy() ? {requestTimeoutMs:MIRROR_TIMEOUT_MS} : (mirror ? { signal: AbortSignal.timeout(MIRROR_TIMEOUT_MS) } : {});

	let nvdReason;
	try {
		const r = await providers.getResource("nvd", "cve", { id: cveId }, { fetcher, headers, forceRefresh:opts.forceUpdate || require("../../cache/policy").shouldForceUpdate(), ...deadline() });
		// A 404, or an absence the proxy remembers for NVD (HTTP 410, source_not_found): NVD's answer.
		if (r.status === 404 || r.vigievulnFailure?.class === 'source-not-found') { const evidence = responseEvidence(r,'no-match'); writeCache(cveId, null, require('../common').responseFetchedAt(r), opts.cacheDir, evidence); opts.onAbsent?.(cveId); note(evidence); return null; }
		if (r.ok) {
			let data;try { data=await r.json(); } catch { throw Object.assign(new Error('malformed NVD response'),{code:'NVD_INVALID_RESPONSE'}); }
			if (Array.isArray(data?.vulnerabilities) && data.vulnerabilities.length===0 && data.totalResults===0) {const evidence=responseEvidence(r,'no-match');writeCache(cveId,null,require('../common').responseFetchedAt(r),opts.cacheDir,evidence);opts.onAbsent?.(cveId);note(evidence);return null;}
			const record=Array.isArray(data?.vulnerabilities) && data.vulnerabilities.length===1 ? data.vulnerabilities[0]?.cve : null;
			if (!record || String(record.id||'').toUpperCase()!==String(cveId).toUpperCase() || (data.totalResults!==undefined && data.totalResults!==1)) throw Object.assign(new Error('malformed NVD response'),{code:'NVD_INVALID_RESPONSE'});
			let extracted;try { extracted=extractFromNvdRecord(record); } catch { throw Object.assign(new Error('malformed NVD response'),{code:'NVD_INVALID_RESPONSE'}); }
			const evidence = responseEvidence(r,'available');
			// Answered by the hosted proxy from its copy of the fkie-cad mirror: the record's source is
			// that release, and its fetch time the release time (x-fad-proxy-fetched-at), as for the direct mirror.
			const release = mirrorRelease(r);
			if (release) { extracted.via = release; Object.assign(evidence, {via: release, fetchedAt: new Date(require('../common').responseFetchedAt(r)).toISOString()}); }
			writeCache(cveId, extracted, require('../common').responseFetchedAt(r), opts.cacheDir, evidence);
			note(evidence);
			return extracted;
		}
		nvdReason = `HTTP ${r.status}`;
	} catch (err) {
		nvdReason = err.code==='NVD_INVALID_RESPONSE' ? err.message : `network: ${err.message}`;
	}
	if (verbose) require('../../ui').networkNotice(`   NVD ${nvdReason} for ${cveId}`);
	opts.onFailure?.(cveId,nvdReason);
	// A 4xx we caused (bad request…) is an answer, not an outage: nothing to fall back for.
	if (health.classifyMissReason(nvdReason) === "answered") { note({status:'unavailable',reason:nvdReason,stale:false}); return null; }

	if (mirror) {
		const got = await fetchFromMirror(cveId, { ...opts, fetcher });
		if (got.record) {
			if (verbose) require('../../ui').networkNotice(`   ${cveId} served by the NVD mirror (${MIRROR_NAME})`);
			note(got.evidence);
			return got.record;
		}
	}
	// Older data rather than nothing: through the hosted proxy only what the proxy confirmed,
	// directly whatever was saved; never data older than --max-advisory-age.
	const stale = staleRecord(cveId, opts);
	if (stale) { note({status:'available',stale:true,refreshFailed:true,reason:nvdReason}); return stale; }
	// Neither NVD nor its mirror produced this record: a coverage hole, reported under NVD.
	health.noteFanoutExhausted(url, [nvdReason], {requestKey:require('../common').failureKey('nvd','cve',{id:cveId})});
	note({status:'unavailable',reason:nvdReason,stale:false});
	return null;
}

/**
 * Enrich an array of vigievuln matches in place by fetching their NVD records.
 * Adds: cve.description (replaced by NVD's), cve.cvssVector, cve.cvssVersion,
 * cve.references, cve.cpes. Severity/score are only overwritten if currently UNKNOWN/null;
 * when they are, cve.severitySource / cve.scoreSource / cve.riskEvidence say NVD supplied them.
 *
 * Rate limited per the NIST policy (use NVD_API_KEY for faster access).
 */
async function enrichMatches(matches, opts = {}) {
	const { offline, onProgress } = opts;
	const uniqueCves = new Set();
	for (const m of matches) if (m.cve?.id?.startsWith("CVE-")) uniqueCves.add(m.cve.id);
	// `opts.hasKey` lets a test pin the key/no-key branch whatever ~/.fad-checker holds.
	const hasKey = opts.hasKey ?? !!getNvdApiKey();
	const hosted = !offline && require("..").hasHostedProxy();
	const burst = hosted ? 10 : getBurstSize();

	// Partition cached vs live up-front so the progress display reflects the
	// actual work to do (the user's "stuck at OSV" complaint was caused by
	// silent serial fetching with no progress output).
	const byId = new Map();
	const evidenceById = new Map();
	const note = (id, evidence) => { evidenceById.set(id, evidence); opts.onRecordEvidence?.(id, evidence); };
	const liveIds = [];
	for (const cveId of uniqueCves) {
		const cached = readCache(cveId, offline, opts.cacheDir, {...opts, absence: !offline});
		// Online, a CVE NVD answered it does not hold is not asked again within the record lifetime (it was asked at every scan).
		if (cached === ABSENT) { opts.onAbsent?.(cveId); byId.set(cveId, null); note(cveId, cachedEvidence(cveId, 'no-match', opts)); continue; }
		if (cached !== null && cached !== undefined) {
			byId.set(cveId, cached);
			note(cveId, cachedEvidence(cveId, 'available', opts));
			continue;
		}
		if (offline && hasCachedAbsence(cveId,{cacheDir:opts.cacheDir,offline:true})) {opts.onAbsent?.(cveId);byId.set(cveId,null);note(cveId,cachedEvidence(cveId,'no-match',opts));continue;}
		if (offline) { byId.set(cveId, null); note(cveId,offlineEvidence(cveId, opts.cacheDir)); continue; }
		liveIds.push(cveId);
	}

	// No NVD key: the mirror goes FIRST. NVD without a key allows 5 requests per 30 s, the
	// mirror has the same JSON and no limit, so every CVE it holds is read from it in
	// parallel. What it does not hold (404 — a CVE published since its last sync) or cannot
	// serve is left in `liveIds` for NVD, which must then answer: those requests go
	// through the normal paced loop below with NVD's full retry schedule, and a source
	// that still does not answer stops the run (reliability over speed). With a key NVD
	// stays first and the mirror is its fallback (fetchOne).
	// With a key NVD allows 50 requests per 30 s: fine for a project, about 100 minutes for the
	// 10 000 CVEs of a system with a kernel package. Beyond a few windows of work the mirror
	// goes first as well; NVD then answers only for what the mirror does not hold yet.
	const providers = require("..");
	// Through the hosted proxy, until it fails NVD and the run allows asking NVD directly: the
	// remaining CVEs then follow the direct strategy (mirror first, then paced NVD).
	const viaHosted = () => hosted && !providers.bypassesProxy('nvd', 'cve');
	const total = liveIds.length;
	let done = 0;
	const startProgress = Date.now();
	const printProgress = (final = false) => {
		if (onProgress) { onProgress(done, total); return; }
		const elapsed = Math.round((Date.now() - startProgress) / 1000);
		const pct = total ? Math.round((done / total) * 100) : 100;
		const line = `   NVD: ${done}/${total} (${pct}%) — ${elapsed}s elapsed`;
		if (process.stdout.isTTY) process.stdout.write(`\r${line}${final ? "\n" : "                    "}`);
		else if (final) console.log(line);
	};
	let mirrorFirst = false;
	async function readMirrorFirst(ids) {
		const pending = [...ids];
		const notMirrored = [];
		let mirrored = 0;
		const workers = Array.from({ length: Math.min(MIRROR_CONCURRENCY, pending.length) }, async () => {
			while (pending.length) {
				const id = pending.shift();
				const got = await fetchFromMirror(id, opts);
				if (got.record) { byId.set(id, got.record); note(id,got.evidence); mirrored++; done++; }
				else notMirrored.push(id);
				if (onProgress) onProgress(done, total);
			}
		});
		await Promise.all(workers);
		if (!onProgress) console.log(`🔍 NVD: ${mirrored} CVE record(s) from the ${MIRROR_NAME} mirror${notMirrored.length ? `, ${notMirrored.length} not mirrored → NVD` : ""}.`);
		return notMirrored;
	}
	const directStrategy = ids => !offline && opts.mirror !== false && (!hasKey || ids.length > getBurstSize() * LARGE_BATCH_WINDOWS) && ids.length > 0;
	if (!viaHosted() && directStrategy(liveIds)) {
		mirrorFirst = true;
		const rest = await readMirrorFirst(liveIds);
		liveIds.length = 0;
		liveIds.push(...rest);
	}
	// NVD for whatever is left. When the mirror was already asked, NVD-only with the guard's
	// retry schedule — it is the last source, it has to answer.
	let nvdOpts = { ...opts, ...(mirrorFirst ? { mirror: false } : {}), onRecordEvidence: note };

	if (liveIds.length && !onProgress) {
		const etaSec = Math.ceil((liveIds.length / burst) * (NVD_WINDOW_MS / 1000));
		const keyHint = hosted ? "via hosted proxy" : hasKey ? "with API key (50/30s)" : "no API key — throttled to 5/30s, run `vigievuln --set-nvd-key <KEY>` (free, instant) to be 10× faster";
		const cachedCount = byId.size;
		const cachedHint = cachedCount ? `, ${cachedCount} cached` : "";
		console.log(`🔍 NVD: enriching ${liveIds.length} CVEs${cachedHint} — ${keyHint}.${hosted ? '' : ` ETA ~${etaSec}s.`}`);
	} else if (uniqueCves.size && !onProgress) {
		console.log(`🔍 NVD: ${uniqueCves.size} CVEs (all cached).`);
	}

	// Token-bucket burst: fire `burst` requests in parallel, wait until the
	// oldest send is older than NVD_WINDOW_MS, repeat. Better progress UX than
	// the previous serial sleep loop — same effective throughput.
	let paced = !viaHosted(), size = viaHosted() ? burst : getBurstSize();
	for (let i = 0; i < liveIds.length; i += size) {
		if (!paced && !viaHosted()) {
			// The proxy failed NVD and the run may ask it directly: the rest goes the direct way.
			paced = true; size = getBurstSize();
			const rest = liveIds.slice(i);
			const left = directStrategy(rest) && !mirrorFirst ? await readMirrorFirst(rest) : rest;
			if (left !== rest) { mirrorFirst = true; nvdOpts = { ...nvdOpts, mirror: false }; }
			liveIds.splice(i, liveIds.length - i, ...left);
			if (i >= liveIds.length) break;
		}
		const slice = liveIds.slice(i, i + size);
		const windowStart = Date.now();
		const results = await Promise.all(slice.map(id => fetchOne(id, nvdOpts)));
		for (let j = 0; j < slice.length; j++) byId.set(slice[j], results[j]);
		done += slice.length;
		printProgress();

		// Respect the rolling 30s window before starting the next burst.
		// Nothing to pace when NVD and its mirror are no longer asked (circuits open, no network): saved records answer.
		if (paced && i + size < liveIds.length && !(require('..').isStopped('nvd', 'cve') && require('..').isStopped('nvd', 'cve-mirror'))) {
			const since = Date.now() - windowStart;
			if (since < NVD_WINDOW_MS) await sleep(NVD_WINDOW_MS - since);
		}
	}
	if (liveIds.length) printProgress(true);

	for (const m of matches) {
		const evidence = evidenceById.get(m.cve?.id);
		if (evidence) m.cve.nvdRecordEvidence = { ...evidence };
		const data = byId.get(m.cve?.id);
		if (!data) continue;
		if (data.id === m.cve.id) m.cve.sourceAdvisoryId ||= data.id;
		// Merge: prefer NVD's official text + CVSS but keep what vigievuln/OSV already has
		// NVD's description is the official long form — prefer it when available.
		if (data.description) {
			m.cve.description = data.description.length > 2000
				? data.description.slice(0, 2000) + "…"
				: data.description;
			// The text shown is now NVD's, for the CVE as a whole; the advisory that matched
			// the package keeps its own words in cve.summary (see the report).
			m.cve.descriptionSource = "nvd";
		}
		// The advisory that matched the package carried no rating of its own (Go and
		// RustSec advisories, PyPA and Packagist records): the rating shown is NVD's, for
		// the CVE as a whole. Record it, as image scans do, so the report can say so.
		let ratingFilled = false;
		if (data.severity && (m.cve.severity === "UNKNOWN" || !m.cve.severity || m.cve.severityScheme === "drupal-rating")) {
			m.cve.severity = data.severity;
			if (m.cve.severityScheme === "drupal-rating") m.cve.severityScheme = "cvss";
			if (data.severity !== "UNKNOWN") { m.cve.severitySource = "nvd"; ratingFilled = true; }
		}
		if (m.cve.score == null) {
			m.cve.score = data.score;
			if (data.score != null) { m.cve.scoreSource = "nvd"; ratingFilled = true; }
		}
		if (ratingFilled && !m.cve.riskEvidence) m.cve.riskEvidence = { source: "nvd", id: data.id || m.cve.id, relationship: "identity" };
		// Only overwrite the vector/version when NVD actually has one — an NVD record
		// without CVSS metrics must not clobber an OSV-derived vector/version (which is
		// what feeds CSAF cvssV3Version + SBOM cvssMethod).
		if (data.cvssVector) m.cve.cvssVector = data.cvssVector;
		if (data.cvssVersion) m.cve.cvssVersion = data.cvssVersion;
		m.cve.nvdRefs = data.references || [];   // [{url, tags, source}]
		m.cve.cpes = data.cpes || [];
		m.cve.cwes = [...new Set([...(m.cve.cwes || []), ...(data.cwes || [])])];
		m.cve.configurations = data.configurations || [];
		m.cve.nvdAffected = data.affected || [];
		m.cve.nvdVulnStatus = data.vulnStatus || null;
		if (!m.cve.published && data.published) m.cve.published = data.published;
		if (!m.cve.modified  && data.modified)  m.cve.modified  = data.modified;
		// Tag NVD as a contributing source without losing the original source.
		const sources = new Set((m.source || "").split("+").filter(Boolean));
		sources.add("nvd");
		m.source = [...sources].sort().join("+");
	}
	return matches;
}

/**
 * The date of the oldest NVD record the cache holds for these CVEs (the newest row of each, as readCache reads it):
 * the date the provenance table of a report shows for NVD. null when none is saved. Reads the dates only.
 */
function oldestRecordAt(cveIds = [], { cacheDir = path.dirname(NVD_CACHE_DIR), offline = false } = {}) {
	let oldest = null;
	try {
		const query = require('../../cache/db').getCacheDb(cacheDir).prepare(`SELECT fetched_at FROM nvd_records WHERE cve=? ${offline ? 'ORDER BY fetched_at DESC LIMIT 1' : "AND kind='live' LIMIT 1"}`);
		for (const id of cveIds) {
			const at = query.get(id)?.fetched_at;
			if (Number.isFinite(at) && at > 1 && (oldest == null || at < oldest)) oldest = at;
		}
	} catch { return oldest; }
	return oldest;
}

module.exports = {
	oldestRecordAt,
	enrichMatches,
	fetchOne,
	extractFromNvdRecord,
	readCache,
	writeCache,
	hasCachedAbsence,
	NVD_CACHE_DIR,
	NVD_CACHE_SCHEMA,
	NVD_CACHE_TTL_MS,
	getNvdApiKey,
	mirrorRelease,
};
