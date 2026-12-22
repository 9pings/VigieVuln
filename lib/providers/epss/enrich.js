/**
 * lib/providers/epss/enrich.js — enrich matches with EPSS (Exploit Prediction Scoring System).
 *
 * EPSS gives the probability (0-1) a CVE will be exploited in the next 30 days,
 * plus a percentile rank against all scored CVEs. FIRST.org recomputes it daily.
 *
 * API: https://api.first.org/data/v1/epss?cve=CVE-a,CVE-b,…  (batch ≤ ~100)
 * Cache: ~/.fad-checker/epss-cache.json, 4h TTL (aligned with the daily refresh).
 *
 * @author: N.BRAUN
 * @email: pp9ping@gmail.com
 */
const fs = require("fs");
const path = require("path");
const os = require("os");

const CACHE_DIR = path.join(require("../../cache/directory").getCacheDir());
const CACHE_PATH = path.join(CACHE_DIR, "epss-cache.json");
const CACHE_TTL_MS = 4 * 3600 * 1000;
const EPSS_BASE = "https://api.first.org/data/v1/epss";
const BATCH = 100;

function loadCache(cacheDir = CACHE_DIR) {
	try { return require('../../cache/repository').createCacheRepository(cacheDir).get('catalogue','epss')?.value || { meta: { fetchedAt: 0 }, entries: {} }; }
	catch { return { meta: { fetchedAt: 0 }, entries: {} }; }
}

function saveCache(data, cacheDir = CACHE_DIR) {
	try {
		// Shared with the scans running at the same time: what they saved meanwhile is kept.
		require('../../cache/json').saveShared(require('../../cache/repository').createCacheRepository(cacheDir),'catalogue','epss',data);
	} catch { /* ignore */ }
}

/** Pure: FIRST.org JSON → Map<cveId, {score, percentile}>. */
function parseEpssResponse(json) {
	const out = new Map();
	for (const row of json?.data || []) {
		if (!row?.cve) continue;
		const score = parseFloat(row.epss);
		const percentile = parseFloat(row.percentile);
		out.set(row.cve, {
			score: Number.isFinite(score) ? score : null,
			percentile: Number.isFinite(percentile) ? percentile : null,
		});
	}
	return out;
}

function chunk(arr, n) {
	const out = [];
	for (let i = 0; i < arr.length; i += n) out.push(arr.slice(i, i + n));
	return out;
}

/**
 * Enrich matches in place with cve.epssScore / cve.epssPercentile.
 * opts: { offline, verbose, fetcher, onProgress }
 */
async function enrichEpss(matches, opts = {}) {
	const { offline, verbose, fetcher = globalThis.fetch, onProgress } = opts;
	const ids = new Set();
	for (const m of matches || []) if (m.cve?.id?.startsWith("CVE-")) ids.add(m.cve.id);
	if (!ids.size) return matches;

	const cache = loadCache(opts.cacheDir);
	const strictHosted = !offline && require("..").hasHostedProxy();
	const fresh = !strictHosted && cache.meta?.fetchedAt && require('../../cache/policy').fresh(cache.meta.fetchedAt, CACHE_TTL_MS);
	// Asked again past their lifetime: the saved scores stay at hand, the answer of each CVE the source
	// does not give this time (an outage, a refused batch) is its saved score, dated (never lost).
	const previous = !fresh && !offline ? {entries:cache.entries || {}, fetchedAt:cache.meta?.fetchedAt} : null;
	const savedAt = cache.meta?.fetchedAt || null;
	let usedSavedAt = null;
	if (!fresh && !offline) cache.entries = {};

	// Offline, saved scores older than --max-advisory-age are no answer.
	const policy = require('../../cache/policy');
	const tooOld = offline && Object.keys(cache.entries || {}).length > 0 && !policy.withinMaxAge(cache.meta?.fetchedAt);
	if (tooOld) cache.entries = {};
	const byId = new Map();
	const liveIds = [];
	for (const id of ids) {
		if (cache.entries[id]) byId.set(id, cache.entries[id]);
		else if (offline) byId.set(id, null);
		else liveIds.push(id);
	}
	// Offline, scores not saved are a limit stated with their date, never a failure;
	// saved scores are used as they are (opts.onSavedData({kind, savedData})).
	const unsaved = offline ? [...byId.values()].filter(v => !v).length : 0;
	if (unsaved) { const note = policy.savedDataNote(true, 'epss', tooOld ? 'too-old' : 'missing', tooOld ? cache.meta?.fetchedAt : null); opts.onSavedData?.({...note, savedData: {...note.savedData, count: unsaved}}); }

	let done = 0;
	let oldestFetchedAt = Date.now();
	const total = liveIds.length;
	const report = () => { if (onProgress) onProgress(done, total); };
	for (const group of chunk(liveIds, BATCH)) {
		try {
			const url = `${EPSS_BASE}?cve=${encodeURIComponent(group.join(","))}`;
			const r = await require("..").getResource("epss", "scores", { ids: group },
				{ fetcher, headers: { "User-Agent": "vigievuln-epss" } });
			if (r.ok) {
				// A stale answer of the proxy (its refresh failed, or no collection date) is dated
				// stale evidence: kept with its date, never saved as a current observation.
				const stamp = Date.parse(r.headers?.get?.('x-fad-proxy-fetched-at') || ''), dated = Number.isFinite(stamp) && stamp > 0 && stamp <= Date.now() + 300000;
				const stale = r.headers?.get?.('x-fad-proxy') === 'stale' || (require("..").hasProxyRoute() && !dated);
				oldestFetchedAt = Math.min(oldestFetchedAt, stale && !dated ? 1 : require('../common').responseFetchedAt(r));
				const body = await r.json();
				if (!Array.isArray(body?.data) || (body.total != null && Number(body.total) !== body.data.length) ||
					body.data.some(row=>!group.includes(row?.cve) || !(Number.parseFloat(row.epss)>=0 && Number.parseFloat(row.epss)<=1)))
					throw Error('invalid or incomplete FIRST EPSS response');
				const parsed = parseEpssResponse(body);
				for (const id of group) {
					// Not every CVE has an EPSS score; cache the null so we don't refetch.
					const v = { ...(parsed.get(id) || { score: null, percentile: null }), ...(stale ? { stale: true, ...(dated ? { fetchedAt: stamp } : {}) } : {}) };
					cache.entries[id] = v;
					byId.set(id, v);
				}
			} else {
				throw new Error(`EPSS HTTP ${r.status}`);
			}
		} catch (err) {
			opts.onEpssFailure?.(err.message);
			if (strictHosted) throw err;
			// The saved score of each CVE of the batch, with the date of the saved scores.
			for (const id of group) {
				const prior = previous?.entries?.[id];
				if (prior && !byId.has(id)) { byId.set(id, prior); usedSavedAt = previous.fetchedAt ?? null; }
			}
			if (verbose) console.warn(`   EPSS fetch failed: ${err.message}`);
		}
		done += group.length;
		report();
	}

	cache.meta = { fetchedAt: fresh ? Math.min(cache.meta.fetchedAt, oldestFetchedAt) : oldestFetchedAt };
	// Hosted responses must still be persisted for an air-gapped scan. The
	// strict hosted path above revalidates online and never trusts this cache
	// as a substitute for contacting the selected proxy.
	if (!offline) { require('../../cache/policy').preserveEntries(cache, previous); saveCache(cache, opts.cacheDir); }

	// The scores this scan used, dated: fresh ones at their answer, saved ones at the saved set's date.
	if ([...byId.values()].some(Boolean)) require('../../freshness/record').checked('epss', usedSavedAt ?? (fresh || offline ? savedAt : oldestFetchedAt));
	for (const m of matches || []) {
		const v = byId.get(m.cve?.id);
		if (!v) continue;
		if (v.score != null) m.cve.epssScore = v.score;
		if (v.percentile != null) m.cve.epssPercentile = v.percentile;
	}
	return matches;
}

module.exports = { enrichEpss, parseEpssResponse, CACHE_PATH };
