/**
 * lib/providers/certfr/enrich.js — link matched CVEs to the CERT-FR (ANSSI) advisories that cite them.
 *
 * CERT-FR publishes every "avis" (advisory) and "alerte" (alert) as JSON, each listing
 * the CVEs it covers — but offers no CVE → advisory lookup. So fad keeps a LOCAL index:
 * the two listings (one request each) give every advisory with its last revision date,
 * and only an advisory that is new or revised since the last run is fetched. The first
 * run reads them all (~18 000 small JSON files, a few minutes, once); later runs fetch
 * the handful published since. Hosted proxy mode instead sends matched CVE identifiers
 * to the proxy and receives only their stored advisory references.
 *
 * CERT-FR also edits a recent alert in place — a CVE added, "[MàJ]" put before the title —
 * without a new revision: the revision date alone misses it. So an advisory whose listing
 * title differs from the indexed one is read again, and once a day the alerts revised in
 * the last 30 days are read again whatever the listing says.
 *
 * Cache: ~/.fad-checker/certfr-cache.json = { meta: { fetchedAt }, entries: { ref:
 * { kind, rev, title, cves } } } — the accumulating entry-map shape, so --import-cache
 * merges it key by key. The listings are re-read after 4h; offline uses what is there.
 *
 * @author: N.BRAUN
 * @email: pp9ping@gmail.com
 */
const fs = require("fs");
const path = require("path");
const os = require("os");

const DEFAULT_CACHE_DIR = path.join(require("../../cache/directory").getCacheDir());
const CACHE_FILE = "certfr-cache.json";
const CACHE_TTL_MS = 4 * 3600 * 1000;
const KINDS = ["avis", "alerte"];
const SAVE_EVERY = 500;
// Alerts revised within RECHECK_DAYS are read again every RECHECK_EVERY_MS.
const RECHECK_DAYS = 30;
const RECHECK_EVERY_MS = 24 * 3600 * 1000;

const cachePath = dir => path.join(dir || DEFAULT_CACHE_DIR, CACHE_FILE);

function readCache(dir) {
	try {
		const data = require('../../cache/repository').createCacheRepository(dir || DEFAULT_CACHE_DIR).get('catalogue','certfr')?.value;
		if (data?.entries && typeof data.entries === "object") return data;
	} catch { /* none yet */ }
	return { meta: { fetchedAt: 0 }, entries: {} };
}

function writeCache(dir, data) {
	if (dir === false) return;   // a caller that persists the index itself (vigievuln)
	try {
		require('../../cache/repository').createCacheRepository(dir || DEFAULT_CACHE_DIR).put('catalogue','certfr',data,{fetchedAt:data.meta?.fetchedAt||Date.now()});
	} catch { /* a cache is an optimisation */ }
}

/** Public page of an advisory. */
function certfrUrl(kind, ref) {
	return `https://www.cert.ssi.gouv.fr/${kind}/${ref}/`;
}

/** Pure: the advisory JSON → the CVE ids it cites, upper-cased and de-duplicated. */
function advisoryCves(json) {
	const out = new Set();
	for (const c of Array.isArray(json?.cves) ? json.cves : []) {
		const id = String(c?.name || "").trim().toUpperCase();
		if (/^CVE-\d{4}-\d{4,}$/.test(id)) out.add(id);
	}
	return [...out];
}

/**
 * Pure: listing rows to read against the indexed entries — new, revised, or shown under
 * another title (edited in place). With `recheckSince` (ms), the alerts revised since then
 * are added: `recheck` marks a row whose revision date is the indexed one, so its indexed
 * copy must not be trusted and its content is compared after the read.
 */
function staleAdvisories(listing, entries, kind, { recheckSince = null } = {}) {
	const out = [];
	for (const row of Array.isArray(listing) ? listing : []) {
		if (!row?.reference) continue;
		const e = entries[row.reference], rev = row.last_revision_date || "", title = row.title || "";
		const sameRevision = !!e && e.rev === rev;
		const retitled = sameRevision && typeof e.title === "string" && e.title !== title;
		const recent = sameRevision && kind === "alerte" && recheckSince != null && Date.parse(String(rev).slice(0, 19) + "Z") >= recheckSince;
		if (!sameRevision || retitled || recent) out.push({ kind, ref: row.reference, rev, title, recheck: sameRevision });
	}
	return out;
}

/** Pure: entries → { "CVE-…": [{ ref, kind, title }] }, newest advisory first. */
function indexByCve(entries) {
	const byCve = {};
	for (const [ref, e] of Object.entries(entries || {})) {
		for (const cve of e?.cves || []) (byCve[cve] ||= []).push({ ref, kind: e.kind, title: e.title || "" });
	}
	for (const list of Object.values(byCve)) list.sort((a, b) => b.ref.localeCompare(a.ref));
	return byCve;
}

async function refresh(data, { fetcher, verbose, cacheDir, concurrency, onProgress, recheckSince = null }) {
	const { getResource } = require("..");
	const headers = { "User-Agent": "vigievuln-certfr" };
	const todo = [], changed = [];
	const sameCves = (a, b) => { const x = [...(a || [])].sort(), y = [...(b || [])].sort(); return x.length === y.length && x.every((c, i) => c === y[i]); };
	let oldestFetchedAt = Date.now();
	for (const kind of KINDS) {
		const r = await getResource("certfr", "index", { kind }, { fetcher, headers });
		if (!r.ok) throw new Error(`CERT-FR ${kind} listing HTTP ${r.status}`);
		oldestFetchedAt = Math.min(oldestFetchedAt, require('../common').responseFetchedAt(r));
		todo.push(...staleAdvisories(await r.json(), data.entries, kind, { recheckSince }));
	}
	let done = 0, failed = 0, next = 0;
	const worker = async () => {
		while (next < todo.length) {
			const a = todo[next++];
			try {
				// The copy kept under this revision is the one being doubted: a recheck asks the source.
				const r = await getResource("certfr", "advisory", { kind: a.kind, ref: a.ref, rev: a.rev }, { fetcher, headers, ...(a.recheck ? { forceRefresh: true } : {}) });
				oldestFetchedAt = Math.min(oldestFetchedAt, require('../common').responseFetchedAt(r));
				// A 404/410 is an answer (a listed advisory without JSON): record it empty so it
				// is not re-requested every run. Anything else is retried next time.
				const before = data.entries[a.ref];
				const cves = r.ok ? advisoryCves(await r.json()) : r.status === 404 || r.status === 410 ? [] : null;
				if (cves === null) failed++;
				// A recheck that finds the same title and CVEs — or no JSON this time — leaves the
				// entry as it is: whoever keeps more in it (a description) does not lose it.
				else if (a.recheck && (!r.ok || (before.title === a.title && sameCves(before.cves, cves)))) { /* unchanged */ }
				else { data.entries[a.ref] = { kind: a.kind, rev: a.rev, title: a.title, cves }; changed.push(a.ref); }
			} catch { failed++; }
			done++;
			if (onProgress) onProgress(done, todo.length);
			if (done % SAVE_EVERY === 0) writeCache(cacheDir, data);
		}
	};
	await Promise.all(Array.from({ length: Math.max(1, concurrency) }, worker));
	// A run that could not read some advisories leaves the listing stamp unchanged, so the
	// next run retries them instead of waiting a day.
	if (!failed) data.meta = { fetchedAt: oldestFetchedAt, recheckedAt: recheckSince != null ? Date.now() : data.meta?.recheckedAt || 0 };
	writeCache(cacheDir, data);
	if (verbose) console.log(`   CERT-FR: ${todo.length - failed} advisories read, ${changed.length} indexed${failed ? `, ${failed} failed` : ""}`);
	return { changed, failed, rechecked: recheckSince != null && !failed };
}

/** The `recheckSince` of a run: the start of the recheck window when the last recheck is a day old, else null. */
const recheckDue = (recheckedAt, now = Date.now()) => now - (Number(recheckedAt) || 0) >= RECHECK_EVERY_MS ? now - RECHECK_DAYS * 86400000 : null;

/**
 * Enrich matches in place: cve.certfr = [{ ref, kind, title }] for CVEs cited by a
 * CERT-FR advisory or alert. opts: { offline, verbose, fetcher, cacheDir, concurrency, onProgress }
 */
async function enrichCertFr(matches, opts = {}) {
	const { offline, verbose, fetcher = globalThis.fetch, cacheDir, concurrency = 8, onProgress, hostedProxy } = opts;
	if (!(matches || []).some(m => m.cve?.id?.startsWith("CVE-"))) return matches;
	if (hostedProxy && !offline) {
		const ids = [...new Set(matches.map(m => m.cve?.id).filter(id => /^CVE-\d{4}-\d{4,7}$/.test(id || "")))];
		const byId = new Map();
		for (let i = 0; i < ids.length; i += 100) {
			const res = await require("..").getResource("certfr", "cves", { ids: ids.slice(i, i + 100) }, { fetcher, noStore: true, streaming: true });
			if (!res.ok) throw new Error(`hosted CERT-FR unavailable (HTTP ${res.status})`);
			const data = await res.json();
			if (!Array.isArray(data.items)) throw new Error("invalid hosted CERT-FR response");
			for (const item of data.items) byId.set(item.cve, item.advisories);
		}
		for (const m of matches) { const hits = byId.get(m.cve?.id); if (hits?.length) m.cve.certfr = hits; }
		return matches;
	}


	const data = readCache(cacheDir);
	if (!offline && !require('../../cache/policy').fresh(data.meta?.fetchedAt || 0, CACHE_TTL_MS)) {
		try { await refresh(data, { fetcher, verbose, cacheDir, concurrency, onProgress, recheckSince: recheckDue(data.meta?.recheckedAt) }); }
		catch (err) { if (verbose) console.warn(`   CERT-FR refresh failed: ${err.message} — using the cached index`); }
	}
	// --max-advisory-age: an index older than the bound is no answer, offline or after a failed refresh.
	const policy = require('../../cache/policy');
	if (!policy.withinMaxAge(data.meta?.fetchedAt || 0)) { if (verbose) console.warn(`   ${policy.tooOld('Saved CERT-FR index', data.meta?.fetchedAt)}`); return matches; }
	const byCve = indexByCve(data.entries);
	for (const m of matches || []) {
		const hits = m.cve?.id && byCve[m.cve.id];
		if (hits?.length) m.cve.certfr = hits;
	}
	return matches;
}

/**
 * Bring an index { meta, entries } up to date in place (listings + new/revised advisories).
 * cacheDir: false = do not write the fad cache file (the caller persists the entries).
 * recheckSince (ms): also read again the alerts revised since then (see `recheckDue`).
 * → { changed: refs whose entry was written, failed, rechecked }
 */
const refreshCertFrIndex = (data, opts = {}) => refresh(data, { concurrency: 8, ...opts });

module.exports = { enrichCertFr, refreshCertFrIndex, recheckDue, advisoryCves, staleAdvisories, indexByCve, certfrUrl, CACHE_FILE, RECHECK_DAYS, RECHECK_EVERY_MS };
