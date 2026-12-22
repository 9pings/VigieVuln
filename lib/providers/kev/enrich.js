/**
 * lib/providers/kev/enrich.js — enrich matches with CISA KEV (Known Exploited Vulnerabilities).
 *
 * KEV is a single authoritative catalogue of CVEs CISA has observed being
 * exploited in the wild. Membership is the strongest "patch this now" signal.
 *
 * Feed: https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
 * Cache: ~/.fad-checker/kev-cache.json, 4h TTL.
 *
 * @author: N.BRAUN
 * @email: pp9ping@gmail.com
 */
const fs = require("fs");
const path = require("path");
const os = require("os");

const CACHE_DIR = path.join(require("../../cache/directory").getCacheDir());
const CACHE_PATH = path.join(CACHE_DIR, "kev-cache.json");
const CACHE_TTL_MS = 4 * 3600 * 1000;
const KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";

function savedCatalogue(cacheDir = CACHE_DIR) {
	try { return require('../../cache/repository').createCacheRepository(cacheDir).get('catalogue','kev')?.value || null; }
	catch { return null; }
}
function readCache({ offline = false, cacheDir = CACHE_DIR } = {}) {
	const data = savedCatalogue(cacheDir);
	// An index cached before the product names were kept stays valid: it flags the same
	// CVEs, and gains the names at its next ordinary refresh. Offline, any saved catalogue:
	// its date says how old it is (lib/freshness/policy.js); online, one the policy does not ask again.
	const policy = require('../../cache/policy');
	if (data?.body && (offline ? !policy.refreshPolicy().maxAgeMs || policy.usableAge(data._fetchedAt) : policy.fresh(data._fetchedAt, CACHE_TTL_MS, Date.now(), 'kev'))) return data.body;
	return null;
}
function writeCache(body, fetchedAt = Date.now(), cacheDir = CACHE_DIR) {
	try {
		require('../../cache/repository').createCacheRepository(cacheDir).put('catalogue','kev',{ _fetchedAt: fetchedAt, body });
	} catch { /* ignore */ }
}

/**
 * Pure: KEV catalogue JSON → { byId: { cveID: {dateAdded, dueDate, ransomware, vendor, product, name} } }.
 * `vendor`, `product` and `name` are CISA's own words for what it saw exploited. They are
 * shown beside the flag and never compared with the package found: over the catalogue,
 * a name comparison would have set aside one real finding in four (Rails → actionpack,
 * Chromium WebP → pillow, HTTP/2 → golang.org/x/net).
 */
const text = value => typeof value === "string" ? value.trim().slice(0, 200) : "";

/** Copy one catalogue entry onto a CVE record. Shared by every enrichment path. */
function applyKevEntry(cve, hit) {
	cve.kev = true;
	cve.kevDateAdded = hit.dateAdded;
	cve.kevDueDate = hit.dueDate;
	cve.kevRansomware = hit.ransomware;
	for (const [from, to] of [["vendor", "kevVendor"], ["product", "kevProduct"], ["name", "kevName"]]) {
		if (text(hit[from])) cve[to] = text(hit[from]); else delete cve[to];
	}
}

/** "Google Brotli", "Apache Log4j2", "JQuery": the product as CISA names it, vendor first unless the product already starts with it. */
function kevProductLabel(cve) {
	const vendor = text(cve?.kevVendor), product = text(cve?.kevProduct);
	if (!product) return vendor;
	return vendor && !product.toLowerCase().startsWith(vendor.toLowerCase()) ? `${vendor} ${product}` : product;
}

function indexKevCatalog(json) {
	const byId = {};
	for (const v of json?.vulnerabilities || []) {
		if (!v?.cveID) continue;
		byId[v.cveID] = {
			dateAdded: v.dateAdded || null,
			dueDate: v.dueDate || null,
			ransomware: /^known$/i.test(v.knownRansomwareCampaignUse || ""),
			...(text(v.vendorProject) ? { vendor: text(v.vendorProject) } : {}),
			...(text(v.product) ? { product: text(v.product) } : {}),
			...(text(v.vulnerabilityName) ? { name: text(v.vulnerabilityName) } : {}),
		};
	}
	return { byId };
}

/**
 * Enrich matches in place: sets cve.kev / cve.kevDateAdded / cve.kevDueDate /
 * cve.kevRansomware for CVEs present in the catalogue.
 * opts: { offline, verbose, fetcher }
 */
async function enrichKev(matches, opts = {}) {
	const { offline, verbose, fetcher = globalThis.fetch, hostedProxy } = opts;
	const hasCve = (matches || []).some(m => m.cve?.id?.startsWith("CVE-"));
	if (!hasCve) return matches;
	if (hostedProxy && !offline) {
		const ids = [...new Set(matches.map(m => m.cve?.id).filter(id => /^CVE-\d{4}-\d{4,7}$/.test(id || "")))];
		const byId = new Map();
		for (let i = 0; i < ids.length; i += 100) {
			const r = await require("..").getResource("kev", "cves", { ids: ids.slice(i, i + 100) }, { fetcher, noStore: true, streaming: true });
			if (!r.ok) throw new Error(`hosted KEV unavailable (HTTP ${r.status})`);
			const data = await r.json();
			if (!Array.isArray(data.items)) throw new Error("invalid hosted KEV response");
			for (const item of data.items) byId.set(item.cve, item.kev);
		}
		for (const m of matches) { const hit = byId.get(m.cve?.id); if (hit) applyKevEntry(m.cve, hit); }
		require('../../freshness/record').checked('kev', Date.now());
		return matches;
	}


	let index = readCache({ offline, cacheDir: opts.cacheDir });
	let checkedAt = index ? savedCatalogue(opts.cacheDir)?._fetchedAt ?? null : null;
	const saved = !index && !offline ? (c => c && require('../../cache/policy').usableAge(c._fetchedAt) ? c : null)(savedCatalogue(opts.cacheDir)) : null;
	if (!index && !offline) {
		try {
			const r = await require("..").getResource("kev", "catalog", {},
				{ fetcher, savedCopy: !!saved?.body, headers: { "User-Agent": "vigievuln-kev" } });
			if (r.ok) {
				const catalog = await r.json();
				if (!Array.isArray(catalog?.vulnerabilities) || (catalog.count != null && catalog.count !== catalog.vulnerabilities.length) ||
					catalog.vulnerabilities.some(row => !/^CVE-\d{4}-\d{4,}$/i.test(row?.cveID || ''))) throw Error('invalid CISA KEV catalogue');
				index = indexKevCatalog(catalog);
				checkedAt = require('../common').responseFetchedAt(r);
				writeCache(index, checkedAt, opts.cacheDir);
			} else if (verbose) {
				console.warn(`   KEV HTTP ${r.status}`);
			}
		} catch (err) {
			if (verbose) console.warn(`   KEV fetch failed: ${err.message}`);
		}
	}
	// The catalogue could not be refreshed: the saved one answers, with its date (never lost).
	if (!index && saved?.body) { index = saved.body; checkedAt = saved._fetchedAt ?? null; opts.onSavedUsed?.({source: 'kev', fetchedAt: checkedAt}); }
	if (index) { opts.onChecked?.({source: 'kev', checkedAt}); require('../../freshness/record').checked('kev', checkedAt); }
	if (!index) {
		if (!offline) throw new Error('CISA KEV catalog unavailable; exploitation status is unknown');
		// Offline, no catalogue saved (or one older than --max-advisory-age) is a limit stated with its date.
		if (opts.onSavedData) {
			const at = savedCatalogue(opts.cacheDir || CACHE_DIR)?._fetchedAt ?? null;
			const policy = require('../../cache/policy'), refused = at != null && !policy.withinMaxAge(at);
			const note = policy.savedDataNote(true, 'kev', refused ? 'too-old' : 'missing', refused ? at : null);
			opts.onSavedData({...note, savedData: {...note.savedData, count: new Set(matches.map(m => m.cve?.id).filter(id => id?.startsWith('CVE-'))).size}});
		}
		return matches;
	}

	for (const m of matches || []) {
		const hit = index.byId[m.cve?.id];
		if (!hit) continue;
		applyKevEntry(m.cve, hit);
	}
	return matches;
}

module.exports = { enrichKev, indexKevCatalog, applyKevEntry, kevProductLabel, CACHE_PATH };
