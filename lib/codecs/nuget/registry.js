/**
 * lib/nuget/registry.js — query the NuGet registration index for a package's
 * latest stable version and per-version deprecation.
 *
 * API: https://api.nuget.org/v3/registration5-gz-semver2/{lowerid}/index.json
 *   → { items: [ { items: [ { catalogEntry: { version, deprecation } } ] } ] }
 *
 * Cached in ~/.fad-checker/nuget-cache.json for 4h.
 *
 * @author: N.BRAUN
 * @email: pp9ping@gmail.com
 */
const fs = require("fs");
const { foldAbsent } = require("../../inventory/private-deps");
const path = require("path");
const os = require("os");
let pLimit; try { pLimit = require("p-limit"); } catch { pLimit = () => (fn) => fn(); }
const { withPublic, authHeaderFor, normalise } = require("../../providers/registries");

const CACHE_DIR = path.join(require("../../cache/directory").getCacheDir());
const CACHE_PATH = path.join(CACHE_DIR, "nuget-cache.json");
const CACHE_MAX_AGE_MS = 4 * 3600 * 1000;

function loadCache() { return require('../../cache/json').load(CACHE_DIR,'nuget',{ entries: {}, meta: {} }); }
function saveCache(d) { require('../../cache/json').save(CACHE_DIR,'nuget',d); }
function isStable(v) { return /^\d+(\.\d+)*$/.test(String(v || "")); }
// The ecosystem's own ordering: 2.0.0 is later than an installed 2.0.0-rc1.
const isLater = (candidate, installed) => require("../../findings/published-releases").isLater("nuget", candidate, installed);
const order = (a, b) => require("../../findings/published-releases").comparatorFor("nuget")(a, b);

// Walk a registration index (inline items) → { outdated, deprecated }.
function nugetRegistrationToFindings(reg, { version }) {
	const entries = [];
	for (const page of reg.items || []) for (const leaf of page.items || []) if (leaf.catalogEntry) entries.push(leaf.catalogEntry);
	const out = { outdated: null, newest: null, deprecated: null, license: null };
	const stable = entries.filter(e => e.listed !== false).map(e => e.version).filter(isStable);
	if (stable.length) { const latest = stable.reduce((a, b) => isLater(b, a) ? b : a); out.newest = latest; if (isLater(latest, version)) out.outdated = { latest }; }
	// Pages not read can hold a later release: nothing found is not "up to date".
	if (reg.pagesUnread) { out.pagesUnread = true; if (!out.outdated) out.newest = null; }
	const mine = entries.find(e => String(e.version) === String(version)) || entries.find(e => order(e.version, version) === 0);
	if (mine?.deprecation) out.deprecated = { reason: (mine.deprecation.reasons || []).join(", ") || "deprecated", replacement: mine.deprecation.alternatePackage?.id || null };
	// Modern packages expose an SPDX licenseExpression; older ones only a licenseUrl (→ unknown).
	const licEntry = mine || entries.at(-1);
	if (licEntry?.licenseExpression) out.license = licEntry.licenseExpression;
	return out;
}

// A NuGet v3 service index (…/index.json) lists resources; the registration base is
// the resource whose @type starts with "RegistrationsBaseUrl" (prefer a gz/semver2
// variant). A configured base that is NOT a service index is treated as a
// registration base directly. Resolved bases are memoised for the process lifetime.
const _regBaseMemo = new Map();
async function resolveRegistrationBase(base, fetcher, headers) {
	const raw = String(base.url || "");
	if (!/index\.json\/?$/i.test(raw)) return normalise(raw);
	const url = raw.replace(/\/$/, "");
	if (_regBaseMemo.has(url)) return _regBaseMemo.get(url);
	let resolved = null;
	try {
		const res = await require("../../providers").getResource("nuget", "service-index", {},
			{ fetcher, headers, ...(url === "https://api.nuget.org/v3/index.json" ? {} : { urlOverride: url, direct: true }) });
		if (res.ok) {
			const idx = await res.json();
			const resources = idx.resources || [];
			const pick = resources.find(r => /^RegistrationsBaseUrl\/.*(gz|semver2)/i.test(r["@type"]))
				|| resources.find(r => String(r["@type"] || "").startsWith("RegistrationsBaseUrl"));
			if (pick && pick["@id"]) resolved = normalise(pick["@id"]);
		}
	} catch { /* fall through → null */ }
	_regBaseMemo.set(url, resolved);
	return resolved;
}

// Packages with many versions ship a PAGED registration index: pages carry an
// "@id" URL + [lower, upper] range instead of inline items. Without fetching
// them, deprecation/outdated came back silently empty for exactly the popular
// packages (Newtonsoft.Json, Serilog, …). Fetch only what the findings need:
// the page whose range covers `version`, and those from the LAST one back to the newest
// stable version still listed: a whole page can be unlisted, or hold prereleases only.
const MAX_PAGES_BACK = 10;
async function inlineNeededPages(reg, version, fetcher, headers) {
	const pages = reg.items || [];
	// A version that cannot be ordered designates no page.
	const upTo = (a, b) => { const c = order(a, b); return c !== null && c <= 0; };
	const unread = p => !Array.isArray(p.items);
	const read = async p => {
		if (!unread(p) || !p["@id"]) return;
		try { const parsed = new URL(p["@id"]); const r = await require("../../providers").getResource("nuget", "registration-page",
			{ path: parsed.pathname }, { fetcher, headers,
				...(parsed.hostname === "api.nuget.org" ? {} : { urlOverride: p["@id"], direct: true }) });
			if (r.ok) { const j = await r.json(); if (Array.isArray(j.items)) p.items = j.items; } }
		catch { /* page stays un-inlined — findings degrade, don't fail */ }
	};
	const own = pages.filter(p => version && p.lower != null && p.upper != null && upTo(p.lower, version) && upTo(version, p.upper));
	await Promise.all([...new Set([...own, ...pages.slice(-1)])].map(read));
	let asked = 0;
	// Nothing is later than a version that has no order.
	if (!version || order(version, version) !== null) for (const p of [...pages].reverse()) {
		// Nothing later than the installed version from here on.
		if (version && p.upper != null && upTo(p.upper, version)) break;
		if (unread(p) && p !== pages.at(-1) && !own.includes(p) && ++asked <= MAX_PAGES_BACK) await read(p);
		if (unread(p)) { reg.pagesUnread = true; if (asked > MAX_PAGES_BACK) break; continue; }
		if (p.items.some(leaf => leaf.catalogEntry && leaf.catalogEntry.listed !== false && isStable(leaf.catalogEntry.version))) break;
	}
	if (own.some(unread)) reg.pagesUnread = true;
}

// Custom registries first (NuGet v3 registration API: <regBase>/<lowerid>/index.json),
// then api.nuget.org. A service-index base is resolved to its RegistrationsBaseUrl.
async function fetchRegistration(name, { offline, version = null, registries = [], fetcher = globalThis.fetch } = {}) {
	if (offline) return null;
	const id = name.toLowerCase();
	const bases = withPublic("nuget", registries);
	let lastErr = null;
	const statuses = [];   // one per base: HTTP status, or null for a non-answer
	for (const base of bases) {
		const headers = { "User-Agent": "vigievuln-nuget", Accept: "application/json" };
		const ah = authHeaderFor(base); if (ah) headers.Authorization = ah;
		let regBase;
		try { regBase = await resolveRegistrationBase(base, fetcher, headers); }
		catch (e) { lastErr = e.message; statuses.push(null); continue; }
		if (!regBase) { lastErr = "no registration base"; statuses.push(null); continue; }
		try {
			if (!/^[a-z0-9_.-]+$/i.test(id) || id === '.' || id === '..') throw new Error('invalid NuGet package name');
			const url = `${regBase}${encodeURIComponent(id)}/index.json`;
			const res = await require("../../providers").getResource("nuget", "registration", { name: id },
				{ fetcher, headers, ...(url === `https://api.nuget.org/v3/registration5-gz-semver2/${id}/index.json`
					? {} : { urlOverride: url, direct: true }) });
			if (res.ok) {
				const reg = await res.json();
				await inlineNeededPages(reg, version, fetcher, headers);
				return reg;
			}
			lastErr = `HTTP ${res.status}`;
			statuses.push(res.status);
		} catch (e) { lastErr = e.message; }
	}
	return { error: lastErr || "no data", absent: foldAbsent(statuses) };
}

// Mirror of checkNpmRegistryDeps: returns { deprecated:[], outdated:[] }.
async function checkNugetRegistryDeps(deps, opts = {}) {
	const { verbose, offline, allLibs = true, concurrency = 8, registries = [], fetcher } = opts;
	const targets = [...deps.values()].filter(d => d.ecosystem === "nuget" && d.version);
	const result = { deprecated: [], outdated: [], licensed: [], private: [] };
	if (!targets.length) return result;
	const cache = loadCache();
	const fresh = (offline || !require("../../providers").hasHostedProxy()) && cache.meta?.fetchedAt && require('../../cache/policy').fresh(cache.meta.fetchedAt, CACHE_MAX_AGE_MS);
	const previous = !fresh && !offline ? {entries:cache.entries, fetchedAt:cache.meta?.fetchedAt} : null;
	if (!fresh && !offline) cache.entries = {};
	const limit = pLimit(concurrency);
	await Promise.all(targets.map(t => limit(async () => {
		const key = `${t.name.toLowerCase()}@${t.version}`;
		let ex = cache.entries[key];
		// An entry without `newest` holds the decision of an earlier ordering, wrong for prereleases: online, ask again.
		if (!ex || !offline && !ex.absent && !ex.latest && ex.newest === undefined && /[a-z-]/i.test(t.version)) {
			const reg = await fetchRegistration(t.name, { offline, version: t.version, registries, ...(fetcher ? { fetcher } : {}) });
			if (reg && !reg.error) {
				const f = nugetRegistrationToFindings(reg, { version: t.version });
				ex = { deprecated: f.deprecated, newest: f.newest, latest: f.outdated?.latest || null, license: f.license || null, ...(f.pagesUnread ? { pagesUnread: true } : {}) };
				// Without every page it needs, the answer serves this run only.
				if (!f.pagesUnread) cache.entries[key] = ex;
			} else {
				ex = { deprecated: null, latest: null, license: null, absent: reg?.absent === true };
				// A definitive 404/410 from every registry (a private package) is an answer too: saved,
				// so that an offline replay classifies the package as the online scan did.
				if (!offline && ex.absent) cache.entries[key] = ex;
			}
		}
		// Absent from EVERY configured registry: an internal package. Only a definitive
		// 404/410 from all of them gets here — a timeout leaves it unknown and silent.
		if (ex.absent) result.private.push({ dep: t, ecosystem: "nuget" });
		if (ex.license) result.licensed.push({ dep: t, licenses: ex.license, source: "nuget" });
		if (ex.deprecated) {
			result.deprecated.push({ dep: t, severity: "MEDIUM", replacement: ex.deprecated.replacement, reason: ex.deprecated.reason, source: "nuget" });
			if (verbose) process.stdout.write(`  deprecated: ${t.name}@${t.version}\n`);
		}
		const newest = ex.newest ?? ex.latest, later = newest && isLater(newest, t.version) ? newest : null;
		if (allLibs && later) {
			// A page that did not answer can hold a later one: outdated is established, the latest release is not.
			result.outdated.push({ dep: t, ...(ex.pagesUnread ? { latest: null, atLeast: later } : { latest: later }), releaseDate: null });
			if (verbose) process.stdout.write(`  outdated: ${t.name} ${t.version} → ${later}${ex.pagesUnread ? ' or later' : ''}\n`);
		}
	})));
	// Offline reads must not re-stamp freshness — a stale cache would then look
	// fresh to the next ONLINE run and skip its refetch.
	if (!offline) {
		if (!fresh) cache.meta = { fetchedAt: Date.now() };
		require('../../cache/policy').preserveEntries(cache, previous);
		saveCache(cache);
	}
	return result;
}

module.exports = { nugetRegistrationToFindings, checkNugetRegistryDeps, fetchRegistration, resolveRegistrationBase };
