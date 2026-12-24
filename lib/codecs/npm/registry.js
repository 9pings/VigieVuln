/**
 * lib/npm/registry.js — npm registry queries for the npm half of the
 * EOL/obsolete/outdated story.
 *
 * Two authoritative, online signals come from one packument fetch:
 *   - deprecated: the maintainer's `deprecated` string on the *resolved*
 *     version (the same data behind `npm WARN deprecated …`).
 *   - outdated:   `dist-tags.latest` vs. the resolved version.
 *
 * The point of querying the registry rather than a curated list is to skip
 * nothing: every npm dep is checked against the source of truth.
 *
 * `packumentToFindings` is the pure extractor (unit-tested without network);
 * `checkNpmRegistryDeps` is the cached, concurrent driver.
 *
 * @author: N.BRAUN
 * @email: pp9ping@gmail.com
 */
const fs = require("fs");
const { foldAbsent } = require("../../inventory/private-deps");
const path = require("path");
const os = require("os");
const pLimit = require("p-limit");
const { semverCompare, webjarToNpm } = require("./collect");
const { withPublic, authHeaderFor, normalise } = require("../../providers/registries");

const CACHE_DIR = path.join(require("../../cache/directory").getCacheDir());
const CACHE_PATH = path.join(CACHE_DIR, "npm-registry-cache.json");
const CACHE_MAX_AGE_MS = 4 * 3600 * 1000;
const sourceFetchedAt=new WeakMap();

function loadCache() {
	return require('../../cache/json').load(CACHE_DIR,'npm-registry',{ meta: { fetchedAt: 0 }, entries: {} });
}

function saveCache(data) {
	require('../../cache/json').save(CACHE_DIR,'npm-registry',data);
}

/** Pull a recommended replacement out of a free-form deprecation message. */
function replacementFromMessage(msg) {
	if (!msg) return null;
	const url = msg.match(/https?:\/\/\S+/);
	if (url) return url[0].replace(/[).,]+$/, "");
	return "see deprecation notice";
}

/**
 * Extract { deprecated, outdated } findings for one dep from its packument.
 * Pure — no network, no cache. Either field is null when not applicable.
 */
function packumentToFindings(packument, dep) {
	const out = { deprecated: null, outdated: null, license: null };
	if (!packument || typeof packument !== "object") return out;

	const versionEntry = packument.versions?.[dep.version];
	// License: prefer the resolved version's field, fall back to the packument root.
	const lic = versionEntry?.license ?? versionEntry?.licenses ?? packument.license ?? packument.licenses;
	if (lic) out.license = lic;
	const depMsg = versionEntry && typeof versionEntry.deprecated === "string"
		? versionEntry.deprecated.trim()
		: "";
	if (depMsg) {
		out.deprecated = {
			dep,
			severity: "MEDIUM",
			replacement: replacementFromMessage(depMsg),
			reason: depMsg,
			source: "npm",
		};
	}

	const latest = packument["dist-tags"]?.latest;
	// npm replaces a package removed for security reasons with a placeholder ("0.0.1-security"): not a release to move to.
	if (latest && dep.version && !/^\d+\.\d+\.\d+-security$/.test(latest)) {
		let behind = false;
		try { behind = semverCompare(dep.version, latest) < 0; }
		catch { behind = false; }
		if (behind) {
			const t = packument.time?.[latest];
			out.outdated = {
				dep,
				latest,
				releaseDate: typeof t === "string" ? t.slice(0, 10) : null,
			};
		}
	}
	return out;
}

/** registry path-encodes a scoped name's slash. */
function encodeName(name) {
	return name.startsWith("@") ? name.replace("/", "%2F") : encodeURIComponent(name);
}

/**
 * Fetch a packument, trying each custom registry first (with per-registry auth),
 * then the public registry.npmjs.org as the final fallback. Returns the parsed
 * packument, or { error } if every base failed.
 */
async function fetchPackument(name, opts = {}) {
	if (opts.offline) return null;
	const timeoutMs = opts.timeoutMs || 15000;
	const fetcher = opts.fetcher || globalThis.fetch;
	const bases = withPublic("npm", opts.registries || []);
	const enc = encodeName(name);
	let lastErr = null;
	const statuses = [];   // one per base: HTTP status, or null for a non-answer
	for (const base of bases) {
		// Per-request timeout: a single stalled connection must never hang the
		// whole run (one slow package would otherwise occupy a concurrency slot
		// forever and starve the pool).
		const url = normalise(base.url) + enc;
		const headers = { "User-Agent": "vigievuln-npm-registry", Accept: "application/json" };
		const ah = authHeaderFor(base);
		if (ah) headers.Authorization = ah;
		try {
			const publicRegistry = base.name === "public";
			const res = await require("../../providers").getResource("npm", "package", { name },
				{ fetcher, headers, ...(publicRegistry ? { requestTimeoutMs: timeoutMs } : { signal: AbortSignal.timeout(timeoutMs) }),
					...(base.name === "public" ? {} : { urlOverride: url, direct: true }) });
			if (res.ok) {
				const body=await res.json(),fetchedAt=Date.parse(res.headers?.get('x-fad-proxy-fetched-at')||'');
				if(body&&typeof body==='object'&&Number.isFinite(fetchedAt))sourceFetchedAt.set(body,fetchedAt);
				return body;
			}
			lastErr = require("../../providers").failureText(res);
			statuses.push(res.status);
		} catch (err) {
			lastErr = err.name === "TimeoutError" ? `timeout after ${timeoutMs}ms` : err.message;
			statuses.push(null);
		}
	}
	return { error: lastErr || "no data", absent: foldAbsent(statuses) };
}

/**
 * Check every npm dep against the registry.
 *
 * Returns { deprecated: [obsolete-shaped], outdated: [outdated-shaped] }.
 * Deprecation always runs (online); outdated is only collected when allLibs
 * is set, mirroring the Maven Central outdated gate (--no-all-libs).
 *
 * opts: { verbose, offline, allLibs, concurrency = 8 }
 */
async function checkNpmRegistryDeps(resolvedDeps, opts = {}) {
	const { verbose, offline, allLibs = true, concurrency = 8, onProgress, registries = [] } = opts;
	// Targets = npm deps (queried by their own name) + WebJars (queried by their
	// derived npm-equivalent name; version matches upstream). The original dep
	// is kept for display/results so the report shows e.g. org.webjars:angularjs.
	const targets = [];
	for (const d of resolvedDeps.values()) {
		if (!d.version) continue;
		if (d.ecosystem === "npm") {
			// A dependency the lockfile resolves from a Git forge, a file or a workspace is another artifact than the
			// registry package of that name: its deprecation and latest release say nothing about it (flot-axis from
			// github.com/markrcote/flot-axislabels, whose registry namesake is npm's "0.0.1-security" placeholder).
			if (require("../../findings/malware").resolvedOutsideRegistry(d)) continue;
			targets.push({ dep: d, npmName: d.artifactId, version: d.version }); continue;
		}
		const wj = webjarToNpm(d);
		if (wj?.name) targets.push({ dep: d, npmName: wj.name, version: d.version });
	}
	const result = { deprecated: [], outdated: [], licensed: [], private: [] };
	if (!targets.length) return result;

	const cache = loadCache();
	const fresh = (offline || !require("../../providers").hasHostedProxy()) && cache.meta?.fetchedAt && require('../../cache/policy').fresh(cache.meta.fetchedAt, CACHE_MAX_AGE_MS);
	// Older versions saved transient HTTP/transport failures as ordinary entries.
	for (const [key, entry] of Object.entries(require('../../cache/json').allEntries(cache.entries))) {
		if (entry?.error && !entry.absent && !offline) delete cache.entries[key];
	}
	const previous = !fresh && !offline ? {entries:cache.entries, fetchedAt:cache.meta?.fetchedAt} : null;
	if (!fresh && !offline) cache.entries = {};

	const cacheKey = t => `${t.npmName}@${t.version}`;
	// A definitive packument 404/410 is evidence about the package name, not
	// just the version used for the probe. Preserve it across versions offline
	// unless another cached observation for that name found a packument.
	const offlineAbsent = new Map();
	if (offline) for (const [key, value] of Object.entries(require('../../cache/json').allEntries(cache.entries))) {
		const split = key.lastIndexOf('@');
		if (split <= 0) continue;
		const name = key.slice(0, split), status = offlineAbsent.get(name) || { absent: false, present: false };
		if (value?.absent) status.absent = true;
		else if (value && !value.error) status.present = true;
		offlineAbsent.set(name, status);
	}
	const liveCount = offline ? 0 : targets.filter(t => !cache.entries[cacheKey(t)]).length;
	if (liveCount && !offline && !onProgress) {
		console.log(`📦 npm registry: checking ${targets.length} packages for deprecation${allLibs ? " + outdated" : ""} (${liveCount} live, ${targets.length - liveCount} cached)…`);
	}

	// Incremental progress — fetching ~hundreds/thousands of packuments at
	// concurrency N would otherwise be total silence for a minute or more.
	const unavailable = [];
	let processed = 0;
	let oldestFetchedAt=Date.now();
	const startedAt = Date.now();
	const printProgress = (final = false) => {
		if (onProgress) { onProgress(processed, targets.length); return; }
		if (!liveCount) return;
		const elapsed = Math.round((Date.now() - startedAt) / 1000);
		const pct = Math.round((processed / targets.length) * 100);
		const line = `   npm registry: ${processed}/${targets.length} (${pct}%) — ${elapsed}s`;
		if (process.stdout.isTTY) process.stdout.write(`\r${line}${final ? "\n" : "          "}`);
		else if (final) console.log(line);
	};

	const limit = pLimit(concurrency);
	await Promise.all(targets.map(t => limit(async () => {
		const { dep, npmName, version } = t;
		const key = cacheKey(t);
		let extracted = cache.entries[key];
		if (!extracted && offline) {
			const status = offlineAbsent.get(npmName);
			if (status?.absent && !status.present) extracted = { absent: true };
		}
		if (!extracted && offline && !registries.length) {
			const seeded=require('../../inventory/package-versions').getVersion('npm',npmName,version);
			if (seeded) {
				const manifest=JSON.parse(seeded.body);
				const f=packumentToFindings({versions:{[version]:manifest}},{version});
				extracted={deprecated:f.deprecated,latest:null,latestDate:null,license:f.license || null};
			}
		}
		if (!extracted) {
			const packument = await fetchPackument(npmName, { offline, registries, fetcher:opts.fetcher });
			if(packument&&typeof packument==='object')oldestFetchedAt=Math.min(oldestFetchedAt,sourceFetchedAt.get(packument)||Date.now());
			if (packument && !packument.error) {
				const f = packumentToFindings(packument, { version });
				extracted = {
					deprecated: f.deprecated ? { reason: f.deprecated.reason, replacement: f.deprecated.replacement } : null,
					latest: f.outdated ? f.outdated.latest : null,
					latestDate: f.outdated ? f.outdated.releaseDate : null,
					license: f.license || null,
				};
				cache.entries[key] = extracted;
			} else {
				extracted = { deprecated: null, latest: null, latestDate: null, error: packument?.error || "no data", absent: packument?.absent === true };
				if (!offline && extracted.absent) cache.entries[key] = extracted;
			}
		}
		if (extracted.error && !extracted.absent && (!offline || cache.entries[key]?.error)) {
			unavailable.push(`${key} (${extracted.error})`);
			extracted = previous?.entries?.[key] || extracted;
		}
		processed++;
		printProgress();
		// Absent from EVERY configured registry: an internal package. Only a definitive
		// 404/410 from all of them gets here — a timeout leaves it unknown and silent.
		if (extracted.absent) result.private.push({ dep: dep, ecosystem: "npm" });
		if (extracted.deprecated) {
			result.deprecated.push({
				dep,
				severity: "MEDIUM",
				replacement: extracted.deprecated.replacement,
				reason: extracted.deprecated.reason,
				source: "npm",
			});
			if (verbose) process.stdout.write(`  deprecated: ${npmName}@${version}\n`);
		}
		if (allLibs && extracted.latest) {
			result.outdated.push({ dep, latest: extracted.latest, releaseDate: extracted.latestDate || null });
			if (verbose) process.stdout.write(`  outdated: ${npmName} ${version} → ${extracted.latest}\n`);
		}
		if (extracted.license) result.licensed.push({ dep, licenses: extracted.license, source: "npm" });
	})));
	if (unavailable.length) {
		// Registry metadata (deprecation, latest version) decides no vulnerability: a note on what was
		// assessed, never an advisory source that failed (lib/scan/reliability.js).
		opts.onWarning?.({type:'source-unavailable', source:'npm', capability:'registry', kind:'limit', severity:'info', affectsCompleteness:false, count:unavailable.length,
			message:`npm registry metadata unavailable for ${unavailable.length} package version(s). Deprecation and maintenance checks are incomplete.`,
			items:unavailable.sort()});
	}
	if (liveCount) printProgress(true);

	if (!offline) {
		if (!fresh) cache.meta = { fetchedAt: oldestFetchedAt };
		require('../../cache/policy').preserveEntries(cache, previous);
		saveCache(cache);
	}

	result.deprecated.sort((a, b) => a.dep.artifactId.localeCompare(b.dep.artifactId));
	result.outdated.sort((a, b) => a.dep.artifactId.localeCompare(b.dep.artifactId));
	if (liveCount && !offline && !onProgress) console.log(`   npm registry: ${result.deprecated.length} deprecated, ${result.outdated.length} outdated${opts.systemMaintenance ? " in registry checks (includes transitive dependencies)" : ""}`);
	return result;
}

module.exports = { packumentToFindings, checkNpmRegistryDeps, replacementFromMessage, fetchPackument };
