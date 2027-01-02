/**
 * lib/providers/cveproject/download.js — fetch the CVEProject/cvelistV5 daily bundle and
 * build a compact Maven-relevant index (~5-20 MB).
 *
 * The bundle is ~500 MB+. getResource streams it through the shared cache,
 * and the bundled fflate decoder extracts it in bounded chunks. The extracted JSON
 * is deleted after the index is built.
 *
 * @author: N.BRAUN
 * @email: pp9ping@gmail.com
 */
const fs = require("fs");
const path = require("path");
const { pipeline } = require("node:stream/promises");
const { Readable } = require("node:stream");
const { extractZip } = require("./extract");

const { compareMavenVersions, versionLikeBound } = require("../../codecs/maven/version");

const CVE_DATA_DIR = path.join(require("../../cache/directory").getCacheDir(), "cve-data");
const CVE_INDEX_PATH = path.join(CVE_DATA_DIR, "maven-cve-index.json");
const CVE_META_PATH = path.join(CVE_DATA_DIR, "meta.json");

const KNOWN_JAVA_VENDORS = new Set([
	"apache", "org.apache", "com.apache",
	"spring", "springframework", "org.springframework", "pivotal", "pivotal_software",
	"fasterxml", "com.fasterxml",
	"jboss", "redhat", "wildfly",
	"oracle", "sun", "openjdk",
	"google", "com.google", "guava",
	"eclipse", "org.eclipse",
	"hibernate", "org.hibernate",
	"netty", "io.netty",
	"jetty", "eclipse_jetty",
	"tomcat", "apache_tomcat",
	"log4j", "logback",
	"struts", "apache_struts",
	"shiro", "apache_shiro",
	"xstream", "thoughtworks",
	"jackson", "snakeyaml",
	"squareup", "okhttp",
]);

// Curated CPE vendor:product → Maven coord map, shared with lib/providers/nvd/cpe.js. Used
// here at index-build time to retain product-only Java records as lookup
// candidates. Such a mapping does not establish an exact package identity.
let COORD_MAP_CACHE = null;
function coordMap() {
	if (!COORD_MAP_CACHE) {
		try { COORD_MAP_CACHE = require("../../../data/cpe-coord-map.json"); }
		catch { COORD_MAP_CACHE = { byVendorProduct: {} }; }
	}
	return COORD_MAP_CACHE;
}

/**
 * Resolve a CNA vendor/product pair to curated Maven coords. CNAs publish
 * legal-entity vendors ("Apache Software Foundation") and display products
 * ("Apache Log4j2"), so the lookup tries every vendor token against the
 * product as written (spaces → "_", CPE convention) and with the leading
 * vendor word stripped ("apache log4j2" → "log4j2").
 */
function curatedCoordsFor(vendor, product) {
	if (!product) return [];
	const map = coordMap().byVendorProduct || {};
	const p = String(product).toLowerCase().trim();
	const vTokens = String(vendor || "").toLowerCase().split(/[^a-z0-9.]+/).filter(Boolean);
	const candidates = new Set([p.replace(/\s+/g, "_")]);
	const words = p.split(/\s+/);
	while (words.length > 1 && vTokens.includes(words[0])) words.shift();
	candidates.add(words.join("_"));
	const out = new Set();
	for (const vt of vTokens) {
		for (const cand of candidates) {
			for (const c of map[`${vt}:${cand}`] || []) out.add(c);
		}
	}
	return [...out];
}

// A named module is narrower than a product family. Resolve it only through
// our existing vendor/coordinate catalogue, with matching product AND module
// names and a unique coordinate. Never fan a framework advisory out to modules.
function curatedModuleCoordsFor(a) {
	if (a.packageName || a.packageURL || a.purl || a.collectionURL || !Array.isArray(a.modules)) return [];
	if (!a.versions?.some(v => v.versionType === 'maven')) return [];
	const vendorTokens = String(a.vendor || '').toLowerCase().split(/[^a-z0-9.]+|\./).filter(Boolean);
	const product = String(a.product || '').toLowerCase();
	if (!a.modules.some(m => typeof m === 'string' && m.toLowerCase() === product)) return [];
	const candidates = new Set();
	for (const [vendorProduct, coords] of Object.entries(coordMap().byVendorProduct || {})) {
		if (!vendorTokens.includes(vendorProduct.split(':')[0])) continue;
		for (const c of coords) if (c.split(':')[1] === product) candidates.add(c);
	}
	return candidates.size === 1 ? [...candidates] : [];
}

// Only a coordinate actually named by the CNA is evidence of an exact Maven
// package. A product name, CPE, repository URL or curated mapping is not.
function explicitMavenCoordinate(affected) {
	const valid = value => /^[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+$/.test(value);
	let found = null;
	const record = coord => {
		if (found && found !== coord) return false;
		found = coord; return true;
	};
	for (const value of [affected?.packageURL, affected?.purl, affected?.packageName]) {
		if (typeof value !== 'string') continue;
		const name = value.trim();
		if (value === affected?.packageName && valid(name)) {
			// A contradictory registry is not Maven identity evidence. Unknown
			// repository hosts also cannot safely establish their ecosystem.
			if (affected.collectionURL) {
				let host;
				try { host = new URL(affected.collectionURL).hostname.toLowerCase(); } catch { return null; }
				if (!/^(?:repo1\.maven\.org|repo\.maven\.apache\.org|central\.sonatype\.com|repository\.jboss\.org|repo\.spring\.io|maven\.google\.com)$/.test(host)) return null;
			}
			if (!record(name)) return null;
			continue;
		}
		// Versioned or qualified purls impose additional constraints which the
		// CVE version ranges alone cannot safely establish.
		const m = /^pkg:maven\/([^/?#@]+)\/([^/?#@]+)$/i.exec(name);
		if (m) try {
			const coord = `${decodeURIComponent(m[1])}:${decodeURIComponent(m[2])}`;
			if (!valid(coord) || !record(coord)) return null;
		} catch { return null; }
		else if (/^pkg:/i.test(name) || value === affected?.purl) return null;
	}
	return found;
}

const PRODUCT_HEURISTIC = /^(spring-|jackson-|commons-|hibernate-|netty-|guava|log4j|slf4j|okhttp|httpclient|jetty-|tomcat-|struts-)/;

function isMavenRelevant(affected) {
	if (!affected || !Array.isArray(affected)) return false;
	for (const a of affected) {
		if (explicitMavenCoordinate(a)) return true;
		if (a.collectionURL && /maven|sonatype|jboss\.org|jcenter/i.test(a.collectionURL)) return true;
		if (a.versions?.some(v => v.versionType === "maven")) return true;
		const v = String(a.vendor || "").toLowerCase();
		const p = String(a.product || "").toLowerCase();
		// CNAs publish legal-entity vendor strings ("Apache Software Foundation",
		// "QOS.ch Sarl"): any single token matching a known Java vendor counts —
		// exact-set membership alone dropped CVE-2021-44228 from the index.
		if (KNOWN_JAVA_VENDORS.has(v)) return true;
		if (v.split(/[^a-z0-9.]+/).some(t => KNOWN_JAVA_VENDORS.has(t))) return true;
		// Heuristic: product names that look like Maven artifactIds — also after
		// stripping a leading vendor word ("apache log4j2" → "log4j2").
		const stripped = p.replace(/^[a-z0-9.]+\s+/, "");
		if (PRODUCT_HEURISTIC.test(p) || PRODUCT_HEURISTIC.test(stripped)) return true;
		if (curatedCoordsFor(a.vendor, a.product).length) return true;
	}
	return false;
}

const DESCRIPTION_LENGTH = 400;
function englishDescription(cveJson) {
	const descs = cveJson?.containers?.cna?.descriptions || cveJson?.containers?.adp?.[0]?.descriptions || [];
	const en = descs.find(d => (d.lang || "").startsWith("en"));
	return (en?.value || descs[0]?.value || "").trim();
}
function extractDescription(cveJson) {
	const txt = englishDescription(cveJson);
	return txt.length > DESCRIPTION_LENGTH ? txt.slice(0, DESCRIPTION_LENGTH) + "…" : txt;
}

function extractSeverity(cveJson) {
	const containers = [cveJson?.containers?.cna, ...(cveJson?.containers?.adp || [])];
	for (const c of containers) {
		const metrics = c?.metrics;
		if (!Array.isArray(metrics)) continue;
		for (const m of metrics) {
			const cvss = m.cvssV3_1 || m.cvssV3_0 || m.cvssV4_0 || m.cvssV2_0;
			if (cvss) {
				return {
					severity: (cvss.baseSeverity || severityFromScore(cvss.baseScore) || "UNKNOWN").toUpperCase(),
					score: cvss.baseScore != null ? Number(cvss.baseScore) : null,
				};
			}
		}
	}
	return { severity: "UNKNOWN", score: null };
}

const { severityFromScore } = require("../../findings/severity");

/**
 * CVE 5.x `versions[]` entries may carry a `changes[]` timeline: the range
 * [version, lessThan*) starts in `status` and flips at each `at` boundary.
 * That is how CVE-2021-44228 encodes its affected windows (2.0-beta9→2.3.1,
 * 2.4→2.12.2, 2.13.0→2.15.0). Expand them into plain affected windows the
 * matcher already understands; ignoring `changes` would both miss real hits
 * and flag the patched 2.12.2/2.3.1 backport lines.
 */
function expandVersionChanges(v) {
	if (v.changes == null || (Array.isArray(v.changes) && !v.changes.length)) return null;
	const changes = Array.isArray(v.changes) ? v.changes.filter(c => c && c.at) : [];
	const cmp = require('./version-verdict').comparator(v.versionType);
	const unknown = () => [{version:'*', status:'unknown', versionType:v.versionType}];
	if (!cmp || typeof v.version !== 'string' || (v.version !== '0' && cmp(v.version,v.version) !== 0) ||
		!Array.isArray(v.changes) || !['affected','unaffected'].includes(String(v.status || '').toLowerCase()) ||
		changes.length !== v.changes.length || changes.some(c => typeof c.at !== 'string' || cmp(c.at,c.at) !== 0 || !['affected','unaffected'].includes(String(c.status || '').toLowerCase()))) return unknown();
	const compare = (a,b) => a === '0' || b === '0' ? (a === b ? 0 : a === '0' ? -1 : 1) : cmp(a,b);
	const upper = v.lessThan ?? v.lessThanOrEqual;
	if (upper == null || (v.lessThan != null && v.lessThanOrEqual != null) ||
		(upper != null && upper !== '*' && (typeof upper !== 'string' || compare(upper,upper) !== 0 || compare(v.version,upper) >= 0)) ||
		changes.some(c => compare(c.at,v.version) < 0 || (upper && upper !== '*' && compare(c.at,upper) >= 0))) return unknown();
	const sorted = [...changes].sort((a, b) => cmp(a.at, b.at));
	if (sorted.some((c,i) => i && cmp(sorted[i-1].at,c.at) === 0)) return unknown();
	const windows = [];
	let status = String(v.status || "affected").toLowerCase();
	let start = v.version;
	for (const c of sorted) {
		windows.push({ version: start, status, versionType: v.versionType, lessThan: c.at, lessThanOrEqual: undefined });
		status = String(c.status || "").toLowerCase();
		start = c.at;
	}
	windows.push({ version: start, status, versionType: v.versionType, lessThan: v.lessThan, lessThanOrEqual: v.lessThanOrEqual });
	return windows;
}

function extractAffectedRanges(affected) {
	const out = [];
	for (const a of affected || []) {
		const explicit = explicitMavenCoordinate(a);
		// Curated mappings find candidates only; they do not prove that the
		// advisory applies to any particular Maven artifact.
		const moduleCoords = explicit ? [] : curatedModuleCoordsFor(a);
		const packageNames = explicit ? [explicit] : moduleCoords.length ? moduleCoords : curatedCoordsFor(a.vendor, a.product);
		const vendor = a.vendor ? String(a.vendor).toLowerCase() : null;
		const product = a.product ? String(a.product).toLowerCase() : null;
		const versions = Array.isArray(a.versions) ? a.versions : [];
		const ranges = versions.flatMap(v => expandVersionChanges(v) || [{
			version: v.version,
			status: v.status,
			versionType: v.versionType,
			lessThan: v.lessThan,
			lessThanOrEqual: v.lessThanOrEqual,
		}]);
		out.push({ packageName: packageNames[0] || null, packageNames, vendor, product, ranges,
			...(a._rangeEvidence ? {rangeEvidence:a._rangeEvidence} : {}),
			defaultStatus: ['affected','unaffected','unknown'].includes(a.defaultStatus) ? a.defaultStatus : 'unknown',
			...(Array.isArray(a.platforms) && a.platforms.length ? { platforms: a.platforms } : {}),
			...(a._affectedProvider ? { affectedProvider: a._affectedProvider } : {}),
			coordinateEvidence: explicit ? 'explicit-coordinate' : moduleCoords.length ? 'curated-module' : 'curated-product' });
	}
	return out;
}

// Exclusive upper bounds can name a fix; an inclusive bound is still affected.
// The matched branch is selected separately by cve-match, not by this summary.
function fixVersionFromRanges(ranges) {
	let best = null;
	for (const r of ranges) {
		for (const u of [r.lessThan]) {
			if (!versionLikeBound(u)) continue;
			const s = String(u).trim();
			if (!best || compareMavenVersions(s, best) > 0) best = s;
		}
	}
	return best;
}

function extractMavenRelevantCve(json) {
	const cveId = json?.cveMetadata?.cveId || json?.cve?.id;
	if (!cveId) return null;
	const description = extractDescription(json);
	const {normalizeLegacySplitRanges}=require('./legacy-ranges');
	const cna = Array.isArray(json?.containers?.cna?.affected) ? json.containers.cna.affected.map(a => ({...normalizeLegacySplitRanges(a,description,json.containers.cna.x_legacyV4Record), _affectedProvider: {kind:'cna', name:json.containers.cna.providerMetadata?.shortName || null}})) : [];
	// ADPs may provide structured package evidence that is absent from the
	// CNA. Only ingest ADP entries with an explicit Maven coordinate; product
	// names and CPEs remain candidates, not proof of a package identity.
	const adps = Array.isArray(json?.containers?.adp) ? json.containers.adp : [];
	const affected = [...cna, ...adps.flatMap(adp => Array.isArray(adp?.affected)
		? adp.affected.filter(a => explicitMavenCoordinate(a)).map(a => ({...a, _affectedProvider:{kind:'adp', name:adp.providerMetadata?.shortName || null}})) : [])];
	if (!isMavenRelevant(affected)) return null;

	const { severity, score } = extractSeverity(json);
	const ranges = extractAffectedRanges(affected);

	return {
		id: cveId,
		source: "CVEProject",
		severity,
		score,
		description,
		published: json?.cveMetadata?.datePublished || null,
		modified: json?.cveMetadata?.dateUpdated || null,
		affected: ranges,
		fixVersion: fixVersionFromRanges(ranges.flatMap(a => a.ranges)),
	};
}

// Schema 6 also recovers corroborated legacy split ranges and package identity.
// Schema 7 adds the affected entries of catalogued runtimes and services (addProductRecords). A new
// catalogue identity is indexed only by a rebuild. The list names the identities it was indexed with: one that
// lacks a product asked for is refreshed for it (localListState "outdated") and stays valid for the others, so
// the identities of the Android applications (data/android-app-products.json) came without a new version.
// Schema 8 adds the identities of the ConanCenter packages (data/conancenter-cpe.json).
const MAVEN_INDEX_VERSION = 8;
function isCurrentCveIndex(index) { return index?.meta?.indexVersion === MAVEN_INDEX_VERSION; }
function newIndex() {
	return {
		meta: { indexVersion: MAVEN_INDEX_VERSION, builtAt: null, releaseTag: null, cveCount: 0 },
		byPackageName: {},
		byProduct: {},
		byProductRecord: {},
	};
}

let applicationKeySet = null;
const applicationKeys = () => applicationKeySet ||= new Set([...require("../../advisories/android-app-records").applications.values()].flatMap(require("../../advisories/product-records").productIdentityKeys));

// The product record lanes (lib/advisories/product-records.js) read what a record states as affected for
// a catalogued runtime, service or ConanCenter package. Keep each CNA or ADP affected entry that carries one of the catalogue's
// identities (a CPE 2.3 name of its `cpes`, or its vendor/product pair), under that identity's key, with
// its version statements as written. Entries of other products are not kept.
function addProductRecords(index, json, identities) {
	if (json?.cveMetadata?.state !== "PUBLISHED" || typeof json.cveMetadata.cveId !== "string") return 0;
	const { entryIdentityKeys } = require("../../advisories/product-records");
	const containers = [["cna", json.containers?.cna], ...(Array.isArray(json.containers?.adp) ? json.containers.adp : []).map(adp => ["adp", adp])];
	let common = null, kept = 0;
	for (const [kind, container] of containers) {
		const affected = Array.isArray(container?.affected) ? container.affected : [];
		affected.forEach((a, entry) => {
			const keys = entryIdentityKeys(a).filter(key => identities.has(key));
			if (!keys.length) return;
			common ||= { ...extractSeverity(json), description: extractDescription(json),
				published: json.cveMetadata.datePublished || null, modified: json.cveMetadata.dateUpdated || null };
			const statement = v => {
				const out = {};
				for (const k of ["version", "status", "versionType", "lessThan", "lessThanOrEqual"]) if (v?.[k] != null) out[k] = v[k];
				if (Array.isArray(v?.changes)) out.changes = v.changes.map(c => ({ at: c?.at, status: c?.status }));
				return out;
			};
			// The systems the CPE names of the entry are for (target_sw, the eleventh field).
			const targets = a => [...new Set((Array.isArray(a.cpes) ? a.cpes : []).filter(c => typeof c === "string" && c.startsWith("cpe:2.3:"))
				.map(c => c.split(/(?<!\\):/)[10]).filter(Boolean))];
			const projection = { id: json.cveMetadata.cveId, source: "CVEProject", recordLane: 1,
				container: { kind, name: container.providerMetadata?.shortName || null }, entry,
				vendor: typeof a.vendor === "string" ? a.vendor : null, product: typeof a.product === "string" ? a.product : null,
				versions: Array.isArray(a.versions) ? a.versions.map(statement) : [],
				defaultStatus: typeof a.defaultStatus === "string" ? a.defaultStatus : null,
				...(Array.isArray(a.platforms) && a.platforms.length ? { platforms: a.platforms.filter(p => typeof p === "string") } : {}),
				...(targets(a).length ? { targets: targets(a) } : {}),
				...common,
				// The readers of Chrome, WebView and Firefox records take the systems and releases from the whole text.
				...(keys.some(key => applicationKeys().has(key)) && englishDescription(json).length > DESCRIPTION_LENGTH ? { fullText: englishDescription(json) } : {}) };
			for (const key of keys) (index.byProductRecord[key] ||= []).push(projection);
			kept++;
		});
	}
	return kept;
}

function addToIndex(index, cve) {
	for (const a of cve.affected) {
		const entry = {
			id: cve.id,
			source: cve.source || "CVEProject",
			severity: cve.severity,
			score: cve.score,
			description: cve.description,
			fixVersion: cve.fixVersion,
			ranges: a.ranges,
			vendor: a.vendor,
			product: a.product,
			coordinateEvidence: a.coordinateEvidence || 'unknown', defaultStatus: a.defaultStatus || 'unknown',
			...(a.rangeEvidence ? {rangeEvidence:a.rangeEvidence} : {}),
			...(a.platforms?.length ? { platforms: a.platforms } : {}),
			...(a.affectedProvider ? { affectedProviders: [a.affectedProvider] } : {}),
		};
		const names = a.packageNames?.length ? a.packageNames : (a.packageName ? [a.packageName] : []);
		for (const n of names) {
			(index.byPackageName[String(n).toLowerCase()] ||= []).push({ ...entry, exactPackageName: ['explicit-coordinate','curated-module'].includes(a.coordinateEvidence) ? String(n) : null });
		}
		if (a.product) {
			(index.byProduct[a.product] ||= []).push(entry);
		}
	}
}

async function fetchLatestRelease() {
	const headers = { "User-Agent": "vigievuln-cve-downloader" };
	if (process.env.GITHUB_TOKEN) headers.Authorization = `Bearer ${process.env.GITHUB_TOKEN}`;
	const res = await require("..").getResource("github", "cve-release", {}, { headers });
	if (!res.ok) throw new Error(`GitHub API HTTP ${res.status}`);
	const data = await res.json();
	const asset = data.assets?.find(a => /^(?:.*all[_-]cves.*|all|cves|cvelistv5)(?:\.zip)+$/i.test(a.name) && !/delta/i.test(a.name));
	if (!asset) throw new Error("no full CVE archive on latest cvelistV5 release");
	return { url: asset.browser_download_url, tag: data.tag_name, name: asset.name };
}

async function download(url, dest, opts = {}) {
	const { tag, name, onProgress } = opts;
	const canonical = require("..").getProvider("github").build("cve-archive", { tag, name }).url;
	const res = await require("..").getResource("github", "cve-archive", { tag, name }, {
		streaming: true, ...(url === canonical ? {} : { urlOverride: url, direct: true }),
	});
	if (!res.ok || !res.body) throw new Error(`download HTTP ${res.status}`);
	const tmp = dest + ".tmp-" + require("node:crypto").randomBytes(6).toString("hex");
	try {
		const source = Readable.fromWeb(res.body);
		if (onProgress) {
			const total = Number(res.headers.get("content-length"));
			let bytes = 0, lastMiB = 0;
			source.on("data", chunk => {
				bytes += chunk.length;
				const mib = Math.floor(bytes / 1048576);
				if (mib <= lastMiB) return;
				lastMiB = mib;
				onProgress("Downloading archive", total > 0 ? `${mib}/${Math.ceil(total / 1048576)} MiB` : `${mib} MiB`);
			});
		}
		await pipeline(source, fs.createWriteStream(tmp));
		await fs.promises.rename(tmp, dest);
	} catch (error) { await fs.promises.rm(tmp, { force: true }); throw error; }
}

function walkJsonFiles(dir, onFile) {
	const stack = [dir];
	let count = 0;
	while (stack.length) {
		const cur = stack.pop();
		let entries;
		try { entries = fs.readdirSync(cur, { withFileTypes: true }); }
		catch { continue; }
		for (const e of entries) {
			const p = path.join(cur, e.name);
			if (e.isDirectory()) stack.push(p);
			else if (e.name.endsWith(".json")) {
				try { onFile(p); count++; } catch { /* skip malformed */ }
			}
		}
	}
	return count;
}

async function buildCveIndex(extractDir, opts = {}) {
	const { verbose, releaseTag, cacheDir = path.dirname(CVE_DATA_DIR), onProgress } = opts;
	const index = newIndex();
	let processed = 0;
	let added = 0;
	const tick = 5000;
	const identities = new Set(require("../../advisories/product-records").catalogueIdentityKeys());
	onProgress?.("Indexing CVE files");
	walkJsonFiles(extractDir, file => {
		processed++;
		let json;
		try { json = JSON.parse(fs.readFileSync(file, "utf8")); }
		catch { return; }
		const cve = extractMavenRelevantCve(json);
		if (cve) {
			addToIndex(index, cve);
			added++;
		}
		addProductRecords(index, json, identities);
		if (processed % tick === 0) {
			onProgress?.("Indexing CVE files", `${processed} scanned`);
			if (verbose) process.stdout.write(`\r  scanned ${processed} CVE files, ${added} Maven-relevant`);
		}
	});
	if (verbose) process.stdout.write(`\r  scanned ${processed} CVE files, ${added} Maven-relevant\n`);
	index.meta.builtAt = new Date().toISOString();
	index.meta.releaseTag = releaseTag || null;
	index.meta.fullArchive = opts.fullArchive === true;
	index.meta.cveCount = added;
	index.meta.productIdentities = [...identities];
	// Keep native records and REJECTED revisions alongside the legacy index.
	// This incremental import cannot infer withdrawals from absent files, so its
	// coverage is recorded as partial until a full reconciliation is available.
	const store = require('../../advisories/store').openAdvisoryStore({cacheDir});
	try {
		onProgress?.("Importing records into SQLite");
		// The importer writes aside in SQLite's transaction. Publish the lookup
		// and native records together, or roll both back on any import/save error.
		const atomicStore = { importEnvelopes(entries, options) {
			return store.importEnvelopes((async function* () {
				let count = 0;
				for await (const entry of entries) { count++; yield entry; }
				if (opts.fullArchive && !count) throw Error("CVEProject archive contains no CVE records");
				onProgress?.("Saving index");
				saveCveIndex(index, cacheDir, store.db);
			})(), options);
		} };
		await require('../../advisories/native').importCveDirectory(atomicStore, extractDir, {
			fetchedAt: Date.parse(index.meta.builtAt),
			provenance: { transport: 'direct', releaseTag: releaseTag || null },
			onProgress: count => onProgress?.("Importing records into SQLite", `${count} processed`),
		});
	}
	finally { store.close(); }
	return index;
}

function saveCveIndex(index, cacheDir = path.dirname(CVE_DATA_DIR), transactionDb) {
	const db=transactionDb || require('../../cache/db').getCacheDb(cacheDir);
	const insert=db.prepare('INSERT OR IGNORE INTO cve_lookup(kind,lookup_key,source,cve,affected_key,projection_json) VALUES (?,?,?,?,?,?)');
	const existing=db.prepare('SELECT projection_json FROM cve_lookup WHERE kind=? AND lookup_key=? AND source=? AND cve=? AND affected_key=?');
	const save = ()=>{
		db.exec('DELETE FROM cve_lookup');
		// Record-lane keys ("cve-record:…") hold a colon, which no Maven artifactId of the product bucket can.
		for(const [kind,buckets] of [['package',index.byPackageName],['product',index.byProduct],['product',index.byProductRecord || {}]])for(const [lookup,entries] of Object.entries(buckets))for(const entry of entries){
			const projection=JSON.stringify(entry),key=require('node:crypto').createHash('sha256').update(projection).digest('hex');
			const source=entry.source||'CVEProject',result=insert.run(kind,lookup,source,entry.id,key,projection);
			if(!result.changes && existing.get(kind,lookup,source,entry.id,key)?.projection_json!==projection)throw Error('CVE index projection hash collision');
		}
		const stamp=Date.parse(index.meta.builtAt);
		db.prepare(`INSERT INTO cache_snapshots(namespace,fetched_at,complete,stale,record_count,metadata_json) VALUES (?,?,?,?,?,?)
		 ON CONFLICT(namespace) DO UPDATE SET fetched_at=excluded.fetched_at,complete=excluded.complete,stale=excluded.stale,
		 record_count=excluded.record_count,metadata_json=excluded.metadata_json`).run('cve_lookup',stamp,1,0,index.meta.cveCount,JSON.stringify(index.meta));
	};
	if (transactionDb) save(); else db.transaction(save);
}

function loadCveIndex(cacheDir = path.dirname(CVE_DATA_DIR)) {
	const db=require('../../cache/db').getCacheDb(cacheDir);
	const snapshot=db.prepare("SELECT metadata_json FROM cache_snapshots WHERE namespace='cve_lookup'").get();
	if(!snapshot)return null;
	const statement=db.prepare('SELECT projection_json FROM cve_lookup WHERE kind=? AND lookup_key=?');
	const bucket=kind=>new Proxy(Object.create(null),{get(_target,key){
		if(typeof key!=='string')return undefined;
		return statement.all(kind,key).map(row=>JSON.parse(row.projection_json));
	}});
	return {meta:JSON.parse(snapshot.metadata_json),byPackageName:bucket('package'),byProduct:bucket('product'),byProductRecord:bucket('product')};
}

function isCveIndexFresh(maxAgeHours = 4, cacheDir = path.dirname(CVE_DATA_DIR)) {
	try {
		const meta=loadCveIndex(cacheDir)?.meta;
		// Rows of a prepared archive or of a relay cover some products only: an online scan still needs the full list.
		if (!meta.builtAt || meta.projectScoped) return false;
		const age = Date.now() - new Date(meta.checkedAt || meta.builtAt).getTime();
		// A TTL longer than the run's max-age does not keep an older list online: its check would not count.
		return age < maxAgeHours * 3600 * 1000 && !require('../../cache/policy').pastMaxAge(cveIndexDate(meta), Date.now(), 'cveproject');
	} catch { return false; }
}
/** The date of a saved CVE list: its last check against the release, else its build; null when undated. */
function cveIndexDate(meta) {
	const at = Date.parse(meta?.checkedAt || meta?.builtAt || '');
	return Number.isFinite(at) && at > 0 ? at : null;
}
/** --max-advisory-age: why the saved CVE list is not used (as if none were saved), or null. */
function cveIndexTooOld(cacheDir = path.dirname(CVE_DATA_DIR)) {
	const meta = loadCveIndex(cacheDir)?.meta, policy = require('../../cache/policy');
	return !meta || policy.withinMaxAge(cveIndexDate(meta)) ? null : policy.tooOld('The local CVE list', cveIndexDate(meta));
}

// The archive is some 700 MB and unpacks to several GB. Processes that share a cache (parallel scans of one
// machine) must not each download and unpack their own copy side by side: the first takes this lock, the others
// wait for it. A lock whose owner stopped refreshing it is taken over; its owner was killed. The CLI start's cache
// purge keeps the lock and the staging directories (refresh-files.js): another process may be using them.
const { REFRESH_LOCK, STAGING_PREFIX } = require('./refresh-files');
// Where a process id means one process: this machine since its start and, on Linux, this PID namespace (a container
// has its own, even when it shares the host's name). Elsewhere only the age of the lock tells that its owner is gone.
function processScope() {
	const read = f => { try { return f(); } catch { return ''; } };
	return [require('node:os').hostname(), read(() => fs.readFileSync('/proc/sys/kernel/random/boot_id', 'utf8').trim()), read(() => fs.readlinkSync('/proc/self/ns/pid'))].join('|');
}
function ownerIsDead(file) {
	try {
		const [, pid, scope] = fs.readFileSync(file, 'utf8').split('\n');
		if (!/^[1-9]\d*$/.test(pid || '') || scope !== processScope()) return false;
		process.kill(Number(pid), 0);
		return false;
	} catch (error) { return error.code === 'ESRCH'; }
}
async function acquireRefreshLock(cacheDir, { onProgress, refreshLock = {} } = {}) {
	const { staleMs = 30 * 60 * 1000, waitMs = 60 * 60 * 1000, pollMs = 2000, beatMs = 60 * 1000 } = refreshLock;
	const file = path.join(cacheDir, REFRESH_LOCK), deadline = Date.now() + waitMs;
	let waited = false;
	// A token of this holder: process ids repeat across containers sharing the cache.
	const token = require('node:crypto').randomBytes(16).toString('hex') + `\n${process.pid}\n${processScope()}`;
	// Taking, taking over and releasing are each one step for every process that shares the cache: under the write lock of
	// its database, which ends with its process. Nobody waits for that lock here: an import can hold it for minutes.
	const alone = action => require('../../cache/db').getCacheDb(cacheDir).transaction(action, { nowait: true });
	const held = () => { try { return fs.statSync(file); } catch (error) { if (error.code === 'ENOENT') return null; throw error; } };
	const ours = () => { try { return fs.readFileSync(file, 'utf8') === token; } catch { return false; } };
	const take = () => alone(() => {
		const lock = held();
		if (lock && Date.now() - lock.mtimeMs <= staleMs && !ownerIsDead(file)) return false;
		if (lock) fs.unlinkSync(file);
		fs.writeFileSync(file, token, { flag: 'wx', mode: 0o600 });
		return true;
	});
	for (;;) {
		// On Windows a file another process is reading cannot be removed: tried again.
		try { if (take()) break; } catch (error) { if (!['EEXIST', 'EPERM', 'EBUSY', 'EACCES'].includes(error.code) || !fs.existsSync(file)) throw error; }
		if (Date.now() >= deadline) throw new Error('another process has been refreshing the CVE list for too long; retry later or use --offline');
		if (!waited) onProgress?.('Waiting for a refresh started by another process');
		waited = true;
		await new Promise(resolve => setTimeout(resolve, Math.max(1, Math.min(pollMs, deadline - Date.now()))));
	}
	// A lock taken over meanwhile (its holder looked dead) belongs to another process: it is left as it is.
	const beat = setInterval(() => { try { const now = new Date(); if (ours()) fs.utimesSync(file, now, now); } catch { /* released */ } }, beatMs);
	beat.unref();
	const release = () => {
		clearInterval(beat);
		const remove = () => { if (ours()) fs.unlinkSync(file); return true; };
		try {
			// The database is busy: a lock refreshed lately is taken over by nobody, and can be removed without it.
			// An older one is left: the next process takes it over.
			if (alone(remove) === null && Date.now() - (held()?.mtimeMs ?? 0) < staleMs / 2) remove();
		} catch { /* already gone */ }
	};
	release.waited = waited;
	return release;
}

async function downloadCveData(opts = {}) {
	const { verbose, force, revalidate, cacheDir = path.dirname(CVE_DATA_DIR), onProgress } = opts;
	await fs.promises.mkdir(cacheDir, { recursive: true });
	if (!force && !revalidate && isCurrentCveIndex(loadCveIndex(cacheDir)) && isCveIndexFresh(4, cacheDir)) {
		if (verbose) console.log("CVE index is fresh (<4h); skipping download");
		return loadCveIndex(cacheDir);
	}

	if (verbose) console.log("📥 fetching latest CVE release metadata…");
	onProgress?.("Checking latest release");
	const { url, tag, name } = await fetchLatestRelease();
	if (verbose) console.log(`   ${tag} → ${name}`);
	const cached=loadCveIndex(cacheDir);
	const db=require('../../cache/db').getCacheDb(cacheDir);
	const snapshot=db.prepare("SELECT complete,stale FROM cache_snapshots WHERE namespace='cve_lookup'").get();
	if (!force && isCurrentCveIndex(cached) && snapshot?.complete === 1 && snapshot.stale === 0 && tag && cached.meta.releaseTag === tag) {
		const checkedAt=new Date().toISOString(), meta={...cached.meta,checkedAt};
		db.prepare("UPDATE cache_snapshots SET fetched_at=?,metadata_json=? WHERE namespace='cve_lookup'").run(Date.parse(checkedAt),JSON.stringify(meta));
		if (verbose) console.log('CVE release unchanged; retained local index');
		return loadCveIndex(cacheDir);
	}

	// One refresh at a time per cache: a second process waits for the first, then finds its result.
	const release = await acquireRefreshLock(cacheDir, opts);
	let staging;
	try {
		if (release.waited && !force) {
			const refreshed = loadCveIndex(cacheDir);
			if (isCurrentCveIndex(refreshed) && tag && refreshed.meta.releaseTag === tag) return refreshed;
		}
		// Staging directories left by killed refreshes are removed, once old enough that no process can still be
		// writing them: a directory written recently is never touched, even if the lock was taken over.
		const { staleMs = 30 * 60 * 1000 } = opts.refreshLock || {};
		for (const name of await fs.promises.readdir(cacheDir)) {
			if (!name.startsWith(STAGING_PREFIX)) continue;
			const dir = path.join(cacheDir, name);
			const stat = await fs.promises.lstat(dir).catch(() => null);
			if (stat?.isDirectory() && Date.now() - stat.mtimeMs > staleMs) await fs.promises.rm(dir, { recursive: true, force: true });
		}
	// Never extract over previous data. A failed refresh leaves only disposable
	// staging files; the persistent data swaps at the SQLite commit above.
	staging = await fs.promises.mkdtemp(path.join(cacheDir, STAGING_PREFIX));
	const zipPath = path.join(staging, 'cves.zip'), extractDir = path.join(staging, 'extracted');
		if (verbose) console.log("📥 downloading CVE zip (this may take a while)…");
		onProgress?.("Downloading archive");
		await download(url, zipPath, { tag, name, onProgress });
		if (verbose) console.log("📦 extracting…");
		onProgress?.("Extracting archive");
		await extractZip(zipPath, extractDir, { verbose, limits: opts.extractLimits });
		if (verbose) console.log("🔎 building Maven CVE index…");
		return await buildCveIndex(extractDir, { verbose, releaseTag: tag, fullArchive:true, cacheDir, onProgress });
	} finally {
		// Cleanup must not mask a refresh error or turn a committed refresh into
		// an apparent failure. Staging is never consulted as cached CVE data.
		try { if (staging) await fs.promises.rm(staging, { recursive: true, force: true }); }
		catch (error) { console.warn(`CVEProject staging cleanup failed: ${error.message}`); }
		release();
	}
}

/**
 * Single entry point used by vigievuln.js: returns a usable CVE index,
 * downloading/refreshing as needed.
 */
async function ensureCveIndex(opts = {}) {
	const { force, offline, verbose, ttlMs = 4 * 3600000, cacheDir = path.dirname(CVE_DATA_DIR) } = opts;
	if (!Number.isFinite(ttlMs) || ttlMs < 0) throw new Error("invalid CVEProject TTL");
	const cached = loadCveIndex(cacheDir);
	if (offline) {
		const note = state => require('../../cache/policy').savedDataNote(true, 'cveproject', state, cveIndexDate(cached?.meta));
		if (!cached) throw Object.assign(new Error("--cve-offline set but no cached CVE index found"), note('missing'));
		// Older than --max-advisory-age: no answer, as if no list were saved.
		const tooOld = cveIndexTooOld(cacheDir);
		if (tooOld) throw Object.assign(new Error(tooOld), {code: 'CACHE_TOO_OLD'}, note('too-old'));
		return cached;
	}
	if (!force && !require('../../cache/policy').shouldForceUpdate() && isCurrentCveIndex(cached) && isCveIndexFresh(ttlMs / 3600000, cacheDir)) return cached;
	return downloadCveData({ verbose, force: !!force, revalidate: true, cacheDir, onProgress: opts.onProgress });
}

module.exports = {
	CVE_DATA_DIR,
	CVE_INDEX_PATH,
	CVE_META_PATH,
	downloadCveData,
	acquireRefreshLock,
	buildCveIndex,
	loadCveIndex,
	isCveIndexFresh,
	cveIndexDate,
	cveIndexTooOld,
	ensureCveIndex,
	extractMavenRelevantCve,
	extractAffectedRanges,
	isMavenRelevant,
	curatedCoordsFor,
	newIndex,
	addToIndex,
	addProductRecords,
	MAVEN_INDEX_VERSION,
	isCurrentCveIndex,
};
