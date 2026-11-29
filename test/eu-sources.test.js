// European sources: ENISA EUVD (id + exploited catalogue), GCVE (GNA 0 = CVE) and the
// CERT-FR advisories citing a CVE. Zero network: every fetch is a mock, every cache a
// temp dir, and the offline paths run behind a fetcher that fails the test if touched.
const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { gcveId, enrichGcve } = require("../lib/providers/gcve/id");
const { enrichEuvd, parseMappingCsv, parseExploitedPage, euvdDate } = require("../lib/providers/euvd/enrich");
const { enrichCertFr, advisoryCves, staleAdvisories, indexByCve } = require("../lib/providers/certfr/enrich");
const { europeanReferences, euvdExploited } = require("../lib/findings/eu-refs");
const { getProvider } = require("../lib/providers");
const { makeDepRecord } = require("../lib/inventory/dep-record");

const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), "fad-eu-"));
const json = body => new Response(JSON.stringify(body), { status: 200, headers: { "content-type": "application/json" } });
const tripwire = async url => { throw new Error(`network touched offline: ${url}`); };
const matchesFor = (...ids) => ids.map(id => ({ cve: { id } }));

// ---------------------------------------------------------------- GCVE
test("GCVE: a CVE id lives in the reserved GNA 0 namespace, and nothing else maps", () => {
	assert.equal(gcveId("CVE-2021-44228"), "GCVE-0-2021-44228");
	assert.equal(gcveId("cve-2024-123456"), "GCVE-0-2024-123456");
	for (const x of ["GHSA-jfh8-c2jp-5v3q", "WF-123", "", null, "CVE-21-1"]) assert.equal(gcveId(x), null, String(x));
	const ms = enrichGcve([{ cve: { id: "CVE-2021-44228" } }, { cve: { id: "GHSA-x" } }]);
	assert.equal(ms[0].cve.gcve, "GCVE-0-2021-44228");
	assert.equal(ms[1].cve.gcve, undefined);
	const native = enrichGcve([{ cve: { id: "CVE-2021-44228", gcve: "GCVE-1-2021-12" } }]);
	assert.equal(native[0].cve.gcve, "GCVE-1-2021-12", "a native GNA identifier is not replaced by the GNA-0 alias");
});

// ---------------------------------------------------------------- EUVD
const CSV = "euvd_id,cve_id\nEUVD-2021-34768,CVE-2021-44228\nEUVD-2017-0001,CVE-2017-5638\nbroken line\n";
const page = (items, total) => ({ items, total });

test("EUVD parsers: mapping CSV, ENISA's date format, exploited aliases", () => {
	assert.deepEqual(parseMappingCsv(CSV), { "CVE-2021-44228": "EUVD-2021-34768", "CVE-2017-5638": "EUVD-2017-0001" });
	assert.equal(euvdDate("Oct 2, 2026, 12:00:00 AM"), "2026-10-02");
	assert.equal(euvdDate("garbage"), null);
	assert.deepEqual(parseExploitedPage(page([
		{ aliases: "GHSA-jfh8-c2jp-5v3q\nCVE-2021-44228\n", exploitedSince: "Dec 10, 2021, 12:00:00 AM" },
		{ aliases: "CVE-2026-0001", exploitedSince: null },
	])), { "CVE-2021-44228": "2021-12-10", "CVE-2026-0001": "" });
});

function euvdFetcher(calls) {
	return async url => {
		calls.push(url);
		if (url.endsWith("/dump/cve-euvd-mapping")) return new Response(CSV, { status: 200, headers: { "content-type": "text/csv" } });
		if (/exploited=true.*page=0/.test(url)) return json(page([{ aliases: "CVE-2021-44228", exploitedSince: "Dec 10, 2021, 12:00:00 AM" }], 1));
		throw new Error(`unexpected ${url}`);
	};
}

test("EUVD: bulk reads only — the project's CVE ids are never sent; then offline from cache", async () => {
	const dir = tmp(), calls = [];
	try {
		const ms = await enrichEuvd(matchesFor("CVE-2021-44228", "CVE-2017-5638", "CVE-2099-0001"), { fetcher: euvdFetcher(calls), cacheDir: dir });
		assert.deepEqual(ms[0].cve.euvd, { id: "EUVD-2021-34768", exploitedSince: "2021-12-10" });
		assert.deepEqual(ms[1].cve.euvd, { id: "EUVD-2017-0001", exploitedSince: null });
		assert.equal(ms[2].cve.euvd, undefined);
		assert.equal(calls.length, 2, "one mapping dump + one exploited page");
		assert.ok(calls.every(u => !u.includes("CVE-")), "no CVE id of the project leaves the machine");

		const off = await enrichEuvd(matchesFor("CVE-2021-44228"), { offline: true, fetcher: tripwire, cacheDir: dir });
		assert.equal(off[0].cve.euvd.id, "EUVD-2021-34768");
	} finally { require('../lib/cache/db').closeCacheDbs(); fs.rmSync(dir, { recursive: true, force: true }); }
});

test("EUVD: a failed refresh keeps serving the stale snapshot", async () => {
	const dir = tmp();
	try {
		require('../lib/cache/repository').createCacheRepository(dir).put('catalogue','euvd',{ _fetchedAt: 0,
			body: { byCve: { "CVE-2021-44228": "EUVD-2021-34768" }, exploited: {}, count: 1 } });
		const ms = await enrichEuvd(matchesFor("CVE-2021-44228"), { fetcher: async () => new Response("", { status: 503 }), cacheDir: dir });
		assert.equal(ms[0].cve.euvd.id, "EUVD-2021-34768");
	} finally { require('../lib/cache/db').closeCacheDbs(); fs.rmSync(dir, { recursive: true, force: true }); }
});

// ---------------------------------------------------------------- CERT-FR
const LISTING_AVIS = [
	{ reference: "CERTFR-2021-AVI-951", last_revision_date: "2021-12-14T00:00:00", title: "Vulnérabilité dans Apache Log4j", json_url: "/avis/CERTFR-2021-AVI-951/json/" },
	{ reference: "CERTFR-2022-AVI-016", last_revision_date: "2022-01-07T00:00:00", title: "Multiples vulnérabilités", json_url: "/avis/CERTFR-2022-AVI-016/json/" },
];
const LISTING_ALERTE = [{ reference: "CERTFR-2021-ALE-022", last_revision_date: "2021-12-20T00:00:00", title: "[MaJ] Vulnérabilité dans Apache Log4j" }];
const ADVISORIES = {
	"CERTFR-2021-AVI-951": { cves: [{ name: "CVE-2021-44228" }, { name: "cve-2021-44228" }] },
	"CERTFR-2022-AVI-016": { cves: [{ name: "CVE-2021-44228" }, { name: "CVE-2021-45046" }] },
	"CERTFR-2021-ALE-022": { cves: [{ name: "CVE-2021-44228" }] },
};
function certfrFetcher(calls, listing = { avis: LISTING_AVIS, alerte: LISTING_ALERTE }) {
	return async url => {
		calls.push(url);
		const idx = /cert\.ssi\.gouv\.fr\/(avis|alerte)\/json\/$/.exec(url);
		if (idx) return json(listing[idx[1]]);
		const adv = /\/(avis|alerte)\/(CERT[^/]+)\/json\/$/.exec(url);
		if (adv && ADVISORIES[adv[2]]) return json(ADVISORIES[adv[2]]);
		if (adv) return new Response("", { status: 404 });
		throw new Error(`unexpected ${url}`);
	};
}

test("CERT-FR pure helpers: CVE extraction, staleness by revision, newest-first index", () => {
	assert.deepEqual(advisoryCves(ADVISORIES["CERTFR-2021-AVI-951"]), ["CVE-2021-44228"]);
	const entries = { "CERTFR-2021-AVI-951": { rev: "2021-12-14T00:00:00" } };
	assert.deepEqual(staleAdvisories(LISTING_AVIS, entries, "avis").map(a => a.ref), ["CERTFR-2022-AVI-016"]);
	const byCve = indexByCve({ "CERTFR-2021-AVI-951": { kind: "avis", cves: ["CVE-1"] }, "CERTFR-2022-AVI-016": { kind: "avis", cves: ["CVE-1"] } });
	assert.deepEqual(byCve["CVE-1"].map(a => a.ref), ["CERTFR-2022-AVI-016", "CERTFR-2021-AVI-951"]);
});

test("CERT-FR: an alert edited in place is read again — by its new title, and daily while it is recent", async () => {
	const { refreshCertFrIndex, recheckDue, RECHECK_DAYS, RECHECK_EVERY_MS } = require("../lib/providers/certfr/enrich");
	const day = 86400000, now = Date.now(), stamp = ms => new Date(ms).toISOString().slice(0, 19) + ".000000";
	const recent = stamp(now - 5 * day), old = stamp(now - 60 * day);
	const entries = {
		"CERTFR-2026-ALE-015": { kind: "alerte", rev: recent, title: "Vulnérabilité dans OpenSSH", cves: [], description: "kept by the caller" },
		"CERTFR-2026-ALE-014": { kind: "alerte", rev: recent, title: "Vulnérabilité dans PHP", cves: ["CVE-2026-0001"], description: "kept by the caller" },
		"CERTFR-2026-ALE-009": { kind: "alerte", rev: old, title: "Vulnérabilité ancienne", cves: [] },
		"CERTFR-2026-AVI-0900": { kind: "avis", rev: recent, title: "Avis récent", cves: [] },
		"CERTFR-2026-AVI-0901": { kind: "avis", rev: recent, title: "Avis renommé", cves: [] },
	};
	const alerts = [{ reference: "CERTFR-2026-ALE-015", last_revision_date: recent, title: "[MàJ] Vulnérabilité dans OpenSSH" },
		{ reference: "CERTFR-2026-ALE-014", last_revision_date: recent, title: "Vulnérabilité dans PHP" },
		{ reference: "CERTFR-2026-ALE-009", last_revision_date: old, title: "Vulnérabilité ancienne" }];
	const avis = [{ reference: "CERTFR-2026-AVI-0900", last_revision_date: recent, title: "Avis récent" }, { reference: "CERTFR-2026-AVI-0901", last_revision_date: recent, title: "[MàJ] Avis renommé" }];
	// Without a recheck window: only what the listing shows under another title.
	assert.deepEqual(staleAdvisories(alerts, entries, "alerte"), [{ kind: "alerte", ref: "CERTFR-2026-ALE-015", rev: recent, title: "[MàJ] Vulnérabilité dans OpenSSH", recheck: true }]);
	assert.deepEqual(staleAdvisories(avis, entries, "avis").map(a => a.ref), ["CERTFR-2026-AVI-0901"]);
	// With one: every alert of the window, not the older one, not the routine advisories.
	const since = now - RECHECK_DAYS * day;
	assert.deepEqual(staleAdvisories(alerts, entries, "alerte", { recheckSince: since }).map(a => a.ref), ["CERTFR-2026-ALE-015", "CERTFR-2026-ALE-014"]);
	assert.deepEqual(staleAdvisories(avis, entries, "avis", { recheckSince: since }).map(a => a.ref), ["CERTFR-2026-AVI-0901"]);
	assert.equal(recheckDue(now - RECHECK_EVERY_MS + 60000, now), null, "less than a day since the last recheck");
	assert.equal(recheckDue(now - RECHECK_EVERY_MS, now), since); assert.equal(recheckDue(undefined, now), since);

	const dir = tmp();
	require("../lib/cache/directory").setActiveCacheDir(dir);
	try {
		const calls = [], content = { "CERTFR-2026-ALE-015": { cves: [{ name: "CVE-2026-123158" }] }, "CERTFR-2026-ALE-014": { cves: [{ name: "CVE-2026-0001" }] }, "CERTFR-2026-AVI-0901": { cves: [] } };
		const fetcher = async url => {
			calls.push(url);
			const idx = /\/(avis|alerte)\/json\/$/.exec(url); if (idx) return json(idx[1] === "avis" ? avis : alerts);
			const adv = /\/(CERT[^/]+)\/json\/$/.exec(url); return content[adv?.[1]] ? json(content[adv[1]]) : new Response("", { status: 404 });
		};
		const data = { meta: { fetchedAt: 0 }, entries: structuredClone(entries) };
		const first = await refreshCertFrIndex(data, { fetcher, cacheDir: false, recheckSince: since });
		assert.deepEqual([...first.changed].sort(), ["CERTFR-2026-ALE-015", "CERTFR-2026-AVI-0901"], "written: the alert that gained a CVE and a title, the retitled advisory");
		assert.equal(first.rechecked, true); assert.ok(data.meta.recheckedAt >= now);
		assert.deepEqual(data.entries["CERTFR-2026-ALE-015"], { kind: "alerte", rev: recent, title: "[MàJ] Vulnérabilité dans OpenSSH", cves: ["CVE-2026-123158"] });
		assert.equal(data.entries["CERTFR-2026-ALE-014"].description, "kept by the caller", "an alert read again and found unchanged keeps its entry");
		assert.deepEqual(calls.filter(u => /\/CERT/.test(u)).map(u => /\/(CERT[^/]+)\//.exec(u)[1]).sort(), ["CERTFR-2026-ALE-014", "CERTFR-2026-ALE-015", "CERTFR-2026-AVI-0901"]);
		// The next run of the day reads the listings only; a recheck that meets a 404 keeps what is known.
		calls.length = 0;
		assert.deepEqual(await refreshCertFrIndex(data, { fetcher, cacheDir: false }), { changed: [], failed: 0, rechecked: false });
		assert.equal(calls.length, 2);
		// A second edit under the same revision: the copy read a moment ago is not served again.
		content["CERTFR-2026-ALE-014"] = { cves: [{ name: "CVE-2026-0001" }, { name: "CVE-2026-0002" }] };
		assert.deepEqual((await refreshCertFrIndex(data, { fetcher, cacheDir: false, recheckSince: since })).changed, ["CERTFR-2026-ALE-014"]);
		assert.deepEqual(data.entries["CERTFR-2026-ALE-014"].cves, ["CVE-2026-0001", "CVE-2026-0002"]);
		delete content["CERTFR-2026-ALE-015"];
		assert.deepEqual((await refreshCertFrIndex(data, { fetcher, cacheDir: false, recheckSince: since })).changed, []);
		assert.deepEqual(data.entries["CERTFR-2026-ALE-015"].cves, ["CVE-2026-123158"]);
	} finally { require("../lib/cache/directory").setActiveCacheDir(null); require('../lib/cache/db').closeCacheDbs(); fs.rmSync(dir, { recursive: true, force: true }); }
});

test("CERT-FR: cold run indexes every advisory, a later run fetches only what was revised", async () => {
	const dir = tmp();
	try {
		const calls = [];
		const ms = await enrichCertFr(matchesFor("CVE-2021-44228", "CVE-2021-45046", "CVE-2099-0001"), { fetcher: certfrFetcher(calls), cacheDir: dir });
		assert.deepEqual(ms[0].cve.certfr.map(a => a.ref), ["CERTFR-2022-AVI-016", "CERTFR-2021-AVI-951", "CERTFR-2021-ALE-022"]);
		assert.equal(ms[0].cve.certfr.find(a => a.ref === "CERTFR-2021-ALE-022").kind, "alerte");
		assert.deepEqual(ms[1].cve.certfr.map(a => a.ref), ["CERTFR-2022-AVI-016"]);
		assert.equal(ms[2].cve.certfr, undefined);
		assert.equal(calls.length, 2 + 3, "two listings + three advisories");
		assert.ok(calls.every(u => !/CVE-/.test(u)), "no CVE id of the project is sent");

		// Expire the listing stamp; one advisory revised, one new one that has no JSON (404).
		const repo = require('../lib/cache/repository').createCacheRepository(dir);
		const data = repo.get('catalogue','certfr').value;
		data.meta.fetchedAt = 0;
		repo.put('catalogue','certfr',data);
		const revised = [{ ...LISTING_AVIS[0], last_revision_date: "2022-02-01T00:00:00" }, LISTING_AVIS[1],
			{ reference: "CERTFR-2026-AVI-0001", last_revision_date: "2026-01-01T00:00:00", title: "x" }];
		const again = [];
		await enrichCertFr(matchesFor("CVE-2021-44228"), { fetcher: certfrFetcher(again, { avis: revised, alerte: LISTING_ALERTE }), cacheDir: dir });
		const fetched = again.filter(u => /\/CERT/.test(u)).map(u => /\/(CERT[^/]+)\//.exec(u)[1]).sort();
		assert.deepEqual(fetched, ["CERTFR-2021-AVI-951", "CERTFR-2026-AVI-0001"]);
		const after = repo.get('catalogue','certfr').value;
		assert.deepEqual(after.entries["CERTFR-2026-AVI-0001"].cves, [], "a 404 is an answer: recorded, not retried");
		assert.ok(after.meta.fetchedAt > 0);
	} finally { require('../lib/cache/db').closeCacheDbs(); fs.rmSync(dir, { recursive: true, force: true }); }
});

test("CERT-FR: offline reads the index and never touches the network", async () => {
	const dir = tmp();
	try {
		await enrichCertFr(matchesFor("CVE-2021-44228"), { fetcher: certfrFetcher([]), cacheDir: dir });
		const ms = await enrichCertFr(matchesFor("CVE-2021-44228"), { offline: true, fetcher: tripwire, cacheDir: dir });
		assert.equal(ms[0].cve.certfr.length, 3);
		// Cold offline: no index, no finding, no error.
		const cold = tmp();
		try { assert.equal((await enrichCertFr(matchesFor("CVE-2021-44228"), { offline: true, fetcher: tripwire, cacheDir: cold }))[0].cve.certfr, undefined); }
		finally { require('../lib/cache/db').closeCacheDbs(); fs.rmSync(cold, { recursive: true, force: true }); }
	} finally { require('../lib/cache/db').closeCacheDbs(); fs.rmSync(dir, { recursive: true, force: true }); }
});

// ---------------------------------------------------------------- providers
test("providers: EUVD and CERT-FR build only well-formed requests", () => {
	const euvd = getProvider("euvd"), certfr = getProvider("certfr");
	assert.match(euvd.build("cve-mapping", {}).url, /euvdservices\.enisa\.europa\.eu\/api\/dump\/cve-euvd-mapping$/);
	assert.match(euvd.build("exploited", { page: 3 }).url, /exploited=true&size=100&page=3$/);
	assert.throws(() => euvd.build("exploited", { page: "1;x" }));
	assert.equal(certfr.build("advisory", { kind: "avis", ref: "CERTFR-2021-AVI-951" }).url, "https://www.cert.ssi.gouv.fr/avis/CERTFR-2021-AVI-951/json/");
	assert.equal(certfr.build("index", { kind: "alerte" }).url, "https://www.cert.ssi.gouv.fr/alerte/json/");
	assert.throws(() => certfr.build("advisory", { kind: "avis", ref: "../../etc" }));
	assert.throws(() => certfr.build("index", { kind: "actualite" }));
});

// ---------------------------------------------------------------- report + exports
const EU_CVE = {
	id: "CVE-2021-44228", severity: "CRITICAL", score: 10, gcve: "GCVE-0-2021-44228",
	euvd: { id: "EUVD-2021-34768", exploitedSince: "2021-12-10" },
	certfr: [{ ref: "CERTFR-2021-ALE-022", kind: "alerte", title: "EVIDENCE_Vulnérabilité dans Apache Log4j" }],
};

test("europeanReferences: one list, EUVD then GCVE then CERT-FR, with public links", () => {
	const refs = europeanReferences(EU_CVE);
	assert.deepEqual(refs.map(r => r.id), ["EUVD-2021-34768", "GCVE-0-2021-44228", "CERTFR-2021-ALE-022"]);
	assert.equal(refs[0].url, "https://euvd.enisa.europa.eu/vulnerability/EUVD-2021-34768");
	assert.equal(refs[1].url, "https://db.gcve.eu/vuln/GCVE-0-2021-44228");
	assert.equal(refs[2].url, "https://www.cert.ssi.gouv.fr/alerte/CERTFR-2021-ALE-022/");
	assert.equal(euvdExploited(EU_CVE), true);
	assert.equal(euvdExploited({ euvd: { id: "x", exploitedSince: null } }), false);
	assert.deepEqual(europeanReferences({ id: "GHSA-x" }), []);
});

test("report: the detail panel links EUVD, GCVE and CERT-FR, in both languages; CERT-FR titles stay as written", () => {
	const { generateHtmlReport } = require("../lib/reports/cve-report");
	const dep = makeDepRecord({ ecosystem: "maven", namespace: "g", name: "a", version: "1.0.0", manifestPath: "/p/pom.xml" });
	const render = locale => generateHtmlReport({ cveMatches: [{ dep, cve: { ...EU_CVE }, confidence: "exact" }],
		eolResults: [], obsoleteResults: [], outdatedResults: [], projectInfo: { name: "demo", src: "/p", generatedAt: "2026-10-07" }, locale });
	const en = render("en");
	assert.match(en, /href="https:\/\/euvd\.enisa\.europa\.eu\/vulnerability\/EUVD-2021-34768"/);
	assert.match(en, /exploited since <time datetime="2021-12-10">2021-12-10<\/time>/);
	assert.match(en, /href="https:\/\/db\.gcve\.eu\/vuln\/GCVE-0-2021-44228"/);
	assert.match(en, /CERT-FR advisories/);
	assert.match(en, /EVIDENCE_Vulnérabilité dans Apache Log4j/);
	const fr = render("fr");
	assert.match(fr, /Avis du CERT-FR/);
	assert.match(fr, /exploitée depuis le <time datetime="2021-12-10">2021-12-10<\/time>/);
	assert.match(fr, /EVIDENCE_Vulnérabilité dans Apache Log4j/);
});

test("exports carry the European references: JSON, CycloneDX, CSAF, SARIF", () => {
	const dep = makeDepRecord({ ecosystem: "maven", namespace: "org.apache.logging.log4j", name: "log4j-core", version: "2.14.1", manifestPath: "/proj/pom.xml" });
	const resolved = new Map([[dep.coordKey, dep]]);
	const matches = [{ dep, cve: { ...EU_CVE }, source: "osv" }];

	const { buildFindings } = require("../lib/reports/json-export");
	const doc = buildFindings({ cveMatches: matches, eolResults: [], outdatedResults: [], resolvedDeps: resolved,
		projectInfo: { name: "demo", src: "/proj", generatedAt: "2026-10-07T00:00:00Z" }, toolVersion: "0" });
	const f = doc.cve.find(x => x.id === "CVE-2021-44228");
	assert.equal(f.euvd, "EUVD-2021-34768");
	assert.equal(f.euvdExploited, true);
	assert.equal(f.euvdExploitedSince, "2021-12-10");
	assert.equal(f.gcve, "GCVE-0-2021-44228");
	assert.deepEqual(f.certfr, ["CERTFR-2021-ALE-022"]);

	const bom = require("../lib/reports/sbom-export").buildCycloneDx(resolved, matches, { projectInfo: { name: "demo" }, toolVersion: "0" });
	const v = bom.vulnerabilities[0];
	assert.deepEqual(v.references.map(r => r.id), ["EUVD-2021-34768", "GCVE-0-2021-44228", "CERTFR-2021-ALE-022"]);
	assert.equal(v.references[0].source.name, "ENISA EUVD");
	assert.ok(v.properties.some(p => p.name === "fad:euvdExploited" && p.value === "2021-12-10"));

	const csaf = require("../lib/reports/csaf-export").buildCsaf(resolved, matches, {});
	const cv = csaf.vulnerabilities[0];
	assert.ok(cv.references.some(r => r.url === "https://www.cert.ssi.gouv.fr/alerte/CERTFR-2021-ALE-022/" && r.category === "external"));

	const sarif = require("../lib/reports/sarif-export").buildSarif(matches, { projectInfo: { src: "/proj" }, toolVersion: "0" });
	const result = sarif.runs[0].results[0];
	assert.equal(result.properties.euvdExploited, true);
	assert.deepEqual(result.properties.europeanReferences, ["EUVD-2021-34768", "GCVE-0-2021-44228", "CERTFR-2021-ALE-022"]);
	assert.ok(sarif.runs[0].tool.driver.rules[0].properties.tags.includes("enisa-exploited"));
});
