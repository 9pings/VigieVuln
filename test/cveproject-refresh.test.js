"use strict";
const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs"), os = require("node:os"), path = require("node:path");
const { zipSync } = require("fflate");
const cve = require("../lib/providers/cveproject/download");
const providers = require("../lib/providers");
const { getCacheDb, closeCacheDbs } = require("../lib/cache/db");
const { openAdvisoryStore } = require("../lib/advisories/store");
const raw = JSON.parse(fs.readFileSync(path.join(__dirname, "fixtures/cve-samples/cve-2021-44228-real.json")));
const recordName = `cves/2021/44xxx/${raw.cveMetadata.cveId}.json`;
const zip = zipSync({ "all.zip": zipSync({ [recordName]: Buffer.from(JSON.stringify(raw)) }) });
const packageName = "org.apache.logging.log4j:log4j-core";

async function setup(t) {
	const root = fs.mkdtempSync(path.join(os.tmpdir(), "vv-cve-refresh-"));
	t.after(() => { closeCacheDbs(); fs.rmSync(root, { recursive: true, force: true }); });
	const records = path.join(root, "seed"); fs.mkdirSync(records);
	fs.writeFileSync(path.join(records, `${raw.cveMetadata.cveId}.json`), JSON.stringify(raw));
	await cve.buildCveIndex(records, { cacheDir: root, releaseTag: "previous" });
	// Legacy files must also survive: no extraction or cleanup targets cve-data.
	fs.mkdirSync(path.join(root, "cve-data/extracted"), { recursive: true });
	fs.writeFileSync(path.join(root, "cve-data/extracted/previous.json"), "previous data");
	return root;
}
function mockRelease(t, body = zip, failure) {
	t.mock.method(providers, "getResource", async (_provider, type) => {
		if (failure === type) throw Error(`fixture ${type} failure`);
		if (type === "cve-release") return Response.json({ tag_name: "new-release", assets: [{ name: "all.zip.zip", browser_download_url: "https://github.com/CVEProject/cvelistV5/releases/download/new-release/all.zip.zip" }] });
		assert.equal(type, "cve-archive"); return new Response(body);
	});
}
function snapshot(root) {
	const db = getCacheDb(root), result = {};
	for (const table of ["advisory_records", "advisory_packages", "advisory_observations", "advisory_coverage", "cve_lookup", "cache_snapshots"]) {
		result[table] = db.prepare(`SELECT * FROM ${table}`).all();
	}
	return result;
}
function assertPrevious(root, before) {
	assert.deepEqual(snapshot(root), before);
	assert.equal(cve.loadCveIndex(root).meta.releaseTag, "previous");
	assert.equal(fs.readFileSync(path.join(root, "cve-data/extracted/previous.json"), "utf8"), "previous data");
	assert.ok(!fs.readdirSync(root).some(n => n.startsWith(".cve-refresh-")));
}

test("refresh without any PATH tools preserves the real fixture projections and native record", async t => {
	const root = await setup(t), previous = cve.loadCveIndex(root);
	const before = previous.byPackageName[packageName];
	assert.equal(before.length, 1);
	assert.equal(previous.meta.cveCount, 1);
	mockRelease(t);
	const oldPath = process.env.PATH; process.env.PATH = "";
	try {
		const result = await cve.downloadCveData({ cacheDir: root, force: true });
		assert.equal(result.meta.releaseTag, "new-release");
		assert.equal(result.meta.cveCount, previous.meta.cveCount);
		assert.deepEqual(cve.loadCveIndex(root).byPackageName[packageName], before);
		const store = openAdvisoryStore({ cacheDir: root });
		try { assert.deepEqual(store.getRecord("cveproject", raw.cveMetadata.cveId).document, raw); }
		finally { store.close(); }
		assert.ok(!fs.readdirSync(root).some(n => n.startsWith(".cve-refresh-")));
	} finally { process.env.PATH = oldPath; }
});

for (const [label, body, failure, expected] of [
	["metadata", zip, "cve-release", /fixture cve-release/],
	["download", zip, "cve-archive", /fixture cve-archive/],
	["truncated archive", zip.subarray(0, zip.length - 10), null, /Truncated ZIP/],
	["traversal", zipSync({ "../escape": Buffer.from("bad") }), null, /Unsafe ZIP path/],
	["oversized entry", zipSync({ "big.json": Buffer.alloc(16 * 1024 ** 2 + 1) }), null, /entry size/],
	["malformed native record", zipSync({ "CVE-2021-44228.json": Buffer.from("{") }), null, /JSON/],
	["missing native records", zipSync({ "README": Buffer.from("no CVEs") }), null, /contains no CVE records/],
]) {
	test(`${label} failure keeps previous data and removes staging`, async t => {
		const root = await setup(t), before = snapshot(root); mockRelease(t, body, failure);
		// The oversized case states its own ceiling: the default one fits the real archive's change logs.
		await assert.rejects(cve.downloadCveData({ cacheDir: root, force: true, ...(label === "oversized entry" ? { extractLimits: { maxFileBytes: 16 * 1024 ** 2 } } : {}) }), expected);
		assertPrevious(root, before);
		assert.equal((await cve.ensureCveIndex({ cacheDir: root, offline: true })).meta.releaseTag, "previous");
	});
}

test("failed lookup publication rolls back already imported native records and freshness", async t => {
	const root = await setup(t), before = snapshot(root);
	const changed = structuredClone(raw); changed.cveMetadata.dateUpdated = new Date().toISOString();
	changed.containers.cna.descriptions = [{ lang: "en", value: "new content must roll back" }];
	const entries = { [recordName]: Buffer.from(JSON.stringify(changed)) };
	// Exceed the importer's 250-record batch so native writes precede the failure.
	for (let i = 0; i < 250; i++) {
		const record = structuredClone(changed); record.cveMetadata.cveId = `CVE-2026-${900000 + i}`;
		entries[`cves/2021/44xxx/${record.cveMetadata.cveId}.json`] = Buffer.from(JSON.stringify(record));
	}
	mockRelease(t, zipSync(entries));
	// A persistent trigger also runs on the importer's separate connection.
	getCacheDb(root).exec("CREATE TRIGGER fail_lookup BEFORE INSERT ON cve_lookup BEGIN SELECT RAISE(ABORT, 'fixture save failure'); END;");
	await assert.rejects(cve.downloadCveData({ cacheDir: root, force: true }), /fixture save failure/);
	assertPrevious(root, before);
});

test("refresh failures remain explicit source warnings with previous advisories usable", async t => {
	const root = await setup(t), before = snapshot(root); mockRelease(t, zip, "cve-archive");
	t.mock.method(providers, "hasProxyRoute", () => false);
	const deps = new Map([["log4j", { ecosystem: "maven", groupId: "org.apache.logging.log4j", artifactId: "log4j-core", version: "2.14.1", coordKey: packageName }]]);
	const result = await require("../lib/advisories/native-source-prepare").prepareNativeSources(deps, { cacheDir: root, nativeSources: ["cveproject"], forceUpdate: true });
	assert.equal(result.coverage[0].issue, "refresh-failed");
	assert.match(result.warnings[0].message, /cveproject refresh failed: fixture cve-archive failure/);
	assertPrevious(root, before);
});

test("a refresh waits for the one another process is running, then uses its result instead of downloading again", async t => {
	const root = await setup(t), lock = path.join(root, ".cve-refresh.lock");
	let archives = 0;
	t.mock.method(providers, "getResource", async (_provider, type) => {
		if (type === "cve-release") return Response.json({ tag_name: "previous", assets: [{ name: "all.zip.zip", browser_download_url: "https://github.com/CVEProject/cvelistV5/releases/download/previous/all.zip.zip" }] });
		archives++; return new Response(zip);
	});
	// The index on disk is not complete for the release: a refresh is due. Another process holds the lock, then
	// finishes and leaves a complete index of that release.
	getCacheDb(root).prepare("UPDATE cache_snapshots SET stale=1 WHERE namespace='cve_lookup'").run();
	fs.writeFileSync(lock, "1");
	const progress = [];
	setTimeout(() => { getCacheDb(root).prepare("UPDATE cache_snapshots SET stale=0 WHERE namespace='cve_lookup'").run(); fs.unlinkSync(lock); }, 120);
	const result = await cve.downloadCveData({ cacheDir: root, revalidate: true, onProgress: m => progress.push(m), refreshLock: { pollMs: 20 } });
	assert.equal(result.meta.releaseTag, "previous");
	assert.equal(archives, 0);
	assert.ok(progress.includes("Waiting for a refresh started by another process"));
	assert.equal(fs.existsSync(lock), false);
});

test("a scan starting while another process refreshes the CVE list leaves its lock and staging directory alone", async t => {
	const root = await setup(t), lock = path.join(root, ".cve-refresh.lock");
	const { prepareScopedCache } = require("../lib/cache/startup");
	// Every CLI start purges the cache root (lib/cache/startup.js). Parallel scans share that root: a scan starting
	// during the download or the extraction of another one's refresh must neither remove its staging files nor
	// release its lock, or each newcomer starts a refresh of its own and the others fail with ENOENT.
	const starts = [];
	const scanStarts = () => { prepareScopedCache(root); starts.push(fs.existsSync(lock)); };
	t.mock.method(providers, "getResource", async (_provider, type) => {
		if (type === "cve-release") return Response.json({ tag_name: "new-release", assets: [{ name: "all.zip.zip", browser_download_url: "https://github.com/CVEProject/cvelistV5/releases/download/new-release/all.zip.zip" }] });
		scanStarts(); return new Response(zip);
	});
	const result = await cve.downloadCveData({ cacheDir: root, force: true,
		onProgress: m => { if (m === "Extracting archive") scanStarts(); } });
	assert.equal(result.meta.releaseTag, "new-release");
	assert.deepEqual(starts, [true, true]);
	assert.deepEqual(fs.readdirSync(root).filter(n => n.startsWith(".cve-refresh")), []);
});

test("an abandoned refresh lock and the staging directories of killed refreshes do not block or accumulate", async t => {
	const root = await setup(t), lock = path.join(root, ".cve-refresh.lock");
	mockRelease(t);
	fs.writeFileSync(lock, "1"); const old = new Date(Date.now() - 3600 * 1000); fs.utimesSync(lock, old, old);
	fs.mkdirSync(path.join(root, ".cve-refresh-killed/extracted"), { recursive: true });
	fs.writeFileSync(path.join(root, ".cve-refresh-killed/cves.zip"), "left by a killed process");
	fs.utimesSync(path.join(root, ".cve-refresh-killed"), old, old);
	// A staging directory written a moment ago may belong to a refresh still running: it is left alone.
	fs.mkdirSync(path.join(root, ".cve-refresh-running"));
	const result = await cve.downloadCveData({ cacheDir: root, force: true, refreshLock: { pollMs: 20 } });
	assert.equal(result.meta.releaseTag, "new-release");
	assert.deepEqual(fs.readdirSync(root).filter(n => n.startsWith(".cve-refresh")), [".cve-refresh-running"]);
	fs.rmdirSync(path.join(root, ".cve-refresh-running"));
	// A failed refresh releases the lock too.
	mockRelease(t, zip, "cve-archive");
	await assert.rejects(cve.downloadCveData({ cacheDir: root, force: true }), /fixture cve-archive failure/);
	assert.deepEqual(fs.readdirSync(root).filter(n => n.startsWith(".cve-refresh")), []);
});

test("a refresh releasing its lock leaves alone a lock another process took over meanwhile", async t => {
	const root = await setup(t), lock = path.join(root, ".cve-refresh.lock");
	mockRelease(t);
	const providers = require("../lib/providers"), original = providers.getResource;
	// While this refresh downloads, its lock is taken over by another holder (as after a stale take-over).
	t.mock.method(providers, "getResource", async (provider, type, ...rest) => {
		if (type === "cve-archive") fs.writeFileSync(lock, "another holder");
		return original(provider, type, ...rest);
	});
	await cve.downloadCveData({ cacheDir: root, force: true });
	assert.equal(fs.readFileSync(lock, "utf8"), "another holder");
});

test("the lock of a killed process is taken over at once; one of a live or unknown process is waited for", async t => {
	const { execFileSync } = require("node:child_process");
	const root = await setup(t), lock = path.join(root, ".cve-refresh.lock");
	// The child writes the lock as a refresh does, then ends without releasing it.
	const hold = "const d=require(process.argv[1]);d.acquireRefreshLock(process.argv[2]).then(()=>process.kill(process.pid,'SIGKILL'))";
	try { execFileSync(process.execPath, ["-e", hold, require.resolve("../lib/providers/cveproject/download"), root]); } catch { /* killed */ }
	assert.ok(fs.existsSync(lock));
	const { acquireRefreshLock } = require("../lib/providers/cveproject/download");
	const release = await acquireRefreshLock(root, { refreshLock: { pollMs: 20, waitMs: 2000 } });
	assert.equal(release.waited, false);
	await assert.rejects(acquireRefreshLock(root, { refreshLock: { pollMs: 10, waitMs: 60 } }), /too long/);
	release(); assert.ok(!fs.existsSync(lock));
	fs.writeFileSync(lock, "token\n999999999\nanother-machine||");
	await assert.rejects(acquireRefreshLock(root, { refreshLock: { pollMs: 10, waitMs: 60 } }), /too long/);
});

test("of several processes that find an abandoned lock, one holds it, however they interleave", async t => {
	const { spawnSync } = require("node:child_process");
	const root = await setup(t), lock = path.join(root, ".cve-refresh.lock"), module = require.resolve("../lib/providers/cveproject/download");
	fs.writeFileSync(lock, "1"); const old = new Date(Date.now() - 3600 * 1000); fs.utimesSync(lock, old, old);
	// Another process, which would still be at work (it takes the process id of this test).
	const script = "Object.defineProperty(process,'pid',{value:Number(process.argv[3])});const db=require(process.argv[4]).getCacheDb(process.argv[2]);db.exec('PRAGMA busy_timeout=50');" +
		"require(process.argv[1]).acquireRefreshLock(process.argv[2],{refreshLock:{pollMs:10,waitMs:200}}).then(()=>{console.log('held');process.exit()},()=>process.exit())";
	let held = 0;
	const other = () => { const run = spawnSync(process.execPath, ["-e", script, module, root, String(process.pid), require.resolve("../lib/cache/db")], { encoding: "utf8", timeout: 20000 }); held += run.stdout.includes("held") ? 1 : 0; };
	// They run just before and just after this one removes the abandoned lock.
	for (const name of ["renameSync", "unlinkSync"]) {
		const original = fs[name];
		t.mock.method(fs, name, (file, ...rest) => { if (file !== lock) return original(file, ...rest); other(); original(file, ...rest); other(); });
	}
	const release = await cve.acquireRefreshLock(root, { refreshLock: { pollMs: 20, waitMs: 300 } }).catch(() => null);
	t.mock.restoreAll();
	assert.equal(held + (release ? 1 : 0), 1);
	release?.();
});
