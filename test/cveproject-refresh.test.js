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

const contenders = new Set();
function stopContenders() {
	return Promise.all([...contenders].map(child => new Promise(resolve => {
		contenders.delete(child);
		if (child.exitCode !== null || child.signalCode !== null) return resolve();
		child.once("exit", resolve); child.kill("SIGKILL");
	})));
}
async function setup(t) {
	const root = fs.mkdtempSync(path.join(os.tmpdir(), "vv-cve-refresh-"));
	// Windows refuses to remove a database another process has open: those of the test end first.
	t.after(async () => { await stopContenders(); closeCacheDbs(); fs.rmSync(root, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 }); });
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

// Other processes that ask for the lock. Each says "ready" once its cache database is open, then answers each request (a file)
// with "held", or "refused" when it is told that somebody has the lock: anything else, silence included, is a failure of the test.
const CONTENDER = `
	const fs = require("node:fs"), [, download, database, root, id, waitMs, work] = process.argv, file = require("node:path").join(root, id);
	require(database).getCacheDb(root);
	const say = text => { fs.writeFileSync(file + ".tmp", text); fs.renameSync(file + ".tmp", file + ".answer"); };
	const note = text => fs.appendFileSync(require("node:path").join(root, "log"), text + " " + id + "\\n");
	setInterval(() => {
		try { fs.unlinkSync(file + ".ask"); } catch { return; }
		require(download).acquireRefreshLock(root, { refreshLock: { pollMs: 5, waitMs: Number(waitMs) } }).then(release => {
			note("in"); setTimeout(() => { note("out"); release(); say("held"); }, Number(work));
		}).catch(error => say(/too long/.test(error.message) ? "refused" : error.stack));
	}, 2);
	say("ready");`;
function contender(root, id, { waitMs = 60, work = 0 } = {}) {
	const child = require("node:child_process").spawn(process.execPath, ["-e", CONTENDER, require.resolve("../lib/providers/cveproject/download"), require.resolve("../lib/cache/db"), root, id, String(waitMs), String(work)], { stdio: "ignore" });
	contenders.add(child);
	const file = path.join(root, id);
	// Synchronous: the test asks in the middle of what this process does.
	const answer = () => {
		for (const end = Date.now() + 15000; Date.now() < end;) {
			try { const text = fs.readFileSync(file + ".answer", "utf8"); fs.rmSync(file + ".answer"); return text; } catch { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 2); }
		}
		return "no answer";
	};
	assert.equal(answer(), "ready");
	const request = () => fs.writeFileSync(file + ".ask", "");
	return { request, answer, ask: () => { request(); return answer(); } };
}
const aged = lock => { const old = new Date(Date.now() - 3600 * 1000); fs.utimesSync(lock, old, old); };
/** Ask from another process just before and just after this one removes the lock. */
function askAround(t, other, lock) {
	const answers = [], unlink = fs.unlinkSync;
	t.mock.method(fs, "unlinkSync", (file, ...rest) => { if (file !== lock) return unlink(file, ...rest); answers.push(other.ask()); unlink(file, ...rest); answers.push(other.ask()); });
	return answers;
}

test("nobody takes the refresh lock while another process takes it over", async t => {
	const root = await setup(t), lock = path.join(root, ".cve-refresh.lock"), other = contender(root, "other");
	fs.writeFileSync(lock, "1"); aged(lock);
	const answers = askAround(t, other, lock);
	const release = await cve.acquireRefreshLock(root, { refreshLock: { pollMs: 5, waitMs: 1000 } });
	assert.deepEqual(answers, ["refused", "refused"]);
	t.mock.restoreAll();
	assert.equal(other.ask(), "refused", "it is held");
	release();
	assert.equal(other.ask(), "held", "it is free, and the process that asks does get it");
});

test("a holder that looked dead does not release the lock of the one that replaced it", async t => {
	const root = await setup(t), lock = path.join(root, ".cve-refresh.lock"), other = contender(root, "other");
	const release = await cve.acquireRefreshLock(root, { refreshLock: { pollMs: 5, waitMs: 1000 } });
	aged(lock);
	const answers = askAround(t, other, lock);
	release(); // at the very moment another process could take it over
	assert.deepEqual(answers, ["refused", "refused"]);
	t.mock.restoreAll();
	assert.equal(other.ask(), "held");
});

test("several processes that start on an abandoned lock hold it one after the other", async t => {
	const root = await setup(t), lock = path.join(root, ".cve-refresh.lock"), log = path.join(root, "log");
	const others = Array.from({ length: 5 }, (_, i) => contender(root, `p${i}`, { waitMs: 10000, work: 10 }));
	fs.writeFileSync(lock, "1"); aged(lock);
	for (const other of others) other.request();
	assert.deepEqual(others.map(other => other.answer()), Array(5).fill("held"));
	const lines = fs.readFileSync(log, "utf8").trim().split("\n");
	assert.equal(lines.length, 10);
	for (let i = 0; i < 10; i += 2) assert.equal(lines[i].replace("in", "out"), lines[i + 1], "nobody enters before the one inside has left");
	assert.equal(fs.existsSync(lock), false);
});

test("a cache database busy with an import does not hold up the wait for the refresh lock, nor its release", async t => {
	const root = await setup(t), lock = path.join(root, ".cve-refresh.lock"), other = require("../lib/cache/db").openCacheDb({ cacheDir: root });
	const release = await cve.acquireRefreshLock(root, { refreshLock: { waitMs: 1000 } });
	other.exec("BEGIN IMMEDIATE");
	try {
		const started = Date.now();
		release();
		assert.equal(fs.existsSync(lock), false, "a lock refreshed lately is released all the same");
		fs.writeFileSync(lock, "1"); aged(lock);
		await assert.rejects(cve.acquireRefreshLock(root, { refreshLock: { pollMs: 5, waitMs: 50 } }), /too long/);
		assert.ok(Date.now() - started < 2000);
		assert.equal(getCacheDb(root).prepare("PRAGMA busy_timeout").get().timeout, 120000, "the other writers still wait");
	} finally { other.exec("ROLLBACK"); other.close(); }
});
