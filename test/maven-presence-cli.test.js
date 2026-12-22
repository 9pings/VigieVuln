const isolatedTestCache = require('./helpers/isolated-cache')('maven-presence-cli');
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const { cacheDirOf } = require('./helpers/home-dirs');

const CLI = path.resolve(__dirname, "../vigievuln.js");
const key = "org.slf4j:slf4j-api";
const flags = ["--cve-offline", "--no-transitive", "--no-osv", "--no-osv-db", "--no-nvd",
	"--no-gcve", "--no-epss", "--no-kev", "--no-euvd", "--no-certfr", "--no-eol", "--no-retire",
	"--no-jars", "--no-binaries", "--no-certs", "--retries", "0"];
const write = (file, data) => {
	fs.mkdirSync(path.dirname(file), { recursive: true });
	fs.writeFileSync(file, typeof data === "string" ? data : JSON.stringify(data));
};
const read = file => JSON.parse(fs.readFileSync(file, "utf8"));

function scenario(t) {
	const root = fs.mkdtempSync(path.join(os.tmpdir(), "fad-presence-cli-"));
	const stores = [];
	t.after(() => { for (const store of stores) store.close(); require('../lib/cache/db').closeCacheDbs(); fs.rmSync(root, { recursive: true, force: true }); });
	const home = path.join(root, "home"), src = path.join(root, "project");
	const preload = path.join(root, "preload.cjs"), calls = path.join(root, "calls.jsonl");
	const report = path.join(root, "report.json");
	const cache = (...parts) => path.join(cacheDirOf(home), ...parts);
	const presence=()=>require('../lib/cache/json').load(cache(),'maven-exists-cache.json',{meta:{fetchedAt:0},entries:{}});
	const savePresence=value=>require('../lib/cache/json').save(cache(),'maven-exists-cache.json',value);
	write(path.join(src, "pom.xml"), "<project><modelVersion>4.0.0</modelVersion><groupId>example</groupId>" +
		"<artifactId>demo</artifactId><version>1.0</version><dependencies><dependency>" +
		"<groupId>org.slf4j</groupId><artifactId>slf4j-api</artifactId><version>2.0.18</version>" +
		"</dependency></dependencies></project>");
	write(preload, `
require("node:os").homedir = () => process.env.FAD_PRESENCE_TEST_HOME;
globalThis.fetch = async (url, init) => {
	const mode = process.env.FAD_PRESENCE_TEST_MODE, u = String(url);
	require("node:fs").appendFileSync(process.env.FAD_PRESENCE_TEST_CALLS, JSON.stringify({ url: u, method: init?.method }) + "\\n");
	if (mode === "offline") throw new Error("unexpected offline request");
	if (mode === "unreachable") throw new Error("ENETUNREACH");
	if (u.startsWith("https://api.osv.dev/")) {
		if (mode === "osv-503") return new Response(null, { status: 503 });
		return new Response(JSON.stringify({ results: [] }), { status: 200 });
	}
	if (u.endsWith("/maven2/")) return new Response(null, { status: 200 });
	if (init?.method === "HEAD") {
		const status = mode === "public" || mode.startsWith("osv-") ? 200 : mode === "absent" ? 404
			: mode === "mixed" && u.includes("repo1.maven.org") ? 404 : 503;
		return new Response(null, { status });
	}
	return new Response("<metadata><versioning><release>2.0.18</release><versions><version>2.0.18</version></versions></versioning></metadata>", { status: 200 });
};
`);
	const run = (args, mode = "offline") => {
		fs.rmSync(report, { force: true });
		fs.rmSync(calls, { force: true });
		const result = spawnSync(process.execPath, ["--require", preload, CLI, ...args], {
			cwd: root, encoding: "utf8", timeout: 20000,
			env: { ...process.env, FAD_PRESENCE_TEST_HOME: home, FAD_PRESENCE_TEST_MODE: mode,
				FAD_PRESENCE_TEST_CALLS: calls },
		});
		assert.ifError(result.error);
		if (mode === "offline") assert.equal(fs.existsSync(calls), false, result.stdout + result.stderr);
		return result;
	};
	const scan = (mode = "offline", extra = [], enabledFlags = flags) => run([
		"scan", src, ...enabledFlags, ...(mode === "offline" ? ["--offline"] : []),
		"--report-json", report, ...extra,
	], mode);
	const warmOsv = (id, fetchedAt = Date.now()) => {
		const store = require('../lib/advisories/store').openAdvisoryStore({ cacheDir: cache() });
		stores.push(store);
		store.commit({ records: [{ source: 'osv', fetchedAt, document: {
			id, summary: 'Synthetic test advisory, not a real vulnerability', database_specific: { severity: 'HIGH' },
			affected: [{ package: { ecosystem: 'Maven', name: key }, versions: ['2.0.18'] }],
		} }], queries: [{ source: 'osv', ecosystem: 'Maven', name: key, version: '2.0.18',
			ids: [id], fetchedAt, complete: true }] });
		return store;
	};
	return { root, cache, report, run, scan, warmOsv, presence, savePresence };
}

// The packages a report lists as private (absent from every registry asked).
const privateIds = doc => (doc.warnings || []).filter(w => w.type === 'private-libs').flatMap(w => w.items.map(i => i.id));
// The advisory sources are all turned off by `flags`: the package is "not checkable" (source excluded by
// option), which never makes a report partial; the report is written and the run exits 0.
const excludedOnly = (result, doc) => {
	assert.equal(result.status, 0, result.stdout + result.stderr);
	assert.equal(doc.verification.state, 'complete', JSON.stringify(doc.verification));
	assert.equal(doc.verification.coordinates.total, 0);
	assert.ok(doc.verification.notCheckable.some(n => n.reason === 'excluded' && n.items.includes(`${key}@2.0.18`)), JSON.stringify(doc.verification.notCheckable));
};

for (const mode of ["unreachable", "503", "mixed"]) {
	test(`CLI: ${mode} cannot poison the next offline scan with false private packages`, t => {
		const s = scenario(t);
		const online = s.scan(mode);
		excludedOnly(online, read(s.report));
		// No registry gave a reliable absence: the package is never called private, nor remembered as absent.
		assert.ok(!privateIds(read(s.report)).some(id => id.startsWith(key)), JSON.stringify(read(s.report).warnings));
		assert.equal(s.presence().entries[key], undefined);
		const offline = s.scan();
		excludedOnly(offline, read(s.report));
		assert.ok(!privateIds(read(s.report)).some(id => id.startsWith(key)), JSON.stringify(read(s.report).warnings));
		assert.equal(s.presence().entries[key], undefined);
	});
}

test("CLI: legacy false entries are removed offline without discarding known positives", t => {
	const s = scenario(t);
	s.savePresence({
		meta: { fetchedAt: Date.now() }, entries: { [key]: false, "other:public": true },
	});
	const result = s.scan();
	excludedOnly(result, read(s.report));
	assert.deepEqual(s.presence().entries, { "other:public": true });
	assert.ok(!privateIds(read(s.report)).some(id => id.startsWith(key)), JSON.stringify(read(s.report).warnings));
});

test("CLI: descriptor import warms presence; an archive merge cannot revive an unrelated legacy false", t => {
	const s = scenario(t);
	const descriptor = path.join(s.root, "deps.json");
	write(descriptor, { schema: "fad-deps/1", deps: [
		{ ecosystem: "maven", namespace: "org.slf4j", name: "slf4j-api", version: "2.0.18" },
	] });
	const warmed = s.run(["--import-anonymized", descriptor, ...flags], "public");
	assert.equal(warmed.status, 0, warmed.stdout + warmed.stderr);
	assert.equal(s.presence().entries[key], true);
	const archive = path.join(s.root, "cache.tar.gz");
	assert.equal(s.run(["--export-cache", archive]).status, 0);
	// Simulate an enclave with old negative entries absent from the incoming archive.
	s.savePresence({
		meta: { fetchedAt: Date.now() - 1000 }, entries: { [key]: false, "legacy:missing": false, "local:public": true },
	});
	assert.equal(s.run(["--import-cache", archive]).status, 0);
	const offline = s.scan();
	excludedOnly(offline, read(s.report));
	assert.deepEqual(s.presence().entries, { [key]: true, "local:public": true });
	assert.ok(!privateIds(read(s.report)).some(id => id.startsWith(key)), JSON.stringify(read(s.report).warnings));
});

test("CLI: an absence warning does not suppress OSV findings or the fail-on gate", t => {
	const s = scenario(t);
	const initial = s.scan("absent");
	assert.equal(initial.status, 0, initial.stdout + initial.stderr);
	assert.ok(read(s.report).warnings.some(w=>w.type==='private-libs'));
	const id = "FAD-TEST-SENTINEL";
	s.warmOsv(id);
	const result = s.scan("offline", ["--fail-on", "high"], flags.filter(f => f !== "--no-osv"));
	assert.equal(result.status, 1, result.stdout + result.stderr);
	assert.ok(read(s.report).cve.some(c=>c.id===id));
});

for (const mode of ["osv-503", "osv-truncated", "unreachable"]) {
	test(`CLI: ${mode} warns in the online report and preserves cached findings for the next offline scan`, t => {
		const s = scenario(t), id = "FAD-TEST-SENTINEL";
		const stamp = Date.now() - 48 * 3600e3;
		const store = s.warmOsv(id, stamp);
		const before = store.getQuery({ source: 'osv', ecosystem: 'Maven', name: key, version: '2.0.18' });
		const osvFlags = flags.filter(f => f !== "--no-osv");
		const online = s.scan(mode, [], osvFlags);
		// Online, OSV does not answer but its saved check (48 hours old) is within the advisories max-age
		// (7 days): the package stays checked, dated by that check; the silence is a limit, never a failure.
		const unitOf = doc => doc.verification.units.find(u => u.id === `${key}@2.0.18`);
		const checkedFromSave = (result, status = 0) => {
			assert.equal(result.status, status, result.stdout + result.stderr);
			const doc = read(s.report);
			assert.equal(doc.verification.state, 'complete', JSON.stringify(doc.verification));
			assert.equal(doc.summary.scanReliable, true);
			assert.equal(doc.verification.asOf, new Date(stamp).toISOString());
			assert.deepEqual(unitOf(doc), { ...unitOf(doc), state: 'verified', by: 'osv', at: new Date(stamp).toISOString() });
			assert.equal(unitOf(doc).checks.osv, new Date(stamp).toISOString());
			assert.deepEqual(doc.cve.map(c => c.id), [id], 'the saved finding is kept');
			assert.match(result.stdout, new RegExp(`Complete as of ${new Date(stamp).toISOString().slice(0, 10)} · 1 package checked`));
			return doc;
		};
		const doc0 = checkedFromSave(online);
		assert.equal(doc0.verification.sources.find(r => r.id === 'osv').notAnswered, 'source-unreachable', JSON.stringify(doc0.verification.sources));
		assert.ok(doc0.warnings.some(w => w.type === 'source-unavailable' && w.kind === 'limit' && /^OSV/.test(w.message)), JSON.stringify(doc0.warnings));
		assert.doesNotMatch(online.stdout + online.stderr, /Scan cancelled|Coverage incomplete/);
		const strict = s.scan(mode, ["--fail-on-incomplete", "sources"], osvFlags);
		checkedFromSave(strict);
		assert.deepEqual(store.getQuery({ source: 'osv', ecosystem: 'Maven', name: key, version: '2.0.18' }), before);
		const proof = store.getQuery({ source: 'osv', ecosystem: 'Maven', name: key, version: '2.0.18' });
		assert.equal(proof.fetchedAt, stamp, 'a failed network refresh cannot mint a fresh consultation');
		assert.equal(proof.fresh, false);
		// Offline, the preserved OSV consultation is replayed as it is: the cached finding is kept, the
		// --fail-on high gate fires, and the report is complete as of that consultation (offline, saved
		// data counts whatever its age; a second advisory source is no longer required).
		const offline = s.scan("offline", ["--fail-on", "high"], osvFlags);
		const doc = checkedFromSave(offline, 1);
		// The age of a saved consultation is context (a dated provenance notice), not an alert.
		assert.deepEqual(doc.warnings, [], JSON.stringify(doc.warnings));
		assert.ok(doc.provenance.notices.some(w => w.type === "cache-freshness" && w.source === "osv" && w.oldestFetchedAt === new Date(stamp).toISOString()), JSON.stringify(doc.provenance));
	});
}

test('CLI rejects a corrupt SQLite advisory body instead of reporting a clean scan',t=>{
 const s=scenario(t),store=s.warmOsv('FAD-CORRUPTION-SENTINEL');
 store.db.prepare('UPDATE advisory_records SET envelope_deflate=? WHERE source=? AND id=?').run(
  Buffer.from('corrupt'),'osv','FAD-CORRUPTION-SENTINEL');
 const result=s.scan('offline',['--fail-on-incomplete','sources'],flags.filter(f=>f!=='--no-osv'));
 assert.equal(result.status,2,'corrupted advisory must not pass as a clean scan: '+result.stdout+result.stderr);
 // The report is written and says the package was not checked; nothing of the corrupt body is reported.
 const doc=read(s.report);
 assert.equal(doc.verification.state,'partial');
 assert.equal(doc.verification.nothingChecked,true);
 assert.deepEqual(doc.verification.unverified.map(g=>[g.unit,g.count,g.items]),[['package',1,[`${key}@2.0.18`]]]);
 assert.ok(!doc.cve.some(c=>c.id==='FAD-CORRUPTION-SENTINEL'));
});

test("CLI: anonymized export strips unrelated Maven properties and retains a custom dependency version pin", t => {
	const s = scenario(t);
	const src = path.join(s.root, "project"), descriptor = path.join(s.root, "deps.json");
	write(path.join(src, "pom.xml"), "<project><modelVersion>4.0.0</modelVersion><groupId>example</groupId>" +
		"<artifactId>demo</artifactId><version>1.0</version><properties><customPin>2.0.18</customPin>" +
		"<server.password>DO_NOT_EXPORT</server.password><sonar.sources>/home/private/src</sonar.sources>" +
		"<internal.url>https://internal.invalid/</internal.url></properties><dependencies><dependency>" +
		"<groupId>org.slf4j</groupId><artifactId>slf4j-api</artifactId><version>${customPin}</version>" +
		"</dependency></dependencies></project>");
	const result = s.run(["scan", src, "--export-anonymized", descriptor]);
	assert.equal(result.status, 0, result.stdout + result.stderr);
	assert.deepEqual(read(descriptor).maven.propertyOverrides, { customPin: "2.0.18" });
	assert.equal(read(descriptor).deps[0].version, "2.0.18");
	assert.ok(!/DO_NOT_EXPORT|\/home\/private|internal.invalid/.test(fs.readFileSync(descriptor, "utf8")));
	assert.match(result.stdout, /3 Maven property values omitted/);
});

test("CLI: --fail-on kev still fails offline with a catalogue older than 24 hours", t => {
	const s = scenario(t), id = "CVE-2099-99999";
	const stamp = Date.now() - 72 * 3600e3;
	s.warmOsv(id, stamp);
	const repo=require('../lib/cache/repository').createCacheRepository(s.cache());
	repo.put('catalogue','kev',{ _fetchedAt: stamp, body: { byId: {
		[id]: { dateAdded: "2099-01-01", dueDate: "2099-02-01", ransomware: true },
	} } });
	const before = repo.get('catalogue','kev');
	const result = s.scan("offline", ["--fail-on", "kev"],
		flags.filter(f => !["--no-osv", "--no-kev"].includes(f)));
	// Offline the saved data counts whatever its age: the 72-hour-old KEV catalogue is used as it is, the
	// exploitation of the CVE found is checked, and the kev gate fails the run (exit 1, not 2).
	assert.equal(result.status, 1, result.stdout + result.stderr);
	const doc = JSON.parse(require("node:fs").readFileSync(s.report, "utf8"));
	assert.equal(doc.summary.scanReliable, true);
	assert.equal(doc.verification.state, 'complete', JSON.stringify(doc.verification));
	assert.deepEqual(doc.verification.exploitation, { required: 1, verified: 1 });
	assert.equal(doc.verification.sources.find(r => r.id === 'kev').asOf, new Date(stamp).toISOString());
	assert.match(result.stdout, /--fail-on kev: 1 known-exploited \(CISA KEV\) finding/);
	assert.ok(doc.cve.some(c => c.id === id && c.kev === true), JSON.stringify(doc.cve));
	assert.ok(!doc.warnings.some(w => w.code === "saved-data-freshness"), JSON.stringify(doc.warnings));
	assert.deepEqual(repo.get('catalogue','kev'), before);
});

// What VigieVuln could not read is a failure of its own: the report is written, partial, with one
// "check not done" group naming the cause; --fail-on-incomplete inventory turns it into exit 2.
function partlyRead(s, result, pattern) {
 const log=result.stdout+result.stderr;
 assert.doesNotMatch(log,/Scan cancelled|Scan annulé/);
 assert.match(result.stdout,/⚠ 1 check not done — could not be read — the rest stands/);
 const doc=read(s.report);
 assert.equal(doc.verification.state,'partial');
 assert.equal(doc.summary.scanReliable,false);
 const failure=doc.verification.unverified.find(g=>g.unit==='check'&&g.cause==='unreadable');
 assert.ok(failure&&failure.items.some(i=>pattern.test(i)),JSON.stringify(doc.verification.unverified));
 assert.ok(doc.warnings.some(w=>w.kind==='failure'&&w.type==='dependency-coverage'&&pattern.test(w.message)),JSON.stringify(doc.warnings));
 return doc;
}
test('CLI offline signals a missing transitive POM and strict completeness fails', t => {
 const s=scenario(t), enabled=flags.filter(f=>f!=='--no-transitive');
 // An unresolved POM is a gap of the inventory: --fail-on-incomplete inventory exits 2, sources does not
 // (no advisory source failed); both write the same partial report.
 for(const [category,status] of [['inventory',2],['sources',0]]) {
  const result=s.scan('offline',['--fail-on-incomplete',category],enabled);
  assert.equal(result.status,status,result.stdout+result.stderr);
  partlyRead(s,result,/POM\(s\) could not be resolved/);
  if(status===2) assert.match(result.stderr,/Exit code 2: partly checked/);
 }
 require('../lib/providers/maven/cache').write(s.cache('poms-cache','org.slf4j__slf4j-api__2.0.18.pom'),'<project><modelVersion>4.0.0</modelVersion><groupId>org.slf4j</groupId><artifactId>slf4j-api</artifactId><version>2.0.18</version></project>');
 const complete=s.scan('offline',['--fail-on-incomplete','inventory'],enabled);
 assert.equal(complete.status,0,complete.stdout+complete.stderr);
 assert.doesNotMatch(complete.stdout+complete.stderr,/POM\(s\) could not be resolved/);
 assert.equal(read(s.report).verification.state,'complete',JSON.stringify(read(s.report).verification.unverified));
});

test('CLI warns and fails strict inventory on colliding Maven classifiers', t => {
 const s=scenario(t),pom=path.join(s.root,'project','pom.xml');
 write(pom,'<project><modelVersion>4.0.0</modelVersion><groupId>example</groupId><artifactId>demo</artifactId><version>1</version><dependencies>'+
 '<dependency><groupId>org.example</groupId><artifactId>lib</artifactId><version>1</version></dependency>'+
 '<dependency><groupId>org.example</groupId><artifactId>lib</artifactId><version>2</version><classifier>tests</classifier></dependency>'+
 '</dependencies></project>');
 const result=s.scan('offline',['--fail-on-incomplete','inventory']);
 assert.equal(result.status,2,result.stdout+result.stderr);
 partlyRead(s,result,/classifiers/);
 // Without the option the same partial report is written and the run exits 0.
 const plain=s.scan('offline');
 assert.equal(plain.status,0,plain.stdout+plain.stderr);
 partlyRead(s,plain,/classifiers/);
});

test('a module of the scanned project is never a missing or private package, even when no repository publishes it', t => {
 const s=scenario(t), enabled=flags.filter(f=>f!=='--no-transitive'), multi=path.join(s.root,'multi');
 // Apache Dubbo's dubbo-demo-* shape: a sibling module used as a dependency, never published.
 write(path.join(multi,'pom.xml'),'<project><modelVersion>4.0.0</modelVersion><groupId>example</groupId><artifactId>parent</artifactId><version>1.0</version><packaging>pom</packaging><modules><module>a</module><module>b</module></modules></project>');
 write(path.join(multi,'a','pom.xml'),'<project><modelVersion>4.0.0</modelVersion><parent><groupId>example</groupId><artifactId>parent</artifactId><version>1.0</version></parent><artifactId>a</artifactId></project>');
 write(path.join(multi,'b','pom.xml'),'<project><modelVersion>4.0.0</modelVersion><parent><groupId>example</groupId><artifactId>parent</artifactId><version>1.0</version></parent><artifactId>b</artifactId><dependencies><dependency><groupId>example</groupId><artifactId>a</artifactId><version>${project.version}</version></dependency></dependencies></project>');
 const result=s.run(['scan',multi,...enabled,'--offline','--report-json',s.report]);
 assert.ok(fs.existsSync(s.report),result.stdout+result.stderr);
 assert.doesNotMatch(result.stdout+result.stderr,/POM\(s\) could not be resolved/);
 const doc=read(s.report);
 const listed=(doc.warnings||[]).filter(w=>w.type==='private-libs').flatMap(w=>w.items.map(i=>i.id));
 assert.ok(!listed.some(id=>/^example:a\b/.test(id)),listed.join(', '));
 assert.equal(doc.summary.scanReliable,true);
 // A dependency no repository publishes and whose source is not in the scanned tree is listed, as before.
 write(path.join(multi,'b','pom.xml'),'<project><modelVersion>4.0.0</modelVersion><parent><groupId>example</groupId><artifactId>parent</artifactId><version>1.0</version></parent><artifactId>b</artifactId><dependencies><dependency><groupId>example</groupId><artifactId>a</artifactId><version>${project.version}</version></dependency><dependency><groupId>corp.internal</groupId><artifactId>secret</artifactId><version>2.0</version></dependency></dependencies></project>');
 s.run(['scan',multi,...flags,'--report-json',s.report],'absent');
 const absent=read(s.report).warnings.filter(w=>w.type==='private-libs').flatMap(w=>w.items.map(i=>i.id));
 assert.ok(absent.some(id=>id.startsWith('corp.internal:secret')),absent.join(', '));
 assert.ok(!absent.some(id=>/^example:a\b/.test(id)),absent.join(', '));
});
