const cacheDir = require('./helpers/isolated-cache')('jar-sha1');
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { zipSync, strToU8 } = require('fflate');
const { scanEmbeddedJars, coordForArchive } = require('../lib/codecs/maven/jar-scan');
const { makeDepRecord } = require('../lib/inventory/dep-record');
const fixture = require('./fixtures/maven-central-sha1/junit-4.11.json');
const hash = bytes => crypto.createHash('sha1').update(bytes).digest('hex');
const coord = { groupId: 'junit', artifactId: 'junit', version: '4.11' };
const envelope = docs => ({ responseHeader: { status: 0 }, response: { start: 0, numFound: docs.length, docs } });
const docs = [fixture.response.docs[0]];
function scenario(t, files) {
	const root = fs.mkdtempSync(path.join(cacheDir, 'archives-'));
	// Hooks run in registration order: an advisory store opened under root later is closed first (Windows).
	t.after(() => { require('../lib/cache/db').closeCacheDbs(); fs.rmSync(root, { recursive: true, force: true }); });
	const hashes = {};
	for (const [name, bytes] of Object.entries(files)) {
		fs.mkdirSync(path.dirname(path.join(root, name)), { recursive: true });
		fs.writeFileSync(path.join(root, name), bytes);
		hashes[name] = hash(bytes);
	}
	const entries = new Map(), calls = [], heads = [], published = new Set();
	const resourceStore = { get: key => entries.get(key), readBody: entry => entry.body,
		put: (key, body, meta) => entries.set(key, { ...meta, body }) };
	return { root, hashes, calls, heads, published, scan: (answers = {}, options = {}) => scanEmbeddedJars(root, {
		identifyByHash: true, srcRoot: root, resourceStore, fetcher: async url => {
			// A candidate coordinate: does Maven Central publish its POM? (lib/providers/maven/coordinate.js)
			if (String(url).startsWith('https://repo1.maven.org/maven2/')) {
				const pom = String(url).slice('https://repo1.maven.org/maven2/'.length);
				heads.push(pom);
				return new Response(null, { status: published.has(pom) ? 200 : 404 });
			}
			const sha1 = new URL(url).searchParams.get('q').slice(3, -1);
			calls.push(sha1);
			assert.ok(Object.values(hashes).includes(sha1) || Object.hasOwn(answers, sha1), 'only archive bytes are hashed');
			const answer = answers[sha1];
			if (answer instanceof Error) throw answer;
			return Response.json(answer || envelope([]));
		}, ...options,
	}) };
}
const jar = (marker = 'fixture') => zipSync({ 'Example.class': strToU8(marker) });

test('unique content identity adds the group and keeps filename disagreements on the record', async t => {
	const s = scenario(t, { 'lib/junit_4/junit-4.11.jar': jar() });
	const result = await s.scan({ [s.hashes['lib/junit_4/junit-4.11.jar']]: fixture });
	const dep = result.deps[0];
	assert.deepEqual([dep.namespace, dep.name, dep.version], ['junit', 'junit', '4.11']);
	assert.equal(dep.archiveIdentity.source, 'maven-central-sha1');
	assert.deepEqual(dep.archiveIdentity.disagreements, [{ source: 'filename', coord: { ...coord, groupId: '' } }]);
	assert.deepEqual(dep.versionPaths, { '4.11': ['lib/junit_4/junit-4.11.jar'] });
	assert.equal(dep.groupId, dep.namespace);
	assert.equal(result.warnings.length, 0);
	const replay = await s.scan({}, { offline: true });
	assert.deepEqual(replay.deps, result.deps);
	assert.equal(s.calls.length, 1);
});

test('content wins over both a renamed file and a misleading manifest', async t => {
	const bytes = zipSync({ 'META-INF/MANIFEST.MF': strToU8('Implementation-Title: wrong\nImplementation-Vendor-Id: org.wrong\nImplementation-Version: 9.0\n') });
	const s = scenario(t, { 'renamed-2.0.jar': bytes });
	const { deps } = await s.scan({ [hash(bytes)]: fixture });
	assert.deepEqual([deps[0].groupId, deps[0].artifactId, deps[0].versions], ['junit', 'junit', ['4.11']]);
	assert.deepEqual(deps[0].archiveIdentity.disagreements.map(d => d.source), ['manifest', 'filename']);
	assert.deepEqual(deps[0].versionPaths, { '4.11': ['renamed-2.0.jar'] });
});

// A file name gives no groupId: without a unique content answer the archive has no identity. It was kept as
// ":junit@4.11", queried, and shown verified by OSV (cassandra-jars-fixed, ":jamm@0.2.5", comparison bench 2026-12-24).
for (const [status, response] of [['ambiguous', envelope([...docs, { g: 'relocated', a: 'junit', v: '4.11' }])], ['none', envelope([])], ['failed', Error('lookup timeout')]]) {
	test(`${status}: a file name alone is no identity: unverified, said, never queried under a guess`, async t => {
		const s = scenario(t, { 'junit-4.11.jar': jar(status) });
		const { deps, warnings } = await s.scan({ [s.hashes['junit-4.11.jar']]: response });
		assert.deepEqual(deps, []);
		const said = warnings.find(w => w.type === 'embedded-jar');
		assert.equal(said.archiveIdentity.lookup.status, status);
		assert.match(said.message, /junit-4\.11\.jar; Maven Central SHA-1: \w+; identity unverified: no groupId in the archive's metadata \(junit@4\.11\)/);
		// Every answer in and none an identity: a unit no source can check; a failed lookup is VigieVuln's gap instead.
		assert.deepEqual(said.verificationUnit, status === 'failed' ? undefined : { id: 'junit-4.11.jar', kind: 'maven', exempt: 'no-identity' });
		assert.equal(warnings.some(w => require('../lib/scan/reliability').isBlocking(w)), status === 'failed');
	});
}

// cassandra-jars-fixed (comparison bench, 2026-12-24): libthrift-0.9.1.jar, whose SHA-1 Maven Central does not know,
// was inventoried as org.apache:thrift@0.9.1 (the OSGi Bundle-SymbolicName split), a coordinate that does not exist,
// queried under it and shown verified clean, hiding 13 High CVEs of org.apache.thrift:libthrift 0.9.1.
test('manifest and file name are candidates: the one Maven Central publishes is the identity, saved and replayed offline', async t => {
	const thrift = zipSync({ 'META-INF/MANIFEST.MF': strToU8('Manifest-Version: 1.0\nBundle-SymbolicName: org.apache.thrift\nBundle-Version: 0.9.1\nImplementation-Version: 0.9.1\n') });
	const s = scenario(t, { 'lib/libthrift-0.9.1.jar': thrift });
	s.published.add('org/apache/thrift/libthrift/0.9.1/libthrift-0.9.1.pom');
	const { deps, warnings } = await s.scan({ [s.hashes['lib/libthrift-0.9.1.jar']]: envelope([]) });
	assert.deepEqual(deps.map(d => [d.namespace, d.name, d.version]), [['org.apache.thrift', 'libthrift', '0.9.1']]);
	const identity = deps[0].archiveIdentity;
	assert.equal(identity.source, 'manifest-confirmed-by-maven-central');
	assert.ok(identity.identity.from.includes('manifest:Bundle-SymbolicName') && identity.identity.from.includes('filename'));
	assert.ok(identity.candidates.some(c => c.coord.groupId === 'org.apache' && c.coord.artifactId === 'thrift' && c.status === 'absent'), 'the old split is tried and refused');
	assert.deepEqual(warnings, []);
	const asked = s.heads.length;
	const replay = await s.scan({}, { offline: true });
	assert.deepEqual(replay.deps.map(d => [d.namespace, d.name, d.version]), [['org.apache.thrift', 'libthrift', '0.9.1']]);
	assert.equal(s.heads.length, asked, 'offline: the saved answers');
	// Nothing published: the identity is unverified, the candidates are named, nothing is queried.
	const none = scenario(t, { 'lib/libthrift-0.9.1.jar': thrift });
	const unverified = await none.scan({ [none.hashes['lib/libthrift-0.9.1.jar']]: envelope([]) });
	assert.deepEqual(unverified.deps, []);
	assert.match(unverified.warnings.find(w => w.type === 'embedded-jar').message, /identity unverified: not published on Maven Central: org\.apache:thrift@0\.9\.1, org\.apache\.thrift:thrift@0\.9\.1, org\.apache\.thrift:libthrift@0\.9\.1/);
	// Offline with nothing saved: not confirmed, and said as a gap of the identity check.
	const offline = scenario(t, { 'lib/libthrift-0.9.1.jar': thrift });
	const cold = await offline.scan({}, { offline: true });
	assert.deepEqual(cold.deps, []);
	assert.ok(cold.warnings.some(w => w.reason === 'maven-central-sha1-failed'));
	// Two published candidates of different coordinates: no guess.
	const both = scenario(t, { 'lib/libthrift-0.9.1.jar': thrift });
	both.published.add('org/apache/thrift/libthrift/0.9.1/libthrift-0.9.1.pom').add('org/apache/thrift/thrift/0.9.1/thrift-0.9.1.pom');
	const several = await both.scan({ [both.hashes['lib/libthrift-0.9.1.jar']]: envelope([]) });
	assert.deepEqual(several.deps, []);
	assert.match(several.warnings.find(w => w.type === 'embedded-jar').message, /several coordinates published on Maven Central match/);
});

test('an unverified archive is a unit no source can check, never counted checked', () => {
	const { fromScan } = require('../lib/freshness/from-scan');
	const scan = fromScan({ units: [], warnings: [{ type: 'embedded-jar', artifactTargetId: 'image', verificationUnit: { id: 'lib/libthrift-0.9.1.jar', kind: 'maven', exempt: 'no-identity' }, message: 'x' }] });
	assert.deepEqual(scan.units.map(u => [u.id, u.exempt, u.artifactTargetId, Object.keys(u.checks).length]), [['lib/libthrift-0.9.1.jar', 'no-identity', 'image', 0]]);
});

test('offline without cache keeps fallback and reports failed identity coverage, including without any coordinate', async t => {
	const s = scenario(t, { 'junit-4.11.jar': jar(), 'mystery.jar': jar('mystery') });
	const { deps, warnings } = await s.scan({}, { offline: true });
	assert.equal(s.calls.length, 0);
	assert.deepEqual(deps, []);
	assert.equal(warnings.find(w => /junit-4\.11\.jar; Maven Central SHA-1: failed/.test(w.message)).archiveIdentity.lookup.status, 'failed');
	assert.equal(warnings.filter(w => w.reason === 'maven-central-sha1-failed').length, 2);
	assert.ok(warnings.some(w => /mystery.jar; Maven Central SHA-1: failed/.test(w.message)));
});

test('private-looking names are queried as hashes; explicitly excluded manifest groups are not', async t => {
	const bytes = zipSync({ 'META-INF/MANIFEST.MF': strToU8('Implementation-Vendor-Id: com.acme.private\nImplementation-Title: payroll\nImplementation-Version: 1.0\n') });
	const s = scenario(t, { 'payroll-1.0.jar': bytes });
	const excluded = await s.scan({}, { deps2Exclude: /^com\.acme\.private$/ });
	assert.equal(excluded.deps[0].archiveIdentity.lookup.status, 'excluded');
	assert.equal(s.calls.length, 0);
	assert.equal(excluded.deps[0].namespace, 'com.acme.private', 'nothing sent: the declaration stands');
	const online = await s.scan();
	assert.deepEqual(s.calls, [hash(bytes)]);
	// Not published on Central: no identity (it was kept as com.acme.private:payroll and queried).
	assert.deepEqual(online.deps, []);
	assert.match(online.warnings.find(w => w.type === 'embedded-jar').message, /SHA-1: none; identity unverified: not published on Maven Central: com\.acme\.private:payroll@1\.0/);
});

test('pom.properties bypasses hashing and lookup; nested bytes already read establish identity', async t => {
	const inner = jar('nested');
	const outer = zipSync({
		'META-INF/maven/com.acme/app/pom.properties': strToU8('groupId=com.acme\nartifactId=app\nversion=1.0\n'),
		'BOOT-INF/lib/junit-4.11.jar': inner,
	});
	const s = scenario(t, { 'app.jar': outer });
	const { deps } = await s.scan({ [hash(inner)]: fixture });
	assert.deepEqual(s.calls, [hash(inner)]);
	assert.equal(deps[0].archiveIdentity.source, 'pom.properties');
	assert.equal(deps[0].hashes, null);
	assert.equal(deps[1].namespace, 'junit');
	assert.equal(deps[1].manifestPaths[0], 'app.jar!/BOOT-INF/lib/junit-4.11.jar');
});

test('lookup workers are bounded and duplicate content shares an answer', async t => {
	const files = Object.fromEntries(Array.from({ length: 20 }, (_, i) => [`file-${i}.jar`, jar(String(i % 10))]));
	const s = scenario(t, files);
	let active = 0, peak = 0, calls = 0;
	await s.scan({}, { fetcher: async () => {
		calls++; active++; peak = Math.max(peak, active);
		await new Promise(resolve => setImmediate(resolve));
		active--;
		return Response.json(envelope([]));
	} });
	assert.ok(peak > 1 && peak <= 8);
	assert.equal(calls, 10);
});

test('before/after matrix: gained groups, unchanged fallbacks, every changed coordinate has evidence', async t => {
	const inputs = [
		['junit-4.11.jar', 'junit', 'junit', '4.11'],
		['libthrift-0.9.1.jar', 'org.apache.thrift', 'libthrift', '0.9.1'],
		['jackson-mapper-asl-1.9.2.jar', 'org.codehaus.jackson', 'jackson-mapper-asl', '1.9.2'],
		['rebuilt-1.0.jar'], ['ambiguous-1.0.jar'], ['failed-1.0.jar'], ['payroll-1.0.jar'],
	];
	const files = Object.fromEntries(inputs.map(([name]) => [name, jar(name)]));
	const s = scenario(t, files), answers = {};
	for (const [name, g, a, v] of inputs) if (g) answers[s.hashes[name]] = envelope([{ g, a, v }]);
	answers[s.hashes['ambiguous-1.0.jar']] = envelope([...docs, { g: 'alias', a: 'junit', v: '4.11' }]);
	answers[s.hashes['failed-1.0.jar']] = Error('timeout');
	const { deps } = await s.scan(answers);
	let gained = 0, unchanged = 0, silent = 0;
	// The archives without a unique content answer have no groupId in their metadata: unverified, not records.
	for (const dep of deps) {
		const old = coordForArchive({}, dep.manifestPaths[0]).coord;
		if (!old.groupId && dep.groupId) gained++;
		if (old.groupId === dep.groupId && old.artifactId === dep.name && old.version === dep.version) unchanged++;
		else if (!dep.archiveIdentity.disagreements.length) silent++;
	}
	assert.deepEqual({ before: inputs.length, after: deps.length, gained, unchanged, silent },
		{ before: 7, after: 3, gained: 3, unchanged: 0, silent: 0 });
});

test('a fake advisory source finds CVE-2020-15250 only after content identification', async t => {
	const s = scenario(t, { 'junit-4.11.jar': jar() });
	const before = makeDepRecord({ ecosystem: 'maven', name: 'junit', version: '4.11', manifestPath: 'junit-4.11.jar', provenance: 'embedded' });
	const after = (await s.scan({ [s.hashes['junit-4.11.jar']]: fixture })).deps[0];
	const { queryOsvForDeps } = require('../lib/providers/osv/query');
	const store = require('../lib/advisories/store').openAdvisoryStore({ cacheDir: path.join(s.root, 'advisories') });
	t.after(() => store.close());
	const id = 'CVE-2020-15250';
	const fetcher = async (url, init) => {
		if (String(url).endsWith('/querybatch')) return Response.json({ results: JSON.parse(init.body).queries.map(q =>
			q.package.name === 'junit:junit' && q.version === '4.11' ? { vulns: [{ id }] } : {}) });
		assert.ok(String(url).endsWith(`/vulns/${id}`));
		return Response.json({ id, summary: 'Synthetic matching fixture, not a downloaded advisory',
			affected: [{ package: { ecosystem: 'Maven', name: 'junit:junit' }, versions: ['4.11'] }] });
	};
	const oldMatches = await queryOsvForDeps(new Map([[before.coordKey, before]]), { store, fetcher });
	const matches = await queryOsvForDeps(new Map([[after.coordKey, after]]), { store, fetcher });
	assert.equal(oldMatches.length, 0);
	assert.deepEqual(matches.map(m => m.cve.id), [id]);
	const { buildEmbeddedInventory } = require('../lib/inventory/embedded');
	assert.equal(buildEmbeddedInventory(new Map([[after.coordKey, after]]), matches)[0].vulnCount, 1);
});

test('an otherwise unidentified archive becomes a record only on a unique content answer', async t => {
	const s = scenario(t, { 'mystery.jar': jar('identified mystery') });
	const { deps, warnings } = await s.scan({ [s.hashes['mystery.jar']]: fixture });
	assert.equal(deps.length, 1);
	assert.equal(deps[0].namespace, 'junit');
	assert.deepEqual(deps[0].archiveIdentity.declarations, []);
	assert.equal(warnings.length, 0);
});

test('zero and ambiguous hash answers are cached offline without becoming unique identities', async t => {
	for (const answer of [envelope([]), envelope([...docs, { g: 'alias', a: 'junit', v: '4.11' }])]) {
		const s = scenario(t, { 'junit-4.11.jar': jar() });
		const online = await s.scan({ [s.hashes['junit-4.11.jar']]: answer });
		assert.deepEqual(await s.scan({}, { offline: true }), online);
		assert.equal(s.calls.length, 1);
	}
});

test('a failed hash lookup is retried and does not poison the cache with an absent result', async t => {
	const s = scenario(t, { 'junit-4.11.jar': jar() });
	const sha1 = s.hashes['junit-4.11.jar'];
	assert.equal((await s.scan({ [sha1]: Error('timeout') })).warnings.find(w => w.type === 'embedded-jar').archiveIdentity.lookup.status, 'failed');
	assert.equal((await s.scan({ [sha1]: fixture })).deps[0].archiveIdentity.lookup.status, 'unique');
	assert.equal(s.calls.length, 2);
});

test('shared local archive parsing remains local unless the Maven caller enables identification', async t => {
	const s = scenario(t, { 'junit-4.11.jar': jar() });
	const { deps, warnings } = await s.scan({}, { identifyByHash: false });
	assert.equal(s.calls.length, 0);
	assert.equal(deps[0].namespace, '');
	assert.equal(deps[0].archiveIdentity.lookup, undefined);
	assert.equal(warnings.length, 0);
});

const inventoryAnswers = [fixture, envelope([...docs, { g: 'alias', a: 'junit', v: '4.11' }]), envelope([]), Error('timeout')];

test('all SHA-1 outcomes keep JARs in embedded reports and out of native inventories', async t => {
	const { buildInventory } = require('../lib/inventory/unmanaged');
	const { buildFindings } = require('../lib/reports/json-export');
	const { generateHtmlReport } = require('../lib/reports/cve-report');
	for (const answer of inventoryAnswers) {
		const s = scenario(t, { 'junit-4.11.jar': jar() });
		const { deps, warnings } = await s.scan({ [s.hashes['junit-4.11.jar']]: answer });
		const resolvedDeps = new Map(deps.map(dep => [dep.coordKey, dep]));
		// Only a unique answer establishes this file name's identity; otherwise the archive is said unverified.
		const identity = answer === fixture ? deps[0].archiveIdentity : warnings.find(w => w.type === 'embedded-jar').archiveIdentity;
		assert.equal(identity.lookup.sha1, s.hashes['junit-4.11.jar']);
		assert.deepEqual(buildInventory(resolvedDeps), []);
		const doc = buildFindings({ resolvedDeps, projectInfo: {} });
		assert.equal(doc.summary.embedded, answer === fixture ? 1 : 0);
		if (answer !== fixture) continue;
		assert.equal(doc.summary.unmanaged, 0);
		assert.deepEqual(doc.unmanaged, []);
		const html = generateHtmlReport({ resolvedDeps, projectInfo: { name: 'fixture' }, locale: 'en',
			cveMatches: [], devCveMatches: [], embeddedMatches: [], retireMatches: [],
			eolResults: [], obsoleteResults: [], outdatedResults: [], warnings: [] });
		assert.match(html, /Embedded binaries/);
		assert.doesNotMatch(html, /id="ch1c"/);
	}
});

test('native enrichment never queries or mutates a JAR after any SHA-1 outcome', async t => {
	const { enrichUnmanaged, buildInventory } = require('../lib/inventory/unmanaged');
	for (const answer of inventoryAnswers) {
		const s = scenario(t, { 'junit-4.11.jar': jar() });
		const { deps } = await s.scan({ [s.hashes['junit-4.11.jar']]: answer });
		const before = structuredClone(deps[0]);
		const native = makeDepRecord({ ecosystem: 'binary', name: 'native.so', manifestPath: 'native.so',
			provenance: 'binary', hashes: { sha1: 'c'.repeat(40) } });
		const resolved = new Map([...deps, native].map(dep => [dep.coordKey, dep]));
		const calls = [];
		const summary = await enrichUnmanaged(resolved, { cache: {}, fetcher: async url => {
			calls.push(url);
			return Response.json({ results: [] });
		} });
		assert.equal(summary.total, 1);
		assert.equal(calls.length, 1);
		assert.ok(calls[0].includes(encodeURIComponent(Buffer.from(native.hashes.sha1, 'hex').toString('base64'))));
		assert.deepEqual(deps[0], before);
		assert.deepEqual(buildInventory(resolved).map(entry => entry.path), ['native.so']);
	}
});

// Review r5 (2026-12-24): a META-INF/maven pom.xml naming an excluded group was sent to Maven Central as a candidate.
test('an excluded group named only by a META-INF/maven pom.xml sends neither the hash nor a coordinate', async t => {
	const bytes = zipSync({ 'META-INF/maven/com.acme.private/payroll/pom.xml': strToU8('<project><version>1.0</version></project>') });
	const s = scenario(t, { 'payroll-1.0.jar': bytes });
	await s.scan({}, { deps2Exclude: /^com\.acme\.private$/ });
	assert.deepEqual([s.calls, s.heads], [[], []]);
	// Without the exclusion, the candidate is checked.
	await s.scan();
	assert.deepEqual(s.heads, ['com/acme/private/payroll/1.0/payroll-1.0.pom']);
});
