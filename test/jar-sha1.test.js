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
	const entries = new Map(), calls = [];
	const resourceStore = { get: key => entries.get(key), readBody: entry => entry.body,
		put: (key, body, meta) => entries.set(key, { ...meta, body }) };
	return { root, hashes, calls, scan: (answers = {}, options = {}) => scanEmbeddedJars(root, {
		identifyByHash: true, srcRoot: root, resourceStore, fetcher: async url => {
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

for (const [status, response] of [['ambiguous', envelope([...docs, { g: 'relocated', a: 'junit', v: '4.11' }])], ['none', envelope([])], ['failed', Error('lookup timeout')]]) {
	test(`${status}: keep the filename coordinate and distinguish missing evidence`, async t => {
		const s = scenario(t, { 'junit-4.11.jar': jar(status) });
		const { deps, warnings } = await s.scan({ [s.hashes['junit-4.11.jar']]: response });
		assert.deepEqual([deps[0].namespace, deps[0].name, deps[0].version], ['', 'junit', '4.11']);
		assert.equal(deps[0].archiveIdentity.source, 'filename');
		assert.equal(deps[0].archiveIdentity.lookup.status, status);
		assert.equal(warnings.some(w => require('../lib/scan/reliability').isBlocking(w)), status === 'failed');
	});
}

test('offline without cache keeps fallback and reports failed identity coverage, including without any coordinate', async t => {
	const s = scenario(t, { 'junit-4.11.jar': jar(), 'mystery.jar': jar('mystery') });
	const { deps, warnings } = await s.scan({}, { offline: true });
	assert.equal(s.calls.length, 0);
	assert.equal(deps[0].archiveIdentity.lookup.status, 'failed');
	assert.equal(warnings.filter(w => w.reason === 'maven-central-sha1-failed').length, 2);
	assert.ok(warnings.some(w => /mystery.jar; Maven Central SHA-1: failed/.test(w.message)));
});

test('private-looking names are queried as hashes; explicitly excluded manifest groups are not', async t => {
	const bytes = zipSync({ 'META-INF/MANIFEST.MF': strToU8('Implementation-Vendor-Id: com.acme.private\nImplementation-Title: payroll\nImplementation-Version: 1.0\n') });
	const s = scenario(t, { 'payroll-1.0.jar': bytes });
	const excluded = await s.scan({}, { deps2Exclude: /^com\.acme\.private$/ });
	assert.equal(excluded.deps[0].archiveIdentity.lookup.status, 'excluded');
	assert.equal(s.calls.length, 0);
	const online = await s.scan();
	assert.deepEqual(s.calls, [hash(bytes)]);
	assert.equal(online.deps[0].archiveIdentity.lookup.status, 'none');
	assert.equal(online.deps[0].namespace, 'com.acme.private');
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
	for (const dep of deps) {
		const old = coordForArchive({}, dep.manifestPaths[0]).coord;
		if (!old.groupId && dep.groupId) gained++;
		if (old.groupId === dep.groupId && old.artifactId === dep.name && old.version === dep.version) unchanged++;
		else if (!dep.archiveIdentity.disagreements.length) silent++;
	}
	assert.deepEqual({ before: inputs.length, after: deps.length, gained, unchanged, silent },
		{ before: 7, after: 7, gained: 3, unchanged: 4, silent: 0 });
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
	assert.equal((await s.scan({ [sha1]: Error('timeout') })).deps[0].archiveIdentity.lookup.status, 'failed');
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
		const { deps } = await s.scan({ [s.hashes['junit-4.11.jar']]: answer });
		const resolvedDeps = new Map(deps.map(dep => [dep.coordKey, dep]));
		assert.equal(deps[0].archiveIdentity.lookup.sha1, s.hashes['junit-4.11.jar']);
		assert.deepEqual(buildInventory(resolvedDeps), []);
		const doc = buildFindings({ resolvedDeps, projectInfo: {} });
		assert.equal(doc.summary.embedded, 1);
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
