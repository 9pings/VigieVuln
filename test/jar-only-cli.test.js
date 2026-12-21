const isolatedTestCache = require('./helpers/isolated-cache')('jar-only-cli');
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { zipSync, strToU8 } = require('fflate');
const { detectCodecs } = require('../lib/codecs');
const maven = require('../lib/codecs/maven.codec');

function scenario(t) {
	const root = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-jar-only-'));
	t.after(() => fs.rmSync(root, { recursive: true, force: true }));
	const src = path.join(root, 'project'), home = path.join(root, 'home');
	fs.mkdirSync(path.join(src, 'lib'), { recursive: true });
	fs.writeFileSync(path.join(src, 'lib', 'known.jar'), zipSync({
		'META-INF/maven/org.example/widget/pom.properties': strToU8('groupId=org.example\nartifactId=widget\nversion=1.2.3\n'),
	}));
	fs.writeFileSync(path.join(src, 'lib', 'mystery.jar'), zipSync({ 'Example.class': strToU8('fixture') }));
	const hook = path.join(root, 'hook.cjs'), calls = path.join(root, 'calls.jsonl');
	fs.writeFileSync(hook, `
require('node:os').homedir = () => process.env.JAR_TEST_HOME;
globalThis.fetch = async (url, init) => {
	const u = String(url);
	require('node:fs').appendFileSync(process.env.JAR_TEST_CALLS, JSON.stringify({ url: u, method: init?.method || 'GET' }) + '\\n');
	if (process.env.JAR_TEST_ONLINE === '1') {
		if (u.startsWith('https://search.maven.org/solrsearch/select?q=1:')) return Response.json({ responseHeader: { status: 0 }, response: { start: 0, numFound: 0, docs: [] } });
		if (u.endsWith('/org/example/widget/maven-metadata.xml')) return new Response('<metadata><versioning><release>1.2.3</release><versions><version>1.2.3</version></versions></versioning></metadata>');
		if (u.endsWith('/org/example/widget/1.2.3/widget-1.2.3.pom') && init?.method === 'HEAD') return new Response(null, { headers: { 'last-modified': 'Mon, 01 Jan 2024 00:00:00 GMT' } });
	}
	throw Error('Unexpected network request');
};
`);
	// Real cached consultations keep advisory availability independent of detection.
	const store = require('../lib/advisories/store').openAdvisoryStore({ cacheDir: path.join(home, '.vigie-vuln') });
	store.commit({ queries: [{ source: 'osv', ecosystem: 'Maven', name: 'org.example:widget',
		version: '1.2.3', ids: [], complete: true, fetchedAt: Date.now() }],
		coverages: [{ source: 'cveproject', ecosystem: '*', complete: true, fetchedAt: Date.now() }] });
	store.close();
	function scan(extra = [], { online = false, explicitOffline = true } = {}) {
		const out = fs.mkdtempSync(path.join(root, 'report-'));
		const proc = spawnSync(process.execPath, ['--require', hook, path.resolve(__dirname, '../vigievuln.js'),
			'scan', src, ...(!online && explicitOffline ? ['--offline'] : []), '--cve-offline', '--no-osv-db', '--retries', '0',
			'-d', 'nvd,euvd,eol,epss,kev,certfr,retire,gcve,nvd-mirror,binaries,certs,hidden-text' + (online ? '' : ',all-libs'),
			'--report-json', '--report-html', '--report-html-legacy', '-o', out, ...extra], {
			cwd: root, env: { ...process.env, JAR_TEST_HOME: home, JAR_TEST_CALLS: calls,
				JAR_TEST_ONLINE: online ? '1' : '0' }, encoding: 'utf8', timeout: 20000,
		});
		assert.ifError(proc.error);
		if (!online) assert.equal(fs.existsSync(calls), false, 'offline scan must not access the network');
		const json = path.join(out, 'findings.json'), html = path.join(out, 'cve-report.html');
		return { status: proc.status, log: proc.stdout + proc.stderr,
			calls: fs.existsSync(calls) ? fs.readFileSync(calls, 'utf8').trim().split('\n').map(JSON.parse) : [],
			doc: fs.existsSync(json) ? JSON.parse(fs.readFileSync(json, 'utf8')) : null,
			html: fs.existsSync(html) ? fs.readFileSync(html, 'utf8') : null };
	}
	function warmAdvisory() {
		const store = require('../lib/advisories/store').openAdvisoryStore({ cacheDir: path.join(home, '.vigie-vuln') });
		const id = 'CVE-2099-12345';
		store.commit({ records: [{ source: 'osv', fetchedAt: Date.now(), document: {
			id, summary: 'Synthetic fixture advisory', database_specific: { severity: 'HIGH' },
			affected: [{ package: { ecosystem: 'Maven', name: 'org.example:widget' }, versions: ['1.2.3'] }],
		} }], queries: [{ source: 'osv', ecosystem: 'Maven', name: 'org.example:widget', version: '1.2.3',
			ids: [id], complete: true, fetchedAt: Date.now() }] });
		store.close();
		return id;
	}
	return { root, src, scan, warmAdvisory };
}

test('CLI: automatic detection inventories JARs without a POM and retains unidentified archives', async t => {
	const s = scenario(t);
	assert.deepEqual((await detectCodecs(s.src)).map(c => c.id), ['maven']);
	const result = s.scan();
	assert.equal(result.status, 0, result.log);
	assert.equal(result.doc.summary.embedded, 1);
	assert.equal(result.doc.summary.scanReliable, false, JSON.stringify(result.doc.warnings));
	assert.ok(result.doc.warnings.some(w => w.reason === "maven-central-sha1-failed"));
	assert.ok(result.doc.warnings.some(w => w.type === 'embedded-jar' && /mystery\.jar/.test(w.message)));
	assert.match(result.html, /mystery\.jar/);
	assert.doesNotMatch(result.html, /id="chsrc"/);
	assert.doesNotMatch(result.log, /Maven POM analysis|pom\.xml parse failed|POM\(s\) could not be resolved/);
	assert.equal(result.doc.summary.dependencies, 1);
	assert.deepEqual(result.doc.embedded.map(d => [d.groupId, d.artifactId, d.version, d.manifestPath]),
		[['org.example', 'widget', '1.2.3', 'lib/known.jar']]);
	assert.match(result.html, /Embedded binaries/);
});

test('JAR-only collection has the same records and unidentified warning as collection with a POM', async t => {
	const s = scenario(t);
	assert.equal(maven.detect(s.src), true);
	assert.deepEqual(maven.manifestNames, ['pom.xml']);
	const before = await maven.collect(s.src, { offline: true, srcRoot: s.src });
	assert.equal(before.deps.size, 1);
	assert.deepEqual(before.parsedManifests, []);
	assert.equal(before._maven, null);
	fs.writeFileSync(path.join(s.src, 'pom.xml'), '<project><modelVersion>4.0.0</modelVersion><groupId>example</groupId><artifactId>app</artifactId><version>1</version></project>');
	const after = await maven.collect(s.src, { offline: true, srcRoot: s.src });
	assert.deepEqual(after.deps, before.deps);
	assert.deepEqual(after.warnings, before.warnings);
	const withPom = s.scan();
	assert.equal(withPom.status, 0, withPom.log);
	assert.equal(withPom.doc.summary.dependencies, 1);
	assert.equal(withPom.doc.summary.scanReliable, false);
	assert.match(withPom.html, /Scanned dependency descriptors \(1\)/);
	assert.match(withPom.log, /Maven POM analysis/);
});

for (const flags of [['--no-jars'], ['--no-maven'], ['--ecosystem', 'npm'], ['--exclude-path', 'lib']]) {
	test(`CLI: JAR-only inventory respects ${flags.join(' ')}`, t => {
		const result = scenario(t).scan(flags);
		assert.equal(result.status, 0, result.log);
		assert.equal(result.doc.summary.dependencies, 0);
		assert.equal(result.doc.summary.embedded, 0);
		assert.ok(!result.doc.warnings.some(w => w.type === 'embedded-jar'));
	});
}

test('CLI: explicit Maven selection keeps the same JAR-only inventory as auto', t => {
	const s = scenario(t), automatic = s.scan(), explicit = s.scan(['--ecosystem', 'maven']);
	assert.equal(explicit.status, 0, explicit.log);
	assert.deepEqual(explicit.doc.embedded, automatic.doc.embedded);
});

test('CLI: online JAR-only scans query archive versions without Maven project probes or POM resolution', t => {
	const result = scenario(t).scan([], { online: true });
	assert.equal(result.status, 0, result.log);
	assert.equal(result.doc.summary.dependencies, 1);
	assert.equal(result.doc.summary.scanReliable, true);
	assert.ok(result.calls.length > 0);
	assert.ok(result.calls.some(c => c.url.startsWith('https://search.maven.org/solrsearch/select?q=1:')));
	assert.ok(result.calls.every(c => c.url.startsWith('https://search.maven.org/solrsearch/select?q=1:') || c.url.endsWith('/org/example/widget/maven-metadata.xml') ||
		(c.method === 'HEAD' && c.url.endsWith('/org/example/widget/1.2.3/widget-1.2.3.pom'))), JSON.stringify(result.calls));
	assert.doesNotMatch(result.log, /Maven POM analysis|Maven resolution, module by module|pom\.xml parse failed/);
});

test('CLI: a cached advisory for a JAR-only coordinate reaches the embedded inventory and fail-on gate', t => {
	const s = scenario(t), id = s.warmAdvisory(), result = s.scan(['--fail-on', 'high']);
	assert.equal(result.status, 1, result.log);
	assert.equal(result.doc.summary.dependencies, 1);
	assert.equal(result.doc.summary.cve.total, 1);
	assert.equal(result.doc.summary.scanReliable, false);
	assert.deepEqual(result.doc.cve.map(c => c.id), [id]);
	assert.equal(result.doc.embedded[0].vulnCount, 1);
	assert.equal(result.doc.embedded[0].maxSeverity, 'HIGH');
	assert.doesNotMatch(result.html, /id="chsrc"/);
	assert.doesNotMatch(result.log, /Maven POM analysis/);
});

test('CLI: unreadable archives without a POM cannot publish a reliable empty report', t => {
	const s = scenario(t);
	fs.rmSync(path.join(s.src, 'lib'), { recursive: true });
	fs.writeFileSync(path.join(s.src, 'broken.jar'), 'not a ZIP');
	const result = s.scan();
	assert.equal(result.status, 2, result.log);
	assert.equal(result.doc, null);
	assert.equal(result.html, null);
	assert.match(result.log, /Scan cancelled/);
	assert.match(result.log, /could not read archive.*broken\.jar/);
});

test('CLI: a readable archive beside an unreadable one publishes an incomplete inventory', t => {
	const s = scenario(t);
	fs.writeFileSync(path.join(s.src, 'broken.jar'), 'not a ZIP');
	const result = s.scan();
	assert.equal(result.status, 0, result.log);
	assert.equal(result.doc.summary.dependencies, 1);
	assert.equal(result.doc.summary.scanReliable, false);
	assert.ok(result.doc.warnings.some(w => w.type === 'embedded-jar' && w.reliabilityFailure && /broken\.jar/.test(w.message)));
	assert.equal(s.scan(['--fail-on-incomplete', 'inventory']).status, 2);
});

test('CLI: a lone coordinate-free JAR with no offline identity cache cannot publish a reliable empty inventory', t => {
	const s = scenario(t);
	fs.unlinkSync(path.join(s.src, 'lib', 'known.jar'));
	const result = s.scan();
	assert.equal(result.status, 2, result.log);
	assert.equal(result.doc, null);
	assert.equal(result.html, null);
	assert.match(result.log, /Maven Central SHA-1 lookup failed.*mystery\.jar/);
});

for (const directory of ['lib', 'dist', 'build', '.hidden', 'node_modules']) {
	test(`archive detection uses collection exclusions in ${directory}`, async t => {
		const s = scenario(t);
		if (directory !== 'lib') fs.renameSync(path.join(s.src, 'lib'), path.join(s.src, directory));
		for (const opts of [{}, { defaultExcludes: false }, { excludePath: [directory] }]) {
			const detected = (await detectCodecs(s.src, opts)).some(c => c.id === 'maven');
			const collected = await maven.collect(s.src, { offline: true, srcRoot: s.src, ...opts });
			const expected = !opts.excludePath && (opts.defaultExcludes === false || ['lib', 'dist'].includes(directory));
			assert.equal(detected, expected);
			assert.equal(collected.deps.size, expected ? 1 : 0);
		}
	});
}

for (const extension of ['war', 'ear', 'JAR']) {
	test(`CLI: automatic detection includes .${extension} without a POM`, async t => {
		const s = scenario(t);
		fs.renameSync(path.join(s.src, 'lib', 'known.jar'), path.join(s.src, `app.${extension}`));
		fs.rmSync(path.join(s.src, 'lib'), { recursive: true });
		assert.deepEqual((await detectCodecs(s.src)).map(c => c.id), ['maven']);
		const result = s.scan();
		assert.equal(result.status, 0, result.log);
		assert.equal(result.doc.summary.embedded, 1);
	});
}

test('CLI: project and air-gap exports include embedded coordinates without Maven project hints', t => {
	const s = scenario(t);
	for (const option of ['--prepare-project', '--export-anonymized']) {
		const file = path.join(s.root, `${option}.json`), result = s.scan([option, file], { explicitOffline: false });
		assert.equal(result.status, 0, result.log);
		const descriptor = JSON.parse(fs.readFileSync(file, 'utf8'));
		assert.equal(descriptor.deps.length, 1);
		assert.equal(descriptor.deps[0].name, 'widget');
		assert.equal(descriptor.maven, undefined);
		if (option === '--prepare-project') assert.equal(descriptor.deps[0].relation, 'unknown');
	}
});
