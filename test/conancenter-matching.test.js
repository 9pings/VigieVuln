'use strict';
const { test, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
const codec = require('../lib/codecs/cpp.codec');
const { repositoryQuery, makeSourceDependency } = require('../lib/codecs/cpp/identity');
const { parseLock } = require('../lib/codecs/cpp/conan-lock');
const { reference } = require('../lib/codecs/cpp/conan-reference');
const { queryOsvForDeps } = require('../lib/providers/osv/query');
const { createDiscoveryCoverage, publication } = require('../lib/scan/reliability');
const { buildVerification } = require('../lib/freshness/verification');
// The verification of these components (lib/freshness/verification.js), from the units the coverage records.
const verify = (deps, coverage = createDiscoveryCoverage(), opts = {}) => { coverage.assessAll(deps); return buildVerification({ units: coverage.verificationUnits(), ...opts }); };
const root = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-conancenter-matching-'));
const fixtures = path.join(__dirname, 'fixtures/conancenter');
after(() => { require('../lib/cache/db').closeCacheDbs(); fs.rmSync(root, { recursive: true, force: true }); });
const selected = ['CVE-2022-40674', 'CVE-2022-43680'];

function recordedFetcher(calls, full = false) {
	const old = require('./fixtures/conancenter/advisories/query-expat-2.4.8.json');
	const current = require('./fixtures/conancenter/advisories/query-expat-2.11.0.json');
	const documents = new Map([...old.vulns, ...current.vulns].map(v => [v.id, v]));
	for (const id of selected) documents.set(id, require('./fixtures/conancenter/advisories/' + id + '.json'));
	return async (url, init) => {
		calls.push(url);
		if (url.startsWith('https://raw.githubusercontent.com/conan-io/conan-center-index/')) {
			const name = url.split('/').at(-3);
			return new Response(fs.readFileSync(path.join(fixtures, 'recipes', name + '.yml')));
		}
		if (url === 'https://api.osv.dev/v1/query') {
			const q = JSON.parse(init.body);
			assert.equal(q.package.ecosystem, 'GIT');
			if (q.package.name === 'https://github.com/libexpat/libexpat') {
				assert.ok(['R_2_4_8', 'R_2_11_0'].includes(q.version));
				const response = q.version === 'R_2_4_8' ? old : current;
				return Response.json({ vulns: response.vulns.filter(v => full || selected.includes(v.id)) });
			}
			assert.ok(['https://github.com/google/brotli', 'https://github.com/redis/hiredis'].includes(q.package.name));
			return Response.json({});
		}
		assert.ok(url.startsWith('https://api.osv.dev/v1/vulns/'));
		assert.ok(documents.has(url.split('/').at(-1)));
		return Response.json(documents.get(url.split('/').at(-1)));
	};
}

test('Conan text: old CVEs match, current controls do not; patches, aliases and custom packages stay gaps', async () => {
	const { deps, warnings } = await codec.collect(path.join(fixtures, 'text'));
	const before = [...deps.values()].map(d => d.coordKey), calls = [], coverage = createDiscoveryCoverage();
	assert.equal(deps.size, 8);
	assert.equal([...deps.values()].filter(repositoryQuery).length, 0);
	const opts = { cacheDir: path.join(root, 'text'), fetcher: recordedFetcher(calls), onWarning: w => warnings.push(w) };
	await codec.checkRegistry(deps, opts);
	assert.deepEqual([...deps.values()].map(d => d.coordKey), before);
	assert.equal(calls.length, 5, 'one recipe for each eligible package, shared by versions');
	assert.equal([...deps.values()].filter(repositoryQuery).length, 4);
	const matches = await queryOsvForDeps(deps, { ...opts, onConsulted: coverage.consulted });
	assert.deepEqual(matches.map(m => m.cve.id).sort(), selected);
	assert.ok(matches.every(m => m.dep.name === 'expat' && m.dep.version === '2.4.8'));
	assert.ok(matches.every(m => m.cve.applicabilityEvidence[0].evidence.repository === 'https://github.com/libexpat/libexpat'));
	const patched = [...deps.values()].find(d => d.name === 'hiredis' && d.version === '1.0.0');
	assert.equal(patched.packageMetadata.cpp.repository, 'https://github.com/redis/hiredis');
	assert.ok(patched.packageMetadata.cpp.modifications.patches.length);
	assert.ok(warnings.some(w => w.reason === 'conancenter-patched-source-applicability-unknown'));
	assert.ok(warnings.some(w => w.reason === 'conancenter-user-channel-provenance-unverified'));
	assert.ok(warnings.some(w => w.reason === 'conancenter-version-entry-missing'));
	assert.ok(warnings.some(w => w.reason === 'conancenter-upstream-version-alias-unverified'));
	// The four components with a repository OSV knows are checked by OSV; the four without an identity a
	// source knows (no recipe entry, patched, user/channel) are not checkable: never a clean verdict, never a
	// partial report.
	const v = verify(deps, coverage);
	assert.equal(v.state, 'complete', JSON.stringify(v.unverified));
	assert.deepEqual(v.coordinates, { total: 4, verified: 4, unverified: 0, notCheckable: 4 });
	assert.deepEqual(v.units.filter(u => u.state === 'verified').map(u => `${u.id}:${u.by}`).sort(), ['brotli@1.2.1:osv', 'expat@2.11.0:osv', 'expat@2.4.8:osv', 'hiredis@1.3.1:osv']);
	assert.deepEqual(v.units.filter(u => u.state === 'not-checkable').map(u => `${u.id}:${u.reason}`).sort(),
		['expat@2.4.8:no-identity', 'hiredis@1.0.0:no-identity', 'protobuf@7.36.2:no-identity', 'zlib@1.2.11:no-identity']);
	assert.equal(publication(warnings, { inventoryCount: 8 }).incomplete, false);
	const replay = await codec.collect(path.join(fixtures, 'text'));
	const trap = () => { throw Error('unexpected offline request'); };
	await codec.checkRegistry(replay.deps, { ...opts, offline: true, fetcher: trap });
	const replayMatches = await queryOsvForDeps(replay.deps, { ...opts, offline: true, fetcher: trap });
	assert.deepEqual(replayMatches.map(m => m.cve.id).sort(), selected);
	assert.equal(calls.length, 11);
});

test('Conan 2 lock replay retains recipe revisions, unknown relations and real current findings', async () => {
	const { deps } = await codec.collect(path.join(fixtures, 'lock')), calls = [];
	const opts = { cacheDir: path.join(root, 'lock'), fetcher: recordedFetcher(calls, true) };
	await codec.checkRegistry(deps, opts);
	const matches = await queryOsvForDeps(deps, opts);
	assert.equal(matches.filter(m => m.dep.version === '2.4.8').length, 47);
	assert.equal(matches.filter(m => m.dep.version === '2.11.0').length, 5);
	assert.equal(matches.filter(m => selected.includes(m.cve.id)).length, 2);
	assert.ok(matches.every(m => m.dep.packageMetadata.cpp.commit === null));
	assert.ok(matches.every(m => m.dep.packageMetadata.cpp.conancenter.recipeRevisionVerified === false));
	assert.ok(matches.every(m => m.dep.versionRelations[m.dep.version][0] === 'unknown'));
	assert.equal([...deps.values()][0].packageMetadata.cpp.package.recipeRevision, 'a'.repeat(40));
	assert.equal([...deps.values()].find(d => d.name === 'brotli').scope, 'build');
});

test('foreign remotes, user/channel and non-exact requirements never request ConanCenter', async () => {
	const declarations = [reference('expat/2.4.8@someone/stable'), reference('expat/2.4.8@/'), reference('expat/[>=2]'),
		...parseLock(JSON.stringify({ version: '0.5', requires: [{ ref: 'expat/2.4.8', remote: 'private' }] })),
		...parseLock(JSON.stringify({ version: '0.4', graph_lock: { nodes: { '0': { requires: ['1'] }, '1': { ref: 'expat/2.4.8', remote: { name: 'conancenter', url: 'https://private.example' } } } } }))];
	const deps = new Map(declarations.map((d, i) => [String(i), makeSourceDependency({ ...d, manifestPath: '/project/' + i })]));
	const warnings = [];
	await codec.checkRegistry(deps, { onWarning: w => warnings.push(w), fetcher: () => assert.fail('foreign recipe requested') });
	assert.equal(warnings.length, 5);
	assert.equal([...deps.values()].filter(repositoryQuery).length, 0);
	assert.ok(warnings.every(w => !/Retry online/.test(w.message)));
	const known = makeSourceDependency({ ...reference('expat/2.4.8', { remote: 'conancenter' }), manifestPath: '/project/known' });
	await codec.checkRegistry(new Map([['known', known]]), { cacheDir: path.join(root, 'remote'), fetcher: recordedFetcher([]) });
	assert.equal(repositoryQuery(known).tag, 'R_2_4_8');
});

test('offline without cache and provider outage never become clean; nothing checked is said so', async () => {
	for (const offline of [true, false]) {
		const { deps, warnings } = await codec.collect(path.join(fixtures, 'text'));
		const opts = { offline, cacheDir: path.join(root, 'missing-' + offline), onWarning: w => warnings.push(w),
			fetcher: async () => { assert.equal(offline, false); return new Response('', { status: 503 }); } };
		await codec.checkRegistry(deps, opts);
		assert.equal([...deps.values()].filter(repositoryQuery).length, 0);
		assert.deepEqual(await queryOsvForDeps(deps, opts), []);
		// Without the recipe evidence no component gets an identity a source knows, and none is checked: every
		// unit is "not checked" (not in the saved data offline, the source did not answer online) save the
		// user/channel package, which is not checkable; nothing was checked, so the scan exits 2.
		const v = verify(deps, createDiscoveryCoverage(), { offline });
		assert.equal(v.state, 'partial');
		assert.equal(v.nothingChecked, true);
		assert.deepEqual(v.coordinates, { total: 7, verified: 0, unverified: 7, notCheckable: 1 });
		assert.deepEqual(v.unverified.map(g => [g.unit, g.cause, g.count]), [['package', offline ? 'not-saved' : 'source-unreachable', 7]]);
		assert.ok(warnings.some(w => w.reason === (offline ? 'conancenter-cached-evidence-unavailable' : 'conancenter-provider-unavailable')));
	}
});

test('foreign-product advisories and failed recipe refreshes cannot produce Conan findings', async () => {
	const cacheDir = path.join(root, 'negative-controls');
	const dep = makeSourceDependency({ ...reference('expat/2.4.8'), manifestPath: '/project/conanfile.txt' });
	const deps = new Map([[dep.coordKey, dep]]), warnings = [];
	const opts = { cacheDir, onWarning: w => warnings.push(w), fetcher: recordedFetcher([]) };
	await codec.checkRegistry(deps, opts);
	const unrelated = require('./fixtures/conancenter/advisories/CVE-2022-41409.json');
	assert.deepEqual(await queryOsvForDeps(deps, { ...opts, fetcher: async url =>
		Response.json(url.endsWith('/query') ? { vulns: [{ id: unrelated.id }] } : unrelated) }), []);
	assert.ok(warnings.some(w => /no affected range/.test(w.message)));
	assert.equal(dep.packageMetadata.cpp.assessment.consultationComplete, false);
	await codec.checkRegistry(deps, { ...opts, forceUpdate: true, fetcher: async () => new Response('', { status: 503 }) });
	assert.equal(dep.packageMetadata.cpp.assessment.reason, 'conancenter-evidence-stale');
	assert.equal(repositoryQuery(dep), null);
	assert.deepEqual(await queryOsvForDeps(deps, { ...opts, fetcher: () => assert.fail('stale identity was queried') }), []);
});
