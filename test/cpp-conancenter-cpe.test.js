'use strict';
const { test, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
const codec = require('../lib/codecs/cpp.codec');
const { catalog, conanProduct } = require('../lib/providers/conancenter/products');
const { makeSourceDependency, repositoryQuery } = require('../lib/codecs/cpp/identity');
const { reference } = require('../lib/codecs/cpp/conan-reference');
const { queryOsvForDeps } = require('../lib/providers/osv/query');
const { mergeBySource } = require('../lib/findings/merge');
const { createDiscoveryCoverage, publication, isBlocking, warningKind } = require('../lib/scan/reliability');
const { buildVerification } = require('../lib/freshness/verification');
// The verification of these components (lib/freshness/verification.js), from the units the coverage records.
const verify = (deps, coverage = createDiscoveryCoverage(), opts = {}) => { coverage.assessAll(deps); return buildVerification({ units: coverage.verificationUnits(), ...opts }); };
// A gap stated in the report: a failure, or a limit of the declaration or of the sources (lib/scan/reliability.js).
const stated = w => w.severity !== 'info' && ['failure', 'limit'].includes(warningKind(w));
const limit = w => stated(w) && warningKind(w) === 'limit';
const { configureResourceRoute } = require('../lib/providers');

const root = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-conancenter-cpe-'));
const fixtures = path.join(__dirname, 'fixtures/conancenter-cpe');
const recipes = path.join(__dirname, 'fixtures/conancenter/recipes');
const ledger = require('./fixtures/conancenter-cpe/ledger.json');
const scanner = codec.nativeScanners.find(s => s.kind === 'product');
after(() => { require('../lib/cache/db').closeCacheDbs(); fs.rmSync(root, { recursive: true, force: true }); });

const answer = pair => JSON.parse(fs.readFileSync(path.join(fixtures, ledger.answers[pair].file), 'utf8'));
const nvdUrl = pair => 'https://services.nvd.nist.gov/rest/json/cves/2.0?' + new URLSearchParams({ virtualMatchString: 'cpe:2.3:a:' + pair, resultsPerPage: '2000', startIndex: '0' });
const pairOf = url => new URL(url).searchParams.get('virtualMatchString').slice('cpe:2.3:a:'.length);

// ConanCenter recipes, OSV repository answers (the recorded fixtures of the repository
// lane) and NVD product answers. Anything else fails the test.
function recordedFetcher(calls, { nvdStatus = 200 } = {}) {
	const selected = ['CVE-2022-40674', 'CVE-2022-43680'];
	return async (url, init) => {
		calls.push(url);
		if (url.startsWith('https://raw.githubusercontent.com/conan-io/conan-center-index/')) {
			const file = path.join(recipes, url.split('/').at(-3) + '.yml');
			return ['zlib', 'expat', 'hiredis'].includes(url.split('/').at(-3)) ? new Response(fs.readFileSync(file)) : new Response('', { status: 404 });
		}
		if (url.startsWith('https://services.nvd.nist.gov/')) {
			if (nvdStatus !== 200) return new Response('', { status: nvdStatus });
			assert.ok(ledger.answers[pairOf(url)], 'unexpected NVD product ' + url);
			assert.equal(url, nvdUrl(pairOf(url)));
			return Response.json(answer(pairOf(url)));
		}
		if (url === 'https://api.osv.dev/v1/query') {
			const q = JSON.parse(init.body);
			assert.deepEqual([q.package.name, q.version], ['https://github.com/libexpat/libexpat', 'R_2_4_8']);
			return Response.json({ vulns: selected.map(id => ({ id })) });
		}
		assert.ok(url.startsWith('https://api.osv.dev/v1/vulns/') && selected.includes(url.split('/').at(-1)), 'unexpected request ' + url);
		return Response.json(require('./fixtures/conancenter/advisories/' + url.split('/').at(-1) + '.json'));
	};
}
const component = (deps, name, version) => [...deps.values()].find(d => d.name === name && d.version === version && !d.packageMetadata.cpp.package.user);
const product = dep => dep.packageMetadata.cpp.productAssessment;

test('table components are assessed by product and version; both lanes add up in one finding', async () => {
	const { deps, warnings } = await codec.collect(path.join(fixtures, 'project'));
	const calls = [], coverage = createDiscoveryCoverage(), consulted = [];
	// The NVD lane alone: the CVE record lane is the subject of the tests below.
	const opts = { cacheDir: path.join(root, 'project'), fetcher: recordedFetcher(calls), onWarning: w => warnings.push(w), disableCveProject: true,
		onConsulted: (dep, source) => { consulted.push(`${dep.name}@${dep.version}:${source}`); coverage.consulted(dep, source); } };
	assert.equal(deps.size, 8);
	// Collection already reported the declarations it could refuse on its own.
	warnings.length = 0;
	await codec.checkRegistry(deps, opts);
	// What a declaration does not establish is a limit: stated, never clean, never a failure.
	assert.ok(warnings.filter(stated).every(limit));
	const repositoryGaps = warnings.filter(stated).map(w => `${w.component}:${w.reason}`).sort();
	assert.deepEqual(repositoryGaps, ['expat:conancenter-user-channel-provenance-unverified', 'gtest:conancenter-recipe-missing',
		'hiredis:conancenter-patched-source-applicability-unknown', 'libjpeg:conancenter-recipe-missing', 'openssl:conancenter-recipe-missing',
		'zlib:conancenter-version-entry-missing', 'zlib:conancenter-version-entry-missing']);
	const before = calls.length;
	const { matches, coverage: checks } = await scanner.scan(deps, opts);
	// One request per product CPE, none for a component without entry or without a comparable version.
	assert.deepEqual(calls.slice(before).map(pairOf).sort(), ['libexpat_project:libexpat', 'openssl:openssl', 'redis:hiredis', 'zlib:zlib']);
	const ids = (name, version) => matches.filter(m => m.dep === component(deps, name, version)).map(m => m.cve.id).sort();
	assert.deepEqual(ids('openssl', '1.1.1t'), ['CVE-2026-77696']);
	assert.deepEqual(ids('zlib', '1.2.11'), ['CVE-2023-45853']);
	assert.deepEqual(ids('expat', '2.4.8'), ['CVE-2022-40674', 'CVE-2022-43680']);
	assert.deepEqual(ids('hiredis', '1.0.0'), ['CVE-2021-32765']);
	assert.equal(matches.length, 5);
	assert.ok(matches.every(m => m.source === 'nvd' && m.confidence === 'probable' && m.cve.fixVersion === null));
	const openssl = component(deps, 'openssl', '1.1.1t');
	assert.deepEqual({ ...product(openssl), fetchedAt: 0 }, { catalog: 'conancenter', cpe: 'openssl:openssl', versionScheme: 'letter-suffix',
		evidence: conanProduct('openssl').evidence, status: 'assessed', reason: 'conancenter-product-configurations-undetermined',
		findings: 1, undetermined: ['CVE-2015-3216'], fetchedAt: 0, stale: false, patches: null,
		records: { status: 'not-consulted', reason: 'conancenter-product-records-excluded' } });
	// An undetermined configuration is a named gap, never a clean result.
	const undetermined = warnings.find(w => w.reason === 'conancenter-product-configurations-undetermined');
	assert.ok(limit(undetermined) && /CVE-2015-3216/.test(undetermined.message) && undetermined.component === 'openssl');
	assert.deepEqual(checks.find(c => c.product === 'openssl'), { collector: 'nvd-conancenter-product', source: 'nvd', product: 'openssl', version: '1.1.1t',
		cpe: 'openssl:openssl', scope: 'upstream-cpe-version', count: 1, execution: 'completed', result: 'affected', fetchedAt: product(openssl).fetchedAt,
		unknown: 1, undecidableIds: ['CVE-2015-3216'], affectsAssessment: true, reason: 'Some CPE configuration conditions could not be established.' });
	// The repository-lane reasons of assessed components are no longer gaps; the others remain.
	assert.deepEqual(warnings.filter(stated).map(w => `${w.component}:${w.reason}`).sort(), ['expat:conancenter-user-channel-provenance-unverified',
		'gtest:conancenter-recipe-missing', 'libjpeg:conancenter-recipe-missing', 'openssl:conancenter-product-configurations-undetermined',
		'zlib:conancenter-version-entry-missing']);
	const superseded = warnings.filter(w => w.supersededBy === 'nvd-conancenter-product');
	assert.deepEqual(superseded.map(w => `${w.component}:${w.reason}:${w.severity}`).sort(), ['hiredis:conancenter-patched-source-applicability-unknown:info',
		'openssl:conancenter-recipe-missing:info', 'zlib:conancenter-version-entry-missing:info']);
	assert.ok(superseded.every(w => !/not matchable/.test(w.message) && /assessed by product name and version against NVD/.test(w.message)));
	// A version that is not an upstream release, or not comparable, is not assessed and says so.
	const snapshot = component(deps, 'zlib', 'cci.20200101'), jpeg = component(deps, 'libjpeg', '9f');
	assert.deepEqual([product(snapshot).status, product(snapshot).reason], ['not-assessed', 'conancenter-product-version-not-upstream']);
	assert.deepEqual([product(jpeg).status, product(jpeg).reason], ['not-assessed', 'conancenter-product-version-not-comparable']);
	for (const reason of ['conancenter-product-version-not-upstream', 'conancenter-product-version-not-comparable'])
		assert.equal(warnings.filter(w => w.reason === reason && w.severity === 'info').length, 1);
	// No entry, or an unverified provenance: nothing changes for the component.
	assert.equal(product(component(deps, 'gtest', '1.10.0')), undefined);
	const custom = [...deps.values()].find(d => d.packageMetadata.cpp.package.user === 'private');
	assert.deepEqual([product(custom).status, product(custom).reason], ['not-assessed', 'conancenter-user-channel-provenance-unverified']);
	assert.deepEqual(consulted.sort(), ['expat@2.4.8:nvd', 'hiredis@1.0.0:nvd', 'openssl@1.1.1t:nvd', 'zlib@1.2.11:nvd']);

	// A patched recipe is assessed at its version; each finding carries the patch list
	// and one notice per component says that the patches are not interpreted.
	const hiredis = matches.find(m => m.dep.name === 'hiredis').cve.applicabilityEvidence[0];
	assert.equal(hiredis.kind, 'product-version');
	assert.deepEqual(hiredis.evidence.patches, component(deps, 'hiredis', '1.0.0').packageMetadata.cpp.modifications.patches);
	assert.ok(hiredis.evidence.patches.length >= 1);
	assert.match(hiredis.evidence.statement, /applies \d+ patch\(es\) that are not interpreted; they may already fix this vulnerability/);
	assert.equal(warnings.filter(w => w.component === 'hiredis' && /patch\(es\) that are not interpreted/.test(w.message)).length, 1);
	// The recipe file no longer lists the version: its patches are not known, and the finding says so.
	assert.equal(matches.find(m => m.dep.name === 'zlib').cve.applicabilityEvidence[0].evidence.patches, null);
	assert.match(matches.find(m => m.dep.name === 'zlib').cve.applicabilityEvidence[0].evidence.statement, /patches .* are not known/);

	// The repository lane is unchanged; a CVE found by both lanes is one finding with both proofs.
	assert.equal([...deps.values()].filter(repositoryQuery).length, 1);
	const osv = await queryOsvForDeps(deps, opts);
	assert.deepEqual(osv.map(m => m.cve.id).sort(), ['CVE-2022-40674', 'CVE-2022-43680']);
	const merged = mergeBySource(mergeBySource([], matches), osv);
	assert.equal(merged.length, 5);
	const both = merged.filter(m => m.dep.name === 'expat');
	assert.deepEqual(both.map(m => m.source), ['nvd+osv', 'nvd+osv']);
	for (const finding of both) assert.deepEqual(finding.cve.applicabilityEvidence.map(e => e.kind).sort(), ['declared-source', 'product-version']);
	assert.deepEqual(mergeBySource(mergeBySource([], osv), matches).filter(m => m.dep.name === 'expat').map(m => m.cve.applicabilityEvidence.length), [2, 2]);

	// Verification: expat is checked by OSV through its repository; the components OSV knows no identity for
	// (NVD by product is complementary, the CVE list is off here) are not checkable, which never makes the
	// report partial: it is complete, and the warnings hold no failure.
	const v = verify(deps, coverage);
	assert.equal(v.state, 'complete', JSON.stringify(v.unverified));
	assert.deepEqual(v.coordinates, { total: 1, verified: 1, unverified: 0, notCheckable: 7 });
	assert.deepEqual(v.units.filter(u => u.state === 'verified').map(u => [u.id, u.by]), [['expat@2.4.8', 'osv']]);
	assert.deepEqual(v.notCheckable.map(n => [n.reason, n.count]), [['no-identity', 7]]);
	assert.equal(publication(warnings, { inventoryCount: 8 }).incomplete, false);

	// Offline replay from the cache: same findings, no request, dated notice.
	const replay = await codec.collect(path.join(fixtures, 'project'));
	const trap = () => { throw Error('unexpected offline request'); };
	const offline = { ...opts, offline: true, fetcher: trap, onWarning: w => replay.warnings.push(w), onConsulted: undefined };
	await codec.checkRegistry(replay.deps, offline);
	const replayed = await scanner.scan(replay.deps, offline);
	assert.deepEqual(replayed.matches.map(m => `${m.dep.name}:${m.cve.id}`).sort(), matches.map(m => `${m.dep.name}:${m.cve.id}`).sort());
	const dated = replay.warnings.find(w => w.type === 'cache-freshness' && w.source === 'nvd');
	assert.equal(dated.count, 4);
	assert.equal(dated.severity, 'info');
	assert.equal(Date.parse(dated.oldestFetchedAt), Math.min(...[...deps.values()].map(d => product(d)?.fetchedAt).filter(Number.isFinite)));
});

test('offline without a saved consultation, NVD unavailable and NVD excluded never become clean; nothing checked is said so', async () => {
	const cases = [
		{ name: 'offline', opts: { offline: true }, reason: 'conancenter-product-cached-consultation-unavailable', requests: 0 },
		{ name: 'outage', opts: {}, nvdStatus: 503, reason: 'conancenter-product-nvd-unavailable', requests: 4 },
		{ name: 'excluded', opts: { nvd: false }, reason: 'conancenter-product-nvd-excluded', requests: 0 },
		{ name: 'eu', opts: { sourceProfile: 'eu' }, reason: 'conancenter-product-nvd-excluded', requests: 0 },
	];
	for (const item of cases) {
		const { deps, warnings } = await codec.collect(path.join(fixtures, 'project'));
		const calls = [], consulted = [];
		// The recipe evidence is available: only the NVD side is missing.
		await codec.checkRegistry(deps, { cacheDir: path.join(root, item.name), fetcher: recordedFetcher([]), onWarning: w => warnings.push(w) });
		const opts = { cacheDir: path.join(root, item.name), fetcher: recordedFetcher(calls, { nvdStatus: item.nvdStatus }), onWarning: w => warnings.push(w),
			onConsulted: dep => consulted.push(dep.name), sleep: async () => {}, ...item.opts };
		const { matches, coverage: checks } = await scanner.scan(deps, opts);
		assert.deepEqual(matches, [], item.name);
		assert.deepEqual(consulted, [], item.name);
		assert.equal(calls.filter(u => u.includes('nvd.nist.gov')).length, item.requests, item.name);
		for (const [name, version] of [['openssl', '1.1.1t'], ['zlib', '1.2.11'], ['expat', '2.4.8'], ['hiredis', '1.0.0']])
			assert.deepEqual([product(component(deps, name, version)).status, product(component(deps, name, version)).reason], ['not-assessed', item.reason], `${item.name} ${name}`);
		assert.ok(checks.filter(c => c.reason && c.product !== 'libjpeg' && c.version !== 'cci.20200101').every(c => c.count === 0 && c.result !== 'no-match'), item.name);
		// The repository-lane gaps are not superseded and stay stated.
		assert.equal(warnings.filter(w => w.supersededBy).length, 0, item.name);
		for (const name of ['openssl', 'zlib', 'hiredis'])
			assert.ok(warnings.some(w => limit(w) && w.component === name && /^conancenter-(recipe-missing|version-entry-missing|patched-source)/.test(w.reason)), `${item.name} ${name}`);
		const own = warnings.filter(w => w.reason === item.reason);
		if (item.reason === 'conancenter-product-nvd-excluded') {
			assert.equal(own.length, 1, item.name);
			assert.equal(own[0].severity, 'info');
			assert.deepEqual(own[0].components, ['expat', 'hiredis', 'openssl', 'zlib']);
		} else {
			assert.deepEqual(own.map(w => w.component).sort(), ['expat', 'hiredis', 'openssl', 'zlib'], item.name);
			assert.ok(own.every(w => isBlocking(w) && /no clean verdict is established/.test(w.message)), item.name);
		}
		// Nothing is checked: the components whose product check failed (offline without a saved consultation,
		// NVD unavailable) and expat, whose repository consultation is not made here, are "not checked"; the
		// report is written, and the scan exits 2 (nothingChecked). NVD excluded by the user's options leaves the
		// other components not checkable (no identity a source knows), never unchecked.
		const productFailure = !['conancenter-product-nvd-excluded'].includes(item.reason);
		const v = verify(deps, createDiscoveryCoverage(), { offline: !!item.opts.offline });
		assert.equal(v.state, 'partial', item.name);
		assert.equal(v.nothingChecked, true, item.name);
		assert.deepEqual(v.unverified.map(g => [g.unit, g.cause, g.source]), [['package', item.opts.offline ? 'not-saved' : 'source-unreachable', 'cveproject']], item.name);
		assert.deepEqual(v.unverified[0].items.sort(), productFailure ? ['expat@2.4.8', 'hiredis@1.0.0', 'openssl@1.1.1t', 'zlib@1.2.11'] : ['expat@2.4.8'], item.name);
		assert.deepEqual(v.notCheckable.map(n => [n.reason, n.count]), [['no-identity', productFailure ? 4 : 7]], item.name);
	}
});

test('a failed refresh keeps the saved findings but not the assessment', async () => {
	const cacheDir = path.join(root, 'stale');
	const fresh = await codec.collect(path.join(fixtures, 'project'));
	await codec.checkRegistry(fresh.deps, { cacheDir, fetcher: recordedFetcher([]) });
	await scanner.scan(fresh.deps, { cacheDir, fetcher: recordedFetcher([]) });
	const { deps, warnings } = await codec.collect(path.join(fixtures, 'project'));
	const consulted = [], opts = { cacheDir, forceUpdate: true, fetcher: recordedFetcher([], { nvdStatus: 503 }), onWarning: w => warnings.push(w),
		onConsulted: dep => consulted.push(dep.name), sleep: async () => {} };
	await codec.checkRegistry(deps, { ...opts, forceUpdate: false, fetcher: recordedFetcher([]) });
	const { matches } = await scanner.scan(deps, opts);
	assert.equal(matches.length, 5);
	assert.ok(matches.every(m => m.cve.nvdRecordEvidence.stale === true));
	assert.deepEqual(consulted, []);
	const openssl = product(component(deps, 'openssl', '1.1.1t'));
	assert.deepEqual([openssl.status, openssl.reason, openssl.findings, openssl.stale], ['incomplete', 'conancenter-product-consultation-stale', 1, true]);
	assert.equal(warnings.filter(w => w.reason === 'conancenter-product-consultation-stale' && isBlocking(w)).length, 4);
	assert.equal(warnings.filter(w => w.supersededBy).length, 0);
});

test('an older relay that refuses the catalog is named, and nothing bypasses it', async () => {
	const { deps, warnings } = await codec.collect(path.join(fixtures, 'project'));
	const cacheDir = path.join(root, 'relay');
	await codec.checkRegistry(deps, { cacheDir, fetcher: recordedFetcher([]), onWarning: w => warnings.push(w) });
	const asked = [];
	configureResourceRoute({ proxyUrl: 'https://relay.example', hosted: false, store: null, health: null, fetcher: async (url, init) => {
		assert.equal(url, 'https://relay.example/v1/resource');
		const request = JSON.parse(init.body);
		asked.push(request);
		assert.deepEqual(Object.keys(request.params), ['catalog', 'product', 'cpe']);
		// The refusal of a relay whose nvd/image-product schema predates the catalog.
		return Response.json({ error: 'params.catalog: unexpected field' }, { status: 400 });
	} });
	try {
		const { matches } = await scanner.scan(deps, { cacheDir, onWarning: w => warnings.push(w), sleep: () => assert.fail('a relay applies its own limits') });
		assert.deepEqual(matches, []);
		assert.equal(asked.length, 4);
		assert.ok(asked.every(r => r.provider === 'nvd' && r.type === 'image-product' && r.params.catalog === 'conancenter'));
		const refused = warnings.filter(w => w.reason === 'conancenter-product-relay-operation-unsupported');
		assert.deepEqual(refused.map(w => w.component).sort(), ['expat', 'hiredis', 'openssl', 'zlib']);
		assert.ok(refused.every(w => isBlocking(w) && /Update the configured relay/.test(w.message)));
		assert.equal(product(component(deps, 'zlib', '1.2.11')).status, 'not-assessed');
	} finally { configureResourceRoute({ proxyUrl: null, hosted: false, store: null, health: null, fetcher: null }); }
});

test('direct NVD requests follow the public rate limit: five per thirty seconds without a key', async () => {
	const key = process.env.NVD_API_KEY;
	delete process.env.NVD_API_KEY;
	after(() => { if (key !== undefined) process.env.NVD_API_KEY = key; });
	const names = [...catalog.keys()].slice(0, 12);
	const deps = new Map(names.map(name => {
		const dep = makeSourceDependency({ ...reference(`${name}/1.0.0`), manifestPath: '/project/conanfile.txt' });
		return [dep.coordKey, dep];
	}));
	const waits = [], sent = [];
	const result = await scanner.scan(deps, { cacheDir: path.join(root, 'pace'), disableCveProject: true, sleep: async ms => { waits.push(ms); },
		fetcher: async url => { sent.push(url); return Response.json({ resultsPerPage: 0, startIndex: 0, totalResults: 0, format: 'NVD_CVE', version: '2.0', timestamp: '2026-12-14T00:00:00.000', vulnerabilities: [] }); } });
	const requests = names.reduce((n, name) => n + 1 + conanProduct(name).cpeAliases.length, 0);
	assert.equal(sent.length, requests);
	assert.equal(waits.length, requests - 5);
	assert.ok(waits.every(ms => ms > 29000 && ms <= 30000));
	assert.deepEqual(result.matches, []);
	assert.ok(result.coverage.filter(c => c.collector === 'nvd-conancenter-product').every(c => c.execution === 'completed' && c.result === 'no-match'));
});

// The CVE record lane reads a local CVE list built, as a full archive refresh builds it, from unmodified
// records of the CVE Program list (fixtures/conancenter-cpe/records).
async function localList(cacheDir) {
	const corpus = path.join(root, path.basename(cacheDir) + '-records');
	fs.mkdirSync(corpus, { recursive: true });
	for (const name of fs.readdirSync(path.join(fixtures, 'records'))) fs.copyFileSync(path.join(fixtures, 'records', name), path.join(corpus, name));
	await require('../lib/providers/cveproject/download').buildCveIndex(corpus, { cacheDir, fullArchive: true, releaseTag: 'fixture' });
}

test('the CVE record lane adds what the records state, with each lane\'s verdict, and leaves an unreadable record undetermined', async () => {
	const { deps, warnings } = await codec.collect(path.join(fixtures, 'project'));
	const cacheDir = path.join(root, 'records'), consulted = [];
	await localList(cacheDir);
	const opts = { cacheDir, fetcher: recordedFetcher([]), onWarning: w => warnings.push(w), onConsulted: (dep, source) => consulted.push(`${dep.name}@${dep.version}:${source}`) };
	await codec.checkRegistry(deps, opts);
	warnings.length = 0;
	const { matches, coverage } = await scanner.scan(deps, opts);
	const openssl = component(deps, 'openssl', '1.1.1t'), hiredis = component(deps, 'hiredis', '1.0.0');
	// CVE-2026-107493 has no NVD configuration; the OpenSSL CNA states 1.1.1 up to 1.1.1zk affected.
	const added = matches.find(m => m.dep === openssl && m.cve.id === 'CVE-2026-107493');
	assert.equal(added.source, 'CVEProject');
	assert.equal(added.cve.advisorySource, 'https://www.cve.org/CVERecord?id=CVE-2026-107493');
	const [version, lanes] = added.cve.applicabilityEvidence;
	assert.equal(version.kind, 'product-version');
	assert.match(version.evidence.statement, /affected entries of this CVE record/);
	assert.deepEqual(lanes.evidence.lanes.map(l => [l.lane, l.verdict]), [['nvd-configuration', 'not-listed'], ['cve-record', 'affected']]);
	assert.deepEqual(lanes.evidence.lanes[1].containers[0].statements, [{ version: '1.1.1', lessThan: '1.1.1zk', status: 'affected', versionType: 'custom' }]);
	// A CVE both lanes establish stays one NVD finding, the record lane's verdict added to its evidence.
	const both = matches.filter(m => m.dep === openssl && m.cve.id === 'CVE-2026-77696');
	assert.deepEqual(both.map(m => m.source), ['nvd']);
	assert.deepEqual(both[0].cve.applicabilityEvidence.at(-1).evidence.lanes.map(l => l.verdict), ['affected', 'affected']);
	assert.deepEqual(matches.filter(m => m.dep === hiredis).map(m => [m.cve.id, m.source, m.cve.applicabilityEvidence.at(-1).evidence.lanes[1].verdict]),
		[['CVE-2021-32765', 'nvd', 'affected']]);
	// The 2016 OpenSSL records name releases as "openssl-1.1.0a": undetermined, named in a blocking notice.
	const state = product(openssl);
	assert.deepEqual([state.status, state.records.status, state.records.findings, state.records.undetermined], ['assessed', 'assessed', 1, ['CVE-2016-7053']]);
	const notice = warnings.find(w => w.reason === 'conancenter-product-records-undetermined');
	assert.ok(limit(notice) && notice.component === 'openssl' && /CVE-2016-7053/.test(notice.message));
	const check = coverage.find(c => c.collector === 'cve-record-conancenter-product' && c.product === 'openssl');
	assert.deepEqual([check.execution, check.result, check.concerned, check.count, check.unknown], ['completed', 'affected', 3, 2, 1]);
	assert.ok(consulted.includes('openssl@1.1.1t:cveproject') && consulted.includes('hiredis@1.0.0:cveproject'));
	// The release letters are ordered as OpenSSL writes them, and a bare release names that release.
	const records = require('../lib/advisories/product-records'), index = require('../lib/providers/cveproject/download').loadCveIndex(cacheDir);
	const verdict = v => records.assessProductRecords(index, conanProduct('openssl'), v).find(r => r.id === 'CVE-2026-107493').verdict;
	assert.deepEqual(['1.1.1', '1.1.1t', '1.1.1zj', '1.1.1zk', '1.0.2zs', '1.0.2zt', '3.0.23', '3.0.24'].map(verdict), [true, true, true, false, true, false, true, false]);
});

test('without a usable local CVE list, or with CVEProject excluded, the record lane says so and never gives a clean result', async () => {
	const { deps } = await codec.collect(path.join(fixtures, 'project'));
	const warnings = [], cacheDir = path.join(root, 'no-list');
	await codec.checkRegistry(deps, { cacheDir, fetcher: recordedFetcher([]) });
	let refreshed = 0;
	await scanner.scan(deps, { cacheDir, fetcher: recordedFetcher([]), onWarning: w => warnings.push(w), refreshCveList: async () => { refreshed++; throw Error('offline mirror'); } });
	assert.equal(refreshed, 1);
	const gap = warnings.filter(w => w.reason === 'conancenter-product-records-unavailable');
	assert.equal(gap.length, 1);
	assert.ok(isBlocking(gap[0]) && /refresh failed: offline mirror/.test(gap[0].message));
	assert.deepEqual(gap[0].components, ['expat', 'hiredis', 'openssl', 'zlib']);
	assert.deepEqual([product(component(deps, 'hiredis', '1.0.0')).status, product(component(deps, 'hiredis', '1.0.0')).records.status], ['incomplete', 'not-assessed']);
	// The eu profile excludes CVEProject data: an informational notice; the NVD lane's verdict stands alone.
	const excluded = [];
	await scanner.scan(deps, { cacheDir, fetcher: recordedFetcher([]), onWarning: w => excluded.push(w), disableCveProject: true,
		refreshCveList: () => assert.fail('an excluded source is not refreshed') });
	const info = excluded.find(w => w.reason === 'conancenter-product-records-excluded');
	assert.ok(info.severity === 'info' && !excluded.some(w => w.reason === 'conancenter-product-records-unavailable'));
	assert.equal(product(component(deps, 'hiredis', '1.0.0')).status, 'assessed');
});

test('declared CVE record pairs are exact, never a placeholder, and indexed by the CVE list', () => {
	const records = require('../lib/advisories/product-records'), keys = new Set(records.catalogueIdentityKeys());
	for (const entry of catalog.values()) {
		for (const pair of entry.cveProduct || []) assert.ok(!['n/a', 'unknown', 'unspecified', '[unknown]'].includes(pair.vendor.toLowerCase()), entry.name);
		for (const key of records.productIdentityKeys(entry)) assert.ok(keys.has(key), key);
	}
	assert.ok(keys.has('cve-record:pair:["openssl","openssl"]') && keys.has('cve-record:cpe:a:openssl:openssl'));
	assert.equal(require('../lib/providers/cveproject/download').MAVEN_INDEX_VERSION, 8);
});
