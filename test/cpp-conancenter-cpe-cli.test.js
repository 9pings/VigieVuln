'use strict';
const { test, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs'), path = require('node:path'), os = require('node:os');
const { spawnSync } = require('node:child_process');
const root = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-conancenter-cpe-cli-'));
require('../lib/cache/directory').setActiveCacheDir(root);
after(() => { require('../lib/cache/db').closeCacheDbs(); fs.rmSync(root, { recursive: true, force: true }); });

const fixtures = path.join(__dirname, 'fixtures/conancenter-cpe');
const ledger = require('./fixtures/conancenter-cpe/ledger.json');
const DISABLED = 'eol,nvd-mirror,epss,kev,euvd,gcve,certfr,retire,packagist-audit,ruby-advisories,binaries,certs,hidden-text,jars,transitive,osv-db';

function scan(home, extra = []) {
	fs.mkdirSync(home, { recursive: true });
	const trap = path.join(home, 'offline.cjs'), output = path.join(home, 'report');
	fs.writeFileSync(trap, `require("node:os").homedir = () => ${JSON.stringify(home)};\nglobalThis.fetch = () => { throw Error("unexpected Conan product request"); };\n`);
	const run = spawnSync(process.execPath, ['--require', trap, path.join(__dirname, '../vigievuln.js'), 'scan', path.join(fixtures, 'project'),
		'--ecosystem', 'cpp', '--offline', '-d', DISABLED, ...extra, '-r', 'json', '-o', output], { encoding: 'utf8', env: { ...process.env, FORCE_COLOR: '0' }, timeout: 60000 });
	assert.ifError(run.error);
	const log = run.stdout + run.stderr;
	assert.ok(!log.includes('unexpected Conan product request'), log);
	const file = path.join(output, 'findings.json');
	return { run, log, report: fs.existsSync(file) ? JSON.parse(fs.readFileSync(file)) : null };
}

test('the scan reports ConanCenter packages assessed by NVD product, merged with the repository lane', async () => {
	const codec = require('../lib/codecs/cpp.codec');
	const home = path.join(root, 'warm'), cacheDir = path.join(home, '.vigie-vuln');
	const selected = ['CVE-2022-40674', 'CVE-2022-43680'];
	const fetcher = async (url, init) => {
		if (url.startsWith('https://raw.githubusercontent.com/conan-io/conan-center-index/')) {
			const name = url.split('/').at(-3);
			return ['zlib', 'expat', 'hiredis'].includes(name) ? new Response(fs.readFileSync(path.join(__dirname, 'fixtures/conancenter/recipes', name + '.yml'))) : new Response('', { status: 404 });
		}
		if (url.startsWith('https://services.nvd.nist.gov/'))
			return Response.json(JSON.parse(fs.readFileSync(path.join(fixtures, ledger.answers[new URL(url).searchParams.get('virtualMatchString').slice(10)].file), 'utf8')));
		if (url.endsWith('/query')) return Response.json({ vulns: selected.map(id => ({ id })) });
		return Response.json(require('./fixtures/conancenter/advisories/' + url.split('/').at(-1) + '.json'));
	};
	const { deps } = await codec.collect(path.join(fixtures, 'project'));
	await codec.checkRegistry(deps, { cacheDir, fetcher });
	await codec.nativeScanners.find(s => s.kind === 'product').scan(deps, { cacheDir, fetcher });
	await require('../lib/providers/osv/query').queryOsvForDeps(deps, { cacheDir, fetcher });
	// A local CVE list, as a full archive refresh builds it, from unmodified records of the CVE Program list.
	const corpus = path.join(root, 'records');
	fs.mkdirSync(corpus, { recursive: true });
	for (const name of fs.readdirSync(path.join(fixtures, 'records'))) fs.copyFileSync(path.join(fixtures, 'records', name), path.join(corpus, name));
	await require('../lib/providers/cveproject/download').buildCveIndex(corpus, { cacheDir, fullArchive: true, releaseTag: 'fixture' });
	require('../lib/cache/db').closeCacheDbs();

	const { run, log, report } = scan(home);
	assert.equal(run.status, 0, log);
	assert.match(log, /NVD products \(ConanCenter\)/);
	assert.equal(report.summary.dependencies, 8);
	// Every recipe the preparation asked was answered (a recipe or ConanCenter's 404, both replayed):
	// what remains open is a limit of the sources, not a failure of the scan.
	assert.equal(report.summary.scanReliable, true, JSON.stringify(report.warnings.filter(w => w.kind === 'failure').map(w => w.message)));
	const found = report.cve.map(f => `${f.dep.coord}@${f.dep.version}:${f.id}:${f.source}`).sort();
	// CVE-2026-107493 has no NVD configuration: the CVE record lane finds it from the OpenSSL CNA's statement.
	assert.deepEqual(found, ['expat@2.4.8:CVE-2022-40674:nvd+osv', 'expat@2.4.8:CVE-2022-43680:nvd+osv', 'hiredis@1.0.0:CVE-2021-32765:nvd',
		'openssl@1.1.1t:CVE-2026-107493:CVEProject', 'openssl@1.1.1t:CVE-2026-77696:nvd', 'zlib@1.2.11:CVE-2023-45853:nvd']);
	for (const finding of report.cve.filter(f => f.dep.coord === 'expat'))
		assert.deepEqual(finding.applicabilityEvidence.map(e => e.kind).sort(), ['declared-source', 'product-applicability', 'product-version']);
	const hiredis = report.cve.find(f => f.dep.coord === 'hiredis');
	assert.ok(hiredis.applicabilityEvidence[0].evidence.patches.length >= 1);
	assert.equal(hiredis.dep.packageMetadata.cpp.productAssessment.status, 'assessed');
	// Components assessed by product are no longer reported as not matchable, by either lane.
	// Offline, ConanCenter's saved 404 for openssl is replayed as the online scan stated it: no recipe, a
	// package the product lane assesses; it is no longer missing evidence (conancenter-cached-evidence-unavailable).
	const blocking = report.warnings.filter(w => w.severity !== 'info' && w.reason && ['openssl', 'zlib', 'hiredis'].includes(w.component));
	assert.deepEqual(blocking.map(w => `${w.component}:${w.reason}`).sort(), ['openssl:conancenter-product-configurations-undetermined',
		'openssl:conancenter-product-records-undetermined', 'zlib:conancenter-version-entry-missing']);
	assert.ok(!report.warnings.some(w => /not matchable/.test(w.message) && /hiredis/.test(w.message)));
	assert.equal(report.warnings.filter(w => /zlib is not matchable/.test(w.message)).length, 1, 'the repository lane only reports the snapshot version of zlib');
	// Their repository-lane reason is kept as an informational notice saying how they were assessed
	// (openssl's is the replayed 404: ConanCenter has no recipe under that name).
	assert.deepEqual(report.provenance.notices.filter(w => /OSV was not asked by repository .* assessed by product name and version against NVD/.test(w.message)).map(w => w.component).sort(), ['hiredis', 'openssl', 'zlib']);
	// The others keep the reason the online scan gave them: ConanCenter has no recipe under that name.
	for (const name of ['gtest', 'libjpeg']) assert.ok(report.warnings.some(w => w.component === name && w.reason === 'conancenter-recipe-missing' && w.severity !== 'info'));
	// Verification: the components of the table are checked by the CVE records' own affected entries; the
	// four without an identity a source knows are not checkable, which never makes the report partial.
	const v = report.verification;
	assert.equal(v.state, 'complete', JSON.stringify(v.unverified));
	assert.deepEqual(v.coordinates, { total: 4, verified: 4, unverified: 0, notCheckable: 4 });
	assert.deepEqual(v.units.filter(u => u.state === 'verified').map(u => `${u.id}:${u.by}`).sort(),
		['expat@2.4.8:cveproject', 'hiredis@1.0.0:cveproject', 'openssl@1.1.1t:cveproject', 'zlib@1.2.11:cveproject']);
	assert.deepEqual(v.units.filter(u => u.state === 'not-checkable').map(u => `${u.id}:${u.reason}`).sort(),
		['expat@2.4.8:no-identity', 'gtest@1.10.0:no-identity', 'libjpeg@9f:no-identity', 'zlib@cci.20200101:no-identity']);
	assert.match(run.stdout, /✓ Complete as of \d{4}-\d{2}-\d{2} · 4 packages checked/);
	assert.match(run.stdout, /· Not checkable: 4 \(no identity a source knows 4\)/);

	// NVD excluded by configuration: the CVE record lane and the repository lane still assess.
	const excluded = scan(home, ['--no-nvd']);
	assert.equal(excluded.run.status, 0, excluded.log);
	assert.deepEqual(excluded.report.cve.map(f => `${f.dep.coord}:${f.id}:${f.source}`).sort(), ['expat:CVE-2022-40674:osv', 'expat:CVE-2022-43680:osv',
		'hiredis:CVE-2021-32765:CVEProject', 'openssl:CVE-2026-107493:CVEProject', 'openssl:CVE-2026-77696:CVEProject']);
	assert.equal(excluded.report.provenance.notices.filter(w => w.reason === 'conancenter-product-nvd-excluded').length, 1);
	assert.ok(excluded.report.warnings.some(w => w.component === 'hiredis' && w.reason === 'conancenter-patched-source-applicability-unknown' && w.severity !== 'info'));
});

test('a cold offline scan writes its report, says nothing was checked, and exits 2', () => {
	const { run, log, report } = scan(path.join(root, 'cold'));
	assert.equal(run.status, 2, log);
	assert.doesNotMatch(log, /Scan cancelled/);
	assert.match(run.stderr, /Exit code 2: no package could be checked/);
	const v = report.verification;
	assert.equal(v.state, 'partial');
	assert.equal(v.nothingChecked, true);
	assert.deepEqual(v.coordinates, { total: 7, verified: 0, unverified: 7, notCheckable: 1 });
	const packages = v.unverified.filter(g => g.unit === 'package');
	assert.deepEqual(packages.map(g => [g.cause, g.count]), [['not-saved', 7]]);
	// The product lane's own gap stays named: no saved NVD consultation, no clean verdict.
	assert.ok(v.unverified.some(g => g.unit === 'check' && g.items.some(i => /conancenter-product-cached-consultation-unavailable/.test(i))), JSON.stringify(v.unverified));
	assert.ok(report.warnings.some(w => w.reason === 'conancenter-product-cached-consultation-unavailable' && w.kind === 'failure'));
	assert.deepEqual(report.cve, []);
	assert.match(run.stdout, /⚠ Not checked: 7 of 7 packages \(cpp\) — not in the saved data/);
});

test('the bundled relay accepts the ConanCenter catalog of nvd/image-product and nothing wider', () => {
	const { validateResource } = require('../lib/cache/resource/validate');
	const ask = params => validateResource({ provider: 'nvd', type: 'image-product', params });
	assert.deepEqual(ask({ catalog: 'conancenter', product: 'zlib', cpe: 'zlib:zlib' }).params, { catalog: 'conancenter', product: 'zlib', cpe: 'zlib:zlib' });
	for (const [params, refusal] of [
		[{ catalog: 'conancenter', product: 'zlib', cpe: 'zlib:zlib', version: '1.2.11' }, /params\.version: unexpected field/],
		[{ catalog: 'conancenter', product: 'gtest', cpe: 'google:googletest' }, /params\.product: one of /],
		[{ catalog: 'other', product: 'zlib', cpe: 'zlib:zlib' }, /params\.catalog: one of conancenter expected/],
		[{ catalog: 'conancenter', product: 'zlib', cpe: 'zlib:zlib:1.2.11' }, /params\.cpe: invalid value/],
		[{ product: 'zlib', cpe: 'zlib:zlib', version: '1.2.11' }, /params\.product: one of /],
	]) assert.throws(() => ask(params), refusal, JSON.stringify(params));
	// The provider refuses a pair that is not in the table even when the schema passes.
	assert.throws(() => require('../lib/providers/nvd').build('image-product', ask({ catalog: 'conancenter', product: 'zlib', cpe: 'openssl:openssl' }).params), /Unknown ConanCenter product CPE/);
	// The image catalog asks a whole product, without a version, for one of its own products only.
	assert.deepEqual(ask({ catalog: 'image', product: 'php', cpe: 'php:php' }).params, { catalog: 'image', product: 'php', cpe: 'php:php' });
	assert.throws(() => ask({ catalog: 'image', product: 'php', cpe: 'php:php', version: '8.3.1' }), /params\.version: unexpected field/);
	assert.throws(() => ask({ catalog: 'image', product: 'zlib', cpe: 'zlib:zlib' }), /params\.product: one of /);
	// The versioned form of earlier clients keeps its own schema.
	assert.deepEqual(ask({ product: 'php', cpe: 'php:php', version: '8.3.1' }).params, { product: 'php', cpe: 'php:php', version: '8.3.1' });
	assert.throws(() => ask({ product: 'php', cpe: 'php:php' }), /params\.version: required/);
});
