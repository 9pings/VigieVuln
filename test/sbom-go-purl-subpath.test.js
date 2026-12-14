'use strict';
// A Go component of a publisher SBOM whose package URL carries a subpath
// (pkg:golang/go.opentelemetry.io/otel/exporters@v1.37.0#otlp/otlptrace): its Go module is the
// PURL name joined with the subpath, or a prefix of that. The fixtures are reduced from the
// CycloneDX SBOM published with Caddy 2.10.2 and from the public OSV record GHSA-8wmf-6v46-5gfg.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { readSbom } = require('../lib/artifacts/sbom');

const FIXTURES = path.join(__dirname, 'fixtures', 'sbom-go-purl-subpath');
const SBOM = path.join(FIXTURES, 'caddy-reduced.cdx.json');
const RECORD = JSON.parse(fs.readFileSync(path.join(FIXTURES, 'GHSA-8wmf-6v46-5gfg.osv.json'), 'utf8'));
const OTEL = 'go.opentelemetry.io/otel/';
const SUBPATH_PURLS = [
	'pkg:golang/go.opentelemetry.io/otel/exporters@v1.37.0#otlp/otlptrace',
	'pkg:golang/go.opentelemetry.io/otel/exporters@v1.37.0#otlp/otlptrace/otlptracegrpc',
];

// The dependency record readSbom builds today for one component of "bom.json".
function sbomDep(index, type, ecosystem, namespace, name, version, purl) {
	const full = ecosystem === 'maven' ? name : namespace ? `${namespace}/${name}` : name;
	return {
		ecosystem, ecosystemType: ecosystem, namespace: ecosystem === 'maven' ? namespace : '', name: full, version,
		versions: [version], versionPaths: { [version]: ['bom.json'] },
		coordKey: `sbom:bom.json:${index}:${type}:${namespace}/${name}@${version}`,
		provenance: 'sbom', hashes: null, declaredName: null, scope: 'transitive', isDev: false, manifestPaths: ['bom.json'],
		groupId: ecosystem === 'maven' ? namespace : '', artifactId: full, pomPaths: ['bom.json'],
		sbomEvidence: { source: 'bom.json', purl, qualifiers: {}, verification: 'unverified' },
	};
}

// An advisory store holding the reduced record and a complete consultation of every module path
// a lookup may ask for: the three PURL names and each candidate path of the two subpaths.
function seedAdvisories(cacheDir) {
	const store = require('../lib/advisories/store').openAdvisoryStore({ cacheDir }), now = Date.now();
	const names = ['sdk', 'exporters', 'exporters/otlp', 'exporters/otlp/otlptrace', 'exporters/otlp/otlptrace/otlptracegrpc'].map(n => OTEL + n);
	try {
		store.commit({
			records: [{ source: 'osv', document: RECORD, fetchedAt: now }],
			queries: names.map(name => ({ source: 'osv', ecosystem: 'Go', name, version: 'v1.37.0',
				ids: RECORD.affected.some(a => a.package.name === name) ? [RECORD.id] : [], fetchedAt: now, complete: true })),
		});
	} finally { store.close(); }
}

async function assessFixture(t) {
	const cacheDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-sbom-go-subpath-'));
	t.after(() => { require('../lib/cache/db').closeCacheDbs(); fs.rmSync(cacheDir, { recursive: true, force: true }); });
	seedAdvisories(cacheDir);
	const { sbomTarget, assessInventories } = require('../lib/artifacts/scan');
	const target = sbomTarget(SBOM);
	const result = await assessInventories([target], { cacheDir, offline: true, enrich: [], fetcher: () => { throw Error('network forbidden'); } });
	return { target, result };
}

test('a Go PURL without subpath and a non-Go PURL with a subpath give the same dependency as before', () => {
	const read = readSbom({ bomFormat: 'CycloneDX', components: [
		{ purl: 'pkg:golang/example.org/mod@v1.2.3' },
		{ purl: 'pkg:npm/%40scope/name@1.2.3#lib/index.js' },
		{ purl: 'pkg:maven/org.example/lib@1.0.0#META-INF' },
	] }, { source: 'bom.json' });
	assert.deepEqual(JSON.parse(JSON.stringify([...read.deps.values()])), [
		sbomDep(0, 'golang', 'go', 'example.org', 'mod', 'v1.2.3', 'pkg:golang/example.org/mod@v1.2.3'),
		sbomDep(1, 'npm', 'npm', '@scope', 'name', '1.2.3', 'pkg:npm/%40scope/name@1.2.3#lib/index.js'),
		sbomDep(2, 'maven', 'maven', 'org.example', 'lib', '1.0.0', 'pkg:maven/org.example/lib@1.0.0#META-INF'),
	]);
	assert.deepEqual(read.warnings.map(w => w.reason), ['sbom-unattached', 'sbom-unverified']);
});

test('a Go component with a PURL subpath stays one component under the name and PURL of the SBOM', () => {
	const deps = [...readSbom(SBOM).deps.values()];
	assert.deepEqual(deps.map(d => [d.ecosystem, d.name, d.version, d.sbomEvidence.purl]), [
		['go', OTEL + 'exporters', 'v1.37.0', SUBPATH_PURLS[0]],
		['go', OTEL + 'exporters', 'v1.37.0', SUBPATH_PURLS[1]],
		['go', OTEL + 'sdk', 'v1.37.0', 'pkg:golang/go.opentelemetry.io/otel/sdk@v1.37.0'],
	]);
});

test('an advisory naming the PURL name itself is matched, with or without subpath components around it', async t => {
	const { result } = await assessFixture(t);
	const sdk = result.cveMatches.filter(m => m.dep.sbomEvidence.purl === 'pkg:golang/go.opentelemetry.io/otel/sdk@v1.37.0');
	assert.deepEqual(sdk.map(m => [m.cve.id, m.cve.sourceAdvisoryId, m.cve.fixVersion, m.source]), [['CVE-2026-81870', RECORD.id, '1.45.0', 'osv']]);
	assert.equal(result.artifacts[0].componentCount, 3);
});

// The record does not name "go.opentelemetry.io/otel/exporters": the modules it names are that name joined with
// the subpath. The lookup asks the candidate module paths and the finding states the one that matched.
test('an advisory naming the module path behind a Go PURL subpath is reported on the component', async t => {
	const { target, result } = await assessFixture(t);
	assert.equal(target.deps.length, 3);
	for (const purl of SUBPATH_PURLS) {
		const found = result.cveMatches.filter(m => m.dep.sbomEvidence.purl === purl);
		assert.deepEqual(found.map(m => [m.cve.id, m.dep.name, m.dep.version]), [['CVE-2026-81870', OTEL + 'exporters', 'v1.37.0']], purl);
		assert.deepEqual(found[0].cve.applicabilityEvidence.filter(e => e.kind === 'go-module-path').map(e => e.evidence),
			[{ modulePath: OTEL + 'exporters/' + purl.split('#')[1], purl }]);
	}
	assert.equal(result.cveMatches.length, 3);
});

test('candidate module paths: longest first, Go only, a subpath that cannot be a module path gives none', () => {
	const { candidates, foldModulePaths } = require('../lib/artifacts/go-module-paths');
	const dep = (purl, ecosystem = 'go') => ({ ecosystem, name: 'example.org/a/b', coordKey: 'k', sbomEvidence: { purl } });
	assert.deepEqual(candidates(dep('pkg:golang/example.org/a/b@v1.0.0#c/d')), ['example.org/a/b/c/d', 'example.org/a/b/c']);
	for (const d of [dep('pkg:golang/example.org/a/b@v1.0.0'), dep('pkg:npm/a@1.0.0#lib/x', 'npm'), dep('pkg:golang/example.org/a/b@v1.0.0#../x'),
		dep('pkg:golang/example.org/a/b@v1.0.0#%zz'), dep('pkg:golang/example.org/a/b@v1.0.0#' + 'x/'.repeat(17)), { ecosystem: 'go', name: 'x' }])
		assert.deepEqual(candidates(d), []);
	// An advisory that names both a parent and a nested module is attributed once, under the nested path;
	// one that names the component itself is not doubled by its aliases.
	const own = dep('pkg:golang/example.org/a/b@v1.0.0#c/d'), deps = new Map([['k', own]]);
	const alias = name => ({ dep: { ...own, name, goModulePathOf: 'k' }, cve: { id: 'CVE-1', sourceAdvisoryId: 'GO-1' } });
	const folded = foldModulePaths([alias('example.org/a/b/c'), alias('example.org/a/b/c/d')], deps);
	assert.equal(folded.length, 1); assert.equal(folded[0].dep, own);
	assert.equal(folded[0].cve.applicabilityEvidence[0].evidence.modulePath, 'example.org/a/b/c/d');
	const direct = { dep: own, cve: { id: 'CVE-1', sourceAdvisoryId: 'GO-1' } };
	assert.deepEqual(foldModulePaths([direct, alias('example.org/a/b/c')], deps), [direct]);
});
