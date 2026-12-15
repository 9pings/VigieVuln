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

// The Go module proxy's answers, as an earlier online scan saved them: the nested modules of opentelemetry-go are
// published at v1.37.0 (proxy.golang.org, 2026-12-15), "exporters" and "exporters/otlp" are directories.
function seedModulePaths(cacheDir, answers) {
	const cache = require('../lib/cache/repository').createCacheRepository(cacheDir);
	for (const [modulePath, version, known] of answers) cache.put('go-module-path', JSON.stringify([modulePath, version]), { known });
}
const OTEL_MODULES = [['exporters/otlp/otlptrace/otlptracegrpc', true], ['exporters/otlp/otlptrace', true], ['exporters/otlp', false], ['exporters', false]]
	.map(([name, known]) => [OTEL + name, 'v1.37.0', known]);

async function assessFixture(t, { answers = OTEL_MODULES } = {}) {
	const cacheDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-sbom-go-subpath-'));
	t.after(() => { require('../lib/cache/db').closeCacheDbs(); fs.rmSync(cacheDir, { recursive: true, force: true }); });
	seedAdvisories(cacheDir);
	seedModulePaths(cacheDir, answers);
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
// the subpath, which the Go module proxy knows at v1.37.0. The finding states the module path and how it was established.
test('an advisory naming the module path behind a Go PURL subpath is reported on the component', async t => {
	const { target, result } = await assessFixture(t);
	assert.equal(target.deps.length, 3);
	for (const purl of SUBPATH_PURLS) {
		const found = result.cveMatches.filter(m => m.dep.sbomEvidence.purl === purl);
		assert.deepEqual(found.map(m => [m.cve.id, m.dep.name, m.dep.version]), [['CVE-2026-81870', OTEL + 'exporters', 'v1.37.0']], purl);
		assert.deepEqual(found[0].cve.applicabilityEvidence.filter(e => e.kind === 'go-module-path').map(e => e.evidence),
			[{ modulePath: OTEL + 'exporters/' + purl.split('#')[1], purl, established: 'go-module-proxy' }]);
	}
	assert.equal(result.cveMatches.length, 3);
	assert.equal(result.warnings.some(w => w.type === 'advisory-evidence'), false);
});

// Offline, without a saved answer of the module proxy, the module of a subpath component is not established: what
// an advisory says of a candidate path is kept as an undecidable comparison, neither a finding nor a clean result.
test('a Go PURL subpath whose module is not established leaves undecidable comparisons, not findings', async t => {
	const { result } = await assessFixture(t, { answers: [] });
	assert.deepEqual(result.cveMatches.map(m => m.dep.sbomEvidence.purl), ['pkg:golang/go.opentelemetry.io/otel/sdk@v1.37.0']);
	const evidence = [...result.warnings, ...(result.notices || [])].filter(w => w.type === 'advisory-evidence');
	assert.equal(evidence.length, 1);
	assert.deepEqual(evidence[0].items.map(i => i.id).sort(), SUBPATH_PURLS.map(purl => `${RECORD.id} · ${purl}@v1.37.0`).sort());
	assert.match(evidence[0].items[0].detail, /Go module of this component is not established: the Go module proxy could not be asked about .*: no saved Go module proxy answer \(offline\)/);
});

test('candidate module paths: longest first, Go only, a subpath that cannot be a module path gives none', () => {
	const { candidates, foldModulePaths } = require('../lib/artifacts/go-module-paths');
	const dep = (purl, ecosystem = 'go') => ({ ecosystem, name: 'example.org/a/b', coordKey: 'k', sbomEvidence: { purl } });
	assert.deepEqual(candidates(dep('pkg:golang/example.org/a/b@v1.0.0#c/d')), ['example.org/a/b/c/d', 'example.org/a/b/c']);
	for (const d of [dep('pkg:golang/example.org/a/b@v1.0.0'), dep('pkg:npm/a@1.0.0#lib/x', 'npm'), dep('pkg:golang/example.org/a/b@v1.0.0#../x'),
		dep('pkg:golang/example.org/a/b@v1.0.0#%zz'), dep('pkg:golang/example.org/a/b@v1.0.0#' + 'x/'.repeat(17)), { ecosystem: 'go', name: 'x' }])
		assert.deepEqual(candidates(d), []);
	// A match under the established module path is the component's finding; under an undetermined one, every
	// candidate's match is one undecidable comparison per advisory.
	const own = { ...dep('pkg:golang/example.org/a/b@v1.0.0#c/d'), version: 'v1.0.0' }, deps = new Map([['k', own]]);
	const alias = name => ({ dep: { ...own, name, goModulePathOf: 'k' }, cve: { id: 'CVE-1', sourceAdvisoryId: 'GO-1' } });
	const established = new Map([['k', { modulePath: 'example.org/a/b/c/d', established: 'go-module-proxy' }]]);
	const folded = foldModulePaths([alias('example.org/a/b/c/d')], deps, established);
	assert.equal(folded.matches.length, 1); assert.equal(folded.matches[0].dep, own); assert.deepEqual(folded.undecidable, []);
	assert.equal(folded.matches[0].cve.applicabilityEvidence[0].evidence.modulePath, 'example.org/a/b/c/d');
	const open = new Map([['k', { modulePath: null, candidates: ['example.org/a/b/c/d', 'example.org/a/b/c', 'example.org/a/b'], reason: 'r' }]]);
	const doubtful = foldModulePaths([alias('example.org/a/b/c'), alias('example.org/a/b')], deps, open);
	assert.deepEqual(doubtful.matches, []);
	assert.deepEqual(doubtful.undecidable.map(u => [u.id, u.package, u.version, u.reason]), [['GO-1', own.sbomEvidence.purl, 'v1.0.0',
		'The advisory names example.org/a/b/c, example.org/a/b; the Go module of this component is not established: r.']]);
});

test('a major version suffix decides the module path; otherwise only the version can rule a path out', () => {
	const { fitsVersion } = require('../lib/artifacts/go-module-paths');
	for (const [modulePath, version, fits] of [
		['github.com/go-jose/go-jose/v3', 'v3.0.4', true], ['github.com/go-jose/go-jose', 'v3.0.4', false],
		['github.com/go-jose/go-jose', 'v1.1.0', true], ['github.com/go-jose/go-jose/v3', 'v1.1.0', false],
		['github.com/docker/docker', 'v28.0.0+incompatible', true], ['github.com/docker/docker/v28', 'v28.0.0+incompatible', false],
		['example.org/m/v1', 'v1.0.0', false], ['example.org/m/v02', 'v2.0.0', false],
		['golang.org/x/crypto/x509roots/fallback', 'v0.0.0-20250305170421-49bf5b80c810', true],
		['example.org/m/v2', 'v2.0.0-20250101000000-abcdefabcdef', true], ['gopkg.in/yaml.v3', 'v3.0.1', true],
	]) assert.equal(fitsVersion(modulePath, version), fits, `${modulePath}@${version}`);
});

// The two patterns behind false findings on the SBOM published with Caddy 2.10.2 (bench caddy-sbom-old), with the
// public records GO-2025-3485 and GO-2024-3321: a major version subpath, and a subpath that is a nested module.
const MODULE_FIXTURES = path.join(__dirname, 'fixtures', 'go-module-path');
async function assessComponents(t, purls, { answers = [], records, lookup } = {}) {
	const cacheDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-go-module-path-'));
	t.after(() => { require('../lib/cache/db').closeCacheDbs(); fs.rmSync(cacheDir, { recursive: true, force: true }); });
	const documents = records.map(id => JSON.parse(fs.readFileSync(path.join(MODULE_FIXTURES, `${id}.osv.json`), 'utf8')));
	const sbom = { bomFormat: 'CycloneDX', specVersion: '1.5', version: 1, components: purls.map(purl => ({ type: 'library', purl })) };
	const { sbomTarget, assessInventories } = require('../lib/artifacts/scan');
	const target = sbomTarget(sbom, { source: 'bom.json' });
	// Every lookup the assessment may make is a complete consultation: the advisories of a name are those its records list.
	const names = new Set(target.deps.flatMap(d => [d.name, ...require('../lib/artifacts/go-module-paths').candidates(d)]));
	const store = require('../lib/advisories/store').openAdvisoryStore({ cacheDir }), now = Date.now();
	try {
		store.commit({ records: documents.map(document => ({ source: 'osv', document, fetchedAt: now })),
			queries: target.deps.flatMap(d => [...names].map(name => ({ source: 'osv', ecosystem: 'Go', name, version: d.version,
				ids: documents.filter(doc => doc.affected.some(a => a.package.name === name) && require('../lib/providers/osv/db').vulnVerdict(d.version,
					{ ...doc, affected: doc.affected.filter(a => a.package.name === name) }, 'Go')).map(doc => doc.id), fetchedAt: now, complete: true }))) });
	} finally { store.close(); }
	seedModulePaths(cacheDir, answers);
	const result = await assessInventories([target], { cacheDir, offline: true, enrich: [], goModuleLookup: lookup,
		fetcher: () => { throw Error('network forbidden'); } });
	return { target, result, cacheDir };
}

test('a major version subpath is assessed under the /vN module only, without asking the module proxy', async t => {
	const lookup = () => { throw Error('the module proxy must not be asked'); };
	const fixed = await assessComponents(t, ['pkg:golang/github.com/go-jose/go-jose@v3.0.4#v3', 'pkg:golang/github.com/go-jose/go-jose@v4.0.5#v4'],
		{ records: ['GO-2025-3485'], lookup });
	assert.deepEqual(fixed.result.cveMatches, []);
	const vulnerable = await assessComponents(t, ['pkg:golang/github.com/go-jose/go-jose@v3.0.3#v3'], { records: ['GO-2025-3485'], lookup });
	assert.deepEqual(vulnerable.result.cveMatches.map(m => [m.cve.sourceAdvisoryId, m.dep.name, m.dep.version, m.cve.fixVersion,
		m.cve.applicabilityEvidence.find(e => e.kind === 'go-module-path').evidence.established]),
	[['GO-2025-3485', 'github.com/go-jose/go-jose', 'v3.0.3', '3.0.4', 'major-version-suffix']]);
});

const CRYPTO = 'golang.org/x/crypto', PSEUDO = 'v0.0.0-20250305170421-49bf5b80c810';
const FALLBACK = `pkg:golang/${CRYPTO}@${PSEUDO}#x509roots/fallback`;
test('a subpath the Go module proxy knows as a nested module is assessed under that module, not under its parent', async t => {
	const cacheDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-go-module-proxy-'));
	t.after(() => { require('../lib/cache/db').closeCacheDbs(); fs.rmSync(cacheDir, { recursive: true, force: true }); });
	const { resolveModulePaths } = require('../lib/artifacts/go-module-paths');
	const deps = new Map([...require('../lib/artifacts/scan').sbomTarget({ bomFormat: 'CycloneDX', components: [{ type: 'library', purl: FALLBACK }] }).deps].map(d => [d.coordKey, d]));
	const asked = [];
	const resolutions = await resolveModulePaths(deps, { cacheDir, offline: false,
		goModuleLookup: async (modulePath, version) => { asked.push(`${modulePath}@${version}`); return modulePath === `${CRYPTO}/x509roots/fallback`; } });
	assert.deepEqual([...resolutions.values()], [{ modulePath: `${CRYPTO}/x509roots/fallback`, established: 'go-module-proxy' }]);
	assert.deepEqual(asked, [`${CRYPTO}/x509roots/fallback@${PSEUDO}`]);
	// The answer is saved and replayed offline, without asking again.
	const replay = await resolveModulePaths(deps, { cacheDir, offline: true, goModuleLookup: () => { throw Error('not asked offline'); } });
	assert.deepEqual([...replay.values()], [...resolutions.values()]);
	// The parent module's advisory (golang.org/x/crypto < 0.31.0) does not reach the nested module.
	const { result } = await assessComponents(t, [FALLBACK], { records: ['GO-2024-3321'], answers: [[`${CRYPTO}/x509roots/fallback`, PSEUDO, true]] });
	assert.deepEqual(result.cveMatches, []);
	assert.equal([...result.warnings, ...(result.notices || [])].some(w => w.type === 'advisory-evidence'), false);
});

test('a subpath that is a package directory leaves the component under its PURL name, as before', async t => {
	const { result } = await assessComponents(t, [`pkg:golang/${CRYPTO}@${PSEUDO}#ssh`], { records: ['GO-2024-3321'],
		answers: [[`${CRYPTO}/ssh`, PSEUDO, false], [CRYPTO, PSEUDO, true]] });
	assert.deepEqual(result.cveMatches.map(m => [m.cve.sourceAdvisoryId, m.dep.name, m.cve.applicabilityEvidence?.length ?? 0]), [['GO-2024-3321', CRYPTO, 0]]);
});

test('a module proxy that cannot answer leaves the parent module\'s advisories undecidable', async t => {
	const { resolveModulePaths } = require('../lib/artifacts/go-module-paths');
	const deps = new Map([...require('../lib/artifacts/scan').sbomTarget({ bomFormat: 'CycloneDX', components: [{ type: 'library', purl: FALLBACK }] }).deps].map(d => [d.coordKey, d]));
	const cacheDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-go-module-proxy-'));
	t.after(() => { require('../lib/cache/db').closeCacheDbs(); fs.rmSync(cacheDir, { recursive: true, force: true }); });
	const [failed] = (await resolveModulePaths(deps, { cacheDir, offline: false, goModuleLookup: async () => { throw Error('HTTP 503'); } })).values();
	assert.equal(failed.modulePath, null);
	assert.match(failed.reason, /could not be asked about golang\.org\/x\/crypto\/x509roots\/fallback@.*HTTP 503/);
	// Offline without a saved answer: the same, and the parent's advisory is an undecidable comparison.
	const { result } = await assessComponents(t, [FALLBACK], { records: ['GO-2024-3321'] });
	assert.deepEqual(result.cveMatches, []);
	const [evidence] = [...result.warnings, ...(result.notices || [])].filter(w => w.type === 'advisory-evidence');
	assert.deepEqual(evidence.items.map(i => i.id), [`GO-2024-3321 · ${FALLBACK}@${PSEUDO}`]);
	assert.match(evidence.items[0].detail, /names golang\.org\/x\/crypto; the Go module of this component is not established/);
});

// The native CVE record lane follows the same module path: a record naming the parent module does not reach a
// nested module; with the module undetermined, its statement is an undecidable comparison.
test('native CVE records are matched under the module path a Go PURL subpath designates', async t => {
	const { gcveEnvelope } = require('../lib/advisories/native');
	const raw = { cveMetadata: { vulnId: 'GCVE-1-go-module-path', state: 'PUBLISHED', dateUpdated: '2025-01-01T00:00:00Z' }, containers: { cna: {
		descriptions: [{ lang: 'en', value: 'Parent module advisory' }], x_gcve: [{ vulnId: 'GCVE-1-go-module-path', recordType: 'advisory' }],
		affected: [{ packageURL: `pkg:golang/${CRYPTO}`, versions: [{ version: '0', lessThan: '0.31.0', versionType: 'semver', status: 'affected' }] }] } } };
	const run = async answers => {
		const cacheDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-go-module-native-'));
		t.after(() => { require('../lib/cache/db').closeCacheDbs(); fs.rmSync(cacheDir, { recursive: true, force: true }); });
		const store = require('../lib/advisories/store').openAdvisoryStore({ cacheDir });
		try { store.commit({ records: [gcveEnvelope({ raw, gna: 1, collectedAt: new Date().toISOString(), sourceUrl: 'https://example.test/advisories' })] }); } finally { store.close(); }
		seedModulePaths(cacheDir, answers);
		const { sbomTarget, assessInventories } = require('../lib/artifacts/scan');
		const target = sbomTarget({ bomFormat: 'CycloneDX', components: [{ type: 'library', purl: FALLBACK }, { type: 'library', purl: `pkg:golang/${CRYPTO}@v0.30.0` }] }, { source: 'bom.json' });
		return assessInventories([target], { cacheDir, offline: true, osv: false, nvd: false, disableCveProject: true, enrich: [], fetcher: () => { throw Error('network forbidden'); } });
	};
	const established = await run([[`${CRYPTO}/x509roots/fallback`, PSEUDO, true]]);
	assert.deepEqual(established.cveMatches.map(m => [m.cve.id, m.dep.sbomEvidence.purl]), [['GCVE-1-go-module-path', `pkg:golang/${CRYPTO}@v0.30.0`]]);
	const open = await run([]);
	assert.deepEqual(open.cveMatches.map(m => m.dep.sbomEvidence.purl), [`pkg:golang/${CRYPTO}@v0.30.0`]);
	const evidence = [...open.warnings, ...(open.notices || [])].filter(w => w.type === 'advisory-evidence');
	assert.deepEqual(evidence.flatMap(w => w.items.map(i => i.id)), [`GCVE-1-go-module-path · ${FALLBACK}@${PSEUDO}`]);
});
