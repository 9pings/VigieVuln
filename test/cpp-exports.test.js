'use strict';
const { test, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs'), path = require('node:path'), os = require('node:os');
const root = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-cpp-export-'));
require('../lib/cache/directory').setActiveCacheDir(root);
after(() => { require('../lib/cache/db').closeCacheDbs(); fs.rmSync(root, { recursive: true, force: true }); });
const { makeSourceDependency, coverageWarning } = require('../lib/codecs/cpp/identity');
const { queryOsvForDeps, osvEcosystemFor } = require('../lib/providers/osv/query');
const { mergeBySource } = require('../lib/findings/merge');
const { buildFindings } = require('../lib/reports/json-export');
const { buildCycloneDx } = require('../lib/reports/sbom-export');
const { buildCsaf } = require('../lib/reports/csaf-export');
const { buildSarif } = require('../lib/reports/sarif-export');
const { diffFindings } = require('../lib/findings/diff');
const { createDiscoveryCoverage } = require('../lib/scan/reliability');
const { openAdvisoryStore } = require('../lib/advisories/store');
const repository = 'https://github.com/madler/zlib';
const input = { name: 'zlib', format: 'meson-wrap', repository, tag: 'v1.2.11', manifestPath: '/project/subprojects/zlib.wrap' };
const record = (id, fixed) => ({ id, aliases: ['CVE-2022-37434'], affected: [{ ranges: [{ type: 'GIT', repo: repository, events: [{ introduced: '0' }, { fixed }] }] }] });
const docs = [record('CVE-2022-37434', 'a'.repeat(40)), record('GHSA-fixture', 'b'.repeat(40))];
const fetcher = async url => Response.json(url.endsWith('/query') ? { vulns: docs.map(d => ({ id: d.id })) } : docs.find(d => url.endsWith(d.id)));

test('JSON, CycloneDX, CSAF and SARIF retain declared evidence and distinct occurrences', async () => {
	const deps = [makeSourceDependency(input), makeSourceDependency({ ...input, manifestPath: '/project/other/subprojects/zlib.wrap' })];
	const resolvedDeps = new Map(deps.map(d => [d.coordKey, d]));
	const matches = mergeBySource([], await queryOsvForDeps(resolvedDeps, { cacheDir: path.join(root, 'export'), fetcher }));
	assert.equal(matches.length, 2);
	assert.ok(matches.every(m => m.cve.applicabilityEvidence.length === 2));
	assert.ok(matches.every(m => m.cve.fixVersion === null));
	const json = buildFindings({ resolvedDeps, cveMatches: matches, projectInfo: { src: '/project' } });
	assert.equal(json.cve.length, 2);
	assert.ok(json.cve.every(f => f.dep.provenance === 'declared' && f.dep.packageMetadata.cpp.repository === repository));
	const bom = buildCycloneDx(resolvedDeps, matches);
	assert.equal(bom.components.length, 2);
	assert.equal(new Set(bom.components.map(c => c['bom-ref'])).size, 2);
	assert.equal(bom.vulnerabilities[0].affects.length, 2);
	assert.ok(bom.vulnerabilities[0].properties.some(p => p.name === 'vigievuln:applicability-evidence' && p.value.includes('declared-source')));
	const csaf = buildCsaf(resolvedDeps, matches);
	assert.ok(csaf.vulnerabilities[0].notes.some(n => n.title === 'Applicability evidence' && n.text.includes('declared-source')));
	const sarif = buildSarif(matches);
	assert.equal(sarif.runs[0].results.length, 2);
	assert.ok(sarif.runs[0].results.every(r => r.properties.provenance === 'declared' && r.properties.applicabilityEvidence.length === 2));
});

test('unknown identities are exported as gaps, never findings or clean baseline transitions', async () => {
	const dep = makeSourceDependency(input), resolvedDeps = new Map([[dep.coordKey, dep]]);
	const matches = await queryOsvForDeps(resolvedDeps, { cacheDir: path.join(root, 'before'), fetcher });
	const before = buildFindings({ resolvedDeps, cveMatches: mergeBySource([], matches) });
	const unknown = makeSourceDependency({ ...input, tag: null });
	const after = buildFindings({ resolvedDeps: new Map([[unknown.coordKey, unknown]]), cveMatches: [], warnings: [coverageWarning(unknown)] });
	assert.equal(after.summary.scanReliable, true);
	assert.equal(after.warnings[0].kind, 'limit');
	assert.equal(after.summary.cve.total, 0);
	assert.equal(after.warnings[0].evidence.assessment.status, 'not-matchable');
	const diff = diffFindings(before, after);
	assert.equal(diff.cve.removed.length, 0);
	assert.equal(diff.cve.unassessed.length, 1);
	const warnings = [];
	await queryOsvForDeps(resolvedDeps, { cacheDir: path.join(root, 'empty'), fetcher: async () => Response.json({}), onWarning: w => warnings.push(w) });
	const empty = buildFindings({ resolvedDeps, cveMatches: [], warnings });
	// OSV answered and attributes nothing to this repository: normal, stated, not incomplete; the baseline
	// still does not count the earlier finding as resolved.
	assert.equal(empty.summary.scanReliable, true);
	assert.ok(empty.warnings.some(w => w.kind === 'limit' && /no repository advisory was established/.test(w.message)));
	assert.equal(diffFindings(before, empty).cve.unassessed.length, 1);
});

test('source coverage counts exact OSV consultations without inventing a native package identity', async t => {
	const dep = makeSourceDependency(input), resolvedDeps = new Map([[dep.coordKey, dep]]);
	const store = openAdvisoryStore({ cacheDir: path.join(root, 'coverage') }); t.after(() => store.close());
	const coverage = createDiscoveryCoverage();
	assert.equal(osvEcosystemFor(dep), null);
	assert.equal(require('../lib/advisories/native-package-match').depIdentity(dep), null);
	await queryOsvForDeps(resolvedDeps, { store, fetcher, onConsulted: coverage.consulted });
	const gap = coverage.assess(resolvedDeps, { store, options: { offline: true }, completeSources: ['cveproject'] });
	assert.equal(gap.assessed, 1); assert.equal(gap.unassessed, 0); assert.equal(gap.fatal, false);
	assert.deepEqual(gap.items[0].missing, ['a second advisory source']);
});
