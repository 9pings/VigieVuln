'use strict';
// The image product lane that reads the CVE records themselves. Fixtures under fixtures/product-records are
// unmodified CVE records from the CVE Program list (cvelistV5).
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const records = require('../lib/advisories/product-records');
const { catalog } = require('../lib/artifacts/product-catalog');
const { assessProductAdvisories } = require('../lib/artifacts/product-advisories');
const download = require('../lib/providers/cveproject/download');

const FIXTURES = path.join(__dirname, 'fixtures', 'product-records');
const raw = id => JSON.parse(fs.readFileSync(path.join(FIXTURES, id + '.json'), 'utf8'));

function temp(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-product-records-'));
  t.after(() => {
    require('../lib/cache/db').closeCacheDbs();
    fs.rmSync(dir, { recursive: true, force: true });
  });
  return dir;
}
// A local CVE list built from the fixture records, as a full archive refresh would build it.
async function localList(t, { fullArchive = true } = {}) {
  const dir = temp(t), cacheDir = path.join(dir, 'cache'), corpus = path.join(dir, 'records');
  fs.mkdirSync(corpus);
  for (const name of fs.readdirSync(FIXTURES)) fs.copyFileSync(path.join(FIXTURES, name), path.join(corpus, name));
  await download.buildCveIndex(corpus, { cacheDir, fullArchive, releaseTag: 'fixture' });
  return cacheDir;
}
function verdicts(cacheDir, id, version) {
  const index = download.loadCveIndex(cacheDir);
  return Object.fromEntries(records.assessProductRecords(index, catalog.get(id), version).map(r => [r.id, r.verdict]));
}
const binary = (product, version) => ({ coordKey: product + '@' + version, artifactTargetId: 't', name: product, ecosystem: 'binary',
  version, binaryEvidence: { product }, artifactPath: 'usr/local/bin/' + product });

test('the existing CVE range code gives no verdict for the shapes runtime CNAs write', () => {
  // Why the lane has its own evaluation: these real statements are left undecidable by the Maven/npm code.
  const { extractAffectedRanges } = download;
  const { affectedVerdict } = require('../lib/providers/cveproject/version-verdict');
  for (const [id, version] of [['CVE-2025-23166', '18.20.4'], ['CVE-2024-11233', '8.3.13'], ['CVE-2024-31449', '7.2.5']]) {
    const [entry] = extractAffectedRanges(raw(id).containers.cna.affected);
    assert.equal(affectedVerdict(version, entry.ranges, entry.defaultStatus), null, id);
  }
});

test('Node.js records: branch wildcards, closed ranges and a lower bound equal to the inclusive upper bound', async t => {
  const cacheDir = await localList(t);
  const node22 = verdicts(cacheDir, 'node', '22.14.0'), node18 = verdicts(cacheDir, 'node', '18.20.4');
  // 22.0 ≤ 22.14.0 ≤ 22.15.0; and "18.0" to "18.*" is the whole 18 branch.
  assert.equal(node22['CVE-2025-23166'], true);
  assert.equal(node18['CVE-2025-23166'], true);
  assert.equal(verdicts(cacheDir, 'node', '22.15.1')['CVE-2025-23166'], false);
  // [0.0.0, 22.24.0)
  assert.equal(node22['CVE-2026-123873'], true);
  assert.equal(verdicts(cacheDir, 'node', '22.24.0')['CVE-2026-123873'], false);
  // version 22.21.1 lessThanOrEqual 22.21.1: the catalogue reads it as the 22 line up to that release; the later
  // releases of the line are not decided (the fix may have come after the release named).
  assert.equal(node22['CVE-2025-55130'], true);
  assert.equal(verdicts(cacheDir, 'node', '22.21.1')['CVE-2025-55130'], true);
  assert.equal(verdicts(cacheDir, 'node', '22.22.0')['CVE-2025-55130'], null);
  assert.equal(verdicts(cacheDir, 'node', '25.2.2')['CVE-2025-55130'], null);
  assert.equal(verdicts(cacheDir, 'node', '23.0.0')['CVE-2025-55130'], false, 'a line the record does not name');
  // Two entries of one CNA, the second under "nodejs/nodejs", which the catalogue does not declare.
  assert.equal(node22['CVE-2025-27210'], true);
  assert.equal(node18['CVE-2025-27210'], false);
});

test('PHP records: branch lower bounds, default status "affected" and CPE identities', async t => {
  const cacheDir = await localList(t);
  const php = verdicts(cacheDir, 'php', '8.3.13');
  assert.equal(php['CVE-2024-11233'], true);      // 8.3.* ≤ 8.3.13 < 8.3.14
  assert.equal(php['CVE-2026-115560'], true);     // found through the CNA's cpes and its PHP Group/PHP pair
  assert.equal(php['CVE-2026-14355'], true);      // the CNA's php/php pair
  // A version outside every listed branch gets the default status "affected" (8.0 is not listed)…
  assert.equal(verdicts(cacheDir, 'php', '8.0.30')['CVE-2024-11233'], true);
  // …except when a range of the record ends at or below it: the record then says both.
  assert.equal(verdicts(cacheDir, 'php', '8.3.14')['CVE-2024-11233'], null);
  assert.equal(php['CVE-2023-0568'], null);
  // "n/a" / "php" is a product name alone.
  assert.equal(php['CVE-2022-4900'], undefined);
});

test('Python and Redis records: pre-release bounds, GitHub constraint lists, exact statements', async t => {
  const cacheDir = await localList(t);
  const python = verdicts(cacheDir, 'python', '3.14.10');
  assert.equal(python['CVE-2026-119170'], true);  // [3.14.10, 3.14.11)
  assert.equal(python['CVE-2026-124249'], true);  // [0, 3.14.11) beside [3.16.0a1, 3.16.0a2)
  assert.equal(verdicts(cacheDir, 'python', '3.14.11')['CVE-2026-124249'], false);
  const redis = verdicts(cacheDir, 'redis', '7.2.5');
  assert.equal(redis['CVE-2024-31449'], true);    // ">= 7.0.0, < 7.2.6"
  assert.equal(redis['CVE-2025-46686'], true);    // [0, 8.0.3]
  assert.equal(redis['CVE-2026-81934'], true);    // [0, 7.2.16) beside "7.2.16 unaffected"
  // No default status: a version no statement covers is undetermined, never clean.
  assert.equal(verdicts(cacheDir, 'redis', '8.0.0')['CVE-2024-31449'], null);
  // The record states 7.2.16 both unaffected (exactly) and inside [0, 8.8.2) affected.
  assert.equal(verdicts(cacheDir, 'redis', '7.2.16')['CVE-2026-81934'], null);
});

test('status changes: sorted by the reader, and a change to the status in force leaves the versions before it open', async t => {
  const cacheDir = await localList(t);
  // F5: affected from 1.5.13, unaffected at 1.26.2, unaffected at 1.27.1.
  assert.equal(verdicts(cacheDir, 'nginx', '1.25.0')['CVE-2024-7347'], true);
  assert.equal(verdicts(cacheDir, 'nginx', '1.27.0')['CVE-2024-7347'], null);
  assert.equal(verdicts(cacheDir, 'nginx', '1.27.1')['CVE-2024-7347'], false);
});

test('a product name under another vendor never matches', async t => {
  const cacheDir = await localList(t);
  for (const [id, product] of [['CVE-2023-30769', 'node'], ['CVE-2026-105799', 'redis'], ['CVE-2025-49112', 'redis'], ['CVE-2022-4900', 'php']])
    for (const version of ['1.0.0', '7.2.5', '8.3.13', '22.14.0'])
      assert.equal(verdicts(cacheDir, product, version)[id], undefined, `${id} ${product}`);
  // The catalogue never declares a pair whose vendor is a placeholder.
  for (const product of catalog.values())
    for (const pair of product.cveProduct || [])
      assert.ok(!['n/a', 'unknown', 'unspecified'].includes(pair.vendor.toLowerCase()) && product.cpe, product.id);
});

test('the index keeps only catalogued identities, under keys no Maven artifact can take', async t => {
  const cacheDir = await localList(t);
  const index = download.loadCveIndex(cacheDir);
  assert.deepEqual(index.meta.productIdentities, records.catalogueIdentityKeys());
  assert.equal(index.meta.indexVersion, download.MAVEN_INDEX_VERSION);
  const keys = require('../lib/cache/db').getCacheDb(cacheDir).prepare("SELECT DISTINCT lookup_key FROM cve_lookup WHERE lookup_key LIKE 'cve-record:%'").all().map(r => r.lookup_key);
  assert.ok(keys.includes('cve-record:pair:["nodejs","node"]'));
  assert.ok(keys.includes('cve-record:cpe:a:php:php'));
  assert.ok(keys.every(key => key.includes(':') && records.catalogueIdentityKeys().includes(key)));
  assert.deepEqual(index.byProduct.node, [], 'a Maven product lookup never sees the record lane');
});

test('product assessment: the record lane establishes findings NVD has no configuration for', async t => {
  const cacheDir = await localList(t);
  const target = { id: 't', packages: [], deps: [binary('node', '22.14.0')] };
  const result = await assessProductAdvisories(target, { cacheDir, offline: true, fetcher: () => assert.fail('offline network') });
  const check = result.coverage.find(c => c.collector === 'cve-record-image-product');
  assert.equal(check.execution, 'completed');
  assert.equal(check.result, 'affected');
  assert.equal(check.concerned, 4);
  assert.deepEqual(result.matches.map(m => m.cve.id).sort(), ['CVE-2025-23166', 'CVE-2025-27210', 'CVE-2025-55130', 'CVE-2026-123873']);
  assert.equal(check.count, 4);
  assert.equal(check.undetermined, 0);
  const match = result.matches.find(m => m.cve.id === 'CVE-2025-23166');
  assert.equal(match.source, 'CVEProject');
  const [evidence] = match.cve.applicabilityEvidence;
  assert.equal(evidence.kind, 'product-applicability');
  assert.equal(evidence.evidence.lanes[0].lane, 'nvd-configuration');
  assert.equal(evidence.evidence.lanes[1].verdict, 'affected');
  assert.equal(evidence.evidence.lanes[1].containers[0].container, 'cna');
  assert.equal(evidence.evidence.lanes[1].containers[0].provider, 'hackerone');
  // The NVD lane had no cached consultation offline: the product is not presented as clean.
  const report = require('../lib/artifacts/image-products').productCoverage(target, result.coverage, new Set(), result.matches);
  assert.equal(report.entries[0].advisoryCheck, 'affected');
});

test('both lanes add up: one finding per CVE, the disagreement kept in its evidence', async t => {
  const cacheDir = await localList(t);
  const repo = require('../lib/cache/repository').createCacheRepository(cacheDir);
  // NVD: CVE-2025-27210 affected, CVE-2026-123873 evaluated as not affected.
  repo.put('image-product-nvd/3', JSON.stringify(['nodejs:node.js', '22.14.0']), {
    records: [{ id: 'CVE-2025-27210', description: 'NVD', configurations: [] }, { id: 'CVE-2024-27982', description: 'NVD', configurations: [] }],
    unknown: ['CVE-2025-55130'], unaffected: ['CVE-2026-123873'] }, { fetchedAt: Date.now() });
  const target = { packages: [], deps: [binary('node', '22.14.0')] };
  const result = await assessProductAdvisories(target, { cacheDir, offline: true, fetcher: () => assert.fail('offline network') });
  const ids = result.matches.map(m => m.cve.id).sort();
  assert.deepEqual(ids, ['CVE-2024-27982', 'CVE-2025-23166', 'CVE-2025-27210', 'CVE-2025-55130', 'CVE-2026-123873']);
  const both = result.matches.find(m => m.cve.id === 'CVE-2025-27210');
  assert.equal(both.source, 'nvd');
  assert.deepEqual(both.cve.applicabilityEvidence[0].evidence.lanes.map(l => l.verdict), ['affected', 'affected']);
  const nvdOnly = result.matches.find(m => m.cve.id === 'CVE-2024-27982');
  assert.equal(nvdOnly.cve.applicabilityEvidence[0].evidence.lanes[1].verdict, 'no-affected-entry');
  const disputed = result.matches.find(m => m.cve.id === 'CVE-2026-123873');
  assert.equal(disputed.source, 'CVEProject');
  assert.equal(disputed.cve.applicabilityEvidence[0].evidence.lanes[0].verdict, 'not-affected');
  assert.equal(disputed.cve.applicabilityEvidence[0].evidence.disagreement, true);
  const nvdCheck = result.coverage.find(c => c.collector === 'nvd-image-product');
  const recordCheck = result.coverage.find(c => c.collector === 'cve-record-image-product');
  assert.equal(nvdCheck.unaffectedIds, undefined, 'NVD negative verdicts stay out of the coverage record');
  assert.deepEqual(recordCheck.disagreements, ['CVE-2026-123873']);
  // CVE-2025-55130 is undecidable for NVD and established by the record: a finding, nothing left undetermined.
  assert.equal(recordCheck.undetermined, 0);
  assert.equal(recordCheck.undecidableIds, undefined);
  assert.equal(recordCheck.unknown, 0);
  assert.deepEqual(result.matches.find(m => m.cve.id === 'CVE-2025-55130').cve.applicabilityEvidence[0].evidence.lanes.map(l => l.verdict), ['undetermined', 'affected']);
});

test('a missing, outdated or partial local CVE list is said, and the product is not presented as assessed', async t => {
  const target = { id: 't', packages: [], deps: [binary('php', '8.3.13')] };
  const empty = path.join(temp(t), 'cache');
  const missing = await assessProductAdvisories(target, { cacheDir: empty, offline: true });
  const check = missing.coverage.find(c => c.collector === 'cve-record-image-product');
  assert.equal(check.execution, 'not-run');
  assert.match(check.reason, /No local CVE list/);
  const report = require('../lib/artifacts/image-products').productCoverage(target, missing.coverage, new Set(), missing.matches);
  assert.equal(report.entries[0].advisoryCheck, 'indeterminate');

  const outdated = path.join(temp(t), 'cache');
  require('../lib/cache/db').getCacheDb(outdated).prepare('INSERT INTO cache_snapshots(namespace,fetched_at,complete,stale,record_count,metadata_json) VALUES (?,?,?,?,?,?)')
    .run('cve_lookup', Date.now(), 1, 0, 0, JSON.stringify({ indexVersion: 6, builtAt: new Date().toISOString(), fullArchive: true }));
  const old = (await assessProductAdvisories(target, { cacheDir: outdated, offline: true })).coverage.find(c => c.collector === 'cve-record-image-product');
  assert.equal(old.execution, 'not-run');
  assert.match(old.reason, /indexed without this product/);

  const partial = await localList(t, { fullArchive: false });
  const result = await assessProductAdvisories(target, { cacheDir: partial, offline: true });
  const lane = result.coverage.find(c => c.collector === 'cve-record-image-product');
  assert.equal(lane.execution, 'partial');
  assert.equal(lane.result, 'affected');
  assert.ok(result.matches.length >= 3);
});

test('--no-nvd keeps the CVE list lane; the EU profile excludes it as it excludes CVEProject data', async t => {
  const cacheDir = await localList(t);
  const target = { packages: [], deps: [binary('python', '3.14.10')] };
  const noNvd = await assessProductAdvisories(target, { cacheDir, nvd: false, offline: true });
  assert.equal(noNvd.coverage.find(c => c.collector === 'nvd-image-product').result, 'not-consulted');
  assert.equal(noNvd.coverage.find(c => c.collector === 'cve-record-image-product').execution, 'completed');
  assert.deepEqual(noNvd.matches.map(m => m.cve.id).sort(), ['CVE-2026-119170', 'CVE-2026-124249']);
  assert.equal(noNvd.matches[0].cve.applicabilityEvidence[0].evidence.lanes[0].verdict, 'not-consulted');
  const { options } = require('../lib/scan/source-profile').applySourceProfile({ sourceProfile: 'eu' });
  const eu = await assessProductAdvisories(target, { ...options, cacheDir, offline: true });
  const lane = eu.coverage.find(c => c.collector === 'cve-record-image-product');
  assert.equal(lane.result, 'not-consulted');
  assert.equal(lane.expected, false);
  assert.deepEqual(eu.matches, []);
});

test('the image report says, per product, that the CVE records were read and what they established', async t => {
  const cacheDir = await localList(t);
  const root = path.join(temp(t), 'root');
  fs.mkdirSync(root);
  const elf = Buffer.alloc(1024);
  elf.set([127, 69, 76, 70, 2, 1, 1]);
  elf.writeUInt16LE(3, 16); elf.writeUInt16LE(62, 18); elf.writeBigUInt64LE(64n, 32); elf.writeUInt16LE(56, 54);
  elf.writeUInt16LE(1, 56); elf.writeUInt32LE(1, 64); elf.writeUInt32LE(4, 68); elf.writeBigUInt64LE(960n, 96);
  elf.write('\0X-Powered-By: PHP/8.3.13\0', 321, 'latin1');
  fs.writeFileSync(path.join(root, 'php'), elf);
  const { acquireInventories, assessInventories } = require('../lib/artifacts/scan');
  const [target] = await acquireInventories(root, { offline: true });
  const assessed = await assessInventories([target], { cacheDir, offline: true, nativeSources: [], enrich: [], fetcher: () => assert.fail('offline request') });
  const [artifact] = assessed.artifacts;
  assert.deepEqual(assessed.cveMatches.map(m => m.cve.id).sort(), ['CVE-2024-11233', 'CVE-2026-115560', 'CVE-2026-14355']);
  assert.equal(artifact.productInventory.entries.find(e => e.id === 'php').advisoryCheck, 'affected');
  const html = require('../lib/artifacts/report').renderArtifactEvidence({ artifacts: [artifact] }, 'en', []);
  assert.match(html, /CVE records read: 4 concerning this product, 3 affected, 1 undetermined/);
  const fr = require('../lib/artifacts/report').renderArtifactEvidence({ artifacts: [artifact] }, 'fr', []);
  assert.match(fr, /Enregistrements CVE lus\u00a0: 4 concernant ce produit, dont affectés\u00a0: 3, indéterminés\u00a0: 1/);
});

// HackerOne's Node.js records name, per release line, the latest release when the flaw was reported
// ("version 22.21.1, lessThanOrEqual 22.21.1", sometimes "lessThan 24.12.0"). Measured on 2026-12-14 against the
// Node.js security working group's vulnerable/patched ranges for every published release of the lines it assesses:
// 7,762 agreements, no release stated affected that the working group states patched or unaffected.
test('Node.js: a release named as last affected covers its line up to it; later releases of the line stay undecided', () => {
  const { recordVerdict } = require('../lib/advisories/product-records');
  const cna = versions => [{ id: 'CVE-2026-21637', container: { kind: 'cna', name: 'hackerone' }, entry: 0, vendor: 'nodejs', product: 'node',
    defaultStatus: 'unaffected', versions, identities: ['pair:nodejs:node'] }];
  const degenerate = cna([
    { version: '22.21.1', status: 'affected', lessThanOrEqual: '22.21.1', versionType: 'semver' },
    { version: '24.12.0', status: 'affected', lessThan: '24.12.0', versionType: 'semver' },
    { version: '18.0', status: 'affected', lessThan: '18.*', versionType: 'semver' }]);
  const line = { cveProduct: [{ vendor: 'nodejs', product: 'node', lastAffectedOfLine: 'major' }] };
  const verdict = (version, options) => recordVerdict(version, degenerate, options).verdict;
  assert.equal(verdict('22.14.0', line), true);
  assert.equal(verdict('22.21.1', line), true);
  assert.equal(verdict('22.22.2', line), null, 'the fix may have come after the release named');
  assert.equal(verdict('24.11.0', line), true, 'the exclusive form is read the same way');
  assert.equal(verdict('24.12.0', line), null);
  assert.equal(verdict('20.19.0', line), false, 'a line the record does not name keeps its default status');
  assert.equal(verdict('18.20.4', line), true);
  // Without the catalogue's reading the statement decides only the release named; an empty range decides nothing.
  assert.equal(verdict('22.14.0', {}), null);
  assert.equal(verdict('24.11.0', {}), null);
  // The reading belongs to the CNA pair: an ADP container with the same statement keeps the strict reading.
  const adp = degenerate.map(e => ({ ...e, container: { kind: 'adp', name: 'CISA-ADP' } }));
  assert.equal(recordVerdict('22.14.0', adp, line).verdict, null);
  // The catalogue entry carries it and refuses other values.
  const node = require('../lib/artifacts/product-catalog').catalog.get('node');
  assert.deepEqual(node.cveProduct, [{ vendor: 'nodejs', product: 'node', lastAffectedOfLine: 'major' }]);
});

// A system scan that needs the record lane refreshes a missing or outdated local CVE list itself, once per run, from
// a fake release whose archive holds the fixture records (as test/cveproject-refresh.test.js does).
function fakeRelease(t, failure) {
  const { zipSync } = require('fflate');
  const files = Object.fromEntries(fs.readdirSync(FIXTURES).map(name => ['cves/' + name, fs.readFileSync(path.join(FIXTURES, name))]));
  const archive = zipSync({ 'all.zip': zipSync(files) });
  const calls = [];
  const providers = require('../lib/providers');
  t.mock.method(providers, 'hasProxyRoute', () => false);
  t.mock.method(providers, 'getResource', async (_provider, type) => {
    calls.push(type);
    if (failure === type) throw Error(`fixture ${type} failure`);
    if (type === 'cve-release') return Response.json({ tag_name: 'fixture-release', assets: [{ name: 'all.zip.zip',
      browser_download_url: 'https://github.com/CVEProject/cvelistV5/releases/download/fixture-release/all.zip.zip' }] });
    assert.equal(type, 'cve-archive');
    return new Response(archive);
  });
  return calls;
}
const recordCheck = result => result.coverage.find(c => c.collector === 'cve-record-image-product');

test('an online system scan refreshes a missing local CVE list for the record lane, once per run', async t => {
  const cacheDir = path.join(temp(t), 'cache'), calls = fakeRelease(t), stages = [];
  const options = { cacheDir, nvd: false, onArtifactProgress: event => stages.push(event.stage) };
  const first = await assessProductAdvisories({ id: 'a', packages: [], deps: [binary('node', '22.14.0')] }, options);
  const second = await assessProductAdvisories({ id: 'b', packages: [], deps: [binary('php', '8.3.13')] }, options);
  assert.deepEqual(calls, ['cve-release', 'cve-archive']);
  assert.deepEqual(stages, ['CVE list preparation']);
  assert.equal(recordCheck(first).execution, 'completed');
  assert.deepEqual(first.matches.map(m => m.cve.id).sort(), ['CVE-2025-23166', 'CVE-2025-27210', 'CVE-2025-55130', 'CVE-2026-123873']);
  assert.equal(recordCheck(second).execution, 'completed');
  assert.equal(recordCheck(second).result, 'affected');
  assert.equal(download.loadCveIndex(cacheDir).meta.releaseTag, 'fixture-release');
  // A later run with a fresh list does not ask again.
  const again = await assessProductAdvisories({ id: 'c', packages: [], deps: [binary('node', '22.14.0')] }, { cacheDir, nvd: false });
  assert.equal(recordCheck(again).execution, 'completed');
  assert.equal(calls.length, 2);
});

test('a list built by an older index version or without a catalogue identity is rebuilt', async t => {
  const target = { id: 't', packages: [], deps: [binary('node', '22.14.0')] };
  for (const meta of [{ indexVersion: 6 }, { indexVersion: download.MAVEN_INDEX_VERSION, productIdentities: [], releaseTag: 'fixture-release' }]) {
    const cacheDir = path.join(temp(t), 'cache'), calls = fakeRelease(t);
    require('../lib/cache/db').getCacheDb(cacheDir).prepare('INSERT INTO cache_snapshots(namespace,fetched_at,complete,stale,record_count,metadata_json) VALUES (?,?,?,?,?,?)')
      .run('cve_lookup', Date.now(), 1, 0, 0, JSON.stringify({ ...meta, builtAt: new Date().toISOString(), fullArchive: true }));
    const result = await assessProductAdvisories(target, { cacheDir, nvd: false });
    assert.deepEqual(calls, ['cve-release', 'cve-archive']);
    assert.equal(recordCheck(result).execution, 'completed');
    assert.equal(recordCheck(result).count, 4);
    t.mock.restoreAll();
  }
});

test('no refresh offline or under the EU profile; a relay is asked instead of the CVE list; a failed refresh keeps the lane not run', async t => {
  const target = { id: 't', packages: [], deps: [binary('node', '22.14.0')] };
  const cacheDir = path.join(temp(t), 'cache'), calls = fakeRelease(t, 'cve-archive');
  const offline = await assessProductAdvisories(target, { cacheDir, nvd: false, offline: true });
  assert.equal(recordCheck(offline).execution, 'not-run');
  const { options: eu } = require('../lib/scan/source-profile').applySourceProfile({ sourceProfile: 'eu' });
  assert.equal(recordCheck(await assessProductAdvisories(target, { ...eu, cacheDir })).result, 'not-consulted');
  require('../lib/providers').hasProxyRoute.mock.mockImplementation(() => true);
  const relay = await assessProductAdvisories(target, { cacheDir, nvd: false });
  assert.equal(recordCheck(relay).execution, 'not-run');
  // Through a relay the records are asked of the relay (this fake does not answer it), never the CVE list archive.
  assert.match(recordCheck(relay).reason, /Refreshing the CVE list failed/);
  assert.deepEqual(calls, ['cve-product-records']);
  calls.length = 0;
  require('../lib/providers').hasProxyRoute.mock.mockImplementation(() => false);
  const options = { cacheDir, nvd: false };
  const failed = await assessProductAdvisories(target, options);
  await assessProductAdvisories({ ...target, id: 'u' }, options);
  assert.deepEqual(calls, ['cve-release', 'cve-archive'], 'one attempt per run');
  assert.equal(recordCheck(failed).execution, 'not-run');
  assert.equal(recordCheck(failed).result, 'indeterminate');
  assert.match(recordCheck(failed).reason, /No local CVE list.*Refreshing the CVE list failed: fixture cve-archive failure/);
  assert.deepEqual(failed.matches, []);
});

test('a prepared project archive carries the record-lane rows its targets read: an offline replay gives the same verdicts', async t => {
  const { buildProjectScope } = require('../lib/cache/airgap-project');
  const { exportCache, importCache } = require('../lib/cache/archive');
  const lane = result => { const { collector, product, version, execution, result: verdict, concerned, count, notAffected, undetermined, unknown, fetchedAt, listBuiltAt, reason } = recordCheck(result);
    return { collector, product, version, execution, verdict, concerned, count, notAffected, undetermined, unknown, fetchedAt, listBuiltAt, reason,
      matches: result.matches.map(m => m.cve.id + ' ' + JSON.stringify(m.cve.applicabilityEvidence)).sort() }; };
  for (const fullArchive of [true, false]) {
    const source = fullArchive ? path.join(temp(t), 'cache') : await localList(t, { fullArchive });
    if (fullArchive) fakeRelease(t);
    const target = { id: 't', packages: [], deps: [binary('node', '22.14.0')] };
    const online = await assessProductAdvisories(target, { cacheDir: source, nvd: false });
    t.mock.restoreAll();
    assert.equal(recordCheck(online).execution, fullArchive ? 'completed' : 'partial');
    const dir = temp(t), archive = path.join(dir, 'prepared.tar.gz'), restored = path.join(dir, 'restored');
    const resolved = new Map(online.matches.map(m => [m.dep.coordKey, m.dep]));
    await exportCache(archive, { sourceDir: source, project: buildProjectScope(resolved, { cves: online.matches.map(m => m.cve.id) }) });
    await importCache(archive, { targetDir: restored });
    const offline = await assessProductAdvisories(target, { cacheDir: restored, nvd: false, offline: true, fetcher: () => assert.fail('offline network') });
    assert.deepEqual(lane(offline), lane(online));
    // Only the identities the lane read travel: the Node.js keys, not PHP's, Python's or Redis's.
    const keys = require('../lib/cache/db').getCacheDb(restored).prepare("SELECT DISTINCT lookup_key FROM cve_lookup WHERE lookup_key LIKE 'cve-record:%'").all().map(r => r.lookup_key);
    const node = records.productIdentityKeys(catalog.get('node'));
    assert.ok(keys.length && keys.every(key => node.includes(key)), keys.join());
    if (!fullArchive) continue;
    // Another product than those prepared is not presented as assessed offline.
    const php = await assessProductAdvisories({ id: 'u', packages: [], deps: [binary('php', '8.3.13')] }, { cacheDir: restored, nvd: false, offline: true });
    assert.equal(recordCheck(php).execution, 'partial');
    assert.equal(recordCheck(php).result, 'indeterminate');
  }
});

test("Red Hat's early records naming the fixed release as the affected one decide nothing", () => {
  const { recordVerdict } = require('../lib/advisories/product-records');
  const entry = (name, defaultStatus) => [{ id: 'CVE-2017-2629', container: { kind: 'cna', name }, entry: 0, vendor: 'CURL', product: 'curl',
    defaultStatus, versions: [{ status: 'affected', version: '7.53.0' }], identities: ['pair:curl:curl'] }];
  assert.equal(recordVerdict('7.53.0', entry('redhat', null)).verdict, null);
  assert.equal(recordVerdict('7.52.1', entry('redhat', null)).verdict, null);
  // Another CNA's exact statement, or Red Hat's with a default status, keeps its meaning.
  assert.equal(recordVerdict('7.53.0', entry('curl', null)).verdict, true);
  assert.equal(recordVerdict('7.53.0', entry('redhat', 'unaffected')).verdict, true);
});

test('an endless range beside one closed range per branch does not cover what those ranges call fixed (F5, CVE-2026-113425)', () => {
  const { recordVerdict } = require('../lib/advisories/product-records');
  const affected = (version, lessThan) => ({ version, lessThan, status: 'affected', versionType: 'custom' });
  const verdict = (version, ...versions) => recordVerdict(version, [{ container: { kind: 'cna', name: 'f5' }, vendor: 'F5', product: 'NGINX Open Source', defaultStatus: 'unknown', versions }]).verdict;
  const f5 = [affected('1.31.0', '1.31.9'), affected('1.30.0', '1.30.7'), affected('0.5.33', '*')];
  for (const [version, expected] of [['1.31.8', true], ['1.31.9', false], ['1.31.11', false], ['1.32.0', false], ['1.30.6', true], ['1.30.7', false], ['1.29.8', true], ['1.24.0', true]])
    assert.equal(verdict(version, ...f5), expected, version);
  assert.equal(verdict('1.31.11', affected('1.31.0', '*')), true);
  // An endless range that starts after the closed one is a later regression: it stands.
  assert.equal(verdict('1.31.11', affected('1.30.0', '1.30.7'), affected('1.31.0', '*')), true);
});
