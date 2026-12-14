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
  // version 22.21.1 lessThanOrEqual 22.21.1: only that release and the versions above it are decided.
  assert.equal(node22['CVE-2025-55130'], null);
  assert.equal(verdicts(cacheDir, 'node', '22.21.1')['CVE-2025-55130'], true);
  assert.equal(verdicts(cacheDir, 'node', '22.22.0')['CVE-2025-55130'], null, 'still below the 24.12.0 statement');
  assert.equal(verdicts(cacheDir, 'node', '25.2.2')['CVE-2025-55130'], false);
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
