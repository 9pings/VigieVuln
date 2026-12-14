'use strict';
// The CVE-record lane through a relay: the relay answers the records of the identity keys asked, written as a
// project-scoped list; the lane reads them as a local list. Same verdicts as with a local list built from the records.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
const records = require('../lib/advisories/product-records');
const { catalog } = require('../lib/artifacts/product-catalog');
const download = require('../lib/providers/cveproject/download');
const { importProductRecordsFromRelay } = require('../lib/providers/cveproject/product-records-proxy');
const FIXTURES = path.join(__dirname, 'fixtures', 'product-records');
const all = fs.readdirSync(FIXTURES).map(name => JSON.parse(fs.readFileSync(path.join(FIXTURES, name), 'utf8')));
function temp(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-records-relay-'));
  t.after(() => { require('../lib/cache/db').closeCacheDbs(); fs.rmSync(dir, { recursive: true, force: true }); });
  return dir;
}
// A relay that answers from the fixture records, as the server's index does: every record naming an identity asked.
function relay({ complete = true, stamp = new Date().toISOString(), status = 200 } = {}) {
  const asked = [];
  const getResource = async (provider, type, params) => {
    assert.equal(provider, 'github'); assert.equal(type, 'cve-product-records');
    require('../lib/cache/resource/validate').validateResource({ provider, type, params });
    asked.push(params.identities);
    const wanted = new Set(params.identities);
    const body = { records: all.filter(raw => [raw.containers.cna, ...(raw.containers.adp || [])].some(c =>
      (c?.affected || []).some(a => records.entryIdentityKeys(a).some(k => wanted.has(k))))), complete };
    return new Response(JSON.stringify(body), { status, headers: { 'x-fad-proxy-fetched-at': stamp } });
  };
  return { asked, getResource };
}
const verdicts = (cacheDir, id, version) => Object.fromEntries(records.assessProductRecords(download.loadCveIndex(cacheDir), catalog.get(id), version).map(r => [r.id, r.verdict]));

test('records asked through a relay give the same verdicts as a local list, and the lane reads them as complete', async t => {
  const dir = temp(t), viaRelay = path.join(dir, 'relay'), local = path.join(dir, 'local'), corpus = path.join(dir, 'records');
  fs.mkdirSync(corpus);
  for (const name of fs.readdirSync(FIXTURES)) fs.copyFileSync(path.join(FIXTURES, name), path.join(corpus, name));
  await download.buildCveIndex(corpus, { cacheDir: local, fullArchive: true, releaseTag: 'fixture' });
  const node = catalog.get('node'), php = catalog.get('php');
  assert.equal(records.localListState(viaRelay, node).state, 'missing');
  const { asked, getResource } = relay();
  await importProductRecordsFromRelay([node, php], { cacheDir: viaRelay, getResource });
  assert.deepEqual(asked.flat().sort(), [...new Set([...records.productIdentityKeys(node), ...records.productIdentityKeys(php)])].sort());
  assert.equal(records.localListState(viaRelay, node).state, 'complete');
  for (const [id, version] of [['node', '22.14.0'], ['node', '18.20.4'], ['php', '8.3.13']])
    assert.deepEqual(verdicts(viaRelay, id, version), verdicts(local, id, version), `${id} ${version}`);
  // A product not asked is not covered by the scoped list.
  assert.notEqual(records.localListState(viaRelay, catalog.get('python')).state, 'complete');
  // Within the TTL, nothing is asked again.
  await importProductRecordsFromRelay([node], { cacheDir: viaRelay, getResource });
  assert.equal(asked.length, 1);
  // An online scan without relay must not take the scoped rows for a fresh full list.
  assert.equal(download.isCveIndexFresh(4, viaRelay), false);
});

test('an incomplete or failing relay answer never makes the lane complete', async t => {
  const dir = temp(t), node = catalog.get('node');
  await importProductRecordsFromRelay([node], { cacheDir: path.join(dir, 'a'), getResource: relay({ complete: false }).getResource });
  assert.notEqual(records.localListState(path.join(dir, 'a'), node).state, 'complete');
  await assert.rejects(importProductRecordsFromRelay([node], { cacheDir: path.join(dir, 'b'), getResource: relay({ status: 400 }).getResource }), /HTTP 400/);
  assert.equal(records.localListState(path.join(dir, 'b'), node).state, 'missing');
  await assert.rejects(importProductRecordsFromRelay([node], { cacheDir: path.join(dir, 'c'), getResource: relay({ stamp: '' }).getResource }), /timestamp/);
});

test('a full local list is never turned into a scoped one by a relay answer', async t => {
  const dir = temp(t), cacheDir = path.join(dir, 'cache'), corpus = path.join(dir, 'records');
  fs.mkdirSync(corpus);
  fs.copyFileSync(path.join(FIXTURES, 'CVE-2025-23166.json'), path.join(corpus, 'CVE-2025-23166.json'));
  await download.buildCveIndex(corpus, { cacheDir, fullArchive: true, releaseTag: 'fixture' });
  const before = download.loadCveIndex(cacheDir).meta;
  await importProductRecordsFromRelay([catalog.get('node')], { cacheDir, getResource: relay().getResource });
  assert.deepEqual(download.loadCveIndex(cacheDir).meta, before);
  assert.deepEqual(Object.keys(verdicts(cacheDir, 'node', '22.14.0')), ['CVE-2025-23166']);
});
