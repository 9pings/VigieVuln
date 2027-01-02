'use strict';
// The CVE-record lane through a relay: there is no local CVE list, so the relay is asked for the records naming the
// identity keys of the products to assess, and their rows are written as a project-scoped list (the shape a prepared
// archive has: rows under the keys, one "a:" marker per key when the relay's index was complete). The lane then
// reads them as it reads a local list (localListState, assessProductRecords).
const BATCH = 20;
const recordKeysOf = products => [...new Set(products.flatMap(product => require('../../advisories/product-records').productIdentityKeys(product)))].sort();

async function importProductRecordsFromRelay(products, { cacheDir, ttlMs = 4 * 3600000, getResource = require('..').getResource } = {}) {
  const db = require('../../cache/db').getCacheDb(cacheDir);
  const { addProductRecords, MAVEN_INDEX_VERSION } = require('./download');
  const marker = db.prepare("SELECT fetched_at,stale FROM cache_entries WHERE namespace='airgap-cve-index' AND key=?");
  const keys = recordKeysOf(products).filter(key => {
    const row = marker.get('a:' + key);
    // Rows within their TTL but older than --max-advisory-age are asked again.
    return !row || row.stale !== 0 || !(Date.now() - row.fetched_at < ttlMs || require('../../cache/policy').reuseSaved(row.fetched_at)) || require('../../cache/policy').pastMaxAge(row.fetched_at, Date.now(), 'cveproject');
  });
  let incomplete = false;
  // The relay bounds its answer (16 MB in the service deployed in 2026: every record naming Chrome is larger).
  // A batch it refuses is asked key by key, so that one product too large leaves the others assessed.
  const batches = [], refused = [];
  for (let i = 0; i < keys.length; i += BATCH) batches.push(keys.slice(i, i + BATCH));
  while (batches.length) {
    const batch = batches.shift();
    const res = await getResource('github', 'cve-product-records', { identities: batch }, { forceRefresh: true, statesResultLimit: true });
    if (!res.ok) {
      const error = Object.assign(Error(`CVE product record relay HTTP ${res.status}`), { status: res.status });
      const limited = res.status === 503 && (await res.json().catch(() => null))?.code === 'result_limit';
      if (!limited) throw error;
      if (batch.length > 1) batches.unshift(...batch.map(key => [key])); else refused.push(batch[0]);
      continue;
    }
    const at = Date.parse(res.headers?.get('x-fad-proxy-fetched-at') || '');
    if (!Number.isFinite(at) || at <= 0 || at > Date.now() + 300000) throw Error('CVE product record response has no trustworthy source timestamp');
    const stale = res.headers?.get('x-fad-proxy') === 'stale' || Date.now() - at >= require('../../cache/policy').DEFAULT_TTL_MS;
    const body = await res.json();
    if (!Array.isArray(body?.records) || typeof body.complete !== 'boolean' || body.records.length > 20000) throw Error('invalid CVE product record relay response');
    const index = { byProductRecord: {} }, asked = new Set(batch);
    for (const raw of body.records) addProductRecords(index, raw, asked);
    if (!body.complete || stale) incomplete = true;
    const insert = db.prepare('INSERT OR IGNORE INTO cve_lookup(kind,lookup_key,source,cve,affected_key,projection_json) VALUES (?,?,?,?,?,?)');
    const mark = db.prepare("INSERT OR REPLACE INTO cache_entries(namespace,key,fetched_at,expires_at,stale,encoding,payload,metadata_json) VALUES('airgap-cve-index',?,?,NULL,?,'json',?,'{}')");
    db.transaction(() => {
      const snapshot = db.prepare("SELECT fetched_at,complete,stale,record_count,metadata_json FROM cache_snapshots WHERE namespace='cve_lookup'").get();
      let meta = null;
      try { meta = snapshot ? JSON.parse(snapshot.metadata_json) : null; } catch { meta = null; }
      // A full local list is never turned into a scoped one: its rows stay, the relay's are not written.
      if (snapshot && !meta?.projectScoped) return;
      for (const key of batch) {
        db.prepare("DELETE FROM cve_lookup WHERE kind='product' AND lookup_key=?").run(key);
        for (const entry of index.byProductRecord[key] || []) {
          const projection = JSON.stringify(entry);
          insert.run('product', key, entry.source || 'CVEProject', entry.id, require('node:crypto').createHash('sha256').update(projection).digest('hex'), projection);
        }
        if (body.complete && !stale) mark.run('a:' + key, at, 0, Buffer.from('{}'));
        else db.prepare("DELETE FROM cache_entries WHERE namespace='airgap-cve-index' AND key=?").run('a:' + key);
      }
      const identities = [...new Set([...(Array.isArray(meta?.productIdentities) ? meta.productIdentities : []), ...batch])].sort();
      const next = { ...(meta || {}), indexVersion: MAVEN_INDEX_VERSION, projectScoped: true, fullArchive: true, productIdentities: identities,
        builtAt: meta?.builtAt || new Date(at).toISOString(), source: 'relay' };
      db.prepare(`INSERT INTO cache_snapshots(namespace,fetched_at,complete,stale,record_count,metadata_json) VALUES ('cve_lookup',?,0,0,0,?)
        ON CONFLICT(namespace) DO UPDATE SET metadata_json=excluded.metadata_json`).run(snapshot?.fetched_at || at, JSON.stringify(next));
    });
  }
  if (refused.length) throw Object.assign(Error(`the relay does not answer for ${refused.map(key => key.replace(/^cve-record:(?:pair|cpe):/, '')).join(', ')}: more records than it returns at once`), { refused });
  return { requested: keys.length, incomplete };
}
module.exports = { importProductRecordsFromRelay, recordKeysOf };
