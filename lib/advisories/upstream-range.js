'use strict';

// What a CVE record states for the upstream software a distribution package ships, at the package's upstream
// version. Used only where the distribution's own data already ties the vulnerability to that software: a fix
// Wolfi files under a renamed package of the same origin (openssl-4.0 for openssl), a fix Alpine records in a
// later branch for the same source package. The record then answers one question, whether the installed
// upstream version is inside its affected range; the identity of the software comes from the distribution.
//
// An affected entry describes the software when its product (or the product of one of its CPE names) is the
// package's name, word for word ("OpenSSL", "OpenSSL Library", "glibc", "BusyBox"); a vendor or packaging
// entry ("Red Hat Enterprise Linux 6", packageName busybox, rpm versions) never does. Only entries that state
// versions count: a default status alone decides nothing. The versions are read as lib/advisories/product-records.js
// reads them; a statement that cannot be evaluated gives no verdict, never "not affected".
const { recordVerdict, cpeFields, letterRelease, letterStatement } = require('./product-records');

const MISSING = 'the CVE record is not available locally';
const words = text => String(text || '').toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
/** Does a product name name this software? Its words contain the software's words in order, or both read the same joined. */
function namesSoftware(product, software) {
  const p = words(product), s = words(software);
  if (!p.length || !s.length) return false;
  if (p.join('') === s.join('')) return true;
  for (let i = 0; i + s.length <= p.length; i++) if (s.every((w, j) => p[i + j] === w)) return true;
  return false;
}
const entryNames = (affected, software) => namesSoftware(affected?.product, software) ||
  (Array.isArray(affected?.cpes) && affected.cpes.some(cpe => { const f = cpeFields(cpe); return !!f && f[0] === 'a' && words(f[2]).join('') === words(software).join(''); }));

/** The upstream release of a distribution version: "3.6.0-r4" → "3.6.0", "2.42-r4" → "2.42"; null when it is not a dotted number. */
function upstreamRelease(version) {
  const m = /^(\d{1,9}(?:\.\d{1,9}){0,5})(?:-r\d+)?$/.exec(String(version || '').replace(/^\d+:/, ''));
  return m ? m[1] : null;
}

/**
 * The verdict of the CVE record `doc` for `software` at its upstream `release`:
 * { verdict: true | false | null, reason?, evidence? }.
 */
function upstreamVerdict(doc, software, release) {
  if (!doc?.cveMetadata) return { verdict: null, reason: MISSING };
  if (doc.cveMetadata.state === 'REJECTED') return { verdict: false, reason: 'the CVE record is rejected' };
  if (doc.cveMetadata.state !== 'PUBLISHED') return { verdict: null, reason: 'the CVE record is not published' };
  if (!release) return { verdict: null, reason: 'the installed upstream version is not a release number the record can be compared with' };
  const containers = [['cna', doc.containers?.cna], ...(Array.isArray(doc.containers?.adp) ? doc.containers.adp.map(c => ['adp', c]) : [])];
  const entries = [];
  for (const [kind, container] of containers) {
    const name = typeof container?.providerMetadata?.shortName === 'string' ? container.providerMetadata.shortName.slice(0, 64) : null;
    for (const affected of Array.isArray(container?.affected) ? container.affected : []) {
      if (!entryNames(affected, software) || !Array.isArray(affected.versions) || !affected.versions.length) continue;
      entries.push({ container: { kind, name }, vendor: affected.vendor ?? null, product: affected.product ?? null,
        versions: affected.versions, defaultStatus: affected.defaultStatus, platforms: affected.platforms });
    }
  }
  if (!entries.length) return { verdict: null, reason: `no affected entry of the record names ${software} with versions` };
  // OpenSSL before 3.0 names releases with letters (1.1.1zl), as its CNA writes them beside the dotted ranges of the
  // later lines: such a record is read under the letter scheme of product-records.js, which orders both forms.
  const LETTER = /^\d{1,8}(?:\.\d{1,8}){0,3}[a-z]{1,2}$/;
  const letters = entries.some(e => e.versions.some(v => ['version', 'lessThan', 'lessThanOrEqual'].some(k => LETTER.test(String(v?.[k] ?? '').trim()))));
  const read = letters ? entries.map(e => ({ ...e, versions: e.versions.map(letterStatement) })) : entries;
  const result = recordVerdict(letters ? letterRelease(release) : release, read);
  return { verdict: result.verdict, ...(result.reason ? { reason: result.reason } : {}), evidence: result.evidence };
}

/** The saved CVE record of an id (tracked: a prepared archive exports what was read), or undefined. */
function savedRecord(store, id) {
  const record = store.getRecord('cveproject', id);
  return record && require('./native').currentRecord(record) ? record.document : undefined;
}

/** A memoized verdict reader over the local CVE records (opened lazily, closed by `close`). */
function recordVerdicts(opts = {}) {
  let store = null;
  const memo = new Map();
  const excluded = opts.disableCveProject || (Array.isArray(opts.nativeSources) && !opts.nativeSources.includes('cveproject'));
  return {
    verdictOf(id, software, release) {
      const key = JSON.stringify([id, software, release]);
      if (memo.has(key)) return memo.get(key);
      let result;
      if (excluded) result = { verdict: null, reason: 'the CVE list is excluded by configuration' };
      else {
        store ||= require('./store').openAdvisoryStore({ cacheDir: opts.cacheDir });
        result = upstreamVerdict(savedRecord(store, id), software, release);
        if (result.reason === MISSING) result.missing = true;
      }
      memo.set(key, result);
      return result;
    },
    close() { store?.close(); store = null; },
    /** Forget what was read: the local CVE list was refreshed. */
    reset() { store?.close(); store = null; memo.clear(); },
  };
}

module.exports = { namesSoftware, upstreamRelease, upstreamVerdict, savedRecord, recordVerdicts };
