'use strict';

// What a CVE record itself states as affected, for the runtimes and services of the image product catalogue
// (lib/artifacts/product-catalog.js) and for the ConanCenter packages of data/conancenter-cpe.json
// (lib/codecs/cpp/conancenter-products.js). An `affected` entry concerns a product only through an exact identity:
// a CPE 2.3 name of its `cpes` list whose part, vendor and product equal the catalogued CPE (or an alias), or
// its vendor/product pair equal to one the catalogue declares (`cveProduct`). A product name alone never does.
// Versions follow the CVE record format; a statement that cannot be evaluated gives no verdict, never "clean".

const KEY_PREFIX = 'cve-record:';

function cpeKey(vendorProduct, part = 'a') {
  return KEY_PREFIX + 'cpe:' + (part + ':' + vendorProduct).toLowerCase();
}
function pairKey(vendor, product) {
  return KEY_PREFIX + 'pair:' + JSON.stringify([String(vendor).toLowerCase(), String(product).toLowerCase()]);
}

// part:vendor:product of a CPE 2.3 formatted string, escapes kept as written.
function cpeFields(name) {
  if (typeof name !== 'string' || !name.startsWith('cpe:2.3:')) return null;
  const fields = [];
  let current = '';
  for (let i = 8; i < name.length && fields.length < 3; i++) {
    if (name[i] === '\\') { current += name.slice(i, i + 2); i++; continue; }
    if (name[i] === ':') { fields.push(current); current = ''; continue; }
    current += name[i];
  }
  if (fields.length < 3) fields.push(current);
  return fields.length === 3 && fields.every(Boolean) ? fields : null;
}

/** The lookup keys an affected entry carries: one per CPE 2.3 name of `cpes`, and its vendor/product pair. */
function entryIdentityKeys(affected) {
  const keys = new Set();
  for (const name of Array.isArray(affected?.cpes) ? affected.cpes : []) {
    const fields = cpeFields(name);
    if (fields) keys.add(cpeKey(fields[1] + ':' + fields[2], fields[0]));
  }
  if (typeof affected?.vendor === 'string' && affected.vendor && typeof affected?.product === 'string' && affected.product)
    keys.add(pairKey(affected.vendor, affected.product));
  return [...keys];
}

/** The lookup keys of one catalogued product: its CPE and aliases if it has one, and its declared vendor/product pairs. */
function productIdentityKeys(product) {
  if (!product?.cpe && !product?.cveProduct?.length) return [];
  return [...new Set([
    ...(product.cpe ? [product.cpe, ...(product.cpeAliases || [])] : []).map(cpe => cpeKey(cpe)),
    ...(product.cveProduct || []).map(pair => pairKey(pair.vendor, pair.product))
  ])];
}

/**
 * Every identity key of the catalogues (the runtimes and services of system scans, the ConanCenter packages of
 * data/conancenter-cpe.json and the applications of data/android-app-products.json): the CVE index keeps the
 * affected entries that carry one of them.
 */
function catalogueIdentityKeys() {
  const { catalog } = require('../artifacts/product-catalog');
  const conan = require('../providers/conancenter/products').catalog;
  const { applications } = require('./android-app-records');
  return [...new Set([...catalog.values(), ...conan.values(), ...applications.values()].flatMap(productIdentityKeys))].sort();
}

// ---- Version statements ----------------------------------------------------------------------------------
// Catalogued product versions are dotted numbers (lib/artifacts/product-advisories.js VERSION). A bound is a
// dotted number, optionally followed by a pre-release marker, which sorts before its release in the semver,
// PEP 440 and custom schemes the CNAs use (3.15.0a6, 7.4-rc1, 5.40.4-RC1). Anything else is unreadable.
const PRE_RELEASE = /^(?:a|alpha|b|beta|c|rc|pre|preview|dev)\.?\d*$/;
const ORDERED_TYPES = new Set(['', 'semver', 'custom', 'python']);

function parseBound(text) {
  if (typeof text !== 'string') return null;
  const m = /^(\d{1,9}(?:\.\d{1,9}){0,5})(?:[-.]?([A-Za-z][A-Za-z0-9.]*))?$/.exec(text.trim());
  if (!m || (m[2] && !PRE_RELEASE.test(m[2].toLowerCase()))) return null;
  return { kind: 'bound', release: m[1].split('.').map(Number), pre: m[2] ? m[2].toLowerCase() : null };
}
// "4.*": every version of that branch, as the CVE format allows in an upper bound (and the PHP CNA in a lower one).
function parseWildcard(text) {
  const m = typeof text === 'string' && /^(\d{1,9}(?:\.\d{1,9}){0,5})\.\*$/.exec(text.trim());
  return m ? { kind: 'branch', prefix: m[1].split('.').map(Number) } : null;
}
function compareRelease(a, b) {
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    const d = (a[i] || 0) - (b[i] || 0);
    if (d) return Math.sign(d);
  }
  return 0;
}
// A final release against a bound.
function compareToBound(version, bound) {
  return compareRelease(version, bound.release) || (bound.pre ? 1 : 0);
}
function compareBounds(a, b) {
  const order = compareRelease(a.release, b.release);
  if (order || a.pre === b.pre) return order;
  if (a.pre && b.pre) return null;
  return a.pre ? -1 : 1;
}
// The version's branch against a wildcard prefix: -1 below the branch, 0 inside it, 1 above it.
function compareBranch(release, prefix) {
  for (let i = 0; i < prefix.length; i++) {
    const d = (release[i] || 0) - prefix[i];
    if (d) return Math.sign(d);
  }
  return 0;
}

function lowerBound(text) {
  const wildcard = parseWildcard(text);
  return wildcard ? { kind: 'bound', release: wildcard.prefix, pre: null } : parseBound(text);
}
function upperBound(text) {
  if (typeof text === 'string' && text.trim() === '*') return { kind: 'unbounded' };
  return parseWildcard(text) || parseBound(text);
}
function belowUpper(version, upper, inclusive) {
  if (upper.kind === 'unbounded') return true;
  if (upper.kind === 'branch') return compareBranch(version, upper.prefix) <= 0;
  const order = compareToBound(version, upper);
  return inclusive ? order <= 0 : order < 0;
}

// GitHub's CNA writes ranges as constraint lists in `version` (">= 7.0.0, < 7.2.6", "< 8.2.2").
function constraintList(version, text) {
  const parts = text.split(',');
  let result = true;
  for (const part of parts) {
    const m = /^\s*(>=|<=|>|<|=)\s*(\S+)\s*$/.exec(part);
    const bound = m && parseBound(m[2]);
    if (!bound) return null;
    const order = compareToBound(version, bound);
    const holds = { '>=': order >= 0, '<=': order <= 0, '>': order > 0, '<': order < 0, '=': order === 0 }[m[1]];
    if (!holds) result = false;
  }
  return result;
}

function exactMembership(version, text) {
  if (typeof text !== 'string' || !text.trim()) return null;
  if (/[<>=]/.test(text)) return constraintList(version, text);
  const wildcard = parseWildcard(text);
  if (wildcard) return compareBranch(version, wildcard.prefix) === 0;
  const bound = parseBound(text);
  if (!bound) return null;
  if (bound.pre) return false;
  // "2.6" for 2.6.5 may name the 2.6 branch rather than the release 2.6.0: no verdict.
  if (bound.release.length < version.length && compareBranch(version, bound.release) === 0 &&
      version.slice(bound.release.length).some(Boolean)) return null;
  return compareRelease(version, bound.release) === 0;
}

/** Does one `versions` statement cover this version? true, false, or null when it cannot be evaluated. */
function statementMembership(version, statement, options = {}) {
  if (!statement || typeof statement !== 'object') return null;
  if (Array.isArray(statement.changes) && statement.changes.length) return changesMembership(version, statement);
  const type = String(statement.versionType ?? '').toLowerCase();
  if (!ORDERED_TYPES.has(type)) return null;
  if (statement.lessThan != null && statement.lessThanOrEqual != null) return null;
  const upperText = statement.lessThan ?? statement.lessThanOrEqual, inclusive = statement.lessThan == null;
  if (upperText == null) return exactMembership(version, statement.version);
  if (/[<>=,]/.test(String(statement.version))) return null;
  const lower = lowerBound(statement.version), upper = upperBound(upperText);
  // An inclusive upper bound equal to the lower bound (HackerOne's Node.js records: version 22.21.1,
  // lessThanOrEqual 22.21.1) names the last affected release, not the first one: only that release and the
  // versions above it are decided, unless the catalogue states for this CNA pair that such a statement covers
  // its release line up to that release (options.lastAffectedOfLine, checked against Node.js's own data).
  // The same records sometimes write the bound exclusive (version 24.12.0, lessThan 24.12.0): a range that holds
  // no version cannot be what was meant. Under the line reading it is read as the inclusive form; otherwise no verdict.
  if (lower && upper?.kind === 'bound' && !inclusive && compareBounds(lower, upper) === 0) {
    if (options.lastAffectedOfLine !== 'major' || upper.pre) return null;
    const line = upper.release[0] === 0 ? 2 : 1;
    if (compareBranch(version, upper.release.slice(0, line)) !== 0) return false;
    return compareToBound(version, upper) < 0 ? true : null;
  }
  if (lower && upper?.kind === 'bound' && inclusive && compareBounds(lower, upper) === 0) {
    const order = compareToBound(version, upper);
    if (options.lastAffectedOfLine === 'major' && !upper.pre) {
      // The release named is the latest one of its line when the flaw was reported, not the last affected one:
      // the releases before it in the line are affected, the later ones are not decided (the fix may come later).
      const line = upper.release[0] === 0 ? 2 : 1;
      if (compareBranch(version, upper.release.slice(0, line)) !== 0) return false;
      return order <= 0 ? true : null;
    }
    if (order > 0) return false;
    if (order === 0) return true;
    return null;
  }
  // Either readable bound can exclude the version on its own.
  if (upper && !belowUpper(version, upper, inclusive)) return false;
  if (lower && compareToBound(version, lower) < 0) return false;
  if (!lower || !upper) return null;
  if (upper.kind === 'bound') {
    const order = compareBounds(lower, upper);
    if (order === null || order > 0 || (order === 0 && !inclusive)) return null;
  } else if (upper.kind === 'branch' && compareBranch(lower.release, upper.prefix) > 0) return null;
  return true;
}

// `changes`: the range [version, upper) starts in `status` and switches at each `at`.
function changesMembership(version, statement) {
  const type = String(statement.versionType ?? '').toLowerCase();
  const start = lowerBound(statement.version), status = String(statement.status || '').toLowerCase();
  if (!ORDERED_TYPES.has(type) || !start || !['affected', 'unaffected'].includes(status) ||
      (statement.lessThan != null && statement.lessThanOrEqual != null)) return { unreadable: true };
  const upperText = statement.lessThan ?? statement.lessThanOrEqual;
  const upper = upperText == null ? { kind: 'unbounded' } : upperBound(upperText);
  if (!upper) return { unreadable: true };
  if (compareToBound(version, start) < 0 || !belowUpper(version, upper, statement.lessThan == null)) return { status: null };
  const changes = [];
  for (const change of statement.changes) {
    const at = parseBound(change?.at), next = String(change?.status || '').toLowerCase();
    if (!at || !['affected', 'unaffected'].includes(next) || compareBounds(at, start) === null || compareBounds(at, start) < 0)
      return { unreadable: true };
    changes.push({ at, status: next });
  }
  // The format asks readers to sort the changes themselves.
  for (let i = 0; i < changes.length; i++) for (let j = 0; j < changes.length; j++)
    if (i !== j && compareBounds(changes[i].at, changes[j].at) === null) return { unreadable: true };
  changes.sort((a, b) => compareBounds(a.at, b.at));
  if (changes.some((c, i) => i && compareBounds(changes[i - 1].at, c.at) === 0)) return { unreadable: true };
  let current = status, next = 0;
  while (next < changes.length && compareToBound(version, changes[next].at) >= 0) current = changes[next++].status;
  // A change to the status already in force (F5: affected from 1.5.13, unaffected at 1.26.2, unaffected at
  // 1.27.1) only makes sense if the versions before it were meant otherwise, as a second release branch
  // would be: the versions before such a change are not decided.
  if (next < changes.length && changes[next].status === current) return { unreadable: true };
  return { status: current };
}

/**
 * The status one container gives this version for the product, from the matching entries' statements and
 * their default status: 'affected', 'unaffected', 'unreadable' (a statement that may cover the version
 * cannot be evaluated) or 'unstated' (no statement covers it and the default status is unknown).
 */
function containerStatus(version, entries, options = {}) {
  const release = String(version).split('.').map(Number);
  const closed = entries.flatMap(closedAffectedRanges);
  let affected = false, unaffected = false, unreadable = false, unreadableUnaffected = false, fixed = null;
  const defaults = new Set(), matched = [], closedBelow = [];
  for (const entry of entries) {
    defaults.add(['affected', 'unaffected', 'unknown'].includes(entry.defaultStatus) ? entry.defaultStatus : 'unknown');
    for (const statement of Array.isArray(entry.versions) ? entry.versions : []) {
      const status = String(statement?.status || '').toLowerCase();
      let membership = statementMembership(release, statement, { lastAffectedOfLine: lineReading(entry, options) }), stated = status;
      // Red Hat's CNA wrote in 2016-2019 the fixed release as the one "affected" version, with no default status
      // (CVE-2017-2629: curl "7.53.0" affected, "curl before 7.53.0" in the description). Such a statement names
      // the wrong release: it decides nothing.
      if (membership === true && entry.container?.kind === 'cna' && entry.container?.name === 'redhat' && entry.defaultStatus == null &&
          statement.lessThan == null && statement.lessThanOrEqual == null && !(Array.isArray(statement.changes) && statement.changes.length))
        membership = null;
      if (membership && typeof membership === 'object') {
        if (membership.unreadable) { unreadable = true; unreadableUnaffected = true; continue; }
        if (membership.status === null) continue;
        stated = membership.status;
        membership = true;
      }
      if (membership === null) {
        // An unreadable "affected" statement cannot clear the version; an unreadable "unaffected" one
        // cannot be overruled by another statement either.
        unreadable = true;
        if (status !== 'affected') unreadableUnaffected = true;
        continue;
      }
      if (!membership) {
        if (status === 'affected' && closedRangeBelow(release, statement)) closedBelow.push(statement);
        continue;
      }
      if (stated === 'affected' && !statement.changes?.length) {
        const end = fixedByOwnRange(release, statement, closed);
        if (end) { fixed = end; continue; }
      }
      matched.push(statement);
      if (stated === 'affected') affected = true;
      else if (stated === 'unaffected') unaffected = true;
      else unreadable = true;
    }
  }
  if (affected && unaffected) return { status: 'unreadable', reason: 'the record states this version both affected and unaffected' };
  if (affected && unreadableUnaffected) return { status: 'unreadable', reason: 'an "unaffected" statement of the record cannot be evaluated' };
  if (affected) return { status: 'affected', statements: matched };
  if (unreadable) return { status: 'unreadable', reason: 'a version statement of the record cannot be evaluated' };
  if (unaffected) return { status: 'unaffected', statements: matched };
  if (fixed) return { status: 'unaffected', statements: [fixed] };
  const fallback = defaults.size === 1 ? [...defaults][0] : 'unknown';
  // PHP's CNA states defaultStatus "affected" with one closed range per branch: a release at or above the
  // end of its branch's range is then both "fixed" by that range and "affected" by default. No verdict.
  if (fallback === 'affected' && closedBelow.length)
    return { status: 'unreadable', reason: 'the default status "affected" contradicts a range of the record that ends at or below this version' };
  if (fallback === 'affected') return { status: 'affected', byDefault: true, statements: [] };
  if (fallback === 'unaffected') return { status: 'unaffected', byDefault: true, statements: [] };
  return { status: 'unstated', reason: 'no statement of the record covers this version and its default status is unknown' };
}
// F5 writes one closed range per maintained branch, then an endless one for every other (CVE-2026-113425: 1.31.0 to
// 1.31.9, 1.30.0 to 1.30.7, 0.5.33 to "*"). Read alone the last one covers the releases the first two call fixed.
function closedAffectedRanges(entry) {
  return (Array.isArray(entry.versions) ? entry.versions : []).flatMap(statement => {
    if (String(statement?.status || '').toLowerCase() !== 'affected' || statement.changes?.length || (statement.lessThan != null) === (statement.lessThanOrEqual != null)) return [];
    const lower = lowerBound(statement.version), upper = upperBound(statement.lessThan ?? statement.lessThanOrEqual);
    return lower && upper?.kind === 'bound' && compareBounds(lower, upper) < 0 ? [{ statement, lower, upper, inclusive: statement.lessThan == null }] : [];
  });
}
// The closed range that ended before this release, when it is the release's own branch or the newest one the record
// names, and the endless range started earlier: the release is fixed. Any other release stays in the endless range.
function fixedByOwnRange(release, statement, closed) {
  const lower = lowerBound(statement.version);
  if (!lower || upperBound(statement.lessThan ?? statement.lessThanOrEqual)?.kind !== 'unbounded') return null;
  const later = closed.filter(c => compareBounds(c.lower, lower) > 0);
  const newest = later.reduce((a, b) => !a || compareBounds(b.lower, a.lower) > 0 ? b : a, null);
  const own = later.find(c => !belowUpper(release, c.upper, c.inclusive) && (c === newest || (c.upper.release.length > 2 &&
    compareBranch(release, c.upper.release.slice(0, 2)) === 0 && compareBranch(c.lower.release, c.upper.release.slice(0, 2)) === 0)));
  return own ? own.statement : null;
}
// The catalogue's reading of degenerate statements for the CNA pair of this entry, if it states one.
function lineReading(entry, options) {
  if (entry.container?.kind !== 'cna') return null;
  const pair = (options.cveProduct || []).find(p => typeof p?.vendor === 'string' && typeof p?.product === 'string' &&
    p.vendor.toLowerCase() === String(entry.vendor ?? '').toLowerCase() && p.product.toLowerCase() === String(entry.product ?? '').toLowerCase());
  return pair?.lastAffectedOfLine === 'major' ? 'major' : null;
}
// An affected range whose readable upper bound the version has passed, whatever its lower bound.
function closedRangeBelow(release, statement) {
  const upperText = statement.lessThan ?? statement.lessThanOrEqual;
  const upper = upperText == null ? null : upperBound(upperText);
  return !!(upper && upper.kind !== 'unbounded' && !belowUpper(release, upper, statement.lessThan == null));
}

/**
 * The verdict of one record for a product version, from the index entries of that record (one per matching
 * affected entry, each naming its container). Affected when one container says so; not affected when a
 * container says so and no other has an unreadable statement; undetermined otherwise.
 */
function recordVerdict(version, entries, options = {}) {
  const containers = new Map();
  for (const entry of entries) {
    const name = entry.container?.kind === 'cna' ? 'cna' : 'adp:' + (entry.container?.name || 'unknown');
    if (!containers.has(name)) containers.set(name, []);
    containers.get(name).push(entry);
  }
  const statuses = [...containers].map(([name, items]) => ({ name, entries: items, ...containerStatus(version, items, options) }));
  const evidence = statuses.map(s => ({
    container: s.name === 'cna' ? 'cna' : 'adp', provider: s.entries[0].container?.name || null,
    vendor: s.entries[0].vendor ?? null, product: s.entries[0].product ?? null,
    identity: [...new Set(s.entries.flatMap(e => e.identities || []))].map(k => k.slice(KEY_PREFIX.length)),
    status: s.status === 'unstated' || s.status === 'unreadable' ? 'undetermined' : s.status,
    ...(s.byDefault ? { byDefaultStatus: true } : {}),
    ...(s.statements?.length ? { statements: s.statements.map(compactStatement) } : {}),
    ...(s.reason ? { reason: s.reason } : {}),
    ...(s.entries.some(e => e.platforms?.length) ? { platforms: [...new Set(s.entries.flatMap(e => e.platforms || []))] } : {})
  }));
  const any = status => statuses.some(s => s.status === status);
  if (any('affected')) return { verdict: true, evidence, ...(any('unaffected') ? { containersDisagree: true } : {}) };
  if (any('unreadable')) return { verdict: null, evidence, reason: statuses.find(s => s.status === 'unreadable').reason };
  if (any('unaffected')) return { verdict: false, evidence };
  return { verdict: null, evidence, reason: statuses[0]?.reason || 'no statement of the record covers this version' };
}
function compactStatement(s) {
  s = s[WRITTEN] || s;
  const out = {};
  for (const k of ['version', 'lessThan', 'lessThanOrEqual', 'status', 'versionType']) if (s[k] != null) out[k] = s[k];
  if (Array.isArray(s.changes) && s.changes.length) out.changes = s.changes;
  return out;
}

// ---- Local CVE list ----------------------------------------------------------------------------------------

/**
 * The state of the local CVE list for the record lane: whether it exists, was built from a full archive with
 * the product's identities, and is recent enough. Read from the cve_lookup snapshot, never refreshed here.
 * The product's identity keys are noted as read: a prepared project archive exports their rows (airgap-project.js).
 */
function localListState(cacheDir, product, options = {}) {
  const db = require('../cache/db').getCacheDb(cacheDir);
  const wanted = productIdentityKeys(product);
  for (const key of wanted) require('../cache/access-log').accessLog(cacheDir).cveRecordKeys.add(key);
  const snapshot = db.prepare("SELECT fetched_at,complete,stale,metadata_json FROM cache_snapshots WHERE namespace='cve_lookup'").get();
  // Offline, saved data missing or refused is a limit, folded into the scan's freshness warning.
  const policy = require('../cache/policy'), note = (state, at) => policy.savedDataNote(!!(options.offline || options.cveOffline), 'cveproject', state, at);
  if (!snapshot) return { state: 'missing', reason: 'No local CVE list: the CVE records were not read for this product.', ...note('missing') };
  let meta;
  try { meta = JSON.parse(snapshot.metadata_json); } catch { meta = {}; }
  const { isCurrentCveIndex } = require('../providers/cveproject/download');
  const indexed = new Set(Array.isArray(meta.productIdentities) ? meta.productIdentities : []);
  if (!isCurrentCveIndex({ meta }) || wanted.some(key => !indexed.has(key)))
    return { state: 'outdated', meta, reason: 'The local CVE list was indexed without this product\'s identities; refresh the CVE list.' };
  const ttlMs = require('./freshness').runTtl(options.advisoryQueryTtlMs ?? 4 * 3600000);
  const builtAt = Date.parse(meta.builtAt);
  // A project archive holds the rows of the products its preparation read, each identity key under a marker
  // ("a:" + key, as the Maven product buckets) when the list it came from held the complete archive.
  const scoped = meta.projectScoped && meta.fullArchive ? scopedCoverage(db, wanted) : null;
  // A list older than --max-advisory-age is no answer: missing, as if none were saved (an online scan refreshes it).
  const listedAt = scoped ? scoped.fetchedAt : snapshot.fetched_at;
  if (!policy.withinMaxAge(listedAt))
    return { state: 'missing', meta, reason: policy.tooOld('The local CVE list', listedAt), ...note('too-old', listedAt) };
  if (!scoped && (snapshot.complete !== 1 || snapshot.stale !== 0 || !meta.fullArchive || meta.projectScoped))
    return { state: 'partial', meta, fetchedAt: snapshot.fetched_at, builtAt,
      reason: 'The local CVE list does not hold the complete CVE archive; records absent from it were not read.' };
  const fetchedAt = scoped ? scoped.fetchedAt : snapshot.fetched_at;
  // Online, a list past the run's max-age is refreshed whatever the TTL: its check would not count (used if the refresh fails).
  if (!options.offline && (!(Date.now() - fetchedAt <= ttlMs) || policy.pastMaxAge(fetchedAt, Date.now(), 'cveproject')))
    return { state: 'stale', meta, fetchedAt, builtAt, reason: 'The local CVE list is older than the advisory TTL and was not refreshed.' };
  return { state: 'complete', meta, fetchedAt, builtAt };
}
// The oldest observation of the markers that cover every identity key of a product, or null when one is missing or stale.
function scopedCoverage(db, keys) {
  const marker = db.prepare("SELECT fetched_at,stale FROM cache_entries WHERE namespace='airgap-cve-index' AND key=?");
  let fetchedAt = Infinity;
  for (const key of keys) {
    const row = marker.get('a:' + key);
    if (!row || row.stale !== 0) return null;
    fetchedAt = Math.min(fetchedAt, row.fetched_at);
  }
  return keys.length ? { fetchedAt } : null;
}

// OpenSSL before 3.0 names its releases with letters (1.1.1 < 1.1.1t < 1.1.1za < 1.1.1zk), which a ConanCenter
// entry declares (versionScheme letter-suffix) and the OpenSSL CNA writes the same way (`version 1.1.1,
// lessThan 1.1.1zk`, or each release listed alone). Under that scheme a version or bound, with or without
// letters, is read as its release padded to four numbers followed by the rank of its letters ('' < a < ab <
// b < … < z < za < zz, as the ConanCenter lane orders them), so the dotted reading above orders it and `1.1.1`
// names the release 1.1.1, not its line; anything else is read as written, and what is unreadable stays so.
const LETTERS = /^(\d{1,8}(?:\.\d{1,8}){0,3})([a-z]{0,2})$/;
const WRITTEN = Symbol('written');
function letterRelease(text) {
  const m = typeof text === 'string' && LETTERS.exec(text.trim());
  if (!m) return text;
  const release = m[1].split('.');
  while (release.length < 4) release.push('0');
  const rank = m[2] ? (m[2].charCodeAt(0) - 96) * 27 + (m[2].length > 1 ? m[2].charCodeAt(1) - 96 : 0) : 0;
  return [...release, rank].join('.');
}
function letterStatement(statement) {
  if (!statement || typeof statement !== 'object') return statement;
  const out = { ...statement, [WRITTEN]: statement };
  for (const k of ['version', 'lessThan', 'lessThanOrEqual']) if (out[k] != null) out[k] = letterRelease(out[k]);
  if (Array.isArray(out.changes)) out.changes = out.changes.map(c => c && typeof c === 'object' ? { ...c, at: letterRelease(c.at) } : c);
  return out;
}

/**
 * Read the CVE records that concern a catalogued product, through the local index, and evaluate one version.
 * Returns the records concerned with their verdicts; never consults the network.
 */
function assessProductRecords(index, product, version) {
  const letters = product.scheme?.id === 'letter-suffix';
  const byRecord = new Map();
  for (const key of productIdentityKeys(product)) {
    for (const entry of index.byProductRecord?.[key] || []) {
      // Only projections written by the record lane carry this marker (the SQLite bucket is shared with Maven rows).
      if (entry?.recordLane !== 1 || typeof entry.id !== 'string') continue;
      const slot = JSON.stringify([entry.container?.kind, entry.container?.name, entry.entry]);
      if (!byRecord.has(entry.id)) byRecord.set(entry.id, new Map());
      const entries = byRecord.get(entry.id);
      const previous = entries.get(slot);
      entries.set(slot, previous ? { ...previous, identities: [...new Set([...previous.identities, key])] } : { ...entry, identities: [key] });
    }
  }
  const results = [];
  for (const [id, entries] of [...byRecord].sort(([a], [b]) => a.localeCompare(b, 'en', { numeric: true }))) {
    const list = [...entries.values()];
    const read = letters ? list.map(e => ({ ...e, versions: Array.isArray(e.versions) ? e.versions.map(letterStatement) : e.versions })) : list;
    results.push({ id, record: list[0], ...recordVerdict(letters ? letterRelease(version) : version, read, { cveProduct: product.cveProduct }) });
  }
  return results;
}

module.exports = {
  KEY_PREFIX, WRITTEN, cpeKey, pairKey, cpeFields, entryIdentityKeys, productIdentityKeys, catalogueIdentityKeys,
  parseBound, statementMembership, containerStatus, recordVerdict, localListState, assessProductRecords, letterRelease, letterStatement
};
