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

// An affected entry's `platforms` (free text in the CVE format: "Windows", "Linux", "x86", "64 bit", "ARM"…) against the
// installed system: `target` { os: 'linux', arch: 'x86_64' | 'aarch64' | … }. An entry is compatible when one of its
// platforms names the system or its architecture, incompatible when every platform clearly names another operating
// system or another architecture, unresolved otherwise (a platform word not understood: no verdict from that entry).
const OTHER_OS = /\b(?:windows|win32|win64|microsoft|mac ?os(?: ?x)?|os ?x|darwin|ios|ipados|watchos|tvos|android|freebsd|netbsd|openbsd|dragonfly|solaris|illumos|aix|hp-?ux|z\/?os|openvms|vms|qnx|vxworks)\b/i;
const LINUX = /\b(?:linux|gnu|unix|posix)\b/i;
// "all" and "any" alone include this system; beside another system's name they quantify it ("All Windows versions"),
// unless the text speaks of every platform or of an exception ("All platforms except Windows"): not placed.
const EVERY = /\b(?:all|any)\b/i;
const BEYOND = /\b(?:(?:all|any)(?: (?:supported|affected|available|known|major|operating|computer))* (?:platforms?|systems?|os(?:es)?)|other|others|except|excluding|excepted|but|not|non|including)\b/i;
// "All platforms except Linux": the name of this system is there to leave it out, or may be: not placed.
const NOT_LINUX = /\b(?:except|excluding|excepted|but|not|non|other than)\b.*\b(?:linux|gnu|unix|posix)\b/i;
const ARCHES = [
  // Family words ("x86", "ARM", "64 bit") are not placed: they may or may not include the installed architecture.
  ['x86_64', /^(?:x86[_-]64|amd64|x64|intel ?64)$/i],
  ['aarch64', /^(?:aarch64|arm64|armv8(?:-a)?)$/i],
  ['x86', /^(?:i[3-6]86|ia-?32)$/i],
  ['armhf', /^(?:armhf|armv7l?|armv6|arm32|armel)$/i],
  ['ppc64le', /^(?:ppc64le|ppc64|power ?\d*|powerpc(?:64)?(?:le)?)$/i],
  ['s390x', /^(?:s390x?|z ?systems?|ibm z)$/i],
  ['riscv64', /^(?:risc-?v(?:64)?)$/i],
  ['mips', /^(?:mips(?:64)?(?:el)?)$/i],
  ['sparc', /^(?:sparc(?:64)?)$/i],
  ['loongarch64', /^(?:loongarch(?:64)?)$/i],
];
// What the installed architecture also runs: 32-bit x86 code on x86_64 is not the same build, so no family is merged.
function platformFit(platforms, target = {}) {
  const list = (Array.isArray(platforms) ? platforms : []).filter(p => typeof p === 'string' && p.trim());
  if (!list.length) return 'unrestricted';
  let compatible = false, incompatible = 0;
  for (const raw of list) {
    const text = raw.trim(), arch = ARCHES.find(([, re]) => re.test(text))?.[0];
    if (arch) { if (target.arch && arch === normalArch(target.arch)) compatible = true; else if (target.arch) incompatible++; continue; }
    if (NOT_LINUX.test(text)) continue;
    if (LINUX.test(text)) { compatible = true; continue; }
    if (OTHER_OS.test(text)) { if (!EVERY.test(text) || !BEYOND.test(text)) incompatible++; continue; }
    if (EVERY.test(text)) compatible = true;
  }
  return compatible ? 'compatible' : incompatible === list.length ? 'incompatible' : 'unresolved';
}
function normalArch(arch) {
  const text = String(arch || '');
  return ARCHES.find(([name, re]) => name === text || re.test(text))?.[0] || text;
}

/**
 * The verdict of the CVE record `doc` for `software` at its upstream `release`, on the installed system `target`
 * ({ os: 'linux', arch }): { verdict: true | false | null, reason?, evidence? }.
 */
function upstreamVerdict(doc, software, release, target = { os: 'linux' }) {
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
  // Platform restrictions: an entry for another system is not this package's; one that cannot be placed decides nothing.
  const fits = entries.map(e => platformFit(e.platforms, target));
  const usable = entries.filter((e, i) => fits[i] === 'compatible' || fits[i] === 'unrestricted');
  const unresolved = entries.filter((e, i) => fits[i] === 'unresolved');
  if (!usable.length && !unresolved.length) return { verdict: false, reason: `the affected entries of the record are restricted to other platforms (${[...new Set(entries.flatMap(e => e.platforms || []))].join(', ')})` };
  if (!usable.length) return { verdict: null, reason: `the platforms of the record (${[...new Set(unresolved.flatMap(e => e.platforms || []))].join(', ')}) are not established for this system` };
  // OpenSSL before 3.0 names releases with letters (1.1.1zl), as its CNA writes them beside the dotted ranges of the
  // later lines: such a record is read under the letter scheme of product-records.js, which orders both forms.
  const LETTER = /^\d{1,8}(?:\.\d{1,8}){0,3}[a-z]{1,2}$/;
  const letters = usable.some(e => e.versions.some(v => ['version', 'lessThan', 'lessThanOrEqual'].some(k => LETTER.test(String(v?.[k] ?? '').trim()))));
  const read = letters ? usable.map(e => ({ ...e, versions: e.versions.map(letterStatement) })) : usable;
  const result = recordVerdict(letters ? letterRelease(release) : release, read);
  // An entry whose platforms could not be placed may say otherwise: only an affected verdict of the others stands.
  if (unresolved.length && result.verdict !== true)
    return { verdict: null, reason: `the platforms of an affected entry (${[...new Set(unresolved.flatMap(e => e.platforms || []))].join(', ')}) are not established for this system`, evidence: result.evidence };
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
    verdictOf(id, software, release, target = { os: 'linux' }) {
      const key = JSON.stringify([id, software, release, target?.os || null, target?.arch || null]);
      if (memo.has(key)) return memo.get(key);
      let result;
      if (excluded) result = { verdict: null, reason: 'the CVE list is excluded by configuration' };
      else {
        store ||= require('./store').openAdvisoryStore({ cacheDir: opts.cacheDir });
        result = upstreamVerdict(savedRecord(store, id), software, release, target);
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

module.exports = { namesSoftware, upstreamRelease, upstreamVerdict, platformFit, savedRecord, recordVerdicts };
