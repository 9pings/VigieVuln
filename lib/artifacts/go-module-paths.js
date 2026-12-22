'use strict';
// A Go component of an SBOM can carry its module path in two parts: the generator cut it after the host and two
// segments and put the rest in the package URL's subpath
// (pkg:golang/go.opentelemetry.io/otel/exporters@v1.37.0#otlp/otlptrace/otlptracegrpc). The module is the PURL name
// joined with the subpath, or a prefix of that down to the PURL name itself (a module path is a prefix of the import
// paths of its packages). Which one is decided before any advisory is asked, and the component is then assessed
// under that module path only, by the OSV lane and the native CVE record lane alike:
//   - a major version suffix leaves one candidate (github.com/go-jose/go-jose@v3.0.4#v3 is github.com/go-jose/go-jose/v3:
//     a v3 version cannot belong to a path without /v3, nor v0/v1 to one with it);
//   - otherwise the Go module proxy is asked, longest path first: the longest path it knows at that version is the
//     module (golang.org/x/crypto@v0.0.0-…#x509roots/fallback is the nested module golang.org/x/crypto/x509roots/fallback;
//     a subpath that is a package directory of the PURL's module leaves that module). Its answers are kept in the
//     cache and replayed offline.
// When neither decides, the advisories of every candidate are kept as undecidable comparisons, never as a finding
// under a module the component may not be, and never dropped as clean.

const MAX_SEGMENTS = 16;
const NAMESPACE = 'go-module-path';
// A module path absent at a version can be published later under a new tag; a known one stays known.
const ABSENT_TTL_MS = 30 * 24 * 3600 * 1000;
const CONCURRENCY = 6;

/** Candidate module paths behind a Go PURL subpath, longest first, without the PURL name; none without subpath. */
function candidates(dep) {
  const raw = dep?.sbomEvidence?.purl;
  if (dep?.ecosystem !== 'go' || typeof raw !== 'string' || typeof dep.name !== 'string') return [];
  const hash = raw.indexOf('#');
  if (hash < 0 || !require('./sbom').parsePurl(raw)) return [];
  let segments;
  try { segments = raw.slice(hash + 1).split('/').map(decodeURIComponent); } catch { return []; }
  segments = segments.filter(Boolean);
  if (!segments.length || segments.length > MAX_SEGMENTS || segments.some(s => s === '.' || s === '..' || /[\s\x00-\x1f\x7f]/.test(s))) return [];
  return segments.map((_, i) => [dep.name, ...segments.slice(0, segments.length - i)].join('/'));
}

// Go's rule (golang.org/x/mod/module CheckPathMajor): a path ending in /vN (N ≥ 2) holds only vN versions, a path
// without it only v0, v1 and +incompatible versions; /v0 and /v1 are not module paths. gopkg.in paths are left open.
function fitsVersion(modulePath, version) {
  const major = /^v(\d+)\.\d+\.\d+/.exec(String(version || ''))?.[1];
  if (major === undefined || modulePath.startsWith('gopkg.in/')) return true;
  const suffix = /\/v(\d+)$/.exec(modulePath)?.[1];
  if (suffix !== undefined && (suffix === '1' || suffix.startsWith('0'))) return false;
  if (/\+incompatible$/.test(version)) return suffix === undefined && Number(major) >= 2;
  return suffix === undefined ? major === '0' || major === '1' : suffix === major;
}

const escapeModule = value => value.replace(/[A-Z]/g, c => '!' + c.toLowerCase());

// Does the Go module proxy know this module path at this version? true, false, or an error for no answer.
async function proxyKnows(modulePath, version, options, cache) {
  const key = JSON.stringify([modulePath, version]);
  let saved = null;
  try { saved = cache?.get(NAMESPACE, key) || null; } catch { saved = null; }
  const usable = saved && typeof saved.value?.known === 'boolean';
  if (usable && (options.offline || saved.value.known || Date.now() - saved.fetchedAt < ABSENT_TTL_MS)) return {known: saved.value.known, cached: true};
  if (options.offline) throw Error('no saved Go module proxy answer (offline)');
  let known;
  try {
    const lookup = options.goModuleLookup || (async (module, v) => {
      const response = await require('../providers').getResource('go', 'module-info', {module: escapeModule(module), version: v}, {offline: false, fetcher: options.fetcher});
      if ([404, 410].includes(response.status)) return false;
      if (!response.ok) throw Error(`Go module proxy HTTP ${response.status}`);
      const info = await response.json();
      if (info?.Version !== v) throw Error('Go module proxy answered another version');
      return true;
    });
    known = await lookup(modulePath, version);
    if (typeof known !== 'boolean') throw Error('invalid Go module proxy answer');
  } catch (error) {
    if (usable) return {known: saved.value.known, cached: true, stale: true};
    throw error;
  }
  try { cache?.put(NAMESPACE, key, {known}, {metadata: {source: 'go-module-proxy', module: modulePath, version}}); } catch { /* the answer stays usable for this scan */ }
  return {known};
}

/**
 * The module path of each Go component with a PURL subpath, keyed like `deps`:
 * {modulePath, established:'major-version-suffix'|'go-module-proxy'} or {modulePath:null, candidates, reason}.
 */
async function resolveModulePaths(deps, options = {}) {
  const resolutions = new Map(), asked = new Map();
  let cache;
  const ask = (modulePath, version) => {
    const key = `${modulePath}\0${version}`;
    if (cache === undefined) try { cache = require('../cache/repository').createCacheRepository(options.cacheDir || require('../cache/directory').getCacheDir()); } catch { cache = null; }
    if (!asked.has(key)) asked.set(key, proxyKnows(modulePath, version, options, cache).then(r => ({ok: true, ...r}), error => ({ok: false, error})));
    return asked.get(key);
  };
  const pending = [];
  for (const [key, dep] of deps) {
    const nested = candidates(dep);
    if (!nested.length) continue;
    const all = [...nested, dep.name], fitting = all.filter(p => fitsVersion(p, dep.version));
    if (fitting.length === 1) { resolutions.set(key, {modulePath: fitting[0], established: 'major-version-suffix'}); continue; }
    if (!fitting.length) { resolutions.set(key, {modulePath: null, candidates: all, reason: `no candidate module path can hold version ${dep.version}`}); continue; }
    pending.push(async () => {
      for (const modulePath of fitting) {
        const answer = await ask(modulePath, dep.version);
        if (!answer.ok) return resolutions.set(key, {modulePath: null, candidates: fitting, reason: `the Go module proxy could not be asked about ${modulePath}@${dep.version}: ${answer.error.message}`});
        if (answer.known) return resolutions.set(key, {modulePath, established: 'go-module-proxy', ...(answer.stale ? {stale: true} : {})});
      }
      resolutions.set(key, {modulePath: null, candidates: fitting, reason: `the Go module proxy knows none of ${fitting.join(', ')} at ${dep.version}`});
    });
  }
  for (let i = 0; i < pending.length; i += CONCURRENCY) await Promise.all(pending.slice(i, i + CONCURRENCY).map(run => run()));
  return resolutions;
}

/**
 * The dependencies to ask advisories for. A component whose module is its PURL name, or that has no subpath, is
 * asked as it is; one whose module is a longer path only under that path; one whose module is undetermined under
 * every candidate, its PURL name included, for undecidable comparisons.
 */
function withModulePaths(deps, resolutions = new Map()) {
  const lookups = new Map();
  for (const [key, dep] of deps) {
    const resolution = resolutions.get(key);
    if (!resolution || resolution.modulePath === dep.name) { lookups.set(key, dep); continue; }
    for (const modulePath of resolution.modulePath ? [resolution.modulePath] : resolution.candidates)
      lookups.set(`${key}\0${modulePath}`, { ...dep, name: modulePath, goModulePathOf: key });
  }
  return lookups;
}

/**
 * Bring the matches of the module paths back to their component. Under an established module path, a match is the
 * component's finding and its evidence states the path; for an undetermined one, every advisory found under a
 * candidate is an undecidable comparison instead ({matches, undecidable}).
 */
function foldModulePaths(matches, deps, resolutions = new Map()) {
  const out = [], doubtful = new Map(), seen = new Set();
  for (const match of matches) {
    const owner = match.dep?.goModulePathOf;
    if (owner === undefined) { out.push(match); continue; }
    const dep = deps.get(owner), resolution = resolutions.get(owner);
    if (!dep || !resolution) continue;
    const id = match.cve?.sourceAdvisoryId || match.cve?.id, key = `${owner}\0${id}`;
    if (!resolution.modulePath) {
      if (!doubtful.has(key)) doubtful.set(key, {owner, id, dep, resolution, paths: []});
      if (!doubtful.get(key).paths.includes(match.dep.name)) doubtful.get(key).paths.push(match.dep.name);
      continue;
    }
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({ ...match, dep, cve: { ...match.cve, applicabilityEvidence: [...(match.cve.applicabilityEvidence || []),
      { kind: 'go-module-path', evidence: { modulePath: match.dep.name, purl: dep.sbomEvidence.purl, established: resolution.established } }] } });
  }
  const undecidable = [...doubtful.values()].map(({owner, id, dep, resolution, paths}) => ({owner, id, package: dep.sbomEvidence.purl, version: dep.version,
    ...(dep.artifactTargetId ? {artifactTargetId: dep.artifactTargetId} : {}),
    reason: `The advisory names ${paths.join(', ')}; the Go module of this component is not established: ${resolution.reason}.`}));
  return {matches: out, undecidable};
}

/**
 * Ask advisories through `query(lookups, options)` for components whose module path is decided here. A component is
 * reported consulted when its module path was, or, undetermined, when every candidate was and none had an advisory.
 */
async function queryWithModulePaths(deps, query, options = {}) {
  const resolutions = options.goModulePaths || await resolveModulePaths(deps, options), consulted = new Map();
  // checkedAt: the date of the data the lane used (lib/scan/freshness.js); the oldest is kept per owner.
  const raw = await query(withModulePaths(deps, resolutions), { ...options, onConsulted: (dep, source, version = dep.version, checkedAt) => {
    if (dep.goModulePathOf === undefined) return options.onConsulted?.(dep, source, version, checkedAt);
    const key = JSON.stringify([dep.goModulePathOf, source, version]);
    if (!consulted.has(key)) consulted.set(key, new Map());
    const prior = consulted.get(key).get(dep.name);
    consulted.get(key).set(dep.name, Number.isFinite(checkedAt) ? Math.min(prior ?? checkedAt, checkedAt) : prior ?? null);
  } });
  const {matches, undecidable} = foldModulePaths(raw, deps, resolutions);
  const doubtful = new Set(undecidable.map(u => u.owner));
  for (const [key, paths] of consulted) {
    const [owner, source, version] = JSON.parse(key), resolution = resolutions.get(owner);
    const expected = resolution.modulePath ? [resolution.modulePath] : resolution.candidates;
    const dates = [...paths.values()].filter(Number.isFinite);
    if (!doubtful.has(owner) && expected.every(p => paths.has(p))) options.onConsulted?.(deps.get(owner), source, version, dates.length ? Math.min(...dates) : undefined);
  }
  if (undecidable.length) options.onWarning?.(require('../scan/diagnostics').advisoryEvidenceDiagnostic(undecidable));
  return matches;
}

module.exports = { candidates, fitsVersion, resolveModulePaths, withModulePaths, foldModulePaths, queryWithModulePaths };
