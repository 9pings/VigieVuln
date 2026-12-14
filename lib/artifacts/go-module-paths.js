'use strict';
// A Go component of an SBOM can carry its module path in two parts: the generator cut it after the host and two
// segments and put the rest in the package URL's subpath
// (pkg:golang/go.opentelemetry.io/otel/exporters@v1.37.0#otlp/otlptrace/otlptracegrpc). Advisories name the module
// path. The module is the PURL name joined with the subpath, or a prefix of that (a module path is a prefix of the
// import paths of its packages); which one is not known from the SBOM. Each candidate is asked, and a finding is
// attributed to the component under the longest module path an advisory names, which the finding's evidence states.
// A parent module's advisory can therefore reach a component that belongs to a nested module of the same version
// line: the evidence says under which path, for the reader to check.

const MAX_SEGMENTS = 16;

/** Candidate module paths behind a Go PURL subpath, longest first; none for another ecosystem or without subpath. */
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

/** The dependencies to ask advisories for: each one, plus one alias per candidate module path. */
function withModulePaths(deps) {
  const lookups = new Map(deps);
  for (const [key, dep] of deps) for (const modulePath of candidates(dep))
    lookups.set(`${key}\0${modulePath}`, { ...dep, name: modulePath, goModulePathOf: key });
  return lookups;
}

/** Bring the matches of the aliases back to their component: one per advisory, under its longest module path. */
function foldModulePaths(matches, deps) {
  const out = [], best = new Map();
  for (const match of matches) {
    const owner = match.dep?.goModulePathOf;
    if (owner === undefined) { out.push(match); continue; }
    const key = `${owner}\0${match.cve?.sourceAdvisoryId || match.cve?.id}`, previous = best.get(key);
    if (!previous || match.dep.name.length > previous.dep.name.length) best.set(key, match);
  }
  // The component itself may be named by the same advisory: its own match stands, the alias adds nothing.
  const own = new Set(out.map(m => `${m.dep?.coordKey}\0${m.cve?.sourceAdvisoryId || m.cve?.id}`));
  for (const [key, match] of best) {
    const dep = deps.get(match.dep.goModulePathOf);
    if (!dep || own.has(key)) continue;
    out.push({ ...match, dep, cve: { ...match.cve, applicabilityEvidence: [...(match.cve.applicabilityEvidence || []),
      { kind: 'go-module-path', evidence: { modulePath: match.dep.name, purl: dep.sbomEvidence.purl } }] } });
  }
  return out;
}

module.exports = { candidates, withModulePaths, foldModulePaths };
