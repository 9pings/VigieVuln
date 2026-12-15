'use strict';
// A Go advisory of the standard library names the packages it concerns, and in them the functions with the
// vulnerable code (OSV `affected[].ecosystem_specific.imports`, from the Go vulnerability database), with the systems
// and architectures it is limited to. A binary's version tells which release of the standard library it was built
// with; its function table (lib/codecs/binary/go-functions.js) tells which of that release's functions it contains,
// those inlined included. When the binary contains none of the functions the advisory names, the vulnerable code is
// not in it: the advisory is not reported for that binary, and a notice lists it. Without a function table, or when
// the record names no package, the version alone decides, as before.

const tables = new WeakMap();
function symbolsOf(dep, pkg) {
  const table = dep.goFunctions.standardLibrary;
  let parsed = tables.get(table);
  if (!parsed) tables.set(table, parsed = new Map());
  // The standard library vendors golang.org/x packages under vendor/: either name designates them.
  const names = [pkg, ...(/^vendor\//.test(pkg) ? [] : [`vendor/${pkg}`])].filter(name => Object.hasOwn(table, name) && typeof table[name] === 'string');
  if (!parsed.has(pkg)) parsed.set(pkg, names.length ? new Set(names.flatMap(name => table[name].split(' ')).filter(Boolean)) : null);
  return parsed.get(pkg);
}

// A build for android also compiles the files of linux, illumos those of solaris, ios those of darwin.
const IMPLIED_GOOS = {android: 'linux', illumos: 'solaris', ios: 'darwin'};

// "(*Root).Open" and "Root[T].Open" are written "Root.Open" in the function table.
const symbolName = s => String(s).replace(/\[[^\]]*\]/g, '').replace(/^\(\*([^)]*)\)/, '$1');

/**
 * What the binary's functions say of a Go standard library advisory matched by version: null when they say nothing
 * (no function table, not the standard library, a record without packages), {present:true, functions} when the binary
 * contains a function it names, {present:false, imports} when it contains none.
 */
function functionVerdict(dep, vuln) {
  if (dep?.ecosystem !== 'go' || dep.name !== 'stdlib' || !dep.goFunctions?.standardLibrary || typeof dep.goFunctions.standardLibrary !== 'object') return null;
  const affected = (vuln?.affected || []).filter(a => a?.package?.ecosystem === 'Go' && a.package.name === 'stdlib');
  const imports = [];
  for (const a of affected) {
    const list = a.ecosystem_specific?.imports;
    if (!Array.isArray(list) || !list.length || list.some(i => typeof i?.path !== 'string' || !i.path)) return null;
    imports.push(...list);
  }
  if (!imports.length) return null;
  const {goos, goarch} = dep.goFunctions, present = [], otherPlatforms = [];
  for (const entry of imports) {
    if ((goos && Array.isArray(entry.goos) && entry.goos.length && !entry.goos.includes(goos) && !entry.goos.includes(IMPLIED_GOOS[goos])) ||
      (goarch && Array.isArray(entry.goarch) && entry.goarch.length && !entry.goarch.includes(goarch))) { otherPlatforms.push(entry); continue; }
    const symbols = symbolsOf(dep, entry.path);
    if (!symbols) continue;
    if (!Array.isArray(entry.symbols) || !entry.symbols.length) { present.push(entry.path); continue; }
    for (const symbol of entry.symbols) if (symbols.has(symbolName(symbol))) present.push(`${entry.path}.${symbolName(symbol)}`);
  }
  return present.length ? {present: true, functions: present} : {present: false, imports, otherPlatforms};
}

const names = entry => (Array.isArray(entry.symbols) && entry.symbols.length ? entry.symbols.map(s => `${entry.path}.${symbolName(s)}`) : [`package ${entry.path}`]).join(', ');
const platforms = entry => [entry.goos?.length && `GOOS ${entry.goos.join('/')}`, entry.goarch?.length && `GOARCH ${entry.goarch.join('/')}`].filter(Boolean).join(', ');
function describe(dep, verdict) {
  const elsewhere = new Set(verdict.otherPlatforms || []), absent = verdict.imports.filter(entry => !elsewhere.has(entry));
  const built = [dep.goFunctions?.goos, dep.goFunctions?.goarch].filter(Boolean).join('/');
  const parts = [absent.length && `The binary contains none of: ${absent.map(names).join('; ')}.`,
    elsewhere.size && `Concerns only ${[...elsewhere].map(entry => `${platforms(entry)} (${names(entry)})`).join('; ')}; the binary is built for ${built}.`].filter(Boolean);
  const text = parts.join(' ');
  return text.length > 700 ? text.slice(0, 700) + '…' : text;
}

/** One informational notice listing the advisories set aside, one item per advisory and binary. */
function absentFunctionsNotice(items) {
  const unique = new Map();
  for (const {dep, vuln, verdict} of items) {
    const binary = dep.binaryEvidence?.binaryPath || dep.manifestPaths?.[0] || '';
    const key = JSON.stringify([dep.artifactTargetId || '', binary, vuln.id]);
    if (unique.has(key)) continue;
    unique.set(key, {id: `${vuln.id} · ${binary || 'stdlib'} (Go ${String(dep.version).replace(/^v/, '')})`,
      ...(dep.artifactTargetId ? {artifactTargetId: dep.artifactTargetId} : {}), detail: describe(dep, verdict),
      // The advisory and the component, for a reader of the JSON that matches them with other tools' findings.
      advisory: vuln.id, aliases: (vuln.aliases || []).filter(a => typeof a === 'string'),
      component: {coord: dep.coord || dep.name || 'stdlib', version: dep.version, purl: dep.purl || null, ecosystem: dep.ecosystem || 'go'}});
  }
  const list = [...unique.values()];
  return {type: 'go-functions-absent', severity: 'info', affectsCompleteness: false, count: list.length, items: list,
    message: `Go standard library advisories matched by version but not reported, as the binary contains none of the functions they name (read from its Go function table): ${list.length}.`};
}

module.exports = {functionVerdict, absentFunctionsNotice, symbolName};
