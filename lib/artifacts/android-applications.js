'use strict';
// The applications of an Android target: where each comes from, and the exact comparison of their files with the
// published lists of known malicious applications. Only the SHA-256 of a file decides: a package name is free to reuse.
const { applicationOrigins, originOf } = require('../system-inventory/android/origin');
const { LISTS } = require('../providers/app-indicators');
const { SOURCE, readLists } = require('../providers/app-indicators/data');
const { makeDepRecord } = require('../inventory/dep-record');
const COLLECTOR = 'android-known-malicious';
const KIND = { malware: 'malware', stalkerware: 'stalkerware', watchware: 'a monitoring application (watchware)' };
const day = at => at > 0 ? new Date(at).toISOString().slice(0, 10) : null;

// Each file with a hash: an application installed from a bundle has several, an image may hold several copies.
function hashedFiles(dep) {
 const e = dep.installEvidence || {};
 return (e.observations || [e]).flatMap(o => (o.files || []).map(f => ({ path: o.path ? o.path.slice(0, o.path.lastIndexOf('/') + 1) + f.name : f.name, sha256: f.sha256 })));
}
function unreadApplication(target, file) {
 // An APK whose manifest VigieVuln cannot read still has a hash; its path is then its only name.
 const dep = makeDepRecord({ ecosystem: 'system', namespace: 'android', name: file.path, version: null, manifestPath: file.path, provenance: 'declared', scope: 'runtime' });
 return { ...dep, manager: 'android-apk', artifactTargetId: target.id, coordKey: `artifact:${target.id}:${JSON.stringify(['android-apk-file', file.path])}`, artifactPath: file.path, imageRole: 'direct',
  imageSource: { category: 'system', manager: 'android-apk' }, installEvidence: { source: 'android-file', path: file.path, files: [{ name: file.path.slice(file.path.lastIndexOf('/') + 1), sha256: file.sha256 }], activeState: 'unknown', signature: 'not-verified' } };
}

// A package name Google's own applications use. The name is only what makes the log worth reading; the hash decides.
const GOOGLE_NAME = /^com\.(?:google\.|chrome\.|android\.(?:chrome|vending)$)/;
/** Which applications are, file for file, releases of Google's public log. Absence proves nothing: factory versions are rarely in it. */
async function googleReleases(apps, options) {
 const { onFactoryPartition } = require('../system-inventory/android/origin'), { readLog, findFiles } = require('../providers/android-log/data');
 const { LOGS, OPERATOR_REGION } = require('../providers/android-log'), id = Object.keys(LOGS).at(-1);
 const files = [], of = [];
 for (const dep of apps) if (GOOGLE_NAME.test(dep.name)) for (const o of dep.installEvidence?.observations || [dep.installEvidence || {}]) {
  const versionCode = o.longVersionCode ?? o.versionCode;
  for (const f of versionCode != null ? o.files || [] : []) { files.push({ sha256: f.sha256, name: dep.name, versionCode: String(versionCode) }); of.push(dep); }
 }
 // Only a factory image: its versions are not released through the log.
 if (!of.some(dep => !onFactoryPartition(dep.installEvidence))) return null;
 const base = { log: id, url: 'https://developers.google.com/android/binary_transparency' };
 if (['eu', 'us'].includes(options.distributionSourceRegion) && options.distributionSourceRegion !== OPERATOR_REGION) return { ...base, status: 'excluded' };
 const log = await readLog(id, options);
 let found;
 try { found = log.size ? findFiles(log, files) : null; } catch (error) { return { ...base, status: 'not-read', reason: error.message }; }
 if (!log.size) return { ...base, status: log.notServed ? 'not-served' : 'not-read', reason: log.error };
 const seen = new Map();
 of.forEach((dep, i) => { const s = seen.get(dep) || { files: 0, found: 0, unread: !!dep.installEvidence?.filesIncomplete }; s.files++; if (found[i]) s.found++; seen.set(dep, s); });
 const names = test => [...seen].filter(([dep, s]) => test(s, onFactoryPartition(dep.installEvidence))).map(([dep]) => dep.name).sort();
 return { ...base, status: log.current ? 'read' : 'outdated', entries: log.size, fetchedAt: new Date(log.fetchedAt).toISOString(), ...(log.error ? { reason: log.error } : {}),
  recognised: names(s => s.found === s.files && !s.unread), partly: names(s => s.found > 0 && (s.found < s.files || s.unread)), absent: names((s, factory) => !s.found && !factory), absentFactory: names((s, factory) => !s.found && factory).length };
}

async function assessAndroidApplications(target, options = {}) {
 const apps = target.deps.filter(d => d.manager === 'android-apk'), unread = target.distribution?.android?.unreadApks || [];
 if (!apps.length && !unread.length) return { summary: null, deps: [], matches: [], coverage: [], warnings: [] };
 const lists = await readLists(options), read = lists.filter(l => l.data);
 const entries = (field, key) => read.flatMap(l => (Object.hasOwn(l.data[field], key) ? l.data[field][key] : []).map(i => ({ ...l.data.names[i], list: l.list, listName: LISTS[l.list].name, listedAt: l.fetchedAt })));
 const matches = [], exact = [], names = [], deps = [], unhashed = new Set(); let compared = 0, withoutHash = 0;
 const compare = (dep, files) => {
  const found = new Map();
  for (const file of files) for (const entry of entries('files', file.sha256)) {
   const id = `${entry.kind.toUpperCase()}:${entry.key}`, known = found.get(id);
   if (known) { known.files.push(file); continue; }
   found.set(id, { ...entry, id, files: [file] });
  }
  for (const hit of found.values()) {
   const row = { package: dep.name, versionName: dep.installEvidence?.versionName ?? null, id: hit.id, name: hit.name, kind: hit.kind, list: hit.list, listName: hit.listName, listedAt: day(hit.listedAt), reference: hit.reference, files: hit.files };
   exact.push(row);
   // Monitoring software that does not hide is no malware: it is named in the report, outside the findings.
   if (hit.kind === 'watchware') continue;
   matches.push({ dep, source: SOURCE, malicious: true, confidence: 'exact', cve: { id: hit.id, malicious: true, severity: 'CRITICAL', score: null, fixVersion: null,
    summary: `Known ${hit.kind}: ${hit.name}`,
    description: `The file ${hit.files[0].path} (SHA-256 ${hit.files[0].sha256}) is exactly a file listed as ${KIND[hit.kind]} "${hit.name}" by ${hit.listName}${day(hit.listedAt) ? ` (list read on ${day(hit.listedAt)})` : ''}. Uninstall the application and treat the device as compromised.` +
     (hit.kind === 'stalkerware' ? ' Removing it may alert the person who installed it: see https://stopstalkerware.org/information-for-survivors/ first.' : ''),
    osvRefs: [...new Set([hit.reference, `https://github.com/${LISTS[hit.list].repository}`, ...(hit.kind === 'stalkerware' ? ['https://stopstalkerware.org/information-for-survivors/'] : [])].filter(Boolean))],
    vendorEvidence: { source: SOURCE, status: 'exact-file-hash', malware: hit.name, kind: hit.kind, list: hit.listName, licence: LISTS[hit.list].licence, reference: hit.reference, listedAt: day(hit.listedAt), files: hit.files } } });
  }
  return found.size > 0;
 };
 for (const dep of apps) {
  const files = hashedFiles(dep);
  // A file the device could not read was not compared: the others were.
  if (files.length) compared++;
  if (!files.length || dep.installEvidence?.filesIncomplete) { withoutHash++; unhashed.add(dep.name); }
  if (compare(dep, files)) continue;
  const same = entries('packages', dep.name);
  if (same.length) names.push({ package: dep.name, versionName: dep.installEvidence?.versionName ?? null, origin: originOf(dep.installEvidence).origin,
   listed: [...new Map(same.map(n => [n.kind + n.name, { name: n.name, kind: n.kind, list: n.list, listName: n.listName, reference: n.reference }])).values()] });
 }
 for (const file of unread) {
  const dep = unreadApplication(target, file);
  if (!file.sha256) { withoutHash++; unhashed.add(dep.name); continue; }
  compared++;
  if (compare(dep, [file])) deps.push(dep);
 }
 // A list that could not be refreshed still answers while its check counts; without it the comparison is not done.
 const asked = lists.filter(l => !l.excluded), missing = asked.filter(l => !l.current), dates = read.map(l => l.fetchedAt).filter(at => at > 0), named = all => all.map(l => LISTS[l.list].name).join(', ');
 // A proxy that does not know the lists yet is a stated limit, like an input nothing can be asked about: no failure of this scan.
 const notServed = missing.length > 0 && missing.every(l => l.notServed), offline = !!options.offline;
 const reason = !asked.length ? 'Source operator is outside the selected region or its region is not established.'
  : notServed ? `The proxy in use does not serve these lists of known malicious applications yet: ${named(missing)}.`
  : missing.length ? `Lists of known malicious applications not read: ${named(missing)}.` : 'Compared by the exact SHA-256 of each file; no match means absent from the lists consulted, not harmless.';
 const coverage = [{ collector: COLLECTOR, source: SOURCE, capability: 'advisories', count: compared,
  ...(!asked.length ? { execution: 'not-applicable', result: 'not-consulted', expected: false } : { execution: !missing.length ? 'completed' : read.length ? 'partial' : 'failed',
   result: matches.length ? 'affected' : missing.length || withoutHash ? 'indeterminate' : 'no-match' }), ...(dates.length ? { fetchedAt: Math.min(...dates) } : {}), ...(withoutHash ? { withoutHash, withoutHashNames: [...unhashed] } : {}),
  ...(read.length ? { listDates: Object.fromEntries(read.map(l => [LISTS[l.list].name, l.fetchedAt])) } : {}),
  ...(!missing.length ? {} : notServed ? { kind: 'limit' } : offline ? require('../cache/policy').savedDataNote(true, SOURCE, 'missing') : { kind: 'failure' }), reason }];
 const warnings = withoutHash ? [{ type: 'dependency-coverage', severity: 'info', kind: 'limit', capability: 'advisories', reason: 'android-applications-without-hash', count: withoutHash,
  message: `${withoutHash} application(s) without a SHA-256 were not compared with the lists of known malicious applications.` }] : [];
 const origins = applicationOrigins(apps), google = await googleReleases(apps, options);
 if (google?.recognised) for (const row of origins.outside) if (google.recognised.includes(row.package)) row.googleRelease = true;
 const summary = { schema: 'android-applications/1', ...origins, ...(google ? { google } : {}),
  known: { compared, withoutHash, exact, names, lists: lists.map(l => ({ id: l.list, name: LISTS[l.list].name, url: `https://github.com/${LISTS[l.list].repository}`, licence: LISTS[l.list].licence,
   fetchedAt: l.fetchedAt > 0 ? new Date(l.fetchedAt).toISOString() : null, files: l.data ? Object.keys(l.data.files).length : 0, status: l.excluded ? 'excluded' : l.data ? l.current ? 'read' : 'outdated' : l.notServed ? 'not-served' : 'unavailable', ...(l.error ? { error: l.error } : {}) })) } };
 return { summary, deps, matches, coverage, warnings };
}
module.exports = { assessAndroidApplications, COLLECTOR };
