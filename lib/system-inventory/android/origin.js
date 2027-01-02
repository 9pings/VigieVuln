'use strict';
// Where each installed application comes from, read from what Android records and nothing else: the installer is a name
// the installing side gives (`adb install -i` gives any), the initiator is the package Android saw start the installation.
// An origin is information. It is no vulnerability and no sign of malware, and it never fails the gate.
const table = require('../../../data/android-installers.json');
const STORES = new Map(table.stores.flatMap(s => [s.package, ...(s.services || [])].map(p => [p, s])));
const FILE_INSTALLERS = new Set(table.fileInstallers.map(i => i.package)), SHELL = new Set(table.shell);
const ORIGINS = Object.freeze(['factory', 'factory-updated', 'google-play', 'store', 'alternative', 'adb', 'file', 'application', 'contradictory', 'not-stated']);
// Shown one by one: what no official store is established for.
const OUTSIDE = new Set(['alternative', 'adb', 'file', 'application', 'contradictory', 'not-stated']);

// Applications are installed under /data (or adopted storage); everything else is a partition of the factory image.
function onFactoryPartition(evidence) {
 const file = String(evidence?.path || '');
 if (!file) return false;
 return file.startsWith('/') ? !/^\/(?:data|mnt|storage|sdcard)\//.test(file) : !/^(?:data|mnt|storage|sdcard)\//.test(file);
}
/** What installed the running copy: {origin, by}; `by` is the store or the package that did. */
function installation(o) {
 const installer = o?.installer || null, initiator = o?.initiator || null, store = STORES.get(installer), initiating = STORES.get(initiator);
 // A store that started the installation is established whatever name it gave: several stores may update one application.
 if (initiating) return { origin: initiating.kind, by: initiating.name };
 if (store) {
  // Android 10 and earlier record no initiator: the installer is then the only statement.
  return initiator ? { origin: 'contradictory', by: store.name } : { origin: store.kind, by: store.name, initiatorStated: false };
 }
 if (SHELL.has(initiator) || !initiator && SHELL.has(installer)) return { origin: 'adb', by: null };
 if (FILE_INSTALLERS.has(initiator) || !initiator && FILE_INSTALLERS.has(installer)) {
  const from = o.originator || (installer !== initiator && !FILE_INSTALLERS.has(installer) ? installer : null);
  return { origin: 'file', by: from };
 }
 return initiator || installer ? { origin: 'application', by: initiator || installer } : { origin: 'not-stated', by: null };
}
function originOf(evidence) {
 const o = evidence?.origin;
 if (onFactoryPartition(evidence)) return { origin: 'factory', by: null };
 const last = installation(o);
 return o?.updatedSystem ? { origin: 'factory-updated', by: last.by, update: last.origin, ...(last.initiatorStated === false ? { initiatorStated: false } : {}) } : last;
}

/** Counts by origin, and the applications no official store is established for. `deps`: the target's applications. */
function applicationOrigins(deps) {
 const factory = new Set(deps.filter(d => onFactoryPartition(d.installEvidence) || d.installEvidence?.origin?.updatedSystem).map(d => d.name));
 const counts = {}, outside = []; let initiatorNotStated = 0, updateNotStated = 0;
 for (const dep of deps) {
  const e = dep.installEvidence || {}, found = originOf(e), o = e.origin || {};
  counts[found.origin] = (counts[found.origin] || 0) + 1;
  if (found.initiatorStated === false) initiatorNotStated++;
  // Nothing recorded on the update of a factory application (the maker's own image does it): counted, not listed as from outside.
  if (found.update === 'not-stated') { updateNotStated++; continue; }
  // An updater that is itself part of the factory image (a maker's update service) is the maker's own channel.
  const makerUpdate = found.update === 'application' && factory.has(found.by);
  if (!OUTSIDE.has(found.origin) && !(OUTSIDE.has(found.update) && !makerUpdate)) continue;
  outside.push({ package: dep.name, versionName: e.versionName ?? null, versionCode: e.longVersionCode ?? e.versionCode ?? null, path: e.path || null, ...found,
   ...(e.origin ? { installer: o.installer ?? null, initiator: o.initiator ?? null, originator: o.originator ?? null, packageSource: o.packageSource ?? null } : {}),
   ...(found.by && ['application', 'file'].includes(found.update || found.origin) ? { byFactory: factory.has(found.by) } : {}) });
 }
 const rank = x => ['contradictory', 'adb', 'file', 'application', 'not-stated', 'alternative'].indexOf(x.update || x.origin);
 outside.sort((a, b) => rank(a) - rank(b) || a.package.localeCompare(b.package));
 return { total: deps.length, counts: Object.fromEntries(ORIGINS.filter(k => counts[k]).map(k => [k, counts[k]])), outside,
  stated: deps.some(d => d.installEvidence?.origin), ...(initiatorNotStated ? { initiatorNotStated } : {}), ...(updateNotStated ? { updateNotStated } : {}) };
}
module.exports = { ORIGINS, originOf, applicationOrigins, onFactoryPartition };
