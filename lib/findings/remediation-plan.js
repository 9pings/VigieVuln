'use strict';

// A dispatch view of existing evidence. It never resolves a dependency graph or
// treats an advisory boundary as proof that a replacement is safe.
const crypto = require('node:crypto');
const path = require('node:path');
const {euvdExploited} = require('./eu-refs');
const {projectImageCves} = require('../artifacts/cve-view');
const rank = {CRITICAL:4,HIGH:3,MEDIUM:2,LOW:1,NONE:0,UNKNOWN:0};
const unique = values => [...new Set(values.filter(v => v != null && v !== ''))];
const asArray = value => Array.isArray(value) ? value : value ? [value] : [];
const hash = value => crypto.createHash('sha256').update(JSON.stringify(value)).digest('hex').slice(0,24);
const coord = d => d.coordKey || [d.ecosystem || (d.scope === 'vendored' ? 'javascript' : 'maven'), d.namespace || d.groupId, d.name || d.artifactId].filter(Boolean).join(':');
const paths = d => unique(d.versionPaths?.[d.version] || d.manifestPaths || d.pomPaths || (d.vendoredFile ? [d.vendoredFile] : []));
const cache = new WeakMap();

// This is the only accessor for collector relationship evidence. Per-occurrence
// evidence wins over version unions; explicit unknown never falls back to scope.
function relationship(match, manifest, applicationRelations = [], dependencies = []) {
 const d = match.dep || {};
 const occurrences = (d.occurrences || []).filter(o => o.version === d.version && (!manifest || o.manifestPath === manifest));
 const declared = occurrences.length ? occurrences.flatMap(o => o.managerRelations || [o.managerRelation || 'unknown'])
  : d.managerRelations || (d.managerRelation ? [d.managerRelation] : d.versionRelations?.[d.version]);
 const kinds = unique(asArray(declared));
 // npm, Yarn, pnpm: a package the project declares is direct there, even when others of its packages use it too.
 const own = manifest && d.ecosystem === 'npm' && d.versionManifestRelations?.[d.version]?.[manifest];
 const relation = own ? own : kinds.length ? (kinds.length === 1 ? kinds[0] : 'unknown')
  : d.provenance === 'vendored' ? 'unknown' // a file found in place: nothing says what brought it
  : d.scope === 'transitive' || d.imageRole === 'transitive' ? 'transitive' : ['parent','vendored'].includes(d.scope) || ['binary','embedded'].includes(d.provenance) ? 'unknown'
  : d.provenance === 'application' || d.systemSection === 'project' || ['compile','runtime','prod','provided','system'].includes(d.scope) ? 'direct' : 'unknown';
 // A multi-version coordinate must use only the matched version's chains.
 // Two lockfiles of one scan bring the same version by their own chains.
 let chains = ((manifest && d.versionManifestChains?.[d.version]?.[manifest]) || d.versionViaPaths?.[d.version] || [...(d.viaPaths || []), ...(d.via?.length ? [d.via] : [])]).filter(p => Array.isArray(p) && p.length);
 let manifests = paths(d);
 // Source POM expansion records chains without manifest paths. Dispatch through
 // the inventoried roots' manifests, keeping roots local to each owning project.
 if (!manifests.length && !d.artifactTargetId && relation === 'transitive' && chains.length) {
  const rootPaths = new Map(unique(chains.map(p => p[0])).map(root => [root,unique(dependencies.filter(r =>
   !r.artifactTargetId && [coord(r),`${r.groupId}:${r.artifactId}`].includes(root)).flatMap(paths))]));
  manifests = unique([...rootPaths.values()].flat());
  if ([...rootPaths.values()].some(p => !p.length)) manifests.push(null);
  if (manifest) chains = chains.filter(p => rootPaths.get(p[0]).includes(manifest));
 }
 const relations = applicationRelations.filter(r => r.depCoordKey === d.coordKey && r.version === d.version && (!manifest || r.manifestPath === manifest));
 const exposures = relations.length ? relations.map(r => ({applicationId:r.applicationId, ownerComponentIds:r.ownerComponentId ? [r.ownerComponentId] : [],
  applicationRelation:r.applicationRelation, dependencyPaths:r.dependencyPath ? [r.dependencyPath] : []}))
  : match.applicationExposures?.length ? match.applicationExposures : (match.applicationIds?.length ? match.applicationIds : d.systemApplicationIds || []).map(applicationId => ({applicationId,
   ownerComponentIds:match.ownerComponentIds || [], applicationRelation:match.applicationRelation, dependencyPaths:match.dependencyPaths || []}));
 return {relation, roots:unique(chains.map(p => p[0])), chains, exposures, manifests};
}

function findingKey(m) {
 const d = m.dep || {};
 return m.findingId && !d.artifactTargetId ? m.findingId : 'rem-finding-' + hash(m.findingId ? [d.artifactTargetId,m.findingId] : [d.artifactTargetId, coord(d), d.version, paths(d), d.artifactPath, m.cve?.id]);
}
function metrics(matches) {
 const projected = projectImageCves(matches);
 // Keep the risk of advisory-only findings without inventing CVE identifiers.
 const rated = [...projected, ...matches.filter(m => m.dep?.ecosystem === 'system' && m.dep.artifactTargetId && ![m.cve?.id,...(m.cve?.aliases || []),...(m.cve?.upstream || [])].some(id => /^CVE-\d{4}-\d{4,}$/i.test(id || '')))];
 const cveIds = unique(projected.flatMap(m => /^CVE-\d{4}-\d{4,}$/i.test(m.cve?.id || '') ? [m.cve.id.toUpperCase()] :
  [m.cve?.id, ...(m.cve?.aliases || []), ...(m.cve?.upstream || [])].filter(id => /^CVE-\d{4}-\d{4,}$/i.test(id || '')).map(id => id.toUpperCase()))).sort();
 const exploited = unique(rated.filter(m => m.cve?.kev || euvdExploited(m.cve) || m.cve?.vendorEvidence?.exploited === true)
  .map(m => m.cve.id));
 // An advisory without a CVE (GHSA, MAL, a publisher's) is a vulnerability too: counted by its own identifier.
 const advisoryOnly = unique(matches.filter(m => ![m.cve?.id, ...(m.cve?.aliases || []), ...(m.cve?.upstream || [])].some(id => /^CVE-\d{4}-\d{4,}$/i.test(id || ''))).map(m => m.cve?.id));
 return {findingIds:unique(matches.map(findingKey)).sort(),sourceFindingIds:unique(matches.map(m => m.findingId)).sort(), advisoryIds:unique(matches.map(m => m.cve?.id)).sort(), cveIds, cveCount:cveIds.length,
  worstSeverity:rated.reduce((worst,m) => (rank[m.cve?.severity] || 0) > (rank[worst] || 0) ? m.cve.severity : worst, 'UNKNOWN'),
  vulnerabilityCount:cveIds.length + advisoryOnly.length, exploited:exploited.length > 0, exploitedCveIds:exploited.filter(id => cveIds.includes(id)).sort(), kev:rated.some(m => m.cve?.kev)};
}
// Exploited first, then critical; a migration off an end-of-life release or runtime comes next,
// before the other updates: it is the only change that brings back security fixes.
const tier = r => r.exploited ? 0 : r.worstSeverity === 'CRITICAL' ? 1 : r.kind === 'migration' ? 2 : 3;
const urgency = (a,b) => tier(a) - tier(b) || Number(b.exploited) - Number(a.exploited) || (rank[b.worstSeverity] || 0) - (rank[a.worstSeverity] || 0) || b.vulnerabilityCount - a.vulnerabilityCount || a.id.localeCompare(b.id);

// HTML receives separate lanes; machine exports receive the complete match list.
// Normalize both to the same active non-dev findings, plus inventoried image lanes.
function planMatches(payload) {
 return [...new Set([...(payload.cveMatches || []), ...(payload.devCveMatches || []).filter(m => m.dep?.artifactTargetId),
  ...(payload.embeddedMatches || []), ...(payload.retireMatches || [])])]
  .filter(m => !m.suppressed && !m.cpeFiltered && (!m.dep?.isDev || m.dep?.artifactTargetId));
}

// One change per owner, whatever the package or file: the whole system or image changes at once.
const SINGLE = ['image','windows-update','android-update','system-packages','reboot','migration','remove-old-kernels'];

function buildRemediationPlan(payload = {}) {
 const artifacts = payload.projectInfo?.artifacts || [];
 let view;
 const systemView = () => view ||= require('./system-summary').systemSummary(payload);
 const context = artifact => artifact?.metadata?.systemApplications || {applications:payload.applications || [],inventory:payload.applicationInventory || [],relations:payload.applicationRelations || []};
 const all = planMatches(payload);
 const deps = [...(payload.resolvedDeps?.values?.() || []), ...all.map(m => m.dep), ...(payload.outdatedResults || []).map(o => o.dep)].filter(Boolean);
 const owners = new Map(), records = new Map();
 const source = payload.projectInfo?.src;
 const pathApi = source && path.win32.isAbsolute(source) && !path.posix.isAbsolute(source) ? path.win32 : path.posix;
 const location = value => {
  if (!value || !source || !pathApi.isAbsolute(source) || !pathApi.isAbsolute(value)) return value || null;
  const relative = pathApi.relative(source,value);
  return relative === '..' || relative.startsWith('..'+pathApi.sep) || pathApi.isAbsolute(relative) ? '[external]/'+pathApi.basename(value) : relative.split(pathApi.sep).join('/') || '.';
 };
 const owner = (kind, key, name, file, parentId = null, extra = {}) => {
  const id = 'rem-owner-' + hash([kind,key,parentId]);
  if (!owners.has(id)) owners.set(id,{id,kind,name,location:location(file),parentId,...extra,changes:[],exceptions:[]});
  return owners.get(id);
 };
 const artifactOwner = a => owner(a.metadata?.reference || a.imageUpdate?.reference || /image|oci/.test(a.kind || '') ? 'image' : 'host', a.id,
  // A live host collected by `system collect /` (or with the shell collector's --hostname) is named by its host name, not "/".
  a.imageUpdate?.reference || a.metadata?.reference || a.metadata?.hostname || a.metadata?.source || require('../system-inventory/android/identity').deviceName(a.distribution) || a.id, a.metadata?.source || a.metadata?.reference,
  null,{artifactTargetId:a.id,declarations:(a.metadata?.definitions || a.metadata?.declarations || []).map(d => ({...d,path:location(d.path),file:location(d.file)}))});
 // A project found on a host has no name of its own: its manifest's, else its directory's (as the system report names it).
 const appName = (app,inventory = []) => app.name || (app.type === 'project'
  ? inventory.find(c => c.applicationId === app.id && c.kind === 'project' && c.name)?.name || (app.root && pathApi.posix.basename(String(app.root))) || app.type
  : app.type) || app.id;
 const appOwner = (app,parent,inventory) => owner('application',app.id,appName(app,inventory),app.root,parent?.id,{applicationId:app.id});
 function add(unit, kind, component, d, match, reason = null, extra = {}) {
  if (/^(embedded|binary|binary-module):/.test(component)) component = [d.ecosystem,d.namespace || d.groupId,d.name || d.artifactId].filter(Boolean).join(':') || component;
  const id = 'rem-' + hash([unit.id,kind,extra.componentId || component,d.version || null,...(extra.componentId || SINGLE.includes(kind) ? [] : [paths(d),d.artifactPath]),reason]);
  if (!records.has(id)) {
   const record = {id,ownerId:unit.id,kind,component,installed:d.version || null,location:location(d.cmsComponent?.descriptorPath || d.cmsComponent?.path || paths(d)[0] || d.artifactPath) || unit.location,
    target:null,targetStatus:'unknown',reason,...extra,_dep:d,_matches:[]};
   records.set(id,record); unit[reason ? 'exceptions' : 'changes'].push(record);
  }
  if (extra.dependencyPaths) records.get(id).dependencyPaths = [...new Map([...(records.get(id).dependencyPaths || []),...extra.dependencyPaths].map(p => [JSON.stringify(p),p])).values()];
  if (match) records.get(id)._matches.push(match);
  return records.get(id);
 }
 const exception = (unit,m,reason) => add(unit,'exception',coord(m.dep),m.dep,m,reason);
 // Without a fixed version of this package: fixed under a renamed package of the same software (Wolfi streams), only in
 // the later branches of an end-of-life release (Alpine), or no fix in the evidence.
 const noFix = m => m.cve?.renamedPackageFix ? 'fixed-in-renamed-package' : m.cve?.laterBranchFix ? 'fixed-in-later-branch-only' : m.cve?.successor?.length ? 'replaced-by-another-package'
  // "No fix" is said only when it is known: the distribution's own records, or the last published version still affected.
  : (m.dep?.ecosystem === 'system' && m.dep.manager !== 'android-apk') || m.cve?.latestRelease?.fixed === false ? 'no-published-fix-in-evidence' : 'fix-version-not-named';
 // The version to install: the last release of the installed branch when the advisories say it fixes every vulnerability of
 // the component, else the last release of all under the same condition, else the last one known, which leaves some open.
 function release(r) {
  // A module of the scanned project is its own code: what it brings is changed in its manifest, not by a newer release of it.
  if (payload.resolvedDeps?.ownModules?.has(coord(r._dep).replace(/^maven:/,''))) return {target:null,targetStatus:'own-module',latest:null};
  const own = r._matches.filter(m => (named(m.dep) === named(r._dep) || r.directFindingIds?.includes(findingKey(m))) && m.dep.version === r._dep.version);
  const known = latest(r._dep,r.componentId), last = unique(own.map(m => m.cve?.latestRelease?.version))[0] || known;
  const newer = last && last !== r._dep.version ? last : null;
  for (const key of ['branchRelease','latestRelease']) {
   const versions = unique(own.map(m => m.cve?.[key]?.version));
   if (own.length && versions.length === 1 && versions[0] !== r._dep.version && own.every(m => m.cve[key]?.fixed === true))
    return {target:versions[0],targetStatus:own.length === r._matches.length ? 'verified' : 'verified-component',latest:newer};
  }
  // Vulnerabilities no version of this package fixes, and a package that replaced it: move to that one.
  const chain = own.find(m => !m.cve?.fixVersion && m.cve?.successor?.length)?.cve.successor, next = require('./successors').successorTarget(chain);
  if (next) return {target:`${next.name} ${next.version}`,targetStatus:'successor',latest:newer,successor:chain};
  return {target:newer,targetStatus:newer ? 'latest-known' : 'unknown',latest:newer};
 }
 // An application's component carries its package name alone, a dependency its ecosystem too.
 const named = d => coord(d).replace(/^composer:/,'');
 // A version managed elsewhere (parent POM, BOM) is not in this manifest: the package's last release still is the one to look at.
 function latest(d, componentId) {
  const candidates = (payload.outdatedResults?.latestKnown || payload.outdatedResults || []).filter(o => (componentId && (o.dep.coordKey === componentId || o.dep.cmsComponent?.path && location(o.dep.cmsComponent.path) === location(paths(d)[0])) || named(o.dep) === named(d) &&
   (!paths(d).length || !d.version || paths(o.dep).some(p => location(p) === location(paths(d)[0])))) && (!d.version || o.dep.version === d.version) && o.dep.artifactTargetId === d.artifactTargetId);
  const versions = unique(candidates.map(o => o.latest));
  return versions.length === 1 ? versions[0] : null;
 }
 function dependency(unit,m,file,evidence) {
  const d = {...m.dep,manifestPaths:file ? [file] : [],pomPaths:file ? [file] : [],versionPaths:undefined};
  if (!unit.location) { exception(unit,m,'ownership-unresolved'); return; }
  if (evidence.relation === 'direct') add(unit,'dependency',coord(d),d,m);
  else if (evidence.relation === 'transitive' && evidence.roots.length) {
   for (const root of evidence.roots) {
    const candidates = deps.filter(r => [coord(r),`${r.groupId}:${r.artifactId}`].includes(root) && r.artifactTargetId === d.artifactTargetId && (r.manifestPaths || r.pomPaths || []).includes(file));
    const versions = unique(candidates.flatMap(r => (r.versions || [r.version]).filter(v => !r.versionPaths?.[v] || r.versionPaths[v].includes(file))));
    // A recorded root is usable even if its installed version was not inventoried.
    const rootDep = {...(candidates[0] || {coordKey:root,ecosystem:d.ecosystem}),version:versions.length === 1 ? versions[0] : null,manifestPaths:[file],versionPaths:undefined};
    add(unit,'dependency',root,rootDep,m,null,{dependencyPaths:evidence.chains.filter(p => p[0] === root)});
   }
  } else exception(unit,m,evidence.relation === 'transitive' ? 'no-direct-root' : 'direct-relation-unknown');
  if (!m.cve?.fixVersion) exception(unit,m,noFix(m));
 }
 for (const m of all) {
  const d = m.dep || {}, artifact = artifacts.find(a => a.id === d.artifactTargetId);
  const parent = artifact ? artifactOwner(artifact) : null;
  const {applications = [],inventory = [],relations = []} = context(artifact);
  if (d.artifactTargetId && !artifact) { exception(owner('unresolved',d.artifactTargetId,d.artifactTargetId,null),m,'ownership-unresolved'); continue; }
  if (artifact && d.manager === 'windows') {
   const update = artifact.windowsUpdates?.missingUpdates?.[0];
   if (update) add(parent,'windows-update','Windows cumulative update',d,m,null,{location:parent.location,target:update.fixedBuild || null,targetStatus:update.fixedBuild ? 'latest-known' : 'unknown',kb:update.kb,updateUrl:update.url,
    assessmentIncomplete:!artifact.windowsUpdates.coverage?.length || artifact.windowsUpdates.coverage.some(c => c.execution !== 'completed'),approximation:artifact.windowsUpdates.product?.approximation || null});
   else exception(parent,m,'target-unknown');
   continue;
  }
  if (artifact && d.manager === 'android-os') {
   const assessment=artifact.androidUpdates;
   const target=assessment?.missingUpdates?.map(u=>u.fixingLevel).sort().at(-1);
   if(target)add(parent,'android-update','Android system update',d,m,null,{location:parent.location,
    installed:assessment.declared?.securityPatch || null,target,targetStatus:'latest-known',
    assessmentIncomplete:assessment.coverage?.find(c=>c.collector==='android-security-updates')?.execution!=='completed' || !!assessment.indeterminate?.length});
   else exception(parent,m,'target-unknown');
   continue;
  }
  // One update per application, from its store, to the highest release its records name: it closes them all.
  if (artifact && d.manager === 'android-apk') {
   if (m.malicious) exception(parent,m,'known-malicious-application');
   else if (m.cve?.fixVersion) add(parent,'android-app-update',d.displayName ? `${d.displayName} (${d.name})` : d.name,d,m,null,{location:parent.location,componentId:coord(d)});
   else exception(parent,m,noFix(m));
   continue;
  }
  if (parent?.kind === 'image') {
   const update = artifact.imageUpdate;
   add(parent,'image',update?.status === 'current' || update?.branchEnded ? 'Change branch or rebuild the image' : 'Rebuild or retag image',{...d,version:update?.currentTag || artifact.metadata?.digest || artifact.metadata?.reference || null},m,null,
    {location:parent.declarations.map(d => [d.path || d.file,d.line].filter(Boolean).join(':')).filter(Boolean).join('; ') || parent.location,target:update?.status === 'available' ? update.targetReference || null : null,targetStatus:update?.status === 'available' && update.targetReference ? 'latest-known' : 'unknown',imageUpdate:update || null});
   if (!m.cve?.fixVersion) exception(parent,m,noFix(m));
   continue;
  }
  const manifests = relationship(m,null,relations,deps).manifests;
  const files = manifests.length ? manifests : [d.artifactPath || null];
  for (const file of files) {
   const evidence = relationship(m,file,relations,deps);
   if (evidence.exposures.length) {
    for (const exposure of evidence.exposures) {
     const app = applications.find(a => a.id === exposure.applicationId);
     const unit = app ? appOwner(app,parent,inventory) : owner('unresolved',exposure.applicationId,exposure.applicationId,null,parent?.id);
     if (!app) { exception(unit,m,'ownership-unresolved'); continue; }
     const components = inventory.filter(c => c.applicationId === app.id && (exposure.ownerComponentIds || []).includes(c.id));
     if (components.length) {
      if (!['direct','indirect'].includes(exposure.applicationRelation)) { exception(unit,m,'direct-relation-unknown'); continue; }
      for (const c of components) {
       const self = d.provenance === 'application' || [c.id,c.coord,'composer:'+c.coord].includes(coord(d));
       if (exposure.applicationRelation === 'direct' && !self) {
        dependency(unit,m,file,evidence);
       } else if (c.visibility === 'private' && exposure.applicationRelation !== 'direct') {
        dependency(owner('project',file || c.id,c.name || c.id,file,unit.id),m,file,evidence);
       } else {
        const componentDep = {...d,coordKey:c.coord || c.id,version:c.version,artifactPath:c.path,manifestPaths:c.path ? [c.path] : [],versionPaths:undefined};
        const change = add(unit,c.kind || 'dependency',c.name || c.coord || c.id,componentDep,m,null,{dependencyPaths:exposure.dependencyPaths,componentId:c.id});
        if (exposure.applicationRelation === 'direct') change.directFindingIds = unique([...(change.directFindingIds || []),findingKey(m)]);
        if (!m.cve?.fixVersion) exception(unit,m,noFix(m));
       }
      }
     } else if (d.provenance === 'application' && evidence.relation === 'direct') {
      add(unit,d.cmsComponent?.kind || 'core',coord(d),d,m);
      if (!m.cve?.fixVersion) exception(unit,m,noFix(m));
     }
     else dependency(unit,m,file,evidence);
    }
   } else if (parent && d.systemSection !== 'project') {
    const gesture = d.ecosystem === 'system' ? systemView().finding(m) : null;
    if (gesture?.gesture === 'reboot' && gesture.kernel?.fixInstalled) {
     // The fixed kernel is already installed: a reboot onto it closes the finding (lib/findings/system-summary.js).
     add(parent,'reboot','Reboot onto the installed kernel',{version:gesture.kernel.runningRelease},m,null,
      {location:parent.location,target:gesture.kernel.fixInstalled.release,targetStatus:'installed'});
    } else if (d.ecosystem === 'system' || d.osPackageOwners?.length) {
     // An update closes only what has a published fix: without one there is no update to make, only the exception.
     if (m.cve?.fixVersion) add(parent,'system-packages','System package updates',{version:null},m);
     else exception(parent,m,noFix(m));
    } else exception(parent,m,d.provenance === 'vendored' ? 'direct-relation-unknown' : 'no-direct-root');
   } else dependency(owner('project',file || 'unresolved',location(file) || 'Unresolved ownership',file,parent?.id),m,file,evidence);
  }
 }
 // Older kernel images installed beside the one that runs: no finding of theirs is counted
 // (lib/findings/exposure.js); one maintenance change per system removes them.
 for (const system of artifacts.length ? systemView().systems : []) {
  const old = [...(system.runningKernel?.notRunningImages || []), ...(system.runningKernel?.notRunningPackages || [])];
  const a = artifacts.find(x => x.id === system.artifactTargetId);
  if (!old.length || !a) continue;
  const parent = artifactOwner(a);
  add(parent,'remove-old-kernels','Remove the older kernels',{version:null},null,null,
   {location:parent.location,installed:`${(system.runningKernel?.notRunningImages || []).length} older kernel(s)`,target:system.runningKernel.release || null,targetStatus:'installed',
    packages:old.map(i => `${i.name} ${i.version}`)});
 }
 // Maintenance-only direct updates use the same ownership and relationship rules.
 for (const o of payload.outdatedResults || []) {
  const d = o.dep;
  if (!d || d.isDev || !o.latest || o.latest === d.version) continue;
  const a = artifacts.find(a => a.id === d.artifactTargetId), parent = a ? artifactOwner(a) : null;
  if (parent?.kind === 'image' || d.ecosystem === 'system') continue;
  const {applications = [],inventory = [],relations = []} = context(a);
  if (d.cmsComponent) {
   const app = applications.find(app => (d.systemApplicationIds || []).includes(app.id));
   if (app) {
    const component = inventory.find(c => c.applicationId === app.id && (c.id === d.coordKey || c.path === d.cmsComponent.path));
    const change = add(appOwner(app,parent,inventory),d.cmsComponent.kind,d.cmsComponent.name,d,null,null,{componentId:component?.id || d.coordKey});
    if (d.cmsComponent.descriptorPath) change.location = location(d.cmsComponent.descriptorPath);
   }
  } else for (const file of paths(d)) {
   const evidence = relationship({dep:d},file,relations);
   if (evidence.relation !== 'direct') continue;
   if ([...records.values()].some(r => !r.reason && coord(r._dep) === coord(d) && r.installed === d.version && r._dep.artifactTargetId === d.artifactTargetId && paths(r._dep).some(p => location(p) === location(file)))) continue;
   const scopes = evidence.exposures.length ? evidence.exposures : [null];
   for (const exposure of scopes) {
    const app = applications.find(app => app.id === exposure?.applicationId);
    const instance = app ? appOwner(app,parent,inventory) : parent;
    const component = inventory.find(c => c.visibility === 'private' && c.applicationId === app?.id && exposure?.ownerComponentIds?.includes(c.id));
    const unit = app && !component ? instance : owner('project',file,component?.name || location(file),file,instance?.id);
    add(unit,'dependency',coord(d),{...d,manifestPaths:[file],versionPaths:undefined},null);
   }
  }
 }
 // End of life: the change is a migration to a supported release, not an update of the branch.
 // A system's distribution, a runtime or framework a project declares, a CMS on a host. "Out of
 // active support" (security fixes still published) is not a migration.
 for (const e of payload.eolResults || []) {
  const d = e.dep;
  if (!d || d.isDev || (e.status || 'eol') !== 'eol') continue;
  const a = artifacts.find(a => a.id === d.artifactTargetId);
  // The image's own program: moving the image to a supported branch is that migration, already listed.
  const ended = a?.imageUpdate?.branchEnded;
  if (ended && e.via === 'binary-version' && ended.product === e.product && ended.cycle === e.cycle &&
   [...records.values()].some(r => r.kind === 'image' && r.imageUpdate === a.imageUpdate)) continue;
  // One migration per owner: a runtime declared in several directories concerns each of their projects.
  const units = [];
  if (d.artifactTargetId) units.push([a ? artifactOwner(a) : owner('unresolved',d.artifactTargetId,d.artifactTargetId,null),paths(d)[0] || d.manifestPath || null]);
  else {
   const files = paths(d).length ? paths(d) : [d.manifestPath || null];
   const byDir = new Map();
   for (const file of files) { const dir = file ? pathApi.dirname(location(file) || '') : null; if (!byDir.has(dir)) byDir.set(dir,file); }
   for (const [dir,file] of byDir) {
    // A runtime declared in a version file belongs to the project of the same directory.
    const unit = [...owners.values()].find(o => o.kind === 'project' && o.location && file && (o.location === location(file) || pathApi.dirname(o.location) === dir))
     || owner('project',file || 'unresolved',location(file) || 'Unresolved ownership',file,null);
    if (!units.some(([u]) => u === unit)) units.push([unit,file]);
   }
  }
  const target = e.latest || e.supportedCycle || null;
  for (const [unit,file] of units) add(unit,'migration',e.product || e.productSlug || coord(d),{...d,version:e.cycle || d.version || null},null,null,{
   location:location(file) || unit.location,target,targetStatus:target ? 'latest-known' : 'unknown',
   lifecycle:{product:e.product || null,productSlug:e.productSlug || null,cycle:e.cycle || null,installed:d.version || null,eol:e.eol || null,
    supportedCycle:e.supportedCycle || null,extendedSupport:e.extendedSupport || null,via:e.via || null}});
 }
 for (const r of records.values()) {
  const matches = r._matches;
  Object.assign(r,metrics(matches));
  if (r.kind === 'android-app-update') {
   const fixes = unique(matches.map(m => m.cve.fixVersion)).sort(require('../advisories/android-app-records').compareWritten);
   // A saved report of an earlier version holds the fixes alone.
   const closing = matches.map(m => m.cve.releaseToInstall), known = closing.every(v => v !== undefined), target = known ? unique(closing.filter(Boolean)).sort(require('../advisories/android-app-records').compareWritten).at(-1) : null;
   Object.assign(r,target ? {target,targetStatus:'verified'} : {target:fixes.at(-1),targetStatus:'unverified'});
  } else if (!r.reason && !SINGLE.includes(r.kind)) {
   Object.assign(r,release(r));
  }
  if (r.kind === 'windows-update' && !r.assessmentIncomplete && !r.approximation && matches.every(m => {
   const fixed = m.cve?.fixVersion?.split('.').map(Number), target = r.target?.split('.').map(Number);
   return fixed?.length === 4 && target?.length === 4 && fixed.slice(0,3).every((n,i) => n === target[i]) && fixed[3] <= target[3];
  })) r.targetStatus = 'verified';
  if (r.kind === 'android-update' && !r.assessmentIncomplete && matches.every(m=>
   /^\d{4}-\d{2}-\d{2}$/.test(m.cve?.fixVersion || '') && m.cve.fixVersion <= r.target)) r.targetStatus = 'verified';
  const components = new Map();
  for (const m of matches) {
   const key = JSON.stringify([coord(m.dep),m.dep.version,m.dep.artifactPath,paths(m.dep)]);
   if (!components.has(key)) components.set(key,{component:coord(m.dep),installed:m.dep.version || null,location:location(m.dep.artifactPath || paths(m.dep)[0]),
    relation:['image','system-packages','reboot'].includes(r.kind) ? 'contained' : coord(m.dep) === coord(r._dep) || r.directFindingIds?.includes(findingKey(m)) ? 'direct' : 'transitive',_matches:[]});
   components.get(key)._matches.push(m);
  }
  r.components = [...components.values()].map(c => {
   const advisories = new Map();
   for (const m of c._matches) {
    const prior = advisories.get(m.cve.id);
    advisories.set(m.cve.id,prior ? {...prior,...require('../advisories/fixes').mergeAdvisoryFixes(prior,m.cve,m.dep)} : m.cve);
   }
   const candidates = [...advisories.values()].map(a => ({advisoryId:a.id,target:a.fixVersion || null,fixConflict:a.fixConflict || null,
    historicalEvidence:a.historicalEvidence || null,vendorEvidence:a.vendorEvidence || null}));
   const result = {...c,...metrics(c._matches),advisoryCandidates:candidates}; delete result._matches; return result;
  });
  if (r.kind === 'system-packages') r.installed = r.components.length+' packages';
  // The kernel packages to remove, each with its version: the change covers them, no finding.
  if (r.kind === 'remove-old-kernels') r.components = (r.packages || []).map(p => { const [component, installed] = p.split(' '); return {component,installed:installed || null,location:r.location || null,relation:'contained',...metrics([])}; });
  if (r.kind === 'reboot' || r.kind === 'remove-old-kernels') r.relation = 'contained';
  delete r._dep; delete r._matches;
 }
 const result = [...owners.values()];
 for (const o of result) { o.changes.sort(urgency); o.exceptions.sort(urgency); }
 return {schema:'remediation/1',owners:result,summary:{owners:result.length,directChanges:result.reduce((n,o) => n+o.changes.length,0),exceptions:result.reduce((n,o) => n+o.exceptions.length,0),
  migrations:result.reduce((n,o) => n+o.changes.filter(c => c.kind === 'migration').length,0),
  reboots:result.reduce((n,o) => n+o.changes.filter(c => c.kind === 'reboot').length,0),...metrics(all)}};
}

// A scan shares its context and match objects across output payloads, although
// HTML splits them into lanes. Reuse the plan for that immutable scan snapshot.
function remediationPlan(payload = {}) {
 const key = payload.projectInfo || payload.resolvedDeps || payload.cveMatches;
 const inputs = ['resolvedDeps','outdatedResults','projectInfo','applications','applicationInventory','applicationRelations','eolResults'].map(k => payload[k]);
 const matches = planMatches(payload), prior = key && cache.get(key);
 if (prior && inputs.every((v,i) => v === prior.inputs[i]) && matches.length === prior.matches.size && matches.every(m => prior.matches.has(m))) return prior.plan;
 const plan = buildRemediationPlan(payload);
 if (key) cache.set(key,{inputs,matches:new Set(matches),plan});
 return plan;
}

module.exports = {remediationPlan,buildRemediationPlan,relationship,findingKey};
