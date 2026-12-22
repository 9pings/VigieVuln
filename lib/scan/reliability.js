'use strict';

const {osvPkgName, osvEcosystemFor} = require('../providers/osv/query');
const {depIdentity} = require('../advisories/native-package-match');
const {covers} = require('./freshness');

// When a report may call itself incomplete.
//
// "Incomplete" means that VigieVuln itself failed (kind 'failure'): a source or registry that
// should have answered was unreachable, refused or timed out and no current saved data covers
// what it should have said; a download, refresh or parse of data VigieVuln must read failed; a
// file it must read could not be read or parsed; one of its own limits (size, time, entries)
// truncated what it read; a lane crashed. Saved data counts as a failure only when refreshing it
// was possible and failed, or when it is older than its validity and the user asked for a
// complete result.
//
// Everything else that bounds an assessment is a limit of the input or of the sources (kind
// 'limit'): no lockfile, ranges or unknown versions, a version no source attributes anything to,
// a single advisory source, statements a record leaves undecidable, parts of a system a feed does
// not cover, components without an identity any source knows, end-of-life trackers, what the
// user's options exclude. A limit is information on what was assessed: it never sets
// summary.scanReliable to false, shows the incomplete banner, counts for --fail-on-incomplete or
// cancels a scan. Every warning keeps its kind in the JSON.
const FAILURE='failure', LIMIT='limit';
const structure = new Set(['dependency-coverage','go-coverage','unresolved-versions','no-lockfile','parse-error','missing-include','local-replace','image-scan-failed']);
const discovery = new Set(['osv-coverage','packagist-advisory-data-unknown','packagist-non-packagist-package','retire-failed']);
const ecosystems = new Set(['npm','yarn','maven','gradle','composer','pypi','go','ruby','cargo','nuget','cpp','system']);

// Warning types that state what the input declares or leaves open.
const LIMIT_TYPES = new Set(['no-lockfile','unresolved-versions','local-replace','missing-include','go-coverage','packagist-non-packagist-package']);
// Warning reasons and codes that state a limit of the input or of the sources.
const LIMIT_CAUSES = new Set([
 // Android: what the security bulletins and a declared patch level do not establish.
 'android-vendor','android-kernel','android-mainline','android-feed-horizon','android-partitions','android-app-state','android-applications',
 // A publisher SBOM: what the document itself does not establish.
 'sbom-unattached','sbom-unverified','sbom-package-unidentified','sbom-package-unsupported','sbom-version-unknown',
 'sbom-distribution-conflict','sbom-distribution-unknown','sbom-system-source-unknown',
 // Declarations whose alternatives or conditions only a build resolves.
 'conditional-versions','ambiguous-parent','dependency-relations',
 // Systems: what the distribution or the vendor publishes.
 'distribution-eol','windows-eol','windows-lifecycle-unknown','windows-nano-server','distribution-fixed-advisories-only',
 'distribution-identity-missing','boot-partitions-not-read','layer-diff-ids-undeclared','android-feed-scope','go-main-module-unversioned','image-content-unverified',
 'gradle-module-scoped-bom','system-advisory-bulk-unavailable',
 // Records whose statements cannot be evaluated for a version, or that hold nothing for it.
 'conancenter-product-configurations-undetermined','conancenter-product-records-undetermined',
 'conancenter-product-patches-not-interpreted','conancenter-product-version-not-upstream','conancenter-product-version-not-comparable',
 'osv-record-undecidable','osv-legacy-record','osv-repository-range-missing','osv-repository-no-advisory',
 // Sources the user's options exclude.
 'conancenter-product-nvd-excluded','conancenter-product-records-excluded','product-source-excluded',
]);
// C/C++ components: an identity is missing or unverifiable unless one of these says
// that VigieVuln could not obtain or read what it needed.
const CPP_FAILURES = new Set(['conancenter-product-cached-consultation-unavailable','conancenter-product-nvd-unavailable',
 'conancenter-product-consultation-stale','conancenter-product-relay-operation-unsupported','conancenter-product-records-unavailable',
 'conancenter-relay-operation-unsupported','conancenter-evidence-not-loaded','conancenter-provider-unavailable',
 'conancenter-evidence-unavailable','conancenter-evidence-stale','conancenter-cached-evidence-unavailable',
 'conancenter-relay-observation-date-missing','conancenter-patch-metadata-invalid','unreadable-declaration',
 'unreadable-package-reference','cpp-discovery-limit','exact-consultation-unavailable','incomplete-consultation']);
// Application (CMS) diagnostics. These record a failure: a plugin or provider that failed, a file
// that could not be read or parsed, advisory data that is stale or does not cover the package.
const CMS_FAILURES = new Set(['CMS_PLUGIN_FAILED','CMS_PROVIDER_FAILED','CMS_FILE_UNREADABLE','CMS_ADVISORY_STALE',
 'CMS_PACKAGE_NOT_QUERIED','CMS_PROVIDER_NOT_QUERIED','CMS_INFO_INVALID','CMS_RECIPE_LOCK_INVALID','CMS_INCOMPLETE']);
// These state what the application declares, what the user's options select, or what its advisory
// source publishes. A check with another diagnostic is a failure; a warning with another one (a
// modified core file, say) is an alert, not a statement on coverage.
const CMS_LIMITS = new Set(['CMS_VERSION_UNKNOWN','CMS_VERSION_CONFLICT','CMS_PROVIDER_UNCONFIGURED','CMS_IDENTITY_UNVERIFIED',
 'CMS_CONSTRAINT_UNSUPPORTED','CMS_LIFECYCLE_NOT_QUALIFIED','CMS_VERSION_UNCOMPARABLE','CMS_UNSUPPORTED_BRANCH','CMS_LOCKFILE_MISSING',
 'CMS_CODEC_DISABLED','CMS_ADVISORY_NOT_QUALIFIED','CMS_ADVISORY_UNATTRIBUTABLE','CMS_UNSUPPORTED_LAYOUT','CMS_PARENT_MISSING',
 'CMS_IDENTITY_CONFLICT','CMS_COMPONENT_NOT_RECOGNIZED','CMS_PUBLIC_PATH_UNMATCHED','CMS_PRIVATE_PATH_UNMATCHED','CMS_INVENTORY_ONLY',
 'CMS_PRIVATE_COMPONENT','CMS_PROVIDER_COMPONENT_UNKNOWN']);
// Coverage collectors that state a limit of the input or of the sources.
const LIMIT_COLLECTORS = new Set(['android-partitions','android-app-state','android-vendor','android-kernel','android-mainline',
 'android-feed-horizon','android-applications','android-security-updates','sbom','system-osv-vendor-scope','native-binaries',
 'native-comparisons','go-main-identity']);
// Warning types about sources: a failure only when their producer says so, a limit when it says
// the answer does not affect completeness (an entry the source does not publish).
const SOURCE_TYPES = new Set(['source-unavailable','source-stale','cms-coverage']);
const cms = code => typeof code === 'string' && code.startsWith('CMS_');
// The kind of a C/C++ "not matchable" reason; an unknown reason is a failure.
const cppReasonKind = reason => reason && !CPP_FAILURES.has(reason) ? LIMIT : FAILURE;

// The kind of a warning: 'failure', 'limit', or null for a warning that says nothing about
// what was assessed (a suppression note, an unpinned image tag, a private package list).
function warningKind(w) {
 if (!w || typeof w !== 'object') return null;
 if (w.kind === FAILURE || w.kind === LIMIT) return w.kind;
 if (cms(w.code) && (w.type === 'cms-coverage' || w.type === 'source-unavailable'))
  return CMS_FAILURES.has(w.code) ? FAILURE : CMS_LIMITS.has(w.code) ? LIMIT : null;
 if (LIMIT_TYPES.has(w.type) || LIMIT_CAUSES.has(w.reason) || LIMIT_CAUSES.has(w.code) || LIMIT_CAUSES.has(w.collector)) return LIMIT;
 if (w.ecosystem === 'cpp' && ['dependency-coverage','osv-coverage'].includes(w.type) && w.reason && !CPP_FAILURES.has(w.reason)) return LIMIT;
 // Cargo notes on declarations a resolver would settle (lib/codecs/cargo/collect.js); unreadable files are parse errors.
 if (w.ecosystem === 'cargo' && w.type === 'dependency-coverage') return LIMIT;
 const coverage = structure.has(w.type) || discovery.has(w.type) || w.type === 'scan-reliability';
 if (w.reliabilityFailure === true || (w.severity !== 'info' && w.affectsCompleteness !== false && coverage)) return FAILURE;
 return coverage || (SOURCE_TYPES.has(w.type) && (w.affectsCompleteness === false || w.severity === 'info')) ? LIMIT : null;
}
const isBlocking = w => warningKind(w) === FAILURE;
// A warning that an advisory source failed during this scan (lib/scan/reliability.js, sourceFailure).
const sourceFailed = w => ['source-unavailable','source-stale'].includes(w?.type) && w.severity !== 'info' &&
 w.affectsCompleteness !== false && warningKind(w) !== LIMIT;
// Every warning with its kind, as the JSON export writes it. A limit never carries the
// failure flag that older producers set on whole capabilities.
function classifyWarnings(warnings = []) {
 return warnings.map(w => {
  const kind = warningKind(w);
  if (!kind) return w;
  const out = {...w, kind};
  if (kind === LIMIT && out.reliabilityFailure) out.reliabilityFailure = false;
  return out;
 });
}

// The kind of a coverage check that did not complete; null for a completed one.
function checkKind(check) {
 if (!check || ['completed','not-applicable'].includes(check.execution)) return null;
 if (check.kind === FAILURE || check.kind === LIMIT) return check.kind;
 if (check.execution === 'failed') return FAILURE;
 if (check.expected === false || check.affectsCompleteness === false) return LIMIT;
 if (cms(check.diagnostic)) return CMS_LIMITS.has(check.diagnostic) ? LIMIT : FAILURE;
 if (LIMIT_COLLECTORS.has(check.collector) || LIMIT_CAUSES.has(check.reason)) return LIMIT;
 return FAILURE;
}
// A check whose failure makes the report incomplete.
function incompleteCheck(check) {
 return checkKind(check) === FAILURE && ['inventory','advisories'].includes(check.capability);
}
function coverageWarning(message, extra={}) {
 return {type:'scan-reliability', reliabilityFailure:extra.kind !== LIMIT, message,...extra};
}

// Why a package/version has fewer than two advisory sources, when the input or the
// sources explain it; null when a source that should have answered did not.
function discoveryLimit(dep, version, absent, options={}) {
 if (!version) return {reason:'version-unknown', detail:'Version not established by the input: no advisory source can be asked about it.'};
 // One source is a limit of the sources, unless a source of this scan failed: the failed one may be
 // the second source of this package (a CVE index missing offline, an unreachable Packagist).
 if (!absent.includes('OSV')) return options.sourceFailure ? null : {reason:'single-source', detail:'Assessed against OSV only: no second advisory source covers this package.'};
 // OSV excluded by the user's options: a limit when another source answered; when none did, the
 // source that should have answered failed (a Packagist outage, say).
 if (options.osv === false && absent.length === 1) return {reason:'source-excluded', detail:'OSV is excluded by the scan options or the source profile; assessed against the other advisory source.'};
 if (dep.ecosystem === 'system' && ['third-party','ambiguous'].includes(dep.packageOrigin?.status))
  return {reason:'other-vendor', detail:'Packaged by another vendor than the distribution: the distribution\'s advisories do not apply to it.'};
 // A C/C++ component without an identity OSV knows, unless VigieVuln failed to obtain the evidence that would give one.
 if (dep.ecosystem === 'cpp') {
  const cpp = dep.packageMetadata?.cpp;
  if (require('../codecs/cpp/identity').repositoryQuery(dep) || CPP_FAILURES.has(cpp?.assessment?.reason) ||
   CPP_FAILURES.has(cpp?.productAssessment?.reason)) return null;
  return {reason:'no-source-identity', detail:absent.length === 1 ? 'Assessed by product name and version; OSV knows no identity for this C/C++ component.'
   : 'No identity an advisory source knows (see the C/C++ notice for this component).'};
 }
 if (!depIdentity(dep)) return {reason:'no-source-identity', detail:'No identity an advisory source knows.'};
 return null;
}
function createDiscoveryCoverage() {
 // identity → Map(source → date of the data the coordinate was checked against, null when unknown).
 const verified = new Map(), table = new Map(), unchecked = new Map(), partial = new Map();
 // Every package/version a source must check, with the date of each check (whatever its age) or the
 // reason no source can check it: the units of the verification (lib/freshness/verification.js).
 const units = new Map();
 function recordUnit(key,dep,version,checks,exempt){
  const req=require('../freshness/requirements'),system=dep.ecosystem==='system',d=dep.distribution||{},pkg=depIdentity(dep);
  const name=system ? dep.name : pkg?.names?.[0] || dep.name || dep.artifactId || dep.coordKey;
  const prior=units.get(key);
  const merged={...(prior?.checks||{})};
  for(const [source,at] of Object.entries(checks||{})){const old=merged[source];merged[source]=old===undefined?at:old==null||at==null?(old??at):Math.max(old,at);}
  units.set(key,{id:`${name}@${version || '?'}`,kind:req.kindOf(dep.ecosystem)||dep.ecosystem,ecosystem:dep.ecosystem,name,version:version || null,
   scope:system ? [dep.manager,d.id,d.versionId].filter(Boolean).join(' ') || 'system' : pkg?.ecosystem || dep.ecosystem,
   ...(dep.artifactTargetId?{artifactTargetId:dep.artifactTargetId}:{}),checks:merged,
   ...((prior?.exempt ?? exempt) ? {exempt:prior?.exempt ?? exempt} : {})});
 }
 function identity(dep,version) {
  return JSON.stringify([dep.ecosystem==='system' ? depIdentity(dep)?.ecosystem || 'system' : osvEcosystemFor(dep),
   dep.ecosystem==='system' ? dep.name : osvPkgName(dep), String(version || ''), dep.artifactTargetId || '', dep.architecture || '']);
 }
 // checkedAt: the date of the data used (a saved entry's fetch date): the oldest one is kept.
 function consulted(dep,source,version=dep.version,checkedAt=null) {
  const key=identity(dep,version);
  if(!verified.has(key))verified.set(key,new Map());
  const sources=verified.get(key),at=Number.isFinite(checkedAt)&&checkedAt>0?checkedAt:null,prior=sources.get(source);
  sources.set(source,prior===undefined?at:prior==null||at==null?(prior??at):Math.min(prior,at));
 }
 function privateMatcher({privateDeps=[],privateMavenIds=[]}={}) {
  // Consume the existing registry classification, never infer absence from an
  // advisory miss, an authentication error, or a source outage.
  const privateVersions=new Set(privateDeps.flatMap(dep=>(dep.versions?.length ? dep.versions : [dep.version]).map(version=>identity(dep,version))));
  const privateMaven=new Set(privateMavenIds);
  return (dep,version)=>(dep.ecosystem==='cargo' && dep.cargoSource != null && !require('../codecs/cargo/parse').isPublicSource(dep.cargoSource)) || privateVersions.has(identity(dep,version)) ||
   (['maven','gradle'].includes(dep.ecosystem) &&
    (privateMaven.has(`${dep.groupId || dep.namespace}:${dep.artifactId || dep.name}`) ||
     privateMaven.has(`${dep.groupId || dep.namespace}:${dep.artifactId || dep.name}:${version}`)));
 }
 function publicDependencies(deps,privateOptions,privateOnly=false) {
  const isPrivate=privateMatcher(privateOptions),result=new Map();
  for(const [key,dep] of deps){
   const all=dep.versions?.length ? dep.versions : [dep.version];
   const versions=all.filter(v=>isPrivate(dep,v)===privateOnly);
   if(!versions.length)continue;
   result.set(key,versions.length===all.length ? dep : {...dep,versions,version:versions.includes(dep.version)?dep.version:versions[0]});
  }
  return result;
 }
 // Returns the warnings on package/version advisory discovery: one failure warning for the
 // versions a source that should have answered left without a current answer, one limit
 // warning for the versions the input or the sources leave with fewer than two sources.
 // sourceFailure: a package advisory source of this scan failed, so a missing second source may be that one.
 function assessAll(deps,{store,options={},nativeSources=[],completeSources=[],reviewed=false,privateDeps=[],privateMavenIds=[],sourceFailure=false}={}) {
  const missing = new Map(), global = new Set(completeSources), ttlMs=require('../advisories/freshness').runTtl(options.advisoryQueryTtlMs??4*3600000);
  let assessed = 0, unassessed = 0, failedUnassessed = 0;
  const native = new Set(nativeSources),isPrivate=privateMatcher({privateDeps,privateMavenIds});
  // Offline the saved data is taken as it is (stale or not); never data older than --max-advisory-age.
  const policy=require('../cache/policy'),globalAt=new Map();
  const usable = q=>q?.complete && policy.withinMaxAge(q.fetchedAt) && (options.offline || (!q.provenance?.stale && !q.provenance?.refreshFailure && !q.stale && q.fresh));
  const rawGlobalAt=new Map();
  for(const source of native) {
   const coverage=store.getSourceCoverage(source,'*',{ttlMs});
   if(usable(coverage)){global.add(source);globalAt.set(source,coverage.fetchedAt);}
   if(coverage?.complete)rawGlobalAt.set(source,Number(coverage.fetchedAt)||null);
  }
  if(native.has('cveproject')) {
   const snapshot=store.db?.prepare("SELECT fetched_at,metadata_json FROM cache_snapshots WHERE namespace='cve_lookup' AND complete=1 AND stale=0").get();
   const local=snapshot && JSON.parse(snapshot.metadata_json);
   const nativeCoverage=store.getSourceCoverage('cveproject','*',{ttlMs});
   const listAt=require('../providers/cveproject/download').cveIndexDate?.(local) ?? snapshot?.fetched_at;
   if(local?.fullArchive && local.releaseTag && nativeCoverage?.provenance?.releaseTag===local.releaseTag && policy.withinMaxAge(listAt) &&
      (options.offline || Date.now()-snapshot.fetched_at<=ttlMs)){global.add('cveproject');globalAt.set('cveproject',listAt);}
   if(local?.fullArchive && local.releaseTag && nativeCoverage?.provenance?.releaseTag===local.releaseTag)rawGlobalAt.set('cveproject',Number(listAt)||null);
  }
  for(const dep of deps.values()) {
   if(dep.scope==='parent')continue;
   // Raw binary identification is an inventory check, not a package advisory
   // query. A product/version (or a hash lookup miss) cannot establish the
   // package ecosystem required by OSV. Keep these in the unmanaged inventory.
   // Dependencies extracted from build metadata use binary-module provenance
   // and retain the normal package/version coverage requirement below.
   if(dep.provenance==='binary' || dep.ecosystem==='binary')continue;
   const versions=dep.versions?.length ? dep.versions : [dep.version];
   for(const version of versions)if(isPrivate(dep,version))recordUnit(identity(dep,version),dep,version,{},'private');
   if(versions.every(version=>isPrivate(dep,version)))continue;
   if(!ecosystems.has(dep.ecosystem)){
    recordUnit(identity(dep,dep.version),dep,dep.identity?.version || dep.version,{},'no-source');
    // An unsupported package codec does not establish inapplicability.
    const name=dep.identity?.name || dep.name || dep.artifactId || dep.coordKey;
    const version=dep.identity?.version || dep.version;
    const id=version ? `${name}@${version}` : name;
    const key=JSON.stringify([dep.ecosystem,dep.coordKey,id]);
    if(!missing.has(key)){assessed++;unassessed++;}
    missing.set(key,{id,ecosystem:dep.ecosystem,kind:LIMIT,reason:'no-source-identity',detail:'No advisory source covers this ecosystem.'});
    continue;
   }
   const pkg=depIdentity(dep);
   const sources=new Set(pkg ? global : []),sourceAt=new Map(globalAt);
   // The units' checks: every complete saved answer with its date, whatever its age (the policy judges it).
   const rawAt=new Map(pkg ? [...rawGlobalAt] : []);
   if(store && pkg) {
    for(const source of [...native,...(reviewed && ['maven','npm','yarn'].includes(dep.ecosystem)?['vigievuln']:[])]) {
     if(sources.has(source))continue;
     const queries=pkg.names.map(name=>store.getQuery({source,ecosystem:pkg.ecosystem,name,version:'*'},{ttlMs}));
     if(queries.every(usable)){sources.add(source);sourceAt.set(source,Math.min(...queries.map(q=>q.fetchedAt)));}
     if(!rawAt.has(source) && queries.length && queries.every(q=>q?.complete))rawAt.set(source,Math.min(...queries.map(q=>Number(q.fetchedAt)||0))||null);
    }
   }
   for(const version of versions) {
    if(isPrivate(dep,version))continue;
    const key=identity(dep,version), hits=verified.get(key)||new Map();
    const absent=[],id=`${pkg?.names?.[0] || dep.name}@${version || '?'}`;
    {
     const checks={...Object.fromEntries(rawAt),...Object.fromEntries(hits)};
     const req=require('../freshness/requirements'),kind=req.kindOf(dep.ecosystem);
     const satisfied=Object.keys(checks).some(s=>req.satisfies(kind,s));
     let exempt=null;
     if(!satisfied){
      const why=discoveryLimit(dep,version,['OSV','a second advisory source'],options);
      if(why)exempt=req.notCheckableReason(why.reason);
      else if(options.osv===false && (req.requirement(kind)?.anyOf||[]).every(s=>s==='osv' || (s==='cveproject' && kind==='cpp')))exempt='excluded';
      else if(dep.ecosystem==='system' && !pkg)exempt='no-source';
     }
     recordUnit(key,dep,version,checks,exempt);
    }
    if(!hits.has('osv'))absent.push('OSV');
    if(!sources.size && ![...hits.keys()].some(s=>s!=='osv'))absent.push('a second advisory source');
    assessed++;
    // The checked-coordinates table (lib/scan/freshness.js): the date of each source's check.
    if(hits.size || sources.size)table.set(key,{id,ecosystem:dep.ecosystem,...(dep.artifactTargetId?{artifactTargetId:dep.artifactTargetId}:{}),
     sources:{...Object.fromEntries([...sources].map(s=>[s,sourceAt.get(s)??null])),...Object.fromEntries(hits)}});
    if(!absent.length)continue;
    const limit=discoveryLimit(dep,version,absent,{...options,sourceFailure});
    // Assessed by the one source that exists for it (OSV alone, a product lane, a vendor's own feed): nothing is
    // missing. Only what no source could assess, or what the scan options left to one source, is stated.
    if(limit && absent.length===1 && limit.reason!=='source-excluded')continue;
    // Offline, the saved data is all there is: a version no saved answer covers is a limit of that data,
    // counted in the one freshness warning (lib/scan/freshness.js), never a failure of VigieVuln. Only a
    // source covering the package's ecosystem checks it (freshness.covers): checked by the general lanes
    // alone (the CVE list, GCVE, NVD), a distribution or language package is never checked.
    if(options.offline && !limit){
     const general=[...new Set([...hits.keys(),...sources])].filter(s=>!covers(s,dep.ecosystem)).sort(),never=general.length===[...new Set([...hits.keys(),...sources])].length;
     const system=dep.ecosystem==='system',d=dep.distribution||{};
     const scope=system ? [dep.manager,d.id,d.versionId].filter(Boolean).join(' ') || 'system' : pkg?.ecosystem || dep.ecosystem;
     (never?unchecked:partial).set(key,{id,name:system ? dep.name : pkg?.names?.[0] || dep.name,version:version || null,ecosystem:dep.ecosystem,advisoryEcosystem:scope,
      ...(dep.artifactTargetId?{artifactTargetId:dep.artifactTargetId}:{}),missing:absent,
      detail:never && general.length ? `checked only by ${general.join(', ')}, which ${general.length>1?'do':'does'} not cover ${scope}` : absent.join(' + ')});
     if(never){unassessed++;failedUnassessed++;}continue;}
    if(absent.length===2){unassessed++;if(!limit)failedUnassessed++;}
    missing.set(key,{id,ecosystem:dep.ecosystem,missing:absent,
     ...(limit ? {kind:LIMIT,reason:limit.reason,detail:limit.detail} : {kind:FAILURE,detail:absent.join(' + ')})});
   }
  }
  // Offline, nothing at all checked: no saved answer for any package. Nothing reliable can be shown.
  if(options.offline && assessed>0 && unassessed===assessed && failedUnassessed>0 && !table.size)
   for(const [key,item] of unchecked){missing.set(key,{...item,kind:FAILURE});unchecked.delete(key);}
  const sorted=[...missing].sort(([a],[b])=>a<b?-1:a>b?1:0).map(([,item])=>item);
  const failures=sorted.filter(item=>item.kind===FAILURE), limits=sorted.filter(item=>item.kind===LIMIT);
  const out=[];
  if(failures.length)out.push(coverageWarning(`Advisory discovery is incomplete for ${failures.length} package/version(s). Each requires OSV and another package advisory source.`,
   {code:'package-advisory-coverage',kind:FAILURE,count:failures.length,assessed,unassessed,
    // No advisory source assessed any package, and a source failure is among the causes: nothing reliable can be published.
    fatal:assessed>0 && unassessed===assessed && failedUnassessed>0,items:failures}));
  const excluded=limits.filter(item=>item.reason==='source-excluded').length,notAssessed=limits.length-excluded;
  if(limits.length)out.push(coverageWarning([
   ...(notAssessed ? [`${notAssessed} package/version(s) could not be assessed: no advisory source can be asked about them (unknown version or identity)`] : []),
   ...(excluded ? [`${excluded} package/version(s) were assessed against one source because the scan options exclude the other`] : [])].join('; ')+'; each is listed with the reason.',
   {code:'package-advisory-sources',kind:LIMIT,count:limits.length,assessed,unassessed,fatal:false,items:limits}));
  return out;
 }
 // One warning: the failure warning when a source failed, otherwise the limit warning.
 function assess(deps,options) {
  return assessAll(deps,options)[0] || null;
 }
 // The checked-coordinates table of every assessAll() so far, summarized (lib/scan/freshness.js).
 const sortedValues=map=>[...map].sort(([a],[b])=>a<b?-1:a>b?1:0).map(([,v])=>v);
 function freshness() { return require('./freshness').summarize(sortedValues(table),{unchecked:sortedValues(unchecked),partial:sortedValues(partial)}); }
 // The units every assessAll() so far recorded (lib/freshness/verification.js).
 function verificationUnits() { return sortedValues(units); }
 return {consulted,assess,assessAll,publicDependencies,freshness,verificationUnits};
}
// Publication policy. A scan whose failures leave gaps still publishes its report, marked
// incomplete, with every failure listed. It is cancelled only when nothing reliable can be
// shown: no dependency inventory because of a failure, or no advisory source assessed any
// package because of a failure. --fail-on-incomplete restores the strict behaviour for the
// listed capabilities. Limits never cancel and never mark a report incomplete.
function warningCapability(w) {
 if (w?.capability) return w.capability === 'sources' ? 'advisories' : w.capability;
 return structure.has(w?.type) ? 'inventory' : 'advisories';
}
function publication(warnings,{inventoryCount=null,strict=[]}={}) {
 const blockers=(warnings||[]).filter(isBlocking);
 const required=new Set((strict||[]).map(c=>c==='sources'?'advisories':c));
 const fatal=blockers.filter(w=>w.fatal===true);
 const noInventory=inventoryCount===0 && blockers.some(w=>warningCapability(w)==='inventory');
 const strictBlockers=required.size ? blockers.filter(w=>required.has(warningCapability(w))) : [];
 const cancel=fatal.length>0 || noInventory || strictBlockers.length>0;
 // The decisive gaps come first; the cancellation still names every other gap.
 const decisive=fatal.length ? fatal : noInventory ? blockers.filter(w=>warningCapability(w)==='inventory') : strictBlockers;
 return {blockers,cancel,incomplete:!cancel && blockers.length>0,
  reasons:cancel ? [...decisive,...blockers.filter(w=>!decisive.includes(w))] : []};
}
const LISTED_ITEMS=20;
function describe(warnings,lang) {
 const lines=[];
 for(const warning of warnings){
  lines.push(warning.message);
  const items=warning.items || [];
  for(const item of items.slice(0,LISTED_ITEMS))lines.push('  '+(item.id || item)+(item.detail ? ' — '+item.detail : ''));
  if(items.length>LISTED_ITEMS)lines.push('  '+(lang==='fr' ? `… et ${items.length-LISTED_ITEMS} autre(s), détaillé(s) dans le rapport` : `… and ${items.length-LISTED_ITEMS} more, listed in the report`));
 }
 return lines;
}
function incompleteNotice(blockers,lang) {
 const n=blockers.length;
 const head=lang==='fr'
  ? `Couverture incomplète : ${n} contrôle(s) en échec du fait de VigieVuln ou d'une source injoignable. Le rapport est publié et marqué incomplet ; des vulnérabilités peuvent manquer. --fail-on-incomplete traite ce cas comme un échec.`
  : `Coverage incomplete: ${n} check(s) failed in VigieVuln or at a source it could not reach. The report is published and marked incomplete; vulnerabilities may be missing. Use --fail-on-incomplete to treat this as a failure.`;
 return [...new Set([head,...describe(blockers,lang)])].join('\n');
}
function cancellation(warnings,lang) {
 const fr=lang==='fr';
 const lines=[fr ? 'Scan annulé. Aucun rapport publié.' : 'Scan cancelled. No report published.',...describe(warnings,lang)];
 return [...new Set(lines)].join('\n');
}
module.exports={FAILURE,LIMIT,createDiscoveryCoverage,isBlocking,sourceFailed,cppReasonKind,warningKind,classifyWarnings,checkKind,incompleteCheck,coverageWarning,cancellation,publication,incompleteNotice,warningCapability};
