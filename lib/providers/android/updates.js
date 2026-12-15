'use strict';
const {SECURITY_PATCH_KEYS,calendarDate}=require('../../system-inventory/android/properties');
const {SOURCE,createSource}=require('./data');
const {RELEASES}=require('./index');

async function assessAndroidUpdates(distribution,options={}){
 const android=distribution?.android||{},today=new Date(options.now??Date.now()).toISOString().slice(0,10);
 const result={status:'indeterminate',complete:false,evidenceClass:'declared-patch-level',declared:{release:distribution?.versionId??null,sdk:android.sdk??null,
  securityPatch:android.securityPatch??null,vendorSecurityPatch:android.vendorSecurityPatch??null,origin:android.origin??null},
  consulted:[],matches:[],missingUpdates:[],covered:[],indeterminate:[],coverage:[],warnings:[]};
 const gap=(collector,reason,extra={})=>result.coverage.push({collector,capability:'advisories',execution:'partial',result:'indeterminate',reason,...extra});
 gap('android-vendor','Vendor and SoC applicability and vendor bulletin fixes are not assessed.');
 gap('android-kernel','Kernel/driver applicability and backports are not established by the system patch level.');
 gap('android-mainline','Active Mainline state and independent fixes are not assessed.');
 const finish=()=>{
  result.warnings=result.coverage.filter(c=>c.execution!=='completed').map(c=>({type:'dependency-coverage',capability:'advisories',reason:c.collector,source:SOURCE,message:c.reason}));
  return result;
 };
 if(distribution?.id!=='android'||!Number.isInteger(android.sdk)||!Object.hasOwn(RELEASES,android.sdk)||RELEASES[android.sdk]!==distribution.versionId||android.codename!=='REL'){
  gap(SOURCE,'Unsupported or uncertain Android release/SDK branch; stable Android 9 to 17 (SDK 28 to 37) are assessed.');return finish();
 }
 const property=(keys,value)=>Array.isArray(android.evidence)&&android.evidence.some(e=>e.partition==='system'&&keys.includes(e.key)&&e.value===String(value))&&
  android.evidence.filter(e=>keys.includes(e.key)).every(e=>e.value===String(value));
 const deviceEvidence=android.origin==='filesystem-properties'||android.origin==='adb-shell-v2'&&require('../../system-inventory/android/adb').validDeviceEvidence(android);
 const invalid=!deviceEvidence||android.schema!=='android-identity/1'||!calendarDate(android.securityPatch)||android.securityPatch>today||
  !property(['ro.build.version.release','ro.system.build.version.release'],distribution.versionId)||
  !property(['ro.build.version.sdk','ro.system.build.version.sdk'],android.sdk)||
  !property(['ro.build.version.codename','ro.system.build.version.codename'],android.codename)||
  !property(SECURITY_PATCH_KEYS,android.securityPatch)||
  !Array.isArray(android.conflicts)||android.conflicts.length>0||!Array.isArray(android.issues)||android.issues.length>0;
 if(invalid){gap(SOURCE,'Missing, invalid, future or conflicting Android identity/patch evidence.');return finish();}
 let source;
 try{source=await createSource(options).feed(android.sdk);}catch(error){if(options.signal?.aborted)throw error;source={data:null,issues:[error.message]};}
 if(source.consulted)result.consulted.push(source.consulted);
 if(!source.data){result.status='unavailable';gap(SOURCE,source.issues.join('; '),{execution:'failed'});return finish();}
 const dates=Object.keys(source.data.vulnerabilities).sort(),rows=Object.values(source.data.vulnerabilities).flat();
 result.horizon={first:dates[0],last:dates.at(-1),assessmentDate:today,reconciliation:'not-established',completeness:'unknown'};
 gap('android-feed-horizon',`Observed feed interval ${dates[0]} through ${dates.at(-1)}; bulletin reconciliation and current completeness are not established.`,{horizon:result.horizon});
 // The group arrays are sets, never positional CVE-to-ASB pairs. Conflicting fixes are kept unknown.
 const candidates=new Map();
 for(const [fixingLevel,groups] of Object.entries(source.data.vulnerabilities))for(const group of groups)for(const cve of group.cve_identifiers){
  const list=candidates.get(cve)||[];list.push({fixingLevel,...group});candidates.set(cve,list);
 }
 const missing=new Map();
 const unsupported=new Set(source.data.projection.indeterminateCves);
 for(const cve of unsupported)if(!candidates.has(cve))result.indeterminate.push({cve,source:SOURCE,reason:'unsupported-feed-record'});
 for(const [cve,groups] of candidates){
  const levels=[...new Set(groups.map(g=>g.fixingLevel))].sort(),components=[...new Set(groups.flatMap(g=>g.components))].sort();
  const severity=['critical','high','moderate','low'].find(level=>groups.some(g=>g.severity===level));
  const asbIdentifiers=[...new Set(groups.flatMap(g=>g.asb_identifiers))].sort();
  const evidence={cve,fixingLevels:levels,components,severity,asbIdentifiers,source:SOURCE,sdk:android.sdk};
  const known=components.every(c=>['system','com.google.android.modulemetadata','com.google.mainline.go.primary'].includes(c));
  if(unsupported.has(cve)||levels.length!==1||levels[0]>today||!components.includes('system')||!known){
   result.indeterminate.push({...evidence,reason:unsupported.has(cve)?'unsupported-feed-record':levels.length!==1?'conflicting-fixing-levels':levels[0]>today?'future-fixing-level':'component-applicability-unknown'});continue;
  }
  const fixingLevel=levels[0],independentChannel=components.length>1;
  if(android.securityPatch>=fixingLevel){result.covered.push({...evidence,fixingLevel,status:'covered-by-declared-level',channel:'system'});continue;}
  const key=JSON.stringify([fixingLevel,components,severity]),prior=missing.get(key);
  if(prior){prior.cves.push(cve);prior.asbIdentifiers=[...new Set([...prior.asbIdentifiers,...asbIdentifiers])];continue;}
  missing.set(key,{source:SOURCE,release:distribution.versionId,sdk:android.sdk,components,severity,fixingLevel,declaredLevel:android.securityPatch,
   status:'not-covered-by-declared-level',applicability:independentChannel?'independent-fix-unconfirmed':'system-update-coverage',
   cves:[cve],asbIdentifiers,bulletin:bulletinUrl(fixingLevel),
   evidenceClass:'declared-patch-level',exploitability:'not-established',
   reason:'Missing security-update coverage in the declared system patch level; this does not prove that the CVEs are exploitable or that individual backports are absent.'});
 }
 result.missingUpdates=[...missing.values()].sort((a,b)=>a.fixingLevel.localeCompare(b.fixingLevel));
 result.coverage.unshift({collector:SOURCE,capability:'advisories',execution:source.issues.length?'partial':'completed',
  result:result.missingUpdates.length?'missing-updates':'indeterminate',records:rows.length,rejected:source.data.projection.rejected,
  cves:new Set([...candidates.keys(),...unsupported]).size,covered:result.covered.length,notCovered:result.missingUpdates.reduce((n,g)=>n+g.cves.length,0),unknown:result.indeterminate.length,
  reason:source.issues.join('; ')||'Comparison is limited to declared system patch coverage in the observed feed.'});
 result.status=source.issues.length?'partial':result.missingUpdates.length?'missing-updates':'partial';
 return finish();
}
// Since 2026 Google files each bulletin under its year (bulletin/2026/2026-01-01); earlier ones stay at bulletin/2025-12-01.
function bulletinUrl(level){const month=level.slice(0,7),year=Number(level.slice(0,4));return `https://source.android.com/docs/security/bulletin/${year>=2026?year+'/':''}${month}-01`;}
module.exports={assessAndroidUpdates,bulletinUrl};
