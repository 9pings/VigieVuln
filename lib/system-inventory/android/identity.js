'use strict';
const fs=require('node:fs'),path=require('node:path');
const {PARTITIONS,SECURITY_PATCH_KEYS,readProperties,calendarDate}=require('./properties');
const {makeDepRecord}=require('../../inventory/dep-record');

async function collectAndroidIdentity(root,options={}){
 // As with Windows identity, a Linux root carrying Android files stays Linux: an os-release decides, unless it
 // names Android itself (the build properties then say which Android).
 for(const p of ['etc/os-release','usr/lib/os-release']){
  const file=path.join(root,p);if(!fs.lstatSync(file,{throwIfNoEntry:false})?.isFile())continue;
  let text='';try{text=fs.readFileSync(file,'utf8').slice(0,65536);}catch{}
  if(!/^ID=["']?android["']?\s*$/mi.test(text))return null;
  break;
 }
 const evidence=[],files=[],issues=[];
 const candidates=PARTITIONS.flatMap(partition=>['build.prop','etc/build.prop',...(['vendor','odm'].includes(partition)?['default.prop']:[])].map(file=>({partition,path:partition+'/'+file})));
 // These are Android mount layouts, not a recursive search for unrelated backups.
 candidates.push(...candidates.map(source=>({...source,path:'system/'+source.path})));
 candidates.unshift({partition:null,path:'build.prop'},{partition:null,path:'etc/build.prop'});
 for(const source of candidates){
  try{
   const read=readProperties(root,source.path,source.partition);if(!read)continue;
   // A standalone partition's root build.prop is mapped by its property namespace.
   let partition=source.partition;
   if(!partition){
    const named=PARTITIONS.filter(p=>read.evidence.some(e=>e.key.startsWith('ro.'+p+'.build.')));
    partition=named.length===1?named[0]:read.evidence.some(e=>e.key.startsWith('ro.build.'))?'system':'unknown';
   }
   evidence.push(...read.evidence.map(e=>({...e,partition})));
   files.push({partition,path:source.path,sha256:read.sha256,status:read.malformed?'partial':'read',malformed:read.malformed});
   if(read.malformed)issues.push(`${source.path}: ${read.malformed} malformed property line(s)`);
  }catch(error){files.push({...source,status:'unreadable'});issues.push(`${source.path}: ${error.code?'property read failed ('+error.code+')':error.message}`);}
 }
 if(!files.length){require('./formats').refuseDirectory(root);return null;}
 const result=identityFromEvidence(evidence,files,issues,options);
 // A standalone partition owns its tree. A root/partition set owns only known system paths.
 result.ownedDirectories=files.some(f=>['build.prop','etc/build.prop'].includes(f.path)&&f.status!=='unreadable'&&f.partition!=='unknown')
  ? ['.'] : [...PARTITIONS,'apex','data/app','data/dalvik-cache','META-INF/com/google/android'];
 return result;
}

function identityFromEvidence(evidence,files,issues,options={}){
 const conflicts=[];
 function field(name,keys){
  const sources=evidence.filter(e=>keys.includes(e.key)),values=[...new Set(sources.map(e=>e.value))];
  if(values.length>1){conflicts.push({field:name,values,evidence:sources});return null;}
  return values[0]||null;
 }
 const release=field('release',['ro.build.version.release','ro.system.build.version.release']);
 const sdkText=field('sdk',['ro.build.version.sdk','ro.system.build.version.sdk']);
 const sdk=/^[1-9]\d{0,2}$/.test(sdkText||'')?Number(sdkText):null;
 const codename=field('codename',['ro.build.version.codename','ro.system.build.version.codename']);
 const declaredPatch=field('securityPatch',SECURITY_PATCH_KEYS);
 const securityPatch=evidence.some(e=>e.partition==='system'&&SECURITY_PATCH_KEYS.includes(e.key))?declaredPatch:null;
 const vendorSecurityPatch=field('vendorSecurityPatch',['ro.vendor.build.security_patch','ro.vendor.build.version.security_patch']);
 // The system partition of a recent device is a generic one with its own fingerprint: the build's is that of the device.
 const fingerprint=field('fingerprint',[evidence.some(e=>e.key==='ro.build.fingerprint')?'ro.build.fingerprint':'ro.system.build.fingerprint']);
 const fingerprintRelease=fingerprint?.match(/^[^/]+\/[^/]+\/[^:]+:([^/]+)\//)?.[1];
 if(fingerprintRelease&&release&&fingerprintRelease!==release)issues.push('fingerprint release differs from release properties; compatibility fingerprints do not establish OS or manufacturer identity');
 const today=new Date(options.now??Date.now()).toISOString().slice(0,10);
 for(const [key,value] of Object.entries({securityPatch,vendorSecurityPatch}))if(value&&(!calendarDate(value)||value>today))issues.push(`${key}: invalid or future patch level`);
 if(!release||!sdk)issues.push('missing or invalid Android release/SDK');
 if(!securityPatch)issues.push('missing or conflicting system security patch level');
 if(conflicts.length)issues.push('conflicting Android identity properties');
 const partitions=PARTITIONS.map(partition=>({partition,files:files.filter(f=>f.partition===partition),status:files.some(f=>f.partition===partition&&f.status!=='unreadable')?'observed':'not-observed'}));
 const android={schema:'android-identity/1',sdk,securityPatch,vendorSecurityPatch,fingerprint,codename,
  origin:options.origin||'filesystem-properties',inputScope:options.inputScope||'supplied-filesystem',activeState:options.activeState||'unknown',slot:options.slot||null,kernel:null,
  evidence,files,partitions,conflicts,issues};
 const distribution={id:'android',name:'Android',versionId:release,codename,idLike:null,android};
 const manifestPath=evidence.find(e=>e.key==='ro.build.version.release')?.path||files[0]?.path;
 const software=[{...makeDepRecord({ecosystem:'system',namespace:'android',name:'Android',version:release,manifestPath,provenance:'declared',scope:'runtime'}),
  manager:'android-os',coordKey:'android-os',installEvidence:{source:'android-properties',path:manifestPath,evidenceClass:'declared',activeState:'unknown'}}];
 // Which partitions were read is information on the input, not a failure (lib/scan/reliability.js).
 const observed=partitions.filter(p=>p.status==='observed').map(p=>p.partition);
 const device=options.origin==='adb-shell-v2';
 const inputScope={type:'dependency-coverage',capability:'inventory',kind:'limit',reason:'android-partitions',
  message:device ? 'Inventory read from the device properties; partition contents, patch bytes and active Mainline fixes are not read.'
   : `Inventory read from the supplied partitions (${observed.join(', ') || '—'}); partitions not supplied, slots and the device's active state are not established.`};
 // A property file VigieVuln could not read is a failure; what the properties declare (missing, conflicting
 // or malformed values) is information on the input.
 const unreadable=new Set(files.filter(f=>f.status==='unreadable').map(f=>f.path));
 const identityWarnings=issues.map(reason=>({type:'dependency-coverage',capability:'inventory',reason:'android-identity',
  kind:[...unreadable].some(file=>reason.startsWith(file+': ')) ? 'failure' : 'limit',message:'Android identity: '+reason}));
 return {distribution,packages:[],software,warnings:[...identityWarnings,inputScope],coverage:[
  {collector:'android-properties',status:issues.length?'incomplete':'complete',...(issues.length?{kind:identityWarnings.some(w=>w.kind==='failure')?'failure':'limit'}:{}),count:evidence.length,files:files.length,conflicts:conflicts.length,reason:issues.join('; ')||undefined},
  {collector:'android-partitions',status:'incomplete',kind:'limit',partitions,reason:options.origin==='adb-shell-v2'?'Device properties do not establish partition completeness, patch bytes or active Mainline fixes.':'Only supplied files are observed; partition completeness, slot coherence and active device state are not established.'}
 ]};
}
// A device has no host name: its maker and product, from the build fingerprint ("google/sdk_gphone64_x86_64/…"), and its release.
function deviceName(distribution){
 const parts=String(distribution?.android?.fingerprint||'').split('/');if(distribution?.id!=='android'||parts.length<2||!parts[0]||!parts[1])return null;
 return [parts[0],parts[1]].join(' ')+(distribution.versionId?` · Android ${distribution.versionId}`:'');
}
module.exports={collectAndroidIdentity,identityFromEvidence,deviceName};
