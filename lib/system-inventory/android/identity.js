'use strict';
const fs=require('node:fs'),path=require('node:path');
const {PARTITIONS,SECURITY_PATCH_KEYS,readProperties,calendarDate}=require('./properties');
const {makeDepRecord}=require('../../inventory/dep-record');

async function collectAndroidIdentity(root,options={}){
 // As with Windows identity, a Linux root carrying Android files stays Linux.
 if(['etc/os-release','usr/lib/os-release'].some(p=>fs.existsSync(path.join(root,p))))return null;
 const evidence=[],files=[],issues=[];
 const candidates=PARTITIONS.flatMap(partition=>['build.prop','etc/build.prop',...(['vendor','odm'].includes(partition)?['default.prop']:[])].map(file=>({partition,path:partition+'/'+file})));
 candidates.unshift({partition:null,path:'build.prop'});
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
 if(!files.length)return null;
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
 const securityPatch=field('securityPatch',SECURITY_PATCH_KEYS);
 const vendorSecurityPatch=field('vendorSecurityPatch',['ro.vendor.build.security_patch','ro.vendor.build.version.security_patch']);
 const fingerprint=field('fingerprint',['ro.build.fingerprint','ro.system.build.fingerprint']);
 const today=new Date(options.now??Date.now()).toISOString().slice(0,10);
 for(const [key,value] of Object.entries({securityPatch,vendorSecurityPatch}))if(value&&(!calendarDate(value)||value>today))issues.push(`${key}: invalid or future patch level`);
 if(!release||!sdk)issues.push('missing or invalid Android release/SDK');
 if(!securityPatch)issues.push('missing or conflicting system security patch level');
 if(conflicts.length)issues.push('conflicting Android identity properties');
 const partitions=PARTITIONS.map(partition=>({partition,files:files.filter(f=>f.partition===partition),status:files.some(f=>f.partition===partition&&f.status!=='unreadable')?'observed':'not-observed'}));
 const android={schema:'android-identity/1',sdk,securityPatch,vendorSecurityPatch,fingerprint,codename,
  origin:'filesystem-properties',inputScope:'supplied-filesystem',activeState:'unknown',slot:null,kernel:null,
  evidence,files,partitions,conflicts,issues};
 const distribution={id:'android',name:'Android',versionId:release,codename,idLike:null,android};
 const manifestPath=evidence.find(e=>e.key==='ro.build.version.release')?.path||files[0].path;
 const software=[{...makeDepRecord({ecosystem:'system',namespace:'android',name:'Android',version:release,manifestPath,provenance:'declared',scope:'runtime'}),
  manager:'android-os',coordKey:'android-os',installEvidence:{source:'android-properties',path:manifestPath,evidenceClass:'declared',activeState:'unknown'}}];
 return {distribution,packages:[],software,warnings:issues.map(reason=>'Android identity: '+reason),coverage:[
  {collector:'android-properties',status:issues.length?'incomplete':'complete',count:evidence.length,files:files.length,conflicts:conflicts.length,reason:issues.join('; ')||undefined},
  {collector:'android-partitions',status:'incomplete',partitions,reason:'Only supplied files are observed; partition completeness, slot coherence and active device state are not established.'}
 ]};
}
module.exports={collectAndroidIdentity};
