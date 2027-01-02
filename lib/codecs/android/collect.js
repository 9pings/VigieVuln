'use strict';
const fs=require('node:fs'),path=require('node:path'),{createHash}=require('node:crypto');
const {makeDepRecord}=require('../../inventory/dep-record');
const {readApk,MAX_APK_BYTES}=require('./apk');
const {readApex}=require('./apex');
const MAX_HASHED_BYTES=64*1024*1024*1024;
// The SHA-256 of a whole APK, as a device states it; null when the file cannot be read within the bounds.
async function hashApk(file,budget,signal){
 let handle;
 try{
  handle=await fs.promises.open(file,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW|fs.constants.O_NONBLOCK);
  const {size,mtimeMs}=await handle.stat();if(size>MAX_APK_BYTES||size>budget.hashed)return null;
  budget.hashed-=size;const hash=createHash('sha256');let read=0;
  for await(const chunk of handle.createReadStream({autoClose:false,signal,end:Math.max(0,size-1)})){read+=chunk.length;hash.update(chunk);}
  const after=await handle.stat();
  return read===size&&after.size===size&&after.mtimeMs===mtimeMs?hash.digest('hex'):null;
 }catch(error){if(signal?.aborted)throw error;return null;}
 finally{await handle?.close();}
}
// Bound both directory enumeration and APK parsing; links never expand the supplied tree.
async function collectApks(root,options={}){
 const software=[],warnings=[],modules=[],unread=[];let visited=0,found=0,failed=0,apexFound=0,apexFailed=0,skipped=0,stopped=false;
 const budget={bytes:64*1024*1024,hashed:MAX_HASHED_BYTES};
 const pending=[{dir:root,depth:0}];
 // Files that the image reader has read in place (lib/system-inventory/android/image/): described, not on the disk.
 for(const file of options.imagePackages||[])pending.push({dir:path.join(root,path.posix.dirname(file.path)),depth:0,
  entries:[{name:path.posix.basename(file.path),image:file,isDirectory:()=>false,isFile:()=>true}]});
 const hashOf=(entry,file)=>entry.image?entry.image.sha256??null:hashApk(file,budget,options.signal);
 while(pending.length&&!stopped){
  options.signal?.throwIfAborted();const {dir,depth,entries:described}=pending.pop();
  if(options.skipInventoryDir?.(dir)){skipped++;continue;}
  let entries=described;try{entries??=await fs.promises.opendir(dir);}catch{warnings.push('Android APK inventory: unreadable directory');skipped++;continue;}
  for await(const entry of entries){
   if(++visited>200000){stopped=true;break;}
   const file=path.join(dir,entry.name),relative=path.relative(root,file).split(path.sep).join('/');
   if(entry.isDirectory()){
    if(['proc','sys','dev','run','.git'].includes(relative)){skipped++;continue;}
    if(depth>=64){skipped++;continue;}pending.push({dir:file,depth:depth+1});continue;
   }
   const apex=/\.c?apex$/i.test(entry.name);
   if(!apex&&!/\.apk$/i.test(entry.name))continue;
   if(apex)apexFound++;else found++;if(found+apexFound>10000){stopped=true;break;}
   try{
    if(!entry.isFile())throw Error('APK is not a regular file');
    if(entry.image?.error)throw Object.assign(Error(entry.image.error),{code:entry.image.code});
    const identity=entry.image?.identity||(apex?readApex:readApk)(file,{budget}),manifestPath=relative+(apex?'!/apex_manifest.pb':'!/AndroidManifest.xml');
    if(apex){modules.push({path:relative,...identity,activeState:'unknown',source:'factory-apex-manifest',signature:'not-verified'});continue;}
    const sha256=await hashOf(entry,file);
    const dep=makeDepRecord({ecosystem:'system',namespace:'android',name:identity.packageName,version:identity.versionName,manifestPath,provenance:'declared',scope:'runtime'});
    software.push({...dep,manager:'android-apk',coordKey:JSON.stringify(['android-apk',relative]),
     installEvidence:{source:'android-manifest',path:relative,...identity,activeState:'unknown',signature:'not-verified',...(sha256?{files:[{name:entry.name,sha256}]}:{}),
      location:relative.startsWith('data/app/')?'data-app':/^(?:(?:system|vendor|product|system_ext|odm)\/)?(?:app|priv-app)\//.test(relative)?'factory-app':'observed-file'}});
   }catch(error){
    if(options.signal?.aborted)throw error;
    // A manifest made unreadable on purpose does not hide the file from the comparison of hashes.
    if(!apex&&entry.isFile())unread.push({path:relative,sha256:await hashOf(entry,file)});
    if(apex)apexFailed++;else failed++;warnings.push(`Android APK ${relative}: ${error.message}`);if(error.code==='ANDROID_APK_BUDGET'&&!entry.image){stopped=true;break;}}
  }
 }
 // Same package and declared version is one software observation with all file evidence.
 const grouped=new Map();
 for(const dep of software){
  const e=dep.installEvidence,key=JSON.stringify(['android-apk',dep.name,e.longVersionCode??['version-name',dep.version]]);
  const prior=grouped.get(key);
  if(prior){prior.installEvidence.observations.push(e);prior.manifestPaths.push(...dep.manifestPaths);}
  else grouped.set(key,{...dep,coordKey:key,manifestPaths:[...dep.manifestPaths],installEvidence:{...e,observations:[e]}});
 }
 let conflicts=0;
 for(const dep of grouped.values()){
  const versions=[...new Set(dep.installEvidence.observations.map(e=>e.versionName).filter(Boolean))];
  dep.version=versions.length===1?versions[0]:null;
  if(versions.length>1){conflicts++;dep.installEvidence.versionName=null;warnings.push(`Android APK ${dep.name}: conflicting version names for the same version code`);}
 }
 const incomplete=failed>0||skipped>0||stopped||conflicts>0;
 return {software:[...grouped.values()],modules,unread,warnings,coverage:[{collector:'android-apk',status:incomplete?'incomplete':'complete',count:grouped.size,observations:software.length,found,failed,conflicts,skippedDirectories:skipped,limitReached:stopped,
  reason:incomplete?'Some APKs or directories could not be inventoried within the bounded scan.':undefined},
  {collector:'android-apex',status:apexFailed||skipped||stopped?'incomplete':'complete',count:modules.length,found:apexFound,failed:apexFailed,reason:'Factory module metadata only; payload, signatures and active versions are not verified.'},
  {collector:'android-app-state',status:'incomplete',count:software.length,reason:'APK files are observed software; installation, enabled/active state, users, split/signature coherence and embedded libraries are not established.'}]};
}
module.exports={collectApks};
