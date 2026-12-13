'use strict';
const fs=require('node:fs'),path=require('node:path');
const {makeDepRecord}=require('../../inventory/dep-record');
const {readApk}=require('./apk');
// Bound both directory enumeration and APK parsing; links never expand the supplied tree.
async function collectApks(root,options={}){
 const software=[],warnings=[];let visited=0,found=0,failed=0,skipped=0,stopped=false;
 const budget={bytes:64*1024*1024};
 const pending=[{dir:root,depth:0}];
 while(pending.length&&!stopped){
  options.signal?.throwIfAborted();const {dir,depth}=pending.pop();
  if(options.skipInventoryDir?.(dir)){skipped++;continue;}
  let entries;try{entries=await fs.promises.opendir(dir);}catch{warnings.push('Android APK inventory: unreadable directory');skipped++;continue;}
  for await(const entry of entries){
   if(++visited>200000){stopped=true;break;}
   const file=path.join(dir,entry.name),relative=path.relative(root,file).split(path.sep).join('/');
   if(entry.isDirectory()){
    if(['proc','sys','dev','run','.git'].includes(relative)){skipped++;continue;}
    if(depth>=64){skipped++;continue;}pending.push({dir:file,depth:depth+1});continue;
   }
   if(!/\.apk$/i.test(entry.name))continue;
   found++;if(found>10000){stopped=true;break;}
   try{
    if(!entry.isFile())throw Error('APK is not a regular file');
    const identity=readApk(file,{budget}),manifestPath=relative+'!/AndroidManifest.xml';
    const dep=makeDepRecord({ecosystem:'system',namespace:'android',name:identity.packageName,version:identity.versionName,manifestPath,provenance:'declared',scope:'runtime'});
    software.push({...dep,manager:'android-apk',coordKey:JSON.stringify(['android-apk',relative]),
     installEvidence:{source:'android-manifest',path:relative,...identity,activeState:'unknown',signature:'not-verified',
      location:relative.startsWith('data/app/')?'data-app':/^(?:(?:system|vendor|product|system_ext|odm)\/)?(?:app|priv-app)\//.test(relative)?'factory-app':'observed-file'}});
   }catch(error){failed++;warnings.push(`Android APK ${relative}: ${error.message}`);if(error.code==='ANDROID_APK_BUDGET'){stopped=true;break;}}
  }
 }
 const incomplete=failed>0||skipped>0||stopped;
 return {software,warnings,coverage:[{collector:'android-apk',status:incomplete?'incomplete':'complete',count:software.length,found,failed,skippedDirectories:skipped,limitReached:stopped,
  reason:incomplete?'Some APKs or directories could not be inventoried within the bounded scan.':undefined},
  {collector:'android-app-state',status:'incomplete',count:software.length,reason:'APK files are observed software; installation, enabled/active state, users, split/signature coherence and embedded libraries are not established.'}]};
}
module.exports={collectApks};
