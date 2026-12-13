'use strict';
const fs=require('node:fs'),path=require('node:path'),{createHash}=require('node:crypto');
const PARTITIONS=['system','vendor','product','system_ext','odm','system_dlkm','vendor_dlkm','odm_dlkm'];
// Reconcile partition-local assertions conservatively; vendor SPL remains a separate field.
const SECURITY_PATCH_KEYS=['ro.build.version.security_patch',...PARTITIONS.filter(p=>p!=='vendor').flatMap(p=>[`ro.${p}.build.security_patch`,`ro.${p}.build.version.security_patch`])];
const MAX_BYTES=1024*1024;
const IDENTITY_KEY=/^ro\.(?:(?:system|vendor|product|system_ext|odm|system_dlkm|vendor_dlkm|odm_dlkm)\.)?build\.(?:fingerprint|security_patch|version\.(?:release|release_or_codename|sdk|codename|security_patch))$/;

// Fixed mount-relative paths only; neither property imports nor target symlinks are followed.
function locate(root,relative){
 let file=root;
 for(const part of relative.split('/')){
  file=path.join(file,part);
  let stat;try{stat=fs.lstatSync(file);}catch(error){if(error.code==='ENOENT'||error.code==='ENOTDIR')return null;throw error;}
  if(stat.isSymbolicLink())throw Error('property path is a symbolic link');
 }
 return file;
}
function readProperties(root,relative,partition){
 const file=locate(root,relative);if(!file)return null;
 const fd=fs.openSync(file,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW|fs.constants.O_NONBLOCK);
 try{
  const stat=fs.fstatSync(fd);if(!stat.isFile()||stat.size>MAX_BYTES)throw Error('property file is not a bounded regular file');
  const buffer=Buffer.alloc(stat.size+1),length=fs.readSync(fd,buffer,0,buffer.length,0);
  if(length!==stat.size)throw Error('property file changed during collection');
  const bytes=buffer.subarray(0,length),text=new TextDecoder('utf-8',{fatal:true}).decode(bytes);
  const sha256=createHash('sha256').update(bytes).digest('hex'),evidence=[];let malformed=0;
  for(const [index,line] of text.split(/\r?\n/).entries()){
   if(!line.trim()||line.trimStart().startsWith('#'))continue;
   const match=line.match(/^\s*([a-zA-Z0-9_.-]+)\s*=\s*(.*?)\s*$/);
   if(!match||/[\x00-\x1f\x7f]/.test(match[2])||match[2].length>4096){malformed++;continue;}
   if(IDENTITY_KEY.test(match[1])){
    if(evidence.length>=10000)throw Error('property record limit exceeded');
    evidence.push({partition,path:relative,key:match[1],value:match[2],line:index+1,sha256});
   }
  }
  return {evidence,malformed,sha256};
 }finally{fs.closeSync(fd);}
}
function calendarDate(value){
 if(typeof value!=='string'||!/^\d{4}-\d{2}-\d{2}$/.test(value))return false;
 const time=Date.parse(value+'T00:00:00Z');return Number.isFinite(time)&&new Date(time).toISOString().slice(0,10)===value;
}
module.exports={PARTITIONS,SECURITY_PATCH_KEYS,MAX_BYTES,locate,readProperties,calendarDate};
