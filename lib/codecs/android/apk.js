'use strict';
const fs=require('node:fs'),{inflateRawSync}=require('node:zlib'),{createHash}=require('node:crypto');
const {parseManifest,MAX_MANIFEST_BYTES}=require('./axml');
const MAX_APK_BYTES=512*1024*1024,MAX_DIRECTORY_BYTES=8*1024*1024,MAX_ENTRIES=50000;
function demand(ok,reason){if(!ok)throw Error('Invalid APK: '+reason);}
function crc32(bytes){let crc=0xffffffff;for(const byte of bytes){crc^=byte;for(let i=0;i<8;i++)crc=(crc>>>1)^((crc&1)?0xedb88320:0);}return (crc^0xffffffff)>>>0;}

// Read the directory and exactly one manifest, never extract or inflate other members. `file` is a path, or the
// {size, read(offset, length)} of a file inside an image (lib/system-inventory/android/image/).
function readMember(file,member,options={}){
 if(typeof file!=='string')return memberOf(file.size,(offset,size)=>file.read(offset,size),member,options);
 const fd=fs.openSync(file,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW|fs.constants.O_NONBLOCK);
 try{
  const stat=fs.fstatSync(fd);demand(stat.isFile(),'file size or type');
  const manifest=memberOf(stat.size,(offset,size)=>{const b=Buffer.alloc(size);demand(fs.readSync(fd,b,0,size,offset)===size,'truncated file');return b;},member,options);
  const after=fs.fstatSync(fd);demand(after.size===stat.size&&after.mtimeMs===stat.mtimeMs,'file changed during read');
  return manifest;
 }finally{fs.closeSync(fd);}
}
function memberOf(length,readAt,member,options){
  demand(length>=22&&length<=MAX_APK_BYTES,'file size or type');
  function read(offset,size){demand(Number.isSafeInteger(offset)&&offset>=0&&size>=0&&offset+size<=length,'read bounds');return readAt(offset,size);}
  const tail=read(Math.max(0,length-65557),Math.min(length,65557));let e=-1;
  for(let i=tail.length-22;i>=0;i--)if(tail.readUInt32LE(i)===0x06054b50&&i+22+tail.readUInt16LE(i+20)===tail.length){e=i;break;}
  demand(e>=0,'missing directory');
  const count=tail.readUInt16LE(e+10),size=tail.readUInt32LE(e+12),offset=tail.readUInt32LE(e+16);
  demand(tail.readUInt16LE(e+4)===0&&tail.readUInt16LE(e+6)===0&&tail.readUInt16LE(e+8)===count&&count>0&&count<=MAX_ENTRIES,'split archive or entry count');
  demand(size<=MAX_DIRECTORY_BYTES&&offset+size===length-tail.length+e,'directory bounds or ZIP64');
  const directory=read(offset,size);let cursor=0,manifest=null;const names=new Set();
  for(let i=0;i<count;i++){
   const p=cursor;demand(p+46<=size&&directory.readUInt32LE(p)===0x02014b50,'directory record');
   const nameLength=directory.readUInt16LE(p+28),extra=directory.readUInt16LE(p+30),comment=directory.readUInt16LE(p+32);
   cursor+=46+nameLength+extra+comment;demand(cursor<=size,'directory entry bounds');
   const rawName=directory.subarray(p+46,p+46+nameLength),name=new TextDecoder('utf-8',{fatal:true}).decode(rawName),parts=name.replace(/\/$/,'').split('/');
   demand(name.length>0&&name.length<=4096&&!/[\\:\x00-\x1f\x7f]/.test(name)&&parts.every(s=>s&&s!=='.'&&s!=='..'),'unsafe member path');
   demand(!names.has(name),'duplicate member');names.add(name);
   if(name!==member)continue;
   const flags=directory.readUInt16LE(p+8),method=directory.readUInt16LE(p+10),compressed=directory.readUInt32LE(p+20),expanded=directory.readUInt32LE(p+24),localOffset=directory.readUInt32LE(p+42),checksum=directory.readUInt32LE(p+16);
   demand(!(flags&~0x80e)&&[0,8].includes(method)&&compressed<=MAX_MANIFEST_BYTES&&expanded<=MAX_MANIFEST_BYTES&&expanded>0,'manifest encoding or expansion limit');
   if(options.budget){
    if(compressed+expanded>options.budget.bytes)throw Object.assign(Error('APK manifest aggregate byte limit exceeded'),{code:'ANDROID_APK_BUDGET'});
    options.budget.bytes-=compressed+expanded;
   }
   demand(directory.readUInt16LE(p+34)===0&&(directory.readUInt32LE(p+38)>>>16&0xf000)!==0xa000,'manifest disk or symlink');
   demand(localOffset+30<=offset,'local header bounds');const local=read(localOffset,30);
   demand(local.readUInt32LE(0)===0x04034b50&&local.readUInt16LE(6)===flags&&local.readUInt16LE(8)===method,'local header mismatch');
   const localNameLength=local.readUInt16LE(26),localExtra=local.readUInt16LE(28),start=localOffset+30+localNameLength+localExtra;
   demand(localNameLength===rawName.length&&start+compressed<=offset,'local data bounds');demand(read(localOffset+30,localNameLength).equals(rawName),'local name mismatch');
   if(!(flags&8))demand(local.readUInt32LE(14)===checksum&&local.readUInt32LE(18)===compressed&&local.readUInt32LE(22)===expanded,'local size or CRC mismatch');
   const data=read(start,compressed);manifest=method===0?data:inflateRawSync(data,{maxOutputLength:Math.min(MAX_MANIFEST_BYTES,expanded+1)});
   demand(manifest.length===expanded&&crc32(manifest)===checksum,'manifest size or CRC');
  }
  demand(cursor===size&&manifest,'missing manifest or trailing directory bytes');
  return manifest;
}
function readApk(file,options={}){
 const manifest=readMember(file,'AndroidManifest.xml',options);
 return {...parseManifest(manifest),manifestSha256:createHash('sha256').update(manifest).digest('hex')};
}
module.exports={readApk,readMember,crc32,MAX_APK_BYTES,MAX_DIRECTORY_BYTES};
