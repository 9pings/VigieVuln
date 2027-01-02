'use strict';
const fs=require('node:fs'),path=require('node:path');

// Inspect only format signatures, including the first logical bytes of a sparse image.
function unsupportedFormat(fd,start=0,size=fs.fstatSync(fd).size){
 function read(offset,length){const bytes=Buffer.alloc(Math.min(length,Math.max(0,size-offset)));fs.readSync(fd,bytes,0,bytes.length,start+offset);return bytes;}
 let bytes=read(0,12288),sparse=false;
 if(bytes.length>=28&&bytes.readUInt32LE(0)===0xed26ff3a){
  sparse=true;const header=bytes.readUInt16LE(8),chunkHeader=bytes.readUInt16LE(10),block=bytes.readUInt32LE(12),chunks=bytes.readUInt32LE(20);
  if(header<28||chunkHeader<12||block<4||block%4) return 'Android sparse image with invalid header';
  const prefix=Buffer.alloc(12288);let physical=header,logical=0;
  for(let i=0;i<Math.min(chunks,4096)&&logical<prefix.length;i++){
   const chunk=read(physical,chunkHeader);if(chunk.length!==chunkHeader)return 'Android sparse image with truncated chunks';
   const type=chunk.readUInt16LE(0),expanded=chunk.readUInt32LE(4)*block,total=chunk.readUInt32LE(8);
   if(total<chunkHeader||physical+total>size)return 'Android sparse image with invalid chunks';
   const count=Math.min(expanded,prefix.length-logical);
   if(type===0xcac1){if(total-chunkHeader!==expanded)return 'Android sparse image with invalid raw chunk';read(physical+chunkHeader,count).copy(prefix,logical);}
   else if(type===0xcac2){const fill=read(physical+chunkHeader,4);if(fill.length!==4)return 'Android sparse image with invalid fill';for(let j=0;j<count;j++)prefix[logical+j]=fill[j%4];}
   else if(type!==0xcac3&&type!==0xcac4)return 'Android sparse image with unsupported chunks';
   if(type!==0xcac4)logical+=expanded;
   physical+=total;
  }
  bytes=prefix;
 }
 const magic=(offset,value)=>bytes.length>=offset+4&&bytes.readUInt32LE(offset)===value;
 if(bytes.subarray(0,4).toString()==='CrAU')return 'Android OTA payload.bin';
 if(magic(1024,0xe0f5e1e2))return 'Android EROFS filesystem';
 if(magic(1024,0xf2f52010))return 'Android F2FS filesystem';
 if(magic(4096,0x616c4467)||magic(8192,0x616c4467)||magic(0,0x414c5030))return (sparse?'sparse ':'')+'Android super/logical partitions';
 if(bytes.length>=4&&[0x04034b50,0x06054b50,0x08074b50].includes(bytes.readUInt32LE(0)))return 'ZIP archive without Android images';
 if(bytes.subarray(0,6).equals(Buffer.from([0xfd,0x37,0x7a,0x58,0x5a,0x00])))return 'XZ-compressed image/archive';
 return null;
}
function refuseFile(file){
 const fd=fs.openSync(file,fs.constants.O_RDONLY|fs.constants.O_NONBLOCK);
 try{const format=unsupportedFormat(fd);if(format)throw Error(`Unsupported ${format}: unpack it first. For an Android image, supply a factory or full OTA ZIP archive, a payload.bin, a disk, super or partition image (ext4 or EROFS, raw or sparse), a directory of partition images, or extracted partition directories.`);}
 finally{fs.closeSync(fd);}
}
// Whether a directory is the root of an installed Linux or Windows system, or an OCI layout: image files in it are data.
// A root build.prop does not count: the packages of the official emulator have one beside their images.
function isInstalledRoot(root){
 return ['etc/os-release','usr/lib/os-release','etc/passwd','var/lib/dpkg','lib/apk/db','usr/lib/apk/db','var/lib/rpm','usr/lib/sysimage/rpm','var/lib/pacman','oci-layout']
  .some(name=>{try{return fs.lstatSync(path.join(root,name),{throwIfNoEntry:false});}catch{return false;}})||!!require('../windows/identity').locate(root,['Windows','System32']);
}
function refuseDirectory(root){
 if(isInstalledRoot(root))return;
 const androidSet=fs.lstatSync(path.join(root,'META-INF/com/google/android'),{throwIfNoEntry:false})?.isDirectory()||
  fs.lstatSync(path.join(root,'android-info.txt'),{throwIfNoEntry:false})?.isFile();
 for(const name of ['payload.bin','super.img','super_empty.img','system.img','vendor.img','product.img']){
  const file=path.join(root,name);if(!fs.lstatSync(file,{throwIfNoEntry:false})?.isFile())continue;
  // Filenames alone do not identify Android; super and OTA payload signatures do.
  if(!androidSet){
   const fd=fs.openSync(file,fs.constants.O_RDONLY|fs.constants.O_NONBLOCK);
   try{if(!/^(?:sparse )?Android (?:OTA payload\.bin|super\/logical partitions)$/.test(unsupportedFormat(fd)||''))continue;}
   finally{fs.closeSync(fd);}
  }
  refuseFile(file);
  if(name==='payload.bin'||name.startsWith('super'))throw Error(`Unsupported Android ${name==='payload.bin'?'OTA payload.bin':'super/logical partitions'}; scan the image file itself, or supply extracted partition directories.`);
  throw Error('Android partition image set must be extracted into partition directories, or scan one partition image directly.');
 }
}
module.exports={isInstalledRoot,unsupportedFormat,refuseFile,refuseDirectory};
