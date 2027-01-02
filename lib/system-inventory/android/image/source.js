'use strict';
// Read-only, bounded, random access to the bytes of an image. Every layer (file, partition, sparse image, logical
// partition, OTA payload) is a source {size, read(offset, length)}: a read outside it throws, it never returns less.
const fs=require('node:fs');
const MAX_READ=64*1024*1024,MAX_EXTENTS=4*1024*1024;

function checkRange(size,offset,length,limit=MAX_READ){
 if(!Number.isSafeInteger(offset)||!Number.isSafeInteger(length)||offset<0||length<0||offset>size-length)throw Error('Image data out of bounds (truncated or damaged image)');
 if(length>limit)throw Error('Image read exceeds the block limit');
}
function fileSource(fd,size=fs.fstatSync(fd).size,onRead){
 if(!Number.isSafeInteger(size)||size<0)throw Error('Invalid image size');
 return {size,read(offset,length){
  checkRange(size,offset,length);
  const bytes=Buffer.allocUnsafe(length);let done=0;
  while(done<length){const n=fs.readSync(fd,bytes,done,length-done,offset+done);if(!n)throw Error('Image file changed or truncated during the read');done+=n;}
  onRead?.(length);return bytes;
 }};
}
function windowSource(source,start,size){
 if(!Number.isSafeInteger(start)||!Number.isSafeInteger(size)||start<0||size<0||start>source.size-size)throw Error('Partition outside its image (truncated or damaged image)');
 return {size,read(offset,length){checkRange(size,offset,length);return source.read(start+offset,length);}};
}
// Contiguous extents, in order: {length, read(offset,length)} or, without `read`, zeros.
function extentSource(extents){
 if(extents.length>MAX_EXTENTS)throw Error('Image extent limit exceeded');
 const starts=new Float64Array(extents.length);let size=0;
 for(const [i,extent] of extents.entries()){
  if(!Number.isSafeInteger(extent.length)||extent.length<0)throw Error('Invalid image extent');
  starts[i]=size;size+=extent.length;if(!Number.isSafeInteger(size))throw Error('Invalid image size');
 }
 function find(offset){let low=0,high=starts.length-1;while(low<high){const middle=(low+high+1)>>>1;if(starts[middle]<=offset)low=middle;else high=middle-1;}return low;}
 return {size,read(offset,length){
  checkRange(size,offset,length);
  const bytes=Buffer.alloc(length);let done=0;
  for(let i=length?find(offset):0;done<length;i++){
   const at=offset+done-starts[i],count=Math.min(extents[i].length-at,length-done);
   if(count>0&&extents[i].read)extents[i].read(at,count).copy(bytes,done);
   if(count>0)done+=count;
  }
  return bytes;
 }};
}

const SPARSE_MAGIC=0xed26ff3a;
const isSparse=source=>source.size>=28&&source.read(0,4).readUInt32LE(0)===SPARSE_MAGIC;
// Android sparse image (AOSP libsparse, sparse_format.h): raw, fill, don't-care and CRC chunks.
function sparseSource(source,budget={chunks:MAX_EXTENTS}){
 const invalid=reason=>Error('Android sparse image with '+reason);
 const header=source.read(0,28),major=header.readUInt16LE(4),headerSize=header.readUInt16LE(8),chunkHeader=header.readUInt16LE(10);
 const block=header.readUInt32LE(12),blocks=header.readUInt32LE(16),chunks=header.readUInt32LE(20);
 if(header.readUInt32LE(0)!==SPARSE_MAGIC||major!==1||headerSize<28||chunkHeader<12||block<4||block%4||block>1024*1024)throw invalid('invalid header');
 if(chunks*chunkHeader>source.size||(budget.chunks-=chunks)<0)throw invalid('invalid chunk count');
 const extents=[];let physical=headerSize,logical=0;
 for(let i=0;i<chunks;i++){
  if(physical>source.size-chunkHeader)throw invalid('truncated chunks');
  const chunk=source.read(physical,chunkHeader),type=chunk.readUInt16LE(0),count=chunk.readUInt32LE(4),total=chunk.readUInt32LE(8);
  if(total<chunkHeader||physical+total>source.size)throw invalid('truncated chunks');
  const data=physical+chunkHeader,bytes=total-chunkHeader,length=count*block;
  if(type===0xcac1){if(bytes!==length)throw invalid('invalid raw chunk');extents.push({length,read:(at,n)=>source.read(data+at,n)});}
  else if(type===0xcac2){
   if(bytes!==4)throw invalid('invalid fill');
   const fill=source.read(data,4);
   extents.push(fill.readUInt32LE(0)===0?{length}:{length,read(at,n){const out=Buffer.allocUnsafe(n);for(let j=0;j<n;j++)out[j]=fill[(at+j)&3];return out;}});
  }else if(type===0xcac3){if(bytes!==0)throw invalid('invalid empty chunk');extents.push({length});}
  else if(type!==0xcac4)throw invalid('unsupported chunks');
  if(type!==0xcac4)logical+=count;
  if(logical>blocks)throw invalid('more blocks than declared');
  physical+=total;
 }
 if(logical!==blocks)throw invalid('fewer blocks than declared');
 return extentSource(extents);
}
// An unsigned 64-bit field used as an offset or a size.
function u64(bytes,offset){
 const value=bytes.readUInt32LE(offset)+bytes.readUInt32LE(offset+4)*0x100000000;
 if(!Number.isSafeInteger(value))throw Error('Image value out of range');
 return value;
}
module.exports={fileSource,windowSource,extentSource,sparseSource,isSparse,checkRange,u64,MAX_READ};
