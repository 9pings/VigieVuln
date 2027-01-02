'use strict';
// EROFS, read from its on-disk format (https://erofs.docs.kernel.org, erofs_fs.h of erofs-utils, MIT): compact and
// extended inodes, plain, inline and chunk-based data, compressed data with full or compact indexes, big physical
// clusters, inlined tails, fragments and deduplicated extents. What is not read is refused by its name.
const zlib=require('node:zlib');
const {checkRange,u64}=require('./source');
const {lz4Block}=require('./lz4');
const MAGIC=0xe0f5e1e2,SUPER=1024,NULL_BLOCK=0xffffffff;
const MAX_PHYSICAL=1024*1024,MAX_EXTENT=12*1024*1024,MAX_DIRECTORY=64*1024*1024,MAX_CLUSTERS=4*1024*1024;
const ALGORITHMS=['LZ4','LZMA','DEFLATE','Zstandard'];
const unsupported=what=>Object.assign(Error('EROFS with '+what+' is not supported'),{code:'EROFS_UNSUPPORTED'});
const damaged=what=>Error('Damaged EROFS filesystem: '+what);
const isErofs=source=>source.size>=SUPER+128&&source.read(SUPER,4).readUInt32LE(0)===MAGIC;
const align=(value,unit)=>Math.ceil(value/unit)*unit;

function decode(algorithm,input,length){
 // The compressed bytes end with their blocks: the padding is in front.
 let start=0;while(start<input.length&&!input[start])start++;
 if(start===input.length)throw damaged('empty compressed data');
 input=input.subarray(start);
 if(algorithm===0)return lz4Block(input,length);
 let output;
 if(algorithm===2)output=zlib.inflateRawSync(input,{maxOutputLength:MAX_EXTENT,finishFlush:zlib.constants.Z_SYNC_FLUSH});
 else if(algorithm===3)output=zstd(input);
 else throw unsupported((ALGORITHMS[algorithm]||'algorithm '+algorithm)+' compression');
 if(output.length<length)throw damaged('compressed data shorter than declared');
 return output.subarray(0,length);
}
function zstd(input){
 if(zlib.zstdDecompressSync)return zlib.zstdDecompressSync(input,{maxOutputLength:MAX_EXTENT});
 // The frame header states the size that fzstd allocates: nothing larger than an extent is decoded.
 const parts=[];let size=0;
 const decoder=new (require('fzstd').Decompress)(chunk=>{size+=chunk.length;if(size>MAX_EXTENT)throw damaged('compressed data larger than an extent');parts.push(Buffer.from(chunk));});
 decoder.push(input,true);return Buffer.concat(parts,size);
}

function openErofs(source){
 if(!isErofs(source))throw damaged('missing superblock');
 const sb=source.read(SUPER,128),blockBits=sb[12],incompatible=sb.readUInt32LE(80);
 if(blockBits<9||blockBits>16)throw damaged('block size');
 const block=2**blockBits;
 if(incompatible&~0x1ff)throw unsupported('unknown features (0x'+(incompatible>>>0).toString(16)+')');
 if(incompatible&0x80)throw unsupported('48-bit block addresses');
 if(incompatible&0x100)throw unsupported('a metadata box');
 if(sb.readUInt16LE(86))throw unsupported('data on other devices');
 if(sb[90])throw unsupported('directory blocks larger than a block');
 const root=sb.readUInt16LE(14),metadata=sb.readUInt32LE(40)*block,packedNid=incompatible&0x20?u64(sb,96):0;
 // Without the table of algorithms, LZ4 is the only one.
 const algorithms=incompatible&2?sb.readUInt16LE(84):1;
 let packed=null,cached={};

 function inode(nid){
  if(!Number.isSafeInteger(nid)||nid<0)throw damaged('inode number');
  const at=metadata+nid*32,head=source.read(at,32),format=head.readUInt16LE(0),extended=!!(format&1),layout=format>>1&7;
  if(format&~0x1f)throw unsupported('inode format 0x'+format.toString(16));
  if(layout>4)throw unsupported('data layout '+layout);
  const bytes=extended?source.read(at,64):head,attributes=bytes.readUInt16LE(2),mode=bytes.readUInt16LE(4);
  const size=extended?u64(bytes,8):bytes.readUInt32LE(8);
  const type={0x8000:'file',0x4000:'directory',0xa000:'link'}[mode&0xf000]||'special';
  return {nid,layout,type,size,start:bytes.readUInt32LE(16),body:at+(extended?64:32)+(attributes?12+(attributes-1)*4:0)};
 }

 // Every extent of a compressed file, from one pass over its cluster index.
 function compressedExtents(node){
  const header=align(node.body,8),map=source.read(header,8),clusterField=map[7];
  if(clusterField&0x80){
   map[7]&=0x7f;return [{start:0,length:node.size,fragment:u64(map,0)}];
  }
  const advise=map.readUInt16LE(4),bits=blockBits+(clusterField&15),cluster=2**bits,compact=node.layout===3;
  if(!compact&&advise&1)throw unsupported('encoded extents');
  if(bits>16||compact&&bits!==blockBits)throw unsupported('logical clusters of '+cluster+' bytes');
  const methods=[map[6]&15,map[6]>>4],fragment=!!(advise&0x20),inline=!fragment&&advise&8?map.readUInt16LE(2):0;
  const count=Math.ceil(node.size/cluster);if(count>MAX_CLUSTERS)throw damaged('too many clusters');
  const big=type=>!!(advise&(type===1?2:4));
  if(compact&&big(1)!==big(3))throw damaged('cluster sizes');
  const extents=[];let last=null,previousHead=-2,indexEnd;
  // type: 0 plain, 1 and 3 compressed, 2 continuation; `blocks` is the physical size that a continuation states.
  function entry(number,type,offset,address,blocks){
   if(type===2){
    if(!last&&number===0)throw damaged('file without a first cluster');
    if(blocks!==null){
     // A tail kept elsewhere (fragment) states zero block: reading such an extent as its own data fails.
     if(!big(last.type)||previousHead!==number-1)throw damaged('physical cluster size');
     last.physical=blocks*block;
    }
    return;
   }
   if(offset>=cluster)throw damaged('cluster offset');
   const start=number*cluster+offset;
   if(last?start<=last.start:start!==0)throw damaged('cluster order');
   previousHead=number;
   // A head placed at or after the end of the file closes the last extent.
   if(start>=node.size){if(last.length===undefined)last.length=node.size-last.start;return;}
   if(last)last.length=start-last.start;
   last={start,type,address,physical:block};extents.push(last);
  }
  if(compact){
   const base=header+8,first=Math.min(count,(32-base%32)/4&7),middle=advise&1&&first<count?Math.floor((count-first)/16)*16:0;
   if(middle&&bits>12)throw unsupported('2-byte indexes of large clusters');
   if(blockBits>14)throw unsupported('compact indexes of large clusters');
   const low=Math.max(bits,12),mask=2**low-1;
   let at=base,number=0;
   while(number<count){
    const two=number>=first&&number<first+middle,items=two?16:2,length=two?32:8,width=two?14:16;
    const pack=source.read(at,length),address=pack.readUInt32LE(length-4);
    // The address of the pack counts the physical blocks of the extents that start before, in the same pack.
    let used=big(1)?0:1,head=false;
    for(let i=0;i<items&&number<count;i++,number++){
     const bit=i*width,value=(pack.readUInt32LE(Math.min(bit>>3,length-4))>>>(bit>>3>length-4?bit-(length-4)*8:bit&7)),type=value>>>low&3,low12=value&mask;
     if(type===2){
      const blocks=low12&0x800?low12&~0x800:null;
      if(blocks!==null)used+=blocks-(head?1:0);
      entry(number,type,0,0,blocks);head=false;
     }else{entry(number,type,low12,address+used,null);used++;head=true;}
    }
    at+=length;
   }
   indexEnd=at;
  }else{
   const base=header+16;checkRange(source.size,base,count*8,Infinity);
   for(let done=0;done<count;){
    const part=Math.min(count-done,65536),index=source.read(base+done*8,part*8);
    for(let i=0;i<part;i++){
     const type=index.readUInt16LE(i*8)&3,delta=index.readUInt16LE(i*8+4);
     entry(done+i,type,index.readUInt16LE(i*8+2),index.readUInt32LE(i*8+4),type===2&&delta&0x800?delta&~0x800:null);
    }
    done+=part;
   }
   indexEnd=base+count*8;
  }
  if(!last)throw damaged('file without extents');
  last.length??=node.size-last.start;
  for(const extent of extents){
   extent.method=extent.type===0?'plain':methods[extent.type===3?1:0];
   extent.physicalStart=extent.address*block;
   if(extent.type===0&&advise&0x10)extent.interlaced=true;
  }
  if(fragment){
   // With full indexes, the last entry holds the high half of the offset.
   last.fragment=map.readUInt32LE(0)+(compact?0:last.address*0x100000000);
   if(!Number.isSafeInteger(last.fragment))throw damaged('fragment offset');
  }else if(inline){
   if(indexEnd%block+inline>block)throw damaged('inlined tail');
   last.physicalStart=indexEnd;last.physical=inline;
  }
  return extents;
 }
 function packedFile(){
  if(!packedNid)throw damaged('fragment without a packed file');
  if(packed)return packed;
  const node=inode(packedNid);if(node.type!=='file')throw damaged('packed file');
  return packed=fileAt(node,true);
 }
 function readExtent(extent){
  if(extent.length>MAX_EXTENT&&extent.fragment===undefined)throw damaged('extent size');
  if(extent.physical>MAX_PHYSICAL)throw damaged('physical cluster size');
  const input=source.read(extent.physicalStart,extent.physical);
  if(extent.method!=='plain'){
   if(!(algorithms>>extent.method&1))throw damaged('undeclared compression');
   return decode(extent.method,input,extent.length);
  }
  if(extent.length>extent.physical)throw damaged('plain extent size');
  if(!extent.interlaced)return input.subarray(0,extent.length);
  // An interlaced block keeps each byte at its offset within a block of the file.
  if(extent.physical>block)throw damaged('interlaced extent size');
  const skip=extent.start%block;
  return Buffer.concat([input.subarray(skip),input.subarray(0,skip)]).subarray(0,extent.length);
 }

 function plainRead(node){
  const inline=node.layout===2,blocks=Math.ceil(node.size/block),outside=inline?Math.max(0,blocks-1)*block:node.size;
  const hole=!inline&&node.start===NULL_BLOCK,first=node.start*block;
  if(inline&&node.size&&node.body%block+node.size-outside>block)throw damaged('inlined data');
  return (offset,length)=>{
   if(hole)return Buffer.alloc(length);
   const end=offset+length;
   if(end<=outside)return source.read(first+offset,length);
   if(offset>=outside)return source.read(node.body+offset-outside,length);
   return Buffer.concat([source.read(first+offset,outside-offset),source.read(node.body,end-outside)]);
  };
 }
 function chunkRead(node){
  const format=node.start&0xffff,indexes=!!(format&0x20),bits=blockBits+(format&31),unit=indexes?8:4,base=align(node.body,unit);
  if(format&~0x3f)throw unsupported('chunk format 0x'+format.toString(16));
  if(bits>40)throw damaged('chunk size');
  const chunk=2**bits;
  return (offset,length)=>{
   const output=Buffer.alloc(length);
   for(let done=0;done<length;){
    const number=Math.floor((offset+done)/chunk),within=(offset+done)%chunk,count=Math.min(chunk-within,length-done),entry=source.read(base+number*unit,unit);
    if(indexes&&entry.readUInt16LE(2))throw unsupported('data on other devices');
    const start=entry.readUInt32LE(indexes?4:0);
    if(start!==NULL_BLOCK)source.read(start*block+within,count).copy(output,done);
    done+=count;
   }
   return output;
  };
 }
 function compressedRead(node,isPacked){
  let extents=null;
  return (offset,length)=>{
   extents??=compressedExtents(node);
   const output=Buffer.allocUnsafe(length);let low=0,high=extents.length-1;
   while(low<high){const middle=(low+high+1)>>>1;if(extents[middle].start<=offset)low=middle;else high=middle-1;}
   for(let done=0;done<length;low++){
    const extent=extents[low],within=offset+done-extent.start,count=Math.min(extent.length-within,length-done);
    if(extent.fragment!==undefined){
     if(isPacked)throw damaged('fragment within the packed file');
     packedFile().read(extent.fragment+within,count).copy(output,done);
    }else{
     // Neighbouring reads meet the same extent: the last one decoded is kept.
     if(cached.extent!==extent)cached={extent,bytes:readExtent(extent)};
     cached.bytes.copy(output,done,within,within+count);
    }
    done+=count;
   }
   return output;
  };
 }
 function fileAt(node,isPacked=false){
  const read=node.layout===4?chunkRead(node):node.layout===1||node.layout===3?compressedRead(node,isPacked):plainRead(node);
  return {size:node.size,read(offset,length){checkRange(node.size,offset,length);return length?read(offset,length):Buffer.alloc(0);}};
 }

 function *directory(node){
  if(node.size>MAX_DIRECTORY)throw damaged('directory size');
  const file=fileAt(node);
  for(let offset=0;offset<node.size;offset+=block){
   const bytes=file.read(offset,Math.min(block,node.size-offset)),names=bytes.length>=12?bytes.readUInt16LE(8):0;
   if(!names||names%12||names>bytes.length)throw damaged('directory block');
   for(let at=0;at<names;at+=12){
    const from=bytes.readUInt16LE(at+8),to=at+12<names?bytes.readUInt16LE(at+20):bytes.length;
    if(from<names||to<from||to>bytes.length)throw damaged('directory entry');
    let name=bytes.subarray(from,to);const end=name.indexOf(0);if(end>=0)name=name.subarray(0,end);
    name=name.toString('utf8');
    if(!name||name.length>255||name.includes('/'))throw damaged('file name');
    if(name!=='.'&&name!=='..')yield {name,nid:u64(bytes,at)};
   }
  }
 }
 // Every file of the tree, without following a link. A directory met twice is damaged data, not a loop to walk.
 function *walk({maxEntries=1000000,maxDepth=64}={}){
  const seen=new Set([root]),pending=[{nid:root,path:'',depth:0}];let entries=0;
  while(pending.length){
   const current=pending.pop(),node=inode(current.nid);
   if(node.type!=='directory')throw damaged('directory type');
   for(const child of directory(node)){
    if(++entries>maxEntries)throw damaged('too many files');
    const path=current.path+child.name,found=inode(child.nid);
    if(found.type==='directory'){
     if(seen.has(child.nid))throw damaged('directory loop');
     if(current.depth>=maxDepth)throw damaged('directory depth');
     seen.add(child.nid);pending.push({nid:child.nid,path:path+'/',depth:current.depth+1});
    }
    yield {path,type:found.type,size:found.size,open:()=>fileAt(found)};
   }
  }
 }
 return {block,features:incompatible,algorithms:ALGORITHMS.filter((_,i)=>algorithms>>i&1),walk};
}
module.exports={openErofs,isErofs};
