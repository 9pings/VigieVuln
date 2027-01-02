'use strict';
const {createHash}=require('node:crypto');
const {windowSource,extentSource,u64}=require('./source');

// GUID partition table, in 512-byte sectors (disk images) or 4096-byte ones (dumps of UFS storage).
function gptSector(source){
 for(const sector of [512,4096])if(source.size>=sector*2&&source.read(sector,8).toString('latin1')==='EFI PART')return sector;
 return null;
}
function readGpt(source){
 const sector=gptSector(source);if(!sector)return null;
 const header=source.read(sector,92),table=u64(header,72),count=header.readUInt32LE(80),entry=header.readUInt32LE(84);
 if(entry<128||entry>4096||entry%8||count>1024)throw Error('Invalid GPT partition table');
 const entries=source.read(table*sector,count*entry),partitions=[];
 for(let i=0;i<count;i++){
  const record=entries.subarray(i*entry,(i+1)*entry);
  if(record.subarray(0,16).every(b=>b===0))continue;
  const first=u64(record,32),last=u64(record,40);if(last<first)throw Error('Invalid GPT partition bounds');
  const name=record.subarray(56,128).toString('utf16le').replace(/\0.*$/s,'');
  partitions.push({name:/^[\w.-]+$/.test(name)?name:`partition-${i+1}`,source:windowSource(source,first*sector,(last-first+1)*sector)});
 }
 return partitions;
}

// Logical partitions of a `super` partition (AOSP liblp, metadata_format.h).
const GEOMETRY=0x616c4467,HEADER=0x414c5030,RESERVED=4096,GEOMETRY_SIZE=4096,SECTOR=512,MAX_METADATA=16*1024*1024;
// What the super partitions of one image may describe in all: a device has one, with a few hundred extents.
const superBudget=()=>({supers:8,extents:262144});
const sha256=bytes=>createHash('sha256').update(bytes).digest();
// A checksum is computed with its own field set to zero.
function checksum(bytes,offset){const copy=Buffer.from(bytes);copy.fill(0,offset,offset+32);return sha256(copy).equals(bytes.subarray(offset,offset+32));}
function geometryAt(source,offset){
 if(source.size<offset+52)return null;
 const bytes=source.read(offset,52);
 if(bytes.readUInt32LE(0)!==GEOMETRY||bytes.readUInt32LE(4)!==52||!checksum(bytes,8))return null;
 const geometry={offset,maxSize:bytes.readUInt32LE(40),slots:bytes.readUInt32LE(44)};
 return geometry.maxSize>=256&&geometry.maxSize<=MAX_METADATA&&geometry.maxSize%SECTOR===0&&geometry.slots>=1&&geometry.slots<=8?geometry:null;
}
const isSuper=source=>[RESERVED,RESERVED+GEOMETRY_SIZE].some(offset=>source.size>=offset+4&&source.read(offset,4).readUInt32LE(0)===GEOMETRY);
const isEmptySuper=source=>source.size>=4&&source.read(0,4).readUInt32LE(0)===GEOMETRY;

function parseMetadata(source,offset,maxSize){
 const fixed=source.read(offset,128);
 if(fixed.readUInt32LE(0)!==HEADER)throw Error('missing metadata');
 const major=fixed.readUInt16LE(4),minor=fixed.readUInt16LE(6),headerSize=fixed.readUInt32LE(8),tablesSize=fixed.readUInt32LE(44);
 if(major!==10||minor>2)throw Error(`unsupported metadata version ${major}.${minor}`);
 if(headerSize!==(minor>=2?256:128)||tablesSize>maxSize-headerSize)throw Error('invalid metadata size');
 if(!checksum(source.read(offset,headerSize),12))throw Error('metadata checksum mismatch');
 const tables=source.read(offset+headerSize,tablesSize);
 if(!sha256(tables).equals(fixed.subarray(48,80)))throw Error('metadata table checksum mismatch');
 function table(at,minimum,limit){
  const start=fixed.readUInt32LE(at),count=fixed.readUInt32LE(at+4),size=fixed.readUInt32LE(at+8);
  if(count>limit||count&&size<minimum||start+count*size>tablesSize)throw Error('invalid metadata table');
  return Array.from({length:count},(_,i)=>tables.subarray(start+i*size,start+(i+1)*size));
 }
 const text=bytes=>bytes.toString('latin1').replace(/\0.*$/s,'');
 const extents=table(92,24,65536).map(b=>({length:u64(b,0)*SECTOR,type:b.readUInt32LE(8),start:u64(b,12)*SECTOR,device:b.readUInt32LE(20)}));
 const devices=table(116,64,64).map(b=>text(b.subarray(24,60)));
 if(!devices.length)throw Error('missing block device');
 let used=0;
 const partitions=table(80,52,4096).map(b=>{
  const first=b.readUInt32LE(40),count=b.readUInt32LE(44),attributes=b.readUInt32LE(36),name=text(b.subarray(0,36));
  if(!/^[\w.-]{1,36}$/.test(name)||first+count>extents.length)throw Error('invalid metadata partition');
  // An extent belongs to one partition: shared ones would multiply without end what is built from them.
  if((used+=count)>extents.length)throw Error('partitions that share extents');
  return {name,attributes,extents:extents.slice(first,first+count)};
 });
 if(new Set(partitions.map(p=>p.name)).size!==partitions.length)throw Error('duplicate partition name');
 return {partitions,devices};
}
// Partition names carry the slot they belong to; each slot boots from its own copy of the metadata.
function slotName(name){const match=name.match(/^(.+)_([a-z])$/);return match&&/^[ab]$/.test(match[2])?{name:match[1],slot:match[2]}:{name,slot:null};}
function readSuper(source,budget=superBudget()){
 if(--budget.supers<0)throw Error('Too many Android super partitions in one image');
 const geometry=geometryAt(source,RESERVED)||geometryAt(source,RESERVED+GEOMETRY_SIZE);
 if(!geometry)throw Error('Android super partition with an invalid geometry');
 const base=RESERVED+GEOMETRY_SIZE*2,result=[],problems=[];let read=0;
 for(let slot=0;slot<geometry.slots;slot++){
  let metadata=null,problem;
  for(const copy of [slot,geometry.slots+slot]){
   try{metadata=parseMetadata(source,base+copy*geometry.maxSize,geometry.maxSize);break;}catch(error){problem??=error.message;}
  }
  if(!metadata){problems.push({slot:'abcdefgh'[slot],message:problem});continue;}
  read++;
  if((budget.extents-=metadata.partitions.reduce((sum,p)=>sum+p.extents.length,0))<0)throw Error('Too many extents in the Android super partitions');
  for(const partition of metadata.partitions){
   const named=partition.attributes&2?{name:partition.name,slot:'abcdefgh'[slot]}:slotName(partition.name);
   // An unsuffixed partition is shared by every slot: the first metadata describes it.
   if(named.slot?named.slot!=='abcdefgh'[slot]:result.some(p=>p.name===named.name&&!p.slot))continue;
   if(partition.attributes&8)continue;
   if(!partition.extents.some(e=>e.length))continue;
   let error=null,window=null;
   try{
    window=extentSource(partition.extents.map(extent=>{
     if(extent.type===1)return {length:extent.length};
     if(extent.type!==0)throw Error(`unsupported logical extent type ${extent.type}`);
     if(extent.device!==0)throw Error(`data held by another partition (${metadata.devices[extent.device]||'unknown'})`);
     const part=windowSource(source,extent.start,extent.length);
     return {length:extent.length,read:part.read};
    }));
   }catch(failure){error=failure.message;}
   result.push({...named,source:window,error});
  }
 }
 if(!read)throw Error('Android super partition: '+problems[0].message);
 return {partitions:result,problems};
}
module.exports={superBudget,readGpt,gptSector,readSuper,isSuper,isEmptySuper,slotName};
