'use strict';
// The partitions of a full OTA (`payload.bin`, AOSP update_engine, update_metadata.proto). Each operation rebuilds a
// few MB of a partition on its own: they are decoded when a read needs them, never written out.
const {createHash}=require('node:crypto');
const {extentSource}=require('./source');
const MAX_MANIFEST=64*1024*1024,MAX_OPERATION=64*1024*1024,CACHE=96*1024*1024,MAX_SIZE=2**44;
// A full OTA has a few thousand operations; finer ones have hundreds of thousands. Each costs memory.
const MAX_PARTITIONS=1024,MAX_OPERATIONS=1000000,MAX_EXTENTS=1500000;
const REPLACE=0,REPLACE_BZ=1,ZERO=6,DISCARD=7,REPLACE_XZ=8;
const damaged=what=>Error('Damaged OTA payload.bin: '+what);
const isPayload=source=>source.size>=4&&source.read(0,4).toString('latin1')==='CrAU';

function *fields(bytes){
 let cursor=0;
 function varint(){
  let value=0,scale=1;
  for(let i=0;i<10;i++){if(cursor>=bytes.length)throw damaged('truncated manifest');const byte=bytes[cursor++];value+=(byte&127)*scale;scale*=128;if(byte<128)return value;}
  throw damaged('manifest');
 }
 while(cursor<bytes.length){
  const tag=varint(),wire=tag%8,field=Math.floor(tag/8);
  if(wire===0){yield [field,varint()];continue;}
  const length=wire===2?varint():wire===1?8:wire===5?4:-1;
  if(length<0||length>bytes.length-cursor)throw damaged('manifest');
  yield [field,bytes.subarray(cursor,cursor+length)];cursor+=length;
 }
}
const number=value=>{if(!Number.isSafeInteger(value))throw damaged('value out of range');return value;};
const message=value=>{if(!Buffer.isBuffer(value))throw damaged('manifest');return value;};
function spend(budget,what){if(--budget[what]<0)throw Error(`OTA payload.bin with too many ${what} is not supported`);}
function parseOperation(bytes,budget){
 spend(budget,'operations');
 const operation={type:0,offset:0,length:0,extents:[],hash:null};
 for(const [field,value] of fields(bytes)){
  if(field===1)operation.type=number(value);else if(field===2)operation.offset=number(value);else if(field===3)operation.length=number(value);
  else if(field===6){spend(budget,'extents');const extent={start:0,count:0};for(const [f,v] of fields(message(value)))if(f===1)extent.start=number(v);else if(f===2)extent.count=number(v);operation.extents.push(extent);}
  else if(field===8)operation.hash=message(value);
 }
 return operation;
}
function parsePartition(bytes,budget){
 spend(budget,'partitions');
 const partition={name:'',size:0,incremental:false,operations:[]};
 for(const [field,value] of fields(bytes)){
  if(field===1)partition.name=message(value).toString('utf8');
  else if(field===6)partition.incremental=true;
  else if(field===7){for(const [f,v] of fields(message(value)))if(f===1)partition.size=number(v);}
  else if(field===8)partition.operations.push(parseOperation(message(value),budget));
 }
 if(!/^[\w.-]{1,64}$/.test(partition.name)||partition.size>MAX_SIZE)throw damaged('partition');
 return partition;
}

/** XZ and bzip2 through the decoder of the disk reader: one instance, kept for every operation. */
async function createDecoder(){
 const wasm=process.versions.bun?(await import('../../../artifacts/disk-wasm.mjs')).default:require.resolve('7z-wasm/7zz.wasm');
 const program=await WebAssembly.compile(require('node:fs').readFileSync(wasm));let native;
 const engine=await require('7z-wasm')({print(){},printErr(){},instantiateWasm(imports,ready){
  const instance=new WebAssembly.Instance(program,imports);native=instance.exports;ready(instance,program);return native;
 }}),{FS}=engine;
 let output=null,length=0,dead=false;
 const stdout=FS.getStream(1);
 stdout.stream_ops={...stdout.stream_ops,write(_stream,buffer,offset,count){
  // Nothing beyond the size of the operation is kept: the decoder stops on this error.
  if(length+count>output.length)throw new FS.ErrnoError(22);
  output.set(buffer.subarray(offset,offset+count),length);length+=count;return count;
 }};
 return (type,input,size)=>{
  if(dead)throw damaged('the decoder stopped on earlier data');
  const file=type===REPLACE_XZ?'/data.xz':'/data.bz2';output=Buffer.alloc(size);length=0;let code;
  FS.writeFile(file,input);
  // The program ends by an exception, which leaves its stack where it was: without this it is full after some 370 calls.
  const stack=native.emscripten_stack_get_current();
  try{code=engine.callMain(['x','-so','-y',type===REPLACE_XZ?'-txz':'-tbzip2',file]);}catch{dead=true;}finally{native._emscripten_stack_restore(stack);}
  const result=output;output=null;
  if(dead)throw damaged('compressed data');
  FS.unlink(file);
  if(code!==0||length!==size)throw damaged('compressed data');
  return result;
 };
}

async function readPayload(source){
 if(source.size<24)throw damaged('truncated header');
 const header=source.read(0,24),version=Number(header.readBigUInt64BE(4)),manifestSize=Number(header.readBigUInt64BE(12)),signature=header.readUInt32BE(20);
 if(version!==2)throw Error(`OTA payload.bin of version ${version} is not supported`);
 if(manifestSize>MAX_MANIFEST||24+manifestSize+signature>source.size)throw damaged('truncated manifest');
 const blobs=24+manifestSize+signature;let block=4096,minor=0,partial=false;const partitions=[],budget={partitions:MAX_PARTITIONS,operations:MAX_OPERATIONS,extents:MAX_EXTENTS};
 for(const [field,value] of fields(source.read(24,manifestSize))){
  if(field===3)block=number(value);else if(field===12)minor=number(value);else if(field===16)partial=!!value;
  else if(field===13)partitions.push(parsePartition(message(value),budget));
 }
 if(block<512||block>65536||block&block-1)throw damaged('block size');
 if(!partitions.length||new Set(partitions.map(p=>p.name)).size!==partitions.length)throw damaged('partitions');
 const supported=[REPLACE,REPLACE_BZ,ZERO,DISCARD,REPLACE_XZ];
 if(partial)throw Error(`Partial OTA (${partitions.map(p=>p.name).join(', ')}) is not supported: it updates some partitions of a system it does not hold. Use the full OTA or the factory image`);
 if(minor!==0||partitions.some(p=>p.incremental||p.operations.some(o=>!supported.includes(o.type))))throw Error('Incremental OTA is not supported: it holds only the differences with the system it updates. Use the full OTA or the factory image of the same build');
 const decoder=await createDecoder(),cache=new Map();let cached=0;
 function decode(operation){
  const known=cache.get(operation);if(known){cache.delete(operation);cache.set(operation,known);return known;}
  const data=source.read(blobs+operation.offset,operation.length);
  if(operation.hash?.length&&!createHash('sha256').update(data).digest().equals(operation.hash))throw damaged('data hash mismatch');
  let bytes;
  if(operation.type===REPLACE){if(data.length>operation.size)throw damaged('operation size');bytes=data.length===operation.size?data:Buffer.concat([data,Buffer.alloc(operation.size-data.length)]);}
  else bytes=decoder(operation.type,data,operation.size);
  cache.set(operation,bytes);cached+=bytes.length;
  for(const [old,kept] of cache){if(cached<=CACHE||old===operation)break;cache.delete(old);cached-=kept.length;}
  return bytes;
 }
 function partitionSource({size,operations}){
  const parts=[];
  for(const operation of operations){
   operation.size=operation.extents.reduce((sum,e)=>sum+e.count*block,0);
   const data=operation.type!==ZERO&&operation.type!==DISCARD;
   if(data&&(operation.size>MAX_OPERATION||operation.length>MAX_OPERATION))throw Error('OTA operation larger than '+MAX_OPERATION+' bytes is not supported');
   let within=0;
   for(const extent of operation.extents){
    const length=extent.count*block,from=within;
    if(length)parts.push({start:extent.start*block,length,...(data?{read:(at,n)=>decode(operation).subarray(from+at,from+at+n)}:{})});
    within+=length;
   }
  }
  parts.sort((a,b)=>a.start-b.start);
  const extents=[];let at=0;
  const missing=length=>({length,read(){throw damaged('data of a partition is missing');}});
  for(const part of parts){
   if(part.start<at||part.start+part.length>size)throw damaged('operations overlap or leave their partition');
   if(part.start>at)extents.push(missing(part.start-at));
   extents.push(part);at=part.start+part.length;
  }
  // What the device computes itself (verity hashes) is not in the payload, and no file is there.
  if(at<size)extents.push(missing(size-at));
  return extentSource(extents);
 }
 return partitions.map(partition=>{
  try{return {name:partition.name,source:partitionSource(partition),error:null};}catch(error){return {name:partition.name,source:null,error:error.message};}
 });
}
module.exports={readPayload,isPayload};
