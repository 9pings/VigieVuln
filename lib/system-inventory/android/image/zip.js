'use strict';
// Random access to the members of a ZIP (APPNOTE.TXT, ZIP64 included). A stored member is read in place; a deflated
// one has to be written to a temporary file first, because DEFLATE can only be read from its beginning.
const fs=require('node:fs'),path=require('node:path'),zlib=require('node:zlib'),{Readable}=require('node:stream');
const {fileSource,windowSource,u64}=require('./source');
const MAX_ENTRIES=65536,MAX_DIRECTORY=32*1024*1024,STEP=1024*1024,MAX_HEAD=256*1024;
const invalid=reason=>Error('Invalid ZIP archive: '+reason);
const isZip=source=>source.size>=22&&source.read(0,4).readUInt32LE(0)===0x04034b50;

function openZip(source){
 const length=Math.min(source.size,65557),tail=source.read(source.size-length,length);let at=-1;
 for(let i=length-22;i>=0;i--)if(tail.readUInt32LE(i)===0x06054b50&&i+22+tail.readUInt16LE(i+20)===length){at=i;break;}
 if(at<0)throw invalid('missing directory (truncated file?)');
 let count=tail.readUInt16LE(at+10),size=tail.readUInt32LE(at+12),offset=tail.readUInt32LE(at+16);
 if(tail.readUInt16LE(at+4)&&tail.readUInt16LE(at+4)!==0xffff)throw invalid('split archive');
 const end=source.size-length+at;
 if(count===0xffff||size===0xffffffff||offset===0xffffffff){
  const locator=end>=20?source.read(end-20,20):null;
  if(locator?.readUInt32LE(0)===0x07064b50){
   const record=source.read(u64(locator,8),56);if(record.readUInt32LE(0)!==0x06064b50)throw invalid('ZIP64 directory');
   count=u64(record,32);size=u64(record,40);offset=u64(record,48);
  }
 }
 if(count>MAX_ENTRIES||size>MAX_DIRECTORY)throw invalid('too many entries');
 const directory=source.read(offset,size),entries=[],names=new Set();let cursor=0;
 for(let i=0;i<count;i++){
  if(cursor+46>size||directory.readUInt32LE(cursor)!==0x02014b50)throw invalid('directory entry');
  const nameLength=directory.readUInt16LE(cursor+28),extraLength=directory.readUInt16LE(cursor+30),next=cursor+46+nameLength+extraLength+directory.readUInt16LE(cursor+32);
  if(next>size)throw invalid('directory entry');
  const name=directory.toString('utf8',cursor+46,cursor+46+nameLength);
  if(names.has(name))throw invalid('duplicate member');names.add(name);
  const entry={name,flags:directory.readUInt16LE(cursor+8),method:directory.readUInt16LE(cursor+10),crc:directory.readUInt32LE(cursor+16),
   compressed:directory.readUInt32LE(cursor+20),size:directory.readUInt32LE(cursor+24),offset:directory.readUInt32LE(cursor+42)};
  const extra=directory.subarray(cursor+46+nameLength,cursor+46+nameLength+extraLength);
  for(let p=0;p+4<=extra.length;){
   const id=extra.readUInt16LE(p),bytes=extra.readUInt16LE(p+2);if(p+4+bytes>extra.length)break;
   if(id===1){
    let q=p+4;
    for(const field of ['size','compressed','offset'])if(entry[field]===0xffffffff){if(q+8>p+4+bytes)throw invalid('ZIP64 entry');entry[field]=u64(extra,q);q+=8;}
   }
   p+=4+bytes;
  }
  entries.push(entry);cursor=next;
 }
 return entries;
}
function memberData(source,entry){
 if(entry.flags&1)throw Error(`${entry.name} is encrypted in the ZIP archive`);
 if(![0,8].includes(entry.method))throw Error(`${entry.name} uses ZIP compression method ${entry.method}, which is not supported`);
 const local=source.read(entry.offset,30);
 if(local.readUInt32LE(0)!==0x04034b50||local.readUInt16LE(8)!==entry.method)throw invalid('local header of '+entry.name);
 if(entry.method===0&&entry.compressed!==entry.size)throw invalid('size of '+entry.name);
 return windowSource(source,entry.offset+30+local.readUInt16LE(26)+local.readUInt16LE(28),entry.compressed);
}
// The first bytes of a member, to recognise its format. One byte of DEFLATE gives up to 1032: the input grows until the
// output is long enough, and shrinks when it passes MAX_HEAD, so that no more than that is ever inflated.
function peek(source,entry,length){
 const data=memberData(source,entry),want=Math.min(length,entry.size);
 if(entry.method===0)return data.read(0,want);
 const most=Math.min(data.size,STEP);let low=0,high=most+1,head=Buffer.alloc(0);
 for(let size=Math.min(1024,most);size>low&&size<high&&head.length<want;size=high>most?Math.min(size*2,most):(low+high)>>1){
  try{head=zlib.inflateRawSync(data.read(0,size),{finishFlush:zlib.constants.Z_SYNC_FLUSH,maxOutputLength:MAX_HEAD});low=size;}
  catch(error){if(error.code!=='ERR_BUFFER_TOO_LARGE')throw invalid('data of '+entry.name);high=size;}
 }
 return Buffer.from(head.subarray(0,want));
}
/** A member as a source, with what releases it: `{source, close}`. Its CRC is verified before anything is read from it. */
async function openMember(source,entry,{temp,budget,progress}){
 const data=memberData(source,entry);
 if(entry.method===0){
  progress?.emit('verifying '+path.posix.basename(entry.name));let crc=0;
  for(let at=0;at<data.size;at+=STEP)crc=zlib.crc32(data.read(at,Math.min(STEP,data.size-at)),crc);
  if(crc!==entry.crc)throw invalid(`data of ${entry.name} (damaged or modified archive)`);
  return {source:data,close(){}};
 }
 if(entry.size>budget.bytes)throw Error(`${path.posix.basename(entry.name)} needs ${(entry.size/1024**3).toFixed(1)} GB of temporary space in ${path.dirname(temp)}: set TMPDIR to a directory with more free space, or extract the ZIP archive and scan its directory`);
 progress?.emit('decompressing '+path.posix.basename(entry.name));
 const file=path.join(temp,'member-'+entry.offset),fd=fs.openSync(file,'wx+',0o600);budget.bytes-=entry.size;
 const close=()=>{fs.closeSync(fd);fs.rmSync(file,{force:true});budget.bytes+=entry.size;};
 try{
  let done=0,crc=0;
  function *chunks(){for(let at=0;at<data.size;at+=STEP)yield data.read(at,Math.min(STEP,data.size-at));}
  const input=Readable.from(chunks(),{objectMode:false}),inflate=zlib.createInflateRaw({chunkSize:STEP});
  input.on('error',error=>inflate.destroy(error));input.pipe(inflate);
  for await(const chunk of inflate){
   if(done+chunk.length>entry.size)throw invalid('size of '+entry.name);
   crc=zlib.crc32(chunk,crc);
   // Free space of an image stays a hole of the file.
   if(chunk.some(byte=>byte)){for(let written=0;written<chunk.length;)written+=fs.writeSync(fd,chunk,written,chunk.length-written,done+written);if(progress)progress.state.writtenBytes+=chunk.length;}
   done+=chunk.length;progress?.emit();
  }
  if(done!==entry.size||crc!==entry.crc)throw invalid('data of '+entry.name);
  fs.ftruncateSync(fd,entry.size);
  return {source:fileSource(fd,entry.size),close};
 }catch(error){close();throw error.code?.startsWith('Z_')?invalid('data of '+entry.name):error;}
}
module.exports={openZip,openMember,peek,isZip};
