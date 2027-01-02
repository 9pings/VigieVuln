'use strict';
// Small Android images written from the format documentation, for tests: an EROFS filesystem without compression,
// logical partitions (super), a GPT disk and a sparse image. Compressed EROFS images come from mkfs.erofs
// (test/fixtures/android/erofs/).
const {createHash}=require('node:crypto');
const BLOCK=4096;
const sha256=bytes=>createHash('sha256').update(bytes).digest();
const pad=(bytes,unit)=>Buffer.concat([bytes,Buffer.alloc((unit-bytes.length%unit)%unit)]);

// files: {'path': Buffer | {link: 'target'}}. Data is inlined after the inode when it fits (`inline`).
function erofs(files,{inline=true,extended=false}={}){
 const nodes=[{type:'directory',children:new Map()}];
 for(const [path,content] of Object.entries(files)){
  const parts=path.split('/');let node=nodes[0];
  for(const [i,part] of parts.entries()){
   let child=node.children.get(part);
   if(!child){
    child=i<parts.length-1?{type:'directory',children:new Map()}:Buffer.isBuffer(content)?{type:'file',data:content}:{type:'link',data:Buffer.from(content.link)};
    node.children.set(part,child);nodes.push(child);
   }
   node=child;
  }
 }
 const size=extended?64:32,slots=[];let nid=36;
 function directoryBytes(node,self,parent){
  const entries=[['.',self],['..',parent],...[...node.children].map(([name,child])=>[name,child.nid])].sort((a,b)=>Buffer.compare(Buffer.from(a[0]),Buffer.from(b[0])));
  const blocks=[];let group=[],used=0;
  const flush=()=>{const out=Buffer.alloc(BLOCK);let at=group.length*12;for(const [i,[name,id]] of group.entries()){out.writeUInt32LE(id,i*12);out.writeUInt16LE(at,i*12+8);at+=out.write(name,at);}blocks.push(out.subarray(0,at),Buffer.alloc(BLOCK-at));group=[];used=0;};
  for(const entry of entries){const need=12+Buffer.byteLength(entry[0]);if(used+need>BLOCK)flush();group.push(entry);used+=need;}
  flush();blocks.pop();return Buffer.concat(blocks);
 }
 // Sizes first: a directory's bytes depend only on the length of its names.
 for(const node of nodes)node.nid=0;
 for(const node of nodes){
  if(node.type==='directory')node.data=directoryBytes(node,0,0);
  const tail=node.data.length%BLOCK,fits=inline&&tail&&size+tail<=BLOCK;
  const need=size+(fits?tail:0);let at=nid*32;
  if(at%BLOCK+need>BLOCK)at=Math.ceil(at/BLOCK)*BLOCK;
  node.nid=at/32;node.inline=fits?tail:0;nid=Math.ceil((at+need)/32);
 }
 const parents=new Map();for(const node of nodes)if(node.children)for(const child of node.children.values())parents.set(child,node);
 for(const node of nodes)if(node.children)node.data=directoryBytes(node,node.nid,(parents.get(node)||node).nid);
 let block=Math.ceil(nid*32/BLOCK);const meta=Buffer.alloc(block*BLOCK);
 for(const node of nodes){
  const at=node.nid*32,outside=node.data.length-node.inline,mode={directory:0x41ed,file:0x81a4,link:0xa1ff}[node.type];
  meta.writeUInt16LE((extended?1:0)|(node.inline?2:0)<<1,at);meta.writeUInt16LE(mode,at+4);
  if(extended)meta.writeBigUInt64LE(BigInt(node.data.length),at+8);else meta.writeUInt32LE(node.data.length,at+8);
  meta.writeUInt32LE(block,at+16);node.data.copy(meta,at+size,outside);
  if(outside){const bytes=pad(node.data.subarray(0,outside),BLOCK);slots.push(bytes);block+=bytes.length/BLOCK;}
 }
 meta.writeUInt32LE(0xe0f5e1e2,1024);meta[1024+12]=12;meta.writeUInt16LE(nodes[0].nid,1024+14);meta.writeUInt32LE(block,1024+36);
 return Buffer.concat([meta,...slots]);
}

// partitions: [{name, data, attributes, zero}]; `zero` adds an extent of that many bytes read as zeros.
function superImage(partitions,{slots=2,metadata=65536,slotPartitions}={}){
 const first=4096+8192+metadata*slots*2;let at=first;const data=[];
 const placed=new Map();
 function describe(list){
  const extents=[],table=[];
  for(const part of list){
   const index=extents.length;
   if(part.data?.length){
    if(!placed.has(part)){const bytes=pad(part.data,BLOCK);placed.set(part,{start:at,length:bytes.length});data.push(bytes);at+=bytes.length;}
    // Two extents, as after an update: the partition is not one range of the image.
    const {start,length}=placed.get(part),half=Math.floor(length/2/BLOCK)*BLOCK;
    for(const [from,count] of half?[[start,half],[start+half,length-half]]:[[start,length]]){const e=Buffer.alloc(24);e.writeBigUInt64LE(BigInt(count/512));e.writeBigUInt64LE(BigInt(from/512),12);extents.push(e);}
   }
   if(part.zero){const e=Buffer.alloc(24);e.writeBigUInt64LE(BigInt(part.zero/512));e.writeUInt32LE(1,8);extents.push(e);}
   const p=Buffer.alloc(52);p.write(part.name);p.writeUInt32LE(part.attributes??1,36);p.writeUInt32LE(index,40);p.writeUInt32LE(extents.length-index,44);table.push(p);
  }
  const group=Buffer.alloc(48);group.write('default');
  const device=Buffer.alloc(64);device.writeBigUInt64LE(BigInt(first/512));device.write('super',24);
  const tables=Buffer.concat([...table,...extents,group,device]),header=Buffer.alloc(128);
  header.writeUInt32LE(0x414c5030);header.writeUInt16LE(10,4);header.writeUInt32LE(128,8);header.writeUInt32LE(tables.length,44);sha256(tables).copy(header,48);
  let offset=0;
  for(const [field,count,entry] of [[80,table.length,52],[92,extents.length,24],[104,1,48],[116,1,64]]){header.writeUInt32LE(offset,field);header.writeUInt32LE(count,field+4);header.writeUInt32LE(entry,field+8);offset+=count*entry;}
  sha256(header).copy(header,12);
  const out=Buffer.alloc(metadata);header.copy(out);tables.copy(out,128);return out;
 }
 const copies=Array.from({length:slots},(_,i)=>describe(slotPartitions?.[i]||partitions));
 const geometry=Buffer.alloc(4096);geometry.writeUInt32LE(0x616c4467);geometry.writeUInt32LE(52,4);geometry.writeUInt32LE(metadata,40);geometry.writeUInt32LE(slots,44);geometry.writeUInt32LE(4096,48);
 sha256(geometry.subarray(0,52)).copy(geometry,8);
 return Buffer.concat([Buffer.alloc(4096),geometry,geometry,...copies,...copies,...data]);
}

function gpt(partitions,{sector=512}={}){
 const start=Math.ceil(1048576/sector),table=Buffer.alloc(128*128),chunks=[];let lba=start;
 for(const [i,part] of partitions.entries()){
  const bytes=pad(part.data,1048576),at=i*128;table.fill(0xa5,at,at+32);
  table.writeBigUInt64LE(BigInt(lba),at+32);table.writeBigUInt64LE(BigInt(lba+bytes.length/sector-1),at+40);table.write(part.name,at+56,'utf16le');
  chunks.push(bytes);lba+=bytes.length/sector;
 }
 const head=Buffer.alloc(start*sector);head.write('EFI PART',sector);head.writeUInt32LE(0x10000,sector+8);head.writeUInt32LE(92,sector+12);
 head.writeBigUInt64LE(2n,sector+72);head.writeUInt32LE(128,sector+80);head.writeUInt32LE(128,sector+84);table.copy(head,2*sector);
 return Buffer.concat([head,...chunks,Buffer.alloc(33*sector)]);
}

function sparse(data){
 data=pad(data,BLOCK);const chunks=[];let count=0;
 function chunk(type,blocks,body){const h=Buffer.alloc(12);h.writeUInt16LE(type);h.writeUInt32LE(blocks,4);h.writeUInt32LE(12+body.length,8);chunks.push(h,body);count++;}
 for(let at=0;at<data.length;at+=BLOCK){
  const block=data.subarray(at,at+BLOCK),word=block.readUInt32LE(0);let same=true;for(let i=4;i<BLOCK;i+=4)if(block.readUInt32LE(i)!==word){same=false;break;}
  if(!same)chunk(0xcac1,1,block);else if(word===0)chunk(0xcac3,1,Buffer.alloc(0));else chunk(0xcac2,1,Buffer.from(block.subarray(0,4)));
 }
 const header=Buffer.alloc(28);header.writeUInt32LE(0xed26ff3a);header.writeUInt16LE(1,4);header.writeUInt16LE(28,8);header.writeUInt16LE(12,10);header.writeUInt32LE(BLOCK,12);header.writeUInt32LE(data.length/BLOCK,16);header.writeUInt32LE(count,20);
 return Buffer.concat([header,...chunks]);
}

const varint=value=>{const out=[];let v=BigInt(value);do{out.push(Number(v&127n)|(v>127n?128:0));v>>=7n;}while(v);return Buffer.from(out);};
const field=(id,value)=>Buffer.isBuffer(value)?Buffer.concat([varint(id*8+2),varint(value.length),value]):Buffer.concat([varint(id*8),varint(value)]);
// A full OTA. partitions: [{name, operations: [{type, data, extents: [[block, count]]}], old, size}], or {name, data} for plain copies.
function payload(partitions,{minor=0,partial=false,version=2}={}){
 const blobs=[];let at=0;
 const parts=partitions.map(part=>{
  const data=part.data&&pad(part.data,BLOCK),step=16*BLOCK;
  const operations=part.operations||Array.from({length:Math.ceil(data.length/step)},(_,i)=>{const bytes=data.subarray(i*step,(i+1)*step);return {type:0,data:bytes,extents:[[i*16,bytes.length/BLOCK]]};});
  const size=part.size??Math.max(...operations.flatMap(o=>o.extents.map(([start,count])=>(start+count)*BLOCK)));
  return field(13,Buffer.concat([field(1,Buffer.from(part.name)),...(part.old?[field(6,field(1,1))]:[]),field(7,field(1,size)),...operations.map(o=>{
   const fields=[field(1,o.type)];
   if(o.data){fields.push(field(2,at),field(3,o.data.length),field(8,o.hash||sha256(o.data)));blobs.push(o.data);at+=o.data.length;}
   return field(8,Buffer.concat([...fields,...o.extents.map(([start,count])=>field(6,Buffer.concat([field(1,start),field(2,count)])))]));
  })]));
 });
 const manifest=Buffer.concat([field(3,BLOCK),field(12,minor),...parts,...(partial?[field(16,1)]:[])]),header=Buffer.alloc(24);
 header.write('CrAU');header.writeBigUInt64BE(BigInt(version),4);header.writeBigUInt64BE(BigInt(manifest.length),12);header.writeUInt32BE(5,20);
 return Buffer.concat([header,manifest,Buffer.alloc(5),...blobs]);
}

// members: {name: Buffer | {data, stored, flags}}; deflated unless `stored`. `zip64` writes every size in the ZIP64 fields.
function zip(members,{zip64=false}={}){
 const {deflateRawSync,crc32}=require('node:zlib'),parts=[],directory=[];let at=0,count=0;
 for(const [name,value] of Object.entries(members)){
  const member=Buffer.isBuffer(value)?{data:value}:value,title=Buffer.from(name),method=member.stored?0:8,body=method?deflateRawSync(member.data):member.data,crc=crc32(member.data);
  const local=Buffer.alloc(30);local.writeUInt32LE(0x04034b50);local.writeUInt16LE(member.flags||0,6);local.writeUInt16LE(method,8);local.writeUInt32LE(crc,14);local.writeUInt32LE(body.length,18);local.writeUInt32LE(member.data.length,22);local.writeUInt16LE(title.length,26);
  const extra=zip64?Buffer.alloc(28):Buffer.alloc(0),entry=Buffer.alloc(46);
  if(zip64){extra.writeUInt16LE(1);extra.writeUInt16LE(24,2);extra.writeBigUInt64LE(BigInt(member.data.length),4);extra.writeBigUInt64LE(BigInt(body.length),12);extra.writeBigUInt64LE(BigInt(at),20);}
  entry.writeUInt32LE(0x02014b50);entry.writeUInt16LE(member.flags||0,8);entry.writeUInt16LE(method,10);entry.writeUInt32LE(crc,16);
  entry.writeUInt32LE(zip64?0xffffffff:body.length,20);entry.writeUInt32LE(zip64?0xffffffff:member.data.length,24);entry.writeUInt16LE(title.length,28);entry.writeUInt16LE(extra.length,30);entry.writeUInt32LE(zip64?0xffffffff:at,42);
  parts.push(local,title,body);at+=30+title.length+body.length;directory.push(entry,title,extra);count++;
 }
 const table=Buffer.concat(directory),end=Buffer.alloc(22);end.writeUInt32LE(0x06054b50);
 end.writeUInt16LE(zip64?0xffff:count,8);end.writeUInt16LE(zip64?0xffff:count,10);end.writeUInt32LE(zip64?0xffffffff:table.length,12);end.writeUInt32LE(zip64?0xffffffff:at,16);
 if(!zip64)return Buffer.concat([...parts,table,end]);
 const record=Buffer.alloc(56),locator=Buffer.alloc(20);record.writeUInt32LE(0x06064b50);record.writeBigUInt64LE(44n,4);record.writeBigUInt64LE(BigInt(count),24);record.writeBigUInt64LE(BigInt(count),32);record.writeBigUInt64LE(BigInt(table.length),40);record.writeBigUInt64LE(BigInt(at),48);
 locator.writeUInt32LE(0x07064b50);locator.writeBigUInt64LE(BigInt(at+table.length),8);locator.writeUInt32LE(1,16);
 return Buffer.concat([...parts,table,record,locator,end]);
}

const properties=(partition,values={})=>{
 const v={release:'16',sdk:'36',security_patch:'2025-07-05',...values},prefix=partition==='system'?'ro.build':`ro.${partition}.build`;
 return Buffer.from(partition==='system'
  ? `ro.build.version.release=${v.release}\nro.build.version.sdk=${v.sdk}\nro.build.version.codename=REL\nro.build.version.security_patch=${v.security_patch}\nro.build.fingerprint=google/demo/demo:${v.release}/X/1:user/release-keys\n`
  : `${prefix}.version.release=${v.release}\n${prefix}.security_patch=${v.security_patch}\n`);
};
// What the compressed EROFS fixtures hold, as the script that made them wrote it (see their README).
function content(){
 const line=i=>`${(i*i)%7919} line ${i%97} of a file that compresses, ${'x'.repeat(i%23)}\n`;
 const text=Buffer.from(Array.from({length:4200},(_,i)=>line(i)).join('')).subarray(0,150001);
 let seed=12345;const noise=Buffer.alloc(9001);for(let i=0;i<noise.length;i++){seed=(Math.imul(seed,1103515245)+12345)>>>0;noise[i]=seed>>>16;}
 const files={'system/build.prop':properties('system'),'text':text,'noise':noise,'again':Buffer.concat([text.subarray(20000,110000),noise.subarray(0,777)]),
  'mixed':Buffer.concat([noise.subarray(0,5000),text.subarray(0,12345),Buffer.alloc(40000),noise,text.subarray(0,30000)]),'zeros':Buffer.alloc(70000),'empty':Buffer.alloc(0),'small':Buffer.from('small'),'block':text.subarray(0,4096)};
 for(let i=0;i<220;i++)files[`many/entry-number-${String(i).padStart(4,'0')}`]=Buffer.from(String(i));
 return files;
}
module.exports={erofs,superImage,gpt,sparse,zip,payload,properties,content,pad,sha256};
