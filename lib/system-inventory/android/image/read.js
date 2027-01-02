'use strict';
// One Android system from an image: the partitions are found in their containers, and of each one only the build
// properties are written out. Applications and modules are read in place, one at a time, and described in a list.
const fs=require('node:fs'),path=require('node:path'),{createHash}=require('node:crypto');
const {PARTITIONS,MAX_BYTES}=require('../properties');
const {readApk,MAX_APK_BYTES}=require('../../../codecs/android/apk');
const {readApex}=require('../../../codecs/android/apex');
const {fileSource,sparseSource,isSparse}=require('./source');
const {superBudget,readGpt,gptSector,readSuper,isSuper,slotName}=require('./partitions');
const {openErofs,isErofs}=require('./erofs');
const {isExt,openExt}=require('./ext');
const {readPayload,isPayload}=require('./payload');
const {openZip,openMember,peek,isZip}=require('./zip');
const {isInstalledRoot}=require('../formats');

const MAX_PACKAGES=10000,MAX_HASHED=64*1024**3,HASH_STEP=4*1024*1024,EXT_BATCH=1024**3;
const names=PARTITIONS.join('|');
const PROPERTY=new RegExp(`^(?:system/)?(?:(?:${names})/)?(?:(?:etc/)?build\\.prop|default\\.prop)$`);
const BUILD=['system/build.prop','system/etc/build.prop','build.prop','etc/build.prop','default.prop'];
const RELEASE=/^(?:system\/)?(?:etc|usr\/lib)\/os-release$/;
const PACKAGE=/\.(?:apk|c?apex)$/i;
// Partitions of a device that hold no installed software, or the user's encrypted data: never opened.
const OTHER=/^(?:userdata\w*|ramdisk\w*|encryptionkey|super_empty|system_other|metadata|cache|persist\w*|misc|frp|modem\w*|radio|firmware|efs|nv\w*|efi\w*|esp|boot|init_boot|vendor_boot|vendor_kernel_boot|recovery|dtbo?|pvmfw|vbmeta\w*|bootloader\w*)$/;

const isF2fs=source=>source.size>=2048&&source.read(1024,4).readUInt32LE(0)===0xf2f52010;
const isSquash=source=>source.size>=96&&source.read(0,4).toString('latin1')==='hsqs';
const filesystem=source=>isErofs(source)?'EROFS':isExt(source)?'ext4':isF2fs(source)?'F2FS':isSquash(source)?'SquashFS':null;
const printable=value=>value.replace(/[\x00-\x1f\x7f\\]/g,'\ufffd');

// The partitions of one image, or null when this is not one that only this reader opens. `label` names a lone
// partition after its file.
function partitionsOf(source,label,budget={...superBudget(),chunks:4*1024*1024}){
 if(isSparse(source))source=sparseSource(source,budget);
 if(isSuper(source)){
  const {partitions,problems}=readSuper(source,budget);
  return {formats:['super'],problems:problems.map(p=>`metadata of slot ${p.slot}: ${p.message}`),partitions:partitions.map(p=>({...p,required:true}))};
 }
 if(isErofs(source)||label!==undefined&&isExt(source))return {formats:[],problems:[],partitions:[{...slotName(label||''),source,required:true}]};
 const disk=readGpt(source);
 if(!disk)return null;
 const result={formats:['GPT'],problems:[],partitions:[]};let claimed=false;
 for(const part of disk){
  const inner=isSparse(part.source)?sparseSource(part.source,budget):part.source;
  if(isSuper(inner)){
   const nested=partitionsOf(inner,undefined,budget);claimed=true;
   result.formats.push(...nested.formats);result.problems.push(...nested.problems);result.partitions.push(...nested.partitions);
  }else{
   claimed||=isErofs(inner);
   const named=slotName(part.name);result.partitions.push({...named,source:inner,required:PARTITIONS.includes(named.name)});
  }
 }
 return claimed||label!==undefined?result:null;
}

// A set of partition images: the files of a directory, or the members of a ZIP archive.
const IMAGE=/^([\w-]+)\.img$/,MAIN=new RegExp(`^(?:super|(?:${names})(?:_[ab])?)$`);
const imageName=name=>name.match(IMAGE)?.[1];
const baseName=unit=>unit.name.split('/').pop();
// A name is only a hint: the first bytes say whether the file is what it is named after.
const isPayloadUnit=unit=>{try{return baseName(unit)==='payload.bin'&&unit.peek(4).toString('latin1')==='CrAU';}catch{return false;}};
function isPartitionUnit(unit){
 const name=baseName(unit);if(!MAIN.test(name.replace(/\.img(?:_sparsechunk\.\d+)?$/,''))||!/\.img(?:_|$)/.test(name))return false;
 try{const bytes=unit.peek(16384),head={size:bytes.length,read:(offset,length)=>bytes.subarray(offset,offset+length)};return isSparse(head)||isSuper(head)||!!gptSector(head)||!!filesystem(head);}catch{return false;}
}
function directoryUnits(root){
 const entries=fs.readdirSync(root,{withFileTypes:true}).slice(0,10000).filter(e=>e.isFile());
 return entries.map(entry=>{
  const file=path.join(root,entry.name);
  function open(){const fd=fs.openSync(file,fs.constants.O_RDONLY|(fs.constants.O_NOFOLLOW||0)|fs.constants.O_NONBLOCK);return {source:fileSource(fd),close:()=>fs.closeSync(fd)};}
  return {name:entry.name,size:fs.lstatSync(file,{throwIfNoEntry:false})?.size,open,peek(length){const opened=open();try{return opened.source.read(0,Math.min(length,opened.source.size));}finally{opened.close();}},
   isAndroid(){const opened=open();try{const files=openExt(opened.source);return BUILD.some(path=>files.has(path));}catch{return false;}finally{opened.close();}}};
 });
}
function zipUnits(source){
 return openZip(source).filter(e=>!e.name.endsWith('/')).map(entry=>({name:entry.name,size:entry.size,open:context=>openMember(source,entry,context),peek:length=>peek(source,entry,length),
  // A compressed filesystem cannot be searched before it is written out, and nothing else reads such an archive.
  isAndroid:()=>true}));
}
// Names alone do not identify Android: its own description file, or the format of a partition, does.
function isImageSet(units){
 if(units.filter(u=>baseName(u)==='payload.bin').slice(0,256).some(isPayloadUnit))return true;
 if(units.some(u=>u.name.split('/').pop()==='android-info.txt'))return units.some(u=>MAIN.test(imageName(u.name.split('/').pop())||''));
 let ext=0,probed=0;
 for(const unit of units){
  const name=unit.name.split('/').pop();
  if(/\.img_sparsechunk\.\d+$/.test(name)&&MAIN.test(name.split('.')[0]))return true;
  if(!MAIN.test(imageName(name)||''))continue;
  // A set has a few dozen images: a crafted archive does not hold the caller longer.
  if(++probed>256)break;
  let bytes;try{bytes=unit.peek(16384);}catch{continue;}
  const head={size:bytes.length,read(offset,length){return bytes.subarray(offset,offset+length);}};
  if(isSparse(head)||isSuper(head)||isErofs(head)||gptSector(head))return true;
  // ext4 is not Android's own: several partitions are, or one that holds its build properties.
  if(isExt(head)&&(++ext>1||unit.isAndroid()))return true;
 }
 return false;
}
// The images of one set, the largest containers first: the first image that holds a partition gives it.
function imagesOf(units){
 const payloads=units.filter(isPayloadUnit),payload=payloads[0];
 if(payloads.length>1)throw Error('Several Android OTA payloads in one archive: extract it and scan one of them');
 if(payload)return [{...payload,payload:true,others:units.filter(isPartitionUnit)}];
 const directories=new Map();
 for(const unit of units){const at=unit.name.lastIndexOf('/')+1,key=unit.name.slice(0,at);if(!directories.has(key))directories.set(key,[]);directories.get(key).push({...unit,name:unit.name.slice(at)});}
 let sets=[...directories.values()].filter(set=>set.some(u=>MAIN.test(imageName(u.name)||'')||/\.img_sparsechunk\./.test(u.name)));
 // A photo or a document named like a partition does not make a second set.
 if(sets.length>1){const real=sets.filter(set=>set.some(isPartitionUnit));if(real.length)sets=real;}
 if(sets.length>1)throw Error('Several sets of Android partition images in one archive: extract it and scan one directory');
 const set=sets[0]||[],split=set.find(u=>/\.img_sparsechunk\.\d+$/.test(u.name));
 if(split)throw Error(`Split sparse images (${split.name}) are not supported: join them with simg2img, then scan the result`);
 const rank=name=>name==='super'?0:name.startsWith('system')&&slotName(name).name==='system'?1:2;
 return set.filter(u=>imageName(u.name)).map(u=>({...u,label:imageName(u.name)})).sort((a,b)=>rank(a.label)-rank(b.label)||a.label.localeCompare(b.label));
}

// What one partition holds, with paths from its own root.
async function readPartition(partition,context){
 const {source}=partition,type=filesystem(source),result={type,properties:[],packages:[],links:0};
 if(type!=='EROFS'&&type!=='ext4')throw Error(type?type+' filesystem is not supported':'no known filesystem');
 const {progress,budget}=context;
 function property(name,file){
  if(file.size>MAX_BYTES)throw Error('property file too large: '+name);
  result.properties.push({path:name,bytes:file.read(0,file.size)});
 }
 function packageFile(name,file){
  if(++context.packages>MAX_PACKAGES)throw Error('more than '+MAX_PACKAGES+' applications and modules');
  const record={path:printable(name),size:file.size,apex:!/\.apk$/i.test(name)};
  // Damaged data is the fault of one file; the others are still read.
  try{
   if(file.size>MAX_APK_BYTES)throw Error('file larger than '+MAX_APK_BYTES+' bytes');
   if((context.hashed+=file.size)>MAX_HASHED)throw Error('read limit of the applications reached');
   const hash=createHash('sha256');
   for(let at=0;at<file.size;at+=HASH_STEP){hash.update(file.read(at,Math.min(HASH_STEP,file.size-at)));progress?.emit();}
   record.sha256=hash.digest('hex');
   record.identity=(record.apex?readApex:readApk)(file,{budget:context.manifests});
  }catch(error){
   // A format this reader lacks is the whole partition's, not the fault of this file.
   if(error.code==='EROFS_UNSUPPORTED')throw error;
   record.error=error.message;if(error.code)record.code=error.code;}
  if(progress)progress.state.files++;
  result.packages.push(record);
 }
 if(type==='EROFS'){
  for(const file of openErofs(source).walk()){
   if(progress){progress.state.entries++;progress.emit();}
   const wanted=PACKAGE.test(file.path);
   if(file.type==='link'){if(wanted)result.links++;continue;}
   if(file.type!=='file')continue;
   if(wanted)packageFile(file.path,file.open());
   else if(PROPERTY.test(file.path)||RELEASE.test(file.path))property(file.path,file.open());
  }
  return result;
 }
 // ext4 goes through the disk decoder, which writes the files it extracts: a batch at a time.
 const {list,extract}=context.ext,disk={read:source.read,size:source.size,progress};
 const listing=await list(disk,'partition.img');
 if(listing.type!=='Ext')throw Error('unreadable ext4 filesystem');
 const files=listing.files.filter(f=>PACKAGE.test(f.path)||PROPERTY.test(f.path)||RELEASE.test(f.path));
 for(const name of listing.oversized)if(PACKAGE.test(name))result.packages.push({path:printable(name),apex:!/\.apk$/i.test(name),error:'file larger than the per-file disk limit'});
 for(let i=0;i<files.length;){
  const batch=[];let bytes=0;
  do{batch.push(files[i]);bytes+=files[i++].size;}while(i<files.length&&bytes+files[i].size<=EXT_BATCH);
  const stage=fs.mkdtempSync(path.join(context.temp,'ext-'));
  try{
   await extract(disk,'partition.img',stage,batch,budget);
   for(const file of batch){
    const fd=fs.openSync(path.join(stage,file.path),fs.constants.O_RDONLY|(fs.constants.O_NOFOLLOW||0));
    try{(PACKAGE.test(file.path)?packageFile:property)(file.path,fileSource(fd,file.size));}finally{fs.closeSync(fd);}
   }
  }finally{fs.rmSync(stage,{recursive:true,force:true});budget.bytes+=bytes;}
 }
 return result;
}

const has=(read,...paths)=>read?.properties.some(p=>paths.includes(p.path));
// The tree of a system partition is the root of the device (system/build.prop) or its /system directory.
const isSystemRoot=read=>has(read,'system/build.prop','system/etc/build.prop');

// Images beside a payload: the partitions extracted from it, or another system. The same first bytes (the
// superblock, with the size and the counters of the filesystem) tell them apart. An extracted file is shorter when the
// device computes the end of the partition.
function extracted(payload,partitions){
 const other=payload.others.filter(unit=>{
  const named=partitions.find(p=>p.name===slotName(imageName(baseName(unit))||'').name);
  try{const head=unit.peek(16384);return !named?.source||unit.size>named.source.size||!named.source.read(0,head.length).equals(head);}catch{return true;}
 });
 if(other.length)throw Error(`${payload.name} and partition images of another system (${other.map(u=>printable(u.name)).join(', ')}) are together: scan payload.bin alone, or the images in a directory of their own`);
 return payload.others.map(u=>printable(u.name));
}

const label=partition=>partition.name+(partition.slot?'_'+partition.slot:'');
/** Everything the images hold, one image open at a time: {reads, formats, warnings, skipped, repeated}. */
async function readImages(images,context){
 const result={reads:[],formats:[],warnings:[],skipped:new Set(),repeated:[]};
 for(const image of images){
  const named=image.label===undefined?null:slotName(image.label);
  if(named&&OTHER.test(named.name)){result.skipped.add(image.label);continue;}
  // An image named without a slot is the one that both slots receive.
  const repeated=part=>result.reads.some(r=>r.name===part.name&&(r.slot===part.slot||!r.slot||!part.slot));
  if(named&&repeated(named)){result.repeated.push(image.name);continue;}
  const required=named&&MAIN.test(image.label);
  if(named&&!required){
   // Nothing is decompressed for an image that is not a filesystem.
   const bytes=image.peek(16384),head={size:bytes.length,read:(offset,length)=>bytes.subarray(offset,offset+length)};
   if(!isSparse(head)&&!['EROFS','ext4'].includes(filesystem(head))){result.skipped.add(image.label);continue;}
  }
  const opened=await image.open(context);
  try{
   const found=isPayload(opened.source)?{formats:['OTA'],problems:[],partitions:(await readPayload(opened.source)).map(p=>({...p,required:PARTITIONS.includes(p.name)}))}
    :partitionsOf(opened.source,image.label);
   if(found&&image.others?.length)result.repeated.push(...extracted(image,found.partitions));
   if(!found&&image.payload)throw Error('payload.bin is not an Android OTA payload');
   if(!found){
    if(!named)return null;
    const reason=filesystem(opened.source)?filesystem(opened.source)+' filesystem is not supported':'no known filesystem';
    if(named.name==='system'||named.name==='super')throw Error(`Android image ${image.name} cannot be read: ${reason}. Supply the extracted partition directories.`);
    if(required)result.warnings.push(`Partition ${image.label} was not read: ${reason}`);else result.skipped.add(image.label);
    continue;
   }
   result.formats.push(...found.formats);result.warnings.push(...found.problems.map(p=>'Android '+p));
   for(const partition of found.partitions){
    if(repeated(partition)){result.repeated.push(image.name);continue;}
    await readInto(result,partition,context);
   }
  }finally{opened.close();}
 }
 return result;
}
async function readInto({reads,warnings,skipped},partition,context){
 const title=label(partition);
 if(partition.error&&partition.name==='system')throw Error(`Android partition ${title} cannot be read: ${partition.error}. Supply the extracted partition directories.`);
 if(partition.error){warnings.push(`Partition ${title} was not read: ${partition.error}`);return;}
 try{if(!partition.required&&(OTHER.test(partition.name)||!['EROFS','ext4'].includes(filesystem(partition.source)))){skipped.add(title);return;}}
 catch(error){warnings.push(`Partition ${title} was not read: ${error.message}`);return;}
 context.progress?.emit('reading partition '+(title||'(unnamed)'));
 try{reads.push({name:partition.name,slot:partition.slot,size:partition.source.size,...await readPartition(partition,context)});}
 catch(error){
  // Without its system partition, an image does not say which Android it holds.
  if(partition.name==='system'||!partition.name)throw Error(`Android partition ${title||'image'} cannot be read: ${error.message}. Supply the extracted partition directories.`);
  warnings.push(`Partition ${title} was not read: ${error.message}`);
 }
}

function assemble({reads,formats,warnings,skipped,repeated,unread=[]},context){
 const slots=[...new Set(reads.map(p=>p.slot).filter(Boolean))].sort();
 let groups=(slots.length?slots:[null]).map(slot=>({slot,partitions:reads.filter(p=>!p.slot||p.slot===slot)}));
 // The other slot of a new device holds nothing, or files that are not a system.
 const complete=groups.filter(g=>g.partitions.some(p=>p.name==='system'&&(isSystemRoot(p)||has(p,'build.prop','etc/build.prop'))));
 if(complete.length){
  const used=new Set(complete.flatMap(g=>g.partitions));
  for(const read of reads)if(!used.has(read))skipped.add(label(read));
  groups=complete;
 }
 const targets=[];
 for(const group of groups){
  const root=fs.mkdtempSync(path.join(context.temp,'root-')),packages=[],partitions=[];let links=0;
  const mounts=new Map(group.partitions.map(p=>[p,!p.name||p.name==='system'&&isSystemRoot(p)?'':p.name+'/']));
  for(const [read,mount] of mounts){
   // A file under the mount point of another partition is hidden on the device.
   const hidden=name=>!mount&&[...mounts.values()].some(other=>other&&name.startsWith(other));
   for(const file of read.properties){
    if(hidden(file.path))continue;
    const target=path.join(root,...(mount+file.path).split('/'));
    fs.mkdirSync(path.dirname(target),{recursive:true});fs.writeFileSync(target,file.bytes,{mode:0o600});
   }
   const visible=read.packages.filter(p=>!hidden(p.path));
   packages.push(...visible.map(p=>({...p,path:mount+p.path})));links+=read.links;
   partitions.push({name:read.name||null,...(read.slot?{slot:read.slot}:{}),filesystem:read.type,size:read.size,packages:visible.length});
  }
  // A Linux filesystem has os-release too, and packages that this reader does not list.
  if(!group.partitions.some(p=>p.properties.some(f=>PROPERTY.test(f.path)))){fs.rmSync(root,{recursive:true,force:true});continue;}
  const list=path.join(context.temp,`packages-${targets.length}.json`);
  fs.writeFileSync(list,JSON.stringify(packages),{mode:0o600});
  const notices=[],modules=packages.filter(p=>p.apex).length;
  if(modules)notices.push(`${modules} module(s) (APEX): the applications inside them are not listed.`);
  if(skipped.size)notices.push(`Partitions not read (no installed software, or user data): ${[...skipped].sort().join(', ')}.`);
  if(repeated.length)notices.push(`Images not read, because another image holds the same partition: ${[...new Set(repeated)].sort().join(', ')}.`);
  if(unread.length)notices.push(`ZIP archives of the input not read: ${unread.sort().join(', ')}.`);
  if(links)notices.push(`${links} link(s) to application files were not followed.`);
  if(groups.length>1)notices.push('Both slots hold a system: each one is assessed. Which one is active is not established.');
  const types=[...new Set(partitions.map(p=>p.filesystem))];
  targets.push({root,partition:group.slot&&groups.length>1?'slot '+group.slot:null,packages:list,format:'Android ('+[...new Set([...formats,...types])].join(', ')+')',
   partitions,warnings,notices});
 }
 return targets;
}

// The images of an input: a directory, a ZIP archive (and the image archive inside a factory one) or one image file.
async function openInput(input,context){
 const closing=[],done=()=>{for(const close of closing.splice(0).reverse())close();};
 try{
  if(fs.statSync(input).isDirectory()){const units=directoryUnits(input);return {images:imagesOf(units),formats:[],unread:factoryMembers(units).map(u=>printable(u.name)),done};}
  const fd=fs.openSync(input,fs.constants.O_RDONLY|fs.constants.O_NONBLOCK);closing.push(()=>fs.closeSync(fd));
  const source=fileSource(fd,undefined,n=>{if(context.progress){context.progress.state.readBytes+=n;context.progress.emit();}});
  if(!isZip(source))return {images:[{open:()=>({source,close(){}})}],formats:[],done};
  let units=zipUnits(source);
  const beside=units.find(isPayloadUnit)||units.find(isPartitionUnit),nested=await factoryArchive(units,beside,context);
  const unread=factoryMembers(units).filter(u=>u!==nested).map(u=>printable(u.name));
  if(nested){
   if(beside)throw Error(`Several Android systems in one archive (${[nested,beside].map(u=>printable(u.name)).join(', ')}): extract it and scan one of them`);
   const opened=await nested.open(context);closing.push(opened.close);units=zipUnits(opened.source);}
  if(isBlockOta(units))throw Error('Block-based OTA archive (system.new.dat) is not supported: rebuild the partition images with sdat2img, then scan their directory');
  return {images:imagesOf(units),formats:['ZIP'],unread,done};
 }catch(error){done();throw error;}
}
// A factory archive holds its flashing script and its bootloader beside the archive of the partition images.
const isFactory=units=>units.some(u=>/(?:^|\/)(?:flash-(?:all|base)\.(?:sh|bat)|bootloader-[^/]+\.img)$/.test(u.name))&&factoryMembers(units).length>0;
const factoryMembers=units=>units.filter(u=>/(?:^|\/)image-[^/]+\.zip$/.test(u.name));
// The archive of the partition images of a factory archive. Other ZIP archives may have such a name: when there is a
// choice, their content decides.
async function factoryArchive(units,beside,context){
 const members=isFactory(units)?factoryMembers(units):[];
 if(!beside&&members.length<2)return members[0];
 const found=[];let failure;
 for(const member of members){
  let opened;
  try{
   if(member.peek(4).toString('latin1')!=='PK\x03\x04')continue;
   opened=await member.open(context);const inner=zipUnits(opened.source);if(isImageSet(inner)||isBlockOta(inner))found.push(member);
  }catch(error){failure??=error;}finally{opened?.close();}
 }
 // What is damaged matters only when nothing else can be read: it is then listed as not read.
 if(!found.length&&!beside&&failure)throw failure;
 if(found.length>1)throw Error('Several Android factory images in one archive: extract it and scan one of them');
 return found[0];
}
const isBlockOta=units=>units.some(u=>/(?:^|\/)system\.new\.dat(?:\.br)?$/.test(u.name));

/** Whether a file or directory is an image this reader opens, from its content. A damaged one is: reading it says why. */
function isAndroidImage(input){
 let fd;
 try{
  const stat=fs.statSync(input);
  // An extracted system is read as such, whatever lies beside it.
  if(stat.isDirectory())return !fs.existsSync(path.join(input,'system/build.prop'))&&!isInstalledRoot(input)&&isImageSet(directoryUnits(input));
  if(!stat.isFile())return false;
  fd=fs.openSync(input,fs.constants.O_RDONLY|fs.constants.O_NONBLOCK);
  const source=fileSource(fd);
  if(isZip(source)){const units=zipUnits(source);return isFactory(units)||isBlockOta(units)||isImageSet(units);}
  if(isPayload(source)||isSparse(source)||isSuper(source)||isErofs(source))return true;
  return partitionsOf(source)!==null;
 }catch{return false;}
 finally{if(fd!==undefined)fs.closeSync(fd);}
}

/** The Android systems of an image, or null when another reader handles it. */
async function readAndroidImage(input,temp,context){
 const state={...context,temp,packages:0,hashed:0,manifests:{bytes:256*1024*1024}},opened=await openInput(input,state);
 try{
  const found=await readImages(opened.images,state);
  if(!found)return null;
  const targets=assemble({...found,unread:opened.unread,formats:[...opened.formats,...found.formats]},state);
  if(targets.length)return targets;
  // A Linux disk may hold an EROFS partition: the disk reader says that it was not read.
  if(opened.images[0]?.label===undefined&&found.formats.includes('GPT')&&!found.formats.includes('super'))return null;
  const what=found.formats.includes('OTA')?'Android OTA':opened.images[0]?.label!==undefined||!opened.images.length?'Android partition images':found.formats.length?'Android super image':'EROFS image';
  throw Error(`${what} without Android build properties: only Android systems are read from it. Extract the files and scan their directory.`);
 }finally{opened.done();}
}
module.exports={readAndroidImage,isAndroidImage};
