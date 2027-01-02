'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),os=require('node:os');
const {gunzipSync}=require('node:zlib'),{createHash}=require('node:crypto');
const {acquireInventories}=require('../lib/artifacts/scan');
const {closeCacheDbs}=require('../lib/cache/db');
const {openErofs}=require('../lib/system-inventory/android/image/erofs');
const {checkRange,sparseSource}=require('../lib/system-inventory/android/image/source');
const {readSuper}=require('../lib/system-inventory/android/image/partitions');
const {readPayload}=require('../lib/system-inventory/android/image/payload');
const {openZip,peek}=require('../lib/system-inventory/android/image/zip');
const {lz4Block}=require('../lib/system-inventory/android/image/lz4');
const {erofs,superImage,gpt,sparse,zip,payload,properties,content}=require('./helpers/android-image');
const {apk}=require('./fixtures/android/synthetic');
const fixtures=path.join(__dirname,'fixtures/android/erofs');
const fixture=name=>gunzipSync(fs.readFileSync(path.join(fixtures,name+'.img.gz')));
const source=bytes=>({size:bytes.length,read(offset,length){checkRange(bytes.length,offset,length);return Buffer.from(bytes.subarray(offset,offset+length));}});
const sha=bytes=>createHash('sha256').update(bytes).digest('hex');
function directory(t){const dir=fs.mkdtempSync(path.join(os.tmpdir(),'android-image-'));t.after(()=>{closeCacheDbs();fs.rmSync(dir,{recursive:true,force:true});});return dir;}
const scan=(file,dir)=>acquireInventories(file,{system:true,offline:true,cacheDir:path.join(dir,'cache')});
const app=apk({packageName:'org.example.app',versionName:'1.0',versionCode:7}),vendorApp=apk({packageName:'com.vendor.app',versionName:'2.0',versionCode:9});
const system=erofs({'system/build.prop':properties('system'),'system/app/Demo/Demo.apk':app,'system/app/Linked/Linked.apk':{link:'/vendor/app/V/V.apk'},'vendor':{link:'/system/vendor'},'system/bin/sh':Buffer.from('binary')});
const vendor=erofs({'build.prop':properties('vendor'),'app/V/V.apk':vendorApp});

test('EROFS: every compression layout of mkfs.erofs gives the original files',()=>{
 const expected=content();
 for(const name of ['lz4','big-pcluster','ztailpacking','fragments-dedupe','all-fragments','deflate','zstd','chunks','block-16k']){
  const files=[...openErofs(source(fixture(name))).walk()].filter(f=>f.type==='file');
  assert.deepEqual(files.map(f=>f.path).sort(),Object.keys(expected).sort(),name);
  for(const file of files){
   const opened=file.open();assert.ok(opened.read(0,file.size).equals(expected[file.path]),name+' '+file.path);
   // Reads that start and stop inside the compressed extents.
   for(const [from,to] of [[1,2],[4095,4097],[file.size>>1,file.size],[7,(file.size>>1)+3]])
    if(to<=file.size&&from<to)assert.ok(opened.read(from,to-from).equals(expected[file.path].subarray(from,to)),`${name} ${file.path} ${from}-${to}`);
   assert.throws(()=>opened.read(file.size,1),/out of bounds/);
  }
 }
});
test('EROFS: plain data, inlined or not, in compact and extended inodes',()=>{
 const expected=content();
 for(const options of [{},{extended:true},{inline:false}]){
  const files=[...openErofs(source(erofs(expected,options))).walk()].filter(f=>f.type==='file');
  assert.equal(files.length,Object.keys(expected).length);for(const file of files)assert.ok(file.open().read(0,file.size).equals(expected[file.path]));
 }
});
test('EROFS: what is not read is refused by its name',()=>{
 assert.throws(()=>{for(const f of openErofs(source(fixture('lzma'))).walk())if(f.type==='file')f.open().read(0,f.size);},/LZMA compression is not supported/);
 for(const [bit,name] of [[0x80,/48-bit/],[0x100,/metadata box/],[0x4000,/unknown features \(0x4000\)/]]){
  const image=Buffer.from(vendor);image.writeUInt32LE(bit,1024+80);assert.throws(()=>openErofs(source(image)),name);
 }
});
test('EROFS: a directory loop and a damaged tree end with an error',()=>{
 const image=Buffer.from(erofs({'a/b/c':Buffer.from('x')})),files=openErofs(source(image));assert.equal([...files.walk()].length,3);
 // The entry `b` is made to lead to the root.
 const at=image.indexOf(Buffer.from('...b'))-36,root=image.readUInt16LE(1024+14);assert.ok(at>0);image.writeUInt32LE(root,at+24);
 assert.throws(()=>[...openErofs(source(image)).walk()],/directory loop/);
});
test('LZ4: partial output, overlapping copies and damaged input',()=>{
 const block=Buffer.from([0x1f,0x61,1,0,5,0x10,0x62]); // 'a', then 24 more, then 'b'
 assert.equal(lz4Block(block,26).toString(),'a'.repeat(25)+'b');assert.equal(lz4Block(block,10).toString(),'a'.repeat(10));
 for(const bad of [[],[0xf0],[0x10],[0x1f,0x61,0,0,5],[0x1f,0x61,2,0,5],[0x1f,0x61,1]])assert.throws(()=>lz4Block(Buffer.from(bad),26),/Damaged LZ4/);
});
test('a GPT disk with super gives one Android system, from its partitions',async t=>{
 const dir=directory(t),names=['TMPDIR','TEMP','TMP'],before=names.map(n=>process.env[n]);fs.mkdirSync(path.join(dir,'tmp'));
 for(const name of names)process.env[name]=path.join(dir,'tmp');
 t.after(()=>names.forEach((name,i)=>{if(before[i]===undefined)delete process.env[name];else process.env[name]=before[i];}));
 const image=gpt([{name:'vbmeta',data:Buffer.alloc(4096)},{name:'super',data:superImage([{name:'system_a',data:system,zero:8192},{name:'system_b'},{name:'vendor_a',data:vendor},{name:'vendor_b'}])}]);
 for(const [name,bytes] of [['system.img',image],['system.raw',superImage([{name:'system',data:system},{name:'vendor',data:vendor}])],['sparse.bin',sparse(superImage([{name:'system_a',data:system},{name:'vendor_a',data:vendor}]))]]){
  const input=path.join(dir,name);fs.writeFileSync(input,bytes);
  const targets=await scan(input,dir);assert.equal(targets.length,1,name);const [target]=targets;
  assert.equal(target.distribution.android.sdk,36);assert.equal(target.distribution.android.securityPatch,'2025-07-05');assert.equal(target.distribution.android.vendorSecurityPatch,'2025-07-05');
  const apps=target.deps.filter(d=>d.manager==='android-apk').map(d=>[d.name,d.version,d.installEvidence.longVersionCode,d.installEvidence.path,d.installEvidence.files[0].name,d.installEvidence.files[0].sha256]);
  assert.deepEqual(apps.sort(),[['com.vendor.app','2.0','9','vendor/app/V/V.apk','V.apk',sha(vendorApp)],['org.example.app','1.0','7','system/app/Demo/Demo.apk','Demo.apk',sha(app)]]);
  assert.deepEqual(target.metadata.androidPartitions.map(p=>[p.name,p.filesystem,p.packages]),[['system','EROFS',1],['vendor','EROFS',1]]);
  assert.deepEqual(target.metadata.warnings,[]);assert.equal(target.metadata.partition,null);
  assert.ok(target.warnings.some(w=>/1 link\(s\) to application files were not followed/.test(w.message)&&w.kind==='limit'));
  if(name==='system.img')assert.ok(target.warnings.some(w=>/Partitions not read .*: vbmeta\./.test(w.message)&&w.kind==='limit'));
 }
 assert.deepEqual(fs.readdirSync(path.join(dir,'tmp')),[]);
});
test('two slots that hold a system are two systems; a slot without one is set aside by name',async t=>{
 const dir=directory(t),file=path.join(dir,'super.img');
 const other=erofs({'system/build.prop':properties('system',{release:'15',sdk:'35',security_patch:'2025-01-05'})});
 const a=[{name:'system_a',data:system},{name:'vendor_a',data:vendor}],b=[{name:'system_b',data:other}];
 // Each slot boots from its own copy of the metadata.
 fs.writeFileSync(file,superImage([],{slotPartitions:[a,b]}));
 let targets=await scan(file,dir);
 assert.deepEqual(targets.map(x=>[x.metadata.partition,x.distribution.android.sdk]),[['slot a',36],['slot b',35]]);
 assert.ok(targets.every(x=>x.warnings.some(w=>/Both slots hold a system/.test(w.message))));
 fs.writeFileSync(file,superImage([...a,{name:'system_b',data:erofs({'app/Odex/Odex.odex':Buffer.from('x')})}]));
 targets=await scan(file,dir);assert.equal(targets.length,1);assert.ok(targets[0].warnings.some(w=>/Partitions not read .*system_b/.test(w.message)));
});
test('ext4 logical partitions are read through the same system',async t=>{
 const dir=directory(t),file=path.join(dir,'super.img'),ext4=gunzipSync(fs.readFileSync(path.join(__dirname,'fixtures/android/ext4.img.gz')));
 fs.writeFileSync(file,superImage([{name:'system_a',data:ext4},{name:'vendor_a',data:vendor}]));
 const [target]=await scan(file,dir);assert.equal(target.distribution.android.sdk,34);
 assert.deepEqual(target.metadata.androidPartitions.map(p=>[p.name,p.filesystem]),[['system','ext4'],['vendor','EROFS']]);
 assert.equal(target.deps.filter(d=>d.manager==='android-apk').length,1);
});
test('a lone EROFS partition is read by its content, whatever its name',async t=>{
 const dir=directory(t),file=path.join(dir,'vendor-partition');fs.writeFileSync(file,vendor);
 const [target]=await scan(file,dir);assert.equal(target.distribution.id,'android');assert.equal(target.distribution.android.securityPatch,null);
 assert.deepEqual(target.deps.filter(d=>d.manager==='android-apk').map(d=>d.name),['com.vendor.app']);
 fs.writeFileSync(file,erofs({'etc/hostname':Buffer.from('linux')}));
 await assert.rejects(scan(file,dir),/EROFS image without Android build properties/);
});
test('a partition that cannot be read is named and leaves the inventory incomplete; without the system one, nothing is given',async t=>{
 const dir=directory(t),file=path.join(dir,'super.img'),lzma=Buffer.from(fixture('lzma')),f2fs=Buffer.alloc(8192);f2fs.writeUInt32LE(0xf2f52010,1024);
 const damaged=Buffer.from(vendor);damaged.fill(0xff,4096+32);damaged[1024+12]=40;
 fs.writeFileSync(file,superImage([{name:'system_a',data:system},{name:'vendor_a',data:damaged},{name:'odm_a',data:f2fs}]));
 const [target]=await scan(file,dir);
 assert.ok(target.metadata.warnings.some(w=>/Partition vendor_a was not read: Damaged EROFS filesystem: block size/.test(w)));
 assert.ok(target.metadata.warnings.includes('Partition odm_a was not read: F2FS filesystem is not supported'));
 assert.ok(target.coverage.some(c=>c.collector==='artifact-reader'&&c.execution==='partial'));
 fs.writeFileSync(file,superImage([{name:'system_a',data:lzma},{name:'vendor_a',data:vendor}]));
 await assert.rejects(scan(file,dir),/Android partition system_a cannot be read: EROFS with LZMA compression is not supported.*extracted partition directories/);
});
test('an application that cannot be read is stated, and the others are read',async t=>{
 const dir=directory(t),file=path.join(dir,'super.img');
 fs.writeFileSync(file,superImage([{name:'system',data:erofs({'system/build.prop':properties('system'),'system/app/Bad/Bad.apk':Buffer.alloc(5000,1),'system/app/Demo/Demo.apk':app})}]));
 const [target]=await scan(file,dir);
 assert.deepEqual(target.deps.filter(d=>d.manager==='android-apk').map(d=>d.name),['org.example.app']);
 const coverage=target.coverage.find(c=>c.collector==='android-apk');assert.equal(coverage.found,2);assert.equal(coverage.failed,1);assert.equal(coverage.execution,'partial');
 assert.ok(target.warnings.some(w=>/system\/app\/Bad\/Bad\.apk/.test(w.message)));
});
test('super metadata: the backup is used, checksums are verified and bounds are strict',()=>{
 const image=superImage([{name:'system',data:system}]),metadata=4096+8192;
 const broken=Buffer.from(image);broken.fill(0,4096,8192);broken[metadata+200]^=1;
 assert.equal(readSuper(source(broken)).partitions[0].name,'system');
 for(const copy of [0,1,2,3])broken[metadata+copy*65536+200]^=copy?1:0;
 assert.throws(()=>readSuper(source(broken)),/table checksum mismatch/);
 const cut=readSuper(source(image.subarray(0,image.length-4096)));assert.match(cut.partitions[0].error,/outside its image/);
});
test('sparse images with damaged chunks are refused',()=>{
 const image=sparse(Buffer.concat([Buffer.alloc(8192,3),Buffer.from(vendor)]));assert.equal(sparseSource(source(image)).size%4096,0);
 for(const [at,value] of [[16,1],[20,0xffffffff],[28+8,5],[28,0xcac9]]){const bad=Buffer.from(image);bad.writeUInt32LE(value,at);assert.throws(()=>sparseSource(source(bad)),/Android sparse image with/);}
});
const appsOf=target=>target.deps.filter(d=>d.manager==='android-apk').map(d=>[d.name,d.installEvidence.path,d.installEvidence.files[0].sha256]).sort();
const expectedApps=[['com.vendor.app','vendor/app/V/V.apk',sha(vendorApp)],['org.example.app','system/app/Demo/Demo.apk',sha(app)]];
const set={'android-info.txt':Buffer.from('board=demo\n'),'boot.img':Buffer.alloc(9000,1),'vbmeta.img':Buffer.alloc(4096),'super_empty.img':Buffer.alloc(4096),'system_other.img':Buffer.from(vendor),'system.img':system,'vendor.img':sparse(vendor)};
test('factory ZIP: the image archive inside is read, stored or deflated, with ZIP64 sizes',async t=>{
 const dir=directory(t),file=path.join(dir,'demo-factory.zip');
 for(const [inner,stored] of [[zip(set),true],[zip(set,{zip64:true}),false]]){
  fs.writeFileSync(file,zip({'demo/flash-all.sh':Buffer.from('#!/bin/sh'),'demo/bootloader-demo.img':Buffer.alloc(100),'demo/image-demo.zip':{data:inner,stored}},{zip64:!stored}));
  const [target,...others]=await scan(file,dir);assert.equal(others.length,0);assert.deepEqual(appsOf(target),expectedApps);
  assert.equal(target.metadata.diskFormat,'Android (ZIP, EROFS)');assert.deepEqual(target.metadata.warnings,[]);
  assert.ok(target.warnings.some(w=>/Partitions not read .*: boot, super_empty, system_other, vbmeta\./.test(w.message)));
 }
});
test('a ZIP or a directory of partition images is one system; an image that super already holds is not read twice',async t=>{
 const dir=directory(t),file=path.join(dir,'img.zip'),images=path.join(dir,'images');fs.mkdirSync(images);
 const members={'super.img':sparse(superImage([{name:'system_a',data:system},{name:'vendor_a',data:vendor}])),'product.img':erofs({'etc/build.prop':properties('product')})};
 fs.writeFileSync(file,zip(members));assert.deepEqual(appsOf((await scan(file,dir))[0]),expectedApps);
 for(const [name,bytes] of Object.entries(members))fs.writeFileSync(path.join(images,name),bytes);
 // The layout of the emulator packages: a disk, and one of its partitions beside it.
 fs.writeFileSync(path.join(images,'vendor.img'),gpt([{name:'vendor',data:vendor}]));
 let [target]=await scan(images,dir);assert.deepEqual(appsOf(target),expectedApps);
 assert.deepEqual(target.metadata.androidPartitions.map(p=>p.name),['system','vendor','product']);
 fs.writeFileSync(path.join(images,'vendor.img'),vendor);fs.writeFileSync(path.join(images,'super.img'),superImage([{name:'system',data:system},{name:'vendor',data:vendor}]));
 [target]=await scan(images,dir);assert.ok(target.warnings.some(w=>/another image holds the same partition: vendor\.img/.test(w.message)));
});
test('what is not an Android image set stays what it was',t=>{
 const {isAndroidImage}=require('../lib/system-inventory/android/image/read'),dir=directory(t),put=(name,bytes)=>{const file=path.join(dir,name);fs.mkdirSync(path.dirname(file),{recursive:true});fs.writeFileSync(file,bytes);return file;};
 assert.equal(isAndroidImage(put('project.zip',zip({'image-tools.zip':zip({'a.txt':Buffer.from('a')}),'index.js':Buffer.from('1')}))),false);
 put('plain/system.img',Buffer.alloc(20000));put('plain/product.img',Buffer.from('a photo'));assert.equal(isAndroidImage(path.join(dir,'plain')),false);
 put('root/system/build.prop',properties('system'));put('root/vendor.img',vendor);assert.equal(isAndroidImage(path.join(dir,'root')),false);
 assert.equal(isAndroidImage(path.join(dir,'missing')),false);assert.equal(isAndroidImage(put('empty.img',Buffer.alloc(0))),false);
});
test('archives that are not read are refused by name',async t=>{
 const dir=directory(t),file=path.join(dir,'in.zip'),refuse=async(members,reason)=>{fs.writeFileSync(file,zip(members));await assert.rejects(scan(file,dir),reason);};
 await refuse({'system.new.dat.br':Buffer.from('x'),'system.transfer.list':Buffer.from('4')},/Block-based OTA archive \(system\.new\.dat\) is not supported/);
 await refuse({'super.img_sparsechunk.0':Buffer.from('x')},/Split sparse images .* join them with simg2img/);
 await refuse({'a/system.img':system,'b/system.img':system},/Several sets of Android partition images/);
 await refuse({'android-info.txt':Buffer.from('x'),'system.img':{data:system,flags:1}},/encrypted in the ZIP/);
 await refuse({'android-info.txt':Buffer.from('x'),'system.img':Buffer.alloc(20000,5)},/system\.img cannot be read: no known filesystem/);
 const damaged=zip({'android-info.txt':Buffer.from('x'),'system.img':system});damaged[damaged.indexOf('system.img')+300]^=0xff;fs.writeFileSync(file,damaged);
 await assert.rejects(scan(file,dir),/Invalid ZIP archive: data of system\.img/);
});
const words=Buffer.alloc(8192,'VigieVuln '),XZ=Buffer.from('/Td6WFoAAATm1rRGBMA6gEAhARwAAAAAAAAAAJAKOrfgH/8AMl0AKxpI5rj2Il0g0tFl3UYRcDK1lCTGIkPJOo6UfmFMbRmZeIq73tDiUhgl8qaFZcHx4AAAAAAp6YtDFvC/5gABVoBAAAAAmNdwM7HEZ/sCAAAAAARZWg==','base64'),
 BZ=Buffer.from('QlpoOTFBWSZTWUt9AVAAAzMTgEAAAQACpQIAIABQhgQJqlGDhRTCim9FFMiimtlFMKKdKKdKKfFFPC7kinChIJb6AqA=','base64');
test('full OTA: every operation type, in any order, over several extents',async()=>{
 const copy=Buffer.alloc(4096,9);
 const bytes=payload([{name:'demo',size:9*4096,operations:[{type:8,data:XZ,extents:[[5,1],[0,1]]},{type:1,data:BZ,extents:[[1,2]]},{type:6,extents:[[3,1]]},{type:0,data:copy,extents:[[4,1]]},{type:7,extents:[[6,2]]}]}]);
 const [{source:demo,error}]=await readPayload(source(bytes));assert.equal(error,null);assert.equal(demo.size,9*4096);
 const expected=Buffer.concat([words.subarray(4096),words,Buffer.alloc(4096),copy,words.subarray(0,4096),Buffer.alloc(8192)]);
 assert.ok(demo.read(0,8*4096).equals(expected));assert.ok(demo.read(4000,5000).equals(expected.subarray(4000,9000)));
 // The last block is computed by the device (verity): it is absent, not zero.
 assert.throws(()=>demo.read(8*4096,1),/data of a partition is missing/);
});
test('full OTA: the decoder serves a large payload, and damaged data is an error',async()=>{
 const many=Array.from({length:900},(_,i)=>({type:i%2?1:8,data:i%2?BZ:XZ,extents:[[i*2,2]]})),[{source:demo}]=await readPayload(source(payload([{name:'demo',operations:many}])));
 for(let i=0;i<900;i++)assert.ok(demo.read(i*8192,8192).equals(words));
 const broken=Buffer.from(XZ);broken[40]^=0xff;
 for(const [operation,reason] of [[{type:8,data:broken,extents:[[0,2]]},/compressed data/],[{type:8,data:XZ,extents:[[0,1]]},/compressed data/],[{type:8,data:XZ,extents:[[0,3]]},/compressed data/],[{type:8,data:XZ,hash:Buffer.alloc(32),extents:[[0,2]]},/hash mismatch/],[{type:0,data:Buffer.alloc(8192),extents:[[0,1]]},/operation size/]]){
  const [part]=await readPayload(source(payload([{name:'demo',operations:[operation]}])));assert.throws(()=>part.source.read(0,4096),reason);
 }
 const [overlap]=await readPayload(source(payload([{name:'demo',operations:[{type:6,extents:[[0,2]]},{type:6,extents:[[1,2]]}]}])));assert.match(overlap.error,/overlap/);
});
test('OTA ZIP, payload.bin alone and its directory give the same system; partial and incremental ones are refused',async t=>{
 const dir=directory(t),partitions=[{name:'boot',data:Buffer.alloc(5000,1)},{name:'system',data:system},{name:'vendor',data:vendor}],bytes=payload(partitions);
 const ota=path.join(dir,'ota.zip'),alone=path.join(dir,'payload.bin');
 fs.writeFileSync(ota,zip({'payload.bin':{data:bytes,stored:true},'META-INF/com/android/metadata':Buffer.from('x')}));fs.writeFileSync(alone,bytes);
 for(const input of [ota,alone,dir]){
  const [target]=await scan(input,dir);assert.deepEqual(appsOf(target),expectedApps);assert.equal(target.distribution.android.sdk,36);
  assert.ok(target.warnings.some(w=>/Partitions not read .*: boot\./.test(w.message)));
 }
 for(const [data,reason] of [[payload(partitions,{partial:true}),/Partial OTA \(boot, system, vendor\) is not supported/],[payload(partitions,{minor:9}),/Incremental OTA is not supported.*Use the full OTA/],
  [payload([{name:'system',data:system,old:true}]),/Incremental OTA/],[payload([{name:'system',operations:[{type:4,extents:[[0,1]]}]}]),/Incremental OTA/],[payload(partitions,{version:1}),/version 1 is not supported/],[bytes.subarray(0,60),/payload\.bin: truncated manifest/]]){
  fs.writeFileSync(alone,data);await assert.rejects(scan(alone,dir),reason);
 }
});
test('the fingerprint is that of the device, not that of its generic system partition',async t=>{
 const dir=directory(t),file=path.join(dir,'system.img');
 fs.writeFileSync(file,erofs({'system/build.prop':Buffer.concat([properties('system'),Buffer.from('ro.system.build.fingerprint=google/generic_system/generic:16/X/1:user/release-keys\n')])}));
 const [target]=await scan(file,dir);assert.deepEqual(target.distribution.android.conflicts,[]);assert.equal(target.distribution.android.fingerprint,'google/demo/demo:16/X/1:user/release-keys');
});
test('the files of an image are compared with the lists of known malicious applications, even without a readable manifest',async t=>{
 const dir=directory(t),file=path.join(dir,'system.img'),odd=Buffer.alloc(5000,1);
 fs.writeFileSync(file,erofs({'system/build.prop':properties('system'),'system/app/Bad/Bad.apk':odd,'system/app/Demo/Demo.apk':app}));
 const [target]=await scan(file,dir);assert.deepEqual(target.distribution.android.unreadApks,[{path:'system/app/Bad/Bad.apk',sha256:sha(odd)}]);
 const result=await require('../lib/artifacts/android-applications').assessAndroidApplications(target,{offline:true,cacheDir:path.join(dir,'cache')});
 assert.equal(result.summary.known.compared,2);assert.equal(result.summary.known.withoutHash,0);
});
test('damaged and truncated images never crash the readers',()=>{
 let seed=7;const random=n=>{seed=(Math.imul(seed,1664525)+1013904223)>>>0;return Math.floor(seed/2**32*n);};
 const images=[vendor,...['lz4','fragments-dedupe','ztailpacking','chunks'].map(fixture)],container=superImage([{name:'system_a',data:vendor}]),zipped=zip({...set,'super.img':{data:container,stored:true}},{zip64:true});
 const run=bytes=>{try{for(const f of openErofs(source(bytes)).walk())if(f.type==='file'){const o=f.open();o.read(0,Math.min(o.size,1<<20));}}catch(error){
  assert.ok(!(error instanceof TypeError)&&!/call stack|Invalid array|out of range\. It/.test(error.message),error.stack);}};
 for(let i=0;i<400;i++){
  const bytes=Buffer.from(images[i%images.length]);
  if(i%7===0){run(bytes.subarray(0,random(bytes.length)));continue;}
  for(let j=0;j<=random(8);j++)bytes.writeUInt32LE(random(2)?0xffffffff:random(2**32),random(Math.min(bytes.length,random(2)?8192:bytes.length)-4));
  run(bytes);
  const outer=Buffer.from(container);outer[4096+random(8192+65536*4)]=random(256);
  try{readSuper(source(outer));}catch(error){assert.ok(!(error instanceof TypeError),error.stack);}
  const archive=Buffer.from(zipped);for(let j=0;j<3;j++)archive[random(2)?random(archive.length):archive.length-1-random(300)]=random(256);
  try{const input=source(i%5?archive:archive.subarray(0,random(archive.length)));for(const entry of openZip(input))peek(input,entry,4096);}catch(error){assert.ok(!(error instanceof TypeError),error.stack);}
 }
});

test('ZIP: the first bytes of a member never inflate more than a small part of it',()=>{
 const noise=Buffer.from(Array.from({length:15000},(_,i)=>Math.imul(i+1,2654435761)>>>24));
 for(const data of [Buffer.alloc(64*1024*1024),Buffer.concat([noise,Buffer.alloc(64*1024*1024)]),Buffer.concat([noise,noise,noise]),Buffer.from('short')]){
  const bytes=zip({'system.img':data}),[entry]=openZip(source(bytes)),zlib=require('node:zlib'),original=zlib.inflateRawSync;let most=0;
  zlib.inflateRawSync=(input,options)=>{const limit=options.maxOutputLength;most=Math.max(most,limit);return original(input,options);};
  let head;try{head=peek(source(bytes),entry,16384);}finally{zlib.inflateRawSync=original;}
  assert.ok(head.equals(data.subarray(0,16384)));assert.ok(most<=256*1024,String(most));assert.ok(head.buffer.byteLength<=65536);
 }
});
test('a damaged or modified member is refused, stored as well as compressed',async t=>{
 const dir=directory(t),file=path.join(dir,'in.zip');
 const change=bytes=>{const at=bytes.indexOf('2025-07-05');assert.ok(at>0);bytes[at+3]=0x36;return bytes;};
 for(const bytes of [zip({'system.img':{data:system,stored:true}}),zip({'payload.bin':{data:payload([{name:'system',data:system}]),stored:true}}),zip({'a/flash-all.sh':Buffer.from('x'),'a/image-a.zip':{data:zip({'system.img':{data:system,stored:true}}),stored:true}})]){
  fs.writeFileSync(file,bytes);assert.equal((await scan(file,dir))[0].distribution.android.securityPatch,'2025-07-05');
  fs.writeFileSync(file,change(bytes));await assert.rejects(scan(file,dir),/Invalid ZIP archive: data of .*damaged or modified/);
 }
});
test('super metadata: partitions cannot share extents, and the super partitions of one image are counted together',()=>{
 const {sha256}=require('./helpers/android-image'),{superBudget}=require('../lib/system-inventory/android/image/partitions');
 const image=superImage([{name:'a',data:vendor},{name:'b',data:vendor}],{slots:1}),shared=Buffer.from(image);
 // The second partition starts at the first extent, and takes them all. The checksums are made valid again.
 for(const copy of [0,1]){
  const header=shared.subarray(12288+copy*65536,12288+(copy+1)*65536),tables=header.subarray(128,128+header.readUInt32LE(44));
  tables.writeUInt32LE(0,52+40);tables.writeUInt32LE(header.readUInt32LE(96),52+44);sha256(tables).copy(header,48);header.fill(0,12,44);sha256(header.subarray(0,128)).copy(header,12);
 }
 assert.throws(()=>readSuper(source(shared)),/partitions that share extents/);
 const budget=superBudget();for(let i=0;i<8;i++)assert.equal(readSuper(source(image),budget).partitions.length,2);
 assert.throws(()=>readSuper(source(image),budget),/Too many Android super partitions/);
 assert.throws(()=>readSuper(source(image),{supers:1,extents:1}),/Too many extents/);
 // Dozens of partitions in each slot are an ordinary device.
 const many=slot=>Array.from({length:60},(_,i)=>({name:`part${i}_${slot}`,data:Buffer.alloc(8192,i)}));
 assert.equal(readSuper(source(superImage([...many('a'),...many('b')]))).partitions.length,120);
});
test('full OTA: hundreds of thousands of operations are read, millions are refused while they are parsed',async()=>{
 const varint=value=>{const out=[];do{out.push(value%128|(value>127?128:0));value=Math.floor(value/128);}while(value);return out;};
 // `operation` gives the bytes of operation i; the partition is the only one.
 function manifest(count,operation,size){
  const body=[10,1,0x73,0x3a,varint(size).length+1,8,...varint(size)],chunks=[Buffer.from(body)];for(let i=0;i<count;i++){const bytes=operation(i);chunks.push(Buffer.from([0x42,...varint(bytes.length),...bytes]));}
  const partition=Buffer.concat(chunks),all=Buffer.concat([Buffer.from([24,128,32,0x6a,...varint(partition.length)]),partition]),header=Buffer.alloc(24);
  header.write('CrAU');header.writeBigUInt64BE(2n,4);header.writeBigUInt64BE(BigInt(all.length),12);return Buffer.concat([header,all]);
 }
 const zero=i=>{const start=varint(i);return [8,6,0x32,start.length+3,8,...start,16,1];};
 const [part]=await readPayload(source(manifest(200000,zero,200000*4096)));assert.equal(part.error,null);assert.equal(part.source.size,200000*4096);
 assert.ok(part.source.read(199999*4096,4096).equals(Buffer.alloc(4096)));
 await assert.rejects(readPayload(source(manifest(1000001,()=>[],4096))),/too many operations/);
 const extents=Array(5000).fill([0x32,4,8,0,16,1]).flat();await assert.rejects(readPayload(source(manifest(301,()=>extents,4096))),/too many extents/);
});
test('one ext4 image is a set when it holds an Android system',async t=>{
 const {isAndroidImage}=require('../lib/system-inventory/android/image/read'),{openExt}=require('../lib/system-inventory/android/image/ext');
 const dir=directory(t),images=path.join(dir,'images'),file=path.join(dir,'small.zip'),ext4=gunzipSync(fs.readFileSync(path.join(__dirname,'fixtures/android/ext4.img.gz')));fs.mkdirSync(images);
 const files=openExt(source(ext4));assert.ok(files.has('build.prop'));for(const name of ['build.pro','build.prop/x','system/build.prop'])assert.ok(!files.has(name),name);
 fs.writeFileSync(path.join(images,'system.img'),ext4);fs.writeFileSync(file,zip({'system.img':ext4}));
 for(const input of [images,file]){const [target]=await scan(input,dir);assert.equal(target.distribution.android.sdk,34);}
 // The same filesystem without that file: a directory that is not Android stays a directory.
 const other=Buffer.from(ext4);for(let at;(at=other.indexOf('build.prop'))>=0;)other[at]=0x78;
 fs.writeFileSync(path.join(images,'system.img'),other);assert.equal(isAndroidImage(images),false);
 let seed=3;const random=n=>{seed=(Math.imul(seed,1664525)+1013904223)>>>0;return Math.floor(seed/2**32*n);};
 for(let i=0;i<300;i++){const bad=Buffer.from(ext4);for(let j=0;j<6;j++)bad.writeUInt32LE(random(2)?0xffffffff:random(2**32),random(2)?1024+random(256):random(Math.min(bad.length,65536)-4));try{openExt(source(bad)).has('build.prop');}catch(error){assert.ok(!(error instanceof TypeError),error.stack);}}
});
test('a Linux EROFS filesystem is not presented as a system whose packages were read',async t=>{
 const dir=directory(t),file=path.join(dir,'linux.img'),linux=erofs({'etc/os-release':Buffer.from('ID=debian\nVERSION_ID=12\n'),'var/lib/dpkg/status':Buffer.from('Package: example\nVersion: 1.0\nArchitecture: amd64\nStatus: install ok installed\n\n')});
 fs.writeFileSync(file,linux);await assert.rejects(scan(file,dir),/EROFS image without Android build properties.*Extract the files and scan their directory/);
 // On a disk, the reader of Linux partitions takes over: it reads the others and says that this one was not.
 fs.writeFileSync(file,gpt([{name:'root',data:linux}]));
 assert.equal(await require('../lib/system-inventory/android/image/read').readAndroidImage(file,dir,{budget:{bytes:1e9}}),null);
});
test('the root of a Linux or Windows system keeps its own inventory, whatever image lies in it',async t=>{
 const {isAndroidImage}=require('../lib/system-inventory/android/image/read'),dir=directory(t),ext4=gunzipSync(fs.readFileSync(path.join(__dirname,'fixtures/android/ext4.img.gz')));
 const put=(root,files)=>{for(const [name,bytes] of Object.entries(files)){const file=path.join(dir,root,name);fs.mkdirSync(path.dirname(file),{recursive:true});fs.writeFileSync(file,bytes);}return path.join(dir,root);};
 const images={'system.img':ext4,'vendor.img':vendor,'super.img':superImage([{name:'system',data:system}]),'payload.bin':payload([{name:'system',data:system}]),'android-info.txt':'x'};
 const status='Package: example\nVersion: 1.0\nArchitecture: amd64\nStatus: install ok installed\n\n';
 // Without os-release too: the package database is enough.
 for(const [name,files] of [['debian',{'etc/os-release':'ID=debian\nVERSION_ID=12\n','var/lib/dpkg/status':status}],['bare',{'var/lib/dpkg/status':status}]]){
  const root=put(name,{...images,...files}),[target,...others]=await scan(root,dir);
  assert.equal(others.length,0);assert.notEqual(target.distribution?.id,'android');assert.deepEqual(target.packages.map(p=>p.name),['example'],name);
 }
 assert.equal(isAndroidImage(put('windows',{...images,'WINDOWS/system32/config/SOFTWARE':'x'})),false);
 // The package of the official emulator: a build.prop and a data directory beside the images.
 const emulator=put('emulator',{'system.img':system,'vendor.img':vendor,'build.prop':'ro.a=1\n','data/misc/x':'x'});
 assert.equal(isAndroidImage(emulator),true);assert.deepEqual(appsOf((await scan(emulator,dir))[0]),expectedApps);
});
test('files that only have the name of an archive or of an image do not hide the system beside them',async t=>{
 const dir=directory(t),file=path.join(dir,'in.zip'),text=Buffer.from('text'),other=zip({'readme.txt':text}),inner=zip(set);
 const read=async members=>{fs.writeFileSync(file,zip(members));const targets=await scan(file,dir);assert.equal(targets.length,1);assert.deepEqual(appsOf(targets[0]),expectedApps);return targets[0].warnings.map(w=>w.message).join('\n');};
 const unread=/ZIP archives of the input not read: refs\/image-x\.zip, refs\/image-y\.zip\./;
 assert.match(await read({...set,'refs/image-x.zip':other,'refs/image-y.zip':other}),unread);
 // The same with a flashing script, as in the archives of some custom systems, and beside a real factory archive.
 assert.match(await read({...set,'flash-all.sh':text,'refs/image-x.zip':other,'refs/image-y.zip':text}),unread);
 const broken=zip({'image.txt':Buffer.alloc(5000,7)});broken[45]^=0xff;
 assert.match(await read({'d/flash-all.sh':text,'refs/image-x.zip':other,'refs/image-y.zip':{data:broken,stored:true},'d/image-d.zip':inner}),unread);
 assert.match(await read({'refs/image-a.zip':other,'d/flash-all.sh':text,'d/image-d.zip':inner}),/not read: refs\/image-a\.zip\./);
 await read({...set,'docs/payload.bin':text,'docs/product.img':text});
});
test('two systems in one archive are refused, never one of them chosen',async t=>{
 const dir=directory(t),file=path.join(dir,'in.zip'),text=Buffer.from('x'),other=erofs({'system/build.prop':properties('system',{release:'15',sdk:'35'})}),ota=payload([{name:'system',data:system}]);
 for(const [members,reason] of [
  [{'firmware/payload.bin':ota,'other/system.img':other},/payload\.bin and partition images of another system \(other\/system\.img\)/],
  [{'firmware/payload.bin':ota,'vendor.img':vendor},/another system \(vendor\.img\)/],
  [{'firmware/payload.bin':ota,'flash-all.sh':text,'image-demo.zip':zip({'system.img':other})},/Several Android systems in one archive \(image-demo\.zip, firmware\/payload\.bin\)/],
  [{'system.img':system,'flash-all.sh':text,'image-demo.zip':zip({'system.img':other})},/Several Android systems in one archive \(image-demo\.zip, system\.img\)/],
  [{'a/flash-all.sh':text,'a/image-a.zip':zip({'system.img':system}),'b/image-b.zip':zip({'system.img':other})},/Several Android factory images/],
  [{'a/payload.bin':ota,'b/payload.bin':ota},/Several Android OTA payloads/],
 ]){fs.writeFileSync(file,zip(members));await assert.rejects(scan(file,dir),reason);}
});
test('a payload beside the partitions extracted from it is one system',async t=>{
 const dir=directory(t),images=path.join(dir,'images'),file=path.join(dir,'in.zip'),bytes=payload([{name:'boot',data:Buffer.alloc(5000,1)},{name:'system',data:system},{name:'vendor',data:vendor,size:vendor.length+40960}]);fs.mkdirSync(images);
 const members={'payload.bin':bytes,'boot.img':Buffer.alloc(5000,1),'system.img':system,'vendor.img':vendor};
 for(const [name,data] of Object.entries(members))fs.writeFileSync(path.join(images,name),data);fs.writeFileSync(file,zip(members));
 for(const input of [images,file]){
  const [target]=await scan(input,dir);assert.deepEqual(appsOf(target),expectedApps);assert.ok(target.warnings.some(w=>/another image holds the same partition: system\.img, vendor\.img\./.test(w.message)));
 }
});
