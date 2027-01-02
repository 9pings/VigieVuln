'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),os=require('node:os');
const {gunzipSync}=require('node:zlib'),{createHash}=require('node:crypto');
const {acquireInventories}=require('../lib/artifacts/scan');
const {openErofs}=require('../lib/system-inventory/android/image/erofs');
const {checkRange,sparseSource}=require('../lib/system-inventory/android/image/source');
const {readSuper}=require('../lib/system-inventory/android/image/partitions');
const {openZip,peek}=require('../lib/system-inventory/android/image/zip');
const {lz4Block}=require('../lib/system-inventory/android/image/lz4');
const {erofs,superImage,gpt,sparse,zip,properties,content}=require('./helpers/android-image');
const {apk}=require('./fixtures/android/synthetic');
const fixtures=path.join(__dirname,'fixtures/android/erofs');
const fixture=name=>gunzipSync(fs.readFileSync(path.join(fixtures,name+'.img.gz')));
const source=bytes=>({size:bytes.length,read(offset,length){checkRange(bytes.length,offset,length);return Buffer.from(bytes.subarray(offset,offset+length));}});
const sha=bytes=>createHash('sha256').update(bytes).digest('hex');
function directory(t){const dir=fs.mkdtempSync(path.join(os.tmpdir(),'android-image-'));t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));return dir;}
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
