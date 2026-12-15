'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),os=require('node:os');
const {collectSystemInventory}=require('../lib/system-inventory/collect');
const {inventoryTarget,writeSnapshot,readSnapshot}=require('../lib/artifacts/scan');
const props='ro.build.version.release=14\nro.build.version.sdk=34\nro.build.version.codename=REL\nro.build.version.security_patch=2025-05-05\nro.build.fingerprint=example/device/build\n';
function root(t){const dir=fs.mkdtempSync(path.join(os.tmpdir(),'android-identity-'));t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));return dir;}
function put(dir,name,text){fs.mkdirSync(path.dirname(path.join(dir,name)),{recursive:true});fs.writeFileSync(path.join(dir,name),text);}
test('Android properties keep partition provenance, conflicts and separate vendor SPL',async t=>{
 const dir=root(t);put(dir,'system/build.prop',props);put(dir,'vendor/build.prop','ro.vendor.build.security_patch=2024-12-05\nro.vendor.build.fingerprint=vendor/build\n');
 let result=await collectSystemInventory(dir),a=result.distribution.android;
 assert.equal(result.distribution.id,'android');assert.equal(result.distribution.versionId,'14');assert.equal(a.sdk,34);assert.equal(a.securityPatch,'2025-05-05');assert.equal(a.vendorSecurityPatch,'2024-12-05');assert.equal(a.fingerprint,'example/device/build');
 assert.equal(result.packages.length,0);assert.equal(result.software.length,1);assert.equal(result.software[0].manager,'android-os');assert.equal(a.evidence.find(e=>e.key==='ro.vendor.build.security_patch').partition,'vendor');assert.match(a.evidence[0].sha256,/^[a-f0-9]{64}$/);
 put(dir,'product/etc/build.prop','ro.build.version.security_patch=2025-06-05\n');
 result=await collectSystemInventory(dir);a=result.distribution.android;
 assert.equal(a.securityPatch,null);assert.deepEqual(a.conflicts[0].values,['2025-05-05','2025-06-05']);assert.equal(a.conflicts[0].evidence[1].partition,'product');assert.equal(result.coverage[0].status,'incomplete');
});
test('duplicate keys, missing identity, invalid dates and future dates remain incomplete',async t=>{
 const dir=root(t);
 for(const text of ['ro.build.version.sdk=34\n',props+'ro.build.version.sdk=35\n',props.replace('2025-05-05','2025-02-31'),props.replace('2025-05-05','2099-01-01')]){
  put(dir,'system/build.prop',text);const result=await collectSystemInventory(dir);assert.equal(result.distribution.id,'android');assert.equal(result.coverage[0].status,'incomplete');
 }
});
test('partition-scoped SPL variants preserve agreement and conflicting evidence',async t=>{
 for(const partition of ['system','product','system_ext','odm','system_dlkm','vendor_dlkm','odm_dlkm'])for(const suffix of ['security_patch','version.security_patch']){
  const dir=root(t),key=`ro.${partition}.build.${suffix}`,file=`${partition}/build.prop`;
  for(const spl of ['2025-04-05','2025-05-05','2025-06-01']){
   put(dir,'system/build.prop',props);put(dir,file,(partition==='system'?props:'')+`${key}=${spl}\n`);
   const result=await collectSystemInventory(dir),a=result.distribution.android;
   assert.equal(a.securityPatch,spl==='2025-05-05'?'2025-05-05':null,key);
   if(spl==='2025-05-05'){assert.deepEqual(a.conflicts,[]);continue;}
   const conflict=a.conflicts.find(c=>c.field==='securityPatch');assert.ok(conflict,key);
   assert.deepEqual(conflict.values,['2025-05-05',spl]);
   assert.ok(conflict.evidence.some(e=>e.key===key&&e.value===spl&&e.partition===partition&&e.path===file));
   assert.equal(result.coverage[0].status,'incomplete');
  }
 }
});
test('standalone system and vendor partitions map root properties without recursive discovery',async t=>{
 const dir=root(t);put(dir,'build.prop',props);
 let result=await collectSystemInventory(dir);assert.equal(result.distribution.android.evidence[0].partition,'system');
 put(dir,'build.prop','ro.vendor.build.version.sdk=34\nro.vendor.build.security_patch=2025-05-05\n');
 result=await collectSystemInventory(dir);assert.equal(result.distribution.android.evidence[0].partition,'vendor');assert.equal(result.distribution.android.sdk,null);assert.equal(result.distribution.android.securityPatch,null);
 fs.unlinkSync(path.join(dir,'build.prop'));put(dir,'backup/system/build.prop',props);
 assert.notEqual((await collectSystemInventory(dir)).distribution.id,'android');
});
test('Linux root with Android files has exactly the same inventory as before',async t=>{
 const dir=root(t);put(dir,'etc/os-release','ID=debian\nVERSION_ID=12\n');put(dir,'var/lib/dpkg/status','Package: libc6\nStatus: install ok installed\nVersion: 2.36\nArchitecture: amd64\n');
 const before=await collectSystemInventory(dir);put(dir,'system/build.prop',props);put(dir,'build.prop',props);
 assert.deepEqual(await collectSystemInventory(dir),before);assert.equal(before.packages.length,1);
});
test('image filenames alone do not turn an ordinary root into an Android image set',async t=>{
 const dir=root(t),before=await collectSystemInventory(dir);
 for(const name of ['system.img','vendor.img','product.img','super.img','super_empty.img','payload.bin']){
  put(dir,name,'unrelated data');
  assert.deepEqual(await collectSystemInventory(dir),before,name);
  fs.unlinkSync(path.join(dir,name));
 }
 const f2fs=Buffer.alloc(12288);f2fs.writeUInt32LE(0xf2f52010,1024);put(dir,'system.img',f2fs);
 assert.deepEqual(await collectSystemInventory(dir),before);
});
test('Android update and factory image sets still require extraction',async t=>{
 for(const marker of ['META-INF/com/google/android','android-info.txt']){
  const dir=root(t);
  if(marker.endsWith('.txt'))put(dir,marker,'require board=example\n');
  else fs.mkdirSync(path.join(dir,marker),{recursive:true});
  put(dir,'system.img','partition bytes');
  await assert.rejects(collectSystemInventory(dir),/Android partition image set must be extracted/);
 }
});
test('symlink escapes and oversized properties are unreadable evidence',async t=>{
 const dir=root(t),outside=root(t);put(outside,'build.prop',props);fs.mkdirSync(path.join(dir,'system'));fs.symlinkSync(path.join(outside,'build.prop'),path.join(dir,'system/build.prop'));
 let result=await collectSystemInventory(dir);assert.equal(result.distribution.android.evidence.length,0);assert.equal(result.coverage[0].status,'incomplete');
 fs.unlinkSync(path.join(dir,'system/build.prop'));put(dir,'system/build.prop','a'.repeat(1024*1024+1));
 result=await collectSystemInventory(dir);assert.equal(result.distribution.android.files[0].status,'unreadable');
 put(dir,'system/build.prop','ro.build.version.sdk=34\n'.repeat(10001));
 result=await collectSystemInventory(dir);assert.equal(result.distribution.android.files[0].status,'unreadable');const limit=result.warnings.find(w=>w.message?.includes('record limit'));assert.ok(limit);assert.equal(limit.kind,'failure','an unreadable property file is a failure');
});
test('saved inventory round-trip retains Android system, missing fields, conflicts and origins',async t=>{
 const dir=root(t);put(dir,'system/build.prop',props);put(dir,'vendor/build.prop','ro.build.version.security_patch=2025-04-05\n');
 const target=await inventoryTarget({root:dir,kind:'rootfs',metadata:{format:'directory',source:dir}},{offline:true});
 const file=path.join(root(t),'inventory.json');await writeSnapshot(file,[target],{validate:true});const replay=readSnapshot(file)[0];
 assert.deepEqual(replay.distribution,target.distribution);assert.deepEqual(replay.deps,target.deps);assert.equal(replay.evidence,'cached-inventory');assert.equal(replay.originalEvidence,'content-inventory');assert.equal(replay.deps.length,1);
});
test('nested GSI, side by side partitions and system/system are one system',async t=>{
 for(const prefix of ['system','system/system']){
  const dir=root(t);put(dir,prefix+'/build.prop',props);
  put(dir,'system/product/etc/build.prop','ro.product.build.version.sdk=34\n');
  put(dir,'system/system_ext/etc/build.prop','ro.system_ext.build.version.sdk=34\n');
  put(dir,'vendor/build.prop','ro.vendor.build.security_patch=2025-01-05\n');
  const result=await collectSystemInventory(dir);
  assert.equal(result.distribution.android.files.length,4);assert.equal(result.software.length,1);
  assert.equal(result.distribution.android.securityPatch,'2025-05-05');
 }
});
test('standalone product etc/build.prop identifies Android without claiming system SPL',async t=>{
 const dir=root(t);put(dir,'etc/build.prop','ro.product.build.version.sdk=34\nro.product.build.version.release=14\nro.product.build.version.security_patch=2025-05-05\n');
 const result=await collectSystemInventory(dir);
 assert.equal(result.distribution.id,'android');assert.equal(result.distribution.android.securityPatch,null);
 assert.equal(result.distribution.android.files[0].partition,'product');assert.deepEqual(result.ownedDirectories,['.']);
});
test('compatibility fingerprint mismatch is retained as incomplete evidence',async t=>{
 const dir=root(t);put(dir,'system/build.prop',props.replace('example/device/build','vendor/product/device:4.3/ID/123:user/release-keys'));
 const result=await collectSystemInventory(dir);assert.equal(result.distribution.versionId,'14');
 assert.ok(result.distribution.android.issues.some(s=>s.includes('fingerprint release differs')));
});

test('an Android root whose os-release names Android is identified from its build properties',async t=>{
 const fs=require('node:fs'),path=require('node:path'),os=require('node:os');
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'vv-android-osrelease-'));t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
 fs.mkdirSync(path.join(root,'etc'),{recursive:true});fs.mkdirSync(path.join(root,'system'),{recursive:true});
 fs.writeFileSync(path.join(root,'etc/os-release'),'NAME="Android"\nID=android\nVERSION_ID=14\n');
 fs.writeFileSync(path.join(root,'system/build.prop'),'ro.build.version.release=14\nro.build.version.sdk=34\nro.build.version.security_patch=2024-05-05\nro.build.fingerprint=x/y/z:14/A/1:user/release-keys\n');
 const {inventoryTarget}=require('../lib/artifacts/scan');
 const inventory=await inventoryTarget({id:'t',kind:'rootfs',root,metadata:{}},{offline:true});
 assert.equal(inventory.distribution.id,'android');assert.equal(inventory.distribution.android.sdk,34);
 // An os-release that says Android without any build property identifies nothing, and must not crash.
 fs.rmSync(path.join(root,'system/build.prop'));
 const bare=await inventoryTarget({id:'t',kind:'rootfs',root,metadata:{}},{offline:true});
 assert.equal(bare.distribution?.android,undefined);
});
