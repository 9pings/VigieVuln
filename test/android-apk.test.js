'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),os=require('node:os');
const {zipSync}=require('fflate'),{parseManifest}=require('../lib/codecs/android/axml'),{readApk}=require('../lib/codecs/android/apk');
const {manifest,apk}=require('./fixtures/android/synthetic'),{collectApks}=require('../lib/codecs/android/collect');
function directory(t){const dir=fs.mkdtempSync(path.join(os.tmpdir(),'android-apk-'));t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));return dir;}
function put(dir,name,bytes){const file=path.join(dir,name);fs.mkdirSync(path.dirname(file),{recursive:true});fs.writeFileSync(file,bytes);return file;}
function central(b){const out=[];for(let p=0;p<b.length-4;p++)if(b.readUInt32LE(p)===0x02014b50)out.push(p);return out;}
test('UTF8 and UTF16 manifests preserve package, version name and full unsigned long code',()=>{
 for(const utf16 of [false,true]){
  const parsed=parseManifest(manifest({utf16,versionName:'2.0',versionCode:0xffffffff,major:0x12345678,split:'config.arm64_v8a'}));
  assert.equal(parsed.packageName,'org.example.app');assert.equal(parsed.versionName,'2.0');assert.equal(parsed.versionCode,'4294967295');assert.equal(parsed.longVersionCode,((0x12345678n<<32n)|0xffffffffn).toString());assert.equal(parsed.split,'config.arm64_v8a');
 }
});
test('missing and resource-valued versions remain unknown',()=>{
 const missing=parseManifest(manifest({versionName:null,versionCode:null}));assert.equal(missing.versionName,null);assert.equal(missing.longVersionCode,null);
 const resource=parseManifest(manifest({resource:true}));assert.equal(resource.versionName,null);assert.equal(resource.versionNameResource,'0x7f010001');assert.equal(resource.longVersionCode,'1');
});
test('truncated, duplicate, malformed and oversized binary XML fails safely',()=>{
 const good=manifest();
 for(let i=0;i<good.length;i++)assert.throws(()=>parseManifest(good.subarray(0,i)));
 for(const mutate of [b=>b.writeUInt32LE(0xffffffff,16),b=>b.writeUInt32LE(0xffffffff,36),b=>b.writeUInt32LE(0,12),b=>b.writeUInt16LE(0xffff,b.length-24)]){
  const b=Buffer.from(good);mutate(b);assert.throws(()=>parseManifest(b));
 }
 assert.throws(()=>parseManifest(manifest({duplicate:true})),/duplicate/);
 assert.throws(()=>parseManifest(Buffer.alloc(2*1024*1024+1)),/byte limit/);
 assert.throws(()=>parseManifest(Buffer.from('<manifest package="org.fake"/>')));
});
test('APK reads only the manifest and leaves huge unrelated content compressed',t=>{
 const dir=directory(t),file=put(dir,'app.apk',apk({}, {'assets/bomb':new Uint8Array(4*1024*1024)}));
 assert.equal(readApk(file).packageName,'org.example.app');assert.match(readApk(file).manifestSha256,/^[a-f0-9]{64}$/);
 assert.throws(()=>readApk(file,{budget:{bytes:1}}),/aggregate byte limit/);
});
test('hostile ZIP paths, local tricks, duplicate manifests and unsupported encodings are rejected',t=>{
 const dir=directory(t),cases=[];
 for(const name of ['../AndroidManifest.xml','/absolute','a\\b','a/../b','a//b','C:drive'])cases.push(apk({}, {[name]:new Uint8Array(1)}));
 const good=apk();
 for(const mutate of [
  (b,c)=>{b[c+46]=66;},
  (b,c)=>{b.writeUInt16LE(1,c+8);},
  (b,c)=>{b.writeUInt16LE(99,c+10);},
  (b,c)=>{b.writeUInt32LE(3*1024*1024,c+24);},
  (b,c)=>{b.writeUInt32LE(0xffffffff,c+42);},
  (b,c)=>{b.writeUInt32LE(0xa0000000,c+38);},
  b=>{b[30]=66;},b=>{b[14]^=1;},
 ]){const b=Buffer.from(good);mutate(b,central(b)[0]);cases.push(b);}
 const dup=apk({}, {'BndroidManifest.xml':manifest()});dup[central(dup)[1]+46]=65;cases.push(dup);
 cases.push(good.subarray(0,good.length-1));
 for(const [i,bytes] of cases.entries())assert.throws(()=>readApk(put(dir,i+'.apk',bytes)),undefined,'hostile case '+i);
});
test('lying compressed manifest size cannot expand beyond its bounded allocation',t=>{
 const dir=directory(t),bytes=Buffer.from(zipSync({'AndroidManifest.xml':new Uint8Array(4*1024*1024)})),c=central(bytes)[0];
 bytes.writeUInt32LE(100,c+24);bytes.writeUInt32LE(100,22);
 assert.throws(()=>readApk(put(dir,'bomb.apk',bytes)),/larger than|size|buffer/i);
});
test('collector groups matching base/split versions with file evidence, skips links and records failures',async t=>{
 const dir=directory(t),outside=directory(t);
 put(dir,'system/app/Example/base.apk',apk({versionName:null}));put(dir,'data/app/Example/split.apk',apk({split:'config.en',resource:true}));put(dir,'system/app/Bad/bad.apk',Buffer.from('bad'));
 const external=put(outside,'external.apk',apk());fs.symlinkSync(external,path.join(dir,'linked.apk'));fs.symlinkSync(outside,path.join(dir,'outside'));
 const result=await collectApks(dir);assert.equal(result.software.length,1);assert.equal(result.software[0].installEvidence.observations.length,2);assert.ok(result.software.every(d=>d.version===null&&d.manager==='android-apk'));assert.equal(new Set(result.software.map(d=>d.coordKey)).size,1);
 assert.equal(result.coverage[0].failed,2);assert.equal(result.coverage[0].status,'incomplete');assert.ok(result.software.every(d=>d.installEvidence.activeState==='unknown'));
 const excluded=await collectApks(dir,{skipInventoryDir:p=>p===path.join(dir,'data')});assert.equal(excluded.software.length,1);assert.equal(excluded.coverage[0].skippedDirectories,1);
});
test('factory APEX/CAPEX metadata belongs to the system, with unreadable modules explicit',async t=>{
 const dir=directory(t),name=Buffer.from('com.android.example'),versionName=Buffer.from('1.2');
 const pb=Buffer.concat([Buffer.from([10,name.length]),name,Buffer.from([16,123,42,versionName.length]),versionName]);
 for(const suffix of ['apex','capex'])put(dir,'system/apex/module.'+suffix,Buffer.from(zipSync({'apex_manifest.pb':pb,'original_apex':new Uint8Array(1024*1024)})));
 put(dir,'system/apex/bad.apex',Buffer.from(zipSync({'apex_manifest.pb':Buffer.from([10,255])})));
 const result=await collectApks(dir);assert.equal(result.software.length,0);assert.equal(result.modules.length,2);
 assert.equal(result.modules[0].versionCode,'123');assert.equal(result.modules[0].activeState,'unknown');
 assert.equal(result.coverage.find(c=>c.collector==='android-apex').failed,1);
});
test('split version names do not add application rows; conflicting names remain unknown',async t=>{
 const dir=directory(t);put(dir,'app/base.apk',apk());put(dir,'app/split.apk',apk({versionName:null,split:'config.en'}));
 let result=await collectApks(dir);assert.equal(result.software.length,1);assert.equal(result.software[0].version,'1.0');assert.equal(result.coverage[0].observations,2);
 put(dir,'other/base.apk',apk({versionName:'different'}));result=await collectApks(dir);
 assert.equal(result.software.length,1);assert.equal(result.software[0].version,null);assert.equal(result.coverage[0].conflicts,1);assert.equal(result.coverage[0].status,'incomplete');
});
