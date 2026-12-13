'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),os=require('node:os');
const {gunzipSync}=require('node:zlib'),{acquireInventories}=require('../lib/artifacts/scan');
for(const name of ['ext4','sparse'])test(name+' partition uses the existing disk reader and Android root identity',async t=>{
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'android-disk-'));t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
 const file=path.join(dir,name+'.img');fs.writeFileSync(file,gunzipSync(fs.readFileSync(path.join(__dirname,'fixtures/android',name+'.img.gz')),{maxOutputLength:9*1024*1024}));
 const targets=await acquireInventories(file,{system:true,offline:true,cacheDir:path.join(dir,'cache')});
 assert.equal(targets.length,1);const target=targets[0];assert.equal(target.distribution.id,'android');assert.equal(target.distribution.versionId,'14');assert.equal(target.distribution.android.sdk,34);assert.equal(target.distribution.android.securityPatch,'2025-05-05');assert.equal(target.distribution.android.evidence[0].partition,'system');assert.equal(target.distribution.android.evidence[0].path,'build.prop');
 assert.equal(target.deps.filter(d=>d.manager==='android-os').length,1);assert.equal(target.packages.length,0);assert.equal(target.metadata.acquisition.kind,'vm-disk');
 const result=await require('../lib/providers/android').assessAndroidUpdates(target.distribution,{offline:true,cacheDir:path.join(dir,'cache'),fetcher:()=>assert.fail('network')});assert.equal(result.status,'indeterminate');
});
