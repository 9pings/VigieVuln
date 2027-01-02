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
test('unsupported Android containers have named refusals, regardless of extension',async t=>{
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'android-formats-'));t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
 const erofs=Buffer.alloc(12288);erofs.writeUInt32LE(0xe0f5e1e2,1024);
 const f2fs=Buffer.alloc(12288);f2fs.writeUInt32LE(0xf2f52010,1024);
 const superImage=Buffer.alloc(12288);superImage.writeUInt32LE(0x616c4467,4096);
 const sparse=Buffer.alloc(40);sparse.writeUInt32LE(0xed26ff3a);sparse.writeUInt16LE(1,4);sparse.writeUInt16LE(28,8);sparse.writeUInt16LE(12,10);sparse.writeUInt32LE(4096,12);sparse.writeUInt32LE(3,16);sparse.writeUInt32LE(1,20);sparse.writeUInt16LE(0xcac1,28);sparse.writeUInt32LE(3,32);sparse.writeUInt32LE(12300,36);
 for(const [data,format] of [[erofs,/EROFS/],[f2fs,/F2FS/],[superImage,/super partition/],[Buffer.concat([sparse,superImage]),/super partition/],[Buffer.concat([sparse,erofs]),/EROFS/],[Buffer.from('CrAU'),/payload.bin/],[Buffer.from('PK\x03\x04'),/ZIP/],[Buffer.from([0xfd,0x37,0x7a,0x58,0x5a,0]),/XZ/]]){
  for(const suffix of ['img','bin']){
   const file=path.join(dir,'input.'+suffix);fs.writeFileSync(file,data);
   await assert.rejects(acquireInventories(file,{system:true,offline:true}),format);
  }
 }
 fs.writeFileSync(path.join(dir,'payload.bin'),'CrAU');
 await assert.rejects(acquireInventories(dir,{system:true,offline:true}),/payload.bin/);
});
test('format refusal probing preserves supported symlink input paths',async t=>{
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'android-format-link-'));t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
 const file=path.join(dir,'source'),link=path.join(dir,'alias');fs.writeFileSync(file,Buffer.alloc(512));fs.symlinkSync(file,link);
 assert.doesNotThrow(()=>require('../lib/system-inventory/android/formats').refuseFile(link));
});
test('mixed disks retain ext4 inventory and report unsupported F2FS and EROFS partitions',async t=>{
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'android-mixed-disk-'));t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
 const partition=gunzipSync(fs.readFileSync(path.join(__dirname,'fixtures/android/ext4.img.gz')),{maxOutputLength:9*1024*1024});
 const first=2048,sectors=partition.length/512,disk=Buffer.alloc((first+3*sectors)*512);
 disk.writeUInt16LE(0xaa55,510);
 function putChs(lba,offset){
  const cylinder=Math.floor(lba/(255*63));
  disk[offset]=Math.floor(lba/63)%255;disk[offset+1]=(lba%63+1)|((cylinder>>2)&0xc0);disk[offset+2]=cylinder&0xff;
 }
 for(let i=0;i<3;i++){
  const offset=446+16*i,start=first+i*sectors;
  putChs(start,offset+1);putChs(start+sectors-1,offset+5);
  disk[offset+4]=0x83;disk.writeUInt32LE(start,offset+8);disk.writeUInt32LE(sectors,offset+12);
  if(i===0)partition.copy(disk,start*512);
  else disk.writeUInt32LE(i===1?0xf2f52010:0xe0f5e1e2,start*512+1024);
 }
 const file=path.join(dir,'mixed.img');fs.writeFileSync(file,disk);
 const targets=await acquireInventories(file,{system:true,offline:true,cacheDir:path.join(dir,'cache')});
 assert.equal(targets.length,1);assert.equal(targets[0].deps.filter(d=>d.manager==='android-os').length,1);
 assert.ok(targets[0].metadata.warnings.includes('2 partitions use unsupported filesystems'));
 assert.ok(targets[0].coverage.some(c=>c.collector==='artifact-reader'&&c.execution==='partial'&&c.result==='indeterminate'));
});
