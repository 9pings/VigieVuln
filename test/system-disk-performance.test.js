'use strict';
const {test} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs'), path = require('node:path'), os = require('node:os');
const {spawnSync,execFileSync} = require('node:child_process');
const {tree,ext4} = require('./helpers/disk-fixture');
const {openDisk} = require('../lib/artifacts/disk');
const {collectSystemTarget} = require('../lib/cli-collect');
const mkfs = fs.existsSync('/usr/sbin/mke2fs');
const qemu = spawnSync('qemu-img',['--version']).status === 0;

function comparable(target) {
  const {packages,deps,warnings,coverage,distribution,metadata} = target;
  return {packages,deps,warnings,coverage,distribution,applications:metadata.systemApplications};
}

test('generated RAW and compressed QCOW2 keep identical inventories and extraction boundaries', {skip:!mkfs && 'mke2fs unavailable'}, async t=>{
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'disk-perf-test-'));
  t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
  const root=path.join(dir,'tree');tree(root,{files:1000,filesPerDirectory:1000});
  const elf=Buffer.alloc(64);elf.set([127,69,76,70,2,1,1]);elf.writeUInt16LE(3,16);elf.writeUInt16LE(62,18);elf.writeUInt32LE(1,20);elf.writeUInt16LE(64,52);
  fs.writeFileSync(path.join(root,'usr/lib/libfixture.so'),elf);
  const raw=path.join(dir,'disk.raw');ext4(root,raw);
  const inventory=async file=>{
    const disk=await openDisk(file);
    try {
      assert.equal(disk.targets.length,1);
      assert.equal(fs.existsSync(path.join(disk.targets[0].root,'alias')),false);
      assert.equal(fs.readFileSync(path.join(disk.targets[0].root,'usr/share/fixture/00000/file-0.dat')).length,4096);
      return comparable(await collectSystemTarget(disk.targets[0],{source:'fixture'}));
    } finally {await disk.cleanup();}
  };
  const before=await inventory(raw);
  assert.equal(before.packages.length,300);
  assert.equal(before.deps.length,304);
  assert.equal(before.deps.filter(d=>d.ecosystem==='binary').length,1);
  assert.equal(before.warnings.length,2);
  await t.test('compressed QCOW2', {skip:!qemu && 'qemu-img unavailable'}, async()=>{
    const qcow=path.join(dir,'disk.qcow2');execFileSync('qemu-img',['convert','-c','-f','raw','-O','qcow2',raw,qcow]);
    assert.deepEqual(await inventory(qcow),before);
  });
});

test('disk timeout reports progress, respects the policy ceiling, and removes staging', {skip:!mkfs && 'mke2fs unavailable'}, async t=>{
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'disk-timeout-test-'));
  t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
  const root=path.join(dir,'tree');tree(root);
  const raw=path.join(dir,'disk.raw');ext4(root,raw);
  const scratch=path.join(dir,'scratch');fs.mkdirSync(scratch);
  const previous=process.env.TMPDIR;process.env.TMPDIR=scratch;
  try {
    await assert.rejects(require('../lib/artifacts/scan').acquireInventories(raw,{system:true,artifactLimits:{maxDiskReadMs:1}}),error=>{
      assert.match(error.message,/Disk reader timed out after 1 ms during .+; last reported: \d+ bytes read, \d+ bytes written, \d+ entries listed, \d+ files created/);
      assert.match(error.message,/artifactLimits.maxDiskReadMs through system scan --limits \(maximum 7200000 ms\)/);
      assert.match(error.message,/system collect uses a fixed 15-minute disk timeout/);
      assert.doesNotMatch(error.message,/Command failed:/);
      return true;
    });
    assert.deepEqual(fs.readdirSync(scratch),[]);
    for(const maxDiskReadMs of [0,-1,1.5,7200001,'1000'])await assert.rejects(openDisk(raw,{artifactLimits:{maxDiskReadMs}}),/Invalid artifact limit maxDiskReadMs/);
    fs.writeFileSync(raw,'not a disk');
    await assert.rejects(openDisk(raw),error=>{
      assert.match(error.message,/Cannot inspect this disk or filesystem/);
      assert.doesNotMatch(error.message,/VIGIEVULN_DISK_PROGRESS|timed out/);
      return true;
    });
    assert.deepEqual(fs.readdirSync(scratch),[]);
  } finally {if(previous===undefined)delete process.env.TMPDIR;else process.env.TMPDIR=previous;}
});

test('compressed reader reports progress and streams thin disks beyond the staging budget', {skip:(!mkfs || !qemu) && 'mke2fs or qemu-img unavailable'}, async t=>{
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'disk-progress-test-'));
  t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
  const root=path.join(dir,'tree');tree(root);
  const raw=path.join(dir,'disk.raw');ext4(root,raw);
  const qcow=path.join(dir,'disk.qcow2');execFileSync('qemu-img',['convert','-c','-f','raw','-O','qcow2',raw,qcow]);
  const scratch=path.join(dir,'scratch');fs.mkdirSync(scratch);
  const result=spawnSync(process.execPath,[path.resolve(__dirname,'../vigievuln.js'),'__read-system-disk',qcow,scratch],{encoding:'utf8',env:{...process.env,PATH:''}});
  assert.equal(result.status,0,result.stderr);
  const progress=result.stderr.trim().split('\n').map(line=>JSON.parse(line.replace(/^VIGIEVULN_DISK_PROGRESS /,'')));
  assert.ok(progress.some(p=>p.stage==='decompressing QCOW clusters'));
  assert.ok(progress.some(p=>p.stage==='listing filesystem/partitions'));
  assert.ok(progress.some(p=>p.stage==='extracting file contents'));
  assert.equal(progress.at(-1).stage,'completed');
  assert.ok(progress.at(-1).readBytes>0);
  assert.ok(progress.at(-1).writtenBytes>fs.statSync(raw).size);
  assert.ok(progress.at(-1).entries>=100);
  assert.ok(progress.at(-1).files>=100);
  for(let i=1;i<progress.length;i++)for(const counter of ['readBytes','writtenBytes','entries','files'])assert.ok(progress[i][counter]>=progress[i-1][counter]);
  const expected=await openDisk(raw);
  let inventory;
  try {inventory=comparable(await collectSystemTarget(expected.targets[0],{source:'fixture'}));}
  finally {await expected.cleanup();}
  const fd=fs.openSync(qcow,'r+'),size=Buffer.alloc(8);size.writeBigUInt64BE(30n*1024n**3n);
  try{fs.writeSync(fd,size,0,8,24);}finally{fs.closeSync(fd);}
  const actual=await openDisk(qcow);
  try {assert.deepEqual(comparable(await collectSystemTarget(actual.targets[0],{source:'fixture'})),inventory);}
  finally {await actual.cleanup();}
});

test('compressed disks preserve the content budget when staging would consume it', {skip:(!mkfs || !qemu) && 'mke2fs or qemu-img unavailable'}, async t=>{
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'disk-budget-test-'));
  t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
  const root=path.join(dir,'tree');tree(root);
  const raw=path.join(dir,'disk.raw');ext4(root,raw);
  const qcow=path.join(dir,'disk.qcow2');execFileSync('qemu-img',['convert','-c','-f','raw','-O','qcow2',raw,qcow]);
  const baseline=await openDisk(raw);
  t.after(()=>baseline.cleanup());
  const expected=comparable(await collectSystemTarget(baseline.targets[0],{source:'fixture'}));
  let contentBytes=0;
  const pending=[baseline.targets[0].root];
  while(pending.length){
    const directory=pending.pop();
    for(const entry of fs.readdirSync(directory,{withFileTypes:true})){
      const file=path.join(directory,entry.name);
      if(entry.isDirectory())pending.push(file);
      else if(entry.isFile())contentBytes+=fs.statSync(file).size;
    }
  }
  for(const available of [contentBytes,fs.statSync(raw).size+contentBytes-1,contentBytes-1])await t.test(`available bytes: ${available}`,async t=>{
    const scratch=fs.mkdtempSync(path.join(dir,'scratch-')),progress=[];
    // Model the free-space limit without allocating multi-gigabyte test disks.
    t.mock.method(fs,'statfsSync',()=>({bavail:available/0.8,bsize:1}));
    let result;
    t.mock.method(console,'log',line=>{result=JSON.parse(line);});
    const read=()=>require('../lib/artifacts/disk').readDisk(qcow,scratch,{onProgress:p=>progress.push(p)});
    if(available<contentBytes){
      await assert.rejects(read(),/Disk expansion exceeds available space or collection budget/);
    }else{
      await read();
      assert.equal(progress.some(p=>p.stage==='decompressing QCOW clusters'),false);
      assert.equal(progress.at(-1).writtenBytes,contentBytes);
      assert.equal(result.targets.length,1);
      assert.deepEqual(comparable(await collectSystemTarget({root:result.targets[0].root,kind:'rootfs',metadata:{format:'directory',partition:null}},{source:'fixture'})),expected);
    }
    assert.equal(fs.readdirSync(scratch).some(name=>name.startsWith('disk-')),false);
  });
});

test('compacted selectors still exclude nested links, empty directories and oversized members', {skip:!mkfs && 'mke2fs unavailable'}, async t=>{
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'disk-selection-test-'));
  t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
  const root=path.join(dir,'tree');tree(root);
  const group=path.join(root,'usr/share/fixture/00000');
  fs.symlinkSync('/etc',path.join(group,'escape'));
  fs.mkdirSync(path.join(group,'empty'));
  fs.writeFileSync(path.join(group,'literal*[1]?.dat'),'literal filename');
  fs.writeFileSync(path.join(group,'zero.dat'),'');
  const large=path.join(group,'large.dat');fs.closeSync(fs.openSync(large,'w'));fs.truncateSync(large,513*1024**2);
  const raw=path.join(dir,'disk.raw');ext4(root,raw,{mib:640});
  const verify=async file=>{
    const disk=await openDisk(file);
    try {
      const target=disk.targets[0],out=path.join(target.root,'usr/share/fixture/00000');
      assert.deepEqual(target.metadata.warnings,['1 files exceed the per-file disk limit']);
      for(const name of ['escape','empty','large.dat'])assert.equal(fs.existsSync(path.join(out,name)),false,name);
      assert.equal(fs.readFileSync(path.join(out,'literal*[1]?.dat'),'utf8'),'literal filename');
      assert.equal(fs.statSync(path.join(out,'zero.dat')).size,0);
      assert.equal(fs.readFileSync(path.join(out,'file-0.dat')).length,4096);
      return comparable(await collectSystemTarget(target,{source:'fixture'}));
    } finally {await disk.cleanup();}
  };
  const expected=await verify(raw);
  assert.equal(expected.packages.length,300);assert.equal(expected.deps.length,303);assert.equal(expected.warnings.length,3);
  await t.test('compressed QCOW2', {skip:!qemu && 'qemu-img unavailable'}, async()=>{
    const qcow=path.join(dir,'disk.qcow2');execFileSync('qemu-img',['convert','-c','-f','raw','-O','qcow2',raw,qcow]);
    assert.deepEqual(await verify(qcow),expected);
  });
});

test('compressed GPT keeps readable partitions; boot partitions are stated, other filesystems are unsupported', {skip:(!mkfs || !fs.existsSync('/usr/sbin/sgdisk')) && 'mke2fs or sgdisk unavailable'}, async t=>{
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'disk-gpt-test-'));
  t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
  const root=path.join(dir,'tree');tree(root);
  const raw=path.join(dir,'disk.raw');ext4(root,raw,{mib:32,gpt:true});
  // An EFI system partition and a BIOS boot partition hold the boot loader: stated, not unsupported.
  // A data partition without a filesystem VigieVuln reads is.
  execFileSync('/usr/sbin/sgdisk',['-n','2:63488:+512K','-t','2:ef00','-n','3:0:+128K','-t','3:ef02','-n','4:0:+128K','-t','4:8300',raw]);
  const inventory=async file=>{
    const disk=await openDisk(file);
    try {
      assert.equal(disk.targets.length,1);
      assert.ok(disk.targets[0].metadata.partition);
      assert.deepEqual(disk.targets[0].metadata.warnings,['1 partitions use unsupported filesystems']);
      assert.deepEqual(disk.targets[0].metadata.notices,[{reason:'boot-partitions-not-read',message:'2 boot partition(s) (BIOS boot, EFI system) were not read: they hold the boot loader, not the installed system.'}]);
      return comparable(await collectSystemTarget(disk.targets[0],{source:'fixture'}));
    } finally {await disk.cleanup();}
  };
  const expected=await inventory(raw);
  assert.equal(expected.packages.length,300);assert.equal(expected.deps.length,303);assert.equal(expected.warnings.length,4);
  const boot=expected.warnings.find(w=>w.reason==='boot-partitions-not-read');
  assert.equal(boot.kind,'limit');assert.equal(boot.severity,'info');
  await t.test('compressed QCOW2', {skip:!qemu && 'qemu-img unavailable'}, async()=>{
    const qcow=path.join(dir,'disk.qcow2');execFileSync('qemu-img',['convert','-c','-f','raw','-O','qcow2',raw,qcow]);
    assert.deepEqual(await inventory(qcow),expected);
  });
});

// Found on a real Ubuntu cloud image: systemd ships unit files whose name holds a backslash. The reader refused the
// name from inside the decoder's output callback, which does not stop the decoder: the scan never ended. The same
// image holds hard links, which the decoder tried to recreate and reported as a failed extraction.
test('a file named with a backslash and both names of a hard link are read, a control character in a name is left out and said so', {skip:(process.platform === 'win32' || !mkfs) && 'mke2fs unavailable'}, async t=>{
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'disk-names-test-'));
  t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
  const root=path.join(dir,'tree');tree(root,{files:20,filesPerDirectory:20});
  const units=path.join(root,'usr/lib/systemd/system');fs.mkdirSync(units,{recursive:true});
  fs.writeFileSync(path.join(units,'system-systemd\\x2dcryptsetup.slice'),'[Slice]\n');
  fs.writeFileSync(path.join(units,'plain.service'),'[Service]\n');
  fs.mkdirSync(path.join(root,'srv'),{recursive:true});
  fs.writeFileSync(path.join(root,'srv/odd\x01name'),'x');
  fs.writeFileSync(path.join(root,'srv/kept.txt'),'kept');
  // Two names of one inode, as /usr/bin/perl and /usr/bin/perl5.38.2 are: both are read as files.
  fs.mkdirSync(path.join(root,'usr/bin'),{recursive:true});
  fs.writeFileSync(path.join(root,'usr/bin/tool5.38'),'#!tool\n');fs.linkSync(path.join(root,'usr/bin/tool5.38'),path.join(root,'usr/bin/tool'));
  const raw=path.join(dir,'disk.raw');ext4(root,raw);
  const verify=async file=>{
    const disk=await openDisk(file,{artifactLimits:{maxDiskReadMs:60000}});
    try {
      const target=disk.targets[0];
      assert.equal(fs.readFileSync(path.join(target.root,'usr/lib/systemd/system/system-systemd\\x2dcryptsetup.slice'),'utf8'),'[Slice]\n');
      assert.equal(fs.readFileSync(path.join(target.root,'usr/lib/systemd/system/plain.service'),'utf8'),'[Service]\n');
      assert.equal(fs.readFileSync(path.join(target.root,'srv/kept.txt'),'utf8'),'kept');
      for(const name of ['tool','tool5.38'])assert.equal(fs.readFileSync(path.join(target.root,'usr/bin',name),'utf8'),'#!tool\n');
      assert.deepEqual(fs.readdirSync(path.join(target.root,'srv')).sort(),['app','kept.txt']);
      assert.deepEqual(target.metadata.warnings,['1 files have names this system cannot create and were not read']);
    } finally {await disk.cleanup();}
  };
  await verify(raw);
  await t.test('compressed QCOW2', {skip:!qemu && 'qemu-img unavailable'}, async()=>{
    const qcow=path.join(dir,'disk.qcow2');execFileSync('qemu-img',['convert','-c','-f','raw','-O','qcow2',raw,qcow]);
    await verify(qcow);
  });
});
