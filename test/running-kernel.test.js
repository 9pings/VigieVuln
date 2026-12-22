'use strict';
const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const os=require('node:os');
const path=require('node:path');
const rk=require('../lib/system-inventory/running-kernel');
const {collectSystemInventory}=require('../lib/system-inventory/collect');

const PROC_VERSION='Linux version 6.12.57+deb13-amd64 (debian-kernel@lists.debian.org) (x86_64-linux-gnu-gcc-14 (Debian 14.2.0-19) 14.2.0, GNU ld (GNU Binutils for Debian) 2.44) #1 SMP PREEMPT_DYNAMIC Debian 6.12.57-1 (2025-11-05)\n';

test('the running kernel is read from uname -r, uname -a or /proc/version',()=>{
 assert.deepEqual(rk.parseKernelEvidence('6.12.57+deb13-amd64\n'),{release:'6.12.57+deb13-amd64'});
 assert.deepEqual(rk.parseKernelEvidence(PROC_VERSION),{release:'6.12.57+deb13-amd64',build:'6.12.57-1'});
 assert.deepEqual(rk.parseKernelEvidence('Linux web1 5.10.0-28-amd64 #1 SMP Debian 5.10.209-2 (2024-01-31) x86_64 GNU/Linux'),{release:'5.10.0-28-amd64',build:'5.10.209-2'});
 assert.deepEqual(rk.parseKernelEvidence('5.14.0-427.13.1.el9_4.x86_64'),{release:'5.14.0-427.13.1.el9_4.x86_64'});
 for(const junk of ['','hello world','<html>','Linux version','../../etc/passwd'])assert.equal(rk.parseKernelEvidence(junk),null,junk);
});

test('a kernel image package names the release it installs; headers and metapackages do not',()=>{
 const deb=name=>rk.kernelImageRelease({name,manager:'dpkg',version:'1'});
 assert.equal(deb('linux-image-6.12.57+deb13-amd64'),'6.12.57+deb13-amd64');
 assert.equal(deb('linux-image-unsigned-6.8.0-45-generic'),'6.8.0-45-generic');
 for(const name of ['linux-image-amd64','linux-headers-6.12.57+deb13-amd64','linux-libc-dev','linux-image-6.12.57+deb13-amd64-dbg'])assert.equal(deb(name),null,name);
 assert.equal(rk.kernelImageRelease({name:'kernel-core',manager:'rpm',version:'5.14.0-427.13.1.el9_4',architecture:'x86_64'}),'5.14.0-427.13.1.el9_4.x86_64');
 assert.equal(rk.kernelImageRelease({name:'kernel-headers',manager:'rpm',version:'5.14.0-427.13.1.el9_4',architecture:'x86_64'}),null);
 assert.equal(rk.kernelImageRelease({name:'linux-lts',manager:'apk',version:'6.6.58-r0'}),'6.6.58-0-lts');
 assert.equal(rk.kernelImageRelease({name:'linux-firmware',manager:'apk',version:'20240101-r0'}),null);
 assert.deepEqual(rk.splitRelease('6.12.57+deb13-cloud-amd64'),{abi:'6.12.57+deb13',flavour:'cloud-amd64'});
 assert.deepEqual(rk.splitRelease('5.10.0-28-amd64'),{abi:'5.10.0-28',flavour:'amd64'});
});

const image=(release,version,extra={})=>({name:'linux-image-'+release,version,manager:'dpkg',architecture:'amd64',sourceName:'linux',sourceVersion:version,...extra});
const host=[image('6.12.48+deb13-amd64','6.12.48-1'),image('6.12.57+deb13-amd64','6.12.57-1'),image('6.12.63+deb13-amd64','6.12.63-1'),
 image('6.12.63+deb13-cloud-amd64','6.12.63-1'),{name:'linux-headers-6.12.57+deb13-amd64',version:'6.12.57-1',manager:'dpkg',sourceName:'linux'},{name:'openssl',version:'3.5.1-1',manager:'dpkg',sourceName:'openssl'}];

test('the running kernel is matched to an installed image, and a fixed image of its flavour is found',()=>{
 const match=rk.matchRunningKernel(host,{release:'6.12.57+deb13-amd64',build:'6.12.57-1',source:'proc/version'});
 assert.equal(match.state,'installed');
 assert.equal(match.package.name,'linux-image-6.12.57+deb13-amd64');
 assert.equal(match.images.length,4);
 assert.deepEqual(rk.installedFix(match,'6.12.60-1'),{name:'linux-image-6.12.63+deb13-amd64',version:'6.12.63-1',release:'6.12.63+deb13-amd64'});
 assert.equal(rk.installedFix(match,'6.12.70-1'),null,'no installed image reaches the fix');
 assert.equal(rk.installedFix(match,null),null,'no fix published');
 // The cloud flavour is not what the boot loader takes.
 const cloud=rk.matchRunningKernel(host.filter(p=>p.name!=='linux-image-6.12.63+deb13-amd64'),{release:'6.12.57+deb13-amd64'});
 assert.equal(rk.installedFix(cloud,'6.12.60-1'),null);
});

test('states: assumed (unknown: the newest installed image), container without a kernel, removed kernel, build upgraded in place',()=>{
 // No evidence of the running kernel: the newest installed image, the one the machine boots, is assessed as the running one.
 const assumed=rk.matchRunningKernel(host,null);
 assert.equal(assumed.state,'assumed');
 const newest=[...assumed.images].sort((a,b)=>rk.compareFor('dpkg')(a.sourceVersion,b.sourceVersion)).at(-1);
 assert.equal(assumed.release,newest.release);
 assert.deepEqual(assumed.images.filter(i=>i.running).map(i=>i.release),[newest.release]);
 assert.equal(rk.matchRunningKernel(host.slice(4).filter(p=>!rk.kernelImageRelease(p)),null).state,'unknown','no kernel image: nothing to assume');
 assert.equal(rk.matchRunningKernel(host.slice(4),{release:'6.12.57+deb13-amd64'}).state,'no-kernel-package');
 assert.equal(rk.matchRunningKernel(host,{release:'6.12.40+deb13-amd64'}).state,'not-installed');
 const inPlace=[image('5.10.0-28-amd64','5.10.218-1')];
 const m=rk.matchRunningKernel(inPlace,{release:'5.10.0-28-amd64',build:'5.10.209-2'});
 assert.equal(m.state,'build-differs');
 assert.equal(rk.matchRunningKernel(inPlace,{release:'5.10.0-28-amd64',build:'5.10.218-1'}).state,'installed');
});

test('a rebuilt tree gives the running kernel from a dropped file or proc copies, an image gives none',async()=>{
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'vv-running-kernel-'));
 try{
  fs.mkdirSync(path.join(root,'etc'));fs.mkdirSync(path.join(root,'var/lib/dpkg'),{recursive:true});
  fs.writeFileSync(path.join(root,'etc/os-release'),'ID=debian\nVERSION_ID="13"\nVERSION_CODENAME=trixie\n');
  fs.writeFileSync(path.join(root,'var/lib/dpkg/status'),'Package: linux-image-6.12.57+deb13-amd64\nStatus: install ok installed\nArchitecture: amd64\nSource: linux-signed-amd64 (6.12.57+1)\nVersion: 6.12.57-1\n\n');
  let inv=await collectSystemInventory(root);
  assert.equal(inv.runningKernel,undefined,'no evidence: unknown, never guessed from the packages');
  fs.mkdirSync(path.join(root,'proc/sys/kernel'),{recursive:true});
  fs.writeFileSync(path.join(root,'proc/version'),PROC_VERSION);
  inv=await collectSystemInventory(root);
  assert.deepEqual(inv.runningKernel,{release:'6.12.57+deb13-amd64',build:'6.12.57-1',source:'proc/version'});
  fs.writeFileSync(path.join(root,'proc/sys/kernel/osrelease'),'6.12.57+deb13-amd64\n');
  inv=await collectSystemInventory(root);
  assert.deepEqual(inv.runningKernel,{release:'6.12.57+deb13-amd64',build:'6.12.57-1',source:'proc/sys/kernel/osrelease'});
  fs.writeFileSync(path.join(root,'vigievuln-running-kernel'),'6.12.48+deb13-amd64\n');
  inv=await collectSystemInventory(root);
  assert.deepEqual(inv.runningKernel,{release:'6.12.48+deb13-amd64',source:'vigievuln-running-kernel'},'the dropped file wins; a /proc/version of another release does not complete it');
  assert.equal(rk.matchRunningKernel(inv.packages,inv.runningKernel).state,'not-installed');
 }finally{fs.rmSync(root,{recursive:true,force:true});}
});
