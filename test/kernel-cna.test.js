'use strict';
const {test}=require('node:test'),assert=require('node:assert/strict');
const path=require('node:path');
const {kernelRecordVerdict}=require('../lib/providers/cveproject/kernel-cna');
const {upstreamKernel,reconcileSystemFindings}=require('../lib/system-inventory/package-applicability');
const {renderAdvisoryObservations}=require('../lib/artifacts/report');
// Excerpts of the kernel CNA's records as published (cvelistV5, 2026-12-14): metadata and the Linux affected entries.
const record=id=>require(path.join(__dirname,'fixtures','kernel-cna',id+'.json'));

test('a flaw that reached a stable branch after the installed release leaves it out',()=>{
 // CVE-2026-139072, dyad: 6.1.160→6.1.193 in 6.1.y, mainline from 6.2.
 const doc=record('CVE-2026-139072');
 const r=kernelRecordVerdict(doc,'6.1.153');
 assert.equal(r.verdict,false);
 assert.deepEqual(r.statements,[{version:'0',lessThan:'6.2',status:'unaffected',versionType:'semver'}]);
 assert.deepEqual(r.branchRanges,[{version:'6.1.160',lessThan:'6.1.193',status:'affected',versionType:'semver'}]);
 assert.equal(kernelRecordVerdict(doc,'6.1.160').verdict,true);
 assert.equal(kernelRecordVerdict(doc,'6.1.192').verdict,true);
 assert.equal(kernelRecordVerdict(doc,'6.1.193').verdict,false);
 assert.equal(kernelRecordVerdict(doc,'6.6.100').verdict,true,'6.2 to before 6.6.163 by the default status');
 assert.equal(kernelRecordVerdict(doc,'6.6.163').verdict,false);
});
test('a fix the branch received before the installed release leaves it out',()=>{
 // CVE-2024-57900: fixed in 6.1.y by 6.1.124; Debian's records never noted it for bookworm.
 const doc=record('CVE-2024-57900');
 assert.equal(kernelRecordVerdict(doc,'6.1.153').verdict,false);
 assert.equal(kernelRecordVerdict(doc,'6.1.123').verdict,true);
 assert.equal(kernelRecordVerdict(doc,'4.19.300').verdict,true,'a branch without a fix stays affected');
});
test('a record whose release statements do not state every git window decides nothing',()=>{
 // CVE-2025-40039: the dyad has 6.1.71 vulnerable and never fixed in 6.1.y, which no release statement says
 // ("0 lessThan 6.3" unaffected would read as if 6.1.y never was).
 const r=kernelRecordVerdict(record('CVE-2025-40039'),'6.1.153');
 assert.equal(r.verdict,null);
 assert.match(r.reason,/git windows/);
});
test('stable ranges written from 0 and records with an affected default keep the release affected',()=>{
 assert.equal(kernelRecordVerdict(record('CVE-2025-40190'),'6.1.153').verdict,true,'0 lessThan 6.1.157');
 assert.equal(kernelRecordVerdict(record('CVE-2026-52945'),'6.1.153').verdict,true,'6.1.142 lessThan 6.1.164');
 assert.equal(kernelRecordVerdict(record('CVE-2026-72463'),'6.8.12').verdict,false,'upstream 6.8.y never had CVE-2026-72463');
});
test('only the kernel CNA\'s own record and a release number are read',()=>{
 const doc=record('CVE-2026-139072');
 const other={...doc,cveMetadata:{...doc.cveMetadata,assignerOrgId:'8254265b-2729-46b6-b9e3-3dfca2d5bfca'},
  containers:{cna:{...doc.containers.cna,providerMetadata:{orgId:'8254265b-2729-46b6-b9e3-3dfca2d5bfca',shortName:'mitre'}}}};
 assert.equal(kernelRecordVerdict(other,'6.1.153').verdict,null);
 assert.equal(kernelRecordVerdict(doc,'6.13~rc6').verdict,null);
 const unknownType={...doc,containers:{cna:{...doc.containers.cna,affected:doc.containers.cna.affected.map((a,i)=>i?{...a,versions:[...a.versions,{version:'6.1.100',lessThan:'6.1.200',status:'unaffected',versionType:'custom'}]}:a)}}};
 assert.equal(kernelRecordVerdict(unknownType,'6.1.153').verdict,null);
});

const debian={id:'debian',versionId:'12',codename:'bookworm'};
const kernel=(version,extra={})=>({ecosystem:'system',manager:'dpkg',packageType:'deb',name:'linux-image-6.1.0-40-cloud-amd64',version,sourceName:'linux',sourceVersion:version,distribution:debian,...extra});
test('the upstream release of a Debian kernel package, and of no Ubuntu one',()=>{
 assert.equal(upstreamKernel(kernel('6.1.153-1')),'6.1.153');
 assert.equal(upstreamKernel(kernel('6.1.153-1~deb11u1',{sourceName:'linux-6.1',distribution:{id:'debian',versionId:'11',codename:'bullseye'}})),'6.1.153');
 assert.equal(upstreamKernel(kernel('6.13~rc6-1~exp1')),null);
 assert.equal(upstreamKernel(kernel('2.6.32-48squeeze20')),null,'a 2.6 kernel follows a mainline release, not one stable release');
 assert.equal(upstreamKernel(kernel('3.2.78-1')),'3.2.78');
 assert.equal(upstreamKernel(kernel('6.1.153-1',{sourceName:'openssl'})),null);
 assert.equal(upstreamKernel(kernel('6.8.0-147.147',{distribution:{id:'ubuntu',versionId:'24.04'}})),null);
});
test('a Debian kernel finding the kernel CNA places outside the installed release becomes an observation',()=>{
 const store={getRecord:(source,id)=>source==='cveproject' ? {document:record(id)} : null};
 const finding=(dep,id)=>({dep,source:'freexian-tracker+osv',cve:{id,upstream:[id],sourceAdvisoryId:'DEBIAN-'+id,distributionAdvisory:{source:'Debian',release:'Debian:12'}}});
 const result=reconcileSystemFindings([finding(kernel('6.1.153-1'),'CVE-2026-139072'),finding(kernel('6.1.170-1'),'CVE-2026-139072'),
  finding(kernel('6.1.153-1'),'CVE-2025-40039'),finding(kernel('6.1.153-1'),'CVE-2024-57900')],store);
 assert.deepEqual(result.matches.map(m=>[m.dep.version,m.cve.id]),[['6.1.170-1','CVE-2026-139072'],['6.1.153-1','CVE-2025-40039']]);
 const [late,fixed]=result.observations;
 assert.equal(late.status,'not-affected');
 assert.equal(late.evidence.code,'kernel-cna-upstream-version');
 assert.equal(late.evidence.upstreamVersion,'6.1.153');
 assert.equal(late.evidence.sourceAdvisoryId,'DEBIAN-CVE-2026-139072');
 assert.equal(late.reason,'The Linux kernel CNA\'s CVE record states upstream release 6.1.153 not affected: not affected before 6.2; affected in 6.1 only 6.1.160 to before 6.1.193.');
 assert.equal(fixed.reason,'The Linux kernel CNA\'s CVE record states upstream release 6.1.153 not affected: not affected 6.1.124 and later 6.1 releases.');
 // Ubuntu's 6.8.0 kernels carry code of later branches: Ubuntu fixed CVE-2026-72463 in 6.8.0-149.149.
 const ubuntu=kernel('6.8.0-147.147',{name:'linux-image-6.8.0-147-generic',distribution:{id:'ubuntu',versionId:'24.04'}});
 assert.equal(reconcileSystemFindings([{dep:ubuntu,source:'osv',cve:{id:'CVE-2026-72463',upstream:['CVE-2026-72463']}}],store).matches.length,1);
 // Without the local CVE list the distribution's statement stands.
 assert.equal(reconcileSystemFindings([finding(kernel('6.1.153-1'),'CVE-2026-139072')],{getRecord:()=>null}).matches.length,1);
 // Kernel headers keep their own observation.
 const headers=reconcileSystemFindings([finding(kernel('6.1.153-1',{name:'linux-libc-dev'}),'CVE-2026-139072')],store).observations[0];
 assert.equal(headers.evidence.code,'kernel-headers-source-association');
 const html=renderAdvisoryObservations({advisoryObservations:result.observations},'fr');
 assert.match(html,/La fiche CVE de la CNA du noyau Linux indique la version amont 6\.1\.153 non affectée \(non affectées\u00a0: avant 6\.2\u202f; affectées dans la branche 6\.1 seulement\u00a0: de 6\.1\.160 à 6\.1\.193 exclue\)\. Fiche mise à jour le 2026-12-02\./);
 assert.match(html,/Non affecté selon la source/);
});
