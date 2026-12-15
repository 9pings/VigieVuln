'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const os=require('node:os');
const path=require('node:path');
const {zipSync,strToU8}=require('fflate');
const {collectSystemInventory,assessSystemInventory,importSystemAdvisories,syncSystemAdvisories,rpmHeader,versions}=require('../lib/system-inventory');
const {closeCacheDbs}=require('../lib/cache/db');
function root(t){const p=fs.mkdtempSync(path.join(os.tmpdir(),'vv-system-'));t.after(()=>{closeCacheDbs();fs.rmSync(p,{recursive:true,force:true});});return p;}
function put(dir,file,text){const p=path.join(dir,file);fs.mkdirSync(path.dirname(p),{recursive:true});fs.writeFileSync(p,text);}
test('installed dpkg records preserve source identity and reject host symlinks',async t=>{
 const dir=root(t);put(dir,'etc/os-release','ID=debian\nVERSION_ID="12"\nVERSION_CODENAME=bookworm\n');
 put(dir,'var/lib/dpkg/status','Package: libone\nStatus: install ok installed\nVersion: 1:2.0-1+b2\nArchitecture: amd64\nSource: one (1:2.0-1)\n\nPackage: absent\nStatus: deinstall ok config-files\nVersion: 1\n\nPackage: b\nStatus: install ok installed\nVersion: 1+b1\n');
 const inv=await collectSystemInventory(dir);assert.equal(inv.packages.length,2);assert.equal(inv.packages[0].sourceName,'one');assert.equal(inv.packages[0].sourceVersion,'1:2.0-1');assert.equal(inv.packages[1].sourceVersion,null);assert.equal(inv.distribution.versionId,'12');
 fs.rmSync(path.join(dir,'var/lib/dpkg/status'));fs.symlinkSync('/etc/passwd',path.join(dir,'var/lib/dpkg/status'));assert.equal((await collectSystemInventory(dir)).packages.length,0);
});
test('APK installed db and unsupported RPM backend are visible',async t=>{
 const dir=root(t);put(dir,'etc/os-release','ID=alpine\nVERSION_ID=3.20\n');put(dir,'lib/apk/db/installed','P:libfoo\nV:1.2-r1\nA:x86_64\no:foo\n\n');put(dir,'var/lib/rpm/Packages.db','ndb');
 const inv=await collectSystemInventory(dir);assert.equal(inv.packages[0].sourceName,'foo');assert.equal(inv.coverage.find(x=>x.collector==='rpm').status,'incomplete');
});
test('native version order handles epoch, release, prerelease and RPM caret',()=>{
 assert.equal(versions.debian('1:1.0-1','2.0-1'),1);assert.equal(versions.debian('1.0~rc1-1','1.0-1'),-1);assert.equal(versions.debian('1.0-1','1.0-2'),-1);
 assert.equal(versions.rpm('1.0^2020-1','1.0-1'),1);assert.equal(versions.rpm('1.0^2020-1','1.0.1-1'),-1);assert.equal(versions.rpm('1.0~rc1-1','1.0-1'),-1);
 assert.equal(versions.apk('1.0_rc1-r0','1.0-r0'),-1);assert.equal(versions.apk('1.0-r1','1.0-r2'),-1);assert.equal(versions.apk('???','1'),null);
});
test('offline source and release scoped advisory matches with unknown coverage',async t=>{
 const dir=root(t), distribution={id:'debian',versionId:'12'}, dep={name:'libfoo',sourceName:'foo',sourceVersion:'1.0-1',version:'1.0-1',manager:'dpkg'};
 const records=[{id:'DEBIAN-CVE-1',aliases:['CVE-2024-12345'],affected:[{package:{ecosystem:'Debian:12',name:'foo',purl:'pkg:deb/debian/foo?arch=source'},ranges:[{type:'ECOSYSTEM',events:[{introduced:'0'},{fixed:'1.0-2'}]}]}]}];
 await importSystemAdvisories(records,{distribution,cacheDir:dir,complete:true});
 let result=await assessSystemInventory({distribution,packages:[dep]},{cacheDir:dir});assert.equal(result.matches.length,1);assert.equal(result.matches[0].cve.id,'CVE-2024-12345');assert.equal(result.coverage[0].status,'complete');
 result=await assessSystemInventory({distribution,packages:[{...dep,sourceVersion:'1.0-2'}]},{cacheDir:dir});assert.equal(result.matches.length,0);
 result=await assessSystemInventory({distribution,packages:[{...dep,sourceVersion:null}]},{cacheDir:dir});assert.equal(result.coverage[0].unknown,1);
 result=await assessSystemInventory({distribution:{id:'debian',versionId:'13'},packages:[dep]},{cacheDir:dir});assert.equal(result.coverage[0].status,'missing');
});
test('online preparation imports an OSV zip and offline sync forbids network',async t=>{
 const dir=root(t),distribution={id:'alpine',versionId:'3.20'};
 const record={id:'ALPINE-CVE-1',affected:[{package:{ecosystem:'Alpine:v3.20',name:'foo'},ranges:[{type:'ECOSYSTEM',events:[{introduced:'0'},{fixed:'2.0-r0'}]}]}]};
 const zip=zipSync({'one.json':strToU8(JSON.stringify(record))});let called=0;
 await syncSystemAdvisories(distribution,{cacheDir:dir,fetcher:async()=>{called++;return {ok:true,arrayBuffer:async()=>zip};}});
 await assert.rejects(syncSystemAdvisories(distribution,{offline:true,cacheDir:dir,fetcher:()=>{throw Error('network');}}),/offline/);assert.equal(called,1);
 const result=await assessSystemInventory({distribution,packages:[{name:'foo',version:'1.0-r0'}]},{cacheDir:dir});assert.equal(result.matches.length,1);
});
test('malformed RPM headers are rejected',()=>assert.throws(()=>rpmHeader(Buffer.alloc(8)),/lacks|bounds/));
test('RPM SQLite package headers are decoded without invoking rpm',async t=>{
 const dir=root(t);put(dir,'etc/os-release','ID=rocky\nVERSION_ID=9\n');
 const values=[[1000,6,'libfoo'],[1001,6,'1.2'],[1002,6,'3.el9'],[1022,6,'x86_64'],[1044,6,'foo-1.2-3.el9.src.rpm']];
 let size=0;const chunks=[];for(const item of values){const b=Buffer.from(item[2]+'\0');chunks.push(b);item.push(size);size+=b.length;}
 const blob=Buffer.alloc(8+values.length*16+size);blob.writeUInt32BE(values.length);blob.writeUInt32BE(size,4);
 for(let i=0;i<values.length;i++){const [tag,type,,offset]=values[i],p=8+i*16;blob.writeUInt32BE(tag,p);blob.writeUInt32BE(type,p+4);blob.writeUInt32BE(offset,p+8);blob.writeUInt32BE(1,p+12);}Buffer.concat(chunks).copy(blob,8+values.length*16);
 const dbfile=path.join(dir,'usr/lib/sysimage/rpm/rpmdb.sqlite');fs.mkdirSync(path.dirname(dbfile),{recursive:true});const db=require('../lib/cache/sqlite-driver').openSqlite(dbfile);db.exec('CREATE TABLE Packages (hnum INTEGER PRIMARY KEY, blob BLOB NOT NULL)');db.prepare('INSERT INTO Packages VALUES (?,?)').run(1,blob);db.close();
 const inventory=await collectSystemInventory(dir);assert.equal(inventory.packages.length,1);assert.equal(inventory.packages[0].sourceName,'foo');assert.equal(inventory.packages[0].version,'1.2-3.el9');assert.equal(inventory.coverage[0].status,'complete');
});
test('advisory adapters are injectable and preserve snapshot coverage',async t=>{
 const dir=root(t),distribution={id:'custom',versionId:'1'};
 const adapters=[{resolveScope:d=>d.id==='custom'?{base:'Custom',ecosystem:'Custom:1',compare:versions.debian}:null}];
 const rec={id:'CUSTOM-1',affected:[{package:{ecosystem:'Custom:1',name:'foo'},ranges:[{type:'ECOSYSTEM',events:[{fixed:'2-1'},{introduced:'0'}]}]}]};
 await importSystemAdvisories([rec],{distribution,adapters,cacheDir:dir,complete:true});
 const result=await assessSystemInventory({distribution,packages:[{name:'foo',version:'1-1',sourceName:'foo',sourceVersion:'1-1'}]},{adapters,cacheDir:dir});assert.equal(result.matches.length,1);
 await assert.rejects(importSystemAdvisories([rec],{distribution,adapters,cacheDir:dir}),/partial snapshot/);
 await assert.rejects(importSystemAdvisories([rec],{distribution:{id:'debian',versionId:'12'},cacheDir:dir,complete:true}),/no records/);
});
test('malformed advisory ranges remain unknown and Alpine releases normalize',async t=>{
 const dir=root(t),distribution={id:'alpine',versionId:'3.20.9'};
 const record={id:'ALPINE-X',affected:[{package:{ecosystem:'Alpine:v3.20',name:'foo'},ranges:[{type:'ECOSYSTEM',events:[{introduced:'1.0',fixed:'2.0'}]}]}]};
 await importSystemAdvisories([record],{distribution,cacheDir:dir,complete:true});
 const result=await assessSystemInventory({distribution,packages:[{name:'foo',sourceName:'foo',sourceVersion:'1.5'}]},{cacheDir:dir});assert.equal(result.coverage[0].status,'incomplete');assert.equal(result.matches.length,0);
 assert.equal(versions.apk('1.01','1.1'),-1);assert.equal(versions.apk('1.0','1.0-r0'),-1);assert.equal(versions.apk('1.0_rc1','1.0'),-1);
});
test('explicit RHEL repository scope is identity bound and mirror credentials are never persisted',async t=>{
 const dir=root(t),distribution={id:'rhel',versionId:'9.6'},advisoryConfig={distribution,base:'Red Hat',ecosystem:'Red Hat:rhel_eus:9.6::appstream',versionScheme:'rpm',sourceUrl:'https://mirror.example/db.zip?token=secret'};
 const record={id:'RHSA-X',affected:[{package:{ecosystem:advisoryConfig.ecosystem,name:'pkg'},ranges:[{type:'ECOSYSTEM',events:[{introduced:'0'},{fixed:'2-1'}]}]}]};
 const zip=zipSync({'one.json':strToU8(JSON.stringify(record))});await syncSystemAdvisories(distribution,{advisoryConfig,cacheDir:dir,fetcher:async()=>({ok:true,arrayBuffer:async()=>zip})});
 const snapshot=require('../lib/cache/repository').createCacheRepository(dir).getSnapshot('system-osv:'+advisoryConfig.ecosystem);assert.equal(snapshot.metadata.source,'https://mirror.example/db.zip');
 const result=await assessSystemInventory({distribution,packages:[{name:'pkg',version:'1-1'}]},{advisoryConfig,cacheDir:dir});assert.equal(result.matches.length,1);
 // The explicit scope is bound to the release it names: another release gets its own, automatic, scope.
 const different=await assessSystemInventory({distribution:{id:'rhel',versionId:'9.7'},packages:[]},{advisoryConfig,cacheDir:dir});assert.deepEqual([different.coverage[0].status,different.coverage[0].ecosystem],['missing','Red Hat:enterprise_linux:9']);
 await assert.rejects(syncSystemAdvisories(distribution,{advisoryConfig:{...advisoryConfig,sourceUrl:'http://example.com/db'},cacheDir:dir}),/HTTPS/);
});
test('RPM file lists link files to owners without executing package tools',()=>{
 const values=[[1000,6,['pkg']],[1001,6,['1']],[1002,6,['1']],[1116,4,[0,1]],[1117,8,['one','two']],[1118,8,['/usr/bin/','/etc/']]];
 const chunks=[],offsets=[];let len=0;for(const [,type,items] of values){const b=type===4?Buffer.concat(items.map(x=>{const v=Buffer.alloc(4);v.writeUInt32BE(x);return v;})):Buffer.from(items.join('\0')+'\0');offsets.push(len);chunks.push(b);len+=b.length;}
 const blob=Buffer.alloc(8+values.length*16+len);blob.writeUInt32BE(values.length);blob.writeUInt32BE(len,4);values.forEach(([tag,type,items],i)=>{const p=8+i*16;blob.writeUInt32BE(tag,p);blob.writeUInt32BE(type,p+4);blob.writeUInt32BE(offsets[i],p+8);blob.writeUInt32BE(items.length,p+12);});Buffer.concat(chunks).copy(blob,8+values.length*16);
 assert.deepEqual(rpmHeader(blob).ownedPaths,['/usr/bin/one','/etc/two']);
});
test('offline system snapshots survive cache bundle transfer',async t=>{
 const dir=root(t),source=path.join(dir,'source'),target=path.join(dir,'target'),archive=path.join(dir,'cache.tar.gz'),distribution={id:'debian',versionId:'12'};
 const record={id:'DEBIAN-X',affected:[{package:{ecosystem:'Debian:12',name:'foo'},ranges:[{type:'ECOSYSTEM',events:[{introduced:'0'},{fixed:'2-1'}]}]}]};
 await importSystemAdvisories([record],{distribution,cacheDir:source,complete:true});const {exportCache,importCache}=require('../lib/cache/archive');
 await exportCache(archive,{sourceDir:source});await importCache(archive,{targetDir:target});
 const result=await assessSystemInventory({distribution,packages:[{name:'foo',sourceName:'foo',version:'1-1',sourceVersion:'1-1'}]},{cacheDir:target,offline:true});assert.equal(result.matches.length,1);assert.equal(result.coverage[0].status,'complete');
});
test('metadata limits and malformed records yield incomplete coverage',async t=>{
 const dir=root(t);put(dir,'etc/os-release','ID=debian\nVERSION_ID=12\n');put(dir,'var/lib/dpkg/status','Package: broken\nStatus: install ok installed\n\nPackage: valid\nStatus: install ok installed\nVersion: 1-1\n');put(dir,'lib/apk/db/installed','P:broken\n\n');
 const result=await collectSystemInventory(dir);assert.equal(result.packages.length,1);assert.equal(result.coverage.find(x=>x.collector==='dpkg').status,'incomplete');assert.equal(result.coverage.find(x=>x.collector==='apk').status,'incomplete');
 const bounded=await collectSystemInventory(dir,{maxSystemMetadataBytes:8});assert.ok(bounded.coverage.some(x=>x.status==='incomplete'));await assert.rejects(collectSystemInventory(dir,{collectors:[{id:'x'},{id:'x'}]}),/collector registry/);
});
test('SUSE releases are assessed from their os-release identity; an explicit scope still overrides it',async t=>{
 const dir=root(t);
 // The release and service pack are in os-release: no declaration is needed. Only the advisory data is missing here.
 for(const [distribution,ecosystem] of [[{id:'opensuse-leap',versionId:'15.6'},'openSUSE:Leap 15.6'],[{id:'sles',versionId:'15.6'},'SUSE:Linux Enterprise 15 SP6']]) {
  const result=await assessSystemInventory({distribution,packages:[]},{cacheDir:dir});assert.deepEqual([result.coverage[0].status,result.coverage[0].ecosystem],['missing',ecosystem]);
 }
 const unknown=await assessSystemInventory({distribution:{id:'opensuse',versionId:'15.6'},packages:[]},{cacheDir:dir});assert.equal(unknown.coverage[0].status,'unknown');
 const distribution={id:'opensuse-leap',versionId:'16.0'},advisoryConfig={distribution,base:'openSUSE',ecosystem:'openSUSE:Leap 16.0',versionScheme:'rpm'};
 const record={id:'openSUSE-X',affected:[{package:{ecosystem:advisoryConfig.ecosystem,name:'pkg'},ranges:[{type:'ECOSYSTEM',events:[{introduced:'0'},{fixed:'2-1'}]}]}]};
 await importSystemAdvisories([record],{distribution,advisoryConfig,cacheDir:dir,complete:true});
 const result=await assessSystemInventory({distribution,packages:[{name:'pkg',version:'1-1',sourceName:'pkg'}]},{cacheDir:dir,advisoryConfig});assert.equal(result.matches.length,1);
});
test('OSV upstream CVE relationships survive offline assessment and JSON export',async()=>{
 const distribution={id:'debian',versionId:'12'};
 const records=[{id:'DEBIAN-CVE-2009-1300',upstream:['CVE-2009-1300','CVE-2024-12345'],aliases:[],affected:[{package:{ecosystem:'Debian:12',name:'apt'},ranges:[{type:'ECOSYSTEM',events:[{introduced:'0'},{fixed:'2-1'}]}]}]}];
 const assessed=await assessSystemInventory({distribution,packages:[{name:'apt',sourceName:'apt',version:'1-1',sourceVersion:'1-1'}]},{records,complete:true});
 assert.equal(assessed.matches.length,1);const cve=assessed.matches[0].cve;assert.equal(cve.id,'CVE-2009-1300','a per-CVE distribution record is shown under its CVE id');assert.equal(cve.sourceAdvisoryId,'DEBIAN-CVE-2009-1300');assert.deepEqual(cve.aliases,[]);assert.deepEqual(cve.upstream,['CVE-2009-1300','CVE-2024-12345']);
 const result=require('../lib/reports/json-export').buildFindings({cveMatches:assessed.matches});assert.deepEqual(result.cve[0].upstream,cve.upstream);
});
test('an Ubuntu notice lists for a package only the CVEs Ubuntu\'s own per-CVE records state for its release',async()=>{
 // USN-8702-1 lists CVE-2026-3184 for util-linux on every release it covers; "this issue only affected Ubuntu 26.04
 // LTS", and OSV's answer for 24.04's util-linux has no UBUNTU-CVE-2026-3184 (excerpt of 2026-12-14).
 const {records}=require('./fixtures/ubuntu-usn/util-linux-24.04.json');
 const distribution={id:'ubuntu',versionId:'24.04'};
 const bsdutils={name:'bsdutils',version:'1:2.39.3-9ubuntu6.3',sourceName:'util-linux',sourceVersion:'2.39.3-9ubuntu6.3',manager:'dpkg',coordKey:'bsdutils'};
 const assessed=await assessSystemInventory({distribution,packages:[bsdutils]},{records,complete:true});
 const usn=assessed.matches.find(m=>m.cve.id==='USN-8702-1').cve;
 assert.deepEqual(usn.upstream.filter(id=>id.startsWith('CVE-')),['CVE-2026-13595','CVE-2026-27456','CVE-2026-53612','CVE-2026-53613','CVE-2026-53614','CVE-2026-53615']);
 assert.ok(!usn.upstream.includes('UBUNTU-CVE-2026-3184') && !usn.related.includes('UBUNTU-CVE-2026-3184'));
 assert.deepEqual(usn.upstreamOmitted,['CVE-2026-3184']);
 // Every CVE it still names is a finding of the package: the notice folds into them instead of a row of its own.
 const folded=require('../lib/findings/merge').foldAnnouncements(assessed.matches);
 assert.deepEqual(folded.map(m=>m.cve.id).sort(),['CVE-2026-13595','CVE-2026-27456','CVE-2026-53612','CVE-2026-53613','CVE-2026-53614','CVE-2026-53615']);
 assert.ok(folded.every(m=>m.cve.related.includes('USN-8702-1')));
 const exported=require('../lib/reports/json-export').buildFindings({cveMatches:assessed.matches}).cve.find(c=>c.id==='USN-8702-1');
 assert.deepEqual(exported.upstreamOmitted,['CVE-2026-3184']);
 // Without any per-CVE record of its CVEs, the notice's list stays as written.
 const alone=await assessSystemInventory({distribution,packages:[bsdutils]},{records:records.filter(r=>r.id==='USN-8702-1'),complete:true});
 assert.equal(alone.matches[0].cve.upstream.filter(id=>id.startsWith('CVE-')).length,7);
 assert.equal(alone.matches[0].cve.upstreamOmitted,undefined);
});
test('fleet proxy serves and caches typed OSV distro archive without direct client access',async t=>{
 const dir=root(t),record={id:'ALPINE-X',affected:[{package:{ecosystem:'Alpine:v3.20',name:'foo'},ranges:[{type:'ECOSYSTEM',events:[{introduced:'0'},{fixed:'2-r0'}]}]}]};
 const zip=zipSync({'one.json':strToU8(JSON.stringify(record))});let hits=0;
 const {startProxyCacheServer,createCacheStore}=require('../lib/cache/proxy-cache');
 const store=createCacheStore(path.join(dir,'proxy'));const {server,url}=await startProxyCacheServer({port:0,host:'127.0.0.1',store,fetcher:async target=>{hits++;assert.match(target,/\/Alpine\/all\.zip$/);return new Response(zip,{status:200,headers:{'content-type':'application/zip'}});}});
 const routing=require('../lib/providers');routing.configureResourceRoute({proxyUrl:url,hosted:false,token:null,fetcher:null,store:null});
 try {
  const distribution={id:'alpine',versionId:'3.20'};
  await syncSystemAdvisories(distribution,{cacheDir:path.join(dir,'client-a')});
  await syncSystemAdvisories(distribution,{cacheDir:path.join(dir,'client-b')});assert.equal(hits,1);
  const result=await assessSystemInventory({distribution,packages:[{name:'foo',sourceName:'foo',version:'1-r0'}]},{cacheDir:path.join(dir,'client-b'),offline:true});assert.equal(result.matches.length,1);
 } finally {routing.configureResourceRoute({proxyUrl:null,hosted:false,token:null,fetcher:null,store:null});await new Promise(resolve=>server.close(resolve));store.close?.();}
});
test('targeted distro queries follow pages and remain usable offline for exactly consulted versions',async t=>{
 const dir=root(t),distribution={id:'debian',versionId:'12'},dep={manager:'dpkg',name:'libx',sourceName:'x',sourceVersion:'1-1',version:'1-1'},inv={distribution,packages:[dep]};
 const record={id:'DEBIAN-X',upstream:['CVE-2024-12345'],affected:[{package:{ecosystem:'Debian:12',name:'x',purl:'pkg:deb/debian/x?arch=source'},ranges:[{type:'ECOSYSTEM',events:[{introduced:'0'},{fixed:'2-1'}]}]}]};let pages=0;
 const fetcher=async(url,init)=>{if(String(url).endsWith('/querybatch')){const request=JSON.parse(init.body);assert.equal(request.queries[0].package.ecosystem,'Debian:12');pages++;return Response.json({results:[pages===1?{next_page_token:'next'}:{vulns:[{id:'DEBIAN-X'}]}]});}if(String(url).endsWith('/DEBIAN-X'))return Response.json(record);throw Error('unexpected endpoint');};
 const {assessTargetedSystemInventory}=require('../lib/system-inventory');let result=await assessTargetedSystemInventory(inv,{cacheDir:dir,fetcher});assert.equal(pages,2);assert.equal(result.matches.length,1);assert.equal(result.coverage[0].scope,'consulted-package-versions');
 result=await assessTargetedSystemInventory(inv,{cacheDir:dir,offline:true,fetcher:()=>{throw Error('network')}});assert.equal(result.matches.length,1);assert.equal(result.coverage[0].status,'complete');
 result=await assessTargetedSystemInventory({distribution,packages:[{...dep,sourceVersion:'1-2'}]},{cacheDir:dir,offline:true});assert.equal(result.coverage[0].status,'incomplete');
});
test('targeted distro consultation fails closed for incomplete pages and missing source versions',async t=>{
 const dir=root(t),distribution={id:'debian',versionId:'12'},dep={manager:'dpkg',name:'x',sourceName:'x',sourceVersion:'1-1',version:'1-1'};
 const {assessTargetedSystemInventory}=require('../lib/system-inventory');
 const result=await assessTargetedSystemInventory({distribution,packages:[dep,{...dep,sourceVersion:null}]},{cacheDir:dir,fetcher:async()=>Response.json({results:[]})});assert.equal(result.coverage[0].status,'incomplete');assert.equal(result.matches.length,0);assert.ok(result.coverage[0].unknown>=2);
});
test('hosted-style proxy performs distro package consultations and offline cache replay',async t=>{
 const dir=root(t),distribution={id:'debian',versionId:'12'},inv={distribution,packages:[{manager:'dpkg',name:'libfoo',sourceName:'foo',sourceVersion:'1-1',version:'1-1'}]};
 const record={id:'DEBIAN-ONE',affected:[{package:{ecosystem:'Debian:12',name:'foo',purl:'pkg:deb/debian/foo?arch=source'},ranges:[{type:'ECOSYSTEM',events:[{introduced:'0'},{fixed:'2-1'}]}]}]};
 const {startProxyCacheServer,createCacheStore}=require('../lib/cache/proxy-cache');const store=createCacheStore(path.join(dir,'proxy'));let calls=0;
 const {server,url}=await startProxyCacheServer({port:0,host:'127.0.0.1',store,fetcher:async(target,init)=>{calls++;if(String(target).endsWith('/querybatch')){assert.equal(JSON.parse(init.body).queries[0].package.ecosystem,'Debian:12');return Response.json({results:[{vulns:[{id:'DEBIAN-ONE'}]}]});}if(String(target).endsWith('/DEBIAN-ONE'))return Response.json(record);throw Error('unexpected source');}});
 const routing=require('../lib/providers');routing.configureResourceRoute({proxyUrl:url,hosted:true,token:null,fetcher:null,store:null,hostedStore:null});
 try {const {assessTargetedSystemInventory}=require('../lib/system-inventory');const online=await assessTargetedSystemInventory(inv,{cacheDir:path.join(dir,'client')});assert.equal(online.matches.length,1);assert.equal(online.coverage[0].status,'complete');assert.equal(calls,2);routing.configureResourceRoute({proxyUrl:null,hosted:false});const offline=await assessTargetedSystemInventory(inv,{cacheDir:path.join(dir,'client'),offline:true,fetcher:()=>{throw Error('network')}});assert.equal(offline.matches.length,1);}finally{routing.configureResourceRoute({proxyUrl:null,hosted:false,token:null,fetcher:null,store:null});await new Promise(resolve=>server.close(resolve));store.close?.();}
});
test('targeted per-version consultations transfer through cache bundles',async t=>{
 const dir=root(t),source=path.join(dir,'source'),target=path.join(dir,'target'),archive=path.join(dir,'targeted.tar.gz'),distribution={id:'alpine',versionId:'3.20'};
 const inv={distribution,packages:[{manager:'apk',name:'foo',sourceName:'foo',sourceVersion:'1-r0',version:'1-r0'}]};
 const {assessTargetedSystemInventory}=require('../lib/system-inventory');const online=await assessTargetedSystemInventory(inv,{cacheDir:source,fetcher:async()=>Response.json({results:[{}]})});assert.equal(online.coverage[0].status,'complete');
 const {exportCache,importCache}=require('../lib/cache/archive');await exportCache(archive,{sourceDir:source});await importCache(archive,{targetDir:target});
 const result=await assessTargetedSystemInventory(inv,{cacheDir:target,offline:true,fetcher:()=>{throw Error('network')}});assert.equal(result.coverage[0].status,'complete');assert.equal(result.matches.length,0);
});
// A fake OSV answering from real records (excerpts of the OSV archives of 2026-12-14): a query gets the
// records with an entry for its (ecosystem, name); the names asked are logged.
function osvFrom(records,asked){return async(url,init)=>{
 if(String(url).endsWith('/querybatch'))return Response.json({results:JSON.parse(init.body).queries.map(q=>{asked.push(q.package.name);const vulns=records.filter(r=>r.affected.some(a=>a.package.ecosystem===q.package.ecosystem && a.package.name===q.package.name)).map(r=>({id:r.id}));return vulns.length?{vulns}:{};})});
 const record=records.find(r=>r.id===decodeURIComponent(String(url).split('/').pop()));if(record)return Response.json(record);throw Error('unexpected endpoint '+url);
};}
const found=result=>result.matches.map(m=>`${m.dep.name} ${m.cve.sourceAdvisoryId}`).sort();
test('targeted CBL-Mariner consultations ask the source package its records name, as the bulk path reads them',async t=>{
 const dir=root(t),distribution={id:'mariner',versionId:'2.0'},asked=[];
 const records=[
  {id:'AZL-67997',summary:'CVE-2025-9230 affecting package openssl for versions less than 1.1.1k-37',upstream:['CVE-2025-9230'],affected:[{package:{name:'openssl',ecosystem:'Azure Linux:2',purl:'pkg:rpm/azure-linux/openssl'},ranges:[{type:'ECOSYSTEM',events:[{introduced:'0'},{fixed:'1.1.1k-37'}]}]}]},
  {id:'AZL-31332',summary:'CVE-2023-44487 affecting package nghttp2 for versions less than  1.57.0-1',upstream:['CVE-2023-44487'],affected:[{package:{name:'nghttp2',ecosystem:'Azure Linux:2',purl:'pkg:rpm/azure-linux/nghttp2'},ranges:[{type:'ECOSYSTEM',events:[{introduced:'0'},{fixed:' 1.57.0-1'}]}]}]},
 ];
 const packages=[{manager:'rpm',name:'openssl-libs',version:'1.1.1k-36.cm2',architecture:'x86_64',sourceName:'openssl',sourceVersion:'1.1.1k-36.cm2'},{manager:'rpm',name:'nghttp2',version:'1.57.0-2.cm2',architecture:'x86_64',sourceName:'nghttp2',sourceVersion:'1.57.0-2.cm2'}];
 const {assessTargetedSystemInventory}=require('../lib/system-inventory');
 const targeted=await assessTargetedSystemInventory({distribution,packages},{cacheDir:dir,fetcher:osvFrom(records,asked)});
 // Asked under `openssl-libs`, OSV answers nothing: Azure Linux files its records under the source package.
 assert.deepEqual(asked.sort(),['nghttp2','openssl']);
 const bulk=await assessSystemInventory({distribution,packages},{records,complete:true});
 assert.deepEqual(found(targeted),['openssl-libs AZL-67997']);assert.deepEqual(found(targeted),found(bulk));
 // The bound published as " 1.57.0-1" is read as the bulk path reads it: nghttp2 1.57.0-2 is not affected, not undetermined.
 assert.equal(targeted.coverage[0].status,'complete');assert.equal(targeted.coverage[0].unknown,0);assert.equal(targeted.assessedPackages.length,2);
 const offline=await assessTargetedSystemInventory({distribution,packages},{cacheDir:dir,offline:true,fetcher:()=>{throw Error('network')}});assert.deepEqual(found(offline),found(bulk));
 // Without the source package, nothing can be asked: undetermined, never clean.
 const unsourced=await assessTargetedSystemInventory({distribution,packages:[{...packages[0],sourceName:null,sourceVersion:null}]},{cacheDir:dir,fetcher:osvFrom(records,asked)});
 assert.equal(unsourced.coverage[0].status,'incomplete');assert.equal(unsourced.coverage[0].result,'indeterminate');assert.ok(unsourced.coverage[0].unknown>=1);assert.equal(unsourced.assessedPackages.length,0);assert.deepEqual(asked.sort(),['nghttp2','openssl']);
});
// Azure Linux records of the OSV archive of 2026-12-14 (details and references left out). None of
// Microsoft's records states an epoch, while packages.microsoft.com publishes krb5 1.19.4-3 to -5 as
// 1:…cm2 (after 0:1.21.3-2), perl only at epoch 4, mariadb from 10.11.15-1 at epoch 3, and
// mariadb-errmsg 10.11.11-1.azl3 twice, at epoch 0 and 3.
const azl=(id,release,name,fixed,cve)=>({id,summary:`${cve} affecting package ${name} for versions less than ${fixed}`,upstream:[cve],
 affected:[{package:{name,ecosystem:'Azure Linux:'+release,purl:'pkg:rpm/azure-linux/'+name},ranges:[{type:'ECOSYSTEM',events:[{introduced:'0'},{fixed}]}]}]});
const KRB5=[azl('AZL-74862',2,'krb5','1.19.4-5','CVE-2025-24528'),azl('AZL-60928',2,'krb5','1.19.4-4','CVE-2025-3576'),azl('AZL-12133',2,'krb5','1.19.4-1','CVE-2022-42898')];
const rpmPackage=(name,version,sourceName=name,extra={})=>({manager:'rpm',name,version,architecture:'x86_64',sourceName,sourceVersion:version,...extra});
test('Azure Linux and CBL-Mariner bounds, written without epoch, name the version-release of an installed package that has one',async()=>{
 const found=async(distribution,packages,records)=>(await assessSystemInventory({distribution,packages},{records,complete:true})).matches.map(m=>`${m.dep.name} ${m.dep.version} ${m.cve.sourceAdvisoryId} ${m.cve.fixVersion}`).sort();
 // krb5 of the bench's CBL-Mariner 2.0 image: 1:1.19.4-5.cm2 is the build that patches CVE-2025-24528 (its changelog says so).
 const mariner={id:'mariner',versionId:'2.0'};
 assert.deepEqual(await found(mariner,[rpmPackage('krb5','1:1.19.4-4.cm2')],KRB5),['krb5 1:1.19.4-4.cm2 AZL-74862 1.19.4-5']);
 assert.deepEqual(await found(mariner,[rpmPackage('krb5','1:1.19.4-5.cm2'),rpmPackage('krb5-devel','1.19.4-2.cm2','krb5')],KRB5),
  ['krb5-devel 1.19.4-2.cm2 AZL-60928 1.19.4-4','krb5-devel 1.19.4-2.cm2 AZL-74862 1.19.4-5']);
 const azure={id:'azurelinux',versionId:'3.0'};
 const records=[azl('AZL-87357',3,'perl','5.38.2-512','CVE-2026-8376'),azl('AZL-62069',3,'perl','5.38.2-509','CVE-2025-40909'),
  azl('AZL-79550',3,'mariadb','10.11.16-1','CVE-2026-3494'),azl('AZL-58074',3,'mariadb','10.11.15-1','CVE-2023-52970'),azl('AZL-58079',3,'mariadb','10.11.11-1','CVE-2023-52971')];
 assert.deepEqual(await found(azure,[rpmPackage('perl','4:5.38.2-511.azl3'),rpmPackage('mariadb','3:10.11.15-1.azl3'),rpmPackage('mariadb-errmsg','10.11.11-1.azl3','mariadb'),rpmPackage('mariadb-errmsg','3:10.11.11-1.azl3','mariadb')],records),[
  'mariadb 3:10.11.15-1.azl3 AZL-79550 10.11.16-1',
  'mariadb-errmsg 10.11.11-1.azl3 AZL-58074 10.11.15-1','mariadb-errmsg 10.11.11-1.azl3 AZL-79550 10.11.16-1',
  'mariadb-errmsg 3:10.11.11-1.azl3 AZL-58074 10.11.15-1','mariadb-errmsg 3:10.11.11-1.azl3 AZL-79550 10.11.16-1',
  'perl 4:5.38.2-511.azl3 AZL-87357 5.38.2-512']);
 // A subpackage with its own version is judged at its source's, as before.
 assert.deepEqual(await found(azure,[rpmPackage('perl-Errno','1.37-511.azl3','perl',{sourceVersion:'5.38.2-511.azl3',sourceEpochUnknown:true})],records),['perl-Errno 1.37-511.azl3 AZL-87357 5.38.2-512']);
 // A bound that states an epoch keeps it; other distributions compare epochs as RPM does.
 assert.equal(versions.installedEpoch(versions.rpm,'1:1.19.4-4.cm2')('1:1.19.4-4.cm2','2:1.0-1'),-1);
 assert.equal(versions.installedEpoch(versions.rpm,'1.19.4-4.cm2'),versions.rpm);
 const rocky=[{id:'RLSA-2099:0005',summary:'Moderate: krb5 security update',upstream:['CVE-2099-0005'],affected:[{package:{name:'krb5',ecosystem:'Rocky Linux:9'},ranges:[{type:'ECOSYSTEM',events:[{introduced:'0'},{fixed:'1.19.4-5.el9'}]}]}]}];
 assert.deepEqual(await found({id:'rocky',versionId:'9.4'},[rpmPackage('krb5','1:1.19.4-4.el9')],rocky),[]);
});
test('targeted Azure Linux consultations ask a package with an epoch without it, as OSV compares the records',async t=>{
 const dir=root(t),distribution={id:'mariner',versionId:'2.0'},asked=[];
 // Like OSV (checked on 2026-12-14: krb5 at "1:1.19.4-4.cm2" gets no record, at "1.19.4-4.cm2" AZL-74862), the fake
 // answers the records whose range holds the version asked, compared as RPM versions.
 const {verdict}=require('../lib/system-inventory/advisories');
 const fetcher=async(url,init)=>{
  if(String(url).endsWith('/querybatch'))return Response.json({results:JSON.parse(init.body).queries.map(q=>{asked.push(`${q.package.name} ${q.version}`);
   const vulns=KRB5.filter(r=>r.affected.some(a=>a.package.ecosystem===q.package.ecosystem && a.package.name===q.package.name && verdict(q.version,a,versions.rpm))).map(r=>({id:r.id}));return vulns.length?{vulns}:{};})});
  const record=KRB5.find(r=>r.id===decodeURIComponent(String(url).split('/').pop()));if(record)return Response.json(record);throw Error('unexpected endpoint '+url);
 };
 const packages=[rpmPackage('krb5','1:1.19.4-4.cm2')];
 const {assessTargetedSystemInventory}=require('../lib/system-inventory');
 const targeted=await assessTargetedSystemInventory({distribution,packages},{cacheDir:dir,fetcher});
 // Without the release tag either (next test).
 assert.deepEqual(asked,['krb5 1.19.4-4']);
 assert.deepEqual(found(targeted),['krb5 AZL-74862']);assert.deepEqual(found(targeted),found(await assessSystemInventory({distribution,packages},{records:KRB5,complete:true})));
 assert.equal(targeted.matches[0].cve.fixVersion,'1.19.4-5');assert.equal(targeted.coverage[0].status,'complete');
});
// Records of the Azure Linux OSV archive of 2026-12-14, unchanged but for details and references.
// An unfixed vulnerability is stated "last_affected" up to the version-release of the build Microsoft
// ships, without the build's release tag: packages.microsoft.com publishes slang 2.3.2-4 only as
// 2.3.2-4.cm2 and glibc 2.38-21 as 2.38-21.azl3 (changelog entry "- 2.38-21"), both the latest builds
// on that day, and Microsoft's 2.0 OVAL file states pesign CVE-2022-3560 (definition 13293) "less
// than or equal 0:0.112-32.cm2", "No patch is available currently".
const AZL_UNFIXED=[
 {id:'AZL-37140',published:'2024-03-27T04:15:10Z',modified:'2026-04-21T04:28:13.892404Z',upstream:['CVE-2023-45927'],summary:'CVE-2023-45927 affecting package slang 2.3.2-4',affected:[{package:{name:'slang',ecosystem:'Azure Linux:2',purl:'pkg:rpm/azure-linux/slang'},ranges:[{type:'ECOSYSTEM',events:[{introduced:'0'},{last_affected:'2.3.2-4'}]}]}]},
 {id:'AZL-78203',published:'2026-02-18T04:16:01Z',modified:'2026-04-21T04:34:22.727856Z',upstream:['CVE-2026-27171'],summary:'CVE-2026-27171 affecting package zlib 1.2.13-2',affected:[{package:{name:'zlib',ecosystem:'Azure Linux:2',purl:'pkg:rpm/azure-linux/zlib'},ranges:[{type:'ECOSYSTEM',events:[{introduced:'0'},{last_affected:'1.2.13-2'}]}]}]},
 {id:'AZL-13293',published:'2023-02-02T21:22:38Z',modified:'2026-04-21T04:22:47.769257Z',upstream:['CVE-2022-3560'],summary:'CVE-2022-3560 affecting package pesign 0.112-32',affected:[{package:{name:'pesign',ecosystem:'Azure Linux:2',purl:'pkg:rpm/azure-linux/pesign'},ranges:[{type:'ECOSYSTEM',events:[{introduced:'0'},{last_affected:'0.112-32'}]}]}]},
 {id:'AZL-27649',published:'2023-07-17T22:15:09Z',modified:'2026-04-21T04:24:29.014193Z',upstream:['CVE-2023-3724'],summary:'CVE-2023-3724 affecting package mariadb for versions less than 10.6.9-3.cm2',affected:[{package:{name:'mariadb',ecosystem:'Azure Linux:2',purl:'pkg:rpm/azure-linux/mariadb'},ranges:[{type:'ECOSYSTEM',events:[{introduced:'0'},{fixed:'10.6.9-3.cm2'}]}]}]},
 {id:'AZL-100019',published:'2026-09-11T02:18:35Z',modified:'2026-12-14T05:31:35Z',upstream:['CVE-2026-89092'],summary:'CVE-2026-89092 affecting package glibc 2.38-21',affected:[{package:{name:'glibc',ecosystem:'Azure Linux:3',purl:'pkg:rpm/azure-linux/glibc'},ranges:[{type:'ECOSYSTEM',events:[{introduced:'0'},{last_affected:'2.38-21'}]}]}]},
 {id:'AZL-99756',published:'2026-09-06T18:17:22Z',modified:'2026-09-08T12:40:54.159770Z',upstream:['CVE-2026-82208'],summary:'CVE-2026-82208 affecting package curl 8.11.1-11',affected:[{package:{name:'curl',ecosystem:'Azure Linux:3',purl:'pkg:rpm/azure-linux/curl'},ranges:[{type:'ECOSYSTEM',events:[{introduced:'0'},{last_affected:'8.11.1-11'}]}]}]},
 {id:'AZL-116282',published:'2026-11-24T12:17:25Z',modified:'2026-12-14T05:31:35Z',upstream:['CVE-2026-84785'],summary:'CVE-2026-84785 affecting package openssl 3.3.7-9',affected:[{package:{name:'openssl',ecosystem:'Azure Linux:3',purl:'pkg:rpm/azure-linux/openssl'},ranges:[{type:'ECOSYSTEM',events:[{introduced:'0'},{last_affected:'3.3.7-9'}]}]}]},
 {id:'AZL-71960',published:'2025-12-02T19:15:51Z',modified:'2026-04-21T04:48:37.281845Z',upstream:['CVE-2025-61729'],summary:'CVE-2025-61729 affecting package golang for versions less than 1.25.5-1',affected:[{package:{name:'golang',ecosystem:'Azure Linux:3',purl:'pkg:rpm/azure-linux/golang'},ranges:[{type:'ECOSYSTEM',events:[{introduced:'0'},{fixed:'1.25.5-1'}]}]}]},
 {id:'AZL-78931',published:'2025-12-02T19:15:51Z',modified:'2026-04-21T04:34:32.533534Z',upstream:['CVE-2025-61729'],summary:'CVE-2025-61729 affecting package golang 1.25.7-1',affected:[{package:{name:'golang',ecosystem:'Azure Linux:3',purl:'pkg:rpm/azure-linux/golang'},ranges:[{type:'ECOSYSTEM',events:[{introduced:'0'},{last_affected:'1.25.7-1'}]}]}]},
];
test('Azure Linux and CBL-Mariner records state a vulnerability unfixed up to the build they name without its release tag',async()=>{
 const found=async(distribution,packages)=>(await assessSystemInventory({distribution,packages},{records:AZL_UNFIXED,complete:true})).matches
  .map(m=>`${m.dep.name} ${m.dep.version} ${m.cve.sourceAdvisoryId} ${m.cve.fixVersion}${m.cve.distributionStatus ? ` [${m.cve.distributionStatus.source} · ${m.cve.distributionStatus.release} · ${m.cve.distributionStatus.state}]` : ''}`).sort();
 const mariner={id:'mariner',versionId:'2.0'},azure={id:'azurelinux',versionId:'3.0'};
 // The bench's CBL-Mariner 2.0 image: slang 2.3.2-4.cm2 and zlib 1.2.13-2.cm2 sort above the bounds as written.
 assert.deepEqual(await found(mariner,[rpmPackage('slang','2.3.2-4.cm2'),rpmPackage('zlib','1.2.13-2.cm2'),rpmPackage('pesign','0.112-32.cm2')]),[
  'pesign 0.112-32.cm2 AZL-13293 null [Azure Linux · Azure Linux:2 · No patch available]',
  'slang 2.3.2-4.cm2 AZL-37140 null [Azure Linux · Azure Linux:2 · No patch available]',
  'zlib 1.2.13-2.cm2 AZL-78203 null [Azure Linux · Azure Linux:2 · No patch available]']);
 // A bound that carries the tag names the same build: mariadb 10.6.9-3.cm2 is the fix, as before.
 assert.deepEqual(await found(mariner,[rpmPackage('mariadb','10.6.9-3.cm2'),rpmPackage('mariadb','10.6.9-2.cm2')]),['mariadb 10.6.9-2.cm2 AZL-27649 10.6.9-3.cm2']);
 // The bench's Azure Linux 3.0 image: glibc 2.38-21.azl3 is affected; curl 8.11.1-12.azl3 is past the
 // build AZL-99756 names, 8.11.1-11.azl3 is not; openssl 3.3.7-7.azl3 was found before and is now marked.
 assert.deepEqual(await found(azure,[rpmPackage('glibc','2.38-21.azl3'),rpmPackage('curl','8.11.1-12.azl3'),rpmPackage('curl','8.11.1-11.azl3'),rpmPackage('openssl-libs','3.3.7-7.azl3','openssl')]),[
  'curl 8.11.1-11.azl3 AZL-99756 null [Azure Linux · Azure Linux:3 · No patch available]',
  'glibc 2.38-21.azl3 AZL-100019 null [Azure Linux · Azure Linux:3 · No patch available]',
  'openssl-libs 3.3.7-7.azl3 AZL-116282 null [Azure Linux · Azure Linux:3 · No patch available]']);
 // Another record of the same CVE names a fix for the package: no record states it without one.
 assert.deepEqual(await found(azure,[rpmPackage('golang','1.22.5-1.azl3')]),['golang 1.22.5-1.azl3 AZL-71960 1.25.5-1','golang 1.22.5-1.azl3 AZL-78931 null']);
 // The tag is the release's own; other distributions have none.
 const {scope}=require('../lib/system-inventory/advisories');
 assert.deepEqual([scope(mariner).tag,scope(azure).tag,scope({id:'mariner',versionId:'1.0'}).tag,scope({id:'rocky',versionId:'9.4'}).tag,scope({id:'rocky',versionId:'9.4'}).unfixed],['.cm2','.azl3','.cm1',undefined,undefined]);
 assert.deepEqual(['2.38-21.azl3','1:2.38-21.azl3','3.2.0.azl3-2.azl3','1.0.azl3','2.38-21.cm2'].map(v=>versions.untagged(v,'.azl3')),['2.38-21','1:2.38-21','3.2.0.azl3-2','1.0.azl3','2.38-21.cm2']);
 assert.equal(versions.withoutTag(versions.rpm,undefined),versions.rpm);
});
test('targeted Azure Linux consultations ask a package without its release tag, as OSV compares the records',async t=>{
 const dir=root(t),distribution={id:'azurelinux',versionId:'3.0'},asked=[];
 // Like OSV (checked on 2026-12-14: glibc at "2.38-21.azl3" gets no record, at "2.38-21" 28 records, AZL-100019 among them),
 // the fake answers the records whose range holds the version asked, compared as RPM versions.
 const {verdict}=require('../lib/system-inventory/advisories');
 const fetcher=async(url,init)=>{
  if(String(url).endsWith('/querybatch'))return Response.json({results:JSON.parse(init.body).queries.map(q=>{asked.push(`${q.package.name} ${q.version}`);
   const vulns=AZL_UNFIXED.filter(r=>r.affected.some(a=>a.package.ecosystem===q.package.ecosystem && a.package.name===q.package.name && verdict(q.version,a,versions.rpm))).map(r=>({id:r.id}));return vulns.length?{vulns}:{};})});
  const record=AZL_UNFIXED.find(r=>r.id===decodeURIComponent(String(url).split('/').pop()));if(record)return Response.json(record);throw Error('unexpected endpoint '+url);
 };
 const packages=[rpmPackage('glibc','2.38-21.azl3'),rpmPackage('curl','8.11.1-12.azl3')];
 const {assessTargetedSystemInventory}=require('../lib/system-inventory');
 const targeted=await assessTargetedSystemInventory({distribution,packages},{cacheDir:dir,fetcher});
 assert.deepEqual(asked.sort(),['curl 8.11.1-12','glibc 2.38-21']);
 assert.deepEqual(found(targeted),['glibc AZL-100019']);assert.deepEqual(found(targeted),found(await assessSystemInventory({distribution,packages},{records:AZL_UNFIXED,complete:true})));
 assert.equal(targeted.matches[0].cve.distributionStatus.state,'No patch available');assert.equal(targeted.coverage[0].status,'complete');
});
test('targeted Rocky Linux and AlmaLinux consultations ask the source and the binary name, without counting a record twice',async t=>{
 const dir=root(t),asked=[];
 // Rocky Linux named the source package only until 2025 and lists every binary package since 2026.
 const rocky=[
  {id:'RLSA-2024:6783',summary:'Moderate: openssl security update',upstream:['CVE-2024-6119'],affected:[{package:{name:'openssl',ecosystem:'Rocky Linux:9',purl:'pkg:rpm/rocky-linux/openssl?distro=rocky-linux-9&epoch=1'},ranges:[{type:'ECOSYSTEM',events:[{introduced:'0'},{fixed:'1:3.0.7-28.el9_4'}]}]}]},
  {id:'RLSA-2026:98484',summary:'Moderate: openssl security, bug fix, and enhancement update',upstream:['CVE-2026-35189'],affected:['openssl','openssl-libs'].map(name=>({package:{name,ecosystem:'Rocky Linux:9',purl:`pkg:rpm/rocky-linux/${name}?distro=rocky-linux-9&epoch=1`},ranges:[{type:'ECOSYSTEM',events:[{introduced:'0'},{fixed:'1:3.5.9-1.el9_9'}]}]}))},
 ];
 const {assessTargetedSystemInventory}=require('../lib/system-inventory');
 let inv={distribution:{id:'rocky',versionId:'9.4'},packages:[{manager:'rpm',name:'openssl-libs',version:'1:3.0.7-24.el9',architecture:'x86_64',sourceName:'openssl',sourceVersion:'1:3.0.7-24.el9'}]};
 let targeted=await assessTargetedSystemInventory(inv,{cacheDir:dir,fetcher:osvFrom(rocky,asked)}),bulk=await assessSystemInventory(inv,{records:rocky,complete:true});
 assert.deepEqual(asked.sort(),['openssl','openssl-libs']);assert.equal(targeted.coverage[0].status,'complete');
 // Both answers hold RLSA-2026:98484: its two entries are read once each, as the bulk path reads them.
 assert.deepEqual(found(targeted),found(bulk));assert.deepEqual([...new Set(found(targeted))],['openssl-libs RLSA-2024:6783','openssl-libs RLSA-2026:98484']);
 // AlmaLinux lists binary packages, not always all of them: ALSA-2026:95618 lists glibc, not glibc-common.
 const alma=[{id:'ALSA-2026:95618',summary:'Moderate: glibc security update',upstream:['CVE-2026-8674'],affected:['glibc','glibc-minimal-langpack'].map(name=>({package:{name,ecosystem:'AlmaLinux:9',purl:'pkg:rpm/almalinux/'+name},ranges:[{type:'ECOSYSTEM',events:[{introduced:'0'},{fixed:'2.34-284.el9_8.4'}]}]}))}];
 inv={distribution:{id:'almalinux',versionId:'9.6'},packages:[{manager:'rpm',name:'glibc-common',version:'2.34-168.el9_6.24',architecture:'x86_64',sourceName:'glibc',sourceVersion:'2.34-168.el9_6.24'}]};asked.length=0;
 targeted=await assessTargetedSystemInventory(inv,{cacheDir:dir,fetcher:osvFrom(alma,asked)});bulk=await assessSystemInventory(inv,{records:alma,complete:true});
 assert.deepEqual(asked.sort(),['glibc','glibc-common']);assert.deepEqual(found(targeted),['glibc-common ALSA-2026:95618']);assert.deepEqual(found(targeted),found(bulk));
});
test('Debian advisory keeps dated upstream and related evidence distinct from aliases',async()=>{
 const distribution={id:'debian',versionId:'11'},dep={name:'curl',sourceName:'curl',sourceVersion:'1-1',version:'1-1',manager:'dpkg'};
 const record={id:'DLA-3951-1',summary:'curl - security update',published:'2024-11-14T00:00:00Z',modified:'2026-03-09T01:21:26Z',upstream:['CVE-2024-8096','CVE-2024-9999'],related:['DEBIAN-CVE-2024-8096'],affected:[{package:{name:'curl',ecosystem:'Debian:11',purl:'pkg:deb/debian/curl?arch=source'},ranges:[{type:'ECOSYSTEM',events:[{introduced:'0'},{fixed:'2-1'}]}],database_specific:{source:'https://storage.googleapis.com/debian-osv/dla-osv/DLA-3951-1.json'}}]};
 const out=await assessSystemInventory({distribution,packages:[dep]},{records:[record],complete:true});assert.equal(out.matches.length,1);const cve=out.matches[0].cve;
 assert.equal(cve.id,'DLA-3951-1');assert.deepEqual(cve.aliases,[]);assert.deepEqual(cve.upstream,['CVE-2024-8096','CVE-2024-9999']);assert.deepEqual(cve.related,['DEBIAN-CVE-2024-8096']);assert.equal(cve.severity,'UNKNOWN');assert.equal(cve.published,record.published);assert.equal(cve.modified,record.modified);assert.equal(cve.summary,record.summary);assert.equal(cve.advisorySource,record.affected[0].database_specific.source);
});
test('OSV versions[] counts even when ranges exist (B5)',()=>{
 const {verdict}=require('../lib/system-inventory/advisories');
 const a={ranges:[{type:'ECOSYSTEM',events:[{introduced:'0'},{fixed:'1.0-2'}]}],versions:['1.0-1','1.1-1']};
 assert.equal(verdict('1.1-1',a,versions.debian),true);
 // compared by the distribution scheme, not by string: an explicit zero epoch is the same version
 assert.equal(verdict('0:1.1-1',a,versions.debian),true);
 assert.equal(verdict('1:1.1-1',a,versions.debian),false);
 assert.equal(verdict('1.0-1',a,versions.debian),true);assert.equal(verdict('1.2-1',a,versions.debian),false);
 // an undecidable range still leaves an unlisted version unknown, a listed one is affected
 const u={ranges:[{type:'GIT',events:[{introduced:'abc'}]}],versions:['1.1-1']};
 assert.equal(verdict('1.1-1',u,versions.debian),true);assert.equal(verdict('1.2-1',u,versions.debian),null);
});
test('distroless dpkg status.d control files are installed packages; md5sums are ignored',async t=>{
 const dir=root(t);put(dir,'etc/os-release','ID=debian\nVERSION_ID=12\n');
 put(dir,'var/lib/dpkg/status.d/libssl3','Package: libssl3\nVersion: 3.0.11-1~deb12u2\nArchitecture: amd64\nSource: openssl\n');
 put(dir,'var/lib/dpkg/status.d/libssl3.md5sums','0123456789abcdef0123456789abcdef  usr/lib/x86_64-linux-gnu/libssl.so.3\n');
 put(dir,'var/lib/dpkg/status.d/tzdata','Package: tzdata\nVersion: 2024a-0+deb12u1\nArchitecture: all\n');
 put(dir,'var/lib/dpkg/status.d/removed','Package: removed\nStatus: deinstall ok config-files\nVersion: 1\n');
 let inv=await collectSystemInventory(dir);const dpkg=inv.coverage.find(c=>c.collector==='dpkg');
 assert.deepEqual(inv.packages.map(p=>[p.name,p.version,p.sourceName,p.sourceVersion,p.manifestPath]),[['libssl3','3.0.11-1~deb12u2','openssl','3.0.11-1~deb12u2','/var/lib/dpkg/status.d/libssl3'],['tzdata','2024a-0+deb12u1','tzdata','2024a-0+deb12u1','/var/lib/dpkg/status.d/tzdata']]);
 assert.deepEqual(dpkg,{collector:'dpkg',status:'complete',count:2});assert.deepEqual(inv.warnings,[]);
 // No VERSION_CODENAME in a distroless os-release: the Debian release number names it.
 assert.equal(inv.distribution.codename,'bookworm');
 put(dir,'var/lib/dpkg/status','Package: libssl3\nStatus: install ok installed\nVersion: 3.0.11-1~deb12u2\nArchitecture: amd64\nSource: openssl\n\nPackage: base-files\nStatus: install ok installed\nVersion: 12.4\nArchitecture: amd64\n');
 put(dir,'var/lib/dpkg/status.d/broken','Package: broken\n');
 inv=await collectSystemInventory(dir);
 assert.deepEqual(inv.packages.map(p=>[p.name,p.manifestPath]),[['libssl3','/var/lib/dpkg/status'],['base-files','/var/lib/dpkg/status'],['tzdata','/var/lib/dpkg/status.d/tzdata']]);
 assert.equal(inv.coverage.find(c=>c.collector==='dpkg').status,'incomplete');
});

test('RPM source version keeps the epoch of a same-build package; module label and signed kernel source are read',async t=>{
 const header=values=>{let size=0;const chunks=[];for(const item of values){const b=Buffer.from(item[2]+'\0');chunks.push(b);item.push(size);size+=b.length;}
  const blob=Buffer.alloc(8+values.length*16+size);blob.writeUInt32BE(values.length);blob.writeUInt32BE(size,4);
  for(let i=0;i<values.length;i++){const [tag,type,,offset]=values[i],p=8+i*16;blob.writeUInt32BE(tag,p);blob.writeUInt32BE(type,p+4);blob.writeUInt32BE(offset,p+8);blob.writeUInt32BE(1,p+12);}
  Buffer.concat(chunks).copy(blob,8+values.length*16);return rpmHeader(blob);};
 const epoch=n=>{const b=Buffer.alloc(4);b.writeUInt32BE(n);return b;};
 // Epoch is an INT32 tag: build it by hand next to the string tags.
 const withEpoch=(name,version,release,source,label)=>{
  const strings=[[1000,name],[1001,version],[1002,release],[1044,source],...(label?[[5096,label]]:[])];
  let size=0;const chunks=[],index=[];
  for(const [tag,value] of strings){const b=Buffer.from(value+'\0');index.push([tag,6,size,1]);chunks.push(b);size+=b.length;}
  while(size%4){chunks.push(Buffer.alloc(1));size++;}
  index.push([1003,4,size,1]);chunks.push(epoch(1));size+=4;
  const blob=Buffer.alloc(8+index.length*16+size);blob.writeUInt32BE(index.length);blob.writeUInt32BE(size,4);
  index.forEach(([tag,type,offset,count],i)=>{const p=8+i*16;blob.writeUInt32BE(tag,p);blob.writeUInt32BE(type,p+4);blob.writeUInt32BE(offset,p+8);blob.writeUInt32BE(count,p+12);});
  Buffer.concat(chunks).copy(blob,8+index.length*16);return rpmHeader(blob);};
 const dbus=withEpoch('dbus-libs','1.12.8','18.el8','dbus-1.12.8-18.el8.src.rpm');
 assert.equal(dbus.version,'1:1.12.8-18.el8');assert.equal(dbus.sourceVersion,'1:1.12.8-18.el8','same build: the source shares the epoch');
 const own=withEpoch('perl-Encode','2.97','3.el8','perl-5.26.3-421.el8.src.rpm');
 assert.equal(own.sourceVersion,'5.26.3-421.el8');assert.equal(own.sourceEpochUnknown,true,'a subpackage with its own version does not reveal the source epoch');
 const plain=header([[1000,6,'perl-Errno'],[1001,6,'1.28'],[1002,6,'421.el8'],[1044,6,'perl-5.26.3-421.el8.src.rpm']]);
 assert.equal(plain.sourceVersion,'5.26.3-421.el8');assert.equal(plain.sourceEpochUnknown,true);
 assert.equal(dbus.sourceEpochUnknown,undefined);
 const php=withEpoch('php-cli','7.2.24','1.module+el8.4.0+413+c9202dda','php-7.2.24-1.module+el8.4.0+413+c9202dda.src.rpm','php:7.2:8040020210421:76554e01');
 assert.equal(php.modularityLabel,'php:7.2:8040020210421:76554e01');
 const dir=root(t);put(dir,'etc/os-release','ID=debian\nVERSION_ID=12\n');
 put(dir,'var/lib/dpkg/status','Package: linux-image-6.1.0-17-amd64\nStatus: install ok installed\nArchitecture: amd64\nSource: linux-signed-amd64 (6.1.69+1)\nVersion: 6.1.69-1\n\nPackage: linux-image-amd64\nStatus: install ok installed\nArchitecture: amd64\nSource: linux-signed-amd64 (6.1.69+1)\nVersion: 6.1.69-1\n');
 const kernel=(await collectSystemInventory(dir)).packages;
 assert.deepEqual(kernel.map(p=>[p.name,p.sourceName,p.sourceVersion]),[['linux-image-6.1.0-17-amd64','linux','6.1.69-1'],['linux-image-amd64','linux-signed-amd64','6.1.69+1']]);
});

test('an RPM module-stream erratum applies only to packages of that stream',async t=>{
 const dir=root(t),distribution={id:'rocky',versionId:'8.6'};
 const erratum=(id,summary,name,fixed)=>({id,summary,aliases:['CVE-2099-'+id.slice(-4)],affected:[{package:{ecosystem:'Rocky Linux:8',name},ranges:[{type:'ECOSYSTEM',events:[{introduced:'0'},{fixed}]}]}]});
 await importSystemAdvisories([
  erratum('RLSA-2099:0001','Moderate: perl:5.32 security update','perl-Carp','0:1.50-439.module+el8.10.0+1616+0d20cc68'),
  erratum('RLSA-2099:0002','Moderate: php:7.4 security update','php','0:7.4.33-1.module+el8.10.0+1604+6558efc7'),
  erratum('RLSA-2099:0003','Important: dbus security update','dbus','1:1.12.8-23.el8_7.1'),
 ],{distribution,cacheDir:dir,complete:true});
 const pkg=(name,version,sourceName,extra={})=>({name,version,architecture:'x86_64',manager:'rpm',ecosystem:'system',sourceName,sourceVersion:version,...extra});
 const ids=async packages=>(await assessSystemInventory({distribution,packages},{cacheDir:dir})).matches.map(m=>m.cve.sourceAdvisoryId).sort();
 assert.deepEqual(await ids([pkg('perl-Carp','1.42-396.el8','perl-Carp')]),[],'a non-modular package is not described by a module erratum');
 assert.deepEqual(await ids([pkg('php-cli','7.2.24-1.module+el8.4.0+413+c9202dda','php',{modularityLabel:'php:7.2:8040020210421:76554e01'})]),[],'another stream of the module');
 assert.deepEqual(await ids([pkg('php-cli','7.4.19-1.module+el8.6.0+789+2130c178','php',{modularityLabel:'php:7.4:8060020220527:9a7fc3ab'})]),['RLSA-2099:0002'],'the same stream below its fix');
 assert.deepEqual(await ids([pkg('php-cli','7.4.19-1.module+el8.6.0+789+2130c178','php')]),['RLSA-2099:0002'],'without a module label the range decides');
 assert.deepEqual(await ids([pkg('dbus-libs','1:1.12.8-18.el8','dbus')]),['RLSA-2099:0003'],'epoch-qualified source version is matched');
 // A subpackage with its own version borrows the source epoch from the advisory bounds.
 await importSystemAdvisories([erratum('RLSA-2099:0004','Moderate: perl security update','perl','4:5.26.3-419.el8')],{distribution,cacheDir:dir,complete:true});
 const errno=version=>({...pkg('perl-Errno','1.28-421.el8','perl'),sourceVersion:version,sourceEpochUnknown:true});
 assert.deepEqual(await ids([errno('5.26.3-421.el8')]),[],'4:5.26.3-421 is past the fix 4:5.26.3-419');
 assert.deepEqual(await ids([errno('5.26.3-416.el8')]),['RLSA-2099:0004'],'4:5.26.3-416 is before the fix');
});

test('a Debian codename is derived only from a stable release number of Debian itself',async t=>{
 for(const [text,codename] of [['ID=debian\nVERSION_ID="11"\nPRETTY_NAME="Distroless"\n','bullseye'],['ID=debian\nVERSION_ID=12\nVERSION_CODENAME=bookworm\n','bookworm'],
  ['ID=debian\nPRETTY_NAME="Debian GNU/Linux trixie/sid"\n',null],['ID=debian\nVERSION_ID=99\n',null],['ID=ubuntu\nVERSION_ID=12\n',null],['ID=debian\nVERSION_ID=12.5\n',null]]){
  const dir=root(t);put(dir,'etc/os-release',text);put(dir,'var/lib/dpkg/status','Package: base-files\nStatus: install ok installed\nVersion: 1\nArchitecture: amd64\n');
  assert.equal((await collectSystemInventory(dir)).distribution.codename,codename,text);
 }
});
