'use strict';
const {test,after} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs'), path = require('node:path'), os = require('node:os');
const cacheDir = fs.mkdtempSync(path.join(os.tmpdir(),'vv-windows-lifecycle-'));
require('../lib/cache/directory').setActiveCacheDir(cacheDir);
const {assessSystemMaintenance} = require('../lib/artifacts/system-maintenance');
const {findCycleForVersion, checkEolDeps, saveJsonCache, EOL_CACHE_PATH} = require('../lib/maintenance/outdated');
const {generateHtmlReport,generateWordReport} = require('../lib/reports/cve-report');
const {buildFindings} = require('../lib/reports/json-export');
const {parseDocument,DomUtils} = require('htmlparser2');
const server = require('./fixtures/windows-lifecycle/windows-server.json');
const client = require('./fixtures/windows-lifecycle/windows.json');
const cycles = {'windows-server':server,windows:client};
after(()=>{require('../lib/cache/db').closeCacheDbs();require('../lib/cache/directory').setActiveCacheDir(null);fs.rmSync(cacheDir,{recursive:true,force:true});});

function target(extra = {}) {
 return {id:'windows-test',kind:'rootfs',evidence:'content-inventory',deps:[],components:[],coverage:[],
  metadata:{source:'Windows fixture',systemApplications:{applications:[],inventory:[],relations:[]}},
  distribution:{id:'windows',versionSource:'registry',versionId:'10.0.20348.6019',name:'Windows Server 2022',installationType:'Server Core',...extra}};
}
const options = {offline:true,allLibs:false,cycles,now:Date.parse('2027-02-01T00:00:00Z')};
const check = t => t.coverage.find(c=>c.collector==='endoflife.date');
const text = html => DomUtils.textContent(parseDocument(html));
const payload = (t,r,locale='en') => ({...r,locale,projectInfo:{name:'Windows lifecycle fixture',artifacts:[t]},resolvedDeps:new Map(),cveMatches:[]});

test('supported server: completed lifecycle coverage, no EOL finding; mainstream expiry is separate',async()=>{
 const t=target(),before=structuredClone(t.distribution),r=await assessSystemMaintenance([t],options);
 assert.deepEqual(r.eolResults,[]);assert.deepEqual(r.warnings,[]);
 assert.equal(check(t).execution,'completed');assert.equal(check(t).windowsLifecycle.cycle,'2022');
 assert.equal(check(t).windowsLifecycle.status,'unsupported');assert.deepEqual(t.distribution,before);
 const support=await assessSystemMaintenance([target()],{...options,eolSupport:true});
 assert.equal(support.eolResults.length,1);assert.equal(support.eolResults[0].status,'unsupported');
 assert.equal(support.warnings.length,0);
});

test('Server 2016 after its security deadline produces one EOL record and one ESU notice stated with what was assessed',async()=>{
 const t=target({versionId:'10.0.14393.9999',name:'Windows Server 2016'}),before=structuredClone(t.distribution);
 assert.equal(findCycleForVersion(server,t.distribution.versionId),null,'the generic version matcher cannot match Windows builds');
 const r=await assessSystemMaintenance([t],options),[hit]=r.eolResults;
 assert.equal(r.eolResults.length,1);assert.equal(hit.status,'eol');assert.equal(hit.cycle,'2016');
 assert.equal(hit.productSlug,'windows-server');assert.equal(hit.via,'windows-registry');
 assert.equal(hit.dep.artifactTargetId,t.id);assert.equal(hit.dep.version,'10.0.14393.9999');
 assert.equal(hit.eol,'2027-01-12');assert.equal(hit.extendedSupport,'2030-01-08');
 assert.equal(hit.latest,null);assert.equal(hit.supportedCycle,null);
 assert.equal(r.warnings.length,1);assert.equal(r.warnings[0].code,'windows-eol');
 assert.match(r.warnings[0].message,/out of standard security support.*2027-01-12/);
 assert.match(r.warnings[0].message,/ESU.*2030-01-08; subscription is not established/);
 // Out of support, the guides no longer carry its fixes: a limit of the source, not a failure.
 assert.equal(r.warnings[0].kind,'limit');assert.equal(buildFindings(payload(t,r)).summary.scanReliable,true);
 assert.deepEqual(t.distribution,before);
 const expired=await assessSystemMaintenance([target({versionId:'10.0.14393.9999'})],{...options,now:Date.parse('2030-02-01')});
 assert.equal(expired.eolResults[0].extendedSupport,null);assert.doesNotMatch(expired.warnings[0].message,/ESU/);
});

test('Windows 11 22H2 Home/Pro is EOL while Enterprise remains supported at the same clock',async()=>{
 const d={installationType:'Client',versionId:'10.0.22621.4317',name:'Windows 11',release:'22H2'};
 for(const [editionId,expected] of [['Professional',1],['Enterprise',0]]) {
  const t=target({...d,editionId}),r=await assessSystemMaintenance([t],{...options,now:Date.parse('2025-01-01')});
  assert.equal(r.eolResults.length,expected);assert.equal(r.warnings.length,expected);
  assert.equal(check(t).windowsLifecycle.cycle,editionId==='Professional'?'11-22h2-w':'11-22h2-e');
 }
});

test('17763 Desktop Experience resolves to Server 2019 LTSC',async()=>{
 for(const editionId of [undefined,'ServerStandard','ServerDatacenter']) {
  const t=target({installationType:'Server',versionId:'10.0.17763.9625',release:'1809',editionId});
  const before=structuredClone(t.distribution),r=await assessSystemMaintenance([t],options);
  assert.equal(check(t).windowsLifecycle.cycle,'2019');
  assert.equal(check(t).windowsLifecycle.eol,'2029-01-09');assert.equal(check(t).execution,'completed');
  assert.equal(r.eolResults.length,0);assert.equal(r.warnings.length,0);
  assert.equal(buildFindings(payload(t,r)).summary.scanReliable,true);
  assert.deepEqual(t.distribution,before);
 }
});

test('boolean Windows EOL values produce one coverage notice instead of a date or a clean verdict',async()=>{
 for(const eol of [true,false]) for(const lang of ['en','fr']) {
  const t=target(),r=await assessSystemMaintenance([t],{...options,lang,
   cycles:{'windows-server':[{...server.find(c=>c.cycle==='2022'),eol}]}});
  assert.equal(r.eolResults.length,0);assert.equal(r.warnings.length,1);
  assert.equal(r.warnings[0].code,'windows-lifecycle-unknown');
  assert.match(r.warnings[0].message,lang==='fr'?/date de fin de support de sécurité exploitable/:/usable security-support end date/);
  assert.equal(check(t).result,'indeterminate');
  // Not established is said in a notice; like a distribution release absent from the lifecycle data, it does not mark the scan incomplete.
  assert.equal(buildFindings(payload(t,r)).summary.scanReliable,true);
 }
});

test('client cycle without releaseLabel keeps the Windows client name in rows and warnings',async()=>{
 const cycle={...client.find(c=>c.cycle==='10-22h2')};delete cycle.releaseLabel;
 for(const lang of ['en','fr']) {
  const t=target({installationType:'Client',versionId:'10.0.19045.1234',name:'Windows 10',release:'22H2',editionId:'Professional'});
  const r=await assessSystemMaintenance([t],{...options,lang,cycles:{windows:[cycle]}});
  assert.equal(r.eolResults.length,1);assert.equal(r.eolResults[0].product,'Windows 10-22h2');
  assert.equal(r.warnings.length,1);assert.match(r.warnings[0].message,/Windows 10-22h2/);
  for(const render of [generateHtmlReport,generateWordReport]) {
   const body=text(render(payload(t,r,lang)));
   assert.match(body,/Windows 10-22h2/);assert.doesNotMatch(body,/Windows Server 10-22h2/);
  }
 }
});

test('each undecidable identity produces no verdict and exactly one notice naming missing evidence',async()=>{
 const desktop={installationType:'Client',versionId:'10.0.22621.4317',release:'22H2',editionId:'Professional'};
 const cases=[
  [{...desktop,editionId:null},/EditionID/], [{...desktop,release:null},/DisplayVersion/],
  [{...desktop,editionId:'Unknown'},/EditionID/], [{...desktop,release:'24H2'},/do not match/],
  [{installationType:'Nano Server',versionId:'10.0.14393.9999'},/own schedule/],
  [{versionId:'10.0.99999.1'},/99999.*absent/], [{name:'Windows Server Insider Preview'},/Insider/],
  [{installationType:null},/InstallationType/], [{versionSource:'image-configuration'},/registry/],
  [{installationType:'Server',versionId:'10.0.19042.1234'},/InstallationType/],
  [{versionId:'10.0.17763.9625',release:'1809'},/1809-sac, 2019/],
 ];
 for(const [d,reason] of cases) {
  const t=target(d),r=await assessSystemMaintenance([t],options);
  assert.equal(r.eolResults.length,0);assert.equal(r.warnings.length,1);assert.match(r.warnings[0].message,reason);
  assert.equal(check(t).execution,'partial');assert.equal(check(t).result,'indeterminate');
  assert.equal(check(t).windowsLifecycle.status,'indeterminate');assert.equal(buildFindings(payload(t,r)).summary.scanReliable,true);
 }
});

test('offline uses the real EOL cache; missing cached data never claims support',async()=>{
 const offline={offline:true,allLibs:false,now:options.now};
 saveJsonCache(EOL_CACHE_PATH,{meta:{fetchedAt:1},entries:cycles});
 for(const [versionId,count] of [['10.0.14393.9999',1],['10.0.20348.6019',0]]) {
  const t=target({versionId}),r=await assessSystemMaintenance([t],offline);
  assert.equal(check(t).execution,'completed');assert.equal(r.eolResults.length,count);
 }
 saveJsonCache(EOL_CACHE_PATH,{meta:{fetchedAt:1},entries:{}});
 const t=target(),r=await assessSystemMaintenance([t],offline);
 assert.equal(r.eolResults.length,0);assert.equal(r.warnings.length,1);assert.match(r.warnings[0].message,/offline cache/);
 assert.equal(check(t).result,'indeterminate');assert.equal(buildFindings(payload(t,r)).summary.scanReliable,true);
});

test('feed names display server builds absent from the offline table without changing identity',async()=>{
 const t=target({versionId:'10.0.25398.1',name:'Windows Server 2016'}),before=structuredClone(t.distribution);
 assert.equal(require('../lib/system-inventory/windows/identity').SERVER_BUILDS[25398],undefined);
 const r=await assessSystemMaintenance([t],options);
 assert.equal(r.eolResults[0].product,'Windows Server 23H2 AC');assert.deepEqual(t.distribution,before);
});

test('container SAC build follows its own cycle, and client ESU never clears EOL',async()=>{
 const container=target({versionId:'10.0.19042.1234'});container.kind='oci';
 const sac=await assessSystemMaintenance([container],options);
 assert.equal(sac.eolResults.length,1);assert.equal(sac.eolResults[0].cycle,'20h2-sac');
 assert.equal(sac.eolResults[0].eol,'2022-08-09');assert.equal(sac.warnings.length,1);
 const t=target({installationType:'Client',versionId:'10.0.19045.1234',release:'22H2',editionId:'Professional'});
 const r=await assessSystemMaintenance([t],options);
 assert.equal(r.eolResults.length,1);assert.equal(r.eolResults[0].cycle,'10-22h2');
 assert.equal(r.eolResults[0].extendedSupport,'2028-10-10');assert.equal(r.warnings.length,1);
 assert.match(r.warnings[0].message,/subscription is not established/);
});

test('Linux distribution matching and frozen-advisory wording are unchanged',async()=>{
 const debian=[{cycle:'10',releaseDate:'2019-07-06',eol:'2024-06-30',latest:'10.13',support:'2022-09-10'}];
 const t=target({id:'debian',versionId:'10.13',name:'Debian GNU/Linux'});
 const r=await assessSystemMaintenance([t],{...options,cycles:{debian}});
 assert.equal(r.eolResults.length,1);assert.equal(r.warnings.length,1);assert.equal(r.warnings[0].code,'distribution-eol');
 assert.match(r.warnings[0].message,/security tracker no longer records fixes/);
 const [hit]=r.eolResults;
 assert.deepEqual(await checkEolDeps([hit.dep],{cycles:{debian},now:options.now,productFor:()=>({product:'debian',label:'Debian GNU/Linux',via:'os-release',viaKey:'etc/os-release'})}),[hit]);
 assert.equal(check(t).windowsLifecycle,undefined);
});

test('Windows lifecycle appears in the existing Maintenance/EOL chapter in English and French',async()=>{
 for(const lang of ['en','fr']) {
  const t=target({versionId:'10.0.14393.9999'}),r=await assessSystemMaintenance([t],{...options,lang});
  for(const render of [generateHtmlReport,generateWordReport]) {
   const html=render(payload(t,r,lang)),doc=parseDocument(html),body=text(html);
   assert.match(body,/2016/);assert.match(body,/2027-01-12/);assert.match(body,/2030-01-08/);
   assert.match(body,lang==='fr'?/ne bénéficie plus du support de sécurité standard/:/out of standard security support/);
   assert.match(body,lang==='fr'?/souscription n’est pas établie/:/subscription is not established/);
   assert.ok(DomUtils.findOne(n=>n.attribs?.id==='chmaint',doc.children));
  }
  const unknown=await assessSystemMaintenance([target({installationType:'Nano Server'})],{...options,lang});
  assert.match(unknown.warnings[0].message,lang==='fr'?/calendrier propre/:/own schedule/);
 }
});

test('explicitly disabled EOL does not fetch or issue a Windows lifecycle verdict',async()=>{
 const t=target({versionId:'10.0.14393.9999'}),r=await assessSystemMaintenance([t],{offline:true,eol:false,allLibs:false});
 assert.deepEqual(r.eolResults,[]);assert.deepEqual(r.warnings,[]);assert.equal(check(t),undefined);
});

test('a clean update assessment on a Windows out of support says so in the same sentence',()=>{
 const {windowsUpdatesNotice}=require('../lib/artifacts/report');
 const updates={status:'up-to-date',consulted:{from:'2026-10-01',to:'2026-12-01',documents:[{status:'consulted'},{status:'consulted'}]},coverage:[{execution:'completed'}]};
 const eol={windowsLifecycle:{productSlug:'windows-server',cycle:'2016',label:'Windows Server 2016',eol:'2027-01-12',status:'eol'}};
 const clean=windowsUpdatesNotice('en',{windowsUpdates:updates,coverage:[{windowsLifecycle:{...eol.windowsLifecycle,status:'supported'}}]});
 assert.match(clean,/No missing security update in Microsoft's guides/);assert.doesNotMatch(clean,/out of standard security support|not established/);
 const ended=windowsUpdatesNotice('en',{windowsUpdates:updates,coverage:[eol]});
 assert.match(ended,/No missing security update.*Windows Server 2016 is out of standard security support since 2027-01-12.*does not show that the system is supported or secure/);
 assert.match(windowsUpdatesNotice('fr',{windowsUpdates:updates,coverage:[eol]}),/Aucune mise à jour de sécurité manquante.*Windows Server 2016/);
 const unknown=windowsUpdatesNotice('en',{windowsUpdates:updates,coverage:[{windowsLifecycle:{status:'indeterminate',reason:'Microsoft services Nano Server on its own schedule, which the lifecycle data read does not carry.'}}]});
 assert.match(unknown,/No missing security update.*End of support not established: Microsoft services Nano Server on its own schedule/);
});
