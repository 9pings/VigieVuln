'use strict';
const {test}=require('node:test'),assert=require('node:assert/strict');
const fs=require('node:fs'),path=require('node:path'),os=require('node:os');
const {openRegistry}=require('../lib/system-inventory/windows/registry');
const {collectWindowsSoftware}=require('../lib/system-inventory/windows/software');
const {collectWindowsIdentity}=require('../lib/system-inventory/windows/identity');
const {inventoryTarget,writeSnapshot,readSnapshot}=require('../lib/artifacts/scan');
const fixture=name=>path.join(__dirname,'fixtures/windows-registry',name);
function setup(t) {
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'vv-software-'));
 t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
 return {root,kind:'rootfs',metadata:{format:'directory',platform:{os:'windows'}},windowsRegistry:{layers:[
  {layer:0,fullHives:{SOFTWARE:fixture('base.hive')}},{layer:1,hives:{Software_Delta:fixture('software.hive')}}]}};
}
test('registry programs in both views are separate direct installations; hidden entries are counted',async t=>{
 const target=setup(t),result=await collectWindowsIdentity(target.root,target);
 assert.equal(result.distribution.versionId,'10.0.17763.100');
 assert.equal(result.software.length,5);
 const programs=result.software.filter(d=>d.installEvidence.kind==='program');
 assert.equal(programs.length,3);
 const compilers=programs.filter(d=>d.name==='Fixture Compiler');
 assert.equal(compilers.length,2);assert.notEqual(compilers[0].coordKey,compilers[1].coordKey);
 assert.deepEqual(compilers.map(d=>d.installEvidence.view),['native','32-bit']);
 assert.equal(programs.find(d=>d.name==='Versionless program').version,null);
 assert.equal(result.coverage.filter(c=>c.collector==='windows-software').reduce((n,c)=>n+c.hidden,0),3);
 for(const dep of result.software){assert.equal(dep.imageRole,'direct');assert.equal(dep.systemSection,'runtime');assert.deepEqual(dep.manifestPaths,[]);}
 assert.equal(result.software.find(d=>d.name==='.NET Framework').installEvidence.values.Release,528449);
 assert.equal(result.software.find(d=>d.name==='IIS').installEvidence.values.MajorVersion,10);
 assert.deepEqual(result.warnings,[]);
});
test('merged delta removes one view of a program and adds another program',async t=>{
 const target=setup(t);
 target.windowsRegistry.layers.push({layer:2,hives:{Software_Delta:fixture('software-delta.hive')}});
 const result=await collectWindowsIdentity(target.root,target);
 assert.equal(result.software.length,5);
 assert.equal(result.software.filter(d=>d.name==='Fixture Compiler').length,1);
 assert.equal(result.software.find(d=>d.name==='Fixture Compiler').installEvidence.view,'32-bit');
 assert.equal(result.software.find(d=>d.name==='Added program').version,'3.0');
});
test('source read failure preserves other software; missing OS identity preserves software',async t=>{
 const registry=await openRegistry([fixture('software.hive')]);t.after(()=>registry.close());
 const result=collectWindowsSoftware({...registry,key(name){if(name==='Microsoft\\InetStp')throw Error('fixture read failure');return registry.key(name);}});
 assert.equal(result.deps.length,4);assert.equal(result.warnings.length,1);assert.match(result.warnings[0],/InetStp.*fixture read failure/);
 assert.equal(result.coverage.find(c=>c.key==='Microsoft\\InetStp').status,'incomplete');
 const target=setup(t);target.windowsRegistry.layers=[{layer:0,fullHives:{SOFTWARE:fixture('software.hive')}}];
 const missing=await collectWindowsIdentity(target.root,target);
 assert.equal(missing.software.length,5);assert.equal(missing.distribution.versionId,null);assert.match(missing.warnings[0],/has no/);
});
test('acquisition and saved inventory replay keep registry installations direct and visible',async t=>{
 const target=setup(t),collected=await inventoryTarget(target,{});
 await require('../lib/artifacts/system-apps').inventoryApplications(target.root,collected,[]);
 assert.equal(collected.deps.length,5);
 const file=path.join(target.root,'inventory.json');await writeSnapshot(file,[collected],{validate:true});
 const [replay]=readSnapshot(file);
 for(const dep of replay.deps){assert.equal(dep.imageRole,'direct');assert.equal(dep.scope,'runtime');assert.equal(dep.systemSection,'runtime');assert.equal(dep.imageSource.category,'global');assert.equal(dep.systemApplicationIds,undefined);}
 const {reportedComponents}=require('../lib/artifacts/report-inventory');
 assert.equal(reportedComponents({...replay,components:replay.deps}).length,5);
});

test('Windows assessment has five evidence-based states; empty version answers do not prove source identity',()=>{
 const {windowsProductAssessment:assess,productCoverage}=require('../lib/artifacts/image-products');
 const dep={coordKey:'product',name:'node',version:'20.0.0',ecosystem:'image-product',binaryEvidence:{product:'node'}};
 const check={source:'nvd',execution:'completed',result:'no-match',unknown:0};
 assert.equal(assess(dep,[],[]).advisoryCheck,'not-assessed');
 assert.equal(assess(dep,[check],[]).advisoryCheck,'assessment-incomplete');
 assert.equal(assess(dep,[{...check,identityRecognition:'recognized'}],[]).advisoryCheck,'no-known-vulnerability');
 assert.equal(assess(dep,[{...check,identityRecognition:'unknown',identityLookup:'completed'}],[]).advisoryCheck,'unknown-to-sources');
 for(const c of [{...check,execution:'not-run',reason:'Missing cache'}, {...check,execution:'partial'}, {...check,unknown:1}, {...check,execution:'failed'}])assert.equal(assess(dep,[c],[]).advisoryCheck,'assessment-incomplete');
 assert.equal(assess(dep,[{...check,result:'not-consulted',execution:'not-applicable'}],[]).advisoryCheck,'not-assessed');
 const positive=assess(dep,[{...check,execution:'failed'}],[{dep,source:'nvd',cve:{id:'CVE-2026-1234'}}]);
 assert.equal(positive.advisoryCheck,'known-vulnerability');assert.deepEqual(positive.sources,['nvd']);assert.deepEqual(positive.advisories,['CVE-2026-1234']);
 const linux=productCoverage({id:'linux',distribution:{id:'debian'},deps:[dep]},[{...check,product:'node',version:dep.version}],new Set(),[]);
 assert.equal(linux.entries[0].advisoryCheck,'no-match');assert.equal(linux.entries[0].sources,undefined);
});
test('registry software assessment and registry evidence render in host HTML and Word',async t=>{
 const target=setup(t),inventory=await inventoryTarget(target,{});
 await require('../lib/artifacts/system-apps').inventoryApplications(target.root,inventory,[]);
 const cacheDir=path.join(target.root,'cache');
 t.after(()=>require('../lib/cache/db').closeCacheDbs());
 const result=await require('../lib/artifacts/scan').assessInventories([inventory],{cacheDir,offline:true,eol:false,enrich:[],publisherAdvisories:false,disableCveProject:true,disableGcve:true,distroAdvisories:false,nvd:false,fetcher:()=>assert.fail('network')});
 const artifact=result.artifacts[0],entries=artifact.productInventory.entries;
 assert.equal(entries.length,5);
 const programs=entries.filter(e=>e.registryEvidence.kind==='program');
 assert.ok(programs.every(e=>e.advisoryCheck==='not-assessed' && e.reason==='no source identifies this program by its registry name' && !e.sources.length));
 assert.ok(entries.filter(e=>e.registryEvidence.kind==='windows-component').every(e=>e.assessmentVia==='windows-security-updates' && e.advisoryCheck==='not-assessed'));
 const {generateHtmlReport,generateWordReport}=require('../lib/reports/cve-report');
 const payload={...result,devCveMatches:[],embeddedMatches:[],retireMatches:[],eolResults:[],obsoleteResults:[],outdatedResults:[],projectInfo:{name:'Windows',src:target.root,artifacts:[{...artifact,metadata:{...artifact.metadata,systemSource:'host'}}]}};
 // A collected target is a host when its system source is recorded.
 payload.projectInfo.artifacts[0].metadata.systemSource='host';
 for(const html of [generateHtmlReport(payload),generateWordReport(payload)]) {
  assert.match(html,/Fixture Compiler/);assert.match(html,/no source identifies this program by its registry name/);
  assert.match(html,/Windows security-update assessment/);assert.match(html,/msrc-security-updates/);
  assert.doesNotMatch(html,/Covered by the system’s Windows security-update assessment/);
  assert.match(html,/WOW6432Node/);assert.doesNotMatch(html,/No known vulnerability in the consulted sources/);
 }
});

test('registry components with no update revision do not claim a completed Windows assessment',async t=>{
 const target=setup(t);
 target.windowsRegistry.layers[0].fullHives.SOFTWARE=fixture('delta3.hive');
 const inventory=await inventoryTarget(target,{});
 assert.equal(inventory.distribution.versionId,'6.3.9600');
 t.after(()=>require('../lib/cache/db').closeCacheDbs());
 const result=await require('../lib/artifacts/scan').assessInventories([inventory],{cacheDir:path.join(target.root,'cache'),offline:true,eol:false,enrich:[],publisherAdvisories:false,disableCveProject:true,disableGcve:true,nvd:false,fetcher:()=>assert.fail('network')});
 const artifact=result.artifacts[0];assert.equal(artifact.windowsUpdates.status,'not-assessed');
 const entries=artifact.productInventory.entries.filter(e=>e.registryEvidence?.kind==='windows-component');
 assert.equal(entries.length,1);
 // .NET Framework has its own updates: the comparison of the system's build never covers it.
 const framework=artifact.productInventory.entries.find(e=>e.registryEvidence?.kind==='separately-updated-component');
 assert.equal(framework.advisoryCheck,'not-assessed');assert.match(framework.reason,/separate from the Windows cumulative updates/);
 assert.doesNotMatch(require('../lib/artifacts/report').productAssessmentLabel(framework,'en'),/Covered by/);
 for(const entry of entries) {
  assert.equal(entry.advisoryCheck,'not-assessed');
  assert.match(entry.reason,/update revision/);
  assert.doesNotMatch(require('../lib/artifacts/report').productAssessmentLabel(entry,'en'),/Covered by/);
 }
});

test('Windows components inherit only a completed system update assessment',()=>{
 const {productCoverage}=require('../lib/artifacts/image-products');
 const {productAssessmentLabel}=require('../lib/artifacts/report');
 const dep={coordKey:'iis',name:'IIS',version:'Version 10.0',ecosystem:'image-product',installEvidence:{source:'windows-registry',kind:'windows-component'}};
 const check={source:'msrc-security-updates',execution:'completed',result:'consulted'};
 const cases=[
  [undefined,'not-assessed'],
  [{status:'not-assessed',reason:'Update revision missing',coverage:[{...check,execution:'not-run',result:'indeterminate'}]},'not-assessed'],
  [{status:'unavailable',reason:'Missing cache',coverage:[{...check,execution:'not-run',result:'indeterminate'}]},'assessment-incomplete'],
  [{status:'unknown-product',coverage:[{...check,result:'indeterminate'}]},'assessment-incomplete'],
  [{status:'missing-updates',coverage:[{...check,execution:'partial'}]},'assessment-incomplete'],
  [{status:'up-to-date',coverage:[]},'assessment-incomplete'],
  [{status:'up-to-date',coverage:[check]},undefined],
  [{status:'missing-updates',coverage:[check]},undefined]
 ];
 for(const [windowsUpdates,expected] of cases) {
  const [entry]=productCoverage({id:'windows',distribution:{id:'windows'},deps:[dep],windowsUpdates},[],new Set(),[]).entries;
  assert.equal(entry.advisoryCheck,expected,JSON.stringify(windowsUpdates));
  for(const locale of ['en','fr']) {
   const label=productAssessmentLabel(entry,locale);
   assert.match(label,/msrc-security-updates/);
   assert.equal(/Covered by|Couvert par/.test(label),expected===undefined);
  }
  if(windowsUpdates?.reason)assert.match(productAssessmentLabel(entry,'en'),new RegExp(windowsUpdates.reason));
 }
});

test('Windows software documentation identifies the unavailable identity-based outcomes',()=>{
 for(const file of ['CHANGELOG.md','docs/IMAGES.md']) {
  const text=fs.readFileSync(path.join(__dirname,'..',file),'utf8');
  assert.match(text,/These two outcomes await an identity-establishing source/);
 }
});

test('a cached empty NVD version consultation stays incomplete on Windows replay',async t=>{
 const target=setup(t),cacheDir=path.join(target.root,'cache');
 t.after(()=>require('../lib/cache/db').closeCacheDbs());
 const repo=require('../lib/cache/repository').createCacheRepository(cacheDir);
 repo.put('image-product-nvd/3',JSON.stringify(['php:php','8.3.1']),{records:[],unknown:[]},{fetchedAt:Date.now()});
 const dep={coordKey:'php',artifactTargetId:'windows',name:'php.exe',ecosystem:'binary',version:'8.3.1',binaryEvidence:{product:'php'},artifactPath:'PHP/php.exe'};
 const inventory={id:'windows',distribution:{id:'windows'},packages:[],deps:[dep]};
 const assessment=await require('../lib/artifacts/product-advisories').assessProductAdvisories(inventory,{cacheDir,offline:true,fetcher:()=>assert.fail('offline network')});
 assert.equal(assessment.coverage[0].execution,'completed');assert.equal(assessment.coverage[0].identityRecognition,'unresolved');
 const report=require('../lib/artifacts/image-products').productCoverage(inventory,assessment.coverage,new Set(),[]);
 assert.equal(report.entries[0].advisoryCheck,'assessment-incomplete');
 // The CVE records are the product's second source; without a local CVE list they were not read.
 assert.deepEqual(report.entries[0].sources,['nvd','cveproject']);
 assert.equal(report.entries[0].sourceChecks[0].identityLookup,'not-run');
 assert.equal(report.entries[0].sourceChecks[1].execution,'not-run');
 const label=require('../lib/artifacts/report').productAssessmentLabel(report.entries[0],'en');
 assert.match(label,/Assessment incomplete.*No local CVE list.*Sources: nvd, cveproject/);
});
