'use strict';
const {test}=require('node:test'),assert=require('node:assert/strict');
const fs=require('node:fs'),os=require('node:os'),path=require('node:path');
const {assessInventories,systemDep}=require('../lib/artifacts/scan');
const {prepareNativeSources}=require('../lib/advisories/native-source-prepare');
function fixture(t){
 const cacheDir=fs.mkdtempSync(path.join(os.tmpdir(),'vv-diagnostics-'));
 const store=require('../lib/advisories/store').openAdvisoryStore({cacheDir});
 t.after(()=>{store.close();require('../lib/cache/db').closeCacheDbs();fs.rmSync(cacheDir,{recursive:true,force:true})});
 return {cacheDir,store};
}
const deps=()=>new Map([['demo',{ecosystem:'npm',name:'demo',version:'1.0.0',coordKey:'demo'}]]);
test('consulted native records do not require a globally complete catalogue or an offline refresh',async t=>{
 const {store}=fixture(t),at=Date.now()-86400000;
 store.commit({records:[require('../lib/advisories/native').cveEnvelope({cveMetadata:{cveId:'CVE-2025-12345',state:'PUBLISHED'},containers:{cna:{affected:[]}}},{fetchedAt:at})],coverages:[{source:'cveproject',ecosystem:'*',fetchedAt:at,complete:false}]});
 const result=await prepareNativeSources(deps(),{store,offline:true,nativeSources:['cveproject']});
 assert.deepEqual(result.warnings,[]);assert.equal(result.coverage[0].execution,'completed');
 assert.equal(result.coverage[0].complete,false);assert.equal(result.coverage[0].issue,null);assert.equal(result.coverage[0].freshness,'expired');
 const failed=await prepareNativeSources(deps(),{store,nativeSources:['cveproject'],nativeSourceAdapters:{cveproject:async()=>{throw Error('fixture refresh failed')}}});
 assert.equal(failed.coverage[0].execution,'partial');assert.equal(failed.coverage[0].issue,'refresh-failed');assert.match(failed.warnings[0].message,/refresh failed/);assert.equal(failed.warnings[0].source,'cveproject');
});
test('native absence observations count as consultations; an unprepared source remains a real gap',async t=>{
 const {store}=fixture(t),opts={store,offline:true,nativeSources:['cveproject']};
 assert.equal((await prepareNativeSources(deps(),opts)).coverage[0].issue,'missing-source');
 store.commit({queries:[{source:'cveproject',ecosystem:'npm',name:'demo',version:'*',ids:[],complete:true,fetchedAt:Date.now()-86400000}]});
 const result=await prepareNativeSources(deps(),opts);
 assert.equal(result.coverage[0].execution,'completed');assert.equal(result.coverage[0].scope,'consulted-packages');assert.equal(result.coverage[0].issue,null);
});
test('undecidable native comparison remains indeterminate without a source retrieval gap',async t=>{
 const {store,cacheDir}=fixture(t),raw={cveMetadata:{cveId:'CVE-2024-33333',state:'PUBLISHED'},containers:{cna:{affected:[{packageURL:'pkg:npm/demo',versions:[{version:'1.0.0',status:'affected'}]}]},adp:[{affected:[{packageURL:'pkg:npm/demo',versions:[{version:'1.0.0',status:'unaffected'}]}]}]}};
 store.commit({records:[require('../lib/advisories/native').cveEnvelope(raw,{fetchedAt:Date.now()})]});
 const dep={ecosystem:'npm',name:'demo',version:'1.0.0',coordKey:'demo',artifactTargetId:'image'},target={id:'image',kind:'rootfs',metadata:{},distribution:null,packages:[],deps:[dep],warnings:[],coverage:[]};
 const result=await assessInventories([target],{cacheDir,offline:true,osv:false,disableGcve:true,enrich:[]});
 assert.equal(result.artifacts[0].coverage.find(c=>c.collector==='native-comparisons').result,'indeterminate');
 assert.equal(result.artifacts[0].coverage.find(c=>c.collector==='native-comparisons').affectsCompleteness,false);
 assert.equal(result.artifacts[0].coverage.find(c=>c.collector==='native-comparisons').affectsAssessment,true);
 assert.ok(result.notices.some(w=>/undecidable/.test(w.message)));assert.ok(!result.warnings.some(w=>/undecidable|native-comparisons/.test(w.message)));
});
test('excluded OSV cannot satisfy mandatory discovery coverage: the package is not checkable, never checked',async t=>{
 const {cacheDir}=fixture(t),distribution={id:'debian',versionId:'12'},pkg={manager:'dpkg',name:'demo',version:'1-1',sourceName:'demo',sourceVersion:'1-1',architecture:'amd64'};
 const target={id:'image',kind:'rootfs',metadata:{},distribution,packages:[pkg],deps:[systemDep(pkg,'image',distribution)],warnings:[],coverage:[]};
 const result=await assessInventories([target],{cacheDir,offline:true,osv:false,disableCveProject:true,disableGcve:true,enrich:[]});
 // The unit says it (lib/freshness/verification.js), no discovery warning: OSV, the one source of a Debian package,
 // is excluded by the options, so the package is not checkable (excluded): never counted as checked, never a gap.
 assert.ok(!result.warnings.some(w=>/^package-advisory-/.test(w.code||'')));
 const [unit]=result.verificationUnits;
 assert.equal(result.verificationUnits.length,1);assert.equal(unit.id,'demo@1-1');assert.equal(unit.kind,'system');assert.deepEqual(unit.checks,{});assert.equal(unit.exempt,'excluded');
 const verification=require('../lib/freshness/verification').buildVerification({...require('../lib/freshness/from-scan').fromScan({units:result.verificationUnits,warnings:result.warnings,
  coverage:result.artifacts.flatMap(a=>a.coverage||[]),options:{osv:false},offline:true}),offline:true});
 assert.deepEqual(verification.coordinates,{total:0,verified:0,unverified:0,notCheckable:1});
 assert.deepEqual(verification.notCheckable.map(g=>[g.reason,g.count]),[['excluded',1]]);
 assert.equal(verification.units[0].state,'not-checkable');
 assert.equal(result.artifacts[0].coverage.find(c=>c.collector==='system-osv').execution,'not-applicable');
});
test('OS-owned archive notice leaves alerts only after its installed package was assessed',async t=>{
 const {cacheDir}=fixture(t),distribution={id:'debian',versionId:'12'},pkg={manager:'dpkg',name:'demo',version:'1-1',sourceName:'demo',sourceVersion:'1-1',architecture:'amd64',ownedPaths:['/usr/share/java/demo.jar']};
 const warning={type:'dependency-coverage',capability:'inventory',reason:'installed-metadata-error',manifestPath:'/usr/share/java/demo.jar',message:'installed metadata incomplete: archive has no complete Maven coordinate'};
 const target={id:'image',kind:'rootfs',metadata:{},distribution,packages:[pkg],deps:[systemDep(pkg,'image',distribution)],warnings:[warning],coverage:[{collector:'installed-applications',capability:'inventory',execution:'partial',result:'indeterminate'}]};
 const opts={cacheDir,offline:true,disableCveProject:true,disableGcve:true,enrich:[]};
 const unprepared=await assessInventories([target],opts);assert.ok(unprepared.warnings.some(w=>w.manifestPath===warning.manifestPath));
 await require('../lib/system-inventory').importSystemAdvisories([{id:'TEST-unrelated',affected:[{package:{ecosystem:'Debian:12',name:'unrelated'},ranges:[{type:'ECOSYSTEM',events:[{introduced:'0'},{fixed:'1-1'}]}]}]}],{cacheDir,distribution,complete:true});
 const assessed=await assessInventories([target],opts);
 // The CVE list is excluded by the options: the package has OSV alone, a stated limit.
 assert.ok(assessed.warnings.every(w=>w.code==='package-advisory-sources'&&w.kind==='limit'),JSON.stringify(assessed.warnings));assert.equal(assessed.notices[0].type,'os-owned-component');
 assert.equal(assessed.artifacts[0].coverage.find(c=>c.collector==='installed-applications').execution,'completed');
 const broken=await assessInventories([{...target,warnings:[{...warning,message:'invalid ZIP archive'}]}],opts);
 assert.ok(broken.warnings.some(w=>w.message==='invalid ZIP archive'));assert.equal(broken.notices.length,0);
});
