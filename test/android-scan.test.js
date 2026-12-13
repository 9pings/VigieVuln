'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),os=require('node:os');
const {inventoryTarget,assessInventories,writeSnapshot,readSnapshot}=require('../lib/artifacts/scan');
const {collectSystemTarget}=require('../lib/cli-collect'),{assessAndroidUpdates}=require('../lib/providers/android');
const {apk}=require('./fixtures/android/synthetic');
function setup(t){
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'android-scan-')),root=path.join(dir,'root'),cacheDir=path.join(dir,'cache');
 t.after(()=>{require('../lib/cache/db').closeCacheDbs();require('../lib/providers').configureResourceRoute({proxyUrl:null,hosted:false,fetcher:null,store:null,health:null});fs.rmSync(dir,{recursive:true,force:true});});
 const put=(name,body)=>{const file=path.join(root,name);fs.mkdirSync(path.dirname(file),{recursive:true});fs.writeFileSync(file,body);};
 put('system/build.prop','ro.build.version.release=14\nro.build.version.sdk=34\nro.build.version.codename=REL\nro.build.version.security_patch=2025-05-05\n');
 const options={cacheDir,offline:true,eol:false,enrich:[],publisherAdvisories:false,disableCveProject:true,disableGcve:true,fetcher:()=>assert.fail('offline network')};
 return {dir,root,cacheDir,put,options,target:{root,kind:'rootfs',metadata:{format:'directory',source:root}}};
}
test('system collection lists APK software including unknown versions and retains snapshot evidence',async t=>{
 const f=setup(t);f.put('system/app/Example/base.apk',apk({versionName:null}));f.put('data/app/Example/split.apk',apk({split:'config.en'}));
 const target=await collectSystemTarget(f.target,f.options);assert.equal(target.deps.length,3);assert.equal(target.packages.length,0);assert.equal(target.metadata.systemDirectories,undefined);
 const app=target.deps.find(d=>d.manager==='android-apk'&&d.version===null);assert.ok(app);assert.equal(app.installEvidence.versionCode,'1');assert.equal(app.imageRole,'direct');
 const snapshot=path.join(f.dir,'inventory.json');await writeSnapshot(snapshot,[target],{validate:true});const replay=readSnapshot(snapshot)[0];assert.deepEqual(replay.deps,target.deps);
 await assessAndroidUpdates(target.distribution,{cacheDir:f.cacheDir,fetcher:async()=>new Response(fs.readFileSync(path.join(__dirname,'fixtures/android/sdk34-june2025.json')))});
 for(const candidate of [target,replay]){
  const result=await assessInventories([candidate],f.options),artifact=result.artifacts[0];
  assert.equal(artifact.androidUpdates.missingUpdates.reduce((n,g)=>n+g.cves.length,0),14);assert.equal(result.cveMatches.length,0);assert.equal(artifact.components.length,3);
  assert.equal(artifact.components.filter(d=>d.manager==='android-apk').length,2);assert.equal(artifact.androidUpdates.inventoryEvidence,candidate.evidence);
  assert.equal(artifact.coverage.find(c=>c.collector==='android-applications').count,2);
  const findings=require('../lib/reports/json-export').buildFindings({...result,projectInfo:{artifacts:result.artifacts}});assert.equal(findings.summary.scanReliable,false);
  assert.ok(result.notices.some(w=>w.reason==='android-update-summary'));assert.equal(result.resolvedDeps.size,3);
 }
});
test('zero package inventory still assesses Android and missing cache remains blocking',async t=>{
 const f=setup(t),target=await inventoryTarget(f.target,f.options);
 const result=await assessInventories([target],f.options);assert.equal(result.artifacts[0].androidUpdates.status,'unavailable');assert.equal(result.cveMatches.length,0);
 assert.ok(result.warnings.some(w=>w.reason==='android-security-updates'&&require('../lib/scan/reliability').isBlocking(w)));
});
test('reassessment replaces Android advisory coverage copied into an inventory',async t=>{
 const f=setup(t),target=await inventoryTarget(f.target,f.options),first=await assessInventories([target],f.options);
 target.coverage.push(...first.artifacts[0].coverage.filter(c=>c.capability==='advisories'&&c.collector.startsWith('android-')));
 target.warnings.push(...first.warnings.filter(w=>w.reason?.startsWith('android-')));
 const second=await assessInventories([target],f.options);assert.equal(second.artifacts[0].coverage.filter(c=>c.collector==='android-security-updates').length,1);
});
