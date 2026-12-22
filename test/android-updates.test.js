'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),os=require('node:os');
const providers=require('../lib/providers'),provider=require('../lib/providers/android');
const {assessAndroidUpdates}=provider,{projectFeed,readFeed,NAMESPACE,SOURCE}=require('../lib/providers/android/data');
const {createCacheRepository}=require('../lib/cache/repository'),{closeCacheDbs}=require('../lib/cache/db');
const {exportCache,importCache}=require('../lib/cache/archive'),{validateResource}=require('../lib/cache/resource/validate');
const fixture=()=>JSON.parse(fs.readFileSync(path.join(__dirname,'fixtures/android/sdk34-june2025.json'),'utf8'));
const identity=(spl='2025-05-05')=>({id:'android',versionId:'14',android:{schema:'android-identity/1',sdk:34,codename:'REL',securityPatch:spl,vendorSecurityPatch:null,origin:'filesystem-properties',
 evidence:Object.entries({release:'14',sdk:'34',codename:'REL',security_patch:spl}).map(([key,value])=>({key:'ro.build.version.'+key,value,partition:'system',path:'system/build.prop'})),conflicts:[],issues:[]}});
function reset(){providers.configureResourceRoute({proxyUrl:null,hosted:false,store:null,hostedStore:null,token:null,fetcher:null,health:null});}
function cache(t){const dir=fs.mkdtempSync(path.join(os.tmpdir(),'android-feed-'));t.after(()=>{reset();closeCacheDbs();fs.rmSync(dir,{recursive:true,force:true});});return dir;}
const count=r=>({missing:r.missingUpdates.reduce((n,g)=>n+g.cves.length,0),covered:r.covered.length,unknown:r.indeterminate.length,confirmed:r.matches.length});
// An offline replay states that the feed was read from saved data; everything else is the same assessment.
const replayed=r=>({...r,savedData:false,warnings:r.warnings.map(w=>w.reason==='android-feed-horizon'?{...w,savedData:false,message:w.message.replace(', read from saved data','')}:w)});
test('three saved OSV records reconcile the sampled feed groups without positional pairing',()=>{
 const records=JSON.parse(fs.readFileSync(path.join(__dirname,'fixtures/android/osv-june2025.json'),'utf8')),feed=fixture();
 for(const record of records){
  const cve=record.aliases.find(id=>id.startsWith('CVE-')),row=record.affected.find(a=>a.versions.includes('14'))||record.affected[0],spl=row.ecosystem_specific.spl;
  const group=feed.vulnerabilities[spl].find(g=>g.cve_identifiers.includes(cve));assert.ok(group);assert.ok(group.asb_identifiers.includes(record.id));
  const branch=row.versions[0];assert.deepEqual(row.ranges[0].events,[{introduced:branch+':0'},{fixed:branch+':'+spl}]);
  if(branch==='SoCVersion')assert.ok(group.components.includes('vendor'));
  else assert.ok(group.components.includes('system'));
 }
 assert.ok(!records[0].affected.some(a=>a.versions.includes('16')));
});
test('real June SDK34 groups: before/equal/after; update coverage is never exploitability',async t=>{
 const cacheDir=cache(t),fetcher=async()=>Response.json(fixture());
 const before=await assessAndroidUpdates(identity(),{cacheDir,fetcher});assert.deepEqual(count(before),{missing:14,covered:0,unknown:12,confirmed:0});assert.equal(before.status,'missing-updates');
 const framework=before.missingUpdates.find(g=>g.cves.includes('CVE-2025-26450'));assert.equal(framework.fixingLevel,'2025-06-01');assert.equal(framework.asbIdentifiers.length,12);
 assert.equal(before.missingUpdates.find(g=>g.cves.includes('CVE-2025-26456')).applicability,'independent-fix-unconfirmed');
 assert.ok(before.indeterminate.some(g=>g.cve==='CVE-2025-21424'));assert.ok(!before.missingUpdates.some(g=>g.cves.includes('CVE-2025-21424')));
 for(const spl of ['2025-06-01','2025-06-05','2026-11-05']){
  const result=await assessAndroidUpdates(identity(spl),{cacheDir,offline:true});assert.deepEqual(count(result),{missing:0,covered:14,unknown:12,confirmed:0});assert.equal(result.status,'partial');assert.equal(result.horizon.completeness,'unknown');assert.equal(result.horizon.last,'2025-06-05');
 }
});
test('uncertain identity, unsupported SDKs and preview branches cannot consult or become clean',async t=>{
 const cacheDir=cache(t);
 for(const d of [identity(null),identity('2025-02-31'),identity('2099-01-01'),{...identity(),versionId:'16'},
  ...[{sdk:35},{sdk:'34'},{codename:null},{codename:'VanillaIceCream'},{conflicts:[{field:'securityPatch'}]},{issues:['unreadable properties']},{evidence:[]}].map(change=>({...identity(),android:{...identity().android,...change}}))]){
  const r=await assessAndroidUpdates(d,{cacheDir,fetcher:()=>assert.fail('uncertain identity network')});assert.equal(r.status,'indeterminate');assert.equal(r.missingUpdates.length,0);assert.equal(r.covered.length,0);
 }
});
test('calendar dates, unfamiliar semantics, duplicate fixes, kernel and unknown components stay explicit',async t=>{
 const cacheDir=cache(t),base={cve_identifiers:['CVE-2025-10000'],asb_identifiers:['ASB-A-10000'],severity:'high',components:['system']};
 const raw={vulnerabilities:{'2025-06-03':[base,{...base,cve_identifiers:['CVE-2025-10001'],components:['kernel','system']},{...base,cve_identifiers:['CVE-2025-10002'],components:['unknown']},
  {...base,withdrawn:'2025-05-01'},{...base,introduced:'14:2025-04-01'},{...base,last_affected:'14:2025-05-31'},null],
  '2025-07-01':[base], '2025-02-31':[base], '2099-01-01':[{...base,cve_identifiers:['CVE-2025-10003']}],
  '2025-06-04':[{...base,cve_identifiers:['CVE-2025-10004']},{...base,cve_identifiers:['CVE-2025-10004']}]
 }};
 const r=await assessAndroidUpdates(identity(),{cacheDir,fetcher:async()=>Response.json(raw)});
 assert.equal(r.coverage[0].rejected,5);assert.equal(r.status,'partial');assert.equal(r.indeterminate.length,4);assert.equal(r.missingUpdates[0].fixingLevel,'2025-06-04');assert.deepEqual(r.missingUpdates[0].cves,['CVE-2025-10004']);
 assert.deepEqual(projectFeed(projectFeed(raw)),projectFeed(raw));
 assert.throws(()=>projectFeed({vulnerabilities:{}}));assert.throws(()=>projectFeed({error:'not a feed'}));
});
test('direct route stores a reduced projection and export/import replays without network',async t=>{
 const dir=cache(t),cacheDir=path.join(dir,'source'),calls=[];reset();
 const online=await assessAndroidUpdates(identity(),{cacheDir,fetcher:async(url,init)=>{calls.push(url);assert.equal(init.redirect,'error');return Response.json(fixture(),{headers:{etag:'"study"'}});}});
 assert.deepEqual(calls,['https://android-api.osv.dev/v1/android_sdk_34.json']);
 const saved=createCacheRepository(cacheDir).get(NAMESPACE,'sdk:34').value;assert.equal(saved.data.kernel_lts_versions,undefined);assert.equal(saved.validators.etag,'"study"');assert.match(saved.sha256,/^[a-f0-9]{64}$/);
 const bundle=path.join(dir,'cache.tar.gz'),target=path.join(dir,'imported');await exportCache(bundle,{sourceDir:cacheDir});await importCache(bundle,{targetDir:target});
 const replay=await assessAndroidUpdates(identity(),{cacheDir:target,offline:true,fetcher:()=>assert.fail('offline network')});
 assert.equal(replay.savedData,true);assert.match(replay.warnings.find(w=>w.reason==='android-feed-horizon').message,/read from saved data/);
 assert.deepEqual(replayed(replay),online);
});
test('relay route validates requests, preserves source hash and isolates origins',async t=>{
 const cacheDir=cache(t),requests=[];
 providers.configureResourceRoute({proxyUrl:'https://relay.example',hosted:true,fetcher:async(url,init)=>{
  assert.equal(url,'https://relay.example/v1/resource');const body=JSON.parse(init.body);requests.push(body);assert.deepEqual(validateResource(body),body);
  const hook=provider.snapshotProjection(body.type,body.params),raw=Buffer.from(JSON.stringify(fixture()));hook.validate(raw);
  return new Response(hook.project(raw),{headers:{'x-fad-proxy':'projection','x-fad-proxy-fetched-at':new Date().toISOString(),'x-vigievuln-source-sha256':'a'.repeat(64)}});
 }});
 const result=await assessAndroidUpdates(identity(),{cacheDir});assert.equal(result.status,'missing-updates');assert.equal(requests.length,1);assert.equal(result.consulted[0].sourceSha256,'a'.repeat(64));
 providers.configureResourceRoute({proxyUrl:'https://other.example',fetcher:async()=>new Response('',{status:404})});
 const missing=await assessAndroidUpdates(identity(),{cacheDir});assert.equal(missing.status,'unavailable');assert.equal(missing.missingUpdates.length,0);
 reset();const offline=await assessAndroidUpdates(identity(),{cacheDir,offline:true});assert.deepEqual(replayed(offline),result);
});
test('source failure, stale relay and malformed feeds are failures online; offline, saved data is used with its date and a miss is a limit',async t=>{
 const dir=cache(t);
 // Offline, no saved feed is a limit of the replay (savedData), stated with the other saved-data notes.
 const offlineMiss=r=>({...r,coverage:r.coverage.map(c=>c.collector===SOURCE?{...c,kind:'limit',savedData:{source:SOURCE,state:'missing',fetchedAt:null}}:c),
  warnings:r.warnings.map(w=>w.reason===SOURCE?{...w,kind:'limit',savedData:{source:SOURCE,state:'missing',fetchedAt:null}}:w)});
 for(const [name,fetcher] of [['failure',async()=>new Response('',{status:503})],['malformed',async()=>Response.json({error:'missing'})]]){
  const cacheDir=path.join(dir,name),r=await assessAndroidUpdates(identity(),{cacheDir,fetcher});assert.equal(r.status,'unavailable');assert.deepEqual(await assessAndroidUpdates(identity(),{cacheDir,offline:true}),offlineMiss(r));
  assert.ok(r.warnings.some(w=>w.kind==='failure'));
 }
 const missing=await assessAndroidUpdates(identity(),{cacheDir:path.join(dir,'empty'),offline:true,fetcher:()=>assert.fail('offline network')});assert.equal(missing.status,'unavailable');
 assert.ok(missing.warnings.some(w=>w.reason===SOURCE&&w.kind==='limit'&&w.savedData.state==='missing'));
 providers.configureResourceRoute({proxyUrl:'https://relay.example',hosted:true,fetcher:async()=>Response.json(fixture(),{headers:{'x-fad-proxy':'stale'}})});
 const r=await assessAndroidUpdates(identity('2025-06-05'),{cacheDir:path.join(dir,'stale')});assert.equal(r.status,'partial');assert.equal(r.coverage[0].execution,'partial');assert.equal(r.coverage[0].kind,'failure');
 // A relay copy without a trustworthy date is not current data; offline, a limit of the replay.
 reset();const relayed=await assessAndroidUpdates(identity('2025-06-05'),{cacheDir:path.join(dir,'stale'),offline:true});
 assert.equal(relayed.coverage[0].execution,'partial');assert.equal(relayed.coverage[0].kind,'limit');assert.deepEqual(relayed.coverage[0].savedData,{source:SOURCE,state:'stale',fetchedAt:null});assert.deepEqual(count(relayed),count(r));
 const repo=createCacheRepository(path.join(dir,'stale')),saved=repo.get(NAMESPACE,'sdk:34').value;saved.stale=false;saved.staleReason=null;saved.fetchedAt=Date.now()-5*3600000;repo.put(NAMESPACE,'sdk:34',saved);
 // Saved data older than its validity, read offline: the feed date is stated, nothing about its age.
 const expired=await assessAndroidUpdates(identity(),{cacheDir:path.join(dir,'stale'),offline:true});
 assert.equal(expired.coverage[0].execution,'completed');assert.equal(expired.coverage[0].notes,undefined);assert.equal(expired.coverage[0].fetchedAt,saved.fetchedAt);
 assert.ok(expired.warnings.every(w=>w.kind==='limit'));
 assert.match(expired.warnings.find(w=>w.reason==='android-feed-horizon').message,new RegExp(`feed of ${new Date(saved.fetchedAt).toISOString().replace(/[.]/g,'\\.')}, read from saved data`));
 // The same data online, where a refresh is possible: a failed refresh leaves no current data.
 const outage=await assessAndroidUpdates(identity(),{cacheDir:path.join(dir,'stale'),fetcher:async()=>new Response('',{status:503})});
 assert.equal(outage.coverage[0].execution,'partial');assert.ok(outage.warnings.some(w=>w.kind==='failure'&&w.reason==='android-security-updates'));
});
test('refresh failure retains historical observations with partial coverage through offline replay',async t=>{
 const cacheDir=cache(t);
 await assessAndroidUpdates(identity(),{cacheDir,fetcher:async()=>Response.json(fixture())});
 const failed=await assessAndroidUpdates(identity(),{cacheDir,refresh:true,fetcher:async()=>{throw Error('synthetic outage');}});
 assert.equal(failed.status,'partial');assert.equal(count(failed).missing,14);assert.ok(failed.warnings.some(w=>w.message.includes('synthetic outage')));
 // Read offline later, the saved feed states its date and the earlier refresh failure as information.
 const offline=await assessAndroidUpdates(identity(),{cacheDir,offline:true,fetcher:()=>assert.fail('offline network')});
 assert.equal(offline.coverage[0].execution,'completed');assert.ok(offline.coverage[0].notes.includes('synthetic outage'));
 assert.deepEqual(count(offline),count(failed));assert.ok(offline.warnings.every(w=>w.kind==='limit'));
});
test('saved normalized fields cannot contradict the underlying property evidence',async t=>{
 const d=identity(),cacheDir=cache(t);d.android.securityPatch='2026-11-05';
 const result=await assessAndroidUpdates(d,{cacheDir,fetcher:()=>assert.fail('conflicting evidence network')});assert.equal(result.status,'indeterminate');assert.equal(result.covered.length,0);
});
test('partition-scoped SPL contradictions block verdicts even without saved conflict metadata',async t=>{
 const cacheDir=cache(t);
 for(const partition of ['system','product','system_ext','odm','system_dlkm','vendor_dlkm','odm_dlkm'])for(const suffix of ['security_patch','version.security_patch']){
  const key=`ro.${partition}.build.${suffix}`;
  for(const [declared,local] of [['2025-06-01','2025-05-05'],['2025-05-05','2025-06-01']]){
   const d=identity(declared);d.android.evidence.push({key,value:local,partition,path:`${partition}/build.prop`});
   const r=await assessAndroidUpdates(d,{cacheDir,fetcher:async()=>Response.json(fixture())});
   assert.equal(r.status,'indeterminate',`${key}: ${declared} / ${local}`);
   assert.deepEqual(count(r),{missing:0,covered:0,unknown:0,confirmed:0});assert.equal(r.consulted.length,0);
   assert.ok(r.coverage.some(c=>/conflicting Android identity/.test(c.reason)));
  }
  const coherent=identity('2025-06-01');coherent.android.evidence.push({key,value:'2025-06-01',partition,path:`${partition}/build.prop`});
  const r=await assessAndroidUpdates(coherent,{cacheDir,fetcher:async()=>Response.json(fixture())});
  assert.deepEqual(count(r),{missing:0,covered:14,unknown:12,confirmed:0});
 }
});
test('bounded feed reads and strict public relay descriptor',async()=>{
 let cancelled=false;const response=new Response(new ReadableStream({pull(c){c.enqueue(new Uint8Array(32));},cancel(){cancelled=true;}}));
 await assert.rejects(readFeed(response,16),/byte limit/);assert.equal(cancelled,true);
 await assert.rejects(readFeed(new Response('{}',{headers:{'content-length':'100'}}),16),/byte limit/);
 for(const body of [{sdk:'34'},{sdk:27},{sdk:38},{sdk:34,url:'https://evil.example'},{sdk:34,extra:true},{}]){
  assert.throws(()=>provider.build('sdk-feed',body));assert.throws(()=>validateResource({provider:'android',type:'sdk-feed',params:body}));
 }
 assert.equal(validateResource({provider:'android',type:'sdk-feed',params:{sdk:34},revalidate:true}).params.sdk,34);
});

test('every SDK level with a published feed is assessed against its own feed, only for its own release',async t=>{
 const {RELEASES}=require('../lib/providers/android');
 for(const [sdk,release] of [[28,'9'],[32,'12'],[35,'15'],[36,'16'],[37,'17']]){
  const cacheDir=cache(t),calls=[],d=identity();
  const evidence=d.android.evidence.map(e=>e.key.endsWith('.sdk')?{...e,value:String(sdk)}:e.key.endsWith('.release')?{...e,value:release}:e);
  const r=await assessAndroidUpdates({...d,versionId:release,android:{...d.android,sdk,evidence}},{cacheDir,fetcher:async url=>{calls.push(url);return Response.json(fixture());}});
  assert.equal(RELEASES[sdk],release);assert.deepEqual(calls,[`https://android-api.osv.dev/v1/android_sdk_${sdk}.json`]);assert.notEqual(r.status,'indeterminate',`SDK ${sdk}`);
 }
});
test('bulletin links follow where Google files each year: per-year folder since 2026',()=>{
 const {bulletinUrl}=require('../lib/providers/android/updates');
 assert.equal(bulletinUrl('2025-12-05'),'https://source.android.com/docs/security/bulletin/2025-12-01');
 assert.equal(bulletinUrl('2026-06-01'),'https://source.android.com/docs/security/bulletin/2026/2026-06-01');
});
