'use strict';
const {test}=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs'),os=require('node:os'),path=require('node:path'),crypto=require('node:crypto'),tar=require('tar-stream');
const {scanSourceImages}=require('../lib/images/source-scan');
const sha=b=>'sha256:'+crypto.createHash('sha256').update(b).digest('hex');
async function fixture(files={}){const pack=tar.pack(),chunks=[];pack.on('data',c=>chunks.push(c));const done=new Promise((ok,bad)=>{pack.on('end',ok);pack.on('error',bad)});for(const [name,content] of Object.entries({'etc/os-release':'ID=example\n',...files}))pack.entry({name},content);pack.finalize();await done;const layer=Buffer.concat(chunks),config=Buffer.from(JSON.stringify({os:'linux',architecture:'amd64',rootfs:{type:'layers',diff_ids:[sha(layer)]}})),desc=b=>({digest:sha(b),size:b.length}),manifest=Buffer.from(JSON.stringify({schemaVersion:2,mediaType:'application/vnd.oci.image.manifest.v1+json',config:desc(config),layers:[desc(layer)]}));const blobs=new Map([[sha(layer),layer],[sha(config),config],[sha(manifest),manifest],['latest',manifest]]);let calls=0;return {fetcher:async url=>{calls++;const key=decodeURIComponent(new URL(url).pathname.split('/').at(-1)),b=blobs.get(key);return b?new Response(b,{headers:{'content-type':'application/vnd.oci.image.manifest.v1+json'}}):new Response('',{status:404})},get calls(){return calls}};}
const refs=[{id:'a',path:'Dockerfile',line:1,declared:'example.org/team/img:latest',reference:'example.org/team/img:latest',role:'base'}, {id:'b',path:'compose.yml',reference:'example.org/team/img',role:'deployment'}];
test('image assessment reports its own progress and source counters, including failed images',async()=>{
 const events=[];
 await scanSourceImages([{reference:'example.org/one'},{reference:'example.org/two'}],{
  onImageProgress:event=>events.push(event),
  sourceImageAcquire:async reference=>[{id:reference,metadata:{acquisition:{reference}}}],
  sourceImageAssess:async(targets,options)=>{
   options.onArtifactProgress({stage:'Custom advisory source'});
   options.onEnrichmentProgress({source:'euvd-details',completed:1,total:7});
   if(targets[0].id.endsWith('one'))throw Error('fixture failure');
   return {artifacts:targets,cveMatches:[],resolvedDeps:new Map()};
  },
 });
 assert.deepEqual(events.filter(e=>e.phase==='assessed').map(e=>[e.completed,e.total]),[[1,2],[2,2]]);
 assert.ok(events.find(e=>e.phase==='assessing'&&e.stage==='Custom advisory source'&&e.reference==='example.org/two'));
 assert.ok(events.find(e=>e.stage==='euvd-details'&&e.processed===1&&e.items===7));
 assert.ok(events.findIndex(e=>e.phase==='assessing')>events.findIndex(e=>e.phase==='acquired'&&e.completed===2));
});
test('native OCI acquisition deduplicates definitions and reuses inventory offline without a network',async t=>{const dir=fs.mkdtempSync(path.join(os.tmpdir(),'vv-source-images-'));t.after(()=>{require('../lib/cache/db').closeCacheDbs();fs.rmSync(dir,{recursive:true,force:true})});const f=await fixture(),assess=async targets=>({artifacts:targets.map(t=>({id:t.id,metadata:t.metadata})),resolvedDeps:new Map(),cveMatches:[{cve:{id:'CVE-2099-1234'},dep:{artifactTargetId:targets[0].id}}],warnings:[],notices:[]});const opts={cacheDir:dir,registryFetcher:f.fetcher,sourceImageAssess:assess};const live=await scanSourceImages(refs,opts);assert.equal(live.artifacts.length,1);assert.equal(live.matches.length,1);assert.equal(live.artifacts[0].metadata.definitions.length,2);assert.ok(live.references.every(x=>x.imageScan.status==='scanned' && x.platform==='linux/amd64'));assert.ok(live.references.every(x=>x.boundArtifactIds[0]===live.artifacts[0].id));const cached=[...require('../lib/cache/repository').createCacheRepository(dir).entries('image-inventory')];assert.ok(cached.length);assert.ok(!JSON.stringify(cached).includes('compose.yml'));assert.ok(!JSON.stringify(cached).includes('Dockerfile'));const calls=f.calls;const offline=await scanSourceImages(refs,{...opts,offline:true,registryFetcher:()=>assert.fail('network')});assert.equal(f.calls,calls);assert.equal(offline.artifacts.length,1);assert.deepEqual(offline.references.map(x=>x.boundArtifactIds),live.references.map(x=>x.boundArtifactIds));});
test('offline cache misses and network failures are grouped and isolated',async()=>{const refs=[{id:'a',reference:'a.example/x',path:'a.yml'},{id:'b',reference:'b.example/x',path:'b.yml'},{id:'c',reference:'$IMAGE',unresolved:['IMAGE'],classification:'unresolved'}];const acquire=async()=>{throw Error('HTTP 403')};const offline=await scanSourceImages(refs,{offline:true,sourceImageAcquire:acquire});assert.equal(offline.warnings.length,2);const offlineFailure=offline.warnings.find(w=>w.type==='image-scan-failed');assert.equal(offlineFailure.references.length,2);assert.equal(offlineFailure.count,2);assert.equal(offline.references[2].imageScan.status,'not-scannable');const online=await scanSourceImages(refs,{sourceImageAcquire:acquire});assert.equal(online.warnings.length,2);assert.equal(online.warnings.find(w=>w.type==='image-scan-failed').references.length,2);assert.equal(online.references[0].imageScan.reasonCode,'image-acquisition-failed');});
test('disabled images skip all acquisition and assessment',async()=>{const result=await scanSourceImages(refs,{images:false,sourceImageAcquire:()=>assert.fail('network'),sourceImageAssess:()=>assert.fail('assessment')});assert.equal(result.artifacts.length,0);assert.equal(result.warnings.length,0);});
test('one image assessment failure preserves other image results',async()=>{const result=await scanSourceImages([{id:'a',reference:'a.example/x'},{id:'b',reference:'b.example/x'}],{sourceImageAcquire:async ref=>[{id:ref,metadata:{}}],sourceImageAssess:async targets=>{if(targets[0].id.startsWith('a.'))throw Error('bad assessment');return {artifacts:targets,resolvedDeps:new Map(),cveMatches:[]}}});assert.equal(result.artifacts.length,2);assert.equal(result.artifacts[0].coverage.at(-1).execution,'failed');assert.equal(result.references[0].imageScan.status,'assessment-failed');assert.equal(result.references[1].imageScan.status,'scanned');assert.equal(result.warnings.filter(w=>w.type==='image-scan-failed').length,1);assert.equal(result.warnings.filter(w=>w.type==='image-unpinned').length,1);});
test('real artifact assessment runs on acquired inventory with offline-only advisory sources',async t=>{const dir=fs.mkdtempSync(path.join(os.tmpdir(),'vv-source-images-real-'));t.after(()=>{require('../lib/cache/db').closeCacheDbs();fs.rmSync(dir,{recursive:true,force:true})});const f=await fixture(),ref=[refs[0]];await scanSourceImages(ref,{cacheDir:dir,registryFetcher:f.fetcher,sourceImageAssess:async targets=>({artifacts:targets,cveMatches:[],resolvedDeps:new Map()})});const result=await scanSourceImages(ref,{cacheDir:dir,offline:true,registryFetcher:()=>assert.fail('network'),fetcher:()=>assert.fail('network'),osv:false,distroAdvisories:false,enrich:[],gcve:false,cveproject:false});assert.equal(result.artifacts.length,1,JSON.stringify(result.warnings));assert.equal(result.references[0].imageScan.status,'scanned');assert.ok(Array.isArray(result.artifacts[0].coverage));});
test('canonical reference inventory transfers through cache archive to airgap with platform and proxy scope preserved',async t=>{const root=fs.mkdtempSync(path.join(os.tmpdir(),'vv-source-transfer-')),source=path.join(root,'scope-one'),other=path.join(root,'scope-two'),offline=path.join(root,'offline'),archive=path.join(root,'cache.tar.gz');t.after(()=>{require('../lib/cache/db').closeCacheDbs();fs.rmSync(root,{recursive:true,force:true})});const f=await fixture(),progress=[],assess=async targets=>({artifacts:targets,cveMatches:[],resolvedDeps:new Map()});const online=await scanSourceImages([{id:'x',path:'Dockerfile',reference:'nginx'}],{cacheDir:source,registryFetcher:f.fetcher,sourceImageAssess:assess,onImageProgress:x=>progress.push(x)});assert.equal(online.artifacts.length,1);assert.equal(online.artifacts[0].metadata.platform.architecture,'amd64');assert.equal(progress[0].phase,'acquiring');assert.equal(progress.at(-1).phase,'assessed');assert.equal(progress.at(-1).completed,1);assert.equal(progress.at(-1).total,1);const miss=await scanSourceImages([{id:'x',reference:'docker.io/library/nginx:latest'}],{cacheDir:other,offline:true,sourceImageAssess:assess,registryFetcher:()=>assert.fail('network')});assert.equal(miss.artifacts.length,0);assert.equal(miss.warnings.filter(w=>w.type==='image-scan-failed').length,1);assert.equal(miss.warnings.filter(w=>w.type==='image-unpinned').length,1);await require('../lib/cache/archive').exportCache(archive,{sourceDir:source});await require('../lib/cache/archive').importCache(archive,{targetDir:offline});const saved=await scanSourceImages([{id:'y',path:'compose.yml',reference:'docker.io/library/nginx:latest'}],{cacheDir:offline,offline:true,sourceImageAssess:assess,registryFetcher:()=>assert.fail('network')});assert.equal(saved.artifacts.length,1);assert.equal(saved.artifacts[0].metadata.definitions[0].path,'compose.yml');assert.equal(saved.artifacts[0].id,online.artifacts[0].id);});
test('declaration platform overrides bounded source default',async()=>{const seen=[];await scanSourceImages([{id:'x',reference:'example.org/img',platform:'linux/arm64'},{id:'y',reference:'example.org/other'}],{rootImagePlatform:'linux/amd64',sourceImageAcquire:async(_ref,opts)=>{seen.push(opts.platform);return [{id:opts.platform,metadata:{}}]},sourceImageAssess:async targets=>({artifacts:targets,cveMatches:[],resolvedDeps:new Map()})});assert.deepEqual(seen,['linux/arm64','linux/amd64']);});

test('source warning persists offline after successful digest resolution but pinned references produce none',async()=>{
 const digest='sha256:'+'a'.repeat(64),sourceImageAcquire=async()=>[{id:digest,metadata:{digest}}],sourceImageAssess=async targets=>({artifacts:targets,cveMatches:[],resolvedDeps:new Map()});
 for(const offline of [false,true]){
  const result=await scanSourceImages([{reference:'nginx:stable-alpine',path:'Dockerfile',line:3}],{offline,sourceImageAcquire,sourceImageAssess});
  assert.equal(result.references[0].scanStatus,'scanned');assert.equal(result.warnings.length,1);assert.equal(result.warnings[0].type,'image-unpinned');
 }
 const pinned=await scanSourceImages([{reference:`nginx:stable-alpine@${digest}`}],{sourceImageAcquire,sourceImageAssess});assert.equal(pinned.warnings.length,0);
});

test('online acquisition replaces legacy APK inventories even when their image digest has not changed',async t=>{
 const cacheDir=fs.mkdtempSync(path.join(os.tmpdir(),'vv-nginx-reinventory-'));t.after(()=>{require('../lib/cache/db').closeCacheDbs();fs.rmSync(cacheDir,{recursive:true,force:true});});
 const f=await fixture({'etc/os-release':'ID=alpine\nVERSION_ID=3.24.4\n','lib/apk/db/installed':'P:nginx\nV:1.30.6-r1\no:nginx\nm:NGINX Packaging <nginx-packaging@f5.com>\n\n'});
 const {acquireInventories,createSnapshot}=require('../lib/artifacts/scan'),opts={cacheDir,registry:true,registryFetcher:f.fetcher},input='example.org/team/img:latest';
 const targets=await acquireInventories(input,opts),repo=require('../lib/cache/repository').createCacheRepository(cacheDir),key=[...repo.entries('image-inventory')][0][0];
 for(const target of targets)for(const p of [...target.packages,...target.deps])delete p.packageMetadata;
 repo.put('image-inventory',key,createSnapshot(targets));
 const before=f.calls,legacy=await acquireInventories(input,{...opts,offline:true,registryFetcher:()=>assert.fail('offline network')});assert.equal(legacy[0].packages[0].packageMetadata,undefined);assert.equal(f.calls,before);
 const refreshed=await acquireInventories(input,opts);assert.ok(f.calls>before+1,'full image inventory must be collected again');assert.equal(refreshed[0].packages[0].packageMetadata.maintainer,'NGINX Packaging <nginx-packaging@f5.com>');
 const warm=f.calls;await acquireInventories(input,opts);assert.equal(f.calls,warm+1,'current inventory only checks the manifest digest');
});

test('a declaration without platform takes the Windows image when the tag has no Linux one',async()=>{
 const calls=[],windows={os:'windows',architecture:'amd64','os.version':'10.0.20348.6019'};
 const acquire=async(reference,options)=>{calls.push([reference,options.platform,!!options.newestOsVersion]);if(options.platform==='linux/amd64')throw Error('requested platform is absent from image index');return [{id:reference,metadata:{platform:windows,acquisition:{reference}},deps:[],packages:[],coverage:[],warnings:[]}];};
 const base={sourceImageAcquire:acquire,sourceImageAssess:async targets=>({artifacts:targets,cveMatches:[],resolvedDeps:new Map(),warnings:[]})};
 const refs=[{reference:'mcr.example/windows/nanoserver:ltsc2022'}];
 const result=await scanSourceImages(refs,base);
 assert.deepEqual(calls,[['mcr.example/windows/nanoserver:ltsc2022','linux/amd64',false],['mcr.example/windows/nanoserver:ltsc2022','windows/amd64',true]]);
 assert.equal(result.references[0].scanStatus,'scanned');assert.equal(result.references[0].platform,'windows(10.0.20348.6019)/amd64');
 const notice=result.warnings.find(w=>w.reason==='windows-platform-selected');
 assert.match(notice.message,/has no linux\/amd64 image: its windows\(10\.0\.20348\.6019\)\/amd64 image is scanned/);assert.equal(notice.affectsCompleteness,false);
 // A reference to a single Windows image (a digest) fails differently and is scanned as well; a single image that
 // is neither linux/amd64 nor Windows keeps its own error.
 const single=async(reference,options)=>{if(options.platform!=='windows/amd64')throw Error('requested platform differs from image configuration');return acquire(reference,options);};
 const pinned=await scanSourceImages([{reference:'mcr.example/windows/nanoserver@sha256:'+'a'.repeat(64)}],{...base,sourceImageAcquire:single});
 assert.equal(pinned.references[0].scanStatus,'scanned');assert.match(pinned.references[0].platform,/^windows/);
 const arm=await scanSourceImages([{reference:'example.test/arm-only:1'}],{...base,sourceImageAcquire:async()=>{throw Error('requested platform differs from image configuration');}});
 assert.equal(arm.references[0].scanStatus,'failed');assert.match(arm.references[0].scanReason,/differs from image configuration/);
 // A declared platform is never replaced, and nothing is fetched offline.
 for(const [extra,ref] of [[{},{platform:'linux/amd64'}],[{offline:true},{}]]){
  calls.length=0;const declared=[{reference:refs[0].reference,...ref}];
  const failed=await scanSourceImages(declared,{...base,...extra});
  assert.equal(calls.length,1);assert.equal(failed.references[0].scanStatus,'failed');
 }
});
