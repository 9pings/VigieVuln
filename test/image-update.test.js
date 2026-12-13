'use strict';
const {test}=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs'),os=require('node:os'),path=require('node:path');
const {resolveImageUpdate}=require('../lib/images/update');
test('registry tag pagination selects same patch branch and variant, then replays offline',async t=>{
 const cacheDir=fs.mkdtempSync(path.join(os.tmpdir(),'vv-tags-'));t.after(()=>{require('../lib/cache/db').closeCacheDbs();fs.rmSync(cacheDir,{recursive:true,force:true})});
 const crypto=require('node:crypto'),hash=b=>'sha256:'+crypto.createHash('sha256').update(b).digest('hex'),config=Buffer.from(JSON.stringify({os:'linux',architecture:'amd64'})),manifest={schemaVersion:2,config:{digest:hash(config),size:config.length},layers:[]};
 const calls=[],fetcher=async url=>{calls.push(url);if(url.includes('/manifests/'))return Response.json(manifest);if(url.includes('/blobs/'))return new Response(config);return url.includes('last=')?Response.json({name:'app',tags:['1.2.8-alpine','1.2.11-alpine']}):Response.json({name:'app',tags:['1.2.3-alpine','1.2.7','1.3.9-alpine']},{headers:{link:'</v2/team/app/tags/list?n=2&last=1.2.3-alpine>; rel="next"'}});};
 const metadata={platform:{os:'linux',architecture:'amd64'},acquisition:{kind:'registry',reference:'registry.example/team/app:1.2.3-alpine'}};
 const result=await resolveImageUpdate(metadata,{cacheDir,fetcher});assert.equal(result.status,'available');assert.equal(result.targetReference,'registry.example/team/app:1.2.11-alpine');assert.equal(result.verifiedFix,false);assert.equal(calls.length,4);
 const offline=await resolveImageUpdate(metadata,{cacheDir,offline:true,fetcher:()=>{throw Error('network')}});assert.deepEqual(offline,result);
});
test('ambiguous tags, archives and unsafe pagination never invent an update',async t=>{
 const cacheDir=fs.mkdtempSync(path.join(os.tmpdir(),'vv-tags-'));t.after(()=>{require('../lib/cache/db').closeCacheDbs();fs.rmSync(cacheDir,{recursive:true,force:true})});
 assert.equal((await resolveImageUpdate({acquisition:{kind:'archive'}},{cacheDir})).status,'unknown');
 assert.equal((await resolveImageUpdate({acquisition:{kind:'registry',reference:'registry.example/a:latest'}},{cacheDir,fetcher:()=>assert.fail('network')})).status,'unknown');
 const r=await resolveImageUpdate({platform:{os:'linux',architecture:'amd64'},acquisition:{kind:'registry',reference:'registry.example/a:1.2.3'}},{cacheDir,fetcher:async()=>Response.json({tags:['1.2.3']},{headers:{link:'<https://evil.example/v2/a/tags/list>; rel="next"'}})});assert.equal(r.status,'unknown');assert.match(r.reason,/unsafe/);
});
test('branch tags and tag plus digest require a compatible platform',async t=>{
 const cacheDir=fs.mkdtempSync(path.join(os.tmpdir(),'vv-tags-'));t.after(()=>{require('../lib/cache/db').closeCacheDbs();fs.rmSync(cacheDir,{recursive:true,force:true})});
 const crypto=require('node:crypto'),hash=b=>'sha256:'+crypto.createHash('sha256').update(b).digest('hex'),config=Buffer.from(JSON.stringify({os:'linux',architecture:'amd64'})),manifest={schemaVersion:2,config:{digest:hash(config),size:config.length},layers:[]};let calls=0;
 const fetcher=async url=>{calls++;if(url.includes('/manifests/'))return Response.json(manifest);if(url.includes('/blobs/'))return new Response(config);return Response.json({tags:['1.24.0','1.24.9']});};
 const run=(tag,arch)=>resolveImageUpdate({platform:{os:'linux',architecture:arch},acquisition:{kind:'registry',reference:`registry.example/a:${tag}`}},{cacheDir,fetcher});
 assert.equal((await run('1.24','amd64')).targetTag,'1.24.9');assert.equal((await run('1.24.0@sha256:'+ 'a'.repeat(64),'amd64')).targetTag,'1.24.9');assert.equal(calls,3);
 assert.equal((await run('1.24','arm64')).status,'unknown');
});
test('archive registry association requires exact platform digest and detects rebuilt mutable tags',async t=>{
 const cacheDir=fs.mkdtempSync(path.join(os.tmpdir(),'vv-tags-'));t.after(()=>{require('../lib/cache/db').closeCacheDbs();fs.rmSync(cacheDir,{recursive:true,force:true})});
 const crypto=require('node:crypto'),hash=b=>'sha256:'+crypto.createHash('sha256').update(b).digest('hex'),config=Buffer.from(JSON.stringify({os:'linux',architecture:'amd64'})),manifest={schemaVersion:2,config:{digest:hash(config),size:config.length},layers:[]};let calls=0;
 const fetcher=async url=>{calls++;if(url.includes('/manifests/'))return Response.json(manifest);if(url.includes('/blobs/'))return new Response(config);return Response.json({tags:['1.24.0']});};
 const digest='sha256:'+'a'.repeat(64),metadata={digest,platform:{os:'linux',architecture:'amd64'},acquisition:{kind:'archive',source:'image.tar'},registryReference:{reference:'registry.example/a:1.24.0',platformDigest:'sha256:'+'b'.repeat(64),indexDigest:'sha256:'+'c'.repeat(64),verifiedAt:new Date().toISOString()}};
 assert.equal((await resolveImageUpdate(metadata,{cacheDir,fetcher})).reasonCode,'no-reference');assert.equal(calls,0);
 metadata.registryReference.platformDigest=digest;const result=await resolveImageUpdate(metadata,{cacheDir,fetcher});assert.equal(result.status,'available');assert.equal(result.reasonCode,'rebuilt-tag');assert.equal(metadata.acquisition.kind,'archive');
 await assert.rejects(resolveImageUpdate(metadata,{cacheDir,imageUpdateTtlMs:0}),/TTL/);
 const key='image-tags-'+crypto.createHash('sha256').update('registry.example/a').digest('hex'),repo=require('../lib/cache/repository').createCacheRepository(cacheDir),saved=repo.get('catalogue',key).value;saved.observedAt=new Date(Date.now()+3600000).toISOString();repo.put('catalogue',key,saved);
 const offline=await resolveImageUpdate(metadata,{cacheDir,offline:true});assert.equal(offline.reasonCode,'cache-miss');const before=calls;await resolveImageUpdate(metadata,{cacheDir,fetcher});assert.ok(calls>before);
});
test('ARM variant may come from index descriptor and conflicting config is rejected',async()=>{
 const crypto=require('node:crypto'),hash=b=>'sha256:'+crypto.createHash('sha256').update(b).digest('hex');
 const config=Buffer.from(JSON.stringify({os:'linux',architecture:'arm'})),manifest=Buffer.from(JSON.stringify({schemaVersion:2,config:{digest:hash(config),size:config.length},layers:[]})),index={schemaVersion:2,manifests:[{digest:hash(manifest),size:manifest.length,platform:{os:'linux',architecture:'arm',variant:'v7'}}]};
 const fetcher=async url=>url.endsWith('/manifests/1.0.1')?Response.json(index):url.includes('/manifests/')?new Response(manifest):new Response(config);
 const proof=await require('../lib/images/registry').fetchRegistryTagPlatform('registry.example/a:1.0.1',{os:'linux',architecture:'arm',variant:'v7'},{fetcher});assert.equal(proof.platformDigest,hash(manifest));
 const tags=require('../lib/images/registry').fetchRegistryTags;
 await assert.rejects(tags('registry.example/a:1.0.1',{limits:{maxTagPages:0}}),/invalid registry tag limits/);
 await assert.rejects(tags('registry.example/a:1.0.1',{limits:{maxTags:1},fetcher:async()=>Response.json({tags:['1.0.0','1.0.1']})}),/count exceeds/);
});
test('Windows update proofs select the same build family and cache each OS version separately',async t=>{
 const cacheDir=fs.mkdtempSync(path.join(os.tmpdir(),'vv-windows-tags-'));t.after(()=>{require('../lib/cache/db').closeCacheDbs();fs.rmSync(cacheDir,{recursive:true,force:true});});
 const crypto=require('node:crypto'),hash=b=>'sha256:'+crypto.createHash('sha256').update(b).digest('hex'),objects=new Map();
 const blob=value=>{const bytes=Buffer.from(JSON.stringify(value)),digest=hash(bytes);objects.set(digest,bytes);return {digest,size:bytes.length};};
 const windows=version=>({os:'windows',architecture:'amd64','os.version':version}),manifests=['10.0.14393.9784','10.0.17763.9625'].map(version=>{
  const platform=windows(version),config=blob(platform),manifest=blob({schemaVersion:2,config,layers:[]});return {...manifest,platform};
 });
 const index={schemaVersion:2,manifests},requests=[];
 const fetcher=async url=>{requests.push(url);if(url.includes('/tags/list'))return Response.json({tags:['4.8.1']});if(url.endsWith('/manifests/4.8.1'))return Response.json(index);const bytes=objects.get(decodeURIComponent(new URL(url).pathname.split('/').pop()));assert.ok(bytes,url);return new Response(bytes);};
 const metadata=version=>({platform:windows(version),acquisition:{kind:'registry',reference:'registry.example/a:4.8.0'}});
 const first=await resolveImageUpdate(metadata('10.0.14393.9000'),{cacheDir,fetcher});assert.equal(first.status,'available');assert.equal(first.platformDigest,manifests[0].digest);
 const offlineMissing=await resolveImageUpdate(metadata('10.0.17763.9000'),{cacheDir,offline:true});assert.equal(offlineMissing.status,'unknown');
 const before=requests.length,second=await resolveImageUpdate(metadata('10.0.17763.9000'),{cacheDir,fetcher});assert.equal(second.status,'available');assert.equal(second.platformDigest,manifests[1].digest);
 assert.ok(!requests.slice(before).some(url=>decodeURIComponent(url).includes(manifests[0].digest)));
 assert.deepEqual(await resolveImageUpdate(metadata('10.0.14393.9000'),{cacheDir,offline:true}),first);
 assert.deepEqual(await resolveImageUpdate(metadata('10.0.17763.9000'),{cacheDir,offline:true}),second);
 const calls=requests.length;await resolveImageUpdate(metadata('10.0.17763.9001'),{cacheDir,fetcher});assert.ok(requests.length>calls);
 const key='image-tags-'+crypto.createHash('sha256').update('registry.example/a').digest('hex'),saved=require('../lib/cache/repository').createCacheRepository(cacheDir).get('catalogue',key).value;
 assert.equal(Object.keys(saved.platforms).length,3);
 const keys=Object.keys(saved.platforms).map(key=>JSON.parse(JSON.parse(key)[1]));assert.deepEqual(keys.map(key=>key[3]).sort(),['10.0.14393.9000','10.0.17763.9000','10.0.17763.9001']);
 const fetchPlatform=require('../lib/images/registry').fetchRegistryTagPlatform;
 assert.equal(await fetchPlatform('registry.example/a:4.8.1',windows('10.0.177630.1'),{fetcher}),null);
 const config=blob(windows('10.0.17763.9999')),manifest=blob({schemaVersion:2,config,layers:[]});
 index.manifests=[{...manifest,platform:windows('10.0.17763.9625')}];
 // An index and a configuration that spell the OS version differently still describe one image of that build family.
 assert.equal((await fetchPlatform('registry.example/a:4.8.1',windows('10.0.17763.9000'),{fetcher})).platformDigest,manifest.digest);
 const missingConfig=blob({os:'windows',architecture:'amd64'}),missingManifest=blob({schemaVersion:2,config:missingConfig,layers:[]});index.manifests=[{...missingManifest,platform:windows('10.0.17763.9625')}];
 const versionFromIndex=await resolveImageUpdate(metadata('10.0.17763.9002'),{cacheDir,fetcher});assert.equal(versionFromIndex.status,'available');assert.equal(versionFromIndex.platformDigest,missingManifest.digest);
 // Another operating system or architecture is still a mismatch.
 const wrong=blob({os:'linux',architecture:'amd64'}),wrongManifest=blob({schemaVersion:2,config:wrong,layers:[]});index.manifests=[{...wrongManifest,platform:windows('10.0.17763.9625')}];
 await assert.rejects(fetchPlatform('registry.example/a:4.8.1',windows('10.0.17763.9000'),{fetcher}),/platform mismatch/);
});
