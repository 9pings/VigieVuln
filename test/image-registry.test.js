'use strict';
const {test}=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const os=require('node:os');
const path=require('node:path');
const crypto=require('node:crypto');
const {fetchRegistryImage,fetchRegistrySboms,parseReference,parsePlatform,platformMatches,formatPlatform}=require('../lib/images/registry');
const {openArtifact}=require('../lib/artifacts');
const tar=require('tar-stream');
function encode(value) {return Buffer.from(JSON.stringify(value));}
function desc(body,extra={}) {return {digest:`sha256:${crypto.createHash('sha256').update(body).digest('hex')}`,size:body.length,...extra};}
async function layer() {const pack=tar.pack(),chunks=[]; pack.on('data',x=>chunks.push(x)); const done=new Promise((resolve,reject)=>{pack.on('end',resolve);pack.on('error',reject);}); pack.entry({name:'etc/os-release'},'ID=example');pack.finalize();await done;return Buffer.concat(chunks);}
async function registryFixture(selectedPlatforms = ['amd64','arm64'].map(architecture=>({os:'linux',architecture})), configOf = platform => platform) {
 const objects=new Map(), platforms=[];
 const blob=body=>{const d=desc(body);objects.set(d.digest,body);return d;};
 const l=blob(await layer());
 for (const platform of selectedPlatforms) {const c=blob(encode(configOf(platform))); const m=encode({schemaVersion:2,mediaType:'application/vnd.oci.image.manifest.v1+json',config:c,layers:[l]}); const md=blob(m);platforms.push({...md,platform});}
 const nested=encode({schemaVersion:2,mediaType:'application/vnd.oci.image.index.v1+json',manifests:platforms});const nestedDesc=blob(nested);
 const root=encode({schemaVersion:2,mediaType:'application/vnd.oci.image.index.v1+json',manifests:[nestedDesc]}); objects.set('latest',root);
 const requests=[];
 const fetcher=async (url,options)=>{requests.push({url,options}); const id=decodeURIComponent(new URL(url).pathname.split('/').pop()); const body=objects.get(id);return body ? new Response(body,{status:200,headers:{'content-type':'application/vnd.oci.image.manifest.v1+json'}}) : new Response('missing',{status:404});};
 return {objects,platforms,requests,fetcher};
}
async function temp(t) {const d=fs.mkdtempSync(path.join(os.tmpdir(),'registry-test-'));t.after(()=>{require('../lib/cache/db').closeCacheDbs();fs.rmSync(d,{recursive:true,force:true});});return d;}
test('platform selectors validate syntax and match dotted OS version prefixes',()=>{
 const windows=version=>({os:'windows',architecture:'amd64','os.version':version});
 assert.deepEqual(parsePlatform('windows(10.0.17763)/amd64'),windows('10.0.17763'));
 assert.deepEqual(parsePlatform('linux/arm/v7'),{os:'linux',architecture:'arm',variant:'v7'});
 for(const version of ['10.0.17763','10.0.17763.9625'])assert.equal(platformMatches(windows(version),'windows(10.0.17763)/amd64'),true);
 for(const version of ['10.0.177630.1','10.0.14393.9784',undefined])assert.equal(platformMatches(windows(version),'windows(10.0.17763)/amd64'),false);
 assert.equal(platformMatches(windows('10.0.17763.9625'),'windows(10.0.17763.9625)/amd64'),true);
 for(const version of ['10.0.17763','10.0.17763.96250','10.0.17763.9625.1'])assert.equal(platformMatches(windows(version),'windows(10.0.17763.9625)/amd64'),false);
 assert.equal(platformMatches(windows('10.0.14393.9784'),'windows/amd64'),true);
 assert.equal(platformMatches({os:'linux',architecture:'arm',variant:'v7'},'linux/arm'),true);
 assert.equal(platformMatches({os:'linux',architecture:'arm',variant:'v6'},'linux/arm/v7'),false);
 assert.equal(platformMatches(windows('10.0.17763.9625'),'windows(10.0.17763)/arm64'),false);
 assert.equal(platformMatches(null,'windows/amd64'),false);
 for(const value of ['',null,{},'windows','windows/','/amd64','windows//amd64','linux/arm/v7/extra','windows()/amd64','windows(10..0)/amd64','windows(10.0.)/amd64','windows(v10)/amd64','windows(10.0/amd64','windows10.0)/amd64','windows(10.0)/amd64/',' windows/amd64','windows/amd64 '])assert.throws(()=>parsePlatform(value),/invalid requested platform: expected/);
 const command=require('../lib/cli-image').makeCommand();command.parse(['--platform','windows(10.0.17763)/amd64'],{from:'user'});assert.equal(command.opts().platform,'windows(10.0.17763)/amd64');
 assert.throws(()=>require('../lib/cli-image').makeCommand().parse(['--platform','windows(bad)/amd64'],{from:'user'}),/invalid requested platform/);
});
test('Windows versions remain separate targets and version selectors avoid unrelated manifests',async t=>{
 const platforms=['10.0.14393.9784','10.0.17763.9625'].map(version=>({os:'windows',architecture:'amd64','os.version':version})),dir=await temp(t);
 for(const selector of [undefined,'windows/amd64','windows(10.0.17763)/amd64','windows(10.0.17763.9625)/amd64']){
  const f=await registryFixture(platforms),acquired=await fetchRegistryImage('example.org/a',{fetcher:f.fetcher,tmpDir:dir,platform:selector});t.after(acquired.cleanup);
  const expected=selector?.includes('(')?platforms.slice(1):platforms;
  assert.deepEqual(acquired.metadata.platforms,expected);
  const layout=JSON.parse(fs.readFileSync(path.join(acquired.path,'index.json'),'utf8'));assert.deepEqual(layout.manifests.map(d=>d.platform),expected);
  const opened=await openArtifact(acquired.path);t.after(opened.cleanup);assert.equal(opened.targets.length,expected.length);
  const {artifactTitle}=require('../lib/artifacts/report');
  for(const [i,target] of opened.targets.entries())assert.ok(artifactTitle(target).includes(formatPlatform(expected[i])));
  if(!selector){
   const inventories=await require('../lib/artifacts/scan').acquireInventories(acquired.path,{platform:'windows(10.0.17763)/amd64',offline:true});
   assert.equal(inventories.length,1);assert.deepEqual(inventories[0].metadata.platform,platforms[1]);
  }
  if(expected.length===1)assert.ok(!f.requests.some(r=>decodeURIComponent(r.url).includes(f.platforms[0].digest)));
 }
 const f=await registryFixture(platforms),sboms=await fetchRegistrySboms('example.org/a',{fetcher:(url,opts)=>url.includes('/referrers/')?new Response('missing',{status:404}):f.fetcher(url,opts),platform:'windows(10.0.17763)/amd64'});
 assert.deepEqual(sboms.metadata.platforms,platforms.slice(1));assert.ok(!f.requests.some(r=>decodeURIComponent(r.url).includes(f.platforms[0].digest)));
 assert.equal(sboms.diagnostics[0].kind,'referrers-unavailable');
 await assert.rejects(fetchRegistryImage('example.org/a',{fetcher:f.fetcher,tmpDir:dir,platform:'windows(10.0.177630)/amd64'}),/requested platform is absent/);
 for(const fetch of [fetchRegistryImage,fetchRegistrySboms])await assert.rejects(fetch('example.org/a',{platform:'windows(bad)/amd64',fetcher:()=>assert.fail('invalid selector must fail before any request')}),/invalid requested platform/);
});
test('an OS version given by the index alone selects and labels the image',async t=>{
 const platforms=['10.0.14393.9784','10.0.17763.9625'].map(version=>({os:'windows',architecture:'amd64','os.version':version})),dir=await temp(t);
 const bare=await registryFixture(platforms,({os,architecture})=>({os,architecture}));
 const acquired=await fetchRegistryImage('example.org/a',{fetcher:bare.fetcher,tmpDir:dir,platform:'windows(10.0.17763)/amd64'});t.after(acquired.cleanup);
 assert.deepEqual(acquired.metadata.platforms,platforms.slice(1));
 // The index and the configuration may spell the version differently: the configuration's is kept.
 const other=await registryFixture(platforms,p=>({...p,'os.version':p['os.version'].replace(/\d+$/,'1')}));
 const kept=await fetchRegistryImage('example.org/a',{fetcher:other.fetcher,tmpDir:dir,platform:'windows(10.0.14393)/amd64'});t.after(kept.cleanup);
 assert.deepEqual(kept.metadata.platforms,[{os:'windows',architecture:'amd64','os.version':'10.0.14393.1'}]);
});
test('of several versions of one operating system, the newest alone is acquired when the caller asks so',async t=>{
 const platforms=['10.0.14393.9784','10.0.17763.9625'].map(version=>({os:'windows',architecture:'amd64','os.version':version})),dir=await temp(t);
 const f=await registryFixture([...platforms,{os:'linux',architecture:'arm64'}]),acquired=await fetchRegistryImage('example.org/a',{fetcher:f.fetcher,tmpDir:dir,platform:'windows/amd64',newestOsVersion:true});t.after(acquired.cleanup);
 assert.deepEqual(acquired.metadata.platforms,platforms.slice(1));
 assert.ok(!f.requests.some(r=>decodeURIComponent(r.url).includes(f.platforms[0].digest)),'the older image is not downloaded');
 assert.deepEqual(acquired.metadata.diagnostics.filter(d=>d.kind==='older-os-version-not-acquired').map(d=>d.platform),['windows(10.0.14393.9784)/amd64']);
 // Without the request, every version stays its own target, as before.
 const g=await registryFixture(platforms),both=await fetchRegistryImage('example.org/a',{fetcher:g.fetcher,tmpDir:dir,platform:'windows/amd64'});t.after(both.cleanup);
 assert.deepEqual(both.metadata.platforms,platforms);
});
test('platform labels include OS versions in image and system reports',()=>{
 const platform={os:'windows',architecture:'amd64','os.version':'10.0.17763.9625'},label='windows(10.0.17763.9625)/amd64';
 assert.equal(formatPlatform(platform),label);assert.equal(formatPlatform({os:'linux',architecture:'arm',variant:'v7'}),'linux/arm/v7');
 const {generateHtmlReport,generateWordReport}=require('../lib/reports/cve-report');
 for(const kind of ['image','rootfs'])for(const render of [generateHtmlReport,generateWordReport]){
  const artifact={id:'windows-image',kind,metadata:{source:'image.tar',platform},components:[],coverage:[]};
  assert.ok(render({projectInfo:{name:'platform labels',artifacts:[artifact]},cveMatches:[]}).includes(label));
 }
});
test('nested multi-platform indexes acquire OCI layouts and select a platform',async t=>{
 const f=await registryFixture(),dir=await temp(t), acquired=await fetchRegistryImage('example.org/team/image:latest',{fetcher:f.fetcher,tmpDir:dir,platform:'linux/arm64'});t.after(acquired.cleanup);
 assert.equal(acquired.metadata.platforms.length,1);assert.equal(acquired.metadata.platforms[0].architecture,'arm64');
 const opened=await openArtifact(acquired.path);t.after(opened.cleanup);assert.equal(opened.targets.length,1);assert.equal(await fs.promises.readFile(path.join(opened.targets[0].root,'etc/os-release'),'utf8'),'ID=example');
 await assert.rejects(fetchRegistryImage('example.org/team/image',{fetcher:f.fetcher,tmpDir:dir,platform:'linux/s390x'}),/platform/);
});
test('digest and size mismatches fail and remove temporary downloads',async t=>{
 const dir=await temp(t), f=await registryFixture();f.objects.set(f.platforms[0].digest,Buffer.from('tampered'));
 await assert.rejects(fetchRegistryImage('example.org/a',{fetcher:f.fetcher,tmpDir:dir}),/mismatch/);assert.deepEqual(await fs.promises.readdir(dir),[]);
 const g=await registryFixture(), old=JSON.parse(g.objects.get('latest'));old.manifests[0].size++;g.objects.set('latest',encode(old));
 await assert.rejects(fetchRegistryImage('example.org/a',{fetcher:g.fetcher,tmpDir:dir}),/size mismatch/);assert.deepEqual(await fs.promises.readdir(dir),[]);
});
test('offline prevents every request',async()=>{let called=false;await assert.rejects(fetchRegistryImage('example.org/a',{offline:true,fetcher:()=>{called=true;throw Error('tripwire');}}),/offline/);assert.equal(called,false);});
test('authentication respects trusted origins and strips credentials on redirect',async t=>{
 const dir=await temp(t),f=await registryFixture(), requests=[];let challenged=false;
 const fetcher=async(url,opts)=>{requests.push({url,authorization:opts.headers.Authorization});const u=new URL(url);
   if(u.host==='auth.example.org') return new Response(JSON.stringify({token:'secret-token'}),{status:200});
   if(u.host==='cdn.example.org') return f.fetcher(url,opts);
   if(!challenged){challenged=true;return new Response('',{status:401,headers:{'www-authenticate':'Bearer realm="https://auth.example.org/token",service="registry"'}});}
   if(u.pathname.includes('/blobs/')) return new Response(null,{status:307,headers:{location:`https://cdn.example.org${u.pathname}`}});
   return f.fetcher(url,opts);
 };
 const options={fetcher,tmpDir:dir,credentials:{username:'u',password:'password'},authOrigins:['https://auth.example.org']};
 const acquired=await fetchRegistryImage('example.org/a',options);await acquired.cleanup();
 assert.match(requests.find(r=>r.url.startsWith('https://auth.')).authorization,/^Basic /);
 assert.ok(requests.some(r=>r.url.startsWith('https://cdn.')));assert.ok(requests.filter(r=>r.url.startsWith('https://cdn.')).every(r=>!r.authorization));
 challenged=false;await assert.rejects(fetchRegistryImage('example.org/a',{...options,authOrigins:[]}),/explicitly trusted/);
});
test('reference parsing rejects malformed forms',()=>{
 for(const s of ['', 'example.org/a@','example.org/a@@sha256:abc','example.org//a','https://example.org/a','a?password=x','example.org/a:','example.org:bad/a']) assert.throws(()=>parseReference(s),undefined,s);
 assert.deepEqual(parseReference('alpine').repository,'library/alpine');
});
test('attestations in indexes are classified and not scanned as images',async t=>{
 const f=await registryFixture(),dir=await temp(t),index=JSON.parse(f.objects.get('latest'));
 const fake=encode({schemaVersion:2,config:{mediaType:'application/vnd.oci.empty.v1+json'},layers:[]});const a=desc(fake,{platform:{os:'unknown',architecture:'unknown'},annotations:{'vnd.docker.reference.type':'attestation-manifest'}});index.manifests.push(a);f.objects.set(a.digest,fake);f.objects.set('latest',encode(index));
 const acquired=await fetchRegistryImage('example.org/a',{fetcher:f.fetcher,tmpDir:dir});t.after(acquired.cleanup);
 assert.equal(acquired.metadata.platforms.length,2);assert.equal(acquired.metadata.diagnostics[0].kind,'non-image-artifact');assert.ok(!f.requests.some(x=>x.url.includes(a.digest)));
});
test('network and authentication errors do not reveal supplied credentials',async t=>{
 const dir=await temp(t), secret='dont-print-this-secret';
 await assert.rejects(fetchRegistryImage('example.org/a',{tmpDir:dir,credentials:{token:secret},fetcher:async()=>{throw Error(`network rejected ${secret}`);}}),e=>!e.message.includes(secret));
 let count=0;await assert.rejects(fetchRegistryImage('example.org/a',{tmpDir:dir,fetcher:async()=>++count===1?new Response('',{status:401,headers:{'www-authenticate':'Bearer realm="https://auth.example.org/token"'}}):new Response(`bad-json-${secret}`)}),e=>!e.message.includes(secret));
 assert.deepEqual(await fs.promises.readdir(dir),[]);
});
test('publisher SBOMs are bound by OCI referrer subject and fetched without image layers',async()=>{
 const f=await registryFixture(), leaf=f.platforms[0], sbom=encode({spdxVersion:'SPDX-2.3',SPDXID:'SPDXRef-DOCUMENT',packages:[]}), sbomDesc=desc(sbom,{mediaType:'application/spdx+json'});
 const artifact=encode({schemaVersion:2,subject:{digest:leaf.digest},layers:[sbomDesc]}), artifactDesc=desc(artifact);f.objects.set(artifactDesc.digest,artifact);f.objects.set(sbomDesc.digest,sbom);
 const fetcher=async(url,options)=>{const u=new URL(url);if(u.pathname.includes('/referrers/')) return new Response(encode({schemaVersion:2,manifests:u.pathname.endsWith(leaf.digest)?[artifactDesc]:[]}));return f.fetcher(url,options);};
 const result=await fetchRegistrySboms('example.org/a',{fetcher,platform:'linux/amd64'});
 assert.equal(result.documents.length,1);assert.equal(result.documents[0].expectedDigest,leaf.digest);assert.equal(result.documents[0].document.spdxVersion,'SPDX-2.3');assert.equal(result.documents[0].source.signatureVerified,false);
 const image=JSON.parse(f.objects.get(leaf.digest));assert.ok(!f.requests.some(x=>x.url.includes(image.layers[0].digest)));
 const mismatched=encode({schemaVersion:2,subject:{digest:'sha256:'+ '0'.repeat(64)},layers:[sbomDesc]}), bad=desc(mismatched);f.objects.set(bad.digest,mismatched);
 const other=await fetchRegistrySboms('example.org/a',{platform:'linux/amd64',fetcher:async(url,opts)=>url.includes('/referrers/')?new Response(encode({schemaVersion:2,manifests:[bad]})):f.fetcher(url,opts)});
 assert.equal(other.documents.length,0);assert.equal(other.diagnostics[0].kind,'artifact-subject-mismatch');
});
test('BuildKit SBOM attestation requires matching in-toto subject and digest checks',async()=>{
 const f=await registryFixture(), leaf=f.platforms[0], root=JSON.parse(f.objects.get('latest'));
 const statement=encode({_type:'https://in-toto.io/Statement/v1',subject:[{digest:{sha256:leaf.digest.slice(7)}}],predicateType:'https://spdx.dev/Document',predicate:{spdxVersion:'SPDX-2.3',packages:[]}});
 const layer=desc(statement,{mediaType:'application/vnd.in-toto+json'}), artifact=encode({schemaVersion:2,layers:[layer]}), ad=desc(artifact,{annotations:{'vnd.docker.reference.type':'attestation-manifest','vnd.docker.reference.digest':leaf.digest},platform:{os:'unknown',architecture:'unknown'}});
 root.manifests.push(ad);f.objects.set('latest',encode(root));f.objects.set(ad.digest,artifact);f.objects.set(layer.digest,statement);
 const fetcher=async(url,opts)=>url.includes('/referrers/')?new Response('missing',{status:404}):f.fetcher(url,opts);
 const got=await fetchRegistrySboms('example.org/a',{fetcher,platform:'linux/amd64'});assert.equal(got.documents.length,1);assert.equal(got.documents[0].source.kind,'buildkit-index');assert.equal(got.documents[0].document.subject[0].digest.sha256,leaf.digest.slice(7));assert.equal(got.diagnostics[0].kind,'referrers-unavailable');
 f.objects.set(layer.digest,Buffer.from('corrupt'));await assert.rejects(fetchRegistrySboms('example.org/a',{fetcher,platform:'linux/amd64'}),/mismatch/);
});
test('publisher SBOM discovery is offline-safe',async()=>{let called=false;await assert.rejects(fetchRegistrySboms('example.org/a',{offline:true,fetcher:()=>{called=true;}}),/offline/);assert.equal(called,false);});

test('online inventory cache verifies mutable tags and reuses content without downloading layers',async t=>{
 const {acquireInventories}=require('../lib/artifacts/scan');
 const f=await registryFixture(),dir=await temp(t),cacheDir=path.join(dir,'cache');
 const options={cacheDir,registry:true,fetcher:f.fetcher,tmpDir:dir,platform:'linux/amd64'};
 const ref='example.org/team/image:latest';
 const first=await acquireInventories(ref,options);
 assert.ok(f.requests.some(r=>r.url.includes('/blobs/')));
 f.requests.length=0;
 const reused=await acquireInventories(ref,options);
 assert.equal(f.requests.length,1);
 assert.match(f.requests[0].url,/\/manifests\/latest$/);
 assert.equal(reused[0].evidence,'cached-inventory');
 assert.equal(reused[0].inventoryAt,first[0].inventoryAt);
 assert.deepEqual(reused[0].deps,first[0].deps);
 f.requests.length=0;
 await acquireInventories(ref,{...options,platform:'linux/arm64'});
 assert.ok(f.requests.some(r=>r.url.includes('/blobs/')),'platforms have distinct inventories');
 const changed=JSON.parse(f.objects.get('latest'));
 changed.annotations={'test.revision':'next'};
 f.objects.set('latest',encode(changed));
 f.requests.length=0;
 const updated=await acquireInventories(ref,options);
 assert.ok(f.requests.some(r=>r.url.includes('/blobs/')),'changed tag rebuilds inventory');
 assert.notEqual(updated[0].metadata.acquisition.indexDigest,first[0].metadata.acquisition.indexDigest);
 f.requests.length=0;
 await acquireInventories(ref,{...options,forceUpdate:true});
 assert.ok(f.requests.some(r=>r.url.includes('/blobs/')),'force update rebuilds inventory');
 f.requests.length=0;
 const offline=await acquireInventories(ref,{...options,offline:true});
 assert.equal(offline[0].evidence,'cached-inventory');assert.equal(f.requests.length,0);
 const originalFetcher=f.fetcher;
 await assert.rejects(acquireInventories(ref,{...options,fetcher:async()=>new Response('',{status:503})}),/HTTP 503/,'failed tag verification cannot silently claim current inventory');
 const digest=desc(f.objects.get('latest')).digest;
 f.objects.set(digest,f.objects.get('latest'));
 const pinned='example.org/team/image@'+digest;
 await acquireInventories(pinned,{...options,fetcher:originalFetcher});
 f.requests.length=0;
 assert.equal((await acquireInventories(pinned,options))[0].evidence,'cached-inventory');
 assert.equal(f.requests.length,0,'immutable digest needs no registry request');
});

test('manifest digest resolution rejects substituted content before trusting cached inventories',async()=>{
 const {fetchRegistryDigest}=require('../lib/images/registry'),f=await registryFixture();
 await assert.rejects(fetchRegistryDigest('example.org/team/image:latest',{fetcher:async()=>new Response(f.objects.get('latest'),{headers:{'docker-content-digest':'sha256:'+'a'.repeat(64)}})}),/digest mismatch/);
});

test('credentials bound to a registry host are sent to that host only',async()=>{
 const seen=[];
 const fetcher=async(url,init={})=>{seen.push([new URL(url).host,init.headers?.authorization||init.headers?.Authorization||null]);return new Response('',{status:404});};
 const attempt=(reference,credentials)=>fetchRegistryImage(reference,{fetcher,credentials,tmpdir:os.tmpdir()}).catch(()=>{});
 await attempt('other.example/app:1',{registry:'registry.example.com',token:'SECRET'});
 await attempt('nginx:1.27',{registry:'https://registry.example.com/',username:'u',password:'SECRET'});
 assert.ok(seen.length>=2);assert.ok(seen.every(([,authorization])=>!authorization),JSON.stringify(seen));
 seen.length=0;
 await attempt('registry.example.com/app:1',{registry:'registry.example.com',token:'SECRET'});
 assert.deepEqual(seen[0],['registry.example.com','Bearer SECRET']);
 seen.length=0;
 await attempt('nginx:1.27',{registry:'docker.io',token:'HUB'});
 assert.deepEqual(seen[0],['registry-1.docker.io','Bearer HUB'],'docker.io names the Docker Hub registry');
});
test('an index entry whose artifactType names the image config type is an image; another type is an artifact',async t=>{
 // cgr.dev publishes each platform manifest with artifactType application/vnd.oci.image.config.v1+json.
 const f=await registryFixture(),dir=await temp(t),index=JSON.parse(f.objects.get('latest'));
 for(const m of index.manifests)m.artifactType='application/vnd.oci.image.config.v1+json';
 const sbom=encode({schemaVersion:2,artifactType:'application/spdx+json',config:{mediaType:'application/vnd.oci.empty.v1+json'},layers:[]});
 const artifact=desc(sbom,{artifactType:'application/spdx+json',platform:index.manifests[0].platform});index.manifests.push(artifact);f.objects.set(artifact.digest,sbom);f.objects.set('latest',encode(index));
 const acquired=await fetchRegistryImage('example.org/a',{fetcher:f.fetcher,tmpDir:dir});t.after(acquired.cleanup);
 assert.equal(acquired.metadata.platforms.length,2,'both platform images are kept');
 assert.deepEqual(acquired.metadata.diagnostics.map(d=>[d.kind,d.artifactType]),[['non-image-artifact','application/spdx+json']]);
 assert.ok(!f.requests.some(x=>x.url.includes(artifact.digest)),'the artifact is not fetched as an image');
});
