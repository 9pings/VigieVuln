'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs'),os=require('node:os'),path=require('node:path');
const providers=require('../lib/providers'),provider=require('../lib/providers/msrc');
const {assessWindowsUpdates}=provider,{NAMESPACE,readJson}=require('../lib/providers/msrc/data');
const {createCacheRepository}=require('../lib/cache/repository'),{closeCacheDbs}=require('../lib/cache/db');
const {exportCache,importCache}=require('../lib/cache/archive');
const {validateResource}=require('../lib/cache/resource/validate');
const distribution={id:'windows',versionId:'10.0.17763.9300',installationType:'Server Core'};
const fixture=id=>fs.readFileSync(path.join(__dirname,'fixtures/msrc',id+'.json'));
const index=()=>({value:JSON.parse(fixture('updates')).value.filter(x=>['Dec-2026','2026-Oct','2026-Nov'].includes(x.ID))});
const reset=()=>providers.configureResourceRoute({proxyUrl:null,hosted:false,store:null,hostedStore:null,token:null,fetcher:null,health:null});
function directory(t){const dir=fs.mkdtempSync(path.join(os.tmpdir(),'vv-msrc-'));t.after(()=>{reset();closeCacheDbs();fs.rmSync(dir,{recursive:true,force:true});});return dir;}
function upstream(calls){return async(url,init)=>{calls.push(String(url));assert.equal(new Headers(init.headers).get('accept'),'application/json');return String(url).endsWith('/updates')?Response.json(index()):new Response(fixture(new URL(url).pathname.split('/').at(-1)));};}
test('direct requests use the router, store projected SQLite documents and export/import offline',async t=>{
 const dir=directory(t),calls=[],cacheDir=path.join(dir,'source');reset();
 const first=await assessWindowsUpdates(distribution,{cacheDir,fetcher:upstream(calls)});assert.equal(first.status,'missing-updates');assert.equal(calls.length,4);assert.ok(calls[1].endsWith('/Dec-2026'));
 const repo=createCacheRepository(cacheDir),documents=[...repo.entries(NAMESPACE)].filter(([k])=>k.startsWith('document:'));assert.equal(documents.length,3);assert.ok(documents.every(([,row])=>!JSON.stringify(row.value.data).includes('DocumentPublisher')));
 const bundle=path.join(dir,'cache.tar.gz'),target=path.join(dir,'imported');await exportCache(bundle,{sourceDir:cacheDir});await importCache(bundle,{targetDir:target});
 const offline=await assessWindowsUpdates(distribution,{cacheDir:target,offline:true,fetcher:()=>assert.fail('offline network')});assert.deepEqual(offline,first);
});
test('shared route sends typed MSRC requests, projects documents and isolates relay origins',async t=>{
 const dir=directory(t),requests=[];
 const fetcher=async(url,init)=>{
  assert.ok(String(url).startsWith('https://relay.example/v1/resource'));assert.equal(init.method,'POST');assert.equal(init.redirect,'error');
  const body=JSON.parse(init.body);requests.push(body);assert.equal(body.provider,'msrc');assert.equal(body.headers.accept,'application/json');assert.equal(body.revalidate,true);
  assert.deepEqual(validateResource(body),body);
  const headers={'x-fad-proxy-fetched-at':new Date().toISOString(),'x-fad-proxy':'projection'};
  if(body.type==='index')return Response.json(index(),{headers});
  const hook=provider.snapshotProjection(body.type,body.params);assert.deepEqual(hook.sourceParams,body.params);
  const raw=fixture(new URL(body.params.url).pathname.split('/').at(-1));await hook.validate(raw);return new Response(await hook.project(raw,body.params),{headers});
 };
 providers.configureResourceRoute({proxyUrl:'https://relay.example',hosted:true,fetcher});
 const r=await assessWindowsUpdates(distribution,{cacheDir:dir});assert.equal(r.status,'missing-updates');assert.equal(r.coverage[0].execution,'completed');assert.equal(requests.length,4);
 await assessWindowsUpdates(distribution,{cacheDir:dir});assert.equal(requests.length,4);
 providers.configureResourceRoute({proxyUrl:'https://other.example',hosted:true,fetcher:async()=>new Response('',{status:400})});
 const refused=await assessWindowsUpdates(distribution,{cacheDir:dir});assert.equal(refused.status,'unavailable');assert.equal(refused.matches.length,0);assert.equal(refused.coverage[0].execution,'failed');
 reset();const offline=await assessWindowsUpdates(distribution,{cacheDir:dir,offline:true,fetcher:()=>assert.fail('offline network')});assert.deepEqual(offline.matches,r.matches);
});
test('projection cache keys separate document URLs and index revisions',async()=>{
 const entries=index().value.filter(x=>x.ID!=='Dec-2026'),[a,b]=entries.map(e=>({url:e.CvrfUrl,revision:e.CurrentReleaseDate}));
 assert.notDeepEqual(provider.snapshotProjection('document',a).sourceParams,provider.snapshotProjection('document',b).sourceParams);
 assert.notDeepEqual(provider.snapshotProjection('document',a).sourceParams,provider.snapshotProjection('document',{...a,revision:'2026-12-15T00:00:00Z'}).sourceParams);
 const hook=provider.snapshotProjection('document',a);assert.throws(()=>hook.validate(Buffer.from('{"error":"not a guide"}')));
});
test('stale relay responses and unavailable freshness cannot become clean results, including offline',async t=>{
 const dir=directory(t);
 providers.configureResourceRoute({proxyUrl:'https://relay.example',hosted:true});
 const fetchResource=async(type,params)=>{
  const headers={'x-fad-proxy':'stale','x-fad-proxy-reason':'refresh-failed','x-fad-proxy-fetched-at':new Date().toISOString()};
  return type==='index'?Response.json(index(),{headers}):new Response(fixture(new URL(params.url).pathname.split('/').at(-1)),{headers});
 };
 const d={...distribution,versionId:'10.0.17763.9625'},r=await assessWindowsUpdates(d,{cacheDir:dir,fetchResource});assert.equal(r.status,'unavailable');assert.equal(r.coverage[0].execution,'partial');assert.ok(r.warnings.some(w=>w.message.includes('proxy refresh failed')));
 reset();const replay=await assessWindowsUpdates(d,{cacheDir:dir,offline:true});
 // Offline the saved data is taken as it is, with its date: the relay's failed refresh is not an issue of this scan.
 assert.notEqual(replay.status,'unavailable');assert.ok(!replay.warnings.some(w=>w.message.includes('proxy refresh failed')));
});
test('stream byte limit cancels undeclared and declared oversized bodies',async()=>{
 let cancelled=false;
 const body=new ReadableStream({pull(controller){controller.enqueue(new Uint8Array(32));},cancel(){cancelled=true;}});
 await assert.rejects(readJson(new Response(body),16),/byte limit/);assert.equal(cancelled,true);
 await assert.rejects(readJson(new Response('{}',{headers:{'content-length':'100'}}),16),/byte limit/);
 await assert.rejects(readJson(new Response(new Uint8Array([0xff])),16));
});
test('relay whitelist admits only the two typed MSRC resources and supports revalidation',()=>{
 assert.deepEqual(validateResource({provider:'msrc',type:'index',revalidate:true}),{provider:'msrc',type:'index',params:{},headers:{},revalidate:true});
 const params={url:index().value[0].CvrfUrl,revision:index().value[0].CurrentReleaseDate};assert.deepEqual(validateResource({provider:'msrc',type:'document',params,revalidate:true}).params,params);
 for(const body of [
  {type:'index',params:{extra:true}},{type:'unknown'},
  ...[{...params,url:'https://evil.example/doc'},{...params,url:params.url+'?x=1'},{...params,revision:'2026-99-99T00:00:00Z'},{url:params.url},{...params,extra:true}].map(params=>({type:'document',params}))
 ])assert.throws(()=>validateResource({provider:'msrc',...body}));
});
test('relay projection preserves skipped-record coverage through the SQLite cache and offline replay',async t=>{
 const dir=directory(t),raw=JSON.parse(fixture('2026-Nov'));raw.Vulnerability.push({CVE:'broken',Remediations:'malformed'});
 providers.configureResourceRoute({proxyUrl:'https://relay.example',hosted:true});
 const fetchResource=async(type,params)=>{
  const headers={'x-fad-proxy-fetched-at':new Date().toISOString(),'x-fad-proxy':'projection'};
  if(type==='index')return Response.json(index(),{headers});
  const bytes=params.url.endsWith('/2026-Nov')?Buffer.from(JSON.stringify(raw)):fixture(new URL(params.url).pathname.split('/').at(-1));
  return new Response(provider.snapshotProjection(type,params).project(bytes),{headers});
 };
 const r=await assessWindowsUpdates({...distribution,versionId:'10.0.17763.9625'},{cacheDir:dir,fetchResource});assert.equal(r.status,'unavailable');assert.equal(r.coverage[0].execution,'partial');assert.ok(r.warnings.some(w=>/2026-Nov: Skipped 1/.test(w.message)));
 const offline=await assessWindowsUpdates({...distribution,versionId:'10.0.17763.9625'},{cacheDir:dir,offline:true});assert.deepEqual(offline,r);
});
test('streamed documents preserve projection and hashes across chunk boundaries and field order',async()=>{
 const {readDocument}=require('../lib/providers/msrc/stream'),{projectDocument}=require('../lib/providers/msrc/data'),{createHash}=require('node:crypto');
 const raw=JSON.parse(fixture('real-shapes'));raw.DocumentTitle.Value='Microsoft — é';raw.Vulnerability.push(null,raw.Vulnerability[0]);
 for(const body of [raw,{Vulnerability:raw.Vulnerability,...Object.fromEntries(Object.entries(raw).filter(([key])=>key!=='Vulnerability'))},projectDocument(raw)]){
  const bytes=Buffer.from(JSON.stringify(body));let offset=0;
  const response=new Response(new ReadableStream({pull(controller){if(offset===bytes.length){controller.close();return;}controller.enqueue(bytes.subarray(offset,offset+7));offset=Math.min(offset+7,bytes.length);}}));
  const parsed=await readDocument(response,bytes.length);assert.deepEqual(parsed.body,projectDocument(body));assert.equal(parsed.sha256,createHash('sha256').update(bytes).digest('hex'));
 }
});
test('streamed invalid JSON, duplicate document keys, byte limits and cancellation fail the document',async()=>{
 const {readDocument}=require('../lib/providers/msrc/stream');
 for(const bytes of ['<html>not JSON</html>','{"Vulnerability":[','{}','[]','null','{"Vulnerability":[],"Vulnerability":[]}',new Uint8Array([0xff])])await assert.rejects(readDocument(new Response(bytes),1024));
 let cancelled=false;
 const response=new Response(new ReadableStream({pull(controller){controller.enqueue(new Uint8Array(32));},cancel(){cancelled=true;}}));
 await assert.rejects(readDocument(response,16),/byte limit/);assert.equal(cancelled,true);
 await assert.rejects(readDocument(new Response('{}',{headers:{'content-length':'100'}}),16),/byte limit/);
 const controller=new AbortController();controller.abort();await assert.rejects(readDocument(new Response(fixture('real-shapes')),10240,controller.signal),{name:'AbortError'});
});
