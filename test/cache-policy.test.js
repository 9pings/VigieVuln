'use strict';
const {test}=require('node:test'),assert=require('node:assert/strict');
const fs=require('node:fs'),os=require('node:os'),path=require('node:path');
const {spawnSync}=require('node:child_process');
const policy=require('../lib/cache/policy');

test('local freshness is the family refresh-after (advisories 6 h, whatever the lane TTL), capped by max-age; force bypasses it',t=>{
 t.after(()=>{policy.setForceUpdate(false);policy.setRefreshPolicy({});});
 const now=Date.now(),H=3600000,refreshAfter=6*H;
 assert.equal(policy.fresh(now-refreshAfter+1,7*24*H,now),true);
 assert.equal(policy.fresh(now-refreshAfter,7*24*H,now),false);
 assert.equal(policy.fresh(now-2*H,4*H,now,'kev'),true,'signals: 24 h');
 assert.equal(policy.fresh(now-25*H,4*H,now,'kev'),false);
 // An explicit max-age (--max-age, or its alias --max-advisory-age) shortens it: a check past it would not count.
 policy.setRefreshPolicy({maxAgeMs:H});
 assert.equal(policy.fresh(now-2*H,7*24*H,now),false);
 assert.equal(policy.pastMaxAge(now-2*H,now),true);
 assert.equal(policy.withinMaxAge(now-2*H,now),true,'the data itself is never set aside');
 policy.setRefreshPolicy({});
 policy.setForceUpdate(true);
 assert.equal(policy.fresh(now,4*H,now),false);
});

test('refresh preserves unqueried entries and transient failures without restamping them',()=>{
 const cache={meta:{fetchedAt:200},entries:{refreshed:{latest:'2'},failed:{error:'timeout'},absent:{error:'404',absent:true}}};
 const previous={fetchedAt:100,entries:{refreshed:{latest:'1'},failed:{latest:'1'},untouched:{latest:'1'},absent:{latest:'1'}}};
 policy.preserveEntries(cache,previous);
 assert.equal(cache.entries.refreshed.latest,'2');assert.equal(cache.entries.failed.latest,'1');
 assert.equal(cache.entries.untouched.latest,'1');assert.equal(cache.entries.absent.absent,true);
 assert.equal(cache.meta.fetchedAt,100);
});

test('force-update revalidates a fresh provider response while retaining conditional requests',async t=>{
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'vv-force-provider-'));
 const {createCacheStore}=require('../lib/cache/proxy-cache');const {configureResourceRoute,getResource}=require('../lib/providers');
 const store=createCacheStore(root);let calls=0,validator=null;
 t.after(()=>{policy.setForceUpdate(false);configureResourceRoute({proxyUrl:null,hosted:false,store:null,fetcher:null});require('../lib/cache/db').closeCacheDbs();fs.rmSync(root,{recursive:true,force:true});});
 configureResourceRoute({proxyUrl:null,hosted:false,store,fetcher:async(_url,init)=>{calls++;validator=init?.headers?.['if-none-match'];return calls===1?new Response('{"vulnerabilities":[]}',{status:200,headers:{etag:'"one"','content-type':'application/json'}}):new Response(null,{status:304});}});
 assert.equal((await getResource('kev','catalog',{})).status,200);
 assert.equal((await getResource('kev','catalog',{})).status,200);assert.equal(calls,1);
 policy.setForceUpdate(true);
 assert.equal((await getResource('kev','catalog',{})).status,200);assert.equal(calls,2);assert.equal(validator,'"one"');
 assert.equal((await getResource('kev','catalog',{},{offline:true})).status,200);assert.equal(calls,2);
});

test('force-update revalidates cached Maven POMs and preserves them offline',async t=>{
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'vv-force-pom-'));
 t.after(()=>{policy.setForceUpdate(false);require('../lib/cache/db').closeCacheDbs();fs.rmSync(root,{recursive:true,force:true});});
 const {fetchPom}=require('../lib/codecs/maven/transitive');let calls=0;
 const fetcher=async()=>{calls++;return new Response('<project/>',{status:200});};
 assert.equal(await fetchPom('org.example','test','1',{cacheDir:root,fetcher}),'<project/>');
 assert.equal(await fetchPom('org.example','test','1',{cacheDir:root,fetcher}),'<project/>');assert.equal(calls,1);
 policy.setForceUpdate(true);
 assert.equal(await fetchPom('org.example','test','1',{cacheDir:root,fetcher}),'<project/>');assert.equal(calls,2);
 assert.equal(await fetchPom('org.example','test','1',{cacheDir:root,offline:true,fetcher:()=>assert.fail('network')}),'<project/>');
});

test('a POM every repository answers 404 for is not asked again within its TTL',async t=>{
 // A project's own modules that Maven Central does not publish (nacos: 13 modules) were asked of
 // every mirror on every scan: the saved 404 was used offline only.
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'vv-absent-pom-'));
 t.after(()=>{policy.setForceUpdate(false);require('../lib/cache/db').closeCacheDbs();fs.rmSync(root,{recursive:true,force:true});});
 const {fetchPom}=require('../lib/codecs/maven/transitive');
 const repos=[{id:'central',url:'https://repo1.maven.org/maven2/',central:true},{id:'mirror',url:'https://mirror.example.test/maven2/'}];
 let calls=0,absent=0;const fetcher=async()=>{calls++;return new Response('',{status:404});};
 const opts={cacheDir:root,repos,fetcher,onAbsentPom:()=>absent++};
 assert.equal(await fetchPom('com.example','internal','1.0',opts),null);
 const first=calls;assert.ok(first>=2);
 assert.equal(await fetchPom('com.example','internal','1.0',opts),null);
 assert.equal(calls,first,'the saved 404 of every repository answers');assert.equal(absent,2,'still reported absent');
 // Another repository set is another question.
 assert.equal(await fetchPom('com.example','internal','1.0',{...opts,repos:[repos[0]]}),null);assert.ok(calls>first);
 // A mixed answer (one mirror failing) is never saved as an absence.
 let mixed=0;const flaky=async url=>{mixed++;return new Response('',{status:String(url).includes('mirror')?503:404});};
 await fetchPom('com.example','other','1.0',{...opts,fetcher:flaky});const once=mixed;
 await fetchPom('com.example','other','1.0',{...opts,fetcher:flaky});assert.ok(mixed>once);
});

test('force-update and offline are rejected together',()=>{
 const r=spawnSync(process.execPath,[path.join(__dirname,'../vigievuln.js'),'scan','.','--offline','--force-update'],{encoding:'utf8'});
 assert.equal(r.status,2);assert.match(r.stderr,/requires an online scan/);
});

test('force-update rechecks a fresh OSV consultation without making the new result stale',async t=>{
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'vv-force-osv-'));
 const store=require('../lib/advisories/store').openAdvisoryStore({cacheDir:root});
 t.after(()=>{policy.setForceUpdate(false);store.close();require('../lib/cache/db').closeCacheDbs();fs.rmSync(root,{recursive:true,force:true});});
 const dep=require('../lib/inventory/dep-record').makeDepRecord({ecosystem:'npm',name:'example',version:'1.0.0'});
 const query={source:'osv',ecosystem:'npm',name:'example',version:'1.0.0'};
 store.commit({queries:[{...query,ids:[],fetchedAt:Date.now()-1000,complete:true}]});
 let calls=0;const warnings=[];const fetcher=async()=>{calls++;return Response.json({results:[{}]});};
 const {queryBatch}=require('../lib/providers/osv/query');
 await queryBatch([dep],{store,fetcher,onWarning:w=>warnings.push(w)});assert.equal(calls,0);
 policy.setForceUpdate(true);
 await queryBatch([dep],{store,fetcher,onWarning:w=>warnings.push(w)});assert.equal(calls,1);
 assert.equal(store.getQuery(query).fresh,true);assert.ok(!warnings.some(w=>w.type==='source-stale'));
});

test('force-update checks the CVE release tag without redownloading an unchanged archive',t=>{
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'vv-force-cve-'));t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
 const lib=path.resolve(__dirname,'../lib');
 const script=`const policy=require(${JSON.stringify(path.join(lib,'cache/policy'))}),db=require(${JSON.stringify(path.join(lib,'cache/db'))}).getCacheDb(),c=require(${JSON.stringify(path.join(lib,'providers/cveproject/download'))}),idx=c.newIndex();idx.meta.builtAt=new Date(Date.now()-10*3600000).toISOString();idx.meta.releaseTag='cve_same';idx.meta.cveCount=0;db.prepare("INSERT INTO cache_snapshots VALUES('cve_lookup',?,1,0,0,?)").run(Date.parse(idx.meta.builtAt),JSON.stringify(idx.meta));let calls=0;require(${JSON.stringify(path.join(lib,'providers'))}).getResource=async(id,type)=>{if(id!=='github'||type!=='cve-release')throw Error('archive downloaded');calls++;return Response.json({tag_name:'cve_same',assets:[{name:'all.zip',browser_download_url:'https://example.test/all.zip'}]})};policy.setForceUpdate(true);c.ensureCveIndex().then(out=>{if(calls!==1||out.meta.builtAt!==idx.meta.builtAt||!out.meta.checkedAt)throw Error('release not revalidated')}).catch(e=>{console.error(e);process.exit(1)})`;
 const r=spawnSync(process.execPath,['-e',script],{cwd:root,env:{...process.env,HOME:root,USERPROFILE:root},encoding:'utf8'});
 assert.equal(r.status,0,r.stderr);
});
