'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),os=require('node:os'),{createHash}=require('node:crypto'),{gzipSync}=require('node:zlib');
const {originOf,applicationOrigins}=require('../lib/system-inventory/android/origin');
const {projectArchive,validateProjection,readLists}=require('../lib/providers/app-indicators/data');
const {LISTS}=require('../lib/providers/app-indicators');
const {assessInventories,incompleteCapabilities}=require('../lib/artifacts/scan');
const {collectSystemTarget}=require('../lib/cli-collect');
const {apk}=require('./fixtures/android/synthetic');
const sha=bytes=>createHash('sha256').update(bytes).digest('hex');
const user='/data/app/~~a==/org.example.app-b==/base.apk';
const device=(name,origin,path=user)=>({name,manager:'android-apk',installEvidence:{path,origin:{installer:null,initiator:null,originator:null,packageSource:0,updatedSystem:false,...origin}}});

test('the origin is what Android recorded; only a store named by something else is contradictory',()=>{
 const of=(origin,path)=>{const r=originOf(device('x',origin,path).installEvidence);return [r.origin,r.by??null,...(r.update?[r.update]:[])];};
 const shell='com.android.shell',play='com.android.vending',galaxy='com.sec.android.app.samsungapps',files='com.google.android.packageinstaller';
 assert.deepEqual(of({},'/system/app/A/A.apk'),['factory',null]);
 assert.deepEqual(of({},'/my_product/app/A/A.apk'),['factory',null]);
 assert.deepEqual(of({installer:play,initiator:play,updatedSystem:true}),['factory-updated','Google Play','google-play']);
 assert.deepEqual(of({installer:play,initiator:play}),['google-play','Google Play']);
 assert.deepEqual(of({installer:galaxy,initiator:galaxy}),['store','Samsung Galaxy Store']);
 // Measured on Android 16: adb install, then adb install -i com.android.vending.
 assert.deepEqual(of({initiator:shell,packageSource:1}),['adb',null]);
 assert.deepEqual(of({installer:play,initiator:shell,packageSource:1}),['contradictory','Google Play']);
 assert.deepEqual(of({installer:files,initiator:files,originator:'com.android.chrome'}),['file','com.android.chrome']);
 assert.deepEqual(of({installer:'org.fdroid.fdroid',initiator:'org.fdroid.fdroid.privileged'}),['alternative','F-Droid']);
 // Another store updated it, a store removed since: the store that started the installation is the fact.
 assert.deepEqual(of({installer:play,initiator:galaxy}),['store','Samsung Galaxy Store']);
 assert.deepEqual(of({initiator:play}),['google-play','Google Play']);
 assert.deepEqual(of({installer:'com.corp.agent',initiator:'com.corp.agent'}),['application','com.corp.agent']);
 assert.deepEqual(of({}),['not-stated',null]);
 // Android 10 and earlier state no initiator: said, not suspected.
 assert.equal(originOf(device('x',{installer:play}).installEvidence).initiatorStated,false);
});
test('factory applications are counted; an update by the maker is not listed, one from outside is',()=>{
 const result=applicationOrigins([device('com.maker.update',{},'/system/app/U.apk'),device('com.maker.mail',{installer:'com.maker.update',initiator:'com.maker.update',updatedSystem:true}),
  device('com.maker.photo',{initiator:'com.android.shell',updatedSystem:true}),device('org.play',{installer:'com.android.vending',initiator:'com.android.vending'})]);
 assert.deepEqual(result.counts,{factory:1,'factory-updated':2,'google-play':1});
 assert.deepEqual(result.outside.map(x=>[x.package,x.origin,x.update]),[['com.maker.photo','factory-updated','adb']]);
});

async function archive(files){
 const pack=require('tar-stream').pack(),chunks=[];for(const [name,body] of Object.entries(files))pack.entry({name:'repo-main/'+name},body);pack.finalize();
 for await(const chunk of pack)chunks.push(chunk);return gzipSync(Buffer.concat(chunks));
}
const stix=entries=>JSON.stringify({type:'bundle',objects:entries.flatMap(([name,description,patterns],n)=>[{type:'malware',id:'malware--'+n,name,description},
 ...patterns.flatMap((pattern,i)=>[{type:'indicator',id:`indicator--${n}-${i}`,pattern},{type:'relationship',relationship_type:'indicates',source_ref:`indicator--${n}-${i}`,target_ref:'malware--'+n}])])});
const H=n=>String(n).repeat(64);
const lists=(stalker,watch,malware)=>({
 echap:{'generated/stalkerware.stix2':stix([['SpyTest','Stalkerware application',[`[file:hashes.sha256='${stalker}']`,"[app:id='org.example.spy']",`[app:cert.sha1='${'1'.repeat(40)}']`]],['KidWatch','Watchware application',[`[file:hashes.sha256='${watch}']`,"[app:id='org.example.kid']"]]])},
 amnesty:{'2020_campaign/sha256.txt':H(3)+'\n','2020_campaign/README.md':'# Technical Report\n'},
 mvt:{'indicators.yaml':'indicators:\n  - name: X\n    references: [https://example.org/report]\n    github: {owner: mvt-project, repo: mvt-indicators, branch: main, path: x/x.stix2}\n',
  'x/x.stix2':stix([['Xspy','IOCs',[`[file:hashes.sha256='${H(4)}']`,`[app:cert.sha256='${H(5)}']`,"[app:id = 'com.x']"]]])},
 eset:{'fake/README.adoc':':toc:\n\n= Fake news -- Indicators of Compromise\n','fake/samples.sha256':malware.toUpperCase()+'\n','fake/samples.sha1':'a'.repeat(40)}});
const fetcherOf=(data,seen=[],fail=[])=>async(url,init)=>{seen.push([String(url),new Headers(init?.headers).get('if-none-match')]);const id=Object.keys(LISTS).find(k=>String(url).includes(LISTS[k].repository));
 if(fail.includes(id))return new Response('',{status:500});
 if(new Headers(init?.headers).get('if-none-match')==='"1"')return new Response(null,{status:304});
 return new Response(await archive(data[id]),{headers:{etag:'"1"'}});};
function setup(t){
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'android-apps-')),root=path.join(dir,'root');
 t.after(()=>{require('../lib/cache/db').closeCacheDbs();require('../lib/providers').configureResourceRoute({proxyUrl:null,hosted:false,fetcher:null});fs.rmSync(dir,{recursive:true,force:true});});
 const put=(name,body)=>{const file=path.join(root,name);fs.mkdirSync(path.dirname(file),{recursive:true});fs.writeFileSync(file,body);};
 put('system/build.prop','ro.build.version.release=14\nro.build.version.sdk=34\nro.build.version.codename=REL\nro.build.version.security_patch=2025-05-05\n');
 return {cacheDir:path.join(dir,'cache'),put,target:{root,kind:'rootfs',metadata:{format:'directory',source:root}}};
}

test('each list keeps file hashes and package names only: certificates are not files',async()=>{
 const data=lists(H(1),H(2),H('a'));
 const mvt=await projectArchive('mvt',await archive(data.mvt));
 assert.deepEqual(Object.keys(mvt.files),[H(4)]);assert.deepEqual(Object.keys(mvt.packages),['com.x']);assert.equal(mvt.names[0].reference,'https://example.org/report');
 const echap=await projectArchive('echap',await archive(data.echap));assert.deepEqual(echap.names.map(n=>n.kind),['stalkerware','watchware']);
 const eset=await projectArchive('eset',await archive(data.eset));assert.deepEqual(eset.names.map(n=>n.name),['Fake news']);assert.ok(eset.files[H('a')]);
 assert.match((await projectArchive('amnesty',await archive(data.amnesty))).names[0].name,/2020_campaign/);
 await assert.rejects(projectArchive('eset',await archive({'README.adoc':'= Moved'})),/no file hash/);
 assert.throws(()=>validateProjection('eset',{...eset,files:{[H('a')]:[9]}}),/record/);
});
test('lists are revalidated, replayed offline, and an old proxy falls back to the source',async t=>{
 const f=setup(t),seen=[],data=lists(H(1),H(2),H('a')),fetcher=fetcherOf(data,seen);
 assert.ok((await readLists({cacheDir:f.cacheDir,fetcher})).every(l=>l.current&&l.data));assert.equal(seen.length,4);
 await readLists({cacheDir:f.cacheDir,fetcher});assert.equal(seen.length,4);
 assert.ok((await readLists({cacheDir:f.cacheDir,fetcher,refresh:true})).every(l=>l.current));assert.ok(seen.slice(4).every(([,etag])=>etag==='"1"'));
 assert.ok((await readLists({cacheDir:f.cacheDir,offline:true,fetcher:()=>assert.fail('offline')})).every(l=>l.current&&l.data));
 require('../lib/providers').configureResourceRoute({proxyUrl:'http://127.0.0.1:9'});
 const through=[];const proxied=await readLists({cacheDir:f.cacheDir+'2',fetcher:async(url,init)=>{if(String(url).startsWith('http://127.0.0.1:9')){through.push(url);return Response.json({error:'invalid resource request'},{status:400});}return fetcher(url,init);}});
 assert.equal(through.length,4);assert.ok(proxied.every(l=>l.data&&!l.error));
});
test('a proxy-only scan states the lists its proxy does not serve; a region keeps the lists of its operators',async t=>{
 const f=setup(t),{proxyOnlyFetch}=require('../lib/scan/source-profile'),{assessAndroidApplications}=require('../lib/artifacts/android-applications'),origin='http://127.0.0.1:9';
 const target={id:'t',distribution:{id:'android'},deps:[{...device('org.example.app',{}),installEvidence:{path:user,files:[{name:'base.apk',sha256:H(9)}]}}]};
 const blocked=proxyOnlyFetch(async()=>Response.json({error:'invalid resource request'},{status:400}),origin);
 require('../lib/providers').configureResourceRoute({proxyUrl:origin,directFallback:false,notify:null,fetcher:blocked});
 const gap=await assessAndroidApplications(target,{cacheDir:f.cacheDir,fetcher:blocked});
 assert.deepEqual([gap.coverage[0].execution,gap.coverage[0].result,gap.coverage[0].kind],['failed','indeterminate','limit']);assert.ok(gap.summary.known.lists.every(l=>l.status==='not-served'));
 require('../lib/providers').configureResourceRoute({proxyUrl:null,fetcher:null});
 const seen=[],eu=await assessAndroidApplications(target,{cacheDir:f.cacheDir,distributionSourceRegion:'eu',fetcher:fetcherOf(lists(H(1),H(2),H('a')),seen)});
 assert.equal(seen.length,2);assert.deepEqual(eu.summary.known.lists.map(l=>l.status),['read','excluded','excluded','read']);assert.equal(eu.coverage[0].execution,'completed');
 assert.equal((await assessAndroidApplications(target,{cacheDir:f.cacheDir,distributionSourceRegion:'us',fetcher:()=>assert.fail()})).coverage[0].execution,'not-applicable');
});
test('a listed file inside a partition image is found, its manifest readable or not',async t=>{
 const f=setup(t),image=require('./helpers/android-image'),{acquireInventories}=require('../lib/artifacts/scan'),{assessAndroidApplications}=require('../lib/artifacts/android-applications');
 const good=apk({packageName:'org.example.spy2'}),odd=Buffer.alloc(5000,3),file=path.join(f.cacheDir,'..','super.img');
 fs.mkdirSync(f.cacheDir,{recursive:true});fs.writeFileSync(file,image.superImage([{name:'system_a',data:image.erofs({'system/build.prop':image.properties('system'),'system/app/S/S.apk':good,'system/app/Odd/Odd.apk':odd})}]));
 const [target]=await acquireInventories(file,{system:true,offline:true,cacheDir:f.cacheDir});
 const result=await assessAndroidApplications(target,{cacheDir:f.cacheDir,fetcher:fetcherOf(lists(sha(good),H(2),sha(odd)))});
 assert.deepEqual(result.matches.map(m=>[m.cve.malicious,m.cve.vendorEvidence.files[0].path]).sort(),[[true,'system/app/Odd/Odd.apk'],[true,'system/app/S/S.apk']]);
});
test('requests are enumerated; a relay that knows them answers the projection alone, read once from the source',async t=>{
 const f=setup(t),{validateResource}=require('../lib/cache/resource/validate'),{createResourceEngine}=require('../lib/cache/resource/engine'),{createCacheStore}=require('../lib/cache/resource/fs-store');
 const ask=params=>({provider:'app-indicators',type:'archive',params});
 for(const list of Object.keys(LISTS))assert.ok(validateResource(ask({list})));
 for(const bad of [{},{list:'other'},{list:'eset',url:'https://example.org'},{list:['eset']}])assert.throws(()=>validateResource(ask(bad)));
 const seen=[],engine=createResourceEngine({store:createCacheStore(path.join(f.cacheDir,'relay')),fetcher:fetcherOf(lists(H(1),H(2),H('a')),seen)});
 const server=require('node:http').createServer(async(req,res)=>{let body='';for await(const c of req)body+=c;engine.handleResource(JSON.parse(body),res).catch(e=>{res.writeHead(502);res.end(e.message);});});
 await new Promise(ok=>server.listen(0,'127.0.0.1',ok));t.after(()=>server.close());
 require('../lib/providers').configureResourceRoute({proxyUrl:`http://127.0.0.1:${server.address().port}`,directFallback:false,notify:null,fetcher:null});
 for(const dir of ['a','b']){const read=await readLists({cacheDir:path.join(f.cacheDir,dir)});assert.ok(read.every(l=>l.data&&l.current&&!l.error),JSON.stringify(read.map(l=>l.error)));}
 assert.equal(seen.length,4);
});
test('an exact file is a malicious finding that blocks; monitoring software and names are only shown',async t=>{
 const f=setup(t),spy=apk({packageName:'org.example.other'}),kid=apk({packageName:'org.example.family'}),renamed=apk({packageName:'org.example.spy',versionCode:9}),broken=Buffer.from('PK not really a zip');
 f.put('data/app/spy/base.apk',spy);f.put('data/app/kid/base.apk',kid);f.put('data/app/renamed/base.apk',renamed);f.put('data/app/broken/base.apk',broken);f.put('system/app/Ok/Ok.apk',apk({packageName:'org.example.ok'}));
 await readLists({cacheDir:f.cacheDir,fetcher:fetcherOf(lists(sha(spy),sha(kid),sha(broken)))});
 const options={cacheDir:f.cacheDir,offline:true,eol:false,enrich:[],publisherAdvisories:false,disableCveProject:true,disableGcve:true,fetcher:()=>assert.fail('offline network')};
 const target=await collectSystemTarget(f.target,options),result=await assessInventories([target],options),artifact=result.artifacts[0],a=artifact.androidApplications;
 const found=result.cveMatches.filter(m=>m.malicious);
 assert.deepEqual(found.map(m=>[m.cve.id,m.dep.name]).sort(),[['MALWARE:fake','data/app/broken/base.apk'],['STALKERWARE:SpyTest','org.example.other']]);
 assert.match(found.find(m=>/^STALK/.test(m.cve.id)).cve.description,/stopstalkerware/);
 assert.deepEqual(a.known.exact.map(x=>x.kind).sort(),['malware','stalkerware','watchware']);
 assert.deepEqual(a.known.names.map(x=>[x.package,x.listed[0].name]),[['org.example.spy','SpyTest']]);
 assert.deepEqual(a.counts,{factory:1,'not-stated':3});
 const doc=require('../lib/reports/json-export').buildFindings({...result,projectInfo:{artifacts:result.artifacts}});
 assert.equal(doc.summary.malicious,2);assert.equal(doc.artifacts[0].androidApplications.known.lists.length,4);
 assert.deepEqual(doc.remediation.owners.flatMap(o=>o.exceptions).filter(e=>e.reason==='known-malicious-application').length,2);
 // The update of the system closes its own vulnerabilities, not a malicious application.
 const {buildReportModel}=require('../lib/reports/model'),owners=doc.remediation.owners.map(o=>({...o,changes:[{id:'rem-x',ownerId:o.id,kind:'android-update',component:'Android system update',target:'2025-06-01',targetStatus:'latest-known',components:[]}]}));
 const actions=buildReportModel([{...doc,remediation:{...doc.remediation,owners}}]).core.actions;
 assert.ok(actions.filter(x=>x.kind==='android-update').every(x=>x.f.length===0));
 assert.deepEqual(actions.filter(x=>x.exception==='known-malicious-application').map(x=>[x.comp,x.f.length]).sort(),[['data/app/broken/base.apk',1],['org.example.other',1]]);
 assert.ok(!incompleteCapabilities(result,['advisories']).some(g=>/malicious/.test(JSON.stringify(g))));
});
test('a list that cannot be read leaves the check partial, never clean',async t=>{
 const f=setup(t),{assessAndroidApplications}=require('../lib/artifacts/android-applications');
 const target={id:'t',distribution:{id:'android'},deps:[{...device('org.example.app',{}),installEvidence:{path:user,files:[{name:'base.apk',sha256:H(9)}]}}]};
 const run=(fail,offline)=>assessAndroidApplications(target,{cacheDir:f.cacheDir+fail.length+!!offline,offline,fetcher:fetcherOf(lists(H(1),H(2),H('a')),[],fail)});
 const clean=(await run([])).coverage[0];assert.deepEqual([clean.execution,clean.result],['completed','no-match']);
 const partial=(await run(['eset'])).coverage[0];assert.deepEqual([partial.execution,partial.result,partial.kind],['partial','indeterminate','failure']);assert.match(partial.reason,/ESET/);
 const none=await run([],true);assert.equal(none.coverage[0].execution,'failed');assert.equal(none.coverage[0].savedData.state,'missing');
 assert.equal(require('../lib/freshness/from-scan').checkRole(none.coverage[0],true).role,'failure');
});

// ---- After the independent review of 2027-01-02 ----
test('a list entry withdrawn by its author, expired, or only related to a malware decides nothing', async () => {
 const { projectArchive } = require('../lib/providers/app-indicators/data'), hash = n => String(n).repeat(64);
 const indicator = (n, extra = {}) => ({ type: 'indicator', id: 'indicator--' + n, pattern: `[file:hashes.'SHA-256' = '${hash(n)}']`, ...extra });
 const relation = (n, type = 'indicates') => ({ type: 'relationship', relationship_type: type, source_ref: 'indicator--' + n, target_ref: 'malware--1' });
 const objects = [{ type: 'malware', id: 'malware--1', name: 'Synthetic' }, indicator(1), relation(1), indicator(2, { revoked: true }), relation(2),
  indicator(3, { valid_until: '2020-01-01T00:00:00Z' }), relation(3), indicator(4), relation(4, 'related-to'), indicator(5, { valid_until: '2999-01-01T00:00:00Z' }), relation(5)];
 const pack = require('tar-stream').pack(), parts = [];
 pack.entry({ name: 'repo/generated/stalkerware.stix2' }, JSON.stringify({ type: 'bundle', objects })); pack.finalize();
 for await (const part of pack) parts.push(part);
 const projection = await projectArchive('echap', require('node:zlib').gzipSync(Buffer.concat(parts)));
 assert.deepEqual(Object.keys(projection.files).sort(), [hash(1), hash(5)]);
});
test('the splits of an application on adopted storage belong to it', () => {
 const { filesOf } = require('../lib/system-inventory/android/applications'), folder = '/mnt/expand/3f2a/app/~~x==/org.example-1/';
 const files = new Map([[folder + 'base.apk', 'a'], [folder + 'split_fr.apk', 'b'], ['/system/app/A/A.apk', 'c'], ['/system/app/A/B.apk', 'd']]);
 assert.deepEqual(filesOf(folder + 'base.apk', files).map(f => f.name), ['base.apk', 'split_fr.apk']);
 assert.deepEqual(filesOf('/system/app/A/A.apk', files).map(f => f.name), ['A.apk']);
});
test('two scans of a device: a new folder is the same finding; older data or files without a hash resolve nothing', () => {
 const { diffFindings } = require('../lib/findings/diff');
 for (const [source, collector] of [['CVEProject', 'cve-record-android-application'], ['app-indicators', 'android-known-malicious']]) {
  const doc = (id, date, found, folder = 'aaa', extra = {}) => ({ verification: { state: 'complete', units: [] },
   cve: found ? [{ id: 'X-1', source, dep: { manager: 'android-apk', ecosystem: 'system', coord: 'org.example.app', version: '1.0', artifactPath: `/data/app/${folder}/base.apk`, artifactTargetId: id } }] : [],
   artifacts: [{ id, metadata: { acquisition: { kind: 'adb-server', serial: 'X' } }, distribution: { id: 'android' }, components: [{ name: 'org.example.app', version: '1.0' }],
    coverage: [{ product: 'org.example.app', collector, source, execution: 'completed', fetchedAt: Date.parse(date), capability: 'advisories', ...extra }] }] });
  const count = next => { const { cve } = diffFindings(doc('p', '2026-01-01', true), next); return [cve.added.length, cve.removed.length, cve.unchanged.length, cve.unassessed.length]; };
  assert.deepEqual(count(doc('q', '2026-02-01', true, 'bbb')), [0, 0, 1, 0]);
  assert.deepEqual(count(doc('q', '2025-01-01', false)), [0, 0, 0, 1]);
  assert.deepEqual(count(doc('q', '2026-02-01', false)), [0, 1, 0, 0]);
  if (source === 'app-indicators') assert.deepEqual(count(doc('q', '2026-02-01', false, 'aaa', { withoutHash: 1 })), [0, 0, 0, 1]);
 }
});
test('a device none of whose checks could be made is "nothing checked"; one check is enough', () => {
 const { fromScan } = require('../lib/freshness/from-scan'), { buildVerification } = require('../lib/freshness/verification');
 const check = (collector, execution) => ({ collector, execution, capability: 'advisories', artifactTargetId: 'd' });
 const state = (...coverage) => buildVerification({ ...fromScan({ coverage, offline: true }), offline: true }).nothingChecked;
 assert.equal(state(check('android-security-updates', 'failed'), check('android-known-malicious', 'failed')), true);
 assert.equal(state(check('android-security-updates', 'completed'), check('android-known-malicious', 'failed')), false);
 assert.equal(state(), false);
});
test('a file the device could not read is said: the others are still compared, and the application is not called complete', async () => {
 const { parseFiles, filesOf } = require('../lib/system-inventory/android/applications'), a = 'a'.repeat(64), b = 'b'.repeat(64);
 const files = parseFiles([`${a}  /data/app/x/base.apk`, 'unreadable  /data/app/x/base.apk', 'unreadable  /data/app/x/split_fr.apk', `${b}  /system/app/A/A.apk`, 'unreadable  /system/empty/*.apk'].join('\n'));
 assert.deepEqual(filesOf('/data/app/x/base.apk', files), [{ name: 'base.apk', sha256: a }, { name: 'split_fr.apk', sha256: null }]);
 assert.throws(() => parseFiles('unreadable  /data/app/x/base.apk'), /Empty/);
 assert.deepEqual(filesOf('/product/app/M/M.apk', new Map([['/product/app/M/M.apk', a], ['/product/app/M/split_hdpi.apk', b], ['/product/app/M/Other.apk', b]])).map(f => f.name), ['M.apk', 'split_hdpi.apk']);
});
test('a long heading of a published list is read at once', async () => {
 const { projectArchive } = require('../lib/providers/app-indicators/data'), pack = require('tar-stream').pack(), parts = [];
 for (const [folder, heading] of [['one', 'Report ' + '-'.repeat(60) + ' Indicators of interest'], ['two', 'Operation X — Indicators of Compromise']]) {
  pack.entry({ name: `repo/${folder}/README.md` }, `# ${heading}\n`); pack.entry({ name: `repo/${folder}/samples.sha256` }, folder[0].replace('o', 'a').replace('t', 'b').repeat(64) + '\n');
 }
 pack.finalize(); for await (const part of pack) parts.push(part);
 const start = performance.now(), projection = await projectArchive('eset', require('node:zlib').gzipSync(Buffer.concat(parts)));
 assert.ok(performance.now() - start < 1000); assert.equal(projection.names[1].name, 'Operation X');
});

test('what a comparison rests on: the list that named the file, and the hash of this application', () => {
 const { diffFindings } = require('../lib/findings/diff'), at = Date.parse;
 const doc = (id, found, lists, extra = {}) => ({ verification: { state: 'complete', units: [] },
  cve: found ? [{ id: 'X-1', source: 'app-indicators', vendorEvidence: { list: 'A' }, dep: { manager: 'android-apk', ecosystem: 'system', coord: 'org.example.app', version: '1.0', artifactTargetId: id } }] : [],
  artifacts: [{ id, metadata: { acquisition: { kind: 'adb-server', serial: 'X' } }, distribution: { id: 'android' }, components: [{ name: 'org.example.app', version: '1.0' }],
   coverage: [{ collector: 'android-known-malicious', source: 'app-indicators', execution: 'completed', capability: 'advisories', fetchedAt: Math.min(...Object.values(lists)), listDates: lists, ...extra }] }] });
 const before = doc('p', true, { A: at('2026-10-10'), B: at('2026-09-10') }), count = next => { const { cve } = diffFindings(before, next); return [cve.removed.length, cve.unassessed.length]; };
 assert.deepEqual(count(doc('q', false, { A: at('2026-10-01'), B: at('2026-09-10') })), [0, 1]);
 assert.deepEqual(count(doc('q', false, { A: at('2026-10-11'), B: at('2026-09-01') })), [1, 0]);
 assert.deepEqual(count(doc('q', false, { A: at('2026-10-11') }, { withoutHash: 1, withoutHashNames: ['org.example.other'] })), [1, 0]);
 assert.deepEqual(count(doc('q', false, { A: at('2026-10-11') }, { withoutHash: 1, withoutHashNames: ['org.example.app'] })), [0, 1]);
});
test('a check of a device older than the limit the user set makes the report partial', () => {
 const { fromScan } = require('../lib/freshness/from-scan'), { buildVerification } = require('../lib/freshness/verification'), P = require('../lib/freshness/policy');
 const coverage = [{ collector: 'android-security-updates', source: 'android', execution: 'completed', capability: 'advisories', artifactTargetId: 'd', fetchedAt: Date.parse('2023-01-01') }];
 const state = options => buildVerification({ policy: P.resolve(options), ...fromScan({ coverage, offline: true }), offline: true });
 assert.equal(state({ preset: 'offline' }).state, 'complete'); assert.match(state({ preset: 'offline' }).asOf, /^2023/);
 const limited = state({ preset: 'offline', maxAge: 'advisories=1d' });
 assert.equal(limited.state, 'partial'); assert.equal(limited.unverified[0].cause, 'expired');
});
test('indicators: the last revision of an object counts, and one not valid yet does not', async () => {
 const { projectArchive } = require('../lib/providers/app-indicators/data'), hash = c => c.repeat(64);
 const indicator = (id, c, extra = {}) => ({ type: 'indicator', id, pattern: `[file:hashes.'SHA-256' = '${hash(c)}']`, modified: '2024-01-01T00:00:00Z', ...extra }), link = id => ({ type: 'relationship', id: 'r' + id, relationship_type: 'indicates', source_ref: id, target_ref: 'm' });
 const pack = require('tar-stream').pack(), parts = [];
 pack.entry({ name: 'repo/generated/stalkerware.stix2' }, JSON.stringify({ objects: [{ type: 'malware', id: 'm', name: 'Synthetic' }, indicator('1', 'a'), link('1'),
  indicator('2', 'b', { modified: '2025-01-01T00:00:00Z', revoked: true }), indicator('2', 'b'), link('2'), indicator('3', 'c', { valid_from: '2999-01-01T00:00:00Z' }), link('3')] }));
 pack.finalize(); for await (const part of pack) parts.push(part);
 assert.deepEqual(Object.keys((await projectArchive('echap', require('node:zlib').gzipSync(Buffer.concat(parts)))).files), [hash('a')]);
});
