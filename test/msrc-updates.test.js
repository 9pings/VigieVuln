'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path');
const {assessWindowsUpdates}=require('../lib/providers/msrc/updates');
const {projectIndex,projectDocument,compare,NAMESPACE,PROJECTION_RULE}=require('../lib/providers/msrc/data');
const provider=require('../lib/providers/msrc');
const fixture=id=>JSON.parse(fs.readFileSync(path.join(__dirname,'fixtures/msrc',id+'.json'),'utf8'));
const distribution=(revision=9300,installationType='Server')=>({id:'windows',versionId:'10.0.17763.'+revision,name:'Windows Server 2019',installationType});
function memory(){const data=new Map();return {data,get:(ns,key)=>data.get(ns+':'+key),put(ns,key,value){data.set(ns+':'+key,{value:structuredClone(value)});},delete:(ns,key)=>data.delete(ns+':'+key)};}
const product=(id='p',name='Windows Server 2019')=>({ProductID:id,Value:name});
const remediation=(build,id='p',kb='5000001')=>({Type:2,SubType:'Security Update',ProductID:[id],FixedBuild:build,Description:{Value:kb},URL:'https://support.microsoft.com/help/'+kb});
const vulnerability=(id,remediations,extra={})=>({CVE:id,Title:{Value:id+' title'},Remediations:remediations,Threats:[],CVSSScoreSets:[],...extra});
function synthetic(id,date,products=[],vulnerabilities=[]){const entry={ID:id,Alias:id,DocumentTitle:id,InitialReleaseDate:date,CurrentReleaseDate:date,CvrfUrl:'https://api.msrc.microsoft.com/cvrf/v3.0/cvrf/'+id};return {entry,document:{DocumentTitle:{Value:id},DocumentTracking:{InitialReleaseDate:date,CurrentReleaseDate:date},ProductTree:{FullProductName:products},Vulnerability:vulnerabilities}};}
function source(records){const repository=memory(),calls=[];return {repository,calls,options:{cacheRepository:repository,fetchResource:async(type,params)=>{calls.push({type,params});return Response.json(type==='index'?{value:records.map(x=>x.entry)}:records.find(x=>x.entry.CvrfUrl===params.url).document);}}};}
function fixtures(){const index=fixture('updates');return index.value.filter(x=>['Dec-2026','2026-Oct','2026-Nov'].includes(x.ID)).map(entry=>({entry,document:fixture(entry.ID)}));}
test('index uses release dates, supports both spellings and validates source URLs',()=>{
 assert.deepEqual(projectIndex(fixture('updates')).value.map(x=>x.ID),['Dec-2026','2026-Nov','2026-Oct','2026-Sep','2025-Dec','2016-Jan']);
 assert.equal(provider.build('index',{}).url,'https://api.msrc.microsoft.com/cvrf/v3.0/updates');
 const entry=fixture('updates').value.at(-1),request=provider.build('document',{url:entry.CvrfUrl,revision:entry.CurrentReleaseDate});assert.equal(request.url,entry.CvrfUrl);assert.equal(request.init.headers.Accept,'application/json');
 for(const url of ['http://api.msrc.microsoft.com/cvrf/v3.0/cvrf/Dec-2026','https://evil.example/Dec-2026',entry.CvrfUrl+'?x=1',entry.CvrfUrl+'/../updates'])assert.throws(()=>provider.build('document',{url,revision:entry.CurrentReleaseDate}));
 assert.throws(()=>projectIndex({value:[{...entry,CvrfUrl:'file:///etc/passwd'}]}));assert.equal(compare('10.0.17763.999','10.0.17763.1000'),-1);
});
test('projection keeps only Windows records and bounded fields, including hotpatches',()=>{
 const raw=fixture('2026-Nov'),reduced=projectDocument(raw);assert.ok(JSON.stringify(reduced).length<JSON.stringify(raw).length);
 assert.ok(reduced.ProductTree.FullProductName.every(p=>p.Value.startsWith('Windows')));assert.ok(!JSON.stringify(reduced).includes('22220'));assert.equal(reduced.DocumentPublisher,undefined);assert.equal(reduced.Vulnerability[0].ProductStatuses,undefined);
 assert.ok(reduced.Vulnerability[0].Remediations.some(r=>r.SubType==='Security Hotpatch Update'));assert.deepEqual(projectDocument(reduced),reduced);
});
test('9300 includes October CVE fixed only in November, groups by update, and walks December first',async()=>{
 const s=source(fixtures()),r=await assessWindowsUpdates(distribution(),s.options);
 assert.equal(r.status,'missing-updates');assert.equal(r.product.id,'11571');assert.equal(r.matches.length,7);assert.equal(new Set(r.matches.map(x=>x.id)).size,7);
 assert.deepEqual(r.missingUpdates.map(u=>[u.kb,u.fixedBuild,u.cves]),[['5131085','10.0.17763.9487',4],['5126651','10.0.17763.9376',3]]);
 const late=r.matches.find(x=>x.id==='CVE-2026-111497');assert.equal(late.document.id,'2026-Oct');assert.equal(late.fixedBuild,'10.0.17763.9487');
 const critical=r.matches.find(x=>x.id==='CVE-2026-109459');assert.equal(critical.severity,'Critical');assert.equal(critical.cvss.baseScore,8.1);assert.equal(critical.exploited,null);assert.equal(critical.publiclyDisclosed,null);assert.equal(critical.releaseDate,null);
 assert.deepEqual(r.consulted.documents.map(x=>x.id),['Dec-2026','2026-Nov','2026-Oct']);assert.equal(r.consulted.from,'2026-10-13T07:00:00Z');assert.equal(r.consulted.to,'2026-12-03T08:00:00Z');
 assert.equal(r.missingUpdates[0].released,'2026-11-10T08:00:00Z');assert.equal(r.product.lastUpdate.fixedBuild,'10.0.17763.9487');assert.equal(r.coverage[0].execution,'completed');
});
test('Server Core and Nano use their data product, Server stays distinct',async()=>{
 for(const type of ['Server','Server Core','Nano Server']){const r=await assessWindowsUpdates(distribution(9300,type),source(fixtures()).options);assert.equal(r.product.id,type==='Server'?'11571':'11572');assert.equal(r.product.approximation,type==='Nano Server'?'nano-server':undefined);assert.equal(r.matches.length,7);}
});
test('installed cumulative builds and newer real Server images have no missing fixes',async()=>{
 for(const revision of [9487,9625]){const r=await assessWindowsUpdates(distribution(revision),source(fixtures()).options);assert.equal(r.status,'up-to-date');assert.deepEqual(r.matches,[]);assert.equal(r.coverage[0].execution,'completed');}
 const r=await assessWindowsUpdates({...distribution(),name:'Windows Server 2022',versionId:'10.0.20348.6019'},source(fixtures()).options);assert.equal(r.status,'up-to-date');assert.equal(r.product.id,'11923');
});
test('unknown build and ambiguous installation remain unknown, with build-family evidence',async()=>{
 let r=await assessWindowsUpdates({...distribution(),versionId:'10.0.99999.1'},source(fixtures()).options);assert.equal(r.status,'unknown-product');assert.match(r.warnings.at(-1).message,/No fixes.*99999.*old or unsupported/);assert.equal(r.coverage[0].result,'indeterminate');
 r=await assessWindowsUpdates({...distribution(),installationType:undefined},source(fixtures()).options);assert.equal(r.status,'unknown-product');assert.match(r.warnings.at(-1).message,/knows Windows build family/);
 r=await assessWindowsUpdates({...distribution(),versionId:'10.0.17763'},source(fixtures()).options);assert.equal(r.status,'unavailable');assert.equal(r.consulted.documents.length,0);
});
test('client products resolve by build and architecture, never by a hard-coded product ID',async()=>{
 const records=[synthetic('2026-Nov','2026-11-10T00:00:00Z',[product('x','Windows 11 Version 24H2 for x64-based Systems'),product('a','Windows 11 Version 24H2 for ARM64-based Systems')],[vulnerability('CVE-2026-1000',[remediation('10.0.26100.9974','x'),remediation('10.0.26100.9974','a')])])];
 const d={id:'windows',versionId:'10.0.26100.9000',installationType:'Client'};
 assert.equal((await assessWindowsUpdates(d,source(records).options)).status,'unknown-product');
 const r=await assessWindowsUpdates({...d,architecture:'amd64'},source(records).options);assert.equal(r.product.id,'x');assert.equal(r.status,'missing-updates');
});
test('several servicing branches are missing below all, installed above all, indeterminate between',async()=>{
 const builds=['10.0.26100.9974','10.0.26100.9911','10.0.26100.33822','10.0.26100.33730'];
 const records=[synthetic('2026-Nov','2026-11-10T00:00:00Z',[product('branch','Windows Server 2025')],[vulnerability('CVE-2026-1000',builds.map((b,i)=>remediation(b,'branch','500000'+i)))])];
 for(const [revision,status] of [[9000,'missing-updates'],[10000,'unavailable'],[40000,'up-to-date']]){
  const r=await assessWindowsUpdates({...distribution(),versionId:'10.0.26100.'+revision},source(records).options);assert.equal(r.status,status);
  if(revision===10000){assert.equal(r.matches.length,0);assert.equal(r.indeterminate.length,1);assert.equal(r.indeterminate[0].fixedBuild,null);assert.deepEqual(r.indeterminate[0].fixedBuilds,builds);assert.equal(r.coverage[0].execution,'partial');}
  if(revision===9000){assert.equal(r.matches.length,1);assert.equal(r.matches[0].fixes.length,4);assert.equal(r.missingUpdates.length,4);}
 }
});
test('missing fixed builds affect only the selected product; Windows application updates are excluded',async()=>{
 const records=[synthetic('2026-Nov','2026-11-10T00:00:00Z',[product(),product('old','Windows 7'),product('app','Windows Admin Center')],[vulnerability('CVE-2026-1000',[remediation('10.0.17763.9200')]),vulnerability('CVE-2026-1001',[{Type:2,ProductID:['old']},remediation('2.0','app')])])];
 const r=await assessWindowsUpdates(distribution(),source(records).options);assert.equal(r.status,'up-to-date');
 records[0].document.Vulnerability.push(vulnerability('CVE-2026-1002',[{Type:2,ProductID:['p']}]));
 const unknown=await assessWindowsUpdates(distribution(),source(records).options);assert.equal(unknown.status,'unavailable');assert.equal(unknown.indeterminate[0].id,'CVE-2026-1002');assert.match(unknown.indeterminate[0].reason,/without a comparable fixed build/);
 const newer=synthetic('2026-Dec','2026-12-01T00:00:00Z',[product()],[vulnerability('CVE-2026-1000',[{Type:2,ProductID:['p']}])]);
 const discoveredLater=await assessWindowsUpdates(distribution(),source([newer,records[0]]).options);assert.equal(discoveredLater.status,'unavailable');assert.ok(discoveredLater.indeterminate.some(v=>v.id==='CVE-2026-1000'));
});
test('metadata stays product scoped; deduplication retains newest evidence and counts exploitation',async()=>{
 const p=[product()],v=vulnerability('CVE-2026-1000',[remediation('10.0.17763.9400')],{ReleaseDate:'2026-10-01T00:00:00Z',Threats:[{Type:3,ProductID:['p'],Description:{Value:'Important'}},{Type:1,ProductID:['p'],Description:{Value:'Publicly Disclosed:No;Exploited:Yes;Latest Software Release:Exploitation More Likely'}},{Type:3,ProductID:['other'],Description:{Value:'Critical'}}],CVSSScoreSets:[{ProductID:['p'],BaseScore:7.8,Vector:'CVSS:3.1/AV:L'},{ProductID:['other'],BaseScore:10,Vector:'other'}]});
 const records=[synthetic('2026-Nov','2026-11-10T00:00:00Z',p,[v]),synthetic('2026-Oct','2026-10-13T00:00:00Z',p,[v])];
 const r=await assessWindowsUpdates(distribution(),source(records).options);assert.equal(r.matches.length,1);assert.equal(r.matches[0].severity,'Important');assert.equal(r.matches[0].cvss.baseScore,7.8);assert.equal(r.matches[0].exploited,true);assert.equal(r.matches[0].publiclyDisclosed,false);assert.equal(r.missingUpdates[0].exploited,1);assert.equal(r.missingUpdates[0].maxSeverity,'Important');
});
test('conflicting duplicate CVEs across guides never produce a clean or guessed assessment',async()=>{
 for(const revisions of [[9200,9400],[9400,9200]]){
  const records=revisions.map((revision,i)=>synthetic('guide-'+i,`2026-${11-i}-01T00:00:00Z`,[product()],[vulnerability('CVE-2026-1000',[remediation('10.0.17763.'+revision)])]));
  const r=await assessWindowsUpdates(distribution(),source(records).options);assert.equal(r.status,'unavailable');assert.equal(r.matches.length,0);assert.equal(r.indeterminate.length,1);assert.match(r.indeterminate[0].reason,/guides disagree/);
 }
});
test('9000 walks beyond installed boundary, resets on an older guide with a future fix, caps explicitly',async()=>{
 const records=fixtures();for(let month=9;month>=1;month--){const m=String(month).padStart(2,'0');records.push(synthetic('month-'+m,`2026-${m}-01T00:00:00Z`,[product('11571')],[vulnerability('CVE-2026-200'+month,[remediation('10.0.17763.'+(month===7?9500:8900),'11571')])]));}
 const s=source(records),r=await assessWindowsUpdates(distribution(9000),s.options);assert.equal(r.status,'missing-updates');assert.equal(r.consulted.documents.at(-1).id,'month-04');assert.ok(r.matches.some(m=>m.id==='CVE-2026-2007'));assert.equal(r.coverage[0].execution,'completed');
 const cap=await assessWindowsUpdates(distribution(9000),{...source(records).options,msrcMaxDocuments:3});assert.equal(cap.consulted.documents.length,3);assert.ok(cap.warnings.some(w=>/maximum.*still finding missing fixes.*lower bound/.test(w.message)));assert.equal(cap.coverage[0].execution,'partial');
});
test('empty Windows months cannot establish the installed boundary or hide an older product',async()=>{
 const records=Array.from({length:5},(_,i)=>synthetic('empty-'+i,`2026-${String(12-i).padStart(2,'0')}-01T00:00:00Z`));
 records.push(synthetic('old','2026-06-01T00:00:00Z',[product()],[vulnerability('CVE-2026-1000',[remediation('10.0.17763.9200')])]));
 const r=await assessWindowsUpdates(distribution(),source(records).options);assert.equal(r.consulted.documents.length,6);assert.equal(r.status,'up-to-date');assert.deepEqual(r.product.lastUpdate,{fixedBuild:'10.0.17763.9200',released:'2026-06-01T00:00:00Z'});assert.match(r.warnings.at(-1).message,/newest guides.*last observed update/);
 const empty=await assessWindowsUpdates(distribution(),source(records.slice(0,5)).options);assert.equal(empty.status,'unknown-product');assert.equal(empty.consulted.documents.length,5);
});
test('an old build reads every guide since its product first had fixes, and no further',async()=>{
 // 45 monthly guides: 40 hold a fix for the product, the 5 older ones only fixes of another Windows product.
 const month=i=>new Date(Date.UTC(2026,11-i,1)).toISOString();
 const records=Array.from({length:45},(_,i)=>i<40?synthetic('guide-'+i,month(i),[product()],[vulnerability('CVE-2026-'+(1000+i),[remediation('10.0.17763.'+(9400-i*10))])])
  :synthetic('guide-'+i,month(i),[product('other','Windows Server 2016')],[vulnerability('CVE-2026-'+(1000+i),[remediation('10.0.14393.9000','other')])]));
 for(const revision of [0,1,8000]){
  const s=source(records),r=await assessWindowsUpdates(distribution(revision),s.options);
  assert.equal(r.status,'missing-updates');assert.equal(r.matches.length,40);assert.equal(r.missingUpdates.length,40);
  assert.equal(r.consulted.documents.length,43);assert.equal(s.calls.length,44);assert.equal(r.coverage[0].execution,'completed');assert.ok(!r.warnings.some(w=>/lower bound/.test(w.message)));
 }
 // An absurdly high revision has every fix installed: the boundary is the newest guide.
 const high=await assessWindowsUpdates(distribution(4294967295),source(records).options);assert.equal(high.status,'up-to-date');assert.equal(high.consulted.documents.length,4);
 // A walk to the end of the index is not a lower bound either.
 const all=await assessWindowsUpdates(distribution(0),source(records.slice(0,40)).options);assert.equal(all.consulted.documents.length,40);assert.equal(all.coverage[0].execution,'completed');
});
test('unknown, mismatched and ambiguous products stop discovery early; empty guides are read to the end of the index',async()=>{
 const month=i=>new Date(Date.UTC(2026,11-i,1)).toISOString();
 const records=Array.from({length:40},(_,i)=>synthetic('guide-'+i,month(i),[product(),product('core','Windows Server 2019 (Server Core installation)')],[vulnerability('CVE-2026-'+(1000+i),[remediation('10.0.17763.9400'),remediation('10.0.17763.9400','core')])]));
 const ambiguous=await assessWindowsUpdates({...distribution(),installationType:undefined},source(records).options);
 assert.equal(ambiguous.status,'unknown-product');assert.equal(ambiguous.consulted.documents.length,1);assert.match(ambiguous.warnings.at(-1).message,/unambiguous product/);
 const client=await assessWindowsUpdates({...distribution(),installationType:'Client'},source(records).options);
 assert.equal(client.status,'unknown-product');assert.equal(client.consulted.documents.length,3);
 const empty=Array.from({length:40},(_,i)=>synthetic('empty-'+i,month(i)));
 const r=await assessWindowsUpdates(distribution(),source(empty).options);assert.equal(r.status,'unknown-product');assert.equal(r.consulted.documents.length,40);assert.ok(!r.warnings.some(w=>/lower bound/.test(w.message)));
});
test('three consecutive unreadable guides end the walk as a lower bound, online and offline',async()=>{
 const month=i=>new Date(Date.UTC(2026,11-i,1)).toISOString();
 const records=Array.from({length:40},(_,i)=>synthetic('guide-'+i,month(i),[product()],[vulnerability('CVE-2026-'+(1000+i),[remediation('10.0.17763.9400')])]));
 const s=source(records),fetchResource=async(type,params)=>type==='index'||params.url.endsWith('/guide-0')||params.url.endsWith('/guide-2')?s.options.fetchResource(type,params):new Response('',{status:503});
 const r=await assessWindowsUpdates(distribution(),{...s.options,fetchResource});
 assert.deepEqual(r.consulted.documents.map(d=>d.status),['consulted','unavailable','consulted','unavailable','unavailable','unavailable']);
 assert.equal(r.matches.length,2);assert.equal(r.coverage[0].execution,'partial');assert.ok(r.warnings.some(w=>/stopped after 3 consecutive guides could not be read.*lower bound/.test(w.message)));
 const offline=await assessWindowsUpdates(distribution(),{cacheRepository:s.repository,offline:true});assert.equal(offline.consulted.documents.length,6);assert.ok(offline.warnings.some(w=>/lower bound/.test(w.message)));
});
test('malformed documents are reported individually, never silently clean',async()=>{
 const records=fixtures();records.find(r=>r.entry.ID==='2026-Nov').document={error:'broken'};
 const r=await assessWindowsUpdates(distribution(9625),source(records).options);assert.equal(r.status,'unavailable');assert.equal(r.coverage[0].execution,'partial');assert.match(r.warnings[0].message,/2026-Nov.*Invalid MSRC/);assert.equal(r.consulted.documents.length,3);assert.equal(r.consulted.documents[1].status,'unavailable');
 const broken=fixture('2026-Nov');broken.Vulnerability[0].Remediations.find(r=>r.FixedBuild==='10.0.17763.9487').FixedBuild='1.000';
 // A fix whose "build" is not one (Microsoft writes "1.000" for some rollups) names no build: the record is kept without it.
 const kept=projectDocument(broken);assert.equal(kept.Projection.skippedVulnerabilities,0);assert.ok(!JSON.stringify(kept.Vulnerability[0]).includes('1.000'));
 for(const d of [{}, {...fixture('2026-Oct'),Vulnerability:{}}, {...fixture('2026-Oct'),ProductTree:{} }])assert.throws(()=>projectDocument(d));
});
test('offline replay uses only projected repository entries, and absent cache is unavailable',async()=>{
 const s=source(fixtures()),online=await assessWindowsUpdates(distribution(),s.options),offline=await assessWindowsUpdates(distribution(),{cacheRepository:s.repository,offline:true,forceUpdate:true,fetchResource:()=>assert.fail('network')});
 assert.deepEqual(offline,online);const cached=[...s.repository.data.entries()].filter(([k])=>k.includes(':document:'));assert.equal(cached.length,3);assert.ok(cached.every(([,v])=>!JSON.stringify(v.value.data).includes('DocumentPublisher')));
 const absent=await assessWindowsUpdates(distribution(),{cacheRepository:memory(),offline:true,fetchResource:()=>assert.fail('network')});assert.equal(absent.status,'unavailable');assert.equal(absent.coverage[0].execution,'not-run');assert.match(absent.warnings[0].message,/offline/);
});
test('a missing offline document never becomes an empty successful consultation',async()=>{
 const s=source(fixtures());await assessWindowsUpdates(distribution(9625),s.options);const url=fixtures().find(x=>x.entry.ID==='2026-Nov').entry.CvrfUrl;s.repository.delete(NAMESPACE,'document:'+url);
 const r=await assessWindowsUpdates(distribution(9625),{cacheRepository:s.repository,offline:true,fetchResource:()=>assert.fail('network')});assert.equal(r.status,'unavailable');assert.equal(r.consulted.documents[1].status,'unavailable');assert.ok(r.warnings.some(w=>w.message.includes('No MSRC document cached')));
});
test('index TTL and revised CurrentReleaseDate revalidate past documents; force and refresh bypass local cache',async()=>{
 const records=fixtures(),s=source(records);await assessWindowsUpdates(distribution(),s.options);assert.equal(s.calls.length,4);await assessWindowsUpdates(distribution(),s.options);assert.equal(s.calls.length,4);
 const saved=s.repository.get(NAMESPACE,'index').value;saved.fetchedAt-=5*3600000;s.repository.put(NAMESPACE,'index',saved);
 const old=records.find(r=>r.entry.ID==='2026-Oct');old.entry.CurrentReleaseDate='2026-12-14T01:00:00Z';
 await assessWindowsUpdates(distribution(),s.options);assert.equal(s.calls.length,6);assert.equal(s.calls.at(-1).params.url,old.entry.CvrfUrl);assert.equal(s.calls.at(-1).params.revision,old.entry.CurrentReleaseDate);
 await assessWindowsUpdates(distribution(),{...s.options,refresh:true});assert.equal(s.calls.length,10);await assessWindowsUpdates(distribution(),{...s.options,forceUpdate:true});assert.equal(s.calls.length,14);
});
test('failed refresh and stale offline document revisions retain evidence with incomplete coverage',async()=>{
 const s=source(fixtures());await assessWindowsUpdates(distribution(9625),s.options);
 const failed=await assessWindowsUpdates(distribution(9625),{...s.options,forceUpdate:true,fetchResource:async()=>new Response('',{status:503})});assert.equal(failed.status,'unavailable');assert.equal(failed.coverage[0].execution,'partial');assert.ok(failed.warnings.some(w=>w.message.includes('503')));
 const replay=await assessWindowsUpdates(distribution(9625),{cacheRepository:s.repository,offline:true});
 // Offline the saved guides are taken as they are: the failed refresh they record is not an issue of this scan.
 assert.notEqual(replay.status,'unavailable');assert.ok(!replay.warnings.some(w=>w.message.includes('503')));
 const fresh=source(fixtures());await assessWindowsUpdates(distribution(9625),fresh.options);const index=fresh.repository.get(NAMESPACE,'index').value;index.data.value[1].CurrentReleaseDate='2026-12-15T00:00:00Z';fresh.repository.put(NAMESPACE,'index',index);
 const behind=await assessWindowsUpdates(distribution(9625),{cacheRepository:fresh.repository,offline:true});assert.equal(behind.status,'unavailable');assert.ok(behind.warnings.some(w=>w.message.includes('predates')));
 // The newer revision is not saved: a limit of the saved data, folded into the scan's freshness warning.
 assert.equal(behind.coverage[0].kind,'limit');assert.equal(behind.coverage[0].savedData.state,'stale');
});
test('an upstream body older than the announced revision is stale, including offline replay',async()=>{
 const records=fixtures();records.find(r=>r.entry.ID==='2026-Nov').entry.CurrentReleaseDate='2026-12-15T00:00:00Z';const s=source(records);
 const r=await assessWindowsUpdates(distribution(9625),s.options);assert.equal(r.status,'unavailable');assert.ok(r.warnings.some(w=>w.message.includes('Returned MSRC document predates')));
 const offline=await assessWindowsUpdates(distribution(9625),{cacheRepository:s.repository,offline:true});assert.equal(offline.status,'unavailable');assert.equal(offline.coverage[0].savedData?.state,'stale');
});
test('byte limits, HTTP errors and cancellation preserve failure evidence',async()=>{
 const s=source(fixtures());let r=await assessWindowsUpdates(distribution(),{...s.options,msrcDocumentMaxBytes:32});assert.equal(r.status,'unavailable');assert.ok(r.warnings.some(w=>w.message.includes('byte limit')));
 r=await assessWindowsUpdates(distribution(),{cacheRepository:memory(),fetchResource:async()=>new Response('',{status:503})});assert.equal(r.status,'unavailable');assert.equal(r.coverage[0].execution,'failed');
 const controller=new AbortController();controller.abort();await assert.rejects(assessWindowsUpdates(distribution(),{...s.options,signal:controller.signal}),{name:'AbortError'});
});
test('empty Microsoft metadata, unspecified dates, advisory IDs and global scopes project idempotently',async()=>{
 const raw=fixture('real-shapes'),p=projectDocument(raw);assert.equal(p.Projection.skippedVulnerabilities,0);assert.deepEqual(projectDocument(p),p);
 const empty=p.Vulnerability.find(v=>v.CVE==='CVE-2026-1000');assert.equal(empty.Title.Value,empty.CVE);assert.equal(empty.ReleaseDate,null);assert.equal(empty.Remediations[0].AffectedFiles,undefined);assert.equal(empty.Threats[0].Date,undefined);
 const noBuild=p.Vulnerability.find(v=>v.CVE==='CVE-2026-1001');assert.equal(noBuild.Remediations[0].FixedBuild,undefined);assert.equal(noBuild.ReleaseDate,null);
 assert.ok(p.Vulnerability.some(v=>v.CVE==='ADV260001'));
 const record=synthetic('shapes','2026-11-10T00:00:00Z');record.document=raw;
 const r=await assessWindowsUpdates(distribution(),source([record]).options),match=r.matches.find(v=>v.id===empty.CVE);
 assert.equal(match.title,empty.CVE);assert.equal(match.exploited,true);assert.equal(match.publiclyDisclosed,false);assert.equal(match.cvss.baseScore,7.8);assert.equal(match.severity,'Important');
 assert.equal(r.indeterminate.length,1);assert.equal(r.indeterminate[0].id,'CVE-2026-1001');assert.equal(r.coverage[0].execution,'partial');
 const clean=await assessWindowsUpdates(distribution(9625),source([record]).options);assert.equal(clean.status,'unavailable');
});
test('malformed records are counted while good evidence and omission warnings survive cached replay',async()=>{
 const good=vulnerability('CVE-2026-1000',[remediation('10.0.17763.9400')]);
 const bad=[null,{...good,CVE:''},{...good,ReleaseDate:'not-a-date'},{...good,CWE:[{}]},{...good,Title:{Value:42}},{...good,Threats:[{Type:1,ProductID:'p'}]},{...good,CVSSScoreSets:[{BaseScore:11,Vector:'bad'}]},{...good,Remediations:[{Type:2,FixedBuild:'10.0.17763.9400'}]}];
 const record=synthetic('mixed','2026-11-10T00:00:00Z',[product()],[...bad,good]),p=projectDocument(record.document);
 assert.equal(p.Vulnerability.length,1);assert.equal(p.Projection.skippedVulnerabilities,bad.length);assert.deepEqual(projectDocument(p),p);
 const s=source([record]),r=await assessWindowsUpdates(distribution(),s.options);assert.equal(r.matches.length,1);assert.equal(r.status,'missing-updates');assert.equal(r.coverage[0].execution,'partial');assert.equal(r.consulted.documents[0].status,'partial');assert.equal(r.consulted.documents[0].skippedVulnerabilities,bad.length);
 assert.ok(r.warnings.some(w=>w.document?.id==='mixed'&&w.message.includes('Skipped '+bad.length)));
 const offline=await assessWindowsUpdates(distribution(),{cacheRepository:s.repository,offline:true});assert.deepEqual(offline,r);
 const newer=await assessWindowsUpdates(distribution(9625),s.options);assert.equal(newer.status,'unavailable');assert.equal(newer.matches.length,0);
 const allBad=synthetic('all-bad','2026-11-10T00:00:00Z',[product()],bad),unavailable=await assessWindowsUpdates(distribution(),source([allBad]).options);assert.equal(unavailable.status,'unavailable');assert.equal(unavailable.coverage[0].execution,'partial');
});
test('three guides with Windows fixes stop absent build discovery, while empty guides do not count',async()=>{
 const records=Array.from({length:40},(_,i)=>synthetic('guide-'+i,new Date(Date.UTC(2026,11-i,1)).toISOString(),[product('other','Windows Server 2022')],i===0||i===2?[]:[vulnerability('CVE-2026-1000',[remediation('10.0.20348.6000','other')])]));
 const s=source(records),r=await assessWindowsUpdates(distribution(),s.options);assert.equal(r.status,'unknown-product');assert.equal(r.consulted.documents.length,5);assert.equal(s.calls.length,6);assert.match(r.warnings.at(-1).message,/old or unsupported/);assert.ok(!r.warnings.some(w=>/maximum/.test(w.message)));assert.equal(r.coverage[0].result,'indeterminate');
 records[4].document.Vulnerability.push(null);
 const partial=await assessWindowsUpdates(distribution(),source(records).options);assert.equal(partial.status,'unavailable');assert.equal(partial.coverage[0].execution,'partial');assert.equal(partial.consulted.documents.length,5);
 records[4]=synthetic('matching',records[4].entry.InitialReleaseDate,[product()],[vulnerability('CVE-2026-1001',[remediation('10.0.17763.9200')])]);
 const found=await assessWindowsUpdates(distribution(),source(records).options);assert.equal(found.status,'up-to-date');assert.equal(found.product.id,'p');assert.equal(found.consulted.documents.length,8);
});
test('stray records without a Windows security update are not omissions; one with a Windows fix is',async()=>{
 // Shapes of 2023-Oct and 2023-Sep: a CBL-Mariner record under a non-CVE identifier, with Windows-scoped threats, and an empty one.
 const mariner={CVE:'CVE-2023-38039 mariner - do not use this one',Title:{Value:'curl'},ReleaseDate:'0001-01-01T00:00:00',Remediations:[{Type:2,ProductID:['m'],FixedBuild:'8.3.0-1'},{Type:3,ProductID:['m'],URL:'https://nvd.nist.gov/vuln/detail/CVE-2023-38039'}],Threats:[{Type:3,ProductID:['p'],Description:{Value:'Low'}}],CVSSScoreSets:[]};
 const empty={CVE:'CVE-2023-32002 - M',Title:{},Remediations:[],Threats:[],CVSSScoreSets:[]};
 const real=vulnerability('CVE-2023-38039',[remediation('10.0.17763.9400')]);
 const record=synthetic('stray','2026-11-10T00:00:00Z',[product(),product('m','CBL Mariner 2.0 x64')],[mariner,empty,real]);
 const p=projectDocument(record.document);assert.equal(p.Projection.skippedVulnerabilities,0);assert.deepEqual(p.Vulnerability.map(v=>v.CVE),['CVE-2023-38039']);
 const r=await assessWindowsUpdates(distribution(),source([record]).options);assert.equal(r.consulted.documents[0].status,'consulted');assert.equal(r.coverage[0].execution,'completed');assert.equal(r.matches.length,1);
 for(const fix of [remediation('10.0.17763.9400'),{Type:2,FixedBuild:'10.0.17763.9400'},{Type:'2',ProductID:['m']},null])
  assert.equal(projectDocument({...record.document,Vulnerability:[{...mariner,Remediations:[fix]}]}).Projection.skippedVulnerabilities,1);
});
test('a cached projection counted by an earlier rule is not reused: fetched again online, named offline',async()=>{
 const mariner={CVE:'CVE-2023-38039 mariner - do not use this one',Title:{Value:'curl'},Remediations:[{Type:2,ProductID:['m'],FixedBuild:'8.3.0-1'}],Threats:[],CVSSScoreSets:[]};
 const record=synthetic('stray','2026-11-10T00:00:00Z',[product(),product('m','CBL Mariner 2.0 x64')],[mariner,vulnerability('CVE-2023-38039',[remediation('10.0.17763.9400')])]);
 const s=source([record]),key='document:'+record.entry.CvrfUrl;let r=await assessWindowsUpdates(distribution(),s.options);
 assert.equal(r.coverage[0].execution,'completed');assert.equal(s.calls.length,2);assert.deepEqual(s.repository.get(NAMESPACE,key).value.data.Projection,{skippedVulnerabilities:0,rule:PROJECTION_RULE});
 // What an earlier release stored for this guide: no rule recorded, the stray record counted as omitted.
 const earlier=structuredClone(s.repository.get(NAMESPACE,key).value);earlier.data.Projection={skippedVulnerabilities:1};s.repository.put(NAMESPACE,key,earlier);
 const offline=await assessWindowsUpdates(distribution(),{cacheRepository:s.repository,offline:true});
 assert.equal(offline.consulted.documents[0].status,'partial');assert.equal(offline.coverage[0].execution,'partial');assert.equal(offline.matches.length,1);
 assert.ok(offline.warnings.some(w=>/earlier VigieVuln rule, which counted 1 omitted record.*fetched once online/.test(w.message)));assert.ok(!offline.warnings.some(w=>/Skipped/.test(w.message)));
 r=await assessWindowsUpdates(distribution(),s.options);assert.equal(s.calls.length,3);assert.equal(s.calls.at(-1).params.url,record.entry.CvrfUrl);
 assert.equal(r.consulted.documents[0].status,'consulted');assert.equal(r.coverage[0].execution,'completed');assert.equal(s.repository.get(NAMESPACE,key).value.data.Projection.rule,PROJECTION_RULE);
 // Without omissions, both rules give the same projection: it is reused as it is.
 const same=structuredClone(s.repository.get(NAMESPACE,key).value);same.data.Projection={skippedVulnerabilities:0};s.repository.put(NAMESPACE,key,same);
 r=await assessWindowsUpdates(distribution(),s.options);assert.equal(s.calls.length,3);assert.equal(r.coverage[0].execution,'completed');
 // A relay of an earlier release answers with its own count: named, never clean.
 const relay=source([record]);relay.options.fetchResource=async type=>type==='index'?Response.json({value:[record.entry]}):Response.json({...projectDocument(record.document),Projection:{skippedVulnerabilities:1}});
 r=await assessWindowsUpdates(distribution(),relay.options);assert.equal(r.coverage[0].execution,'partial');assert.ok(r.warnings.some(w=>/relay projected this guide with an earlier VigieVuln rule/.test(w.message)));
});
test('global metadata applies without overwriting explicit product scopes, and compact scopes preserve fixes',async()=>{
 const v=vulnerability('CVE-2026-1000',[remediation('10.0.17763.9400'),remediation('10.0.17763.9400','q')],{Threats:[{Type:1,Description:{Value:'Exploited:No;Publicly Disclosed:Yes'}},{Type:1,ProductID:['q'],Description:{Value:'Exploited:Yes'}}],CVSSScoreSets:[{ProductID:[],BaseScore:5,Vector:'global'},{ProductID:['q'],BaseScore:9,Vector:'q'}]});
 const record=synthetic('scoped','2026-11-10T00:00:00Z',[product(),product('q','Windows Server 2019 (Server Core installation)')],[v]);
 const p=projectDocument(record.document);assert.equal(p.Vulnerability[0].Remediations.length,1);assert.deepEqual(p.Vulnerability[0].Remediations[0].ProductID,['p','q']);
 for(const [type,exploited,score] of [['Server',false,5],['Server Core',true,9]]){const r=await assessWindowsUpdates(distribution(9300,type),source([record]).options);assert.equal(r.matches[0].exploited,exploited);assert.equal(r.matches[0].publiclyDisclosed,true);assert.equal(r.matches[0].cvss.baseScore,score);}
});
test('a CVE that a guide lists twice is one vulnerability; an update is dated by the guide carrying most of its fixes',async()=>{
 const twice=[vulnerability('CVE-2026-2000',[remediation('10.0.17763.9400')]),{...vulnerability('CVE-2026-2000',[remediation('10.0.17763.9400')]),Title:{Value:'The same, under another title'}},vulnerability('CVE-2026-2001',[remediation('10.0.17763.9400')])];
 const p=projectDocument(synthetic('twice','2026-11-10T00:00:00Z',[product()],twice).document);
 assert.equal(p.Projection.skippedVulnerabilities,0);assert.deepEqual(p.Vulnerability.map(v=>v.CVE),['CVE-2026-2000','CVE-2026-2001']);assert.equal(p.Vulnerability[0].Remediations.length,1);
 // The October guide names the November update for one late fix: the update is still dated November.
 const records=[synthetic('nov','2026-11-10T00:00:00Z',[product()],[vulnerability('CVE-2026-2100',[remediation('10.0.17763.9400')]),vulnerability('CVE-2026-2101',[remediation('10.0.17763.9400')])]),
  synthetic('oct','2026-10-13T00:00:00Z',[product()],[vulnerability('CVE-2026-2102',[remediation('10.0.17763.9400')])])];
 const r=await assessWindowsUpdates(distribution(),source(records).options);
 assert.equal(r.missingUpdates.length,1);assert.equal(r.missingUpdates[0].cves,3);assert.equal(r.missingUpdates[0].released,'2026-11-10T00:00:00Z');assert.equal('guides' in r.missingUpdates[0],false);
});
