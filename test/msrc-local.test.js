'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path');
const {spawnSync}=require('node:child_process');
const directory='/home/da9pings/vv-tmp/win/msrc',names=['2026-Nov','2026-Oct','Dec-2026'];
const missing=[...names,'updates'].filter(n=>!fs.existsSync(path.join(directory,n+'.json')));
const skip=missing.length?'Local read-only Microsoft documents absent: '+missing.join(', '):process.env.MSRC_LOCAL_FIXTURES!=='1'?'Opt in with MSRC_LOCAL_FIXTURES=1 to read the local Microsoft documents':false;
async function assessLocal(directory,revision){
 const assert=require('node:assert/strict'),fs=require('node:fs'),os=require('node:os'),path=require('node:path'),{Readable}=require('node:stream');
 const {assessWindowsUpdates}=require('./lib/providers/msrc'),{closeCacheDbs}=require('./lib/cache/db');
 const cacheDir=fs.mkdtempSync(path.join(os.tmpdir(),'vv-msrc-local-')),calls=[],available=new Set(['updates','2026-Nov','2026-Oct','Dec-2026']);
 try{
  const start=performance.now();
  const result=await assessWindowsUpdates({id:'windows',versionId:'10.0.17763.'+revision,installationType:'Server Core'},{cacheDir,fetchResource:async(type,params)=>{
   const id=type==='index'?'updates':new URL(params.url).pathname.split('/').at(-1);calls.push(id);
   return available.has(id)?new Response(Readable.toWeb(fs.createReadStream(path.join(directory,id+'.json')))):new Response('',{status:404});
  }});
  const elapsedMs=performance.now()-start,peakMiB=process.resourceUsage().maxRSS/1024;
  assert.equal(result.product.id,'11572');assert.equal(result.product.name,'Windows Server 2019 (Server Core installation)');assert.equal(result.coverage[0].execution,'partial');assert.equal(result.indeterminate.length,0);
  assert.deepEqual(calls.slice(0,5),['updates','2026-Dec','Dec-2026','2026-Nov','2026-Oct']);
  for(const id of calls.filter(id=>!available.has(id))){assert.ok(result.warnings.some(w=>w.document?.id===id&&/HTTP 404/.test(w.message)));assert.equal(result.consulted.documents.find(d=>d.id===id).status,'unavailable');}
  for(const id of ['2026-Nov','2026-Oct','Dec-2026'])assert.equal(result.consulted.documents.find(d=>d.id===id).status,'consulted');
  if(revision===9300){
   assert.equal(result.status,'missing-updates');assert.equal(result.matches.length,1530);
   assert.deepEqual(result.missingUpdates.map(u=>[u.kb,u.fixedBuild,u.cves,u.exploited]),[['5131085','10.0.17763.9487',561,0],['5126651','10.0.17763.9376',969,1]]);
   assert.deepEqual([...new Set(result.matches.map(m=>m.document.id))].sort(),['2026-Nov','2026-Oct']);
   assert.equal(result.matches.find(m=>m.id==='CVE-2026-96951').exploited,true);
  }else{assert.equal(result.status,'unavailable');assert.deepEqual(result.matches,[]);assert.deepEqual(result.missingUpdates,[]);}
  console.log(JSON.stringify({revision,elapsedMs:Math.round(elapsedMs),peakMiB:Math.round(peakMiB*10)/10,matches:result.matches.length,documents:result.consulted.documents.length}));
 }finally{closeCacheDbs();fs.rmSync(cacheDir,{recursive:true,force:true});}
}
for(const revision of [9300,9625])test('local Microsoft assessment and resource usage: '+revision,{skip},t=>{
 // A fresh process gives each assessment its own peak RSS, including parsing and SQLite caching.
 const script=`(${assessLocal.toString()})(${JSON.stringify(directory)},${revision}).catch(error=>{console.error(error);process.exitCode=1;});`;
 const child=spawnSync(process.execPath,['-e',script],{cwd:path.join(__dirname,'..'),env:process.env,encoding:'utf8',timeout:120000});
 assert.ifError(child.error);assert.equal(child.status,0,child.stderr);t.diagnostic(child.stdout.trim());
});
for(const name of names)test('local Microsoft projection: '+name,{skip},()=>{
 const {projectDocument}=require('../lib/providers/msrc/data');
 const projected=projectDocument(JSON.parse(fs.readFileSync(path.join(directory,name+'.json'),'utf8')));
 assert.equal(projected.Projection.skippedVulnerabilities,0);assert.deepEqual(projectDocument(projected),projected);
 if(name!=='Dec-2026')assert.ok(projected.Vulnerability.length>700);
});
