'use strict';
const {test}=require('node:test'),assert=require('node:assert/strict');
const fs=require('node:fs'),path=require('node:path'),os=require('node:os');
const {spawnSync}=require('node:child_process');
const {inventoryTarget,acquireInventories,assessInventories,writeSnapshot,readSnapshot}=require('../lib/artifacts/scan');
const {collectSystemTarget}=require('../lib/cli-collect');
const {isBlocking,publication}=require('../lib/scan/reliability');
const fixtures=path.join(__dirname,'fixtures/windows-registry');
const message='Windows security updates could not be assessed: MSRC index: No MSRC index cached for offline assessment';
const disabled='Windows security updates are not assessed: Distribution advisory sources are disabled.';
function setup(t,windows='Windows') {
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'vv-windows-system-')),root=path.join(dir,'root'),cacheDir=path.join(dir,'cache');
 const put=(name,body)=>{const file=path.join(root,name);fs.mkdirSync(path.dirname(file),{recursive:true});fs.writeFileSync(file,body);};
 put(windows+'/System32/config/SOFTWARE',fs.readFileSync(path.join(fixtures,'base.hive')));
 const target={root,kind:'rootfs',metadata:{format:'directory',source:root}};
 const options={cacheDir,offline:true,eol:false,enrich:[],publisherAdvisories:false,disableCveProject:true,disableGcve:true,fetcher:()=>assert.fail('network')};
 t.after(()=>{require('../lib/cache/db').closeCacheDbs();fs.rmSync(dir,{recursive:true,force:true});});
 return {dir,root,cacheDir,put,target,options};
}
function elf() {
 const body=Buffer.alloc(64);body.set([127,69,76,70,2,1,1]);body.writeUInt16LE(2,16);body.writeUInt16LE(62,18);body.writeUInt32LE(1,20);body.writeUInt16LE(64,52);
 return body;
}
function applications(f,windows='Windows') {
 const roots=[windows,'Program Files/App','apps/Windows','Program Files (x86)/App','ProgramData/App','Users/Admin/App','inetpub/wwwroot'];
 for(const [i,root] of roots.entries()) {
  f.put(root+(i===0?'/System32/app':'/app'),elf());
  f.put(root+'/package.json',JSON.stringify({name:'fixture-'+i,version:'1.0.0'}));
  f.put(root+'/package-lock.json',JSON.stringify({name:'fixture-'+i,lockfileVersion:3,packages:{'':{name:'fixture-'+i,version:'1.0.0',dependencies:{dependency:'1.2.3'}},'node_modules/dependency':{version:'1.2.3'}}}));
  f.put(root+'/bundle.js','/*! jQuery v1.0.0 */');
  f.put(root+'/private.key','-----BEGIN PRIVATE KEY-----\nSYNTHETIC\n-----END PRIVATE KEY-----');
  f.put(root+'/notes.txt','a'+ '\u200b'.repeat(12)+'b');
 }
 for(const root of [windows,'inetpub/wwwroot']) {
  f.put(root+'/wordpress/wp-includes/version.php',"<?php $wp_version = '6.6.2';");
  f.put(root+'/wordpress/wp-admin/index.php','<?php');f.put(root+'/wordpress/wp-load.php','<?php');
 }
 require('../lib/cache/repository').createCacheRepository(f.cacheDir).put('auxiliary','retire-signatures',JSON.stringify({jquery:{extractors:{filecontent:['jQuery v(§§version§§)']},vulnerabilities:[]}}));
}
function gap(result,expected=message) {
 const records=result.artifacts[0].coverage.filter(c=>c.collector==='windows-security-updates');
 assert.equal(records.length,1);assert.equal(records[0].execution,'not-run');assert.equal(records[0].result,'indeterminate');
 const warnings=result.warnings.filter(w=>/Windows security updates|windows-security-updates/.test(w.message));
 // Guides missing from the offline data are a failure; a source the user excluded or a build the input
 // does not establish is a limit, stated the same way and never clean.
 assert.equal(warnings.length,1,JSON.stringify(result.warnings));assert.equal(warnings[0].message,expected);assert.equal(isBlocking(warnings[0]),expected===message);
 assert.equal(warnings[0].kind,expected===message?'failure':'limit');
 assert.doesNotMatch(JSON.stringify(result),/os-release|package database/);
 return warnings[0];
}

test('Windows image platform and registry deltas reach identity collection independently of the platform selector',async t=>{
 const f=setup(t);
 f.target.metadata.platform={os:'windows',architecture:'amd64','os.version':'10.0.17763.999'};
 f.target.windowsRegistry={layers:[{layer:0,fullHives:{},hives:{}},{layer:1,hives:{Software_Delta:path.join(fixtures,'delta1.hive')}},{layer:2,hives:{Software_Delta:path.join(fixtures,'delta2.hive')}}]};
 const target=await inventoryTarget(f.target,{...f.options,platform:'windows/amd64',imagePlatform:{os:'linux'},windowsRegistry:{layers:[]}});
 assert.equal(target.distribution.versionId,'10.0.17763.300');assert.equal(target.distribution.configuredVersion,'10.0.17763.999');
 assert.equal(target.distribution.name,'Windows Server 2019');assert.equal(target.distribution.installationType,'Server Core');
 assert.deepEqual(target.metadata.systemDirectories,['Windows']);assert.deepEqual(target.packages,[]);assert.deepEqual(target.deps,[]);
 assert.equal(target.coverage.find(c=>c.collector==='windows-registry').execution,'completed');
 assert.deepEqual(target.warnings,[]);assert.equal(target.metadata.windowsRegistry,undefined);
 const empty=path.join(f.dir,'empty');fs.mkdirSync(empty);
 const fallback=await inventoryTarget({...f.target,root:empty},{...f.options,platform:'linux/amd64'});
 assert.equal(fallback.distribution.id,'windows');assert.equal(fallback.distribution.versionId,'10.0.17763.999');
 assert.equal(fallback.distribution.versionSource,'image-configuration');assert.deepEqual(fallback.metadata.systemDirectories,[]);
 assert.ok(fallback.warnings.some(w=>/registry.*absent/.test(w.message)));
 assert.doesNotMatch(JSON.stringify(fallback),/os-release|package database/);
});

for(const windows of ['Windows','WINDOWS'])test('all content walkers prune '+windows+' before reads, preserving application directories and nested Windows',async t=>{
 const f=setup(t,windows);applications(f,windows);
 const excluded=path.join(f.root,windows),attempts=[];
 const inside=file=>typeof file==='string' && (file===excluded || file.startsWith(excluded+path.sep));
 for(const [object,method] of [[fs,'readdirSync'],[fs.promises,'readdir'],[fs,'openSync'],[fs,'readFileSync'],[fs.promises,'readFile'],[fs,'createReadStream']]) {
  const original=object[method];
  t.mock.method(object,method,function(file,...args) {
   // Identity alone may locate the directory and read its SOFTWARE hive.
   const identity=method==='readdirSync' && !args.length || String(file).endsWith(path.join('/System32/config/SOFTWARE'));
   if(inside(file) && !identity)attempts.push(method+':'+file);
   return original.call(this,file,...args);
  });
 }
 const target=await collectSystemTarget(f.target,{...f.options,imageRetire:true});
 assert.deepEqual(attempts,[]);assert.deepEqual(target.metadata.systemDirectories,[windows]);
 const binaries=target.deps.filter(d=>d.ecosystem==='binary');assert.equal(binaries.length,6);
 assert.ok(binaries.some(d=>d.artifactPath==='Program Files/App/app'));assert.ok(binaries.some(d=>d.artifactPath==='apps/Windows/app'));
 assert.equal(target.deps.filter(d=>d.provenance==='lockfile').length,6);
 assert.equal(target.deps.filter(d=>d.installEvidence?.source==='retire').length,6);
 assert.ok(target.metadata.projectCertificates.length>=6);
 assert.ok(target.metadata.systemApplications.applications.some(a=>a.root==='inetpub/wwwroot/wordpress'));
 assert.ok(!target.metadata.systemApplications.applications.some(a=>a.root===windows || a.root.startsWith(windows+'/')));
 assert.ok(!target.metadata.projectDescriptors.some(p=>p.startsWith(windows+'/')));
 assert.ok(!target.deps.some(d=>d.artifactPath?.startsWith(windows+'/')));
 assert.ok(!target.deps.some(d=>d.ecosystem==='operating-system'));
 assert.doesNotMatch(JSON.stringify(target.warnings),/os-release|package database/);
 t.mock.restoreAll();
 const visited=[];
 const plain=await inventoryTarget(f.target,{...f.options,skipInventoryDir:dir=>dir===path.join(f.root,'Users'),onInventoryFile:file=>visited.push(file)});
 assert.ok(!plain.deps.some(d=>d.artifactPath?.startsWith('Users/')));assert.ok(!visited.some(inside));
});

test('one Windows advisory gap survives inventory replay and every source exclusion; outside binaries retain their notice',async t=>{
 const f=setup(t);f.put('Windows/System32/app',elf());f.put('Program Files/App/app',elf());f.put('apps/Windows/app',elf());
 const target=await collectSystemTarget(f.target,f.options),file=path.join(f.dir,'inventory.json');
 await writeSnapshot(file,[target],{validate:true});
 const replay=await acquireInventories(file,{...f.options,inventory:true});
 assert.deepEqual(replay[0].distribution,target.distribution);assert.deepEqual(replay[0].metadata.systemDirectories,['Windows']);
 for(const targets of [[target],replay])for(const options of [{},{osv:false},{distroAdvisories:false},{osv:false,distroAdvisories:false}]) {
  const result=await assessInventories(targets,{...f.options,...options});const expected=options.distroAdvisories===false?disabled:message;const warning=gap(result,expected);
  const failure=expected===message;
  assert.equal(result.warnings.filter(isBlocking).length,failure?1:0,JSON.stringify(result.warnings));
  assert.equal(result.notices.filter(w=>w.message==='2 software folders (2 native files) have no supported package/version identity for advisory queries.').length,1);
  assert.equal(publication(result.warnings,{inventoryCount:2}).incomplete,failure);
  assert.equal(publication(result.warnings,{inventoryCount:2,strict:['advisories']}).cancel,failure);
  const doc=require('../lib/reports/json-export').buildFindings({...result,projectInfo:{artifacts:result.artifacts}});
  assert.equal(doc.summary.scanReliable,!failure);
  const repeated=structuredClone(target);repeated.warnings.push(warning,warning);repeated.coverage.push(...result.artifacts[0].coverage.filter(c=>c.collector==='windows-security-updates'));
  gap(await assessInventories([repeated],{...f.options,...options}),expected);
 }
 for(const distribution of [{id:'windows'},{id:'windows',name:'Windows Server'},{id:'windows',versionId:'10.0'}]) {
  gap(await assessInventories([{...target,distribution}],f.options),'Windows security updates are not assessed: An exact Windows version including its update revision is required.');
 }
 // An inventory taken from a publisher SBOM has no system identity: the platform of the image says it is Windows.
 const fromSbom={...target,evidence:'sbom',distribution:null,metadata:{...target.metadata,platform:{os:'windows',architecture:'amd64','os.version':'10.0.17763.9625'}}};
 gap(await assessInventories([fromSbom],f.options),'Windows security updates are not assessed: A publisher SBOM does not establish the installed Windows build.');
 const {applyComponentScope}=require('../lib/artifacts/inventory-scope');
 assert.ok(!applyComponentScope({...fromSbom,metadata:{platform:fromSbom.metadata.platform},deps:[],warnings:[],coverage:[]}).warnings.some(w=>/predates system directory/.test(w.message)),'an SBOM inventory never walked the system');
 assert.ok(applyComponentScope({...fromSbom,evidence:'content-inventory',metadata:{platform:fromSbom.metadata.platform},deps:[],warnings:[],coverage:[]}).warnings.some(w=>/predates system directory/.test(w.message)));
});

test('system collect exports directory attribution; missing guides publish incomplete and strict replay exits 2, excluded sources do not',async t=>{
 const f=setup(t);f.put('Windows/System32/app',elf());f.put('Program Files/App/app',elf());
 f.put('Windows/compose.yaml','services:\n  app:\n    image: hidden:1\n');f.put('Program Files/App/compose.yaml','services:\n  app:\n    image: visible:1\n');
 const cli=path.resolve(__dirname,'../vigievuln.js'),file=path.join(f.dir,'inventory.json'),out=path.join(f.dir,'out'),hook=path.join(f.dir,'no-network.cjs');
 fs.writeFileSync(hook,"globalThis.fetch=()=>{throw Error('unexpected network')};require('node:net').Socket.prototype.connect=()=>{throw Error('unexpected socket')};");
 const run=args=>spawnSync(process.execPath,['--require',hook,cli,'system',...args],{cwd:f.dir,encoding:'utf8',env:{...process.env,HOME:f.dir,USERPROFILE:f.dir,TMPDIR:os.tmpdir()}});
 const collected=run(['collect',f.root,'-o',file]);assert.equal(collected.status,0,collected.stderr);
 const [target]=readSnapshot(file);assert.deepEqual(target.metadata.systemDirectories,['Windows']);
 assert.deepEqual(target.metadata.declarations.map(d=>d.path),['Program Files/App/compose.yaml']);
 const common=['--offline','--lang','en','--cache-dir',f.cacheDir,'--report-output',out,'--enrich','none','--no-eol','--no-gcve'];
 for(const input of [f.root,file])for(const extra of [[],['--no-osv','--no-distro-advisories']]) {
  const scanned=run(['scan',input,...common,...extra]);assert.equal(scanned.status,0,scanned.stderr+scanned.stdout);
  const doc=JSON.parse(fs.readFileSync(path.join(out,'findings.json')));assert.equal(doc.summary.scanReliable,!!extra.length);
  assert.equal(doc.warnings.filter(w=>w.message===(extra.length?disabled:message)).length,1);assert.equal(doc.artifacts[0].coverage.filter(c=>c.collector==='windows-security-updates').length,1);
  const strict=run(['scan',input,...common,...extra,'--fail-on-incomplete']);assert.equal(strict.status,extra.length?0:2,strict.stderr+strict.stdout);
 }
 const nested=path.join(f.dir,'nested.json');
 const excluded=run(['collect',f.root,'--projects',path.join(f.root,'Windows'),'-o',nested]);assert.equal(excluded.status,0,excluded.stderr);
 assert.deepEqual(readSnapshot(nested)[0].metadata.declarations || [],[]);
});

test('HTML and Word show Windows identity, ownership and unavailable assessment states in both languages',async t=>{
 const f=setup(t),target=await collectSystemTarget(f.target,f.options);
 const result=await assessInventories([target],f.options),artifact=result.artifacts[0];artifact.distribution.configuredVersion='10.0.17763.50';
 const {generateHtmlReport,generateWordReport}=require('../lib/reports/cve-report');
 const {parseDocument,DomUtils}=require('htmlparser2');
 for(const host of [true,false])for(const locale of ['en','fr'])for(const render of [generateHtmlReport,generateWordReport]) {
  const a=structuredClone(artifact);if(!host)delete a.metadata.systemApplications;
  const text=DomUtils.textContent(parseDocument(render({...result,locale,projectInfo:{name:'Windows fixture',artifacts:[a]}})));
  assert.match(text,/Windows Server 2019 \(Server Core\) 10\.0\.17763\.100/);
  assert.ok(text.includes(locale==='fr'?'configuration de l’image\u00a0: 10.0.17763.50':'image configuration: 10.0.17763.50'));
  assert.ok(text.includes(locale==='fr'?'Les mises à jour de sécurité Windows n’ont pas pu être évaluées\u00a0:':'Windows security updates could not be assessed:'));
  assert.ok(text.includes(locale==='fr'?'Répertoires attribués au système':'Directories attributed to the operating system'));
  assert.doesNotMatch(text,/No CVEs detected|No vulnerability identified in host dependencies|Aucune vulnérabilité identifiée dans les dépendances du système/);
 }
});

test('Linux keeps its package inventory, Windows-named application directories and existing report identity',async t=>{
 const f=setup(t);fs.unlinkSync(path.join(f.root,'Windows/System32/config/SOFTWARE'));
 f.put('etc/os-release','ID=debian\nNAME=Debian\nVERSION_ID=12\n');
 f.put('var/lib/dpkg/status','Package: fixture\nStatus: install ok installed\nVersion: 1.0-1\nArchitecture: amd64\n');
 f.put('Windows/app',elf());f.put('Windows/package.json','{"name":"application","version":"1.0.0"}');
 const target=await collectSystemTarget(f.target,f.options);
 assert.equal(target.distribution.id,'debian');assert.equal(target.packages.length,1);assert.equal(target.metadata.systemDirectories,undefined);
 assert.ok(target.deps.some(d=>d.artifactPath==='Windows/app'));assert.ok(target.deps.some(d=>d.artifactPath==='Windows/package.json'));
 const result=await assessInventories([target],{...f.options,osv:false,distroAdvisories:false});
 assert.ok(!result.artifacts[0].coverage.some(c=>c.collector==='windows-security-updates'));
 const html=require('../lib/reports/cve-report').generateHtmlReport({...result,locale:'en',projectInfo:{artifacts:result.artifacts}});
 assert.match(html,/No vulnerability identified in host dependencies/);assert.doesNotMatch(html,/Windows security updates|image configuration:/);
});

test('old Windows scope is explicitly incomplete without invalidating current Linux inventories',async t=>{
 const f=setup(t),target=await inventoryTarget(f.target,f.options),{applyComponentScope}=require('../lib/artifacts/inventory-scope');
 assert.deepEqual(applyComponentScope(target).warnings,[]);
 delete target.metadata.systemDirectoryScope;delete target.metadata.systemDirectories;
 const old=applyComponentScope(target);assert.ok(old.warnings.some(w=>isBlocking(w) && /Windows inventory predates/.test(w.message)));
 assert.deepEqual(applyComponentScope(old),old);
 assert.deepEqual(applyComponentScope({...target,distribution:{id:'debian'}}).warnings,[]);
});
