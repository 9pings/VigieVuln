'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs'),os=require('node:os'),path=require('node:path');
const {openAdvisoryStore}=require('../lib/advisories/store');
const {openCacheDb}=require('../lib/cache/db');
const {buildProjectScope,buildProjectSnapshot}=require('../lib/cache/airgap-project');
const {queryBatch}=require('../lib/providers/osv/query');
const {makeDepRecord}=require('../lib/inventory/dep-record');

test('project snapshot keeps all versions of selected packages without claiming global coverage',async t=>{
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'vv-project-snapshot-')),source=path.join(root,'source'),target=path.join(root,'target');
 t.after(()=>{require('../lib/cache/db').closeCacheDbs();fs.rmSync(root,{recursive:true,force:true})});
 const dep=makeDepRecord({ecosystem:'maven',namespace:'example',name:'kept',version:'1.0'});
 const unrelated=makeDepRecord({ecosystem:'maven',namespace:'example',name:'other',version:'1.0'});
 const store=openAdvisoryStore({cacheDir:source}),at=Date.now();
 const doc=(id,name)=>({id,aliases:[id==='GHSA-kept'?'CVE-2020-12345':'CVE-2020-54321'],affected:[{package:{ecosystem:'Maven',name},ranges:[{type:'ECOSYSTEM',events:[{introduced:'0'},{fixed:'2.0'}]}]}]});
 store.commit({records:[{source:'osv',document:doc('GHSA-kept','example:kept'),fetchedAt:at},{source:'osv',document:doc('GHSA-other','example:other'),fetchedAt:at}],coverages:[{source:'osv',ecosystem:'Maven',complete:true,fetchedAt:at,provenance:{transport:'seed'}}]});
 store.close();
 const db=openCacheDb({cacheDir:source});const ins=db.prepare("INSERT INTO nvd_records VALUES(?,'bulk',?,NULL,?,1,'{}')");ins.run('CVE-2020-12345',at,Buffer.from([1]));ins.run('CVE-2020-54321',at,Buffer.from([1]));db.close();
 const project=buildProjectScope(new Map([['kept',dep]]));
 assert.equal(require('../lib/cache/repository').createCacheRepository(source).get('airgap-project','latest'),null,'project scope is not persisted');
 buildProjectSnapshot(source,target,project);
 const {exportCache,importCache}=require('../lib/cache/archive');
 // An obsolete marker from an older build cannot change full-cache export.
 require('../lib/cache/repository').createCacheRepository(source).put('airgap-project','latest',project);
 const archive=path.join(root,'full.tar.gz');
 assert.equal((await exportCache(archive,{sourceDir:source})).scope,'full');
 const restored=path.join(root,'restored');await importCache(archive,{targetDir:restored});
 const full=openAdvisoryStore({cacheDir:restored});assert.ok(full.getRecord('osv','GHSA-other'));full.close();
 const out=openAdvisoryStore({cacheDir:target});
 assert.equal(out.getSourceCoverage('osv','Maven'),null);
 assert.equal(out.getPackageView({source:'osv',ecosystem:'Maven',name:'example:kept',version:'1.5'}).coverage.complete,true);
 assert.equal(out.getPackageView({source:'osv',ecosystem:'Maven',name:'example:other',version:'1.0'}).coverage,null);
 assert.equal(out.getRecord('osv','GHSA-other'),null);
 assert.deepEqual(out.db.prepare('SELECT cve FROM nvd_records').all().map(x=>x.cve),['CVE-2020-12345']);
 out.close();
 const warnings=[];
 const newer={...dep,version:'1.5'};
 assert.equal((await queryBatch([newer],{cacheDir:target,offline:true,onWarning:w=>warnings.push(w)})).length,1);
 assert.equal(warnings.filter(w=>w.type==='osv-coverage').length,0);
 await queryBatch([unrelated],{cacheDir:target,offline:true,onWarning:w=>warnings.push(w)});
 assert.equal(warnings.filter(w=>w.type==='osv-coverage').length,1);
});

test('native binaries do not become Maven package identities',t=>{
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'vv-project-native-'));t.after(()=>{require('../lib/cache/db').closeCacheDbs();fs.rmSync(root,{recursive:true,force:true})});
 const dep=makeDepRecord({ecosystem:'maven',namespace:'example',name:'kept',version:'1.0'});
 const binary=makeDepRecord({ecosystem:'binary',name:'example.dll',provenance:'binary'});
 const project=buildProjectScope(new Map([['dep',dep],['binary',binary]]));
 assert.equal(project.packages.length,1);
 const descriptor=require('../lib/inventory/deps-descriptor').serializeDeps(new Map([['dep',dep],['binary',binary]]));
 assert.equal([...require('../lib/inventory/deps-descriptor').deserializeDeps(descriptor).resolved.values()].find(d=>d.ecosystem==='binary').provenance,'binary');
});

test('C/C++ descriptors do not block package archive export or claim package coverage',async t=>{
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'vv-project-cpp-')),source=path.join(root,'online'),target=path.join(root,'offline');
 t.after(()=>{require('../lib/cache/db').closeCacheDbs();fs.rmSync(root,{recursive:true,force:true})});
 fs.writeFileSync(path.join(root,'conanfile.txt'),'[requires]\nzlib/1.2.11\n');
 const {deps}=await require('../lib/codecs/cpp.codec').collect(root);
 assert.equal(deps.size,1);
 for(const input of [{ecosystem:'maven',namespace:'example',name:'kept',version:'1.0'},
  {ecosystem:'npm',name:'kept',version:'1.0.0'},{ecosystem:'pypi',name:'kept',version:'1.0'}]){
  const dep=makeDepRecord(input);deps.set(dep.coordKey,dep);
 }
 const {serializeDeps,deserializeDeps}=require('../lib/inventory/deps-descriptor');
 const {resolved}=deserializeDeps(JSON.parse(JSON.stringify(serializeDeps(deps))));
 assert.equal(resolved.size,4);
 assert.equal([...resolved.values()].filter(d=>d.ecosystem==='cpp').length,1);
 const document={id:'GHSA-airgap-cpp-mixed',affected:[{package:{ecosystem:'npm',name:'kept'},versions:['1.0.0']}]};
 const warnings=[];
 const fetcher=async(url,init)=>{
  if(url.endsWith('/querybatch'))return Response.json({results:JSON.parse(init.body).queries.map(q=>q.package.ecosystem==='npm'?{vulns:[{id:document.id}]}:{})});
  assert.ok(url.endsWith(`/vulns/${document.id}`));return Response.json(document);
 };
 assert.equal((await queryBatch([...resolved.values()],{cacheDir:source,fetcher,onWarning:w=>warnings.push(w)})).length,1);
 assert.equal(warnings.filter(w=>w.type==='osv-coverage'&&w.ecosystem==='cpp').length,1);
 const project=buildProjectScope(resolved),archive=path.join(root,'project.tar.gz');
 const {exportCache,importCache}=require('../lib/cache/archive');
 assert.equal((await exportCache(archive,{sourceDir:source,project})).scope,'project');
 assert.deepEqual(project.packages,[{ecosystem:'Maven',name:'example:kept'},{ecosystem:'npm',name:'kept'},{ecosystem:'PyPI',name:'kept'}]);
 await importCache(archive,{targetDir:target});
 const offlineWarnings=[];
 const matches=await queryBatch([...resolved.values()],{cacheDir:target,offline:true,
  fetcher:()=>assert.fail('offline replay contacted the network'),onWarning:w=>offlineWarnings.push(w)});
 assert.equal(matches.length,1);
 assert.equal(matches[0].cve.id,document.id);
 const gaps=offlineWarnings.filter(w=>w.type==='osv-coverage');
 assert.equal(gaps.length,1);assert.equal(gaps[0].ecosystem,'cpp');
 assert.match(gaps[0].message,/not matchable/);
});

test('project export retains bulk NVD records for findings without package advisory records', t=>{
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'vv-project-finding-nvd-')),source=path.join(root,'online'),target=path.join(root,'offline');
 t.after(()=>{require('../lib/cache/db').closeCacheDbs();fs.rmSync(root,{recursive:true,force:true})});
 const at=Date.now(),db=openCacheDb({cacheDir:source});
 const insert=db.prepare("INSERT INTO nvd_records VALUES(?,'bulk',?,NULL,?,1,'{}')");
 insert.run('CVE-2026-10001',at,Buffer.from([1]));insert.run('CVE-2026-10002',at,Buffer.from([1]));db.close();
 const dep=makeDepRecord({ecosystem:'npm',name:'example',version:'1.0.0'});
 buildProjectSnapshot(source,target,buildProjectScope(new Map([['example',dep]]),{cves:['CVE-2026-10001']}));
 const output=openCacheDb({cacheDir:target});
 try { assert.deepEqual(output.prepare('SELECT cve FROM nvd_records').all().map(row=>row.cve),['CVE-2026-10001']); }
 finally {output.close()}
});

test('project export keeps relevant native records, not the global CVE corpus',t=>{
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'vv-project-native-cve-')),source=path.join(root,'online'),target=path.join(root,'offline');
 t.after(()=>{require('../lib/cache/db').closeCacheDbs();fs.rmSync(root,{recursive:true,force:true})});
 const {cveEnvelope,matchNativeNpmCves}=require('../lib/advisories/native'),at=Date.now();
 const raw=(id,name)=>({cveMetadata:{cveId:id,state:'PUBLISHED',dateUpdated:'2026-01-01T00:00:00Z'},containers:{cna:{affected:[{packageURL:`pkg:npm/${name}`,defaultStatus:'unaffected',versions:[{version:'0',lessThan:'2.0.0',versionType:'semver',status:'affected'}]}]}}});
 const dep=makeDepRecord({ecosystem:'npm',name:'kept',version:'1.0.0'}),resolved=new Map([[dep.coordKey,dep]]),store=openAdvisoryStore({cacheDir:source});
 store.commit({records:[cveEnvelope(raw('CVE-2026-10001','kept'),{fetchedAt:at}),cveEnvelope(raw('CVE-2026-10002','other'),{fetchedAt:at}),cveEnvelope(raw('CVE-2026-10003','other'),{fetchedAt:at})]});
 assert.equal(matchNativeNpmCves(resolved,store).matches.length,1);store.close();
 const db=openCacheDb({cacheDir:source});
 db.prepare('INSERT INTO cve_lookup VALUES(?,?,?,?,?,?)').run('product','other','CVEProject','CVE-2026-10003','a','{}');
 const insert=db.prepare("INSERT INTO nvd_records VALUES(?,'live',?,NULL,?,1,'{}')");
 for(const id of ['CVE-2026-10001','CVE-2026-10002','CVE-2026-10003'])insert.run(id,at,Buffer.from([1]));db.close();
 buildProjectSnapshot(source,target,buildProjectScope(resolved));
 const offline=openAdvisoryStore({cacheDir:target});
 try{
  assert.equal(matchNativeNpmCves(resolved,offline).matches.length,1);
  assert.ok(offline.getRecord('cveproject','CVE-2026-10001'));
  assert.equal(offline.getRecord('cveproject','CVE-2026-10002'),null);
  assert.equal(offline.getRecord('cveproject','CVE-2026-10003'),null);
  assert.deepEqual(offline.db.prepare('SELECT cve FROM nvd_records ORDER BY cve').all().map(row=>row.cve),['CVE-2026-10001']);
 }finally{offline.close()}
});

test('project indexes merge by covered bucket without pretending to be global',async t=>{
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'vv-project-index-')),source=path.join(root,'source'),target=path.join(root,'target');
 t.after(()=>{require('../lib/cache/db').closeCacheDbs();fs.rmSync(root,{recursive:true,force:true})});
 const db=openCacheDb({cacheDir:source}),at=Date.now();
 db.prepare("INSERT INTO cache_snapshots VALUES('cve_lookup',?,1,0,2,'{}')").run(at);
 const put=db.prepare('INSERT INTO cve_lookup VALUES(?,?,?,?,?,?)');
 put.run('package','example:one','CVEProject','CVE-2026-10001','a','{}');
 put.run('package','example:two','CVEProject','CVE-2026-10002','b','{}');db.close();
 const {exportCache,importCache}=require('../lib/cache/archive');
 for(const name of ['one','two']){
  const dep=makeDepRecord({ecosystem:'maven',namespace:'example',name,version:'1.0'}),archive=path.join(root,`${name}.tar.gz`);
  await exportCache(archive,{sourceDir:source,project:buildProjectScope(new Map([[name,dep]]))});
  await importCache(archive,{targetDir:target});
 }
 const result=openCacheDb({cacheDir:target});
 try{
  assert.deepEqual(result.prepare('SELECT lookup_key FROM cve_lookup ORDER BY lookup_key').all().map(r=>r.lookup_key),['example:one','example:two']);
  assert.equal(result.prepare("SELECT complete FROM cache_snapshots WHERE namespace='cve_lookup'").get().complete,0);
  assert.deepEqual(result.prepare("SELECT key FROM cache_entries WHERE namespace='airgap-cve-index' AND key LIKE 'p:%' ORDER BY key").all().map(r=>r.key),['p:example:one','p:example:two']);
 }finally{result.close()}
});

test('project export excludes other projects from prewarmed EPSS and EUVD enrichments',t=>{
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'vv-project-enrichment-')),source=path.join(root,'online'),target=path.join(root,'offline');t.after(()=>{require('../lib/cache/db').closeCacheDbs();fs.rmSync(root,{recursive:true,force:true})});
 const repo=require('../lib/cache/repository').createCacheRepository(source),kept='CVE-2026-10001',other='CVE-2026-10002',at=Date.now()-3600000;
 repo.put('catalogue','epss',{meta:{fetchedAt:at},entries:{[kept]:{score:0.3},[other]:{score:0.8}}},{fetchedAt:at});
 repo.put('catalogue','euvd-targeted',{entries:{[kept]:{item:{id:'EUVD-2026-1'},fetchedAt:at,stale:true},[other]:{item:{id:'EUVD-2026-2'},fetchedAt:at,stale:false}}},{fetchedAt:at});
 repo.put('catalogue','certfr-targeted',{entries:{[kept]:{items:[{ref:'CERTFR-2026-AVI-1'}],fetchedAt:at,stale:true},[other]:{items:[],fetchedAt:at,stale:false}}},{fetchedAt:at});
 repo.put('catalogue','kev-targeted',{entries:{[kept]:{item:{dateAdded:'2026-01-01'},fetchedAt:at,stale:false},[other]:{item:null,fetchedAt:at,stale:false}}},{fetchedAt:at});
 const d=makeDepRecord({ecosystem:'npm',name:'example',version:'1.0.0'});
 buildProjectSnapshot(source,target,buildProjectScope(new Map([['example',d]]),{cves:[kept]}));
 const out=require('../lib/cache/repository').createCacheRepository(target);
 for(const key of ['epss','euvd-targeted','certfr-targeted','kev-targeted']){const r=out.get('catalogue',key);assert.deepEqual(Object.keys(r.value.entries),[kept]);assert.equal(r.fetchedAt,at)}
 assert.equal(out.get('catalogue','euvd-targeted').value.entries[kept].stale,true);
});

test('targeted online consultations survive project export without a seed; later discoveries remain unknown',async t=>{
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'vv-targeted-airgap-')),source=path.join(root,'online'),target=path.join(root,'offline');
 t.after(()=>{require('../lib/cache/db').closeCacheDbs();fs.rmSync(root,{recursive:true,force:true})});
 const dep=(name,version)=>makeDepRecord({ecosystem:'maven',namespace:'example',name,version});
 const direct=dep('direct','1.0'),transitive=dep('transitive','2.0'),later=dep('later','3.0');
 const resolved=new Map([['direct',direct],['transitive',transitive]]);
 const document={id:'GHSA-airgap-test',affected:[{package:{ecosystem:'Maven',name:'example:transitive'},versions:['2.0']}]};
 let calls=0;
 const fetcher=async(url,init)=>{
  calls++;
  if(url.endsWith('/querybatch'))return Response.json({results:JSON.parse(init.body).queries.map(q=>q.package.name==='example:transitive'?{vulns:[{id:document.id}]}:{})});
  return Response.json(document);
 };
 assert.equal((await queryBatch([...resolved.values()],{cacheDir:source,fetcher})).length,1);
 assert.equal(calls,2);
 const store=openAdvisoryStore({cacheDir:source});assert.equal(store.getSourceCoverage('osv','Maven'),null);store.close();
 buildProjectSnapshot(source,target,buildProjectScope(resolved));
 const warnings=[];
 const offlineFetch=()=>assert.fail('offline consultation contacted the network');
 assert.equal((await queryBatch([direct,transitive],{cacheDir:target,offline:true,fetcher:offlineFetch,onWarning:w=>warnings.push(w)})).length,1);
 assert.equal(warnings.filter(w=>w.type==='osv-coverage').length,0);
 await queryBatch([later,{...direct,version:'1.1'}],{cacheDir:target,offline:true,fetcher:offlineFetch,onWarning:w=>warnings.push(w)});
 assert.match(warnings.find(w=>w.type==='osv-coverage').message,/2 Maven package\/version/);
});

test('a project archive built from the complete CVEProject archive records each package consultation; a partial corpus does not',t=>{
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'vv-project-native-coverage-'));
 t.after(()=>{require('../lib/cache/db').closeCacheDbs();fs.rmSync(root,{recursive:true,force:true})});
 const {cveEnvelope}=require('../lib/advisories/native'),{createDiscoveryCoverage}=require('../lib/scan/reliability'),at=Date.now();
 const raw=(id,name)=>({cveMetadata:{cveId:id,state:'PUBLISHED',dateUpdated:'2026-01-01T00:00:00Z'},containers:{cna:{affected:[{packageURL:`pkg:npm/${name}`,defaultStatus:'unaffected',versions:[{version:'0',lessThan:'2.0.0',versionType:'semver',status:'affected'}]}]}}});
 const hit=makeDepRecord({ecosystem:'npm',name:'kept',version:'1.0.0'}),clean=makeDepRecord({ecosystem:'npm',name:'clean',version:'3.0.0'});
 const resolved=new Map([[hit.coordKey,hit],[clean.coordKey,clean]]);
 function prepare(name,{fullArchive}){
  const source=path.join(root,name,'online'),target=path.join(root,name,'offline'),store=openAdvisoryStore({cacheDir:source});
  store.commit({records:[cveEnvelope(raw('CVE-2026-10001','kept'),{fetchedAt:at})],
   coverages:[{source:'cveproject',ecosystem:'*',fetchedAt:at,complete:false,provenance:{transport:'direct',releaseTag:'cve_fixture'}}]});
  // A system package the preparation consulted without the descriptor listing it.
  assert.deepEqual(store.getPackageRecords('system:apk:alpine:3.19','busybox',{source:'cveproject'}),[]);
  store.close();
  const db=openCacheDb({cacheDir:source});
  db.prepare("INSERT INTO cache_snapshots VALUES('cve_lookup',?,1,0,1,?)").run(at,JSON.stringify({releaseTag:'cve_fixture',fullArchive}));db.close();
  buildProjectSnapshot(source,target,buildProjectScope(resolved));
  return openAdvisoryStore({cacheDir:target});
 }
 const offline=prepare('full',{fullArchive:true});
 try{
  const kept=offline.getQuery({source:'cveproject',ecosystem:'npm',name:'kept',version:'*'},{ttlMs:1e12});
  assert.deepEqual(kept.ids,['CVE-2026-10001']);assert.equal(kept.provenance.transport,'project-archive');
  assert.deepEqual(offline.getQuery({source:'cveproject',ecosystem:'npm',name:'clean',version:'*'},{ttlMs:1e12}).ids,[]);
  assert.deepEqual(offline.getQuery({source:'cveproject',ecosystem:'system:apk:alpine:3.19',name:'busybox',version:'*'},{ttlMs:1e12}).ids,[]);
  assert.equal(offline.getSourceCoverage('cveproject','*').complete,false,'the project archive never claims the global corpus');
  const coverage=createDiscoveryCoverage();
  for(const dep of resolved.values())coverage.consulted(dep,'osv');
  assert.equal(coverage.assess(resolved,{store:offline,options:{offline:true},nativeSources:['cveproject']}),null);
 }finally{offline.close()}
 const partial=prepare('partial',{fullArchive:false});
 try{
  assert.equal(partial.getQuery({source:'cveproject',ecosystem:'npm',name:'kept',version:'*'},{ttlMs:1e12}),null);
  const coverage=createDiscoveryCoverage();
  for(const dep of resolved.values())coverage.consulted(dep,'osv');
  // Without the archive's consultations the packages are assessed by OSV alone, the one source that answered;
  // nothing failed, so nothing is stated about them.
  assert.equal(coverage.assess(resolved,{store:partial,options:{offline:true},nativeSources:['cveproject']}),null);
 }finally{partial.close()}
});

test('project export leaves out the generic cache of other scans and keeps what this preparation read',t=>{
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'vv-project-generic-')),source=path.join(root,'online'),target=path.join(root,'offline');
 t.after(()=>{require('../lib/cache/db').closeCacheDbs();fs.rmSync(root,{recursive:true,force:true})});
 const at=Date.now(),dep=makeDepRecord({ecosystem:'maven',namespace:'example',name:'kept',version:'1.0'});
 // Left by other scans of the machine: written outside this process's access log.
 const other=openCacheDb({cacheDir:source});
 const entry=other.prepare("INSERT INTO cache_entries VALUES(?,?,?,NULL,0,'text',?,'{}')"),snapshot=other.prepare("INSERT INTO cache_snapshots VALUES(?,?,1,0,2,'{}')");
 entry.run('maven-pom','org.other__client-lib__1.0.pom',at,Buffer.from('<project/>'));
 entry.run('application-snapshot','wpvulnerability-v1-plugin-other-site.json',at,Buffer.from('{}'));
 entry.run('system-osv:Other:9','pkg',at,Buffer.from('[]'));snapshot.run('system-osv:Other:9',at);
 entry.run('system-osv:Test:1','unread',at,Buffer.from('[]'));other.close();
 const repo=require('../lib/cache/repository').createCacheRepository(source);
 repo.put('maven-pom','example__kept__1.0.pom','<project/>');
 repo.putSnapshot('system-osv:Test:1',{complete:true,recordCount:2});repo.put('system-osv:Test:1','read','[]');
 buildProjectSnapshot(source,target,buildProjectScope(new Map([[dep.coordKey,dep]])));
 const db=openCacheDb({cacheDir:target});
 try{
  assert.deepEqual(db.prepare("SELECT namespace,key FROM cache_entries WHERE namespace<>'airgap-cve-index' ORDER BY namespace,key").all().map(row=>`${row.namespace}/${row.key}`),
   ['maven-pom/example__kept__1.0.pom','system-osv:Test:1/read','system-osv:Test:1/unread']);
  // A namespace described by a snapshot travels whole; another system's does not travel at all.
  assert.deepEqual(db.prepare('SELECT namespace FROM cache_snapshots ORDER BY namespace').all().map(row=>row.namespace),['system-osv:Test:1']);
 }finally{db.close()}
});

test('project export carries the CVE records a warmed publisher advisory names and those the preparation looked up',t=>{
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'vv-project-lookups-')),source=path.join(root,'online'),target=path.join(root,'offline');
 t.after(()=>{require('../lib/cache/db').closeCacheDbs();fs.rmSync(root,{recursive:true,force:true})});
 const {cveEnvelope}=require('../lib/advisories/native'),at=Date.now();
 const raw=(id,product)=>({cveMetadata:{cveId:id,state:'PUBLISHED',dateUpdated:'2026-01-01T00:00:00Z'},containers:{cna:{affected:[{vendor:'example',product,defaultStatus:'affected'}]}}});
 const ids=['CVE-2026-20001','CVE-2026-20002','CVE-2026-20003','CVE-2026-20009'],store=openAdvisoryStore({cacheDir:source});
 store.commit({records:[cveEnvelope(raw(ids[0],'cms'),{fetchedAt:at}),cveEnvelope(raw(ids[1],'tool'),{fetchedAt:at}),cveEnvelope({cveMetadata:{cveId:ids[2],state:'PUBLISHED',dateUpdated:'2026-01-01T00:00:00Z'},containers:{cna:{affected:[{packageURL:'pkg:npm/identified',defaultStatus:'affected'}]}}},{fetchedAt:at}),cveEnvelope(raw(ids[3],'elsewhere'),{fetchedAt:at})]});
 assert.ok(store.getRecord('cveproject',ids[1]));
 // A binary identified during the preparation is looked up as a package the descriptor does not list.
 assert.equal(store.getPackageRecords('npm','identified',{source:'cveproject'}).length,1);store.close();
 const db=openCacheDb({cacheDir:source}),insert=db.prepare("INSERT INTO nvd_records VALUES(?,'live',?,NULL,?,1,'{}')");
 for(const id of ids)insert.run(id,at,Buffer.from([1]));db.close();
 require('../lib/cache/repository').createCacheRepository(source).put('application-snapshot','wpvulnerability-v1-core-6.6.2.json',{vulnerabilities:[{source:[{id:ids[0]}]}]});
 // No package coordinate at all: a CMS instance and binaries only.
 assert.deepEqual(buildProjectSnapshot(source,target,buildProjectScope(new Map())),{packages:0,images:0});
 const offline=openAdvisoryStore({cacheDir:target});
 try{
  for(const id of ids.slice(0,3))assert.ok(offline.getRecord('cveproject',id),id);
  assert.equal(offline.getRecord('cveproject',ids[3]),null);
  assert.deepEqual(offline.db.prepare('SELECT cve FROM nvd_records ORDER BY cve').all().map(row=>row.cve),ids.slice(0,3));
 }finally{offline.close()}
});

test('a project export without packages, images or any consulted data is refused',t=>{
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'vv-project-empty-'));
 t.after(()=>{require('../lib/cache/db').closeCacheDbs();fs.rmSync(root,{recursive:true,force:true})});
 openCacheDb({cacheDir:path.join(root,'online')}).close();
 assert.throws(()=>buildProjectSnapshot(path.join(root,'online'),path.join(root,'offline'),buildProjectScope(new Map())),/empty prepared project scope/);
});

test('project export keeps, inside a shared registry map, only the keys this preparation used',t=>{
 const root=fs.mkdtempSync(path.join(os.tmpdir(),'vv-project-maps-')),source=path.join(root,'online'),target=path.join(root,'offline');
 t.after(()=>{require('../lib/cache/db').closeCacheDbs();fs.rmSync(root,{recursive:true,force:true})});
 const at=Date.now(),json=require('../lib/cache/json'),dep=makeDepRecord({ecosystem:'maven',namespace:'example',name:'kept',version:'1.0'});
 // Filled by other scans of the machine, outside this process's access log.
 const other=openCacheDb({cacheDir:source}),entry=other.prepare("INSERT INTO cache_entries VALUES('auxiliary',?,?,NULL,0,?,?,'{}')");
 entry.run('maven-exists-cache.json',at,'json',Buffer.from(JSON.stringify({meta:{fetchedAt:at},entries:{'example:kept':true,'com.client.private:billing':false}})));
 entry.run('eol-cache.json',at,'json',Buffer.from(JSON.stringify({meta:{fetchedAt:at},entries:{spring:[{cycle:'6'}],drupal:[{cycle:'10'}]},fetchedAt:{spring:at,drupal:at}})));
 entry.run('npm-registry',at,'json',Buffer.from(JSON.stringify({meta:{fetchedAt:at},entries:{'other-client-lib@1.0.0':{latest:'2.0.0'}}})));
 entry.run('retire-signatures',at,'text',Buffer.from('{"jquery":{}}'));other.close();
 const exists=json.load(source,'maven-exists-cache.json',{entries:{}}),eol=json.load(source,'eol-cache.json',{entries:{}}),npm=json.load(source,'npm-registry',{entries:{}});
 assert.equal(exists.entries['example:kept'],true);assert.ok(eol.entries.spring);
 // A pass over the whole map uses none of its entries; a new lookup is written and saved.
 assert.equal(Object.keys(json.allEntries(npm.entries)).length,1);
 // A stale map is emptied, refilled by the scan, then completed with its previous entries.
 const previous={entries:exists.entries,fetchedAt:at};exists.entries={};
 exists.entries['example:kept']=true;exists.entries['example:parent']=true;
 require('../lib/cache/policy').preserveEntries(exists,previous);json.save(source,'maven-exists-cache.json',exists);
 assert.equal(typeof require('../lib/cache/repository').createCacheRepository(source).get('auxiliary','retire-signatures').value,'string');
 buildProjectSnapshot(source,target,buildProjectScope(new Map([[dep.coordKey,dep]])));
 const repo=require('../lib/cache/repository').createCacheRepository(target);
 assert.deepEqual(Object.keys(repo.get('auxiliary','maven-exists-cache.json').value.entries).sort(),['example:kept','example:parent']);
 assert.deepEqual(repo.get('auxiliary','eol-cache.json').value,{meta:{fetchedAt:at},entries:{spring:[{cycle:'6'}]},fetchedAt:{spring:at}});
 assert.deepEqual(repo.get('auxiliary','npm-registry').value.entries,{});
 assert.equal(repo.get('auxiliary','retire-signatures').value,'{"jquery":{}}');
 // The local map is saved whole: the machine keeps what its other scans cached.
 assert.equal(require('../lib/cache/repository').createCacheRepository(source).get('auxiliary','maven-exists-cache.json').value.entries['com.client.private:billing'],false);
});
