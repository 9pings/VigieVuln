'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {createDiscoveryCoverage,isBlocking}=require('../lib/scan/reliability');
const {summarizeCveRecords}=require('../lib/findings/cve-record-coverage');
const dep={ecosystem:'npm',name:'fixture',artifactId:'fixture',version:'1.0.0',versions:['1.0.0','2.0.0']};
const deps=new Map([['fixture',dep]]);
// The discovery coverage records units (lib/freshness/verification.js); it no longer writes warnings of its own.
const {buildVerification}=require('../lib/freshness/verification');
function verify(coverage,map,options){
 assert.deepEqual(coverage.assessAll(map,options),[]);
 return buildVerification({units:coverage.verificationUnits()});
}
test('each installed version requires OSV, even with zero findings; the one source that exists for a package is not a gap',()=>{
 const coverage=createDiscoveryCoverage();
 coverage.consulted(dep,'osv','1.0.0');
 coverage.consulted(dep,'vigievuln','2.0.0');
 // A version without its OSV answer is not checked (a complementary source does not check it); a version
 // OSV answered alone is checked: nothing is stated about it.
 let v=verify(coverage,deps);
 assert.equal(v.state,'partial');assert.equal(v.nothingChecked,false);
 assert.deepEqual(v.coordinates,{total:2,verified:1,unverified:1,notCheckable:0});
 assert.deepEqual(v.unverified.map(g=>[g.unit,g.cause,g.source,g.items]),[['package','source-unreachable','osv',['fixture@2.0.0']]]);
 assert.deepEqual(v.units.map(u=>[u.id,u.state,u.by]),[['fixture@1.0.0','verified','osv'],['fixture@2.0.0','unverified',undefined]]);
 coverage.consulted(dep,'cveproject','1.0.0');
 coverage.consulted(dep,'osv','2.0.0');
 v=verify(coverage,deps);
 assert.equal(v.state,'complete');assert.deepEqual(v.unverified,[]);
});
test('a missing CVE record blocks when a record source failed, not when the user disabled them or for an alias',()=>{
 const id='CVE-2024-10001',row={source:'osv',cve:{id}};
 // Both record sources disabled by the user: stated, not a failure.
 const disabled=summarizeCveRecords([row],{nvd:false,euvd:false});
 assert.equal(isBlocking(disabled.warning),false);assert.equal(disabled.warning.kind,'limit');
 assert.equal(disabled.coverage.missing,1);
 // Offline without a saved record for the finding's own CVE: a limit of the saved data, folded into the
 // scan's one freshness warning (lib/scan/freshness.js). Online, a record source that failed: a failure.
 const offline=summarizeCveRecords([row],{offline:true,euvd:false});
 assert.equal(isBlocking(offline.warning),false);assert.equal(offline.warning.kind,'limit');assert.equal(offline.warning.savedData.state,'missing');
 const failed=summarizeCveRecords([{source:'osv',cve:{id}}],{euvd:false});
 assert.ok(isBlocking(failed.warning));assert.equal(failed.warning.kind,'failure');
 // An alias of a finding described by its own CVE record needs no record of its own.
 const alias={source:'osv',cve:{id:'CVE-2024-10002',aliases:[id],description:'Heap overflow in the parser.',nvdEvidence:{records:[{id:'CVE-2024-10002'}]}}};
 const aliased=summarizeCveRecords([alias],{offline:true,euvd:false});
 assert.equal(isBlocking(aliased.warning),false);
 row.cve.sourceAdvisoryId='GHSA-fixture';
 assert.equal(isBlocking(summarizeCveRecords([row],{nvd:false,euvd:false}).warning),false);
});

test('a required POM on a private Maven mirror retries a temporary 429 and keeps its timeout per attempt',async()=>{
 const {fetchPomFromRepos,createRepoHealth}=require('../lib/providers/maven/repo');
 const {guardedFetch,createSourceHealth}=require('../lib/scan/source-health');
 const waits=[],notices=[],signals=[];
 const fetcher=guardedFetch({health:createSourceHealth(),retries:1,sleep:async ms=>waits.push(ms),onRetry:n=>notices.push(n),
  fetch:async(url,options)=>{signals.push(options.signal);return signals.length===1?
   new Response('',{status:429,headers:{'retry-after':'8'}}):new Response('<project/>');}});
 const result=await fetchPomFromRepos([{url:'https://mirror.invalid/maven/'}],'org.example','lib','1',{fetcher,health:createRepoHealth()});
 assert.equal(result.body,'<project/>');assert.deepEqual(waits,[8000]);assert.equal(notices[0].code,'HTTP 429');
 assert.notEqual(signals[0],signals[1]);
});

test('analyse publishes a host summary with one CVE record; OSV excluded by option is not checkable; missing saved OSV data offline is not checked',async t=>{
 const fs=require('node:fs'), os=require('node:os'), path=require('node:path'), {spawnSync}=require('node:child_process');
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'vv-publish-host-'));t.after(()=>{require('../lib/cache/db').closeCacheDbs();fs.rmSync(dir,{recursive:true,force:true});});
 const root=path.join(dir,'root'), cacheDir=path.join(dir,'cache'), out=path.join(dir,'out'), input=path.join(dir,'inventory.json');
 fs.mkdirSync(path.join(root,'etc'),{recursive:true});fs.writeFileSync(path.join(root,'etc/os-release'),'ID=debian\nVERSION_ID=12\n');
 fs.mkdirSync(path.join(root,'var/lib/dpkg'),{recursive:true});
 fs.writeFileSync(path.join(root,'var/lib/dpkg/status'),'Package: fixture\nStatus: install ok installed\nVersion: 1.0-1\nArchitecture: amd64\nSource: fixture (1.0-1)\n');
 const {acquireInventories,createSnapshot}=require('../lib/artifacts/scan');
 const targets=await acquireInventories(root,{offline:true});
 targets[0].metadata.systemApplications={applications:[],inventory:[],relations:[]};
 fs.writeFileSync(input,JSON.stringify(createSnapshot(targets)));
 const cve='CVE-2024-12345';
 await require('../lib/system-inventory').importSystemAdvisories([{id:cve,summary:'Example advisory',affected:[{package:{ecosystem:'Debian:12',name:'fixture'},versions:['1.0-1']}]}],
  {distribution:targets[0].distribution,cacheDir,complete:true});
 const store=require('../lib/advisories/store').openAdvisoryStore({cacheDir});
 store.commit({queries:['system:deb:debian:12','system:deb:debian:*'].map(ecosystem=>({source:'cveproject',ecosystem,name:'fixture',version:'*',ids:[],complete:true,fetchedAt:Date.now()}))});store.close();
 const run=(extra=[],cache=cacheDir)=>spawnSync(process.execPath,[path.resolve(__dirname,'../vigievuln.js'),'system','scan',input,'--offline','--lang','fr','--cache-dir',cache,'--report-output',out,'--no-distro-advisories','--no-gcve','--enrich','none',...extra],
  {cwd:dir,encoding:'utf8',env:{PATH:process.env.PATH,HOME:dir,USERPROFILE:dir}});
 const good=run();assert.equal(good.status,0,good.stderr+good.stdout);
 const files=fs.readdirSync(out);assert.deepEqual(files.sort(),['SHA256SUMS','cve-report.html','findings.json']);
 const before=new Map(files.map(file=>[file,fs.readFileSync(path.join(out,file))]));
 const doc=JSON.parse(before.get('findings.json'));assert.equal(doc.summary.scanReliable,true);assert.equal(doc.cve.length,1);
 const html=before.get('cve-report.html').toString();assert.match(html,/CVE-2024-12345/);assert.match(html,/"prefix":"host-".*?"id":"priority"/s);
 // OSV excluded by the user's option: the package is not checkable (source excluded by option), which
 // neither makes the report partial nor fails a strict run.
 const excluded=run(['--no-osv','--fail-on-incomplete','advisories']);
 assert.equal(excluded.status,0,excluded.stderr);assert.doesNotMatch(excluded.stderr,/Scan annulé|Couverture incomplète|Code de sortie 2/);
 const limited=JSON.parse(fs.readFileSync(path.join(out,'findings.json'),'utf8'));
 assert.equal(limited.summary.scanReliable,true);assert.equal(limited.verification.state,'complete');
 assert.deepEqual(limited.verification.notCheckable.map(n=>[n.reason,n.items]),[['excluded',['fixture@1.0-1']]]);
 assert.match(excluded.stdout,/Non vérifiables : 1 \(source exclue par option 1\)/);
 const limitedHtml=fs.readFileSync(path.join(out,'cve-report.html'),'utf8');
 assert.doesNotMatch(limitedHtml.replace(/<script[\s\S]*?<\/script>/g,''),/class="banner fail" role="alert"/);assert.match(limitedHtml,/Ce qui a été évalué/);
 // Offline, a package the saved OSV data does not cover is not checked (not in the saved data): the CVE list
 // consulted it, but the CVE list does not check a Debian package. The report is written, partial; nothing at
 // all could be checked, so the run exits 2 (and --fail-on-incomplete advisories asks for it too).
 const missingOsv=path.join(dir,'cache-without-osv');
 const bare=require('../lib/advisories/store').openAdvisoryStore({cacheDir:missingOsv});
 bare.commit({queries:['system:deb:debian:12','system:deb:debian:*'].map(ecosystem=>({source:'cveproject',ecosystem,name:'fixture',version:'*',ids:[],complete:true,fetchedAt:Date.now()}))});bare.close();
 for(const extra of [[],['--fail-on-incomplete','advisories']]){
  const strict=run(extra,missingOsv);
  assert.equal(strict.status,2,strict.stderr);assert.doesNotMatch(strict.stderr,/Scan annulé|Couverture incomplète/);
  assert.match(strict.stderr,/Code de sortie 2\s?: aucun paquet n’a pu être vérifié/);
  const offline=JSON.parse(fs.readFileSync(path.join(out,'findings.json'),'utf8'));
  assert.equal(offline.summary.scanReliable,false);assert.equal(offline.verification.nothingChecked,true);
  assert.deepEqual(offline.verification.unverified.map(g=>[g.unit,g.cause,g.source,g.scope,g.items]),[['package','not-saved','osv','dpkg debian 12',['fixture@1.0-1']]]);
  const unit=offline.verification.units.find(u=>u.id==='fixture@1.0-1');
  assert.ok(unit.checks.cveproject&&unit.state==='unverified',JSON.stringify(unit));
  assert.ok(!offline.warnings.some(w=>w.code==='package-advisory-coverage'||w.code==='saved-data-freshness'),JSON.stringify(offline.warnings));
  assert.notEqual(offline.summary.systems[0].state,'clean');
  assert.match(strict.stdout,/Non vérifié : 1 paquet sur 1 \(dpkg debian 12, root\) — absents des données enregistrées/);
 }
});

test('a package no source checked is not checked, while raw binary identities are no package unit',()=>{
 const library={ecosystem:'cargo',name:'example',version:'1.0',coordKey:'cargo:example'};
 const binary={ecosystem:'binary',provenance:'binary',name:'libexample.so',coordKey:'binary:libexample.so'};
 const v=verify(createDiscoveryCoverage(),new Map([[library.coordKey,library],[binary.coordKey,binary]]));
 assert.equal(v.state,'partial');assert.equal(v.nothingChecked,true);
 assert.deepEqual(v.units.map(u=>[u.id,u.state]),[['example@1.0','unverified']]);
 assert.equal(require('../lib/scan/reliability').incompleteCheck({capability:'advisories',execution:'not-applicable',reason:'No installed components in this ecosystem.'}),false);
});

test('binary product/version identification is no unit; extracted Go dependencies still require OSV',()=>{
 const binaries=[{ecosystem:'binary',provenance:'binary',name:'unknown.so'},
  {ecosystem:'binary',provenance:'binary',name:'libc.so',identity:{name:'GNU C Library',version:'2.39',source:'circl:hashlookup'}},
  {ecosystem:'binary',provenance:'binary',name:'vendor.dll',identity:{ecosystem:'nuget',name:'Vendor.Library',version:'1.2.3',source:'deps.dev'}}];
 const deps=new Map(binaries.map((d,i)=>['binary:'+i,d]));
 const coverage=createDiscoveryCoverage();
 let v=verify(coverage,deps);assert.equal(v.state,'complete');assert.deepEqual(v.units,[]);
 const module={ecosystem:'go',provenance:'binary-module',name:'example.org/library',version:'v1.2.3',coordKey:'binary-module:library'};
 deps.set(module.coordKey,module);
 v=verify(coverage,deps);
 assert.deepEqual(v.unverified.map(g=>[g.cause,g.source,g.items]),[['source-unreachable','osv',['example.org/library@v1.2.3']]]);
 // The CVE list alone does not check a Go module; OSV does.
 coverage.consulted(module,'cveproject');v=verify(coverage,deps);assert.equal(v.state,'partial');
 coverage.consulted(module,'osv');v=verify(coverage,deps);assert.equal(v.state,'complete');
 assert.deepEqual(v.units.map(u=>[u.id,u.state,u.by]),[['example.org/library@v1.2.3','verified','osv']]);
});

test('CLI publishes raw binaries as inventory, with or without a cached product/version identity',t=>{
 const fs=require('node:fs'),path=require('node:path'),os=require('node:os'),crypto=require('node:crypto');
 const {spawnSync}=require('node:child_process');
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'vv-binary-advisory-'));
 t.after(()=>{require('../lib/cache/db').closeCacheDbs();fs.rmSync(dir,{recursive:true,force:true});});
 const src=path.join(dir,'source'),cacheDir=path.join(dir,'.vigie-vuln');fs.mkdirSync(src);
 const bytes=Buffer.concat([Buffer.from([0x4d,0x5a]),Buffer.alloc(62)]);
 fs.writeFileSync(path.join(src,'library.dll'),bytes);
 const hash=crypto.createHash('sha256').update(bytes).digest('hex');
 for(const identity of [null,{name:'Example native library',version:'1.2.3',ecosystem:null,source:'circl:hashlookup'}]){
  require('../lib/cache/json').save(cacheDir,'hash-id',{_fetchedAt:Date.now(),entries:{[hash]:identity}});
  const out=path.join(dir,identity?'identified':'unknown');
  const result=spawnSync(process.execPath,[path.resolve(__dirname,'../vigievuln.js'),'scan',src,'--offline',
   '--report-html','--report-json','-o',out],
   {cwd:dir,env:{PATH:process.env.PATH,HOME:dir,USERPROFILE:dir,FORCE_COLOR:'0'},encoding:'utf8',timeout:30000});
  assert.equal(result.status,0,result.stdout+'\n'+result.stderr);
  const doc=JSON.parse(fs.readFileSync(path.join(out,'findings.json'),'utf8'));
  assert.equal(doc.summary.scanReliable,true);assert.equal(doc.cve.length,0);
  assert.equal(doc.unmanaged.length,1);assert.deepEqual(doc.unmanaged[0].identity,identity);
  assert.doesNotMatch(result.stderr,/Scan cancelled|No verified package\/version assessment/);
  assert.match(fs.readFileSync(path.join(out,'cve-report.html'),'utf8'),/library.dll/);
 }
});

test('a Maven CVE detail is redundant only for versions already known to be affected',()=>{
 const {collectPackageNvdBindings}=require('../lib/providers/nvd/package-ranges');
 const dep={ecosystem:'maven',groupId:'org.example',artifactId:'library',version:'1.0',versions:['1.0','2.0']};
 const id='CVE-2024-10001',known={dep,cve:{id},source:'osv'};
 const store={getPackageRecords:()=>[{source:'osv',document:{id,affected:[{package:{ecosystem:'Maven',name:'org.example:library'}}]}}]};
 const deps=new Map([['library',dep]]);
 assert.equal(collectPackageNvdBindings(deps,store,[known]).length,1);
 assert.deepEqual(collectPackageNvdBindings(deps,store,[known,{...known,dep:{...dep,version:'2.0'}}]),[]);
});

test('publication(): a non-fatal blocker publishes an incomplete report; no blocker is neither',()=>{
 const {publication,coverageWarning}=require('../lib/scan/reliability');
 const gap=coverageWarning('Advisory discovery is incomplete for 1 package/version(s).',{code:'package-advisory-coverage',fatal:false});
 const p=publication([gap,{type:'suppressed',severity:'info',message:'note'}],{inventoryCount:3});
 assert.equal(p.cancel,false);assert.equal(p.incomplete,true);assert.deepEqual(p.blockers,[gap]);assert.deepEqual(p.reasons,[]);
 const clean=publication([{type:'suppressed',severity:'info',message:'note'}],{inventoryCount:3});
 assert.equal(clean.cancel,false);assert.equal(clean.incomplete,false);assert.deepEqual(clean.blockers,[]);
 assert.deepEqual(publication([],{inventoryCount:0}),{blockers:[],cancel:false,incomplete:false,reasons:[]});
});

test('publication(): a fatal blocker, or no inventory with an inventory blocker, cancels',()=>{
 const {publication,coverageWarning}=require('../lib/scan/reliability');
 const fatal=coverageWarning('No advisory source assessed any package.',{code:'package-advisory-coverage',fatal:true});
 const other={type:'osv-coverage',message:'OSV gap'};
 const p=publication([other,fatal],{inventoryCount:2});
 assert.equal(p.cancel,true);assert.equal(p.incomplete,false);assert.deepEqual(p.reasons,[fatal,other],'decisive gap first, then every other gap');
 const unreadable={type:'parse-error',message:'package-lock.json parse failed'};
 const empty=publication([unreadable,other],{inventoryCount:0});
 assert.equal(empty.cancel,true);assert.deepEqual(empty.reasons,[unreadable,other]);
 // An empty inventory with only an advisory-type blocker is not an inventory failure.
 assert.equal(publication([other],{inventoryCount:0}).cancel,false);
 // The same inventory blocker with an inventory publishes.
 assert.equal(publication([unreadable],{inventoryCount:1}).incomplete,true);
 // A manifest without a lockfile is complete for what it declares: no cancellation, not incomplete,
 // even when it pins nothing.
 const noLock={type:'no-lockfile',message:'package.json without lockfile'};
 assert.deepEqual(publication([noLock],{inventoryCount:0,strict:['inventory']}),{blockers:[],cancel:false,incomplete:false,reasons:[]});
});

test('the kinds: failures of VigieVuln or of a source it needed, limits of the input or of the sources',()=>{
 const {warningKind,checkKind,classifyWarnings}=require('../lib/scan/reliability');
 const failures=[{type:'parse-error',message:'poetry.lock parse failed'},
  {type:'source-unavailable',reliabilityFailure:true,message:'OSV: refresh failed'},
  {type:'osv-coverage',message:'OSV: offline coverage is incomplete for 2 PyPI package/version(s) without a verified consultation'},
  {type:'dependency-coverage',reason:'maven-central-sha1-failed',message:'hash lookup failed'},
  {type:'dependency-coverage',ecosystem:'cpp',reason:'conancenter-cached-evidence-unavailable',message:'C/C++: openssl is inventoried but not matchable'},
  {type:'dependency-coverage',ecosystem:'cpp',kind:'failure',reason:'cpp-discovery-limit',message:'C/C++ discovery limit reached.'},
  {type:'cms-coverage',code:'CMS_PROVIDER_FAILED',message:'provider failed'},
  {type:'image-scan-failed',reason:'image-acquisition-failed',message:'HTTP 503'}];
 const limits=[{type:'no-lockfile',message:'composer.json without composer.lock'},
  {type:'unresolved-versions',message:'2 Maven dep(s) without a concrete version'},
  {type:'go-coverage',reason:'workspace-graph-not-resolved',message:'Go workspace graph was not resolved'},
  {type:'local-replace',message:'replaced by local path'},
  {type:'packagist-non-packagist-package',message:'from another registry'},
  {type:'dependency-coverage',reason:'android-vendor',reliabilityFailure:true,message:'Vendor and SoC fixes are not assessed.'},
  {type:'dependency-coverage',reason:'sbom-unverified',message:'SBOM publisher identity and signatures were not verified.'},
  {type:'dependency-coverage',ecosystem:'cpp',reason:'conancenter-upstream-repository-unmapped',message:'C/C++: eigen is not matchable'},
  {type:'dependency-coverage',ecosystem:'cpp',reason:'conancenter-product-records-undetermined',message:'undetermined records'},
  {type:'dependency-coverage',ecosystem:'cargo',message:'2 Cargo git/path/other-registry component(s) are not crates.io packages'},
  {type:'scan-reliability',reliabilityFailure:true,code:'distribution-eol',message:'Alpine Linux v3.12 reached end of life'},
  {type:'cms-coverage',code:'CMS_VERSION_UNKNOWN',message:'version unavailable'},
  {type:'cms-coverage',code:'CMS_ADVISORY_NOT_QUALIFIED',message:'not qualified'}];
 for(const w of failures)assert.equal(warningKind(w),'failure',w.message);
 for(const w of limits)assert.equal(warningKind(w),'limit',w.message);
 // A suppression note or an unpinned image says nothing about what was assessed.
 assert.equal(warningKind({type:'suppressed',severity:'info',message:'note'}),null);
 // The JSON keeps every fact with its kind; a limit never carries the failure flag.
 const [eol]=classifyWarnings([limits[10]]);assert.equal(eol.kind,'limit');assert.equal(eol.reliabilityFailure,false);
 assert.equal(checkKind({capability:'advisories',collector:'android-vendor',execution:'partial'}),'limit');
 assert.equal(checkKind({capability:'advisories',collector:'alpine-tracker',execution:'partial',reason:'4 tracker requests failed'}),'failure');
 assert.equal(checkKind({capability:'advisories',collector:'android-security-updates',execution:'failed'}),'failure');
 assert.equal(checkKind({capability:'advisories',applicationId:'a',diagnostic:'CMS_PROVIDER_UNCONFIGURED',execution:'not-run'}),'limit');
 assert.equal(checkKind({capability:'advisories',applicationId:'a',diagnostic:'CMS_ADVISORY_STALE',execution:'partial'}),'failure');
 assert.equal(checkKind({capability:'advisories',execution:'completed'}),null);
});

test('package/version discovery: unknown versions, other vendors and C/C++ without identity are not checkable; a missing answer is not checked',()=>{
 const coverage=createDiscoveryCoverage();
 const unknown={ecosystem:'cargo',name:'aho-corasick',version:null,coordKey:'cargo:aho'};
 const vendor={ecosystem:'system',manager:'apk',name:'nginx',version:'1.19.7-r1',distribution:{id:'alpine',versionId:'3.13.2'},packageOrigin:{status:'third-party'},coordKey:'apk:nginx'};
 const theme={ecosystem:'cpp',name:'ghost/themes/casper',version:null,coordKey:'cpp:casper',packageMetadata:{cpp:{assessment:{reason:'Git metadata unavailable'}}}};
 const failed={ecosystem:'npm',name:'left-pad',artifactId:'left-pad',version:'1.3.0',coordKey:'npm:left-pad'};
 // Not checkable never makes a report partial, nor "nothing checked".
 const only=verify(coverage,new Map([[unknown.coordKey,unknown],[vendor.coordKey,vendor],[theme.coordKey,theme]]));
 assert.equal(only.state,'complete');assert.equal(only.nothingChecked,false);
 assert.deepEqual(only.coordinates,{total:0,verified:0,unverified:0,notCheckable:3});
 assert.deepEqual(only.notCheckable.map(n=>[n.reason,n.items.sort()]),[['version-unknown',['aho-corasick@?','ghost/themes/casper@?']],['no-source',['nginx@1.19.7-r1']]]);
 const both=verify(createDiscoveryCoverage(),new Map([[unknown.coordKey,unknown],[failed.coordKey,failed]]));
 assert.equal(both.state,'partial');assert.equal(both.nothingChecked,true,'every unit to check unchecked');
 assert.deepEqual(both.unverified.map(g=>g.items),[['left-pad@1.3.0']]);
 assert.deepEqual(both.notCheckable.map(n=>[n.reason,n.items]),[['version-unknown',['aho-corasick@?']]]);
});

test('publication(): --fail-on-incomplete cancels only when a blocker capability is required',()=>{
 const {publication,warningCapability}=require('../lib/scan/reliability');
 const structural={type:'dependency-coverage',message:'1 Maven POM(s) could not be resolved'};
 const advisory={type:'osv-coverage',message:'OSV gap'};
 const declared={type:'scan-reliability',reliabilityFailure:true,capability:'sources',message:'source gap'};
 assert.equal(warningCapability(structural),'inventory');assert.equal(warningCapability(advisory),'advisories');assert.equal(warningCapability(declared),'advisories');
 const inv=publication([structural],{inventoryCount:1,strict:['inventory']});
 assert.equal(inv.cancel,true);assert.deepEqual(inv.reasons,[structural]);
 assert.deepEqual(publication([structural],{inventoryCount:1,strict:['advisories']}),{blockers:[structural],cancel:false,incomplete:true,reasons:[]});
 // 'sources' is treated as 'advisories', in the strict list and in a warning's capability.
 assert.deepEqual(publication([advisory],{inventoryCount:1,strict:['sources']}).reasons,[advisory]);
 assert.deepEqual(publication([declared],{inventoryCount:1,strict:['advisories']}).reasons,[declared]);
 assert.equal(publication([advisory],{inventoryCount:1,strict:['inventory']}).cancel,false);
 assert.equal(publication([advisory],{inventoryCount:1,strict:['recipes']}).cancel,false);
});

test('nothing checked only when every unit to check lacks a counting check',()=>{
 const coverage=createDiscoveryCoverage();
 const a={ecosystem:'npm',name:'first',artifactId:'first',version:'1.0.0'},b={ecosystem:'npm',name:'second',artifactId:'second',version:'2.0.0'};
 const both=new Map([['first',a],['second',b]]);
 let v=verify(coverage,both);
 assert.deepEqual(v.coordinates,{total:2,verified:0,unverified:2,notCheckable:0});assert.equal(v.nothingChecked,true);
 // One version checked by OSV: still partial, no longer "nothing checked".
 coverage.consulted(a,'osv');
 v=verify(coverage,both);
 assert.equal(v.coordinates.unverified,1);assert.equal(v.nothingChecked,false);assert.equal(v.state,'partial');
 // Within a single package, a version checked only by a complementary source is not checked.
 const multi=createDiscoveryCoverage();
 multi.consulted(dep,'cveproject','1.0.0');
 v=verify(multi,deps);assert.equal(v.coordinates.total,2);assert.equal(v.coordinates.unverified,2);assert.equal(v.nothingChecked,true);
 // Nothing to check: no unit, complete.
 v=verify(createDiscoveryCoverage(),new Map());assert.equal(v.state,'complete');assert.equal(v.nothingChecked,false);
});
