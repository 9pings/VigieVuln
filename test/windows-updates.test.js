'use strict';
const {test}=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),os=require('node:os');
const {assessInventories,writeSnapshot,readSnapshot,systemDep}=require('../lib/artifacts/scan');
const {buildFindings}=require('../lib/reports/json-export');
const {generateHtmlReport,generateWordReport}=require('../lib/reports/cve-report');
const {parseDocument,DomUtils}=require('htmlparser2');
const fixture=id=>JSON.parse(fs.readFileSync(path.join(__dirname,'fixtures/msrc',id+'.json'),'utf8'));
function memory(){const data=new Map();return {data,get:(ns,key)=>data.get(ns+':'+key),put(ns,key,value){data.set(ns+':'+key,{value:structuredClone(value)});},delete:(ns,key)=>data.delete(ns+':'+key)};}
function setup(t,revision=9300,type='Server'){
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'vv-windows-updates-')),repository=memory(),calls=[];
 const entries=fixture('updates').value.filter(e=>['Dec-2026','2026-Nov','2026-Oct'].includes(e.ID));
 const documents=new Map(entries.map(e=>[e.CvrfUrl,fixture(e.ID)]));
 const options={cacheDir:dir,cacheRepository:repository,offline:false,eol:false,enrich:[],publisherAdvisories:false,disableCveProject:true,disableGcve:true,
  fetcher:()=>assert.fail('network'),fetchResource:async(type,params,requestOptions)=>{calls.push({type,params,requestOptions});return Response.json(type==='index'?{value:entries}:documents.get(params.url));}};
 const target={id:'windows-fixture',kind:'rootfs',evidence:'content-inventory',inventoryAt:'2026-12-13T00:00:00Z',
  distribution:{id:'windows',name:'Windows Server 2019',versionId:'10.0.17763.'+revision,installationType:type,versionSource:'registry'},
  metadata:{source:'Windows fixture',format:'directory',platform:{os:'windows',architecture:'amd64'},componentScope:'image-components/2',systemDirectoryScope:'system-directories/1',systemDirectories:['Windows'],systemApplications:{applications:[],inventory:[],relations:[]}},
  packages:[],deps:[],warnings:[],coverage:[{artifactTargetId:'windows-fixture',capability:'inventory',collector:'windows-registry',execution:'completed',result:'inventoried'}],componentCount:0};
 t.after(()=>{require('../lib/cache/db').closeCacheDbs();fs.rmSync(dir,{recursive:true,force:true});});
 return {dir,repository,calls,entries,documents,options,target};
}
const payload=r=>({...r,projectInfo:{name:'Windows fixture',artifacts:r.artifacts,provenance:{notices:r.notices}}});
const text=html=>DomUtils.textContent(parseDocument(html));
const tableRows=(html,cls)=>{const doc=parseDocument(html),table=DomUtils.findOne(n=>n.name==='table' && n.attribs.class===cls,doc.children);return table?DomUtils.findAll(n=>n.name==='tr' && n.children.some(c=>c.name==='td'),table.children):[];};
const check=r=>r.artifacts[0].coverage.find(c=>c.collector==='windows-security-updates');
// A source the user excluded, or a build the input does not establish: stated, never clean, not incomplete.
function stated(r,reason){assert.equal(buildFindings(payload(r)).summary.scanReliable,true);const w=r.warnings.find(w=>w.reason==='windows-security-updates' && reason.test(w.message));assert.ok(w,JSON.stringify(r.warnings));assert.equal(w.kind,'limit');assert.notEqual(r.artifacts[0].windowsUpdates.status,'up-to-date');assert.doesNotMatch(text(generateHtmlReport(payload(r))),/No missing security update/);}
function blocked(r,reason){assert.equal(buildFindings(payload(r)).summary.scanReliable,false);assert.ok(r.warnings.some(w=>w.reason==='windows-security-updates' && reason.test(w.message)),JSON.stringify(r.warnings));assert.notEqual(r.artifacts[0].windowsUpdates.status,'up-to-date');assert.doesNotMatch(text(generateHtmlReport(payload(r))),/No missing security update/);}

test('current Windows consults guides, records the observed build and reports a qualified clean result in both languages',async t=>{
 const f=setup(t,9625),r=await assessInventories([f.target],f.options);
 assert.equal(r.artifacts[0].windowsUpdates.status,'up-to-date');assert.equal(check(r).execution,'completed');assert.deepEqual(r.warnings,[]);assert.equal(r.cveMatches.length,0);
 assert.equal(buildFindings(payload(r)).summary.scanReliable,true);assert.equal(r.artifacts[0].windowsUpdates.newestBuild,'10.0.17763.9487');
 for(const host of [true,false])for(const locale of ['en','fr'])for(const render of [generateHtmlReport,generateWordReport]){
  const p=payload(r);if(!host)p.projectInfo.artifacts=structuredClone(r.artifacts).map(a=>{delete a.metadata.systemApplications;return a;});
  const html=render({...p,locale}),body=text(html);
  assert.ok(body.includes(locale==='en'?"No missing security update in Microsoft's guides from October 2026 to December 2026 (3 guides read)":'Aucune mise à jour de sécurité manquante dans les guides Microsoft publiés entre octobre 2026 et décembre 2026 (3 guides lus)'),body.slice(0,1000));
  assert.doesNotMatch(body,/Windows security updates (?:are not assessed|could not be assessed)|n’ont pas été évaluées/);
  assert.equal(tableRows(html,'windows-update-actions').length,0);
 }
 // The newest guide can contain installed fixes; their build is absent from provider matches.
 f.entries.splice(0,1);f.repository.data.clear();const newest=await assessInventories([f.target],f.options);
 assert.equal(newest.artifacts[0].windowsUpdates.newestBuild,'10.0.17763.9487');
});

test('three months behind attaches all CVEs to one direct OS, renders KB rows and a single dispatch action, and exports evidence',async t=>{
 const f=setup(t),r=await assessInventories([f.target],f.options),a=r.artifacts[0];
 assert.equal(a.windowsUpdates.status,'missing-updates');assert.equal(check(r).execution,'completed');assert.equal(r.cveMatches.length,7);
 assert.equal(r.resolvedDeps.size,1);assert.equal(a.componentCount,1);assert.equal(new Set(r.cveMatches.map(m=>m.dep.coordKey)).size,1);
 for(const m of r.cveMatches){assert.equal(m.dep.ecosystem,'system');assert.equal(m.dep.imageRole,'direct');assert.equal(m.dep.scope,'runtime');assert.equal(m.dep.artifactPath,null);assert.ok(m.cve.fixVersion.startsWith('10.0.17763.'));assert.ok(m.cve.osvRefs.some(u=>u.includes('/vulnerability/'+m.cve.id)));assert.ok(m.cve.priority);assert.ok(!m.cve.kev);assert.match(require('../lib/inventory/purl').purlFor(m.dep),/^pkg:generic\/windows\//);}
 const critical=r.cveMatches.find(m=>m.cve.id==='CVE-2026-109459');assert.equal(critical.cve.severity,'HIGH');assert.equal(critical.cve.score,8.1);assert.equal(critical.cve.severityOriginal,'Critical');
 for(const host of [true,false])for(const locale of ['en','fr'])for(const render of [generateHtmlReport,generateWordReport]){
  const p=payload(r);if(!host)p.projectInfo.artifacts=structuredClone(r.artifacts).map(a=>{delete a.metadata.systemApplications;return a;});
  const html=render({...p,locale}),updates=tableRows(html,'windows-update-table'),actions=tableRows(html,'windows-update-actions');
  assert.equal(updates.length,2);assert.match(DomUtils.textContent(updates[0]),/KB5131085/);assert.match(DomUtils.textContent(updates[1]),/KB5126651/);assert.equal(actions.length,1);
  assert.match(DomUtils.textContent(actions[0]),/KB5131085/);assert.doesNotMatch(DomUtils.textContent(actions[0]),/CVE-2026/);assert.ok(html.indexOf('windows-security-updates')<html.indexOf('data-tbl="cve"'));
  assert.match(text(html),locale==='fr' ? /Microsoft\u00a0: Critical/ : /Microsoft: Critical/);
 }
 const doc=buildFindings(payload(r));assert.equal(doc.summary.scanReliable,true);assert.equal(doc.cve.length,7);assert.equal(doc.artifacts[0].windowsUpdates.missingUpdates.length,2);
 const cdx=require('../lib/reports/sbom-export').buildCycloneDx(r.resolvedDeps,r.cveMatches);assert.equal(cdx.components.length,1);assert.equal(cdx.vulnerabilities.length,7);assert.ok(cdx.vulnerabilities.every(v=>v.affects[0].ref===cdx.components[0]['bom-ref']));
 const sarif=require('../lib/reports/sarif-export').buildSarif(r.cveMatches);assert.equal(sarif.runs[0].results.length,7);
 const csaf=require('../lib/reports/csaf-export').buildCsaf(r.resolvedDeps,r.cveMatches);assert.equal(csaf.product_tree.full_product_names.length,1);assert.equal(csaf.vulnerabilities.length,7);
 const exported=doc.cve.find(m=>m.id==='CVE-2026-109459');assert.equal(exported.vendorEvidence.vendorSeverity,'Critical');assert.ok(exported.references.some(u=>u.includes('msrc.microsoft.com/update-guide/vulnerability/')));
});

test('Nano Server carries one approximation notice with the selected product',async t=>{
 const f=setup(t,9300,'Nano Server'),r=await assessInventories([f.target],f.options);
 assert.equal(r.artifacts[0].windowsUpdates.product.approximation,'nano-server');const notices=r.notices.filter(n=>n.reason==='windows-nano-server');assert.equal(notices.length,1);assert.match(notices[0].message,/Server Core installation/);assert.match(notices[0].message,/component Nano Server does not contain/);assert.equal(buildFindings(payload(r)).summary.scanReliable,true);
 assert.equal(text(generateHtmlReport(payload(r))).split('Microsoft publishes no list for Nano Server').length-1,1);
});

test('unreachable source, missing offline cache, partial guides and unknown identity never read as current',async t=>{
 const f=setup(t,9625);
 const failed=await assessInventories([f.target],{...f.options,fetchResource:async()=>new Response('',{status:503})});blocked(failed,/could not be assessed:.*503/);assert.equal(check(failed).execution,'failed');
 const offline=await assessInventories([f.target],{...f.options,cacheRepository:memory(),offline:true,fetchResource:()=>assert.fail('offline network')});blocked(offline,/could not be assessed:.*offline/);assert.equal(check(offline).execution,'not-run');
 f.repository.data.clear();f.documents.set(f.entries.find(e=>e.ID==='2026-Nov').CvrfUrl,{});
 const partial=await assessInventories([f.target],f.options);blocked(partial,/could not be assessed:.*2026-Nov/);assert.equal(check(partial).execution,'partial');
 const unknown=structuredClone(f.target);unknown.distribution.versionId='10.0.99999.1';f.repository.data.clear();f.documents.set(f.entries.find(e=>e.ID==='2026-Nov').CvrfUrl,fixture('2026-Nov'));
 const unknownResult=await assessInventories([unknown],f.options);blocked(unknownResult,/could not be assessed:.*99999/);assert.equal(unknownResult.artifacts[0].windowsUpdates.status,'unknown-product');
});

test('source exclusion, incomplete identity and publisher SBOM say not assessed without consulting Microsoft',async t=>{
 const f=setup(t),noFetch={...f.options,fetchResource:()=>assert.fail('excluded source')};
 for(const options of [{distroAdvisories:false},{distributionSourceRegion:'eu'}]){const r=await assessInventories([f.target],{...noFetch,...options});stated(r,/are not assessed:.*(disabled|US operator)/);assert.equal(check(r).execution,'not-run');}
 const incomplete=structuredClone(f.target);incomplete.distribution.versionId='10.0.17763';stated(await assessInventories([incomplete],noFetch),/are not assessed:.*exact Windows version/);
 for(const evidence of ['sbom','cached-inventory']){const sbom={...f.target,evidence,originalEvidence:'sbom'};stated(await assessInventories([sbom],noFetch),/are not assessed:.*publisher SBOM/);}
});

test('saved inventory replays cached MSRC evidence, keeps component identity and replaces obsolete static gaps',async t=>{
 const f=setup(t),online=await assessInventories([f.target],f.options),file=path.join(f.dir,'inventory.json');
 const saved=structuredClone(f.target);saved.warnings.push({type:'dependency-coverage',capability:'advisories',reason:'windows-security-updates',message:'Windows security updates are not assessed: old gap'});saved.coverage.push({collector:'windows-security-updates',execution:'not-run',capability:'advisories'});
 await writeSnapshot(file,[saved],{validate:true});
 const replay=await assessInventories(readSnapshot(file),{...f.options,offline:true,fetchResource:()=>assert.fail('offline network')});
 assert.deepEqual(replay.cveMatches,online.cveMatches);assert.deepEqual(replay.artifacts[0].windowsUpdates,online.artifacts[0].windowsUpdates);assert.equal(replay.artifacts[0].coverage.filter(c=>c.collector==='windows-security-updates').length,1);assert.equal(buildFindings(payload(replay)).summary.scanReliable,true);
 const requests=f.calls.length;await assessInventories([f.target],f.options);assert.equal(f.calls.length,requests);await assessInventories([f.target],{...f.options,forceUpdate:true});assert.equal(f.calls.length,requests+4);
});

test('Linux retains its system package and does not consult the Windows source',async t=>{
 const f=setup(t),target=structuredClone(f.target);target.distribution={id:'debian',versionId:'12',name:'Debian'};target.metadata.platform.os='linux';
 const pkg={name:'fixture',version:'1.0',manager:'dpkg'};target.packages=[pkg];target.deps=[systemDep(pkg,target.id,target.distribution)];
 const r=await assessInventories([target],{...f.options,offline:true,osv:false,distroAdvisories:false,fetchResource:()=>assert.fail('Windows source on Linux')});
 assert.equal(r.artifacts[0].windowsUpdates,undefined);assert.equal(check(r),undefined);assert.equal(r.resolvedDeps.size,1);assert.doesNotMatch(text(generateHtmlReport(payload(r))),/Windows security updates/);
});

test('large Windows reports retain the 100 highest priorities, all exported CVEs and four updates with one cumulative action',async t=>{
 const f=setup(t),dec=f.documents.get(f.entries.find(e=>e.ID==='Dec-2026').CvrfUrl);
 dec.ProductTree.FullProductName.push({ProductID:'11571',Value:'Windows Server 2019'});
 for(let i=0;i<2186;i++){
  const oob=i===2185,kb=oob?'5999999':'5999998',build='10.0.17763.'+(oob?'9625':'9525');
  dec.Vulnerability.push({CVE:'CVE-2026-'+(900000+i),Title:{Value:oob?'Out-of-band critical security fix':'Windows security fix '+i},Threats:[{Type:3,ProductID:['11571'],Description:{Value:oob?'Critical':'Important'}},{Type:1,ProductID:['11571'],Description:{Value:oob?'Exploited:Yes':'Exploited:No'}}],CVSSScoreSets:[{ProductID:['11571'],BaseScore:oob?9.8:5.1,Vector:'CVSS:3.1/AV:N'}],Remediations:[{Type:2,ProductID:['11571'],FixedBuild:build,Description:{Value:kb},URL:'https://catalog.update.microsoft.com/v7/site/Search.aspx?q=KB'+kb}]});
 }
 const r=await assessInventories([f.target],f.options),doc=buildFindings(payload(r));
 assert.equal(r.cveMatches.length,2193);assert.equal(r.resolvedDeps.size,1);assert.equal(doc.summary.cve.compact,2093);assert.equal(doc.cve.length,2193);assert.equal(doc.summary.scanReliable,true);
 const oob=r.cveMatches.find(m=>m.cve.id==='CVE-2026-902185');assert.equal(oob.cve.vendorEvidence.exploited,true);assert.ok(!oob.cve.kev);
 for(const render of [generateHtmlReport,generateWordReport]){
  const html=render(payload(r)),nodes=parseDocument(html),rows=DomUtils.findAll(n=>n.name==='tr' && n.attribs.class?.split(' ').includes('cve-row'),nodes.children);
  assert.equal(rows.length,100);assert.ok(rows.some(n=>DomUtils.textContent(n).includes(oob.cve.id)));assert.match(text(html),/2093 further finding/);
  assert.equal(tableRows(html,'windows-update-table').length,4);const actions=tableRows(html,'windows-update-actions');assert.equal(actions.length,1);assert.match(DomUtils.textContent(actions[0]),/KB5999999.*2193.*CRITICAL.*1/s);
 }
});

test('CVE enrichment receives Windows CVE ids and a failed reassessment cannot resolve the baseline',async t=>{
 const f=setup(t),seen=[];
 const r=await assessInventories([f.target],{...f.options,enrich:['kev','epss'],enrichmentAdapters:['kev','epss'].map(id=>({id,async run(matches){seen.push({id,cves:matches.map(m=>m.cve.id)});for(const m of matches)if(id==='epss'){m.cve.epssScore=0.1;m.cve.epssPercentile=0.8;}return {complete:true};}}))});
 assert.equal(seen.length,2);assert.ok(seen.every(s=>s.cves.length===7 && s.cves.every(id=>id.startsWith('CVE-'))));assert.ok(r.cveMatches.every(m=>m.cve.priority.epssPercentile===0.8));
 const failed=await assessInventories([f.target],{...f.options,offline:true,cacheRepository:memory()});
 const diff=require('../lib/findings/diff').diffFindings(buildFindings(payload(r)),buildFindings(payload(failed)));
 assert.equal(diff.cve.removed.length,0);assert.equal(diff.cve.unassessed.length,7);
});

test('indeterminate fixed builds and partial guides retain definite findings and a blocking reason',async t=>{
 const f=setup(t),nov=f.documents.get(f.entries.find(e=>e.ID==='2026-Nov').CvrfUrl);
 nov.Vulnerability.push({CVE:'CVE-2026-999999',Title:{Value:'Unresolved servicing fix'},Threats:[],CVSSScoreSets:[],Remediations:[{Type:2,ProductID:['11571']}]});
 const r=await assessInventories([f.target],f.options);blocked(r,/are assessed incompletely:.*comparable fixed build/);assert.equal(r.cveMatches.length,7);assert.equal(check(r).execution,'partial');assert.equal(r.artifacts[0].windowsUpdates.indeterminate.length,1);assert.equal(tableRows(generateHtmlReport(payload(r)),'windows-update-actions').length,1);
});

test('a capped MSRC assessment reads as one translated sentence in each language, with one period',async t=>{
 const f=setup(t),r=await assessInventories([f.target],{...f.options,msrcMaxDocuments:2});
 blocked(r,/are assessed incompletely:.*requested maximum of 2 documents/);
 for(const locale of ['en','fr'])for(const render of [generateHtmlReport,generateWordReport]){
  const body=text(render({...payload(r),locale}));
  assert.doesNotMatch(body,/\.\.\s|\.\. /,'no doubled period after the recorded reason');
  // The provider records two reasons as two sentences joined by "; ": they read as two sentences.
  if(locale==='en'){assert.match(body,/assessed incompletely: MSRC assessment reached the requested maximum of 2 documents while still finding missing fixes; the missing-update list is a lower bound\. Microsoft publishes no updates for Windows Server 2019 in the newest guides read; the last observed update is 10\.0\.17763\.9487 \([^)]+\)\. Assessment covers/);continue;}
  assert.match(body,/évaluées incomplètement\u00a0: l’évaluation MSRC a atteint la limite demandée de 2 documents alors qu’elle trouvait encore des correctifs manquants\u202f; la liste des mises à jour manquantes est un minimum\. Microsoft ne publie aucune mise à jour pour Windows Server 2019 dans les guides lus les plus récents\u202f; la dernière mise à jour observée est 10\.0\.17763\.9487 \([^)]+\)\. L’évaluation porte sur/);
  assert.doesNotMatch(body,/MSRC assessment|lower bound/,'the tool’s own sentence is translated');
  assert.match(body,/Couverture des avis incomplète|Données de source indisponibles ou incomplètes/);
 }
});

test('system scan replays the selected SQLite MSRC cache into reliable reports and one dispatch action',async t=>{
 const f=setup(t),options={...f.options};delete options.cacheRepository;
 await require('../lib/providers/msrc/updates').assessWindowsUpdates(f.target.distribution,options);
 require('../lib/cache/db').closeCacheDbs();
 const file=path.join(f.dir,'inventory.json'),out=path.join(f.dir,'out'),hook=path.join(f.dir,'no-network.cjs');
 await writeSnapshot(file,[f.target],{validate:true});
 fs.writeFileSync(hook,"globalThis.fetch=()=>{throw Error('unexpected network')};require('node:net').Socket.prototype.connect=()=>{throw Error('unexpected socket')};");
 const run=require('node:child_process').spawnSync(process.execPath,['--require',hook,path.resolve(__dirname,'../vigievuln.js'),'system','scan',file,'--inventory','--offline','--cache-dir',f.dir,'--report-output',out,'--report-html-legacy','--enrich','none','--no-eol','--no-gcve','--lang','en','--fail-on-incomplete'],{encoding:'utf8',timeout:30000,env:{...process.env,HOME:f.dir,USERPROFILE:f.dir,TMPDIR:os.tmpdir()}});
 assert.equal(run.status,0,run.stderr+run.stdout);
 const doc=JSON.parse(fs.readFileSync(path.join(out,'findings.json')));assert.equal(doc.summary.scanReliable,true);assert.equal(doc.cve.length,7);assert.equal(doc.artifacts[0].windowsUpdates.status,'missing-updates');
 const html=fs.readFileSync(path.join(out,'cve-report.html'),'utf8');assert.equal(tableRows(html,'windows-update-actions').length,1);
});
