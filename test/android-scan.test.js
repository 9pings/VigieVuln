'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path'),os=require('node:os');
const {inventoryTarget,assessInventories,writeSnapshot,readSnapshot}=require('../lib/artifacts/scan');
const {collectSystemTarget}=require('../lib/cli-collect'),{assessAndroidUpdates}=require('../lib/providers/android');
const {apk}=require('./fixtures/android/synthetic');
function setup(t){
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'android-scan-')),root=path.join(dir,'root'),cacheDir=path.join(dir,'cache');
 t.after(()=>{require('../lib/cache/db').closeCacheDbs();require('../lib/providers').configureResourceRoute({proxyUrl:null,hosted:false,fetcher:null,store:null,health:null});fs.rmSync(dir,{recursive:true,force:true});});
 const put=(name,body)=>{const file=path.join(root,name);fs.mkdirSync(path.dirname(file),{recursive:true});fs.writeFileSync(file,body);};
 put('system/build.prop','ro.build.version.release=14\nro.build.version.sdk=34\nro.build.version.codename=REL\nro.build.version.security_patch=2025-05-05\n');
 const options={cacheDir,offline:true,eol:false,enrich:[],publisherAdvisories:false,disableCveProject:true,disableGcve:true,fetcher:()=>assert.fail('offline network')};
 return {dir,root,cacheDir,put,options,target:{root,kind:'rootfs',metadata:{format:'directory',source:root}}};
}
test('system collection lists APK software including unknown versions and retains snapshot evidence',async t=>{
 const f=setup(t);f.put('system/app/Example/base.apk',apk({versionName:null}));f.put('data/app/Example/split.apk',apk({split:'config.en',versionCode:2}));
 const target=await collectSystemTarget(f.target,f.options);assert.equal(target.deps.length,3);assert.equal(target.packages.length,0);assert.ok(target.metadata.systemDirectories.includes('system'));
 const app=target.deps.find(d=>d.manager==='android-apk'&&d.version===null);assert.ok(app);assert.equal(app.installEvidence.versionCode,'1');assert.equal(app.imageRole,'direct');
 const snapshot=path.join(f.dir,'inventory.json');await writeSnapshot(snapshot,[target],{validate:true});const replay=readSnapshot(snapshot)[0];assert.deepEqual(replay.deps,target.deps);
 await assessAndroidUpdates(target.distribution,{cacheDir:f.cacheDir,fetcher:async()=>new Response(fs.readFileSync(path.join(__dirname,'fixtures/android/sdk34-june2025.json')))});
 for(const candidate of [target,replay]){
  const result=await assessInventories([candidate],f.options),artifact=result.artifacts[0];
  assert.equal(artifact.androidUpdates.missingUpdates.reduce((n,g)=>n+g.cves.length,0),14);assert.equal(result.cveMatches.length,14);assert.equal(artifact.components.length,3);
  assert.equal(new Set(result.cveMatches.map(m=>m.dep.coordKey)).size,1);
  for(const m of result.cveMatches){assert.equal(m.dep.manager,'android-os');assert.equal(m.dep.imageRole,'direct');assert.equal(m.dep.systemSection,'host');assert.equal(m.cve.vendorEvidence.exploitability,'not-established');assert.ok(m.cve.priority);}
  assert.equal(require('../lib/findings/gate').evaluateGate(result.cveMatches,'high').failed,true);
  assert.equal(artifact.components.filter(d=>d.manager==='android-apk').length,2);assert.equal(artifact.androidUpdates.inventoryEvidence,candidate.evidence);
  assert.equal(artifact.coverage.find(c=>c.collector==='android-applications').count,2);
  // What the bulletins do not cover is stated, not a failure: the report is complete for what was assessed.
  const findings=require('../lib/reports/json-export').buildFindings({...result,projectInfo:{artifacts:result.artifacts}});assert.equal(findings.summary.scanReliable,true);
  assert.ok(findings.warnings.length && findings.warnings.every(w=>w.kind==='limit'),JSON.stringify(findings.warnings));
  assert.ok(findings.warnings.some(w=>w.reason==='android-application-scope'&&/^Android applications \(2 inventoried\): none was checked/.test(w.message)));
  assert.equal(findings.cve.length,14);assert.equal(result.resolvedDeps.size,3);
 }
});
test('zero package inventory still assesses Android; offline, a missing saved feed is a dated limit',async t=>{
 const f=setup(t),target=await inventoryTarget(f.target,f.options);
 const result=await assessInventories([target],f.options);assert.equal(result.artifacts[0].androidUpdates.status,'unavailable');assert.equal(result.cveMatches.length,0);
 // Offline, the saved data is the user's choice: a missing feed is a limit of the replay (savedData), not a failure.
 assert.ok(result.artifacts[0].androidUpdates.warnings.some(w=>w.reason==='android-security-updates'&&w.kind==='limit'&&w.savedData?.state==='missing'));
});
test('reassessment replaces Android advisory coverage copied into an inventory',async t=>{
 const f=setup(t),target=await inventoryTarget(f.target,f.options),first=await assessInventories([target],f.options);
 target.coverage.push(...first.artifacts[0].coverage.filter(c=>c.capability==='advisories'&&c.collector.startsWith('android-')));
 target.warnings.push(...first.warnings.filter(w=>w.reason?.startsWith('android-')));
 const second=await assessInventories([target],f.options);assert.equal(second.artifacts[0].coverage.filter(c=>c.collector==='android-security-updates').length,1);
});
test('Android system native files are owned, external binaries remain, APK copies group by version',async t=>{
 const f=setup(t),elf=Buffer.alloc(64);elf.set([0x7f,69,76,70,2,1,1]);elf.writeUInt16LE(2,16);elf.writeUInt16LE(62,18);
 for(const p of ['system/bin/tool','system/lib64/lib.so','vendor/bin/tool','system/product/app/A/oat/a.odex','META-INF/com/google/android/update-binary','apps/tool'])f.put(p,elf);
 f.put('system/app/A/base.apk',apk());f.put('system/product/app/A/base.apk',apk());f.put('data/app/A/base.apk',apk({versionName:'2.0',versionCode:2}));
 const target=await inventoryTarget(f.target,f.options);
 assert.equal(target.deps.filter(d=>d.ecosystem==='binary').length,1);
 assert.equal(target.deps.filter(d=>d.manager==='android-os').length,1);
 const apps=target.deps.filter(d=>d.manager==='android-apk');assert.equal(apps.length,2);
 assert.equal(apps.find(d=>d.version==='1.0').installEvidence.observations.length,2);
 const product={...f.target,root:path.join(f.root,'system/product')};
 f.put('system/product/etc/build.prop','ro.product.build.version.sdk=34\n');
 const partial=await inventoryTarget(product,f.options);
 assert.equal(partial.distribution.id,'android');assert.equal(partial.deps.length,2);
 assert.equal(partial.distribution.android.securityPatch,null);
});

const {generateHtmlReport,generateWordReport}=require('../lib/reports/cve-report');
const {buildFindings}=require('../lib/reports/json-export');
const {parseDocument,DomUtils}=require('htmlparser2');
const feed=()=>JSON.parse(fs.readFileSync(path.join(__dirname,'fixtures/android/sdk34-june2025.json'),'utf8'));
const payload=r=>({...r,projectInfo:{name:'Android fixture',artifacts:r.artifacts.map(a=>({...a,metadata:{...a.metadata,systemApplications:a.metadata.systemApplications || {applications:[],inventory:[],relations:[]}}})),provenance:{notices:r.notices}}});
const text=html=>DomUtils.textContent(parseDocument(html));
const nodes=(html,predicate)=>DomUtils.findAll(predicate,parseDocument(html).children);
const block=html=>nodes(html,n=>n.attribs?.class==='android-security-updates')[0];
const rows=html=>nodes(html,n=>n.name==='tr' && n.attribs['data-remediation-id']);
async function cachedAssessment(f,raw=feed()){
 const target=await inventoryTarget(f.target,f.options);
 await assessAndroidUpdates(target.distribution,{cacheDir:f.cacheDir,fetcher:async()=>Response.json(raw)});
 return assessInventories([target],f.options);
}
test('Android patch groups become one level row and one shared action in HTML, Word, JSON and XLSX, in both languages',async t=>{
 const f=setup(t),r=await cachedAssessment(f),p=payload(r),a=r.artifacts[0];
 assert.equal(a.androidUpdates.missingUpdates.length,2);assert.equal(r.cveMatches.length,14);
 const doc=buildFindings(p);assert.equal(doc.summary.cve.total,14);assert.equal(doc.summary.cve.high,14);assert.equal(doc.summary.scanReliable,true);
 const plan=doc.remediation;assert.equal(plan.summary.directChanges,1);assert.equal(plan.summary.exceptions,0);
 const action=plan.owners[0].changes[0];assert.equal(action.kind,'android-update');assert.equal(action.cveCount,14);
 assert.equal(action.installed,'2025-05-05');assert.equal(action.target,'2025-06-01');assert.equal(action.targetStatus,'latest-known');assert.equal(action.assessmentIncomplete,true);
 for(const locale of ['en','fr']){
  const localized={...p,locale},json=buildFindings(localized);
  assert.deepEqual(json.remediation,plan);
  const {sheets,buildXlsx}=require('../lib/reports/xlsx-export'),sheet=sheets(json).find(([name])=>name==='Remediation');
  assert.equal(sheet[2].length,1);assert.equal(sheet[2][0][15],action.id);assert.equal(sheet[2][0][3],'2025-05-05');assert.equal(sheet[2][0][4],'2025-06-01');
  const zip=require('fflate').unzipSync(buildXlsx(localized));
  const xml=Object.entries(zip).filter(([name])=>name.startsWith('xl/worksheets/')).map(([,bytes])=>Buffer.from(bytes).toString()).find(xml=>xml.includes(action.id));assert.ok(xml);assert.equal((xml.match(/<row /g)||[]).length,2);assert.ok(xml.includes(action.id));
  for(const host of [true,false])for(const render of [generateHtmlReport,generateWordReport]){
   const input=host?localized:{...localized,projectInfo:{...p.projectInfo,artifacts:[{...a,metadata:{...a.metadata,systemApplications:undefined}}]}};
   const html=render(input),b=block(html),body=DomUtils.textContent(b);
   assert.ok(body.includes(locale==='en'?'Android security updates':'Mises à jour de sécurité Android'));
   assert.match(body,/2025-05-05/);assert.match(body,/2025-06-01 — 2025-06-05/);
   const table=DomUtils.findOne(n=>n.name==='table',b.children),updateRows=DomUtils.findAll(n=>n.name==='tr' && n.children.some(c=>c.name==='td'),table.children);
   assert.equal(updateRows.length,1);assert.deepEqual(updateRows[0].children.filter(n=>n.name==='td').map(DomUtils.textContent),['2025-06-01','14','HIGH','2025-06']);
   assert.equal(DomUtils.findOne(n=>n.name==='a',table.children).attribs.href,'https://source.android.com/docs/security/bulletin/2025-06-01');
   assert.equal((body.match(/Mainline/g)||[]).length,1);assert.match(body,locale==='en'?/does not prove exploitability/:/ne prouve ni l’exploitabilité/);
   assert.equal(rows(html).length,1);assert.equal(rows(html)[0].attribs['data-remediation-id'],action.id);
   const advice=DomUtils.getElementById('ch8',parseDocument(html).children),adviceText=DomUtils.textContent(advice);
   assert.equal(adviceText.split(locale==='en'?'Install the system update':'Installez la mise à jour système').length-1,1);
   assert.doesNotMatch(adviceText,/CVE-2025/);assert.match(adviceText,/2025-06-01/);
   assert.ok(html.indexOf('android-security-updates')<html.indexOf('data-tbl="cve"'));
   if(host)assert.match(text(html),locale==='en'?/Operating system CVEs \(direct\)/:/CVE du système d’exploitation \(directes\)/);
  }
 }
});
test('chapter 0 states each Android limit once, as information, in the report language',async t=>{
 const f=setup(t);f.put('system/app/Example/base.apk',apk());
 const r=await cachedAssessment(f),p=payload(r),system=r.artifacts[0].id;
 // What the input and the bulletins leave open is a limit, never an incomplete check (lib/scan/reliability.js).
 assert.deepEqual(r.artifacts[0].coverage.filter(c=>require('../lib/scan/reliability').incompleteCheck(c)).map(c=>c.collector),[]);
 const limits=r.warnings.filter(w=>w.artifactTargetId===system&&w.kind==='limit').map(w=>w.reason);
 for(const reason of ['android-partitions','android-feed-horizon','android-feed-scope'])assert.equal(limits.filter(l=>l===reason).length,1,reason);
 for(const locale of ['en','fr'])for(const render of [generateHtmlReport,generateWordReport]){
  const html=render({...p,locale}),chapter=DomUtils.getElementById('ch0',parseDocument(html).children);
  const blocks=DomUtils.findAll(n=>/\bwarn-block\b/.test(n.attribs?.class||''),chapter.children);
  assert.equal(blocks.length,4);
  assert.ok(blocks.every(b=>/\bwarn-limit\b/.test(b.attribs.class)),'every block is information');
  const body=DomUtils.textContent(chapter);
  assert.doesNotMatch(body,/⚠️|dependency-coverage|scan-reliability|coverage is incomplete|\((?:inventory|advisories)\)\./,'no warning icon, raw code or generic suffix');
  assert.match(DomUtils.textContent(DomUtils.findOne(n=>n.name==='h2',chapter.children)),locale==='en'?/What was assessed/:/Ce qui a été évalué/);
  if(locale==='en'){
   assert.match(body,/Inventory read from the supplied partitions \(system\)/);
   assert.match(body,/Android security bulletins read up to 2025-06-05 \(SDK 34 feed of .+, read from saved data\)\./);
   assert.match(body,/Not covered by the Android security bulletins: vendor and SoC fixes;/);
   assert.match(body,/Android applications \(1 inventoried\): none was checked against CVE records;/);
   continue;
  }
  assert.match(body,/Inventaire lu depuis les partitions fournies \(system\)\u202f; les partitions non fournies/);
  assert.match(body,/Bulletins de sécurité Android lus jusqu’au 2025-06-05 \(flux du SDK 34 du .+, lu depuis les données enregistrées\)\./);
  assert.match(body,/Hors du champ des bulletins de sécurité Android\u00a0: les correctifs du constructeur et du SoC\u202f;/);
  assert.match(body,/Applications Android \(1 dans l’inventaire\)\u00a0: aucune n’a été comparée/);
  const english=require('../lib/reports/tool-messages').MESSAGES.filter(m=>!m.includes('{')).filter(m=>body.includes(m));
  assert.deepEqual(english,[],'no English tool sentence in the French chapter');
  // The rest of the report: coverage tables and the CVE descriptions VigieVuln wrote.
  const all=text(html);
  assert.doesNotMatch(all,/Declared system patch level|Only supplied files are observed|APK files are observed software|Original severity|\(Drupal\)/);
  assert.match(all,/Le niveau de correctif système déclaré, 2025-05-05, est antérieur au niveau de correction 2025-06-01\./);
  assert.match(all,/Sévérité d’origine\s*high \(bulletin de sécurité Android\)/);
 }
 // The JSON keeps the scan's own records, in English, one per raw warning.
 assert.equal(buildFindings(p).warnings.filter(w=>w.artifactTargetId===system).length,r.warnings.filter(w=>w.artifactTargetId===system).length);
});
test('completed Android system comparison verifies its target despite limits on other scopes',async t=>{
 const f=setup(t),raw=feed();delete raw.vulnerabilities['2025-06-05'];
 const r=await cachedAssessment(f,raw),p=payload(r),assessment=r.artifacts[0].androidUpdates;
 assert.equal(assessment.coverage.find(c=>c.collector==='android-security-updates').execution,'completed');
 assert.equal(assessment.coverage.filter(c=>c.execution==='partial').length,4);assert.equal(assessment.indeterminate.length,0);
 const doc=buildFindings(p),action=doc.remediation.owners[0].changes[0];
 assert.equal(action.targetStatus,'verified');assert.equal(action.assessmentIncomplete,false);
 assert.equal(action.cveCount,14);assert.equal(action.target,'2025-06-01');assert.equal(doc.summary.scanReliable,true);
 const sheet=require('../lib/reports/xlsx-export').sheets(doc).find(([name])=>name==='Remediation');
 assert.ok(sheet[2][0].includes('verified'));
 for(const locale of ['en','fr'])for(const render of [generateHtmlReport,generateWordReport]){
  const html=render({...p,locale}),advice=DomUtils.textContent(DomUtils.getElementById('ch8',parseDocument(html).children));
  assert.match(advice,locale==='en'?/Fixed according to the advisories/:/Corrigée d’après les avis/);
  assert.doesNotMatch(advice,/fix unverified|correction non vérifiée|Partial assessment|Évaluation partielle/);
  assert.match(DomUtils.textContent(block(html)),/Mainline/);
 }
});
test('empty mixed Windows and Android image scans retain both assessment pointers',()=>{
 const artifacts=[{id:'win',kind:'image',distribution:{id:'windows'},metadata:{reference:'windows:fixture'}},
  {id:'android',kind:'image',distribution:{id:'android'},metadata:{reference:'android:fixture'}}];
 for(const locale of ['en','fr'])for(const render of [generateHtmlReport,generateWordReport]){
  const html=render({cveMatches:[],projectInfo:{artifacts},locale});
  const chapter=DomUtils.getElementById('chcve',parseDocument(html).children);
  const heading=DomUtils.textContent(DomUtils.findOne(n=>n.name==='h2',chapter.children));
  assert.match(heading,locale==='en'?/See Windows update assessment below/:/Voir l’évaluation des mises à jour Windows ci-dessous/);
  assert.match(heading,locale==='en'?/See Android update assessment below/:/Voir l’évaluation des mises à jour Android ci-dessous/);
  assert.ok(block(html));assert.ok(nodes(html,n=>n.attribs?.class==='windows-security-updates').length);
 }
});
test('unavailable feed, unsupported SDK and indeterminate identity never render as clean',async t=>{
 const f=setup(t);
 const cases=[['unavailable','14','34','2025-05-05',/Assessment unavailable/,/Évaluation indisponible/],
  ['unsupported','8.1.0','27','2025-05-05',/Unsupported or uncertain/,/non prise en charge ou incertaine/],
  ['indeterminate','14','34','',/Assessment indeterminate/,/Évaluation indéterminée/]];
 for(const [state,release,sdk,patch,en,fr] of cases){
  f.put('system/build.prop',`ro.build.version.release=${release}\nro.build.version.sdk=${sdk}\nro.build.version.codename=REL\nro.build.version.security_patch=${patch}\n`);
  const target=await inventoryTarget(f.target,f.options),r=await assessInventories([target],f.options);
  assert.equal(r.artifacts[0].androidUpdates.status,state==='unavailable'?state:'indeterminate');assert.equal(r.cveMatches.length,0);
  // Offline, a feed not saved is a limit of the replay (a feed VigieVuln could not obtain online is a
  // failure); a release the feed does not carry or an identity the input does not establish is a
  // limit. None is shown as clean.
  assert.equal(buildFindings(payload(r)).summary.scanReliable,true);
  for(const locale of ['en','fr'])for(const render of [generateHtmlReport,generateWordReport]){
   const html=render({...payload(r),locale}),body=DomUtils.textContent(block(html));
   assert.match(body,locale==='en'?en:fr);assert.doesNotMatch(body,/No missing|Aucune mise à jour.*manquante/);assert.equal(rows(html).length,0);
   assert.match(text(html),locale==='en'?/See Android update assessment below/:/Voir l’évaluation des mises à jour Android ci-dessous/);
  }
 }
});
test('covered system fixes with unknown vendor records remain incomplete; a covered feed states its read interval',async t=>{
 const f=setup(t);f.put('system/build.prop','ro.build.version.release=14\nro.build.version.sdk=34\nro.build.version.codename=REL\nro.build.version.security_patch=2025-06-05\n');
 const r=await cachedAssessment(f);assert.equal(r.cveMatches.length,0);assert.equal(r.artifacts[0].androidUpdates.indeterminate.length,12);
 for(const render of [generateHtmlReport,generateWordReport])for(const locale of ['en','fr']){
  const body=DomUtils.textContent(block(render({...payload(r),locale})));
  assert.match(body,locale==='en'?/12 CVEs remain indeterminate/:/12 CVE restent indéterminées/);assert.doesNotMatch(body,/No missing|Aucune mise à jour.*manquante/);
 }
 const clean=setup(t),raw=feed();clean.put('system/build.prop','ro.build.version.release=14\nro.build.version.sdk=34\nro.build.version.codename=REL\nro.build.version.security_patch=2025-06-05\n');
 // The same fixture restricted to system-assessable records isolates a covered interval.
 delete raw.vulnerabilities['2025-06-05'];
 const covered=await cachedAssessment(clean,raw);assert.equal(covered.cveMatches.length,0);assert.equal(covered.artifacts[0].androidUpdates.covered.length,14);
 assert.equal(buildFindings(payload(covered)).summary.scanReliable,true);
 for(const render of [generateHtmlReport,generateWordReport])for(const locale of ['en','fr']){
  const html=render({...payload(covered),locale}),body=DomUtils.textContent(block(html));
  assert.match(body,locale==='en'?/No missing system security update in the feed interval read/:/Aucune mise à jour de sécurité système manquante dans l’intervalle du flux lu/);
  assert.match(body,/2025-06-01 — 2025-06-01/);assert.equal(rows(html).length,0);
 }
 const target=await inventoryTarget(clean.target,clean.options);
 await assessAndroidUpdates(target.distribution,{cacheDir:clean.cacheDir,refresh:true,fetcher:async()=>{throw Error('synthetic outage');}});
 const stale=await assessInventories([target],clean.options);
 for(const render of [generateHtmlReport,generateWordReport])for(const locale of ['en','fr']){
  const body=DomUtils.textContent(block(render({...payload(stale),locale})));
  // Read offline, the saved feed states its date and the earlier refresh failure (lib/scan/reliability.js).
  assert.match(body,/synthetic outage/);assert.match(body,locale==='en'?/read from saved data/:/lu depuis les données enregistrées/);
 }
});
test('large Android assessments detail every advisory, with severity, all counts and one action',async t=>{
 const f=setup(t),raw=feed(),base=raw.vulnerabilities['2025-06-01'][0];
 raw.vulnerabilities['2025-07-01']=[{...base,cve_identifiers:Array.from({length:110},(_,i)=>'CVE-2025-'+(90000+i)),severity:'moderate'},
  {...base,cve_identifiers:['CVE-2025-99999'],severity:'critical'}];
 const r=await cachedAssessment(f,raw),p=payload(r),doc=buildFindings(p);
 assert.equal(r.cveMatches.length,125);assert.equal(doc.summary.cve.total,125);assert.equal(doc.summary.cve.compact,undefined);
 assert.equal(doc.summary.cve.critical,1);assert.equal(doc.summary.cve.medium,110);assert.equal(doc.cve.length,125);
 assert.equal(require('../lib/findings/gate').evaluateGate(r.cveMatches,'critical').count,1);
 assert.equal(doc.remediation.summary.directChanges,1);assert.equal(doc.remediation.owners[0].changes[0].target,'2025-07-01');
 for(const render of [generateHtmlReport,generateWordReport]){
  const html=render(p),details=nodes(html,n=>n.name==='tr' && n.attribs.class?.split(' ').includes('cve-row'));
  assert.equal(details.length,125);assert.ok(details.some(n=>DomUtils.textContent(n).includes('CVE-2025-99999')));
  const b=block(html),table=DomUtils.findOne(n=>n.name==='table',b.children),updateRows=DomUtils.findAll(n=>n.name==='tr' && n.children.some(c=>c.name==='td'),table.children);
  assert.equal(updateRows.length,2);assert.deepEqual(updateRows[1].children.filter(n=>n.name==='td').map(DomUtils.textContent),['2025-07-01','111','CRITICAL','2025-07']);assert.equal(rows(html).length,1);
 }
});

test('Android cached inventory publishes findings and the CLI fail-on gate uses bulletin severity',async t=>{
 const f=setup(t),target=await inventoryTarget(f.target,f.options);
 await assessAndroidUpdates(target.distribution,{cacheDir:f.cacheDir,fetcher:async()=>Response.json(feed())});
 require('../lib/cache/db').closeCacheDbs();
 const file=path.join(f.dir,'inventory.json'),out=path.join(f.dir,'out'),hook=path.join(f.dir,'no-network.cjs');
 await writeSnapshot(file,[target],{validate:true});
 fs.writeFileSync(hook,"globalThis.fetch=()=>{throw Error('unexpected network')};require('node:net').Socket.prototype.connect=()=>{throw Error('unexpected socket')};");
 const run=require('node:child_process').spawnSync(process.execPath,['--require',hook,path.resolve(__dirname,'../vigievuln.js'),'system','scan',file,'--inventory','--offline','--cache-dir',f.cacheDir,'-o',out,'-r','json,html','--report-html-legacy','--enrich','none','--no-eol','--no-gcve','--lang','en','--fail-on','high'],
  {encoding:'utf8',timeout:30000,env:{...process.env,HOME:f.dir,USERPROFILE:f.dir,TMPDIR:os.tmpdir()}});
 assert.equal(run.status,1,run.stderr+run.stdout);
 const doc=JSON.parse(fs.readFileSync(path.join(out,'findings.json')));assert.equal(doc.summary.cve.total,14);assert.equal(doc.remediation.summary.directChanges,1);
 assert.equal(rows(fs.readFileSync(path.join(out,'cve-report.html'),'utf8')).length,1);
});
