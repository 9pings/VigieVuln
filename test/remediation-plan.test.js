'use strict';
const {test} = require('node:test');
const assert = require('node:assert/strict');
const {buildRemediationPlan,remediationPlan,relationship,findingKey} = require('../lib/findings/remediation-plan');
const dep = (name,version='1',file='app/package.json',extra={}) => ({ecosystem:'npm',coordKey:'npm:'+name,name,version,scope:'prod',manifestPaths:[file],...extra});
const match = (d,id='CVE-2099-1001',extra={}) => ({dep:d,cve:{id,severity:'HIGH',fixVersion:'2',...extra}});
const records = plan => plan.owners.flatMap(o => [...o.changes,...o.exceptions]);
function reachable(payload,plan) {
 const ids = new Set(records(plan).flatMap(r => r.findingIds));
 for (const m of [...payload.cveMatches,...(payload.embeddedMatches || []),...(payload.retireMatches || [])].filter(m => !m.suppressed && !m.cpeFiltered && !m.dep.isDev)) assert.ok(ids.has(findingKey(m)),m.cve.id);
 assert.equal(ids.size,plan.summary.findingIds.length);
}

function ticketCells(plan,locale='en') {
 const {parseDocument,DomUtils}=require('htmlparser2');
 const html=require('../lib/artifacts/remediation-report').renderRemediationPlan(plan,locale);
 const row=DomUtils.findOne(n=>n.name==='tr' && n.attribs['data-remediation-id'],parseDocument(html).children);
 return row.children.filter(n=>n.name==='td').map(DomUtils.textContent);
}

test('review 1: string and array relationship evidence preserve direct, transitive and unknown',()=>{
 for(const relation of ['direct','transitive','unknown'])for(const value of [relation,[relation]]) {
  for(const extra of [{versionRelations:{'1':value}},{managerRelations:value},{occurrences:[{version:'1',manifestPath:'pom.xml',managerRelations:value}]}]) {
   const d=dep('example','1','pom.xml',{ecosystem:'maven',...extra});
   assert.equal(relationship({dep:d},'pom.xml').relation,relation);
   const plan=buildRemediationPlan({cveMatches:[match(d)]});
   assert.equal(plan.summary.directChanges,relation==='direct'?1:0);
   assert.equal(plan.summary.exceptions,relation==='direct'?0:1);
  }
 }
});

test('review 2: known exploitation without a CVE alias never renders Yes (0)',()=>{
 for(const evidence of [{kev:true},{vendorEvidence:{exploited:true}}]) {
  const plan=buildRemediationPlan({cveMatches:[match(dep('example'),'GHSA-2345-6789-abcd',evidence)]});
  const row=plan.owners[0].changes[0];
  assert.equal(row.exploited,true);assert.equal(row.cveCount,0);assert.deepEqual(row.exploitedCveIds,[]);
  for(const [locale,yes] of [['en','Yes'],['fr','Oui']]) {
   assert.equal(ticketCells(plan,locale)[8],yes+(evidence.kev?' KEV':''));
  }
 }
});

test('review 3: a current image branch requires a rebuild or branch change, not the scanned tag as target',()=>{
 const imageUpdate={status:'current',reference:'example:1',currentTag:'1',targetTag:'1',targetReference:'example:1',branch:'1',verifiedFix:false};
 const payload={projectInfo:{artifacts:[{id:'image',kind:'image',metadata:{reference:'example:1'},imageUpdate}]},
  cveMatches:[match(dep('pkg','1','status',{ecosystem:'system',artifactTargetId:'image'}))]};
 const plan=buildRemediationPlan(payload),row=plan.owners[0].changes[0];
 assert.equal(row.component,'Change branch or rebuild the image');
 assert.equal(row.target,null);assert.equal(row.targetStatus,'unknown');assert.deepEqual(row.imageUpdate,imageUpdate);
 for(const [locale,label] of [['en','Change branch or rebuild the image'],['fr','Changer de branche ou reconstruire l’image']]) {
  const cells=ticketCells(plan,locale);assert.equal(cells[2],label);assert.equal(cells[4],'—');
 }
 const json=require('../lib/reports/json-export').buildFindings(payload);
 assert.equal(json.remediation.owners[0].changes[0].target,null);
});

test('review 4: a large host package batch has a compact installed cell and complete component evidence',()=>{
 const cveMatches=Array.from({length:704},(_,i)=>match(dep('package-with-a-long-distribution-name-'+i,'1.2.3-'+i,'status',{ecosystem:'system',artifactTargetId:'host'}),'CVE-2099-'+(1000+i)));
 const payload={cveMatches,projectInfo:{artifacts:[{id:'host',kind:'inventory',metadata:{source:'host'}}]}};
 const plan=buildRemediationPlan(payload),row=plan.owners[0].changes[0];reachable(payload,plan);
 assert.equal(plan.summary.directChanges,1);assert.equal(row.installed,'704 packages');assert.equal(row.components.length,704);
 for(const [i,c] of row.components.entries())assert.equal(c.installed,'1.2.3-'+i);
 assert.equal(ticketCells(plan)[3],'704 packages');assert.equal(ticketCells(plan,'fr')[3],'704 paquets');
 const json=require('../lib/reports/json-export').buildFindings(payload);
 assert.equal(json.remediation.owners[0].changes[0].installed,'704 packages');
 const sheet=require('../lib/reports/xlsx-export').sheets(json).find(([name])=>name==='Remediation');
 assert.equal(sheet[2][0][3],'704 packages');
});

test('review 5: component evidence paragraphs have explicit matching closing tags',()=>{
 const plan=buildRemediationPlan({cveMatches:[match(dep('example'))]});
 const html=require('../lib/artifacts/remediation-report').renderRemediationPlan(plan);
 assert.match(html,/<p><code>npm:example<\/code>[^]*?<\/p><\/details>/);
 assert.doesNotMatch(html,/<\/li>/);
 assert.equal((html.match(/<p>/g)||[]).length,(html.match(/<\/p>/g)||[]).length);
});

test('review 6: the exported Windows renderer stays empty when no Windows action exists',()=>{
 const {renderWindowsUpdateActions}=require('../lib/artifacts/remediation-report');
 const a={id:'win',kind:'rootfs',metadata:{source:'Windows'},windowsUpdates:{missingUpdates:[{kb:'123',fixedBuild:'10.0.17763.2'}],coverage:[{execution:'completed'}]}};
 const m=match(dep('windows','10.0.17763.1','Windows',{ecosystem:'system',manager:'windows',artifactTargetId:'win'}));
 for(const locale of ['en','fr']) {
  assert.equal(renderWindowsUpdateActions([],[],locale),'');
  assert.equal(renderWindowsUpdateActions([a],[],locale),'');
  assert.equal(renderWindowsUpdateActions([{...a,windowsUpdates:{missingUpdates:[]}}],[m],locale),'');
  assert.equal(renderWindowsUpdateActions([a],[{...m,suppressed:true}],locale),'');
  assert.equal(renderWindowsUpdateActions([a],[{...m,cpeFiltered:true}],locale),'');
  assert.equal(renderWindowsUpdateActions([],[match(dep('npm'))],locale),'');
  assert.match(renderWindowsUpdateActions([a],[m],locale),/windows-update-actions/);
 }
});

test('manifest/version ownership, all roots, distinct CVEs and exploitation ordering',() => {
 const a=dep('root'),b=dep('second'),leaf=dep('leaf','1','app/package.json',{scope:'transitive',via:['npm:root'],viaPaths:[['npm:root'],['npm:second']]});
 const payload={cveMatches:[match(leaf),match(leaf),match(a),match(b,'CVE-2099-1002',{severity:'LOW',kev:true}),match(dep('root','3','other/package.json'))],resolvedDeps:new Map([[a.coordKey,a],[b.coordKey,b]]),outdatedResults:[{dep:a,latest:'4'}]};
 const plan=buildRemediationPlan(payload); reachable(payload,plan);
 assert.equal(plan.summary.owners,2);assert.equal(plan.summary.directChanges,3);assert.equal(plan.summary.cveCount,2);
 const owner=plan.owners.find(o => o.location==='app/package.json');
 assert.equal(owner.changes[0].component,'npm:second');assert.equal(owner.changes[0].cveCount,2);
 const root=owner.changes.find(r => r.component==='npm:root');assert.equal(root.cveCount,1);assert.equal(root.target,'4');assert.equal(root.targetStatus,'latest-known');
 assert.equal(root.components.length,2);assert.equal(plan.owners.find(o=>o.location==='other/package.json').changes[0].installed,'3');
 assert.equal(remediationPlan(payload),remediationPlan({...payload}));
});

test('collector unknown and conflicting relations never become direct from prod scope',() => {
 for (const extra of [{managerRelation:'transitive'},{managerRelations:['transitive']},{versionRelations:{'1':['transitive']}}]) assert.equal(relationship({dep:dep('x','1','a',extra)},'a').relation,'transitive');
 for (const extra of [{managerRelations:['unknown']},{managerRelations:['direct','transitive']},{occurrences:[{version:'1',manifestPath:'a',managerRelation:'unknown'}],managerRelation:'direct'}]) assert.equal(relationship({dep:dep('x','1','a',extra)},'a').relation,'unknown');
 const payload={cveMatches:[match(dep('go','1','go.mod',{scope:'transitive'})),match(dep('ruby','1','Gemfile.lock',{managerRelations:['unknown']})),match(dep('x','1',null),undefined,{fixVersion:null})]};
 const plan=buildRemediationPlan(payload);reachable(payload,plan);assert.equal(plan.summary.directChanges,0);
 assert.deepEqual(new Set(records(plan).map(r=>r.reason)),new Set(['no-direct-root','direct-relation-unknown','ownership-unresolved']));
});

test('per-version chains take precedence over coordinate-wide chains, including an empty version entry',() => {
 const d=dep('leaf','1','packages.lock.json',{ecosystem:'nuget',scope:'transitive',via:['nuget:other'],viaPaths:[['nuget:other']],versionViaPaths:{'1':[['nuget:root']],'2':[]}});
 assert.deepEqual(relationship({dep:d},'packages.lock.json').chains,[['nuget:root']]);
 assert.deepEqual(relationship({dep:{...d,version:'2'}},'packages.lock.json').roots,[]);
 assert.deepEqual(relationship({dep:{...d,version:'3'}},'packages.lock.json').roots,['nuget:other']);
});

test('CMS owner exposures stay separate; public plugins carry their leaves and private modules own their manifest work',() => {
 const applications=[{id:'a',type:'wordpress',root:'a'},{id:'b',type:'wordpress',root:'b'}];
 const inventory=[{id:'pa',applicationId:'a',kind:'plugin',name:'Public plugin',path:'a/plugins/p',version:'4',visibility:'public'},
  {id:'pb',applicationId:'b',kind:'plugin',name:'Private plugin',path:'b/plugins/p',version:'1',visibility:'private'}];
 const m={...match(dep('leaf')),applicationExposures:[{applicationId:'a',ownerComponentIds:['pa'],applicationRelation:'indirect',dependencyPaths:[['pa','npm:leaf']]},
  {applicationId:'b',ownerComponentIds:['pb'],applicationRelation:'indirect',dependencyPaths:[['pb','npm:leaf']]}]};
 const payload={cveMatches:[m],applications,applicationInventory:inventory};const plan=buildRemediationPlan(payload);reachable(payload,plan);
 assert.equal(plan.summary.owners,3);assert.equal(plan.summary.directChanges,2);assert.equal(plan.owners.find(o=>o.applicationId==='a').changes[0].kind,'plugin');
 assert.equal(plan.owners.find(o=>o.kind==='project').changes[0].component,'npm:leaf');
});

test('host packages batch once, images reuse unverified observations, and no-fix evidence remains an exception',() => {
 const artifacts=[{id:'host',kind:'inventory',metadata:{source:'host',systemApplications:{applications:[],inventory:[],relations:[]}}},
  {id:'image',kind:'image',metadata:{reference:'example:1',definitions:[{path:'Dockerfile',line:1}]},imageUpdate:{status:'available',currentTag:'1',targetReference:'example:2',targetDigest:'sha256:new',verifiedFix:false}}];
 const payload={projectInfo:{artifacts},cveMatches:['host','image'].flatMap(id=>[match(dep('pkg','1','/var/lib/dpkg/status',{ecosystem:'system',artifactTargetId:id})),match(dep('pkg2','1','/var/lib/dpkg/status',{ecosystem:'system',artifactTargetId:id}),'CVE-2099-1002',{fixVersion:null})])};
 const plan=buildRemediationPlan(payload);reachable(payload,plan);assert.equal(plan.summary.directChanges,2);assert.equal(plan.summary.exceptions,2);
 const image=plan.owners.find(o=>o.kind==='image');assert.equal(image.changes[0].targetStatus,'latest-known');assert.equal(image.changes[0].components.length,2);assert.equal(image.declarations[0].path,'Dockerfile');
 assert.equal(plan.owners.find(o=>o.kind==='host').changes[0].kind,'system-packages');
});

test('multi-ecosystem report fixture retains every active production finding',() => {
 const payload=require('./fixtures/report-payload/full')('en'); const plan=buildRemediationPlan(payload);reachable(payload,plan);
 assert.equal(plan.summary.owners,4);assert.equal(plan.summary.exceptions,3);assert.equal(plan.summary.cveCount,7);
 // Six updates, and a migration for each end-of-life framework (Node.js is only out of active support).
 assert.equal(plan.summary.directChanges,8);assert.equal(plan.summary.migrations,2);
 assert.equal(plan.summary.findingIds.length,7);
});

async function cmsFixture() {
 const path=require('node:path'),root=path.join(__dirname,'fixtures/wordpress-custom');
 const {deps}=await require('../lib/codecs/composer.codec').collect(root);
 const result=await require('../lib/applications/plugins/runner').runApplicationPlugins(root,{plugins:[require('../lib/applications/plugins/wordpress')],selection:'wordpress',offline:true,resolvedDeps:deps,activeCodecIds:['composer']});
 const {buildApplicationRelations,expandComposerFindings}=require('../lib/applications/inventory');
 const relations=buildApplicationRelations(root,result.applications,result.inventory,deps);
 // The installation and ownership are collected from disk; advisories are local
 // test inputs, not a claim about vulnerabilities in these fixture components.
 const cveMatches=expandComposerFindings([match([...deps.values()][0],'CVE-2099-1100')],root,relations);
 for (const [i,c] of result.inventory.entries()) cveMatches.push({...match({ecosystem:'wordpress',coordKey:c.id,name:c.name,version:c.version,scope:'prod',provenance:'application',manifestPaths:[path.join(root,c.path)]},`CVE-2099-110${i+1}`),
  applicationIds:[c.applicationId],ownerComponentIds:[c.id],applicationRelation:'direct'});
 return {cveMatches,resolvedDeps:deps,applications:result.applications,applicationInventory:result.inventory,applicationRelations:relations,coverage:result.coverage,projectInfo:{name:'WordPress fixture',src:root}};
}
function imageFixture() {
 const doc=require('./fixtures/eyreporter-inventory-report.json');
 const cveMatches=doc.cve.map(f=>({dep:{...f.dep,coordKey:'npm:'+f.dep.coord,name:f.dep.coord},cve:{...f},source:f.source}));
 return {cveMatches,resolvedDeps:new Map(cveMatches.map(m=>[m.dep.coordKey,m.dep])),projectInfo:{...doc.project,artifacts:doc.artifacts,imageReferences:doc.imageReferences}};
}
async function windowsFixture(t) {
 const fs=require('node:fs'),path=require('node:path');
 const dir=fs.mkdtempSync(path.join(require('node:os').tmpdir(),'vv-remediation-'));
 t.after(()=>{require('../lib/cache/db').closeCacheDbs();fs.rmSync(dir,{recursive:true,force:true});});
 const fixture=id=>JSON.parse(fs.readFileSync(path.join(__dirname,'fixtures/msrc',id+'.json'),'utf8'));
 const data=new Map(),repository={get:(ns,key)=>data.get(ns+':'+key),put(ns,key,value){data.set(ns+':'+key,{value:structuredClone(value)});},delete:(ns,key)=>data.delete(ns+':'+key)};
 const entries=fixture('updates').value.filter(e=>['Dec-2026','2026-Nov','2026-Oct'].includes(e.ID));
 const documents=new Map(entries.map(e=>[e.CvrfUrl,fixture(e.ID)]));
 const options={cacheDir:dir,cacheRepository:repository,offline:false,eol:false,enrich:[],publisherAdvisories:false,disableCveProject:true,disableGcve:true,
  fetcher:()=>assert.fail('network'),fetchResource:async(type,params)=>Response.json(type==='index'?{value:entries}:documents.get(params.url))};
 const target={id:'windows-fixture',kind:'rootfs',evidence:'content-inventory',inventoryAt:'2026-12-13T00:00:00Z',
  distribution:{id:'windows',name:'Windows Server 2019',versionId:'10.0.17763.9300',installationType:'Server',versionSource:'registry'},
  metadata:{source:'Windows fixture',format:'directory',platform:{os:'windows',architecture:'amd64'},componentScope:'image-components/2',systemDirectoryScope:'system-directories/1',systemDirectories:['Windows'],systemApplications:{applications:[],inventory:[],relations:[]}},
  packages:[],deps:[],warnings:[],coverage:[{artifactTargetId:'windows-fixture',capability:'inventory',collector:'windows-registry',execution:'completed',result:'inventoried'}],componentCount:0};
 const {assessInventories}=require('../lib/artifacts/scan');
 await assessInventories([target],options);
 const r=await assessInventories([target],{...options,offline:true,fetchResource:()=>assert.fail('offline network')});
 return {...r,projectInfo:{name:'Windows fixture',artifacts:r.artifacts,provenance:{notices:r.notices}}};
}

function review(name,payload,plan) {
 if (!process.env.REMEDIATION_REVIEW_DIR) return;
 const fs=require('node:fs'),path=require('node:path'),Module=require('node:module');
 const {execFileSync}=require('node:child_process');
 const {parseDocument,DomUtils}=require('htmlparser2');
 const loadBaseline=file=>{
  const absolute=path.join(__dirname,'..',file),m=new Module(absolute,module);
  m.filename=absolute;m.paths=Module._nodeModulePaths(path.dirname(absolute));
  const original=m.require.bind(m);
  m.require=id=>id==='../artifacts/remediation-report'?loadBaseline('lib/artifacts/remediation-report.js'):original(id);
  m._compile(execFileSync('git',['show',(process.env.REMEDIATION_BASELINE_REF || 'HEAD')+':'+file],{encoding:'utf8',maxBuffer:2e6}),absolute);return m.exports;
 };
 const baseline=loadBaseline('lib/reports/cve-report.js');
 const current=require('../lib/reports/cve-report');
 const before=baseline.generateHtmlReport(payload),after=current.generateHtmlReport(payload);
 const chapter=html=>DomUtils.getElementById('ch8',parseDocument(html).children);
 const oldChapter=chapter(before);
 const oldTables=DomUtils.findAll(n=>n.name==='table',oldChapter.children);
 const beforeText=oldTables.length?oldTables.map(table=>DomUtils.findAll(n=>n.name==='tr',table.children).map(row=>DomUtils.textContent(row).replace(/\s+/g,' ').trim()).join('\n')).join('\n') : DomUtils.textContent(oldChapter).replace(/\s+/g,' ').trim();
 const lines=[];
 const walk=(o,depth)=>{
  lines.push('  '.repeat(depth)+o.kind+': '+o.name+' ['+(o.location || '?')+']');
  for(const r of o.changes)lines.push('  '.repeat(depth+1)+'UPDATE '+r.component+' '+(r.installed || '?')+' -> '+(r.target || '?')+' ['+r.targetStatus+']; '+r.cveCount+' CVE');
  for(const r of o.exceptions)lines.push('  '.repeat(depth+1)+'EXCEPTION '+r.component+': '+r.reason+'; '+r.cveCount+' CVE');
  for(const child of plan.owners.filter(c=>c.parentId===o.id))walk(child,depth+1);
 };
 for(const o of plan.owners.filter(o=>!o.parentId))walk(o,0);
 const cveSection=html=>DomUtils.getElementById('chcve',parseDocument(html).children);
 assert.equal(DomUtils.getOuterHTML(cveSection(after)),DomUtils.getOuterHTML(cveSection(before)),name+' CVE chapter is byte-identical');
 const baselineJson=loadBaseline('lib/reports/json-export.js').buildFindings(payload);
 const {remediation,...currentJson}=require('../lib/reports/json-export').buildFindings(payload);
 assert.deepEqual(currentJson,baselineJson,name+' existing JSON fields are unchanged');
 assert.deepEqual(require('../lib/reports/xlsx-export').sheets(currentJson).filter(([name])=>name!=='Remediation'),loadBaseline('lib/reports/xlsx-export.js').sheets(baselineJson),name+' existing XLSX sheets are unchanged');
 const cveRows=html=>DomUtils.findAll(n=>n.name==='tr' && n.attribs.class?.split(' ').includes('cve-row'),cveSection(html)?.children || []).length;
 const projected=require('../lib/artifacts/cve-view').projectImageCves(payload.cveMatches.filter(m=>!m.cpeFiltered && !m.suppressed && !m.dep.isDev));
 const totals={owners:plan.summary.owners,directChanges:plan.summary.directChanges,exceptions:plan.summary.exceptions,distinctCve:plan.summary.cveCount,reachableFindings:plan.summary.findingIds.length,
  cveChapterBefore:baseline.computeStats(projected),cveChapterAfter:current.computeStats(projected),cveRowsBefore:cveRows(before),cveRowsAfter:cveRows(after),embeddedNonDev:(payload.embeddedMatches || []).filter(m=>!m.dep.isDev && !m.cpeFiltered && !m.suppressed).length,vendored:(payload.retireMatches || []).filter(m=>!m.dep.isDev && !m.cpeFiltered && !m.suppressed).length};
 assert.deepEqual(totals.cveChapterBefore,totals.cveChapterAfter);
 const dir=process.env.REMEDIATION_REVIEW_DIR;fs.mkdirSync(dir,{recursive:true});
 fs.writeFileSync(path.join(dir,name+'.txt'),'BEFORE\n'+beforeText+'\n\nAFTER\n'+lines.join('\n')+'\n\nCOUNTS\n'+JSON.stringify(totals,null,2)+'\n');
 fs.writeFileSync(path.join(dir,name+'.before.html'),before);fs.writeFileSync(path.join(dir,name+'.after.html'),after);
 fs.writeFileSync(path.join(dir,name+'.after.doc'),current.generateWordReport(payload));
 fs.writeFileSync(path.join(dir,name+'.json'),JSON.stringify(require('../lib/reports/json-export').buildFindings(payload),null,2));
 fs.writeFileSync(path.join(dir,name+'.xlsx'),require('../lib/reports/xlsx-export').buildXlsx(payload));
}

test('offline fixture reports: production findings are reachable and ticket rows equal export records',async t=>{
 const multi=require('./fixtures/report-payload/full')('en');
 // The report fixture uses numeric license placeholders; exports require records.
 multi.licenseResults.assessed=Object.entries(multi.licenseResults.byCategory).flatMap(([category,entries])=>entries.map(e=>({...e,category})));
 const samples=[['multi-ecosystem',multi],['cms',await cmsFixture()],['image-inventory',imageFixture()],['windows',await windowsFixture(t)]];
 const {parseDocument,DomUtils}=require('htmlparser2');
 for (const [name,payload] of samples) {
  const plan=remediationPlan(payload);reachable(payload,plan);
  const flat={...payload,cveMatches:[...payload.cveMatches,...(payload.devCveMatches || []),...(payload.embeddedMatches || [])],devCveMatches:undefined,embeddedMatches:undefined};
  assert.equal(remediationPlan(flat),plan,'split report lanes and complete export input reuse one plan');
  const json=require('../lib/reports/json-export').buildFindings(payload);
  assert.deepEqual(json.remediation,plan,name+' JSON uses the same records');
  const sheet=require('../lib/reports/xlsx-export').sheets(json).find(([name])=>name==='Remediation');
  assert.equal(sheet[2].length,records(plan).length);
  assert.deepEqual(sheet[2].map(row=>row[15]),records(plan).map(r=>r.id));
  for(const locale of ['en','fr'])for(const render of [require('../lib/reports/cve-report').generateHtmlReport,require('../lib/reports/cve-report').generateWordReport]) {
   const doc=parseDocument(render({...payload,locale})),chapter=DomUtils.getElementById('ch8',doc.children);
   const rows=DomUtils.findAll(n=>n.name==='tr' && n.attribs['data-remediation-id'],chapter.children);
   assert.equal(rows.length,records(plan).length);
   for(const row of rows) {
    const record=records(plan).find(r=>r.id===row.attribs['data-remediation-id']);
    const cells=row.children.filter(n=>n.name==='td').map(DomUtils.textContent);
    assert.equal(cells.length,record.reason?10:9);assert.equal(Number(cells[6]),record.vulnerabilityCount);assert.ok(record.vulnerabilityCount>=record.cveCount);
    assert.ok(DomUtils.findOne(n=>n.name==='span' && n.attribs.style?.includes('border-radius') && DomUtils.textContent(n)===record.worstSeverity,row.children),'severity subsets retain the existing copy selector');
    assert.equal(DomUtils.findAll(n=>n.name==='details',row.children).length,0,'clipboard rows contain no hidden detail or ellipses');
   }
   assert.doesNotMatch(DomUtils.textContent(chapter),/manual triage|no update available|CVE cleared|CVE corrigées/);
  }
  review(name,payload,plan);
 }
 const windows=remediationPlan(samples[3][1]);assert.equal(windows.summary.directChanges,1);assert.equal(windows.summary.cveCount,7);assert.equal(windows.owners[0].changes[0].targetStatus,'verified');
 const cms=remediationPlan(samples[1][1]);assert.deepEqual([cms.summary.owners,cms.summary.directChanges,cms.summary.exceptions,cms.summary.cveCount],[2,4,0,4]);
 const image=remediationPlan(samples[2][1]);assert.equal(image.summary.directChanges,1);assert.equal(image.summary.cveCount,0);assert.equal(image.summary.findingIds.length,1,'an advisory without a CVE is still reachable');
 assert.equal(image.owners[0].changes[0].location,'srv/demo/Dockerfile:1');
});

test('maintenance targets stay scoped to each manifest, including owners with no CVE',()=>{
 const a=dep('same','1','a/package.json'),b=dep('same','1','b/package.json');
 const plan=buildRemediationPlan({cveMatches:[match(a)],outdatedResults:[{dep:a,latest:'2'},{dep:b,latest:'3'}]});
 assert.equal(plan.summary.directChanges,2);
 assert.equal(plan.owners.find(o=>o.location==='a/package.json').changes[0].target,'2');
 assert.equal(plan.owners.find(o=>o.location==='b/package.json').changes[0].target,'3');
});

test('CMS catalogue updates join the installed component and do not duplicate its action',()=>{
 const app={id:'wp',root:'site',type:'wordpress'},c={id:'plugin',applicationId:'wp',kind:'plugin',name:'Plugin',version:'1',path:'site/plugins/p',visibility:'public'};
 const leaf=dep('leaf','1','site/plugins/p/vendor/lock',{scope:'transitive'});
 const installed=dep('plugin','1','site/plugins/p/composer.json',{coordKey:'plugin',systemApplicationIds:['wp'],cmsComponent:{kind:'plugin',name:'Plugin',path:c.path,descriptorPath:'site/plugins/p/composer.json'}});
 const payload={applications:[app],applicationInventory:[c],cveMatches:[{...match(leaf),applicationIds:['wp'],ownerComponentIds:['plugin'],applicationRelation:'indirect'}],outdatedResults:[{dep:installed,latest:'2'}]};
 const plan=buildRemediationPlan(payload);assert.equal(plan.summary.directChanges,1);const row=plan.owners[0].changes[0];assert.equal(row.target,'2');assert.equal(row.targetStatus,'latest-known');assert.equal(row.components[0].relation,'transitive');
});

test('a direct Composer declaration attributed to a CMS core is its own update',()=>{
 const d=dep('twig','1','site/composer.lock',{ecosystem:'composer',coordKey:'composer:twig/twig',managerRelation:'direct'});
 const payload={applications:[{id:'a',type:'drupal',root:'site'}],applicationInventory:[{id:'core',applicationId:'a',kind:'core',name:'Drupal',coord:'drupal/core',version:'10',path:'site'}],
  cveMatches:[{...match(d),applicationIds:['a'],ownerComponentIds:['core'],applicationRelation:'direct'}]};
 const plan=buildRemediationPlan(payload);assert.equal(plan.owners[0].changes[0].component,'composer:twig/twig');assert.equal(plan.owners[0].changes[0].installed,'1');
});

test('same application IDs on two hosts cannot mix component versions or locations',()=>{
 const artifacts=['one','two'].map((id,i)=>({id,kind:'inventory',metadata:{source:id,systemApplications:{applications:[{id:'app',type:'wordpress',root:'site'}],inventory:[{id:'p',applicationId:'app',kind:'plugin',name:'Plugin',version:String(i+1),path:id+'/plugin',visibility:'public'}],relations:[]}}}));
 const matches=artifacts.map(a=>({...match(dep('leaf','1','vendor/lock',{artifactTargetId:a.id})),applicationIds:['app'],ownerComponentIds:['p'],applicationRelation:'indirect'}));
 const plan=buildRemediationPlan({cveMatches:matches,projectInfo:{artifacts}});
 assert.deepEqual(plan.owners.filter(o=>o.kind==='application').map(o=>o.changes[0].installed),['1','2']);
});

test('704 host findings become one package batch of what has a fix; raw advisory risk and absent fixes remain visible',()=>{
 const a={id:'host',kind:'inventory',metadata:{source:'host',systemApplications:{applications:[],inventory:[],relations:[]}}};
 const cveMatches=Array.from({length:704},(_,i)=>match(dep('package','1','var/lib/dpkg/status',{ecosystem:'system',artifactTargetId:'host'}),'CVE-2099-'+(1000+i),{fixVersion:i%2?'2':null}));
 const plan=buildRemediationPlan({cveMatches,projectInfo:{artifacts:[a]}});reachable({cveMatches},plan);
 assert.deepEqual([plan.summary.directChanges,plan.summary.exceptions,plan.summary.cveCount],[1,1,704]);
 assert.equal(plan.owners[0].changes[0].cveCount,352,'the update closes what has a published fix');
 // Nothing has a published fix: there is no update to make, only the exception that says so.
 const none=buildRemediationPlan({cveMatches:cveMatches.map(m=>({...m,cve:{...m.cve,fixVersion:null}})),projectInfo:{artifacts:[a]}});
 assert.deepEqual([none.summary.directChanges,none.summary.exceptions,none.owners[0].exceptions[0].reason],[0,1,'no-published-fix-in-evidence']);
 const advisory=buildRemediationPlan({cveMatches:[match(cveMatches[0].dep,'DSA-TEST')],projectInfo:{artifacts:[a]}});
 assert.equal(advisory.summary.cveCount,0);assert.equal(advisory.owners[0].changes[0].worstSeverity,'HIGH');
});

test('Windows partial or approximate evidence cannot claim a verified target',()=>{
 const a={id:'win',kind:'rootfs',metadata:{source:'Windows'},windowsUpdates:{missingUpdates:[{kb:'123',fixedBuild:'10.0.17763.2'}],coverage:[{execution:'partial'}]}};
 const m=match(dep('windows','10.0.17763.1','Windows',{ecosystem:'system',manager:'windows',artifactTargetId:'win'}),'CVE-2099-1111',{fixVersion:'10.0.17763.2'});
 assert.equal(buildRemediationPlan({cveMatches:[m],projectInfo:{artifacts:[a]}}).owners[0].changes[0].targetStatus,'latest-known');
 a.windowsUpdates.coverage=[{execution:'completed'}];a.windowsUpdates.product={approximation:'nano-server'};
 assert.equal(buildRemediationPlan({cveMatches:[m],projectInfo:{artifacts:[a]}}).owners[0].changes[0].targetStatus,'latest-known');
});

test('a Windows update advice does not repeat every CVE with its own fixed build',()=>{
 const a={id:'win',kind:'rootfs',metadata:{source:'Windows'},windowsUpdates:{missingUpdates:[{kb:'123',fixedBuild:'10.0.17763.9'}],coverage:[{execution:'completed'}]}};
 const d=dep('windows','10.0.17763.1','Windows',{ecosystem:'system',manager:'windows',artifactTargetId:'win'});
 const matches=Array.from({length:40},(_,i)=>match(d,'CVE-2099-'+(2000+i),{fixVersion:'10.0.17763.'+(2+i%7)}));
 const html=require('../lib/artifacts/remediation-report').renderRemediationPlan(buildRemediationPlan({cveMatches:matches,projectInfo:{artifacts:[a]}}),'en');
 assert.match(html,/KB123/);assert.match(html,/listed by update in the CVE chapter/);
 assert.doesNotMatch(html,/CVE-2099-2017/);assert.doesNotMatch(html,/Advisory-specific candidates/);
});

test('Android updates use one owner action, declared installed level and the newest fixing level',()=>{
 const a={id:'android',kind:'rootfs',metadata:{source:'Android'},androidUpdates:{declared:{securityPatch:'2025-05-05'},
  missingUpdates:[{fixingLevel:'2025-07-01'},{fixingLevel:'2025-06-01'}],coverage:[{collector:'android-security-updates',execution:'completed'},{collector:'android-vendor',execution:'partial'}],indeterminate:[]}};
 const d=dep('Android','14','system/build.prop',{ecosystem:'system',manager:'android-os',artifactTargetId:a.id});
 const matches=['2025-06-01','2025-07-01'].map((fixVersion,i)=>match(d,'CVE-2099-'+(3000+i),{fixVersion}));
 const build=()=>buildRemediationPlan({cveMatches:matches,projectInfo:{artifacts:[a]}});
 let plan=build(),action=plan.owners[0].changes[0];
 assert.equal(plan.summary.directChanges,1);assert.equal(plan.summary.exceptions,0);assert.equal(action.kind,'android-update');
 assert.equal(action.installed,'2025-05-05');assert.equal(action.target,'2025-07-01');assert.equal(action.targetStatus,'verified');
 assert.equal(action.cveCount,2);assert.ok(action.components.every(c=>c.relation==='direct'));
 for(const locale of ['en','fr']){
  const html=require('../lib/artifacts/remediation-report').renderRemediationPlan(plan,locale);
  assert.match(html,locale==='en'?/security patch level to <code>2025-07-01<\/code> \(or later\)/:/niveau de correctif de sécurité à <code>2025-07-01<\/code> \(ou ultérieur\)/);
  assert.doesNotMatch(html,/CVE-2099-|Advisory-specific candidates|Cibles propres à chaque avis/);
 }
 for(const patch of [{coverage:[{collector:'android-security-updates',execution:'partial'}]},{coverage:[{collector:'android-security-updates',execution:'failed'}]},
  {coverage:[{collector:'android-vendor',execution:'completed'}]},{coverage:[]},{indeterminate:[{cve:'CVE-2099-4000'}]}]){
  const original=a.androidUpdates;a.androidUpdates={...original,...patch};plan=build();
  assert.equal(plan.owners[0].changes[0].targetStatus,'latest-known');assert.equal(plan.owners[0].changes[0].assessmentIncomplete,true);
  a.androidUpdates=original;
 }
});
test('Android actions stay scoped to each system and respect suppressed findings',()=>{
 const artifacts=['one','two'].map((id,i)=>({id,kind:'rootfs',metadata:{source:id},androidUpdates:{declared:{securityPatch:'2025-05-05'},
  missingUpdates:[{fixingLevel:`2025-0${6+i}-01`}],coverage:[{execution:'completed'}],indeterminate:[]}}));
 const matches=artifacts.map(a=>match(dep('Android','14','system/build.prop',{ecosystem:'system',manager:'android-os',artifactTargetId:a.id}),'CVE-2099-3000',{fixVersion:a.androidUpdates.missingUpdates[0].fixingLevel}));
 const plan=buildRemediationPlan({cveMatches:matches,projectInfo:{artifacts}});
 assert.equal(plan.summary.directChanges,2);assert.deepEqual(plan.owners.map(o=>o.changes[0].target),['2025-06-01','2025-07-01']);
 for(const flag of ['suppressed','cpeFiltered'])assert.equal(buildRemediationPlan({cveMatches:matches.map(m=>({...m,[flag]:true})),projectInfo:{artifacts}}).summary.directChanges,0);
});
