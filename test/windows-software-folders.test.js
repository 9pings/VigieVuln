'use strict';
const {test}=require('node:test'),assert=require('node:assert/strict');
const fs=require('node:fs'),path=require('node:path'),os=require('node:os');
const {windowsSoftwareFolders,reportedUnmanagedInventory}=require('../lib/artifacts/report-inventory');
const {buildInventory}=require('../lib/inventory/unmanaged');
const {makeDepRecord}=require('../lib/inventory/dep-record');
const {generateHtmlReport,generateWordReport}=require('../lib/reports/cve-report');
const {parseDocument,DomUtils}=require('htmlparser2');
function binary(file,products=[{ProductName:'Compiler',ProductVersion:'1.2'}],id='windows') {
 const dep=makeDepRecord({ecosystem:'binary',name:path.posix.basename(file),manifestPath:file,provenance:'binary',hashes:{sha256:'b'.repeat(64)}});
 return {...dep,artifactTargetId:id,artifactPath:file,binaryMetadata:{format:'pe',versionStrings:products},imageRole:'direct',imageSource:{category:'other'}};
}
function target(deps=[],id='windows') {return {id,kind:'rootfs',distribution:{id:id==='windows'?'windows':'debian'},deps,packages:[],coverage:[],warnings:[],metadata:{source:'/image',systemDirectories:['Windows'],systemApplications:{applications:[],inventory:[],relations:[]}}};}
const rows=html=>DomUtils.findAll(n=>n.name==='tr' && Object.hasOwn(n.attribs || {},'data-software-folder'),parseDocument(html).children);
test('98 files in one Windows software folder render as one row; mixed product/version pairs stay paired and escaped',()=>{
 const deps=Array.from({length:98},(_,i)=>binary('Program Files/Compiler/bin/file'+i+'.dll',i%2 ? [{ProductName:'Tool <script>',ProductVersion:'2.0'}] : [{ProductName:'Compiler',ProductVersion:'1.2'}]));
 deps[0].contentMismatch={extension:'.png',announced:'image',actual:'pe'};
 deps[1].contentMismatch={extension:'.txt',announced:'text',actual:'pe'};
 const windows=target(deps),inventory=buildInventory(new Map(deps.map(d=>[d.coordKey,d])));
 const groups=windowsSoftwareFolders(windows,inventory);
 assert.equal(inventory.length,98);assert.equal(groups.length,1);assert.equal(groups[0].folder,'Program Files/Compiler');assert.equal(groups[0].fileCount,98);assert.equal(groups[0].contentMismatchCount,2);
 assert.deepEqual(groups[0].products,[{name:'Compiler',version:'1.2'},{name:'Tool <script>',version:'2.0'}]);
 for(const locale of ['en','fr'])for(const render of [generateHtmlReport,generateWordReport]) {
  const html=render({locale,resolvedDeps:new Map(deps.map(d=>[d.coordKey,d])),projectInfo:{name:'Windows',artifacts:[windows]}});
  assert.equal(rows(html).length,1);assert.match(html,/98<br>2 extension/);assert.match(html,/Tool &lt;script&gt; — 2.0/);assert.doesNotMatch(html,/file97\.dll|not recognised by any source|reconnu par aucune source/);
 }
 assert.equal(buildInventory(new Map(deps.map(d=>[d.coordKey,d]))).length,98);
});
test('longest registry install location owns files, both views remain evidenced, prefixes do not match siblings',()=>{
 const program=(location,view='native')=>({name:'Registered compiler',version:'3',installEvidence:{source:'windows-registry',kind:'program',key:'Uninstall\\Compiler',view,installLocation:location}});
 const windows=target([program('C:\\apps'),program('C:\\apps\\Compiler'),program('C:\\apps\\Compiler','32-bit')]);
 const files=['apps/Compiler/bin/a.exe','APPS/compiler/lib/b.dll','apps/CompilerOther/c.exe','Program Files (x86)/Tool/bin/d.exe','ProgramData/Tool/sub/e.exe','e.exe'].map(f=>binary(f));
 const groups=windowsSoftwareFolders(windows,files);
 assert.equal(groups.length,5);assert.equal(groups[0].folder,'apps/Compiler');assert.equal(groups[0].fileCount,2);assert.equal(groups[0].registryPrograms.length,2);
 assert.equal(groups[1].folder,'apps');assert.equal(groups[2].folder,'Program Files (x86)/Tool');assert.equal(groups[3].folder,'ProgramData/Tool');assert.equal(groups[4].folder,'/');
 assert.equal(windowsSoftwareFolders(target([program('D:\\apps\\Compiler')]),[files[0]])[0].registryPrograms.length,0);
});
test('250 fixture files become three software-folder rows and one Windows declaration row',()=>{
 const files=[...Array.from({length:98},(_,i)=>binary('Program Files/RoslynOne/x'+i+'.dll')),
  ...Array.from({length:117},(_,i)=>binary('Program Files/RoslynTwo/x'+i+'.dll',[{ProductName:'Compiler',ProductVersion:'2.0'}])),
  ...Array.from({length:34},(_,i)=>binary('outside'+i+'/x.dll',[{ProductName:'Microsoft Windows Operating System',ProductVersion:'10.0'}])),binary('utility/app.exe')];
 const groups=windowsSoftwareFolders(target(files),files);
 assert.equal(files.length,250);assert.equal(groups.length,4);assert.deepEqual(groups.map(g=>g.fileCount),[98,117,34,1]);
 assert.equal(groups.filter(g=>!g.windowsOperatingSystem).length,3);assert.equal(groups.filter(g=>g.windowsOperatingSystem).length,1);
 assert.equal(windowsSoftwareFolders(target(),[binary('elsewhere/x.dll',[{ProductName:'Microsoft® Windows® Operating System'}])])[0].windowsOperatingSystem,true);
 assert.equal(windowsSoftwareFolders(target(),[binary('Windows/System32/x.dll',[{ProductName:'Microsoft Windows Operating System'}])])[0].windowsOperatingSystem,false);
});
test('folder declarations are bounded, paired, and report unavailable metadata',()=>{
 const files=Array.from({length:40},(_,i)=>binary('tools/file'+i+'.dll',[{ProductName:'Tool '+i,ProductVersion:String(i)}]));
 files.push({...binary('tools/unreadable.exe'),binaryMetadata:{status:'unavailable'}});
 const [group]=windowsSoftwareFolders(target(),files);
 assert.deepEqual(windowsSoftwareFolders(target(),[binary('tools/file.exe',[{ProductName:'Tool',FileVersion:'9.0'}])])[0].products,[{name:'Tool',version:null}]);
 assert.equal(group.products.length,32);assert.equal(group.productsTruncated,true);assert.equal(group.metadataUnavailable,1);assert.equal(group.fileCount,41);
});
test('Linux retains its per-file rendering and counts',()=>{
 const deps=Array.from({length:98},(_,i)=>binary('opt/tool/file'+i+'.dll',undefined,'linux'));
 const linux=target(deps,'linux'),inventory=buildInventory(new Map(deps.map(d=>[d.coordKey,d])));
 assert.equal(windowsSoftwareFolders(linux,inventory),inventory);assert.deepEqual(reportedUnmanagedInventory(inventory,[linux]),inventory);
 const html=generateHtmlReport({resolvedDeps:new Map(deps.map(d=>[d.coordKey,d])),projectInfo:{name:'Linux',artifacts:[linux]}});
 const chapter=DomUtils.getElementById('ch1c',parseDocument(html).children);
 assert.equal(rows(html).length,0);assert.equal(DomUtils.findAll(n=>n.name==='tr',chapter.children).length,99);
 assert.match(DomUtils.textContent(chapter),/\(98\)/);assert.match(html,/file97\.dll/);
 assert.match(DomUtils.textContent(chapter),/Identified by checksum \(deps.dev \+ CIRCL\)/);
 assert.match(DomUtils.textContent(chapter),/not recognised by any source/);
 assert.doesNotMatch(DomUtils.textContent(chapter),/hash lookup not performed|Hash lookups were not performed/);
});
test('unidentified system directories do not imply that OS declarations are outside them',()=>{
 const files=[binary('Windows/System32/os.dll',[{ProductName:'Microsoft Windows Operating System'}]),binary('Windows/other.dll'),binary('tools/os.dll',[{ProductName:'Microsoft Windows Operating System'}])];
 for(const directories of [[],undefined]) {
  const windows=target(files);windows.metadata.systemDirectories=directories;
  const groups=windowsSoftwareFolders(windows,files);
  assert.equal(groups.reduce((n,g)=>n+g.fileCount,0),3);
  assert.ok(groups.every(g=>g.systemDirectoriesUnknown));
  assert.equal(groups.find(g=>g.windowsOperatingSystem).fileCount,2);
  for(const locale of ['en','fr']) {
   const html=require('../lib/artifacts/report').renderWindowsSoftwareFolders(groups,locale);
   assert.doesNotMatch(html,/outside system directories|hors des répertoires système|Software folder|Dossier logiciel/);
   assert.match(html,locale==='en'?/system directories not identified/:/répertoires système non identifiés/);
  }
 }
});

test('Go folder notices and rendered rows use the same unidentified files, including devel tools',async t=>{
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'vv-go-folder-'));
 t.after(()=>{require('../lib/cache/db').closeCacheDbs();fs.rmSync(dir,{recursive:true,force:true});});
 for(const [name,version,expected] of [['tool.exe','(devel)',99],['caddy.exe','(devel)',98],['tool.exe','v1.0.0',98]]) {
  const go=binary('tools/'+name);go.binaryMetadata.go={modules:[{kind:'mod',path:'example.test/tool',version}]};
  const inventory=target([...Array.from({length:98},(_,i)=>binary('tools/f'+i+'.dll')),go]);
  const result=await require('../lib/artifacts/scan').assessInventories([inventory],{cacheDir:dir,offline:true,eol:false,enrich:[],publisherAdvisories:false,disableCveProject:true,disableGcve:true,distributionAdvisories:false,nvd:false,fetcher:()=>assert.fail('network')});
  const artifact=result.artifacts[0],files=artifact.productInventory.unidentified;
  assert.equal(files.length,expected,name+' '+version);
  const check=artifact.coverage.find(c=>c.collector==='native-binaries');
  assert.equal(check.fileCount,expected);assert.equal(check.count,expected);assert.equal(check.folderCount,1);
  const groups=windowsSoftwareFolders(artifact,files);assert.equal(groups.length,1);assert.equal(groups[0].fileCount,expected);
  assert.ok(result.notices.some(n=>n.message===`1 software folder (${expected} native files) has no supported package/version identity for advisory queries.`));
 }
});

test('OS-only notices describe native files without inventing software folders',async t=>{
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'vv-os-folder-'));
 t.after(()=>{require('../lib/cache/db').closeCacheDbs();fs.rmSync(dir,{recursive:true,force:true});});
 const inventory=target([binary('tools/os.dll',[{ProductName:'Microsoft Windows Operating System'}])]);
 const result=await require('../lib/artifacts/scan').assessInventories([inventory],{cacheDir:dir,offline:true,eol:false,enrich:[],publisherAdvisories:false,disableCveProject:true,disableGcve:true,distributionAdvisories:false,nvd:false,fetcher:()=>assert.fail('network')});
 assert.ok(result.notices.some(n=>n.message==='1 native file declaring Microsoft Windows Operating System outside system directories has no supported package/version identity for advisory queries.'));
 const check=result.artifacts[0].coverage.find(c=>c.collector==='native-binaries');
 assert.equal(check.folderCount,0);assert.equal(check.fileCount,1);
});
test('assessment notices count Windows folders and files; JSON retains every file on hosts and additional images',async t=>{
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'vv-folder-report-'));
 t.after(()=>{require('../lib/cache/db').closeCacheDbs();fs.rmSync(dir,{recursive:true,force:true});});
 const deps=Array.from({length:98},(_,i)=>binary('tools/compiler/f'+i+'.exe'));
 const inventory=target(deps);inventory.evidence='content-inventory';
 inventory.metadata.componentScope=require('../lib/artifacts/component-scope').IMAGE_COMPONENT_SCOPE;
 inventory.metadata.systemDirectoryScope=require('../lib/artifacts/component-scope').SYSTEM_DIRECTORY_SCOPE;
 const result=await require('../lib/artifacts/scan').assessInventories([inventory],{cacheDir:dir,offline:true,eol:false,enrich:[],publisherAdvisories:false,disableCveProject:true,disableGcve:true,distributionAdvisories:false,nvd:false,fetcher:()=>assert.fail('network')});
 assert.ok(result.notices.some(n=>n.message==='1 software folder (98 native files) has no supported package/version identity for advisory queries.'));
 const check=result.artifacts[0].coverage.find(c=>c.collector==='native-binaries' && c.capability==='advisories');
 assert.equal(check.folderCount,1);assert.equal(check.fileCount,98);
 for(const host of [true,false]) {
  const artifact=structuredClone(result.artifacts[0]);if(!host)delete artifact.metadata.systemApplications;
  const doc=require('../lib/reports/json-export').buildFindings({...result,projectInfo:{artifacts:[artifact]}});
  assert.equal(doc.artifacts[0].nativeFiles.length,98);assert.equal(doc.artifacts[0].nativeFiles[0].hashes.sha256,'b'.repeat(64));
  assert.equal(doc.artifacts[0].nativeFiles[0].binaryMetadata.versionStrings[0].ProductName,'Compiler');
  if(host){assert.equal(doc.unmanaged.length,98);assert.equal(doc.summary.unmanaged,98);}
  const html=generateHtmlReport({...result,projectInfo:{artifacts:[artifact]}});assert.equal(rows(html).length,1);
 }
});
