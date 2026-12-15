'use strict';
const {test}=require('node:test'),assert=require('node:assert/strict');
const fs=require('node:fs'),path=require('node:path'),os=require('node:os');
const {windowsTree,readDirectorySync,assertReadable}=require('../lib/inventory/windows-walk');
const {walkDirs}=require('../lib/inventory/parallel-walk');
test('all walks share bounded attribute evidence; reparses, cloud roots and denied paths are excluded before content',async t=>{
  const root=fs.mkdtempSync(path.join(os.tmpdir(),'vv-walk-'));
  t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
  const names=[['Program Files',16],['Program Files/App',16],['Program Files/App/package.json',32],
    ['Program Files/junction',16|0x400],['Program Files/junction/secret',32],
    ['Program Files/App/cloud.jar',0x400000],['Program Files/App/offline.exe',0x1000],
    ['Program Files/App/recall.txt',0x40000],['Users',16],['Users/alice',16],['Users/alice/OneDrive - Work',16],
    ['Users/alice/OneDrive - Work/secret',32],['Program Files/denied',null]];
  const policy=await windowsTree(root,{roots:['Program Files','Users'].map(p=>path.join(root,p)),enumerate:async()=>names.map(([name,attributes])=>({path:path.join(root,name),attributes,...(attributes===null?{error:'EACCES'}:{})}))});
  await policy.run(async()=>{
    const files=[];
    await walkDirs(root,{onDir:(dir,entries)=>files.push(...entries.filter(e=>e.isFile()).map(e=>path.relative(root,path.join(dir,e.name))))});
    assert.deepEqual(files,[path.join('Program Files/App/package.json')]);
    assert.equal(readDirectorySync(path.join(root,'Program Files/junction')).length,0);
    assert.throws(()=>assertReadable(path.join(root,'Program Files/App/cloud.jar')),/excluded/);
  });
  assert.deepEqual(policy.counts,{entries:11,reparse:1,cloud:4,unreadable:1,limits:0,excluded:0});
  assert.equal(policy.warnings[0].code,'EACCES');
  assert.deepEqual(readDirectorySync(root),[],'ordinary walks still use the real filesystem');
});
test('entry and depth limits fail closed with counted gaps',async t=>{
  const root=fs.mkdtempSync(path.join(os.tmpdir(),'vv-walk-'));
  t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
  const enumerate=async()=>['ProgramData','ProgramData/a','ProgramData/a/b'].map(name=>({path:path.join(root,name),attributes:16}));
  const entries=await windowsTree(root,{enumerate,limits:{maxEntries:1}});
  assert.equal(entries.counts.limits,1);
  assert.equal(entries.readDirectory(path.join(root,'ProgramData')).length,0);
  const depth=await windowsTree(root,{enumerate,limits:{maxDepth:2}});
  assert.equal(depth.counts.limits,1);
  assert.equal(depth.readDirectory(path.join(root,'ProgramData/a')).length,0);
});
test('serial walkers and direct content opens share the live policy',async t=>{
  const root=fs.mkdtempSync(path.join(os.tmpdir(),'vv-walk-'));
  t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
  const safe=path.join(root,'ProgramData/safe/package.json'), blocked=path.join(root,'ProgramData/blocked/package.json');
  for(const file of [safe,blocked]) {fs.mkdirSync(path.dirname(file),{recursive:true});fs.writeFileSync(file,JSON.stringify({name:path.basename(path.dirname(file)),version:'1.0.0'}));}
  const rows=[['ProgramData',16],['ProgramData/safe',16],['ProgramData/safe/package.json',32],['ProgramData/blocked',16|0x400]];
  for(const file of [safe,blocked])fs.writeFileSync(path.join(path.dirname(file),'pom.xml'),'<project/>');
  rows.splice(3,0,['ProgramData/safe/pom.xml',32]);
  const {findPomFiles}=require('../lib/codecs/maven/pom');
  const {findJsManifests}=require('../lib/codecs/npm/parse');
  assert.equal(findPomFiles(root).length,2);
  assert.equal(findJsManifests(root).length,2);

  const policy=await windowsTree(root,{enumerate:async()=>rows.map(([p,attributes])=>({path:path.join(root,p),attributes}))});
  const collect=require('../lib/artifacts/applications').collectInstalledApplications;
  assert.equal((await collect(root)).deps.size,2);
  await policy.run(async()=>{
    assert.equal(findPomFiles(root).length,1);
    assert.equal(findJsManifests(root).length,1);
    const result=await collect(root);
    assert.deepEqual([...result.deps.values()].map(d=>d.name),['safe']);
    assert.throws(()=>fs.readFileSync(blocked),/excluded/);
    assert.throws(()=>fs.openSync(blocked,'r'),/excluded/);
    await assert.rejects(fs.promises.readFile(blocked),/excluded/);
    await assert.rejects(fs.promises.open(blocked,'r'),/excluded/);
    await new Promise(resolve=>fs.readFile(blocked,error=>{assert.match(error.message,/excluded/);resolve();}));
  });
  assert.ok(fs.readFileSync(blocked).length,'ordinary reads are unchanged');
});
test('sync names identify profile roots, not application source directories; exclusions are not cloud',async t=>{
  const root=fs.mkdtempSync(path.join(os.tmpdir(),'vv-walk-'));
  t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
  const rows=['Program Files','Program Files/Nextcloud','Program Files/Nextcloud/package.json','Users','Users/alice','Users/alice/OneDrive','Users/alice/OneDrive/secret','ProgramData','ProgramData/excluded'];
  const policy=await windowsTree(root,{roots:['Program Files','ProgramData','Users'].map(p=>path.join(root,p)),excluded:[path.join(root,'ProgramData/excluded')],
    enumerate:async()=>rows.map(p=>({path:path.join(root,p),attributes:p.endsWith('.json')?32:16}))});
  assert.ok(policy.allows(path.join(root,'Program Files/Nextcloud/package.json')));
  assert.equal(policy.allows(path.join(root,'Users/alice/OneDrive/secret')),false);
  assert.equal(policy.counts.cloud,1);
  assert.equal(policy.counts.excluded,1);
});

test('native Windows attribute helper excludes junctions and profile sync roots, preserving application names', {
  skip:process.platform!=='win32'?'requires native Windows filesystem attributes and PowerShell':false,
},async t=>{
  const root=fs.mkdtempSync(path.join(os.tmpdir(),'vv-native-walk-'));
  t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
  for(const p of ['ProgramData/safe','ProgramData/Nextcloud','Users/alice/OneDrive']) {
    fs.mkdirSync(path.join(root,p),{recursive:true});fs.writeFileSync(path.join(root,p,'package.json'),'{}');
  }
  fs.symlinkSync(path.join(root,'ProgramData/safe'),path.join(root,'ProgramData/junction'),'junction');
  const policy=await windowsTree(root,{roots:['ProgramData','Users'].map(p=>path.join(root,p))});
  assert.ok(policy.allows(path.join(root,'ProgramData/Nextcloud/package.json')));
  assert.equal(policy.allows(path.join(root,'ProgramData/junction/package.json')),false);
  assert.equal(policy.allows(path.join(root,'Users/alice/OneDrive/package.json')),false);
  assert.equal(policy.counts.cloud,1);
  assert.equal(policy.counts.reparse,1);
});
