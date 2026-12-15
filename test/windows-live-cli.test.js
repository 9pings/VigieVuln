'use strict';
const {test}=require('node:test'), assert=require('node:assert/strict');
const fs=require('node:fs'),path=require('node:path'),os=require('node:os');
const {run,defaultInput}=require('../lib/cli-collect');
const {readSnapshot}=require('../lib/artifacts/scan');
const fixture=path.join(__dirname,'fixtures/windows-registry/base.hive');
test('Windows default input is the system volume, independent of the current drive',()=>{
  assert.equal(defaultInput({platform:'win32',systemRoot:'D:\\WinNT'}),'D:\\');
  assert.equal(defaultInput({platform:'linux'}),'/');
});
for(const failure of [false,'refused','user','system','attributes']) test('CLI live collection and snapshot: '+(failure || 'success'),async t=>{
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'vv-live-cli-'));
  t.after(()=>{process.exitCode=0;fs.rmSync(dir,{recursive:true,force:true});});
  const root=path.join(dir,'drive'),output=path.join(dir,'inventory.json');
  const files=['ProgramData/app/package.json','ProgramData/junction/package.json','ProgramData/cloud/package.json','Extra/package.json','WinNT/package.json','Users/alice/OneDrive/package.json'];
  for(const name of files){const file=path.join(root,name);fs.mkdirSync(path.dirname(file),{recursive:true});fs.writeFileSync(file,JSON.stringify({name:path.basename(path.dirname(file)),version:'1.0.0'}));}
  const temporary=path.join(root,'Staging');fs.mkdirSync(temporary);
  let staging, request;
  const calls=[];
  await run([root,'-o',output,'--root','Extra','--include-users'],{
    platform:'linux',systemRoot:'C:\\WinNT',tempDirectory:temporary,liveSystemDrive:()=>true,
    async runCommand(exe,args,settings){
      assert.equal(settings.shell,false);
      if(exe.endsWith('powershell.exe'))return {stdout:'False'};
      calls.push(args.slice(0,2));
      if(args[0]==='query')return {stdout:'HKEY_USERS\\S-1-5-21-1\nHKEY_USERS\\S-1-5-21-2'};
      staging=path.dirname(args[2]);
      if(failure==='refused' || failure==='system' && args[1]==='HKLM\\SYSTEM' || failure==='user' && args[1]==='HKU\\S-1-5-21-1')throw Object.assign(Error('sensitive error'),{code:failure==='refused'?1:'EBUSY'});
      fs.copyFileSync(fixture,args[2]);return {stdout:''};
    },
    async enumerate(options){
      request=options;
      if(failure==='attributes')throw Error('helper unavailable');
      return [['ProgramData',16],['ProgramData/app',16],['ProgramData/app/package.json',32],
        ['ProgramData/junction',16|0x400],['ProgramData/junction/package.json',32],
        ['ProgramData/cloud',16],['ProgramData/cloud/package.json',0x40000],['Extra',16],['Extra/package.json',32],
        ['WinNT',16],['WinNT/package.json',32],['Users',16],['Users/alice',16],['Users/alice/OneDrive',16],['Users/alice/OneDrive/package.json',32]]
        .map(([p,attributes])=>({path:path.join(root,p),attributes}));
    }
  });
  const [inventory]=readSnapshot(output);
  assert.equal(inventory.distribution.id,'windows');
  assert.equal(inventory.distribution.versionId,failure==='refused'?null:'10.0.17763.100');
  assert.deepEqual(inventory.deps.filter(d=>d.ecosystem==='npm').map(d=>d.name).sort(),failure==='attributes'?[]:['Extra','app']);
  assert.ok(request.roots.includes(path.join(root,'Program Files (x86)')));
  assert.ok(request.excluded.includes(path.join(root,'WinNT')));
  assert.deepEqual(inventory.metadata.systemDirectories,['WinNT']);
  const metadata=inventory.metadata.windowsCollection;
  assert.equal(metadata.registry.method,'live-export');
  assert.equal(metadata.registry.status,failure && failure!=='attributes'?'incomplete':'complete');
  assert.ok(Date.parse(metadata.registry.finishedAt));
  assert.equal(metadata.walk.reparse,failure==='attributes'?0:1);
  assert.equal(metadata.walk.cloud,failure==='attributes'?0:2);
  assert.equal(inventory.coverage.find(c=>c.collector==='windows-live-walk').execution,'partial');
  assert.equal(inventory.coverage.find(c=>c.collector==='windows-live-registry').execution,failure && failure!=='attributes'?'partial':'completed');
  if(failure==='refused')assert.equal(inventory.warnings.filter(w=>/Run.*elevated/.test(w.message)).length,1);
  if(failure==='user')assert.equal(metadata.registry.users.exported,1);
  assert.equal(calls[0][1],'HKLM\\SOFTWARE');
  assert.equal(fs.existsSync(staging),false);
  assert.doesNotMatch(fs.readFileSync(output,'utf8'),/S-1-5-21|vigievuln-registry-|sensitive error/);
});

test('live Windows acquisition and options are documented in the required release documents',()=>{
  const images=fs.readFileSync(path.join(__dirname,'../docs/IMAGES.md'),'utf8');
  const usage=fs.readFileSync(path.join(__dirname,'../docs/USAGE.md'),'utf8');
  // The release notes of the version that brought live acquisition (1.5.0) or of a later one.
  const unreleased=fs.readFileSync(path.join(__dirname,'../CHANGELOG.md'),'utf8').split('\n## [1.4.4]')[0];
  assert.match(images,/HKLM\\SOFTWARE/);
  assert.match(images,/HKLM\\SYSTEM/);
  for(const text of [images,usage,unreleased]) {
    assert.match(text,/--include-users/);
    assert.match(text,/live-export/);
  }
});
