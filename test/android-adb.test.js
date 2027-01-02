'use strict';
const test=require('node:test'),assert=require('node:assert/strict'),net=require('node:net'),fs=require('node:fs'),path=require('node:path'),os=require('node:os');
const {createAdbTransport,collectAdbInventory,PROPERTY_KEYS,PACKAGES,APEX,validDeviceEvidence}=require('../lib/system-inventory/android/adb');
const {ORIGINS,FILES,parseOrigins,parseFiles,filesOf}=require('../lib/system-inventory/android/applications');
const {readSnapshot,writeSnapshot,assessInventories}=require('../lib/artifacts/scan');
const {assessAndroidUpdates}=require('../lib/providers/android');
const {run}=require('../lib/cli-collect');
const frame=(id,body)=>{const bytes=Buffer.from(body),head=Buffer.alloc(5);head[0]=id;head.writeUInt32LE(bytes.length,1);return Buffer.concat([head,bytes]);};
const body=value=>{const bytes=Buffer.from(value);return Buffer.concat([Buffer.from(bytes.length.toString(16).padStart(4,'0')),bytes]);};
// As adb 37 writes it: the serial is padded with spaces.
const deviceList='demo                   device product:test model:Mock transport_id:7\n';
const values={'ro.build.version.release':'14','ro.build.version.sdk':'34','ro.build.version.codename':'REL','ro.build.version.security_patch':'2025-05-05','ro.boot.slot_suffix':'_a'};
function output(command){
 if(command.startsWith('/system/bin/getprop '))return (values[command.slice(20)]||'')+'\n';
 if(command===PACKAGES)return 'package:/system/app/Example/base.apk=org.example.app versionCode:4294967297\npackage:/data/app/~~abc/pkg==/base.apk=org.example.user versionCode:3\n';
 if(command===APEX)return 'package:com.android.runtime versionCode:340000000\n';
 if(command===ORIGINS)return '  Package [org.example.app] (1a):\n    versionName=4.2\n    installerPackageName=com.android.vending\n    initiatingPackageName=com.android.vending\n    originatingPackageName=null\n    packageSource=0\n  Package [org.example.user] (2b):\n    versionName=1.0 beta\n    installerPackageName=com.android.vending\n    initiatingPackageName=com.android.shell\n    originatingPackageName=null\n    packageSource=1\nHidden system packages:\n  Package [org.example.app] (3c):\n    versionName=4.0\n    installerPackageName=null\n';
 if(command===FILES)return `${'a'.repeat(64)}  /system/app/Example/base.apk\n${'b'.repeat(64)}  /data/app/~~abc/pkg==/base.apk\n${'c'.repeat(64)}  /data/app/~~abc/pkg==/split_config.fr.apk\n`;
 assert.fail('Unexpected device command: '+command);
}
async function server(t,options={}){
 const requests=[],sockets=new Set();let commands=0,enumerations=0;
 const listener=net.createServer(socket=>{
  sockets.add(socket);socket.on('error',()=>{});socket.on('close',()=>sockets.delete(socket));let buffer=Buffer.alloc(0),queue=Promise.resolve();
  async function send(bytes){
   if(options.fragment===false){socket.write(bytes);return;}
   for(let p=0;p<bytes.length;p+=3){if(socket.destroyed)return;socket.write(bytes.subarray(p,p+3));await new Promise(r=>setImmediate(r));}
  }
  socket.on('data',bytes=>{
   buffer=Buffer.concat([buffer,bytes]);
   while(buffer.length>=4){
    const size=parseInt(buffer.subarray(0,4).toString(),16);if(buffer.length<4+size)break;
    const request=buffer.subarray(4,4+size).toString();buffer=buffer.subarray(4+size);requests.push(request);
    queue=queue.then(async()=>{
     if(request==='host:devices-l'){
      enumerations++;
      if(options.deviceBytes){await send(options.deviceBytes);socket.end();return;}
      await send(Buffer.concat([Buffer.from('OKAY'),body(typeof options.devices==='function'?options.devices(enumerations):options.devices??deviceList)]));socket.end();return;
     }
     if(request.startsWith('host:transport-id:')){
      if(options.transportFail){await send(Buffer.concat([Buffer.from('FAIL'),body(options.transportFail)]));socket.end();return;}
      assert.equal(request,'host:transport-id:7');await send(Buffer.from('OKAY'));return;
     }
     assert.ok(request.startsWith('shell,v2,raw:'));
     const command=request.slice('shell,v2,raw:'.length);commands++;
     assert.ok([PACKAGES,APEX,ORIGINS,FILES].includes(command)||PROPERTY_KEYS.some(key=>command==='/system/bin/getprop '+key));
     const result=options.command?.(command,commands)||{stdout:output(command)};
     if(result.disconnect){socket.end(Buffer.from('OKAY\x01\x10\x00'));return;}
     if(result.hang)return;
     if(result.raw){await send(result.raw);socket.end();return;}
     await send(Buffer.concat([Buffer.from('OKAY'),frame(1,result.stdout??''),frame(2,result.stderr??''),frame(3,Buffer.from([result.exit??0]))]));socket.end();
    }).catch(error=>{socket.destroy();options.errors?.push(error);});
   }
  });
 });
 await new Promise(resolve=>listener.listen(0,'127.0.0.1',resolve));
 t.after(async()=>{for(const socket of sockets)socket.destroy();await new Promise(resolve=>listener.close(resolve));});
 return {requests,transport:createAdbTransport({port:listener.address().port,timeoutMs:options.timeoutMs||3000,signal:options.signal})};
}
function directory(t){const dir=fs.mkdtempSync(path.join(os.tmpdir(),'android-adb-'));t.after(()=>{require('../lib/cache/db').closeCacheDbs();require('../lib/providers').configureResourceRoute({proxyUrl:null,hosted:false,fetcher:null,store:null,health:null});fs.rmSync(dir,{recursive:true,force:true});});return dir;}
test('fragmented smart sockets collect typed device evidence and replay identical patch results',async t=>{
 const f=await server(t),target=await collectAdbInventory({transport:f.transport,adb:true}),dir=directory(t);
 assert.equal(target.deps.length,3);assert.equal(target.metadata.acquisition.kind,'adb-server');assert.equal(target.distribution.versionId,'14');
 const a=target.distribution.android;assert.equal(a.securityPatch,'2025-05-05');assert.equal(a.slot,'_a');assert.equal(a.origin,'adb-shell-v2');assert.equal(a.files.length,0);assert.ok(a.evidence.every(e=>!e.path));assert.ok(validDeviceEvidence(a));
 assert.equal(a.activeModules.length,1);assert.equal(a.activeModules[0].activeState,'reported-active');assert.equal(a.factoryModules,undefined);
 const app=target.deps.find(d=>d.name==='org.example.app');assert.equal(app.version,'4294967297');assert.equal(app.installEvidence.versionName,'4.2');assert.equal(app.installEvidence.user,0);
 assert.equal(f.requests.filter(r=>r.startsWith('shell,')).length,2*(PROPERTY_KEYS.length+2)+2);
 assert.equal(app.installEvidence.origin.updatedSystem,true);assert.deepEqual(app.installEvidence.files,[{name:'base.apk',sha256:'a'.repeat(64)}]);
 const user=target.deps.find(d=>d.name==='org.example.user').installEvidence;
 assert.deepEqual(user.origin,{installer:'com.android.vending',initiator:'com.android.shell',originator:null,packageSource:1,updatedSystem:false});
 assert.deepEqual(user.files.map(x=>x.name),['base.apk','split_config.fr.apk']);
 const file=path.join(dir,'inventory.json');await writeSnapshot(file,[target],{validate:true});const replay=readSnapshot(file)[0];assert.deepEqual(replay.deps,target.deps);
 const cacheDir=path.join(dir,'cache'),fetcher=async()=>new Response(fs.readFileSync(path.join(__dirname,'fixtures/android/sdk34-june2025.json')));
 const before=await assessAndroidUpdates(target.distribution,{cacheDir,fetcher}),after=await assessAndroidUpdates(replay.distribution,{cacheDir,offline:true});
 assert.equal(before.missingUpdates.reduce((n,g)=>n+g.cves.length,0),14);assert.deepEqual(after.missingUpdates,before.missingUpdates);
 const result=await assessInventories([replay],{cacheDir,offline:true,eol:false,enrich:[],osv:false,distroAdvisories:false,publisherAdvisories:false,disableCveProject:true,disableGcve:true});
 assert.equal(result.artifacts[0].componentCount,3);assert.equal(result.cveMatches.length,14);
 assert.deepEqual(result.cveMatches.map(m=>m.cve.id).sort(),before.missingUpdates.flatMap(g=>g.cves).sort());
 assert.equal(new Set(result.cveMatches.map(m=>m.dep.coordKey)).size,1);
 for(const m of result.cveMatches){assert.equal(m.dep.manager,'android-os');assert.equal(m.dep.imageRole,'direct');assert.equal(m.dep.systemSection,'host');}
 for(const mutate of [a=>a.origin='raw-getprop',a=>a.deviceEvidence=null,a=>a.evidence[0]=null,a=>a.evidence[0].sha256='0'.repeat(64),a=>a.deviceEvidence.observations[0].exit=1,a=>a.deviceEvidence.consistency='unknown']){
  const d=structuredClone(target.distribution);mutate(d.android);assert.equal((await assessAndroidUpdates(d,{cacheDir,offline:true})).status,'indeterminate');
 }
});
test('CLI --adb with optional serial writes the same portable schema and rejects mixed modes',async t=>{
 const f=await server(t),dir=directory(t),file=path.join(dir,'device.json');
 await run(['--adb','demo','--output',file],{adbTransport:f.transport});assert.equal(readSnapshot(file)[0].metadata.acquisition.serial,'demo');
 for(const args of [['/'],['--images'],['--include-users'],['--docker'],['--root','/'],['--docker-socket','/anything']])
  await assert.rejects(run(['--adb','demo',...args,'--output',file],{adbTransport:{devices:()=>assert.fail('mixed mode connects')}}),/cannot be combined/);
});
test('absent, unauthorised, offline and ambiguous devices never execute commands',async t=>{
 for(const [list,adb,message] of [['',true,/No ADB device/],['demo\tunauthorized transport_id:7\n',true,/unauthorised/],['demo\toffline transport_id:7\n',true,/not online/],[deviceList+'other\tdevice transport_id:8\n',true,/Several/],[deviceList,'missing',/absent/],['demo\tdevice\n',true,/transport ID/]]){
  const f=await server(t,{devices:list});await assert.rejects(collectAdbInventory({transport:f.transport,adb}),message);assert.deepEqual(f.requests,['host:devices-l']);
 }
 const f=await server(t,{devices:deviceList+'other\tdevice transport_id:8\n'});
 assert.equal((await collectAdbInventory({transport:f.transport,adb:'demo'})).deps.length,3);
});
test('server absence gives one actionable message and non-loopback hosts are refused',async()=>{
 const reservation=net.createServer();await new Promise(r=>reservation.listen(0,'127.0.0.1',r));const port=reservation.address().port;await new Promise(r=>reservation.close(r));
 await assert.rejects(collectAdbInventory({transport:createAdbTransport({port}),adb:true}),/adb start-server.*authorise/);
 for(const host of ['localhost','example.com','0.0.0.0','192.0.2.1'])assert.throws(()=>createAdbTransport({host}),/loopback/);
});
test('legitimate unavailable device states refuse collection without executing commands',async t=>{
 for(const state of ['rescue','authorizing','connecting','unusable','no permissions (user is not in the plugdev group)']){
  const f=await server(t,{devices:'demo\t'+state+' transport_id:7\n'});
  await assert.rejects(collectAdbInventory({transport:f.transport,adb:true}),{message:'ADB device is not online (state: '+(state.startsWith('no permissions')?'no':state)+').'});
  assert.deepEqual(f.requests,['host:devices-l']);
 }
});
test('two empty successful APEX listings leave the active module scope unknown',async t=>{
 const f=await server(t,{command:c=>c===APEX?{stdout:''}:null});
 const target=await collectAdbInventory({transport:f.transport,adb:true});
 const coverage=target.coverage.find(c=>c.collector==='android-adb-apex');
 assert.equal(coverage.execution,'partial');assert.equal(coverage.result,'indeterminate');
 assert.equal(target.distribution.android.activeModules,undefined);assert.equal(target.deps.length,3);
 assert.equal(f.requests.filter(r=>r==='shell,v2,raw:'+APEX).length,2);
});
test('nonzero command exits and malformed output retain unknown scopes, not empty successful inventories',async t=>{
 for(const command of [PACKAGES,APEX,'/system/bin/getprop ro.build.version.security_patch']){
  const f=await server(t,{command:c=>c===command?{stdout:'permission denied\n',exit:1}:null});
  const target=await collectAdbInventory({transport:f.transport,adb:true});
  assert.ok(target.warnings.length);assert.ok(target.coverage.some(c=>c.execution==='partial'));
  if(command===PACKAGES)assert.equal(target.deps.length,1);
  if(command===APEX)assert.equal(target.distribution.android.activeModules,undefined);
  if(command.includes('getprop'))assert.equal(target.distribution.android.securityPatch,null);
 }
 for(const stdout of ['', 'package:/data/app/x.apk=evil;reboot versionCode:1\n','package:/data/../x.apk=org.app versionCode:1\n','package:/data/x.apk=org.app versionCode:9999999999999999999\n','Error: Unknown option --show-versioncode\n']){
  const f=await server(t,{command:c=>c===PACKAGES?{stdout}:null}),target=await collectAdbInventory({transport:f.transport,adb:true});
  assert.equal(target.deps.length,1);assert.equal(target.coverage.find(c=>c.collector==='android-adb-packages').execution,'partial');
 }
});
test('disconnect, FAIL, changing identity, changing packages and changed transport abort without export',async t=>{
 const cases=[{command:(c,n)=>n===4?{disconnect:true}:null},
  {transportFail:'device unauthorized'},
  {command:(c,n)=>n>PROPERTY_KEYS.length+2&&c.endsWith('ro.build.version.sdk')?{stdout:'35\n'}:null},
  {command:(c,n)=>n>PROPERTY_KEYS.length+2&&c===PACKAGES?{stdout:output(c).replace('versionCode:3','versionCode:4')}:null},
  {devices:n=>n===1?deviceList:deviceList.replace('transport_id:7','transport_id:8')}];
 for(const options of cases){
  const f=await server(t,options),file=path.join(directory(t),'inventory.json');
  await assert.rejects(run(['--adb','--output',file],{adbTransport:f.transport}),/disconnected|refused|changed/);assert.equal(fs.existsSync(file),false);
 }
});
test('protocol lengths, channels, deadlines, hostile properties and excessive output are bounded',async t=>{
 const huge=Buffer.alloc(5);huge[0]=1;huge.writeUInt32LE(0xffffffff,1);
 for(const options of [
  {deviceBytes:Buffer.from('OKAYzzzz')},
  {command:()=>({raw:Buffer.concat([Buffer.from('OKAY'),huge])})},
  {command:()=>({raw:Buffer.concat([Buffer.from('OKAY'),frame(9,'x')])})},
  {command:()=>({raw:Buffer.concat([Buffer.from('OKAY'),frame(3,'xx')])})},
  {command:()=>({stdout:'14\x1b[2J\n'})},
  {command:()=>({stdout:'x'.repeat(4*1024*1024+1)}),fragment:false},
  {command:()=>({hang:true}),timeoutMs:30}
 ]){
  const f=await server(t,options);await assert.rejects(collectAdbInventory({transport:f.transport,adb:true}),/Invalid|limit|deadline/);
 }
 const controller=new AbortController(),f=await server(t,{signal:controller.signal,command:()=>({hang:true})});
 const pending=collectAdbInventory({transport:f.transport,adb:true});setTimeout(()=>controller.abort(),30);await assert.rejects(pending,/aborted/);
});
test('empty serial, hostile device metadata and stderr-only failures never become successful scope',async t=>{
 await assert.rejects(run(['--adb=','--output',path.join(directory(t),'inventory.json')]),/empty ADB serial/);
 for(const list of ['demo\tdevice transport_id:7 transport_id:8\n','demo\tdevice transport_id:7\ndemo\tdevice transport_id:8\n','demo\t\x1b[2J transport_id:7\n']){
  const f=await server(t,{devices:list});await assert.rejects(collectAdbInventory({transport:f.transport,adb:true}),/Invalid|Duplicate|Ambiguous/);
 }
 const f=await server(t,{command:c=>c===PACKAGES?{stdout:output(c),stderr:'Permission denied\n'}:null});
 const target=await collectAdbInventory({transport:f.transport,adb:true});assert.equal(target.deps.length,1);
 assert.equal(target.coverage.find(c=>c.collector==='android-adb-packages').execution,'partial');
});
test('applications whose origin or files the device does not give stay listed, and the gap is said',async t=>{
 for(const [command,result,collector] of [[ORIGINS,{stdout:'',exit:1},'android-adb-origins'],[ORIGINS,{stdout:'  Package [evil;reboot] (1):\n'},'android-adb-origins'],[FILES,{stdout:''},'android-adb-files'],[FILES,{stdout:`${'a'.repeat(64)}  /system/app/Example/base.apk\n`},'android-adb-files']]){
  const f=await server(t,{command:c=>c===command?result:null}),target=await collectAdbInventory({transport:f.transport,adb:true});
  assert.equal(target.deps.length,3);assert.equal(target.coverage.find(c=>c.collector===collector).execution,'partial');
 }
});
test('application states and hashes are parsed strictly; an older release without the initiator states less, not wrong',()=>{
 assert.deepEqual(parseOrigins('  Package [a.b] (1):\n    versionName=1\n    installerPackageName=null\n').get('a.b'),{versionName:'1',installer:null});
 for(const bad of ['','  Package [a.b] (1):\n  Package [a.b] (2):\n','  Package [a.b] (1):\n    installerPackageName=x y\n','Unexpected\n'])assert.throws(()=>parseOrigins(bad));
 for(const bad of ['','zz  /a.apk\n',`${'a'.repeat(64)}  /data/../x.apk\n`])assert.throws(()=>parseFiles(bad));
 // Applications of one shared folder (overlays) do not take each other's files.
 const files=parseFiles(`${'a'.repeat(64)}  /product/overlay/A.apk\n${'b'.repeat(64)}  /product/overlay/B.apk\n`);
 assert.deepEqual(filesOf('/product/overlay/A.apk',files).map(f=>f.name),['A.apk']);assert.equal(filesOf('/product/overlay/C.apk',files),null);
});
