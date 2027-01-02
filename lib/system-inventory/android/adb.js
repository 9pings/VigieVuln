'use strict';
const net=require('node:net'),{createHash}=require('node:crypto');
const {identityFromEvidence}=require('./identity');
const {makeDepRecord}=require('../../inventory/dep-record');
const {ORIGINS,FILES,parseOrigins,parseFiles,filesOf}=require('./applications');

const PROPERTY_KEYS=Object.freeze([
 'ro.build.version.release','ro.build.version.sdk','ro.build.version.codename','ro.build.version.security_patch','ro.build.fingerprint',
 'ro.system.build.version.release','ro.system.build.version.sdk','ro.system.build.version.codename','ro.system.build.version.security_patch','ro.system.build.fingerprint',
 'ro.vendor.build.security_patch','ro.vendor.build.version.security_patch','ro.vendor.build.fingerprint','ro.boot.slot_suffix'
]);
const PACKAGES='/system/bin/cmd package list packages --show-versioncode -f --user 0';
const APEX='/system/bin/cmd package list packages --apex-only --show-versioncode';
const COMMANDS=new Set([...PROPERTY_KEYS.map(key=>'/system/bin/getprop '+key),PACKAGES,APEX,ORIGINS,FILES]);
// Hashing every application reads gigabytes on the device.
const FILES_TIMEOUT=15*60*1000;
const sha=bytes=>createHash('sha256').update(bytes).digest('hex');
const decode=bytes=>new TextDecoder('utf-8',{fatal:true}).decode(bytes);
const MAX_OUTPUT=4*1024*1024,MAX_TOTAL=16*1024*1024;
const setupMessage='No existing local ADB server answers. Start it with adb start-server and authorise the computer on the device.';

// Smart sockets connect to an existing loopback server. There is no binary, USB or server lifecycle path.
function createAdbTransport({host='127.0.0.1',port=5037,timeoutMs=15000,signal}={}){
 if(!['127.0.0.1','::1'].includes(host)||!Number.isInteger(port)||port<1||port>65535)throw Error('ADB requires a loopback TCP endpoint');
 if(!Number.isInteger(timeoutMs)||timeoutMs<1||timeoutMs>60000)throw Error('Invalid ADB timeout');
 let total=0;
 async function session(callback,limit=timeoutMs){
  signal?.throwIfAborted();
  const socket=net.createConnection({host,port});let buffer=Buffer.alloc(0),error=null,ended=false,wake,received=0;
  const fail=reason=>{error=reason;socket.destroy();wake?.();};
  const timer=setTimeout(()=>fail(Error('ADB response deadline exceeded')),limit);
  const abort=()=>fail(Error('ADB collection aborted'));signal?.addEventListener('abort',abort,{once:true});
  socket.on('data',bytes=>{
   received+=bytes.length;total+=bytes.length;
   if(received>MAX_OUTPUT||total>MAX_TOTAL){fail(Error('ADB output byte limit exceeded'));return;}
   buffer=Buffer.concat([buffer,bytes]);wake?.();
  });
  socket.on('error',cause=>fail(Error(['ECONNREFUSED','ENETUNREACH','EHOSTUNREACH'].includes(cause.code)?setupMessage:'ADB connection failed or device disconnected')));
  socket.on('close',()=>{ended=true;wake?.();});
  async function read(length){
   if(!Number.isInteger(length)||length<0||length>MAX_OUTPUT)throw Error('ADB frame byte limit exceeded');
   for(;;){
    if(error)throw error;
    if(buffer.length>=length){const value=buffer.subarray(0,length);buffer=buffer.subarray(length);return value;}
    if(ended)throw Error('ADB device disconnected or response truncated');
    await new Promise(resolve=>wake=resolve);
   }
  }
  async function body(){const hex=decode(await read(4));if(!/^[a-f0-9]{4}$/i.test(hex))throw Error('Invalid ADB length');return read(parseInt(hex,16));}
  async function request(service){
   const bytes=Buffer.from(service);if(bytes.length>65535)throw Error('ADB request too long');
   socket.write(Buffer.concat([Buffer.from(bytes.length.toString(16).padStart(4,'0')),bytes]));
   const status=decode(await read(4));
   if(status==='FAIL'){
    // Do not display server-controlled terminal escapes or unbounded diagnostic text.
    const reason=decode(await body()).replace(/[\x00-\x1f\x7f-\x9f]/g,' ').slice(0,256);
    throw Error('ADB server refused the read-only request: '+reason);
   }
   if(status!=='OKAY')throw Error('Invalid ADB status');
  }
  try{return await callback({read,body,request});}
  finally{clearTimeout(timer);signal?.removeEventListener('abort',abort);socket.destroy();}
 }
 return {
  endpoint:{host,port},
  devices:()=>session(async io=>{await io.request('host:devices-l');return decode(await io.body());}),
  shell:(transportId,command)=>session(async io=>{
   if(!/^[1-9]\d{0,15}$/.test(transportId)||!COMMANDS.has(command))throw Error('ADB request is outside the inventory allowlist');
   // A transport ID pins the same connection instance across commands; never reconnect by serial alone.
   await io.request('host:transport-id:'+transportId);
   await io.request('shell,v2,raw:'+command);
   const stdout=[],stderr=[];let frames=0;
   for(;;){
    if(++frames>100000)throw Error('ADB shell frame limit exceeded');
    const header=await io.read(5),id=header[0],length=header.readUInt32LE(1);
    if(![1,2,3].includes(id)||id===3&&length!==1)throw Error('Invalid ADB shell channel or exit frame');
    const bytes=await io.read(length);
    if(id===1)stdout.push(bytes);else if(id===2)stderr.push(bytes);
    else return {stdout:decode(Buffer.concat(stdout)),stderr:decode(Buffer.concat(stderr)),exit:bytes[0]};
   }
  },command===FILES?Math.max(timeoutMs,FILES_TIMEOUT):timeoutMs)
 };
}
function devices(text){
 if(typeof text!=='string'||Buffer.byteLength(text)>65535||/[\x00-\x08\x0b-\x1f\x7f-\x9f]/.test(text))throw Error('Invalid ADB device list');
 const result=[],serials=new Set(),ids=new Set();
 for(const line of text.split('\n').filter(Boolean)){
  // "devices-l" aligns the serial with spaces; the short listing uses a tab.
  const match=line.match(/^([^\s]{1,256})(?:\t| +)(\S+)(?: (.*))?$/);
  if(!match||!['device','offline','unauthorized','recovery','sideload','bootloader','rescue','authorizing','connecting','unusable','no'].includes(match[2]))throw Error('Invalid or unsupported ADB device state');
  if((match[3]?.match(/(?:^| )transport_id:/g)||[]).length>1)throw Error('Ambiguous ADB transport ID');
  const transportId=match[3]?.match(/(?:^| )transport_id:([1-9]\d{0,15})(?: |$)/)?.[1];
  if(serials.has(match[1])||transportId&&ids.has(transportId))throw Error('Duplicate ADB device identity');
  serials.add(match[1]);if(transportId)ids.add(transportId);
  result.push({serial:match[1],state:match[2],transportId});
 }
 return result;
}
function parsePackages(text,apex=false){
 if(/[\x00-\x08\x0b-\x1f\x7f-\x9f]/.test(text))throw Error('Invalid package output control character');
 const records=[],seen=new Set();
 for(const line of text.split('\n').filter(Boolean)){
  const match=line.match(apex?/^package:([a-zA-Z0-9_]+(?:\.[a-zA-Z0-9_]+)*) versionCode:(\d{1,19})$/:/^package:(\/[^\s]{1,4096})=([a-zA-Z0-9_]+(?:\.[a-zA-Z0-9_]+)*) versionCode:(\d{1,19})$/);
  if(!match)throw Error('Unrecognized Android package listing');
  const name=match[apex?1:2],versionCode=match[apex?2:3],file=apex?null:match[1];
  if(name.length>255||BigInt(versionCode)>0x7fffffffffffffffn||file&&(file.split('/').includes('..')||file.includes('\\'))||seen.has(name))throw Error('Invalid or duplicate Android package identity');
  seen.add(name);records.push({packageName:name,versionCode,path:file});
  if(records.length>10000)throw Error('Android package record limit exceeded');
 }
 if(!records.length)throw Error('Empty package listing does not establish installed software');
 return records.sort((a,b)=>a.packageName.localeCompare(b.packageName));
}

async function collectAdbInventory(options={}){
 const transport=options.transport||createAdbTransport(options),serial=typeof options.adb==='string'?options.adb:undefined;
 if(serial&&(!/^[^\s\x00-\x1f\x7f-\x9f]{1,256}$/.test(serial)))throw Error('Invalid ADB serial');
 const available=devices(await transport.devices());
 if(!available.length)throw Error('No ADB device is connected. Connect a device and authorise the computer on it.');
 if(!serial&&available.length!==1)throw Error('Several ADB devices are present; select one with --adb <serial>.');
 const selected=serial?available.find(d=>d.serial===serial):available[0];
 if(!selected)throw Error('The requested ADB device is absent.');
 if(selected.state!=='device')throw Error(selected.state==='unauthorized'?'ADB device is unauthorised; authorise the computer on the device.':'ADB device is not online (state: '+selected.state+').');
 if(!selected.transportId)throw Error('ADB server did not provide a transport ID; a stable device selection cannot be established.');
 const observations=[],coverage=[],warnings=[];let total=0;
 async function run(command){
  const at=new Date().toISOString(),result=await transport.shell(selected.transportId,command);
  if(typeof result?.stdout!=='string'||typeof result.stderr!=='string'||!Number.isInteger(result.exit)||result.exit<0||result.exit>255)throw Error('Invalid ADB command response');
  const bytes=Buffer.byteLength(result.stdout)+Buffer.byteLength(result.stderr);total+=bytes;
  if(bytes>MAX_OUTPUT||total>MAX_TOTAL)throw Error('ADB output byte limit exceeded');
  const observation={command,at,exit:result.exit,stdoutBytes:Buffer.byteLength(result.stdout),stderrBytes:Buffer.byteLength(result.stderr),stdoutSha256:sha(result.stdout),stderrSha256:sha(result.stderr),transportId:selected.transportId};
  observations.push(observation);
  if(result.exit!==0||result.stderr.trim()){
   observation.status='failed';return {observation,value:null};
  }
  observation.status='read';return {observation,value:result.stdout};
 }
 function limit(collector,reason){coverage.push({collector,status:'incomplete',kind:'limit',reason});warnings.push({type:'dependency-coverage',capability:'inventory',kind:'limit',reason:collector,message:reason});}
 function gap(collector,reason){coverage.push({collector,status:'incomplete',reason});warnings.push(reason);}
 async function sample(){
  const properties=[],values={};
  for(const key of PROPERTY_KEYS){
   const read=await run('/system/bin/getprop '+key);let value=read.value;
   if(value!==null){
    value=value.replace(/\r?\n$/,'');
    if(value.length>4096||/[\x00-\x1f\x7f-\x9f]/.test(value))throw Error('Invalid ADB property value');
   }
   values[key]=value;
   if(value&&key!=='ro.boot.slot_suffix')properties.push({partition:key.startsWith('ro.vendor.')?'vendor':'system',key,value,
    origin:'adb-shell-v2',command:read.observation.command,observation:observations.length-1,sha256:read.observation.stdoutSha256});
  }
  const packages=await run(PACKAGES),apex=await run(APEX);
  return {properties,values,packages,apex};
 }
 const first=await sample();
 // Between the two samples: an application changed meanwhile is seen by their comparison.
 async function applications(command,parse){
  const {value}=await run(command);if(value===null)return null;
  try{return parse(value);}catch{return null;}
 }
 const origins=await applications(ORIGINS,parseOrigins),files=await applications(FILES,parseFiles);
 const last=await sample();
 const finalDevice=devices(await transport.devices()).find(d=>d.serial===selected.serial);
 if(!finalDevice||finalDevice.state!=='device'||finalDevice.transportId!==selected.transportId)throw Error('ADB device disconnected or transport changed during collection');
 // This is a bounded consistency check, not an atomic snapshot of the device.
 if(JSON.stringify(first.values)!==JSON.stringify(last.values)||first.packages.value!==last.packages.value||first.apex.value!==last.apex.value)throw Error('Android properties or installed software changed during collection; retry a stable device.');
 const issues=[];
 if(Object.values(first.values).some(value=>value===null))issues.push('One or more allowlisted property commands failed');
 const system=identityFromEvidence(first.properties,[],issues,{...options,origin:'adb-shell-v2',inputScope:'device-user-0',activeState:'runtime-declared',slot:first.values['ro.boot.slot_suffix']});
 system.distribution.android.deviceEvidence={schema:'android-adb-evidence/1',transportId:selected.transportId,user:0,consistency:'two-matching-observations',observations};
 for(const [kind,result] of [['packages',first.packages],['apex',first.apex]]){
  if(result.value===null){gap('android-adb-'+kind,'Android '+kind+' command failed; this scope is unknown.');continue;}
  let records;
  try{records=parsePackages(result.value,kind==='apex');}
  catch{gap('android-adb-'+kind,'Android '+kind+' output is unrecognized; this scope is unknown.');continue;}
  coverage.push({collector:'android-adb-'+kind,status:'complete',count:records.length});
  if(kind==='apex'){
   system.distribution.android.activeModules=records.map(record=>({...record,activeState:'reported-active',source:'adb-package-manager',command:APEX}));continue;
  }
  let withoutFile=0;
  for(const record of records){
   const stated=origins?.get(record.packageName)||null,listed=files&&filesOf(record.path,files),own=listed?.filter(f=>f.sha256),partial=!!own&&own.length<listed.length;if(files&&(!own?.length||partial))withoutFile++;
   const dep=makeDepRecord({ecosystem:'system',namespace:'android',name:record.packageName,version:record.versionCode,provenance:'installed',scope:'runtime'});
   system.software.push({...dep,manager:'android-apk',coordKey:JSON.stringify(['android-apk',record.packageName,record.versionCode]),
    installEvidence:{...record,source:'adb-package-manager',command:PACKAGES,user:0,versionName:stated?.versionName??null,longVersionCode:record.versionCode,versionKind:'version-code',activeState:'reported-installed',signature:'not-verified',
     ...(stated?{origin:{installer:stated.installer??null,initiator:stated.initiator??null,originator:stated.originator??null,packageSource:stated.packageSource??null,updatedSystem:!!stated.updatedSystem}}:{}),
     ...(own?.length?{files:own}:{}),...(partial?{filesIncomplete:true}:{})}});
  }
  if(origins)coverage.push({collector:'android-adb-origins',status:'complete',count:records.length});
  else limit('android-adb-origins','The device did not state where its applications were installed from.');
  if(files&&!withoutFile)coverage.push({collector:'android-adb-files',status:'complete',count:records.length});
  else gap('android-adb-files',files?`The files of ${withoutFile} application(s) could not be read on the device.`:'The device did not compute the SHA-256 of its applications.');
 }
 // What this collection does not ask for is a limit of it; only a command that failed is a check not done.
 limit('android-adb-scope','Only user 0 package metadata is collected; other users/profiles, signing certificates, app libraries and kernel state are not collected. ADB declarations are not attestation.');
 system.coverage.push(...coverage);system.warnings.push(...warnings);
 const id='android-device:sha256:'+sha(JSON.stringify({distribution:system.distribution,software:system.software}));
 const deps=system.software.map(dep=>({...dep,artifactTargetId:id,coordKey:'artifact:'+id+':'+dep.coordKey,artifactPath:dep.installEvidence?.path||null,imageRole:'direct',imageSource:{category:'system',manager:dep.manager}}));
 // Device commands are typed observations, never synthetic filesystem property paths.
 const os=deps.find(dep=>dep.manager==='android-os');os.installEvidence={source:'adb-properties',evidenceClass:'declared',activeState:'runtime-declared'};
 return {id,kind:'rootfs',evidence:'device-inventory',inventoryAt:new Date().toISOString(),
  metadata:{format:'android-adb',componentScope:require('../../artifacts/component-scope').IMAGE_COMPONENT_SCOPE,
   acquisition:{kind:'adb-server',endpoint:transport.endpoint||{host:'127.0.0.1',port:5037},serial:selected.serial,transportId:selected.transportId,user:0}},
  distribution:system.distribution,packages:[],deps,componentCount:deps.length,
  coverage:require('../../artifacts/scan').coverageRecords(system.coverage,id,'inventory'),
  warnings:system.warnings.map(message=>typeof message==='string' ? {type:'dependency-coverage',capability:'inventory',message} : message)};
}
// Validate typed device provenance again when a portable inventory is assessed.
function validDeviceEvidence(android){
 const device=android.deviceEvidence;
 if(device?.schema!=='android-adb-evidence/1'||device.consistency!=='two-matching-observations'||device.user!==0||!Array.isArray(device.observations)||!Array.isArray(android.evidence))return false;
 return android.evidence.every(e=>{
  if(!e||!Number.isInteger(e.observation)||e.observation<0||typeof e.value!=='string')return false;
  const observation=device.observations[e.observation];
  return e.origin==='adb-shell-v2'&&PROPERTY_KEYS.includes(e.key)&&e.command==='/system/bin/getprop '+e.key&&
   observation?.command===e.command&&observation.status==='read'&&observation.exit===0&&observation.stderrBytes===0&&
   observation.transportId===device.transportId&&/^[a-f0-9]{64}$/.test(e.sha256||'')&&observation.stdoutSha256===e.sha256&&
   [e.value,e.value+'\n',e.value+'\r\n'].some(value=>sha(value)===e.sha256);
 });
}
module.exports={validDeviceEvidence,createAdbTransport,collectAdbInventory,PROPERTY_KEYS,PACKAGES,APEX,parsePackages};
