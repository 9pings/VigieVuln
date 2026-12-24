'use strict';
const fs = require('node:fs');
const path = require('node:path');
const {openSqlite} = require('../cache/sqlite-driver');

function safeFile(root, name) {
 const base = fs.realpathSync(root), candidate = path.join(base, name.replace(/^\/+/, ''));
 try { const real = fs.realpathSync(candidate); return real === base || real.startsWith(base.endsWith(path.sep) ? base : base + path.sep) ? real : null; }
 catch { return null; }
}
function metadataLimit(opts={}) { const limit=opts.maxSystemMetadataBytes ?? 64*1024*1024; if(!Number.isSafeInteger(limit)||limit<1)throw Error('invalid system metadata size limit');return limit; }
// How the package collectors read a system: paths are absolute within the system read.
// readFile(path, limit) → text or null when absent (throws when not a regular file within limit);
// stat(path) → {isFile, isDirectory, size, mtimeMs} or null; list(dir) → [{name, isFile, isSymbolicLink}] or null;
// localPath(path) → a local file holding that path's bytes, or null (RPM databases are opened as files).
// The default reads the local filesystem under root; another reader (a remote system) implements the same four.
function localReader(root) {
 return {
  readFile(name, limit) { const file=safeFile(root,name);if(!file)return null;const st=fs.statSync(file);if(!st.isFile()||st.size>limit)throw Error(`system metadata is not a bounded regular file: ${name}`);return fs.readFileSync(file,'utf8'); },
  stat(name) { const file=safeFile(root,name);if(!file)return null;const st=fs.statSync(file);return {isFile:st.isFile(),isDirectory:st.isDirectory(),size:st.size,mtimeMs:st.mtimeMs}; },
  list(name) { const dir=safeFile(root,name);if(!dir || !fs.statSync(dir).isDirectory())return null;return fs.readdirSync(dir,{withFileTypes:true}).map(e=>({name:e.name,isFile:e.isFile(),isSymbolicLink:e.isSymbolicLink()})); },
  localPath(name) { return safeFile(root,name); },
 };
}
const reader=(root,opts={})=>opts.reader || localReader(root);
function read(root, name, opts={}) { return reader(root,opts).readFile(name,metadataLimit(opts)); }
function osRelease(text) {
 const out = {};
 for (const line of (text || '').split(/\r?\n/)) {
  const m = line.match(/^([A-Z][A-Z0-9_]*)=(.*)$/); if (!m) continue;
  let v=m[2].trim();
  if (v.startsWith('"') && v.endsWith('"')) v=v.slice(1,-1).replace(/\\([\\"$`])/g,'$1');
  else if (v.startsWith("'") && v.endsWith("'")) v=v.slice(1,-1);
  out[m[1]]=v;
 }
 // Distroless images declare ID=debian and VERSION_ID without VERSION_CODENAME. A Debian release number names exactly
 // one codename (only stable releases carry a VERSION_ID), which the Debian security tracker and Freexian need.
 const codename=out.VERSION_CODENAME || (out.ID==='debian' && Object.hasOwn(DEBIAN_CODENAMES,out.VERSION_ID||'') ? DEBIAN_CODENAMES[out.VERSION_ID] : null);
 return {id:out.ID || null, versionId:out.VERSION_ID || null, codename, idLike:out.ID_LIKE || null, name:out.PRETTY_NAME || out.NAME || null};
}
const DEBIAN_CODENAMES={'7':'wheezy','8':'jessie','9':'stretch','10':'buster','11':'bullseye','12':'bookworm','13':'trixie','14':'forky','15':'duke'};
function fields(text) {
 const out={}; let key;
 for(const line of text.split(/\r?\n/)) {
  if (/^[ \t]/.test(line) && key) {out[key]+='\n'+line.slice(1); continue;}
  const m=line.match(/^([^:]+):\s*(.*)$/); if(m) {key=m[1];out[key]=m[2];}
 }
 return out;
}
function base(name,version,architecture,manager,manifestPath,extra={}) {return {name,version,architecture:architecture || null,manager,manifestPath,ecosystem:'system',provenance:'installed',...extra};}
const dpkg={id:'dpkg', async collect(root,opts={}) {
 const p='/var/lib/dpkg/status', text=read(root,p,opts), sources=text===null?[]:[[p,text,false]], packages=[], warnings=[];
 // Distroless images keep one control file per package in status.d/, usually without Status.
 const entries=reader(root,opts).list('/var/lib/dpkg/status.d'), hasDir=!!entries;
 if(hasDir)for(const entry of entries.sort((a,b)=>a.name<b.name?-1:a.name>b.name?1:0)) {
  if(entry.name.startsWith('.') || entry.name.endsWith('.md5sums') || !(entry.isFile || entry.isSymbolicLink))continue;
  const name=`/var/lib/dpkg/status.d/${entry.name}`;
  try{const body=read(root,name,opts);if(body!==null)sources.push([name,body,true]);}catch(e){warnings.push('dpkg status.d: '+e.message);}
 }
 if(text===null && !hasDir)return null;
 const seen=new Set();
 for(const [p,text,statusOptional] of sources)for(const stanza of text.split(/\r?\n\r?\n/)) {
  if(!stanza.trim())continue;const f=fields(stanza);
  if(statusOptional && f.Status===undefined)f.Status='install ok installed';
  if(!f.Package || !/^(unknown|install|hold|deinstall|purge) (ok|reinstreq) (not-installed|config-files|half-installed|unpacked|half-configured|triggers-awaited|triggers-pending|installed)$/.test(f.Status || '') || (!f.Version && /\binstalled$/.test(f.Status))){warnings.push('Malformed dpkg status record');continue;}
  if(!/^\S+\s+\S+\s+installed$/.test(f.Status))continue;
  const key=f.Package+':'+(f.Architecture||'');if(seen.has(key))continue;seen.add(key);
  const s=(f.Source || '').match(/^([^\s(]+)(?:\s*\(([^)]+)\))?$/);
  if(f.Source && !s)warnings.push('Malformed dpkg source identity');
  const binaryRebuild=/\+b\d+$/.test(f.Version);
  const infoName=/^[a-z0-9][a-z0-9+.-]*$/.test(f.Package) ? f.Package : null;
  let list=null;try{if(infoName)list=read(root,`/var/lib/dpkg/info/${infoName}:${f.Architecture}.list`,opts) ?? read(root,`/var/lib/dpkg/info/${infoName}.list`,opts);}catch(e){warnings.push('dpkg file ownership: '+e.message);}
  const ownedPaths=list ? list.split(/\r?\n/).filter(line=>line.startsWith('/') && !line.split('/').includes('..')) : [];
  // A signed kernel image declares the signing source (linux-signed-amd64 6.1.69+1), but
  // Debian and Ubuntu track kernel advisories under the kernel source it was built from,
  // whose version is the binary package's own (linux 6.1.69-1). The versionless metapackage
  // (linux-image-amd64) ships no kernel and keeps its declared source.
  const signedKernel=/^linux-image-\d/.test(f.Package) && s && /^linux-signed(?:-|$)/.test(s[1]) ? s[1].replace(/^linux-signed(?:-(?:amd64|arm64|i386))?/,'linux') : null;
  packages.push(base(f.Package,f.Version,f.Architecture,'dpkg',p,{sourceName:signedKernel || (f.Source ? s?.[1] || null : f.Package),sourceVersion:signedKernel ? f.Version : f.Source && !s ? null : s?.[2] || (binaryRebuild ? null : f.Version),ownedPaths,packageMetadata:{origin:f.Origin||null,maintainer:f.Maintainer||null,homepage:f.Homepage||null}}));
 }
 return {packages,coverage:{collector:'dpkg',status:warnings.length?'incomplete':'complete',count:packages.length},warnings};
}};
const apk={id:'apk', async collect(root,opts={}) {
 const p='/lib/apk/db/installed', text=read(root,p,opts); if(text===null)return null;
 const packages=[],warnings=[];
 for(const stanza of text.split(/\r?\n\r?\n/)) {
  if(!stanza.trim())continue;const f=fields(stanza); if(!f.P || !f.V){warnings.push('Malformed APK installed record');continue;}
  let dir='';const ownedPaths=[];
  for(const line of stanza.split(/\r?\n/)){if(line.startsWith('F:'))dir=line.slice(2);else if(line.startsWith('R:')){const name=line.slice(2),fp='/'+[dir,name].filter(Boolean).join('/');if(!fp.split('/').includes('..'))ownedPaths.push(fp);}}
  packages.push(base(f.P,f.V,f.A,'apk',p,{sourceName:f.o || f.P,sourceVersion:f.V,ownedPaths,packageMetadata:{...(f.T==='virtual meta package' && !ownedPaths.length ? {virtual:true} : {}),maintainer:f.m||null,homepage:f.U||null}}));
 }
 return {packages,coverage:{collector:'apk',status:warnings.length?'incomplete':'complete',count:packages.length},warnings};
}};
// RPM database blobs consist of header index count, data length, entries and data;
// some producers include the 8-byte header magic while database blobs omit it.
function rpmHeader(input) {
 const b=Buffer.from(input); let start=0;
 if(b.length>=8 && b.subarray(0,4).equals(Buffer.from([0x8e,0xad,0xe8,1])))start=8;
 if(b.length<start+8)throw Error('truncated RPM header');
 const n=b.readUInt32BE(start), size=b.readUInt32BE(start+4), data=start+8+n*16;
 if(n>100000 || size>64*1024*1024 || data+size>b.length)throw Error('invalid RPM header bounds');
 const tags={};
 for(let i=0;i<n;i++) {
  const pos=start+8+i*16, tag=b.readUInt32BE(pos), type=b.readUInt32BE(pos+4), off=b.readUInt32BE(pos+8), count=b.readUInt32BE(pos+12);
  if(![1000,1001,1002,1003,1022,1044,1116,1117,1118,5096].includes(tag))continue;
  if(off>=size)throw Error('invalid RPM tag offset');
  if(count>1000000)throw Error('RPM tag count limit exceeded');
  if(type===6 || type===8 || type===9) {
   let cursor=data+off;const values=[];const total=type===6?1:count;
   for(let j=0;j<total;j++){const end=b.indexOf(0,cursor);if(end<0 || end>=data+size)throw Error('invalid RPM string');values.push(b.toString('utf8',cursor,end));cursor=end+1;}
   tags[tag]=type===6?values[0]:values;
  } else if(type===4 && count>0 && off+count*4<=size) {
   const values=[];for(let j=0;j<count;j++)values.push(b.readUInt32BE(data+off+j*4));
   tags[tag]=tag===1116?values:values[0];
  } else throw Error('unsupported or invalid RPM tag type');
 }
 if(!tags[1000] || !tags[1001] || !tags[1002])throw Error('RPM header lacks NEVR');
 const version=(tags[1003] ? tags[1003]+':' : '')+tags[1001]+'-'+tags[1002];
 const source=tags[1044]?.match(/^(.*)-([^-]+)-([^-]+)\.src\.rpm$/);
 const ownedPaths=[];let ownershipIncomplete=false;
 if(tags[1116] || tags[1117] || tags[1118]) {
  if(!Array.isArray(tags[1116]) || !Array.isArray(tags[1117]) || !Array.isArray(tags[1118]) || tags[1116].length!==tags[1117].length)throw Error('invalid RPM file list');
  for(let i=0;i<tags[1117].length;i++){
   const dir=tags[1118][tags[1116][i]],name=tags[1117][i];
   if(dir==='/' && name===''){ownedPaths.push('/');continue;}
   if(typeof dir!=='string' || !dir.startsWith('/') || !name || name.includes('/') || dir.split('/').includes('..')){ownershipIncomplete=true;continue;}
   ownedPaths.push(path.posix.join(dir,name));
  }
 }
 // SOURCERPM carries no epoch. A package built at its source's own version-release shares the
 // source epoch; a subpackage with its own version (perl-Errno from perl) leaves it unknown,
 // and the advisory that names the source package then supplies it.
 const sourceVr=source ? source[2]+'-'+source[3] : null, ownVr=tags[1001]+'-'+tags[1002];
 const sourceVersion=!source ? null : sourceVr===ownVr ? (tags[1003] ? tags[1003]+':' : '')+sourceVr : sourceVr;
 const sourceEpochUnknown=!!source && sourceVr!==ownVr;
 // MODULARITYLABEL (name:stream:version:context) identifies the module stream of the build.
 const modularityLabel=typeof tags[5096]==='string' && tags[5096] ? tags[5096] : null;
 return {name:tags[1000],version,architecture:tags[1022] || null,sourceName:source?.[1] || null,sourceVersion,...(sourceEpochUnknown?{sourceEpochUnknown}:{}),...(modularityLabel?{modularityLabel}:{}),ownedPaths,...(ownershipIncomplete?{ownershipIncomplete:true}:{})};
}
const rpm={id:'rpm',async collect(root,opts={}) {
 const result=await require('./rpm-storage').readRpmStorage(root,{safeFile:opts.reader?(_root,name)=>opts.reader.localPath(name):safeFile,openSqlite:opts.openRpmSqlite || openSqlite,rpmHeader,rpmStorageAdapters:opts.rpmStorageAdapters,limits:opts.rpmStorageLimits});
 if(!result)return null;
 return {...result,packages:result.packages.map(h=>base(h.name,h.version,h.architecture,'rpm',h.manifestPath,h))};
}};

// The package databases only: os-release, dpkg, APK and RPM, read through opts.reader when one is given.
// No filesystem walk, no Windows or Android identity (the incremental watch of a Linux host).
async function collectPackageDatabases(root,opts={}) {
 return collectLinuxPackages(root,opts);
}
async function collectSystemInventory(root,opts={}) {
 if(opts.adb)return require('./android/adb').collectAdbInventory(opts);
 // A Windows system has no os-release and none of the package databases below: its registry identifies it.
 const windows=await require('./windows/identity').collectWindowsIdentity(root,{platform:opts.imagePlatform,windowsRegistry:opts.windowsRegistry},opts);
 if(windows)return windows;
 const android=await require('./android/identity').collectAndroidIdentity(root,opts);
 if(android)return android;
 return collectLinuxPackages(root,opts);
}
// What the shell collector's manifest says of the collection: its UTC date (the inventory's date, not the
// time the tree is read) and, collected with --hostname, the host's name. A value that does not parse is left out.
function shellCollection(manifest,now=Date.now()) {
 const date=/^date: (\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z)$/m.exec(manifest)?.[1], at=date?Date.parse(date):NaN;
 const hostname=/^hostname: ([A-Za-z0-9](?:[A-Za-z0-9.-]{0,252}))$/m.exec(manifest)?.[1];
 const collectedAt=Number.isFinite(at) && at<=now+5*60e3 ? new Date(at).toISOString() : null;
 return collectedAt || hostname ? {...(collectedAt?{collectedAt}:{}),...(hostname?{hostname}:{})} : null;
}
async function collectLinuxPackages(root,opts={}) {
 const packages=[],coverage=[],warnings=[];let distribution;
 try {const text=read(root,'/etc/os-release',opts) || read(root,'/usr/lib/os-release',opts);distribution=osRelease(text);if(!distribution.id || !distribution.versionId){coverage.push({collector:'os-release',status:'incomplete',kind:'limit',reason:'missing distribution ID or version'});
  // What the root declares is information on the input, not a failure (lib/scan/reliability.js).
  warnings.push({type:'dependency-coverage',capability:'inventory',kind:'limit',reason:'distribution-identity-missing',message:'This root declares no distribution ID and version (os-release): distribution advisories cannot be selected for it.'});}}
 catch(e){distribution=osRelease(null);coverage.push({collector:'os-release',status:'incomplete',reason:e.message});warnings.push('Distribution identity: '+e.message);}
 const active=opts.collectors || [dpkg,apk,rpm], ids=new Set();
 if(!Array.isArray(active))throw Error('invalid system collector registry');
 for(const c of active){if(!c || typeof c.id!=='string' || !c.id || ids.has(c.id) || typeof c.collect!=='function')throw Error('invalid system collector registry');ids.add(c.id);}
 for(const collector of active) {
  try {const result=await collector.collect(root,opts);if(!result)continue;coverage.push(result.coverage);warnings.push(...(result.warnings||[]));packages.push(...result.packages.map(p=>({...p,distribution})));}
  catch(e){coverage.push({collector:collector.id,status:'incomplete',reason:e.message});warnings.push(`${collector.id}: ${e.message}`);}
 }
 if(!coverage.some(c=>c.collector!=='os-release'))coverage.push({collector:'system',status:'unknown',kind:'limit',reason:'no supported package database found'});
 // The kernel the host runs: a live host, or a tree rebuilt from its files (lib/system-inventory/running-kernel.js).
 const runningKernel=require('./running-kernel').readRunningKernel((file,limit)=>reader(root,opts).readFile(file,limit));
 // A tree written by scripts/vigievuln-collect.sh: what its own caps left out (--max-depth) is said in
 // its manifest; a cap of the collection truncated what the scan reads, so the inventory is incomplete.
 let manifest=null;
 try{manifest=reader(root,opts).readFile('/vigievuln-collect.txt',65536);}catch{/* not a collected tree */}
 let collection=null;
 if(typeof manifest==='string' && /^VigieVuln shell collector\b/.test(manifest) && /^format: vigievuln-collect\/1$/m.test(manifest)){
  for(const [,note] of manifest.matchAll(/^note: (.{1,400})$/gm)){coverage.push({collector:'shell-collector',status:'incomplete',reason:note});warnings.push(`Shell collector: ${note}`);}
  collection=shellCollection(manifest);
 }
 return {packages,distribution,coverage,warnings,...(runningKernel?{runningKernel}:{}),...(collection?{collection}:{})};
}
module.exports={collectSystemInventory,collectPackageDatabases,localReader,osRelease,rpmHeader,collectors:[dpkg,apk,rpm],safeFile,shellCollection};
