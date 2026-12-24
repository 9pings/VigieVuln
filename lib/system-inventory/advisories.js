'use strict';
const fs=require('node:fs');
const {unzipSync}=require('fflate');
const {createCacheRepository}=require('../cache/repository');
const versions=require('./versions');
const {severityFromOsv}=require('../providers/osv/query');
// One entry per distribution: the os-release ids it answers to, the OSV archive that holds its
// advisories (`base`), how its package versions compare, and which OSV ecosystem(s) describe
// an installed release: one name (`release`) or, for a product whose packages are published
// under several names (RHEL repositories, SUSE modules), a `label` and a predicate (`accepts`).
// `fixedOnly`: the distribution publishes errata or a security database of fixes, so a vulnerability
// it has not fixed yet has no record (Debian and Ubuntu track those; Azure Linux records them too).
// Alpine's OSV records come from its security database, fixes only: all 9,963 affected entries of
// the v3.22 archive read on 2026-12-24 carry a fixed event.
// `laterBranches`: the releases are branches; the records of the later branches are kept beside
// the release's own (key "later:<name>"): a branch past its end of life records no new fix, and a
// fix recorded in a later branch for the same source package then says the installed one has none.
// `names`: the package names its records are filed under, which a per-package OSV query must
// ask (lib/system-inventory/targeted.js) to read what assessSystemInventory reads, the entries
// of the package's source name and of its own name: 'source' when no record names a binary
// package, else 'both'. Read from the OSV archives and API on 2026-12-14: Azure Linux and
// CBL-Mariner, SUSE and openSUSE (binaries under `ecosystem_specific`), Mageia (`arch=source`)
// and openEuler name the source package only (`ncurses`, never `ncurses-libs`); Rocky Linux
// named the source package only until 2025 and lists every binary package since 2026; Red Hat
// lists the source package and its binaries; AlmaLinux lists binary packages only (`krb5-libs`,
// never `krb5`), sometimes not all of them (ALSA-2026:95618 lists `glibc`, not `glibc-common`):
// the binary named after the source stands for it.
// `epochless`: the records never state an epoch, even for a build published with one; a bound
// is the version-release it names. Azure Linux and CBL-Mariner, from Microsoft's data of
// 2026-12-14: none of the 23,065 OSV records gives an epoch, every bound of its OVAL files is
// written "0:", and packages.microsoft.com publishes krb5 1.19.4-5 (AZL-74862, "fixed 1.19.4-5")
// only as 1:1.19.4-5.cm2, perl 5.38.2-* only at epoch 4, mariadb 10.11.15 and later at epoch 3.
// `tag`: the release tag the distribution's own builds carry, which its records leave out: a
// bound is compared with the installed version-release without it. Azure Linux states a
// vulnerability it has not fixed as "last_affected 2.38-21", "CVE-… affecting package glibc
// 2.38-21": the build packages.microsoft.com publishes as 2.38-21.azl3 (changelog entry
// "- 2.38-21"). Microsoft's CBL-Mariner 2.0 OVAL file writes the same statements with the tag:
// 103 of its 106 unfixed definitions are "less than or equal" the bound of the OSV record of the
// same number plus ".cm2" (pesign "0:0.112-32.cm2"), the 3 others a later kernel; the 3.0 file
// states no unfixed vulnerability. Compared as written, 2.38-21.azl3 sorts above 2.38-21 and the
// build Microsoft states affected was found clean. `unfixed`: the status such a record states,
// in the words of Microsoft's OVAL file ("No patch is available currently").
const escape=text=>text.replace(/[.*+?^${}()|[\]\\]/g,'\\$&');
const servicePack=v=>{const [major,minor]=v.split('.');return minor && minor!=='0' ? `${major} SP${minor}` : major;};
const DISTRIBUTIONS=[
 {ids:['debian'],base:'Debian',scheme:'debian',names:'source',release:v=>v.split('.')[0]},
 {ids:['ubuntu'],base:'Ubuntu',scheme:'debian',names:'source',release:v=>{const p=v.split('.');const release=p.slice(0,2).join('.');return p[1]==='04' && Number(p[0])%2===0 ? release+':LTS' : release;}},
 {ids:['alpine'],base:'Alpine',scheme:'apk',names:'source',fixedOnly:true,laterBranches:true,release:v=>'v'+v.replace(/^v/,'').split('.').slice(0,2).join('.')},
 ...[['almalinux','AlmaLinux'],['rocky','Rocky Linux']].map(([id,base])=>({ids:[id],base,scheme:'rpm',names:'both',release:v=>v.split('.')[0],fixedOnly:true})),
 {ids:['mageia'],base:'Mageia',scheme:'rpm',names:'source',release:v=>v.split('.')[0],fixedOnly:true},
 {ids:['azurelinux','mariner'],base:'Azure Linux',scheme:'rpm',names:'source',epochless:true,unfixed:'No patch available',release:v=>v.split('.')[0],
  tag:(v,d)=>`.${String(d.id).toLowerCase()==='mariner' ? 'cm' : 'azl'}${v.split('.')[0]}`},
 {ids:['opensuse-leap'],base:'openSUSE',scheme:'rpm',names:'source',release:v=>'Leap '+v,fixedOnly:true},
 {ids:['opensuse-tumbleweed'],base:'openSUSE',scheme:'rpm',names:'source',release:()=>'Tumbleweed',fixedOnly:true},
 // os-release gives VERSION_ID="24.03" and the service pack only in its name: "openEuler 24.03 (LTS-SP1)", "openEuler 22.03 LTS".
 {ids:['openeuler'],base:'openEuler',scheme:'rpm',names:'source',fixedOnly:true,release:(v,d)=>{const pack=/\b(LTS(?:-SP\d+)?)\b/.exec(String(d.name||''));return pack ? `${v}-${pack[1]}` : v;}},
 // Red Hat files an erratum under the repository that ships the package (baseos, appstream,
 // crb…), and under the extended-support stream of one minor release when it only fixes that.
 // CentOS Linux and Oracle Linux rebuild the same packages and have no feed of their own
 // here: they are assessed against the Red Hat errata of the release they rebuild (CentOS
 // Stream is not a rebuild of a released RHEL and is left out).
 {ids:['rhel','centos','ol'],applies:d=>String(d.id).toLowerCase()!=='centos' || !/stream/i.test(String(d.name||'')),
  base:'Red Hat',scheme:'rpm',names:'both',fixedOnly:true,label:v=>'enterprise_linux:'+v.split('.')[0],accepts(v){
  const [major,minor]=v.split('.'),m=escape(major),own=minor===undefined?null:Number(minor);
  const general=new RegExp(`^Red Hat:enterprise_linux:${m}(?:\\.(\\d+))?(?:::[a-z0-9_]+)?$`),stream=new RegExp(`^Red Hat:rhel_[a-z0-9_]+:${m}\\.(\\d+)(?:::[a-z0-9_]+)?$`);
  return ecosystem=>{const g=general.exec(ecosystem);if(g)return g[1]===undefined || own===null || Number(g[1])<=own;const e=stream.exec(ecosystem);return !!e && own!==null && Number(e[1])===own;};
 }},
 // SUSE Linux Enterprise ships its packages through the product and its modules, each an
 // ecosystem of its own: "Linux Enterprise Server 15 SP5", "…Module for Basesystem 15 SP5".
 {ids:['sles','sled','sles_sap','sle_hpc'],base:'SUSE',scheme:'rpm',names:'source',fixedOnly:true,label:v=>'Linux Enterprise '+servicePack(v),accepts(v){
  const pattern=new RegExp(`^SUSE:Linux Enterprise (?!Micro\\b).*\\b${escape(servicePack(v))}(?:-[A-Z]+)?$`);return ecosystem=>pattern.test(ecosystem);
 }},
 {ids:['sle-micro','sl-micro'],base:'SUSE',scheme:'rpm',names:'source',fixedOnly:true,release:v=>'Linux Enterprise Micro '+v},
 // Rolling distributions without releases. Their advisories come from the security database of
 // their package repositories (lib/providers/wolfi), not from an OSV archive of several hundred MB.
 {ids:['wolfi'],base:'Wolfi',scheme:'apk',fixedOnly:true,rolling:true,secdb:['wolfi']},
 {ids:['chainguard'],base:'Chainguard',scheme:'apk',fixedOnly:true,rolling:true,secdb:['chainguard','wolfi']},
];
const defaultAdapters=DISTRIBUTIONS.map(d=>({id:d.base,resolveScope(distribution){
 if(!d.ids.includes(String(distribution?.id||'').toLowerCase()) || (!distribution?.versionId && !d.rolling) || (d.applies && !d.applies(distribution)))return null;
 if(d.rolling)return {base:d.base,ecosystem:d.base,compare:versions[d.scheme],fixedOnly:!!d.fixedOnly,secdb:d.secdb};
 const v=String(distribution.versionId);if(!/^[A-Za-z0-9._-]+$/.test(v))return null;
 return {base:d.base,ecosystem:d.base+':'+(d.label ? d.label(v,distribution) : d.release(v,distribution)),compare:versions[d.scheme],fixedOnly:!!d.fixedOnly,names:d.names,
  ...(d.laterBranches ? {laterBranches:true} : {}),...(d.epochless ? {epochless:true} : {}),...(d.tag ? {tag:d.tag(v,distribution)} : {}),...(d.unfixed ? {unfixed:d.unfixed} : {}),...(d.accepts ? {accepts:d.accepts(v,distribution)} : {})};
}}));
// Is `other` ("Alpine:v3.21") a later branch than `own` ("Alpine:v3.20") of the same distribution?
const LATER_FORMAT=1;
function laterBranch(own,other){
 const a=/^([A-Za-z ]+):v(\d+)\.(\d+)$/.exec(String(own)),b=/^([A-Za-z ]+):v(\d+)\.(\d+)$/.exec(String(other||''));
 return !!a && !!b && a[1]===b[1] && (Number(b[2])>Number(a[2]) || (Number(b[2])===Number(a[2]) && Number(b[3])>Number(a[3])));
}
// The OSV ecosystems a scope covers: its own name, or every name its predicate accepts.
const inScope=(s,ecosystem)=>typeof ecosystem==='string' && (s.accepts ? s.accepts(ecosystem) : ecosystem===s.ecosystem);
function scope(d,opts={}) {
 if(opts.advisoryConfig) {
  const c=opts.advisoryConfig;
  if(!c || typeof c!=='object' || !c.distribution || typeof c.distribution.id!=='string' || typeof c.distribution.versionId!=='string' || typeof c.base!=='string' || !/^[A-Za-z0-9 ._+-]+$/.test(c.base) || typeof c.ecosystem!=='string' || !c.ecosystem.startsWith(c.base+':') || !/^[A-Za-z0-9 ._:+-]+$/.test(c.ecosystem) || !Object.hasOwn(versions,c.versionScheme))throw Error('invalid system advisory configuration');
  if(c.distribution.id===d?.id && c.distribution.versionId===d?.versionId){
   let sourceUrl=null;
   if(c.sourceUrl!==undefined){
    let u;try{u=new URL(c.sourceUrl);}catch{throw Error('invalid advisory source URL');}
    if(u.username || u.password || !(u.protocol==='https:' || (u.protocol==='http:' && c.allowInsecure===true)))throw Error('advisory source URL requires HTTPS and must not include credentials');
    sourceUrl=u.toString();
   }
   return {base:c.base,ecosystem:c.ecosystem,compare:versions[c.versionScheme],sourceUrl};
  }
 }
 for(const adapter of opts.adapters||defaultAdapters){
  if(!adapter || typeof adapter.resolveScope!=='function')throw Error('invalid system advisory adapter');
  const result=adapter.resolveScope(d);if(!result)continue;
  if(typeof result.base!=='string' || !/^[A-Za-z0-9 ._+-]+$/.test(result.base) || typeof result.ecosystem!=='string' || typeof result.compare!=='function')throw Error('invalid system advisory scope');
  return result;
 }
 return null;
}
function repo(opts){return opts.repository || createCacheRepository(opts.cacheDir);}
function namespace(s){return 'system-osv:'+s.ecosystem;}
function recordsFrom(input,opts={}) {
 const maxEntries=opts.maxEntries ?? 500000, maxEntryBytes=opts.maxEntryBytes ?? 64*1024*1024, maxExpandedBytes=opts.maxExpandedBytes ?? 1024*1024*1024;
 if(Array.isArray(input))return input;
 if(input && typeof input==='object' && !Buffer.isBuffer(input) && !(input instanceof Uint8Array))return input.records || [input];
 const b=Buffer.isBuffer(input)?input:Buffer.from(input);
 if(b[0]===0x50 && b[1]===0x4b) {
  let expanded=0, entries=0;
  const files=unzipSync(b,{filter(entry){
   if(++entries>maxEntries || entry.originalSize>maxEntryBytes || (expanded+=entry.originalSize)>maxExpandedBytes)throw Error('OSV archive exceeds resource limits');
   return entry.name.endsWith('.json');
  }}), out=[];
  for(const [name,bytes] of Object.entries(files))if(name.endsWith('.json'))out.push(JSON.parse(Buffer.from(bytes).toString('utf8')));
  return out;
 }
 const text=b.toString('utf8').trim();try {const json=JSON.parse(text);return Array.isArray(json)?json:json.records || [json];}catch{return text.split(/\r?\n/).filter(Boolean).map(line=>JSON.parse(line));}
}
// Some feeds publish a bound with stray whitespace (" 1.57.0-1" in an Azure Linux record): it is
// the version, not an unknown one. Both the archive and the per-package consultation read it so.
function trimmedBounds(a) {
 const ranges=Array.isArray(a.ranges) ? a.ranges.map(r=>Array.isArray(r?.events) ? {...r,events:r.events.map(e=>e && typeof e==='object' ? Object.fromEntries(Object.entries(e).map(([k,v])=>[k,typeof v==='string'?v.trim():v])) : e)} : r) : a.ranges;
 return {...a,...(ranges ? {ranges} : {})};
}
async function importSystemAdvisories(file,opts={}) {
 const distribution=opts.distribution, s=scope(distribution,opts);if(!s)throw Error('unsupported or missing distribution identity');
 const input=typeof file==='string'?fs.readFileSync(file):file, records=recordsFrom(input,opts), grouped=new Map(), later=new Map();
 if(!records.length)throw Error('empty OSV snapshot');
 for(const record of records) {
  if(!record || typeof record.id!=='string' || !Array.isArray(record.affected))throw Error('invalid OSV advisory');
  if(record.withdrawn)continue;
  for(const a of record.affected) {
   if(s.laterBranches && a?.package?.name && laterBranch(s.ecosystem,a.package.ecosystem)){
    const key='later:'+a.package.name;if(!later.has(key))later.set(key,[]);
    later.get(key).push({...record,affected:[trimmedBounds(a)]});continue;
   }
   if(!inScope(s,a?.package?.ecosystem) || !a.package.name)continue;
   const name=a.package.name; if(!grouped.has(name))grouped.set(name,[]);
   grouped.get(name).push({...record,affected:[trimmedBounds(a)]});
  }
 }
 if(!grouped.size)throw Error(`OSV snapshot contains no records for ${s.ecosystem}`);
 const cache=repo(opts), ns=namespace(s), now=Date.now(), complete=opts.complete===true;
 if(!complete && cache.getSnapshot(ns)?.complete && !opts.replaceComplete)throw Error('partial snapshot cannot replace a complete snapshot');
 const save=()=>{
  for(const [key] of cache.entries(ns))cache.delete(ns,key);
  for(const [key,value] of grouped)cache.put(ns,key,value,{fetchedAt:now});
  for(const [key,value] of later)cache.put(ns,key,value,{fetchedAt:now});
  // A security database also says which packages are release lines of another (lib/providers/wolfi/streams.js).
  const branches=s.laterBranches ? {laterFormat:LATER_FORMAT,laterBranches:[...new Set([...later.values()].flatMap(list=>list.map(r=>r.affected[0].package.ecosystem)))].sort()} : {};
  const secdb=s.secdb ? {secdbFormat:require('../providers/wolfi/secdb').SECDB_FORMAT,streams:require('../providers/wolfi/secdb').streamsOf([...grouped.keys()])} : {};
  cache.putSnapshot(ns,{fetchedAt:now,complete,recordCount:records.length,metadata:{ecosystem:s.ecosystem,packageCount:grouped.size,source:opts.source||'import',...secdb,...branches}});
 };
 if(cache.db?.transaction)cache.db.transaction(save);else save();
 return {ecosystem:s.ecosystem,recordCount:records.length,packageCount:grouped.size,complete,fetchedAt:now};
}
async function syncSystemAdvisories(distribution,opts={}) {
 const s=scope(distribution,opts);if(!s)throw Error('unsupported or missing distribution identity');
 if(opts.offline)throw Error('cannot sync system advisories offline');
 if(s.secdb && !s.sourceUrl){
  let records;try{records=await require('../providers/wolfi/secdb').fetchRecords(s,opts);}catch(error){throw Error(`system advisory download failed: ${error.message}`);}
  return importSystemAdvisories(records,{...opts,distribution,complete:true,source:s.secdb.map(r=>require('../providers/wolfi').REPOSITORIES[r]).join(' ')});
 }
 const url=s.sourceUrl || `https://osv-vulnerabilities.storage.googleapis.com/${encodeURIComponent(s.base)}/all.zip`;
 const source=new URL(url);source.search='';source.hash='';
 const timeout=opts.systemAdvisoryTimeoutMs??120000;
 if(!Number.isSafeInteger(timeout)||timeout<=0)throw Error('invalid system advisory timeout');
 const deadline=AbortSignal.timeout(timeout),signal=opts.signal?AbortSignal.any([opts.signal,deadline]):deadline;
 let response;try{response=await require('../providers').getResource('osvdb','ecosystem-archive',{ecosystem:s.base},{streaming:true,fetcher:opts.fetcher,...(s.sourceUrl?{urlOverride:s.sourceUrl}:{}),signal});}catch{throw Error('system advisory download failed');}if(!response.ok)throw Error(`OSV snapshot HTTP ${response.status}`);
 const maxBytes=opts.maxDownloadBytes ?? 512*1024*1024;
 const declared=Number(response.headers?.get?.('content-length'));if(declared>maxBytes)throw Error('OSV snapshot exceeds download limit');
 let bytes;
 try {
  if(response.body?.[Symbol.asyncIterator]){const chunks=[];let total=0;for await(const chunk of response.body){total+=chunk.length;if(total>maxBytes){await response.body.cancel?.().catch(()=>{});throw Error('OSV snapshot exceeds download limit');}chunks.push(Buffer.from(chunk));}bytes=Buffer.concat(chunks,total);}
  else {bytes=Buffer.from(await response.arrayBuffer());if(bytes.length>maxBytes)throw Error('OSV snapshot exceeds download limit');}
 } catch(e) {if(e.message==='OSV snapshot exceeds download limit')throw e;throw Error('system advisory download failed');}
 if(!bytes.length)throw Error('empty OSV snapshot');
 return importSystemAdvisories(bytes,{...opts,distribution,complete:true,source:source.toString()});
}
// RPM modularity. An erratum built for a module stream (release ".module+el8…", summary
// "php:7.4 security update") states the fix of that stream only. It does not describe a
// non-modular package of the same name, nor a package installed from another stream.
function rpmModuleApplies(dep,version,record,affected) {
 const modular=value=>/\.module[+_]/.test(String(value||''));
 const bounds=(affected.ranges||[]).flatMap(r=>r.events||[]).flatMap(e=>[e.fixed,e.last_affected]).filter(v=>typeof v==='string');
 if(!bounds.length)return true;
 const advisoryModular=bounds.every(modular);
 if(advisoryModular!==modular(dep.version) && bounds.every(v=>modular(v)===advisoryModular))return false;
 if(!advisoryModular || !dep.modularityLabel)return true;
 const stream=String(record.summary||'').match(/(?:^|[\s:])([A-Za-z0-9][A-Za-z0-9_+.-]*):([A-Za-z0-9][A-Za-z0-9_.+-]*)\s+(?:security|bug fix|enhancement)/);
 if(!stream)return true;
 const [name,installed]=dep.modularityLabel.split(':');
 return name===stream[1] && installed===stream[2];
}
// A distribution that publishes a record per CVE (UBUNTU-CVE-…, DEBIAN-CVE-…) states there which packages of
// which releases each CVE concerns. Its errata (USN, DSA…) list the CVEs of a whole update, for every release
// they cover: USN-8702-1 lists CVE-2026-3184 for util-linux on Ubuntu 24.04 although "this issue only affected
// Ubuntu 26.04 LTS", and no UBUNTU-CVE-2026-3184 entry names 24.04's util-linux. An erratum's CVEs are kept for
// a package when the distribution's own per-CVE records read for it (`perCve`: every record of the package
// and release from the archive; from a per-package query, those affecting the installed version) state them;
// when these records state none of them, the erratum's list stays as written. On the comparison bench's three
// Ubuntu 24.04 images, 40 (notice, CVE) pairs leave 61 USN findings this way: the notice says of 37 that they
// "only affected" other releases; Ubuntu's tracker states noble not affected by CVE-2026-89092 (glibc) and
// CVE-2026-98907 (linux), the third (CVE-2026-99020) could not be read.
function erratumScope(record,perCve) {
 const list=v=>Array.isArray(v)?v.filter(id=>typeof id==='string'):[];
 const upstream=list(record.upstream),related=list(record.related);
 const cveOf=id=>/^CVE-\d{4}-\d{4,}$/.test(id) ? id : (/^[A-Z]+-(CVE-\d{4}-\d{4,})$/.exec(id)||[])[1]||null;
 const cves=[...new Set(upstream.map(cveOf).filter(Boolean))];
 if(/^[A-Z]+-CVE-\d{4}-\d{4,}$/.test(record.id) || !cves.some(id=>perCve.has(id)))return {upstream,related,omitted:[]};
 const keep=id=>{const cve=cveOf(id);return !cve || perCve.has(cve);};
 return {upstream:upstream.filter(keep),related:related.filter(keep),omitted:cves.filter(id=>!perCve.has(id))};
}
function verdict(version,affected,compare) {
 if(!version || compare(version,version)!==0)return null;
 let unknown=false;
 // OSV: affected when listed in versions[] OR inside a range — the list counts even beside ranges.
 if(Array.isArray(affected.versions))for(const v of affected.versions)if(compare(version,v)===0)return true;
 for(const range of affected.ranges||[]) {
  if(range.type!=='ECOSYSTEM' || !Array.isArray(range.events) || !range.events.length){unknown=true;continue;}
  let active=false,valid=true;
  const events=range.events.map(ev=>{const keys=['introduced','fixed','last_affected','limit'].filter(k=>ev[k]!==undefined);return keys.length===1?{kind:keys[0],value:String(ev[keys[0]])}:null;});
  if(events.some(e=>!e)){unknown=true;continue;}
  for(const ev of events) if(!(ev.kind==='introduced'&&ev.value==='0') && compare(ev.value,ev.value)!==0)valid=false;
  if(!valid){unknown=true;continue;}
  const cmpEvent=(a,b)=>{if(a.kind==='introduced'&&a.value==='0')return b.kind==='introduced'&&b.value==='0'?0:-1;if(b.kind==='introduced'&&b.value==='0')return 1;return compare(a.value,b.value)||({introduced:0,last_affected:1,fixed:2,limit:3}[a.kind]-{introduced:0,last_affected:1,fixed:2,limit:3}[b.kind]);};
  events.sort(cmpEvent);
  let opened=false;
  for(const event of events){
   if(event.kind==='introduced'){if(opened){valid=false;break;}opened=true;}
   else if(event.kind==='fixed' || event.kind==='last_affected'){if(!opened){valid=false;break;}opened=false;}
  }
  if(!valid){unknown=true;continue;}
  for(const event of events) {
   const ev={[event.kind]:event.value};
   const keys=['introduced','fixed','last_affected','limit'].filter(k=>ev[k]!==undefined);
   if(keys.length!==1){valid=false;break;}const k=keys[0],v=String(ev[k]);
   const c=v==='0'&&k==='introduced'?1:compare(version,v);if(c===null){valid=false;break;}
   if(k==='introduced'&&c>=0)active=true;
   else if(k==='fixed'&&c>=0)active=false;
   else if(k==='last_affected'&&c>0)active=false;
   else if(k==='limit'&&c>=0)active=false;
  }
  if(valid&&active)return true;if(!valid)unknown=true;
 }
 if(!(affected.ranges||[]).length && !(affected.versions||[]).length)unknown=true;
 return unknown?null:false;
}
function ubuntuPriority(record,a) {
 const p=a?.ecosystem_specific?.ubuntu_priority || record?.database_specific?.ubuntu_priority || (record?.severity||[]).find(x=>/^ubuntu$/i.test(String(x?.type||'')))?.score;
 return typeof p==='string' && p.trim() ? p.trim().toLowerCase() : null;
}
async function assessSystemInventory(inventory,opts={}) {
 const s=scope(inventory.distribution,opts),matches=[],warnings=[],coverage=[];
 // A distribution no lane covers is a limit of the sources (no source can check its packages), not a failure.
 if(!s)return {matches,coverage:[{source:'system-osv',status:'unknown',kind:'limit',affectsCompleteness:false,reason:'unsupported or missing distribution identity'}],warnings};
 const cache=opts.records?null:repo(opts),ns=namespace(s),snapshot=opts.records?{complete:opts.complete===true,fetchedAt:opts.fetchedAt}:cache.getSnapshot(ns);
 const policy=require('../cache/policy');
 if(!snapshot){const note=policy.savedDataNote(opts.offline,'system-osv','missing');return {matches,coverage:[{source:'system-osv',status:'missing',ecosystem:s.ecosystem,...note}],warnings:[{type:'source-unavailable',source:'system-osv',message:'No offline system advisory snapshot for '+s.ecosystem,...note}]};}
 // A saved snapshot older than --max-advisory-age (offline, or after a failed download) is no answer.
 if(!opts.records && !policy.withinMaxAge(snapshot.fetchedAt)){
  const reason=policy.tooOld(`The ${s.ecosystem} advisory snapshot`,snapshot.fetchedAt),note=policy.savedDataNote(opts.offline,'system-osv','too-old',snapshot.fetchedAt);
  return {matches,coverage:[{source:'system-osv',status:'missing',ecosystem:s.ecosystem,reason,fetchedAt:snapshot.fetchedAt||null,...note}],warnings:[{type:'source-unavailable',source:'system-osv',message:reason+'.',...note}]};
 }
 let uncertain=0, renamed=null, lifecycle, listRefreshed=false;
 // A record missing from the local CVE list: the list is refreshed once (opts.ensureCveList, online only), then read again.
 const withCveList=async run=>{
  let found=run();
  if(!listRefreshed && opts.ensureCveList && found.undetermined.some(u=>u.missing)){listRefreshed=true;await opts.ensureCveList();renamed.reset();found=run();}
  return found;
 }; const uncertainItems=[], assessedPackages=[], renamedUndetermined=[];
 const unknown=(dep,reason,id)=>{uncertain++;uncertainItems.push({id,package:dep.name,version:dep.version,reason});};
 for(const dep of inventory.packages||[]) {
  const before=uncertain, first=matches.length;
  const names=[...new Set([dep.sourceName,dep.name].filter(Boolean))];
  if(!dep.sourceName)unknown(dep,'Source package identity is not declared in the installed metadata.');
  const records=opts.records ? opts.records.filter(r=>r.affected?.some(a=>inScope(s,a.package?.ecosystem) && names.includes(a.package?.name))) : names.flatMap(name=>{const entry=cache.get(ns,name);return entry && entry.fetchedAt===snapshot.fetchedAt ? entry.value : [];});
  const perCve=new Set(records.map(r=>(/^[A-Z]+-(CVE-\d{4}-\d{4,})$/.exec(String(r?.id))||[])[1]).filter(Boolean));
  for(const record of records)for(const a of record.affected||[]) {
   if(!inScope(s,a.package?.ecosystem) || !names.includes(a.package?.name))continue;
   const purl=a.package.purl||'', arch=(purl.match(/[?&]arch=([^&]+)/)||[])[1];
   const sourceArch=arch==='source' || (a.package.name===dep.sourceName && dep.sourceName!==dep.name);
   if(arch && arch!=='source' && dep.architecture && arch!==dep.architecture)continue;
   if(arch && arch!=='source' && !dep.architecture){unknown(dep,'Installed architecture is not declared.',record.id);continue;}
   let ver=sourceArch ? dep.sourceVersion : dep.version;
   // An RPM subpackage with its own version does not reveal its source epoch. The advisory
   // names that source package: its bounds carry the epoch, when they agree on one.
   if(dep.manager==='rpm' && sourceArch && dep.sourceEpochUnknown && ver){
    const epochs=new Set((a.ranges||[]).flatMap(r=>r.events||[]).flatMap(e=>[e.introduced,e.fixed,e.last_affected]).filter(v=>typeof v==='string' && v!=='0').map(v=>(v.match(/^(\d+):/)||[,'0'])[1]));
    ver=epochs.size===1 ? ([...epochs][0]==='0' ? ver : [...epochs][0]+':'+ver) : epochs.size ? null : ver;
   }
   if(dep.manager==='rpm' && !rpmModuleApplies(dep,ver,record,a))continue;
   const compare=versions.withoutTag(s.epochless ? versions.installedEpoch(s.compare,ver) : s.compare,s.tag), result=verdict(ver,a,compare);
   if(result===null){unknown(dep,'The available version range or installed source version does not establish applicability.',record.id);continue;}if(!result)continue;
   // A per-CVE distribution record (DEBIAN-CVE-…, UBUNTU-CVE-…, ALPINE-CVE-…) is shown under its CVE id.
   const severity=severityFromOsv(record), id=(record.aliases||[]).find(x=>/^CVE-/.test(x))||(/^[A-Z]+-(CVE-\d{4}-\d{4,})$/.exec(record.id)||[])[1]||record.id;
   const events=(a.ranges||[]).flatMap(r=>r.events||[]), fixes=events.map(e=>e.fixed).filter(v=>typeof v==='string' && compare(v,ver)>0).sort((x,y)=>compare(x,y));
   // `lastAffected`: the bound of such a record, which Microsoft's OVAL lane weighs against its own
   // definitions (lib/providers/azurelinux/assess.js).
   const lastAffected=s.unfixed && !fixes.length ? events.map(e=>e?.last_affected).find(v=>typeof v==='string') : undefined, unfixed=lastAffected!==undefined;
   const scoped=erratumScope(record,perCve);
   matches.push({dep,cve:{id,summary:record.summary||'',description:record.details||record.summary||'',severity:severity.severity,score:severity.score,
    sourceAdvisoryId:record.id,distributionAdvisory:{source:s.base,release:s.ecosystem},
    ...(typeof a.ecosystem_specific?.urgency==='string' ? {distributionUrgency:{source:s.base,release:s.ecosystem,value:a.ecosystem_specific.urgency}}
     // Ubuntu states its priority in severity[] ({type:'Ubuntu', score:'negligible'}) or ubuntu_priority.
     : ubuntuPriority(record,a) ? {distributionUrgency:{source:s.base,release:s.ecosystem,value:ubuntuPriority(record,a)}} : {}),
    ...(unfixed ? {distributionStatus:{source:s.base,release:s.ecosystem,state:s.unfixed},lastAffected} : {}),
    published:record.published||null,modified:record.modified||null,
    aliases:Array.isArray(record.aliases)?record.aliases.filter(id=>typeof id==='string'):[],
    upstream:scoped.upstream,related:scoped.related,...(scoped.omitted.length ? {upstreamOmitted:scoped.omitted} : {}),
    advisorySource:typeof a.database_specific?.source==='string'?a.database_specific.source:typeof record.database_specific?.source==='string'?record.database_specific.source:null,
    osvRefs:Array.isArray(record.references)?record.references:[],fixVersion:fixes[0]||null},source:'osv',advisoryId:record.id});
  }
  // Another record of the same CVE may name a fix for the package (golang 1.22.5-1.azl3,
  // CVE-2025-61729: AZL-71960 "fixed 1.25.5-1", AZL-78931 "last_affected 1.25.7-1"): no record
  // then states it without one.
  const own=matches.slice(first), ids=m=>[m.cve.id,...m.cve.aliases,...m.cve.upstream];
  const withFix=new Set(own.filter(m=>m.cve.fixVersion).flatMap(ids));
  for(const m of own)if(m.cve.distributionStatus && ids(m).some(id=>/^CVE-/.test(id) && withFix.has(id)))delete m.cve.distributionStatus;
  if(snapshot.complete && before===uncertain)assessedPackages.push(dep);
  // A branch past its end of life: the fixes its later branches record for the same source package (lib/providers/alpine/later-branches.js).
  // Its lifecycle (opts.branchLifecycle: {status, eol}, or a function that reads it) is asked only when a later branch
  // records a fix the installed one does not state.
  if(s.laterBranches && !opts.records && opts.branchLifecycle && dep.sourceName && snapshot.metadata?.laterFormat===LATER_FORMAT){
   const entry=cache.get(ns,'later:'+dep.sourceName),laterRecords=entry && entry.fetchedAt===snapshot.fetchedAt ? entry.value : [];
   const lane=require('../providers/alpine/later-branches');
   if(laterRecords.length && lane.unstatedFixes(dep,records,laterRecords,s.compare).size && lifecycle===undefined)
    lifecycle=typeof opts.branchLifecycle==='function' ? await opts.branchLifecycle() : opts.branchLifecycle;
   if(laterRecords.length && lifecycle?.status==='eol'){
    renamed||=require('../advisories/upstream-range').recordVerdicts(opts);
    const found=await withCveList(()=>lane.laterBranchCandidates(dep,records,laterRecords,renamed.verdictOf,s.compare));
    for(const item of found.matches)matches.push(lane.laterBranchMatch(dep,item,s,lifecycle));
    for(const item of found.undetermined)renamedUndetermined.push({id:item.id,package:dep.name,version:dep.version,reason:`${s.ecosystem} is past its end of life and records no fix for it; ${item.fixes[0].branch} fixes it in ${item.fixes[0].version}; ${item.reason}.`});
   }
  }
  // Wolfi: the fixes it files under a renamed package of the package's origin (lib/providers/wolfi/streams.js).
  const streams=s.secdb && !opts.records ? snapshot.metadata?.streams?.[dep.sourceName||dep.name] : null;
  if(streams?.length){
   const lane=require('../providers/wolfi/streams');
   renamed||=require('../advisories/upstream-range').recordVerdicts(opts);
   const readStream=name=>{const entry=cache.get(ns,name);return entry && entry.fetchedAt===snapshot.fetchedAt ? entry.value : [];};
   const found=await withCveList(()=>lane.renamedStreamCandidates(dep,records,streams,readStream,renamed.verdictOf,s.compare));
   for(const item of found.matches)matches.push(lane.streamMatch(dep,item,s,snapshot.metadata?.source));
   for(const item of found.undetermined)renamedUndetermined.push({id:item.id,package:dep.name,version:dep.version,reason:`${s.base} records it fixed in the renamed package ${item.fixes[0].stream} ${item.fixes[0].version}; ${item.reason}.`});
  }
 }
 renamed?.close();
 // A database saved by an older release (offline, or a refresh that failed) lacks what these lanes read: said, not silent.
 if(!opts.records && ((s.secdb && snapshot.metadata?.secdbFormat!==require('../providers/wolfi/secdb').SECDB_FORMAT) ||
   (s.laterBranches && snapshot.metadata?.laterFormat!==LATER_FORMAT && opts.branchLifecycle)))
  warnings.push({type:'dependency-coverage',severity:'info',kind:'limit',affectsCompleteness:false,source:'system-osv',reason:'distribution-data-format-outdated',
   message:`The saved ${s.ecosystem} advisory data predates this release: ${s.secdb ? 'fixes filed under a renamed package of the same software' : 'the fixes of later branches for a branch past its end of life'} were not read. An online scan refreshes it.`});
 // A renamed-package fix the CVE record does not decide is listed, never reported nor counted clean: the secdb lane
 // checked the package (its coverage stays complete); this is a limit of the evidence.
 if(renamedUndetermined.length)warnings.push({...require('../scan/diagnostics').advisoryEvidenceDiagnostic(renamedUndetermined),source:'system-osv',reason:'related-package-fix-undetermined',affectsCompleteness:false});
 coverage.push({source:'system-osv',ecosystem:s.ecosystem,status:snapshot.complete && !uncertain?'complete':'incomplete',result:snapshot.complete && !uncertain?(matches.length?'affected':'no-match'):'indeterminate',complete:!!snapshot.complete,...(snapshot.complete?{affectsCompleteness:false}:{}),affectsAssessment:uncertain>0,fetchedAt:snapshot.fetchedAt||null,unknown:uncertain});
 if(uncertain)warnings.push({...require('../scan/diagnostics').advisoryEvidenceDiagnostic(uncertainItems),source:'system-osv'});
 return {matches,coverage,warnings,assessedPackages};
}
module.exports={LATER_FORMAT,laterBranch,scope,defaultAdapters,recordsFrom,verdict,erratumScope,trimmedBounds,importSystemAdvisories,syncSystemAdvisories,assessSystemInventory};
