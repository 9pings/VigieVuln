'use strict';
// Targeted consultations preserve an observation per exact distro/name/version;
// they never claim the whole distribution corpus was imported.
const crypto=require('node:crypto');
const {scope,assessSystemInventory,trimmedBounds}=require('./advisories');
const {untagged}=require('./versions');
const {createCacheRepository}=require('../cache/repository');
const {getResource}=require('../providers');
const idOk=id=>typeof id==='string' && /^[A-Za-z0-9][A-Za-z0-9._:+-]{0,255}$/.test(id);
const key=q=>crypto.createHash('sha256').update(JSON.stringify(q)).digest('hex');
const observed=response=>{
 const stamp=Date.parse(response.headers?.get?.('x-fad-proxy-fetched-at')||'');
 const proxy=require('../providers').hasProxyRoute();
 return {fetchedAt:Number.isFinite(stamp)&&stamp>0&&stamp<=Date.now()+300000?stamp:proxy?1:Date.now(),stale:response.headers?.get?.('x-fad-proxy')==='stale' || (proxy&&!Number.isFinite(stamp))};
};
function withinMaxAge(at){const policy=require('../cache/policy');return !policy.refreshPolicy().maxAgeMs || policy.usableAge(at);}
// Ask OSV the (ecosystem, package, version) questions not answered recently enough and save each answer: the advisories
// with only the affected entries of the packages asked. `unique`: Map key → query. Offline, nothing is asked.
async function consultPackages(unique,repo,ns,opts={}){
 const pending=[...unique].filter(([k])=>{const entry=repo.get(ns,k);return !opts.offline && (!entry || entry.stale || !require('../cache/policy').reusable(entry.fetchedAt,require('../cache/policy').DEFAULT_TTL_MS) || opts.refresh);});
 if(pending.length){
  try{
   for(let start=0;start<pending.length;start+=500){
    const batch=pending.slice(start,start+500),states=batch.map(([k,query])=>({k,query,ids:[],seen:new Set(),fetchedAt:Date.now(),stale:false}));let active=states;
    while(active.length){
     const response=await getResource('osv','packages',{queries:active.map(x=>({...x.query,...(x.page?{page_token:x.page}:{})}))},{fetcher:opts.fetcher,forceRefresh:true,signal:opts.signal});
     if(!response.ok)throw Error(`OSV query ${require('../providers').failureText(response)}`);
     const stamp=observed(response),body=await response.json();if(!Array.isArray(body?.results)||body.results.length!==active.length)throw Error('OSV query result incomplete');
     const next=[];
     for(let i=0;i<active.length;i++){
      const state=active[i],row=body.results[i];state.fetchedAt=Math.min(state.fetchedAt,stamp.fetchedAt);state.stale ||= stamp.stale;
      if(!row||typeof row!=='object'||Array.isArray(row)||row.error||(row.vulns!==undefined&&(!Array.isArray(row.vulns)||!row.vulns.every(v=>idOk(v?.id)))))throw Error('OSV query result invalid');
      state.ids.push(...(row.vulns||[]).map(v=>v.id));
      if(row.next_page_token!==undefined && typeof row.next_page_token!=='string')throw Error('OSV pagination invalid');
      if(row.next_page_token){if(state.seen.has(row.next_page_token)||state.seen.size>=1000)throw Error('OSV pagination invalid');state.seen.add(row.next_page_token);state.page=row.next_page_token;next.push(state);}
     }
     active=next;
    }
    // Each advisory is kept with only the affected entries of the packages asked in this batch: a kernel record of
    // Ubuntu lists hundreds of kernel flavours, and the whole records of a batch held at once exhausted the heap on a
    // real Ubuntu 24.04 disk (thousands of records for the "linux" source package).
    const ids=[...new Set(states.flatMap(x=>x.ids))],docs=new Map(),asked=new Set(batch.map(([,query])=>query.name)),ecosystems=new Set(batch.map(([,query])=>query.ecosystem));
    for(let i=0;i<ids.length;i+=10)await Promise.all(ids.slice(i,i+10).map(async id=>{
     const response=await getResource('osv','vuln',{id},{fetcher:opts.fetcher,forceRefresh:true,signal:opts.signal});if(!response.ok)throw Error(`OSV advisory ${require('../providers').failureText(response)}`);
     const doc=await response.json();if(doc?.id!==id || !Array.isArray(doc.affected))throw Error('OSV advisory detail invalid');
     const affected=doc.affected.filter(a=>ecosystems.has(a?.package?.ecosystem) && asked.has(a?.package?.name));
     docs.set(id,{doc:{...doc,affected},...observed(response)});
    }));
    for(const state of states){
     const selected=[...new Set(state.ids)].map(id=>docs.get(id));
     if(selected.some(x=>!x.doc.affected.some(a=>a?.package?.ecosystem===state.query.ecosystem && a?.package?.name===state.query.name)))throw Error('OSV detail does not match consulted package');
     const fetchedAt=Math.min(state.fetchedAt,...selected.map(x=>x.fetchedAt));const stale=state.stale||selected.some(x=>x.stale);
     repo.put(ns,state.k,{query:state.query,records:selected.map(x=>x.doc),complete:true},{fetchedAt,stale});
    }
   }
  }catch(e){return {error:e.message,warnings:[`System OSV targeted consultation failed: ${e.message}`]};}
 }
 return {error:null,warnings:[]};
}
async function assessTargetedSystemInventory(inventory,opts={}){
 const s=scope(inventory.distribution,opts),matches=[],warnings=[],assessedPackages=[],checkedAt=new Map();let oldest=null,unsaved=0,refused=0;
 if(!s)return {matches,coverage:[{source:'system-osv-targeted',status:'unknown',kind:'limit',affectsCompleteness:false,reason:'unsupported or missing distribution identity'}],warnings};
 // A product published under several ecosystems cannot be asked one exact (ecosystem, package, version) question.
 if(s.accepts||s.secdb)return {matches,assessedPackages,coverage:[{source:'system-osv-targeted',status:'unknown',reason:'targeted queries do not apply to this distribution: its advisories are taken in bulk'}],warnings};
 const repo=opts.repository || createCacheRepository(opts.cacheDir),ns='system-osv-query:'+s.ecosystem,items=[],unique=new Map();let unknown=0;
 // A package is asked under each name its distribution's records are filed under (`names` of the
 // scope), each at its own version: an Azure Linux `ncurses-libs` under `ncurses` only, an AlmaLinux
 // or Rocky Linux one under `ncurses` and `ncurses-libs`, the two names the bulk path reads. A
 // distribution not described asks both; a dpkg or APK package keeps its source.
 for(const dep of inventory.packages||[]){
  const kind=s.names || (dep.manager==='dpkg'||dep.manager==='apk' ? 'source' : 'both');
  // OSV compares the version asked with the bounds as written: where they never state an epoch
  // (`epochless`), krb5 1:1.19.4-4.cm2 is asked as 1.19.4-4.cm2, the comparison the bulk path makes;
  // where they leave out the release tag (`tag`), glibc 2.38-21.azl3 is asked as 2.38-21, which
  // "last_affected 2.38-21" covers. The answer is judged again as the bulk path judges it.
  const asked=version=>typeof version==='string' ? untagged(s.epochless ? version.replace(/^\d+:/,'') : version,s.tag) : version;
  const source={name:dep.sourceName,version:asked(dep.sourceVersion)},binary={name:dep.name,version:asked(dep.version)};
  // Without a source identity the bulk path still reads the records naming the binary, and calls
  // the package undetermined: so does this one. A distribution naming only sources has none to read.
  const wanted=kind==='source' ? [source] : dep.sourceName ? [source,binary] : [binary];
  if(wanted.some(q=>!q.name||!q.version||s.compare(q.version,q.version)!==0)){unknown++;continue;}
  const queries=[...new Map(wanted.map(q=>{const query={ecosystem:s.ecosystem,name:q.name,version:q.version};return [key(query),query];}))].map(([k,query])=>({k,query}));
  items.push({dep,queries});for(const {k,query} of queries)if(!unique.has(k))unique.set(k,query);
 }
 const {error,warnings:consulted}=await consultPackages(unique,repo,ns,opts);
 if(error)warnings.push(...consulted);
 for(const item of items){
  // A consultation older than --max-advisory-age is no answer (offline, or after a failed refresh).
  let tooOld=false;
  const entries=item.queries.map(({k,query})=>{const entry=repo.get(ns,k),saved=entry?.value?.complete && JSON.stringify(entry.value.query)===JSON.stringify(query);if(saved&&!withinMaxAge(entry.fetchedAt))tooOld=true;return saved && withinMaxAge(entry.fetchedAt) ? entry : null;});
  for(const entry of entries)if(entry && Number.isFinite(entry.fetchedAt) && entry.fetchedAt>0)oldest=Math.min(oldest??entry.fetchedAt,entry.fetchedAt);
  if(entries.some(entry=>!entry)){unknown++;unsaved++;if(tooOld)refused++;continue;}
  // Offline, saved consultations are taken as they are (stale or not), with their date.
  const stale=!opts.offline && entries.some(entry=>entry.stale);
  if(stale || (!opts.offline && !require('../cache/policy').refreshPolicy().noRefresh && entries.some(entry=>Date.now()-entry.fetchedAt>require('../cache/policy').DEFAULT_TTL_MS)))warnings.push('System OSV targeted consultation is stale');
  // A record answered for both names of a package is read once, with the entries of each answer: each
  // copy holds the entries of the names asked with it, duplicates included, as the archive has them.
  const records=new Map();
  for(const entry of entries)for(const record of entry.value.records){
   const held=records.get(record.id),affected=record.affected.map(trimmedBounds);
   if(!held){records.set(record.id,{...record,affected});continue;}
   const names=new Set(held.affected.map(a=>a?.package?.name));held.affected.push(...affected.filter(a=>!names.has(a?.package?.name)));
  }
  // Debian, Ubuntu and Alpine records give source versions: their packages are judged at the source
  // version asked. An RPM package is judged as the bulk path judges it, each name at its own version.
  const queryDep=item.dep.manager==='dpkg'||item.dep.manager==='apk' ? {...item.dep,version:item.queries[0].query.version} : item.dep;
  const result=await assessSystemInventory({distribution:inventory.distribution,packages:[queryDep]},{...opts,records:[...records.values()],complete:true});
  if(result.assessedPackages?.length && !stale){assessedPackages.push(item.dep);checkedAt.set(item.dep,Math.min(...entries.map(entry=>entry.fetchedAt)));}
  matches.push(...result.matches.map(match=>({...match,dep:item.dep})));unknown+=result.coverage[0]?.unknown||0;
 }
 const incomplete=unknown>0 || !!error || warnings.length>0;
 // Offline, packages without a saved (or a usable: --max-advisory-age) consultation are a limit of the saved data.
 const note=opts.offline && unsaved && !error && unknown===unsaved ? require('../cache/policy').savedDataNote(true,'system-osv',refused?'too-old':'missing') : {};
 if(note.savedData){note.savedData.count=unsaved;warnings.push({type:'source-unavailable',source:'system-osv',message:`System OSV: ${unsaved} package version(s) have no saved consultation${refused?` (${refused} older than --max-advisory-age, not used)`:''}.`,...note});}
 return {matches,assessedPackages,checkedAt,coverage:[{source:'system-osv-targeted',ecosystem:s.ecosystem,status:incomplete?'incomplete':'complete',result:incomplete?'indeterminate':matches.length?'affected':'no-match',scope:'consulted-package-versions',consulted:items.length,unknown,fetchedAt:oldest,...note}],warnings:[...new Set(warnings)]};
}
module.exports={assessTargetedSystemInventory,consultPackages,queryKey:key};
