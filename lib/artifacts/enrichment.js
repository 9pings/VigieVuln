'use strict';
// Enrichment adds independent risk evidence; it never changes OS advisory verdicts.
const {createCacheRepository}=require('../cache/repository');
const {getCacheDir}=require('../cache/directory');
function cveIds(match){return [...new Set([match.cve?.id,...(match.cve?.aliases||[]),...(match.cve?.upstream||[])].filter(id=>/^CVE-\d{4}-\d{4,}$/i.test(id||'')))];}
function cveId(match){return cveIds(match)[0]||null;}
function relationship(cve,id){return cve.id===id || (cve.aliases||[]).includes(id) ? 'identity' : 'upstream';}
function proxies(matches){
 const ids=new Set(matches.flatMap(cveIds));
 return [...ids].map(id=>({cve:{id}}));
}
// --max-advisory-age bounds saved observations read offline: older ones are no answer.
function withinMaxAge(at){const policy=require('../cache/policy');return !policy.refreshPolicy().maxAgeMs || policy.usableAge(at);}
// Offline the saved data is taken as it is: used data is no warning, missing or refused data (--max-advisory-age)
// a limit with its date (policy.savedDataNote), never a failure. Online nothing is added.
function savedData(offline,source,state,fetchedAt,count){const note=require('../cache/policy').savedDataNote(offline,source,state,fetchedAt);return note.savedData?{...note,savedData:{...note.savedData,count}}:note;}
const oldest=dates=>{const valid=dates.filter(at=>Number.isFinite(at)&&at>0);return valid.length?Math.min(...valid):null;};
function cveEvidence(cve,id){if(!Array.isArray(cve.cveEvidence))cve.cveEvidence=[];let value=cve.cveEvidence.find(x=>x.id===id);if(!value){value={id};cve.cveEvidence.push(value);}return value;}
// Hosted proxies offer a targeted KEV operation. Persist both positive and
// negative observations so an air-gapped replay does not need a global catalog.
async function enrichKevCopies(copies,opts){
 const repo=createCacheRepository(opts.cacheDir||getCacheDir()),wanted=[...new Set(copies.map(m=>m.cve.id))];
 const targeted=repo.get('catalogue','kev-targeted')?.value || {entries:{}};
 const hosted=opts.hostedProxy ?? require('../providers').hasHostedProxy();let failure=null;
 if(hosted && !opts.offline){
  try{
   for(let i=0;i<wanted.length;i+=100){
    const group=wanted.slice(i,i+100),res=await require('../providers').getResource('kev','cves',{ids:group},{fetcher:opts.fetcher,noStore:true,streaming:true});
    if(!res.ok)throw Error(`KEV HTTP ${res.status}`);const body=await res.json();if(!Array.isArray(body?.items))throw Error('invalid KEV response');
    const seen=new Map();for(const row of body.items){if(!row || !group.includes(row.cve) || seen.has(row.cve) || !Object.hasOwn(row,'kev') || (row.kev!=null && (typeof row.kev!=='object'||Array.isArray(row.kev))))throw Error('invalid KEV record');seen.set(row.cve,row.kev||null);}
    if(seen.size!==group.length)throw Error('incomplete KEV response');
    const stamp=Date.parse(res.headers?.get?.('x-fad-proxy-fetched-at')||'');const fetchedAt=Number.isFinite(stamp)&&stamp>0&&stamp<=Date.now()+300000?stamp:null,stale=fetchedAt===null || res.headers?.get?.('x-fad-proxy')==='stale';
    for(const id of group)targeted.entries[id]={item:seen.get(id)||null,fetchedAt,stale};
    require('../cache/json').saveShared(repo,'catalogue','kev-targeted',targeted,{fetchedAt:Date.now()});
   }
  }catch(error){failure=`KEV targeted lookup failed: ${error.message}`;}
 }else if(!opts.offline)await require('../providers/kev/enrich').enrichKev(copies,{...opts,hostedProxy:false});
 else await require('../providers/kev/enrich').enrichKev(copies,{...opts,offline:true});
 const bulk=repo.get('catalogue','kev')?.value,hasBulk=!!bulk?.body?.byId && typeof bulk.body.byId==='object' && (!opts.offline || withinMaxAge(bulk._fetchedAt));let missing=0,stale=0;
 const refused=opts.offline && !hasBulk && bulk?.body?.byId && !withinMaxAge(bulk._fetchedAt) ? [bulk._fetchedAt] : [];
 for(const copy of copies){const saved=targeted.entries[copy.cve.id];if(saved && (opts.offline||hosted) && (!opts.offline || withinMaxAge(saved.fetchedAt)) && (!hasBulk || hosted || saved.fetchedAt >= bulk._fetchedAt)){
   // Offline, a saved observation is used as it is, whatever its age (its date is in the data-source table).
   if(!opts.offline && (saved.stale || !Number.isFinite(saved.fetchedAt) || saved.fetchedAt<=0 || saved.fetchedAt>Date.now()+300000))stale++;const item=saved.item;delete copy.cve.kev;if(item)require('../providers/kev/enrich').applyKevEntry(copy.cve,item);
  }else if(!hasBulk){missing++;if(opts.offline && saved && !withinMaxAge(saved.fetchedAt))refused.push(saved.fetchedAt);}
 }
 const tooOld=refused.length>0,at=oldest(refused);
 // The date of what answered, for the verification (lib/freshness/record.js).
 if(!failure && !missing){const dates=copies.map(c=>targeted.entries[c.cve.id]?.fetchedAt).filter(Number.isFinite);require('../freshness/record').checked('kev',hasBulk && !hosted ? bulk._fetchedAt : dates.length ? Math.min(...dates) : null);}
 return {complete:!failure && !missing && !stale,...(missing?savedData(opts.offline,'kev',tooOld?'too-old':'missing',at,missing):{}),reason:failure || (missing?`${tooOld?require('../cache/policy').tooOld('The saved CISA KEV data',at)+'; ':''}CISA KEV membership could not be checked for ${missing} distinct CVE(s)${opts.offline ? ' using the offline cache' : ''}.`:`KEV observations stale for ${stale} eligible CVE(s).`)};
}

const enrichmentAdapters=[
 {id:'kev',async run(matches,opts){const copies=proxies(matches);if(!copies.length)return {complete:true,notApplicable:true,reason:'No eligible CVE identifier.'};const state=await enrichKevCopies(copies,opts);const byId=new Map(copies.map(x=>[x.cve.id,x]));for(const m of matches){for(const id of cveIds(m)){const item=byId.get(id)?.cve;if(item?.kev){const record=cveEvidence(m.cve,id);for(const key of ['kev','kevDateAdded','kevDueDate','kevRansomware','kevVendor','kevProduct','kevName'])if(item[key]!==undefined)record[key]=item[key];}}const hit=cveIds(m).map(id=>byId.get(id)).find(x=>x?.cve.kev);if(hit?.cve.kev){m.cve.kev=true;m.cve.kevDateAdded=hit.cve.kevDateAdded;m.cve.kevDueDate=hit.cve.kevDueDate;m.cve.kevRansomware=hit.cve.kevRansomware;for(const key of ['kevVendor','kevProduct','kevName'])if(hit.cve[key]!==undefined)m.cve[key]=hit.cve[key];m.cve.kevEvidence={source:'kev',id:hit.cve.id,relationship:relationship(m.cve,hit.cve.id)};}}return state;}},
 {id:'epss',async run(matches,opts){const copies=proxies(matches);if(!copies.length)return {complete:true,notApplicable:true,reason:'No eligible CVE identifier.'};let failure;await require('../providers/epss/enrich').enrichEpss(copies,{...opts,onEpssFailure:reason=>{failure=reason;}});const cache=createCacheRepository(opts.cacheDir||getCacheDir()).get('catalogue','epss')?.value;const byId=new Map(copies.map(x=>[x.cve.id,x]));for(const m of matches){for(const id of cveIds(m)){const item=byId.get(id)?.cve;if(item?.epssScore!=null || item?.epssPercentile!=null){const record=cveEvidence(m.cve,id);if(item.epssScore!=null)record.epssScore=item.epssScore;if(item.epssPercentile!=null)record.epssPercentile=item.epssPercentile;}}const hit=cveIds(m).map(id=>byId.get(id)).filter(Boolean).sort((a,b)=>(b.cve.epssScore??-1)-(a.cve.epssScore??-1))[0];if(hit?.cve.epssScore!=null){m.cve.epssScore=hit.cve.epssScore;m.cve.epssEvidence={source:'epss',id:hit.cve.id,relationship:relationship(m.cve,hit.cve.id)};}if(hit?.cve.epssPercentile!=null)m.cve.epssPercentile=hit.cve.epssPercentile;}const usable=!opts.offline || withinMaxAge(cache?.meta?.fetchedAt),missing=copies.filter(m=>!usable || !Object.hasOwn(cache?.entries||{},m.cve.id)).length;
  // As KEV: scores the proxy served from saved data after a failed refresh (or undated) are stale observations
  // online; offline the saved scores are used as they are.
  const staleDates=copies.map(m=>cache?.entries?.[m.cve.id]).filter(e=>e?.stale).map(e=>e.fetchedAt).filter(Number.isFinite).sort((a,b)=>a-b),stale=opts.offline?0:copies.filter(m=>cache?.entries?.[m.cve.id]?.stale).length;
  const tooOld=!usable && Object.keys(cache?.entries||{}).length>0,at=tooOld?cache.meta?.fetchedAt:null;
  return {complete:!failure && !missing && !stale,...(missing?savedData(opts.offline,'epss',tooOld?'too-old':'missing',at,missing):{}),reason:failure || (missing?`${tooOld?require('../cache/policy').tooOld('The saved set of FIRST EPSS scores',at)+'; ':''}FIRST EPSS queries for ${missing} distinct CVE(s) are absent from the auditor cache.`:`FIRST EPSS observations stale for ${stale} distinct CVE(s)${staleDates.length?` (from ${new Date(staleDates[0]).toISOString().slice(0,10)})`:' (collection date unknown)'}.`)};}},
 {id:'nvd',async run(matches,opts){
  const copies=proxies(matches).map(m=>({...m,cve:{id:m.cve.id,severity:'UNKNOWN'}}));if(!copies.length)return {complete:true,notApplicable:true,reason:'No eligible CVE identifier.'};
  const nvd=require('../providers/nvd/enrich'),absent=new Set(),failures=[];
  const native=new Map(matches.filter(m=>m.cve?.nvdRecordEvidence?.status==='available' && m.cve.description).map(m=>[m.cve.id,m.cve]));
  for(const copy of copies){const record=native.get(copy.cve.id);if(record && (opts.offline || !record.nvdRecordEvidence.stale)){copy.cve={...record};copy.source='nvd';}}
  await nvd.enrichMatches(copies.filter(copy=>!copy.source),{...opts,onAbsent:id=>absent.add(id),onFailure:(id,reason)=>failures.push({id,reason}),onProgress:(completed,total)=>opts.onEnrichmentProgress?.({source:'nvd',completed,total})});
  for(const copy of copies){
   const record=native.get(copy.cve.id);
   if(record && copy.cve.nvdRecordEvidence?.status==='unavailable'){copy.cve={...record};copy.source='nvd';}
  }
  if(opts.offline)for(const copy of copies)if(!copy.source && nvd.hasCachedAbsence(copy.cve.id,{cacheDir:opts.cacheDir,offline:true}))absent.add(copy.cve.id);
  const byId=new Map(copies.map(x=>[x.cve.id,x]));
  for(const m of matches){
   const ids=cveIds(m), enriched=ids.map(id=>byId.get(id)).filter(x=>x?.source?.split('+').includes('nvd'));
   for(const id of ids){const evidence=byId.get(id)?.cve?.nvdRecordEvidence;if(evidence)cveEvidence(m.cve,id).nvdRecordEvidence=evidence;}
   const records=enriched.map(x=>({id:x.cve.id,relationship:relationship(m.cve,x.cve.id),severity:x.cve.severity||null,score:x.cve.score??null,
    cvssVector:x.cve.cvssVector||null,cvssVersion:x.cve.cvssVersion||null,description:x.cve.description||null,
    cwes:x.cve.cwes||[],references:x.cve.nvdRefs||x.cve.references||[],published:x.cve.published||null,...(x.cve.nvdVulnStatus ? {vulnStatus:x.cve.nvdVulnStatus} : {}),modified:x.cve.modified||null}));
   if(records.length){m.cve.nvdEvidence={...records[0],records};const sources=new Set(String(m.source||'').split('+').filter(Boolean));sources.add('nvd');m.source=[...sources].sort().join('+');}
   // A single explicitly related CVE can fill missing display metadata without
   // changing the distribution's advisory identity or affected/fixed verdict.
   // Multi-CVE advisories retain separate records and never acquire a made-up
   // aggregate severity or score.
   if(ids.length===1 && enriched.length===1){
    const item=enriched[0].cve;let riskFilled=false;
    if(item.nvdVulnStatus==='Rejected' && m.cve.id===item.id){
     m.suppressed=true;m.suppressedReason='CVE identifier rejected by its assigning authority (NVD record).';
    }
    if((!m.cve.severity || String(m.cve.severity).toUpperCase()==='UNKNOWN') && item.severity && item.severity!=='UNKNOWN'){
     m.cve.severity=item.severity; m.cve.severitySource='nvd'; riskFilled=true;
    }
    if(m.cve.score==null && typeof item.score==='number' && Number.isFinite(item.score)){m.cve.score=item.score;m.cve.scoreSource='nvd';riskFilled=true;}
    if(riskFilled)m.cve.riskEvidence={source:'nvd',id:item.id,relationship:relationship(m.cve,item.id)};
    if(!require('../findings/cve-record-coverage').usableText(m.cve.description) && item.description)m.cve.description=item.description;
    if(!m.cve.cvssVector && item.cvssVector)m.cve.cvssVector=item.cvssVector;
    if(!m.cve.cvssVersion && item.cvssVersion)m.cve.cvssVersion=item.cvssVersion;
    if(!m.cve.cwes?.length && item.cwes?.length)m.cve.cwes=item.cwes;
    if(!m.cve.nvdRefs?.length && item.nvdRefs?.length)m.cve.nvdRefs=item.nvdRefs;
    if(!m.cve.published && item.published)m.cve.published=item.published;
    if(!m.cve.modified && item.modified)m.cve.modified=item.modified;
   }
  }
  const complete=matches.every(m=>cveIds(m).every(id=>absent.has(id)||m.cve.nvdEvidence?.records.some(record=>record.id===id)));
  const fetchedAt=nvd.oldestRecordAt(copies.filter(copy=>copy.source?.split('+').includes('nvd') || absent.has(copy.cve.id)).map(copy=>copy.cve.id),{cacheDir:opts.cacheDir,offline:!!opts.offline});
  // Offline, records not saved (or older than --max-advisory-age) are a limit: their evidence says which (nvd/enrich.js).
  const unsaved=opts.offline?copies.filter(copy=>!copy.source?.split('+').includes('nvd') && !absent.has(copy.cve.id)).map(copy=>copy.cve.nvdRecordEvidence?.savedData||{state:'missing'}):[],refused=unsaved.filter(x=>x.state==='too-old');
  return {complete,...(fetchedAt?{fetchedAt}:{}),...(!complete && unsaved.length?savedData(true,'nvd',refused.length?'too-old':'missing',oldest(refused.map(x=>x.fetchedAt)),unsaved.length):{}),result:copies.every(copy=>absent.has(copy.cve.id))?'no-match':undefined,reason:failures.length?`NVD lookup failed: ${[...new Set(failures.map(f=>f.reason))].join('; ')} (${failures.length} CVE(s)).`:`${refused.length?require('../cache/policy').tooOld(`${refused.length} saved NVD record(s)`,oldest(refused.map(x=>x.fetchedAt)))+'; ':''}NVD metadata unavailable for some eligible CVEs.`};
 }},
];
// The date of the data a source gave (the provenance table of the report): the adapter's own, else the date the
// source recorded for the verification during this scan (lib/freshness/record.js).
function dataDate(result,id){
 const at=Number.isFinite(result?.fetchedAt) && result.fetchedAt>1 ? result.fetchedAt : require('../freshness/record').scopes().find(s=>s.source===id)?.at;
 return Number.isFinite(at) && at>1 ? {fetchedAt:at} : {};
}
async function enrichArtifactFindings(matches,opts={}) {
 const registry=opts.enrichmentAdapters||enrichmentAdapters;if(!Array.isArray(registry)||registry.some(a=>!a||typeof a.id!=='string'||typeof a.run!=='function'))throw Error('Invalid enrichment adapter registry');
 const selected=opts.enrich || ['nvd','kev','epss','gcve','euvd','certfr'];if(!Array.isArray(selected))throw Error('Invalid enrichment selection');
 const coverage=[],warnings=[];
 const european=opts.europeanAdapters || require('../findings/enrichment').europeanAdapters;
 const europeanIds=new Set(european.map(a=>a.id));
 for(const id of selected.filter(id=>!europeanIds.has(id))){if(opts[id]===false){const reason=`${id} is excluded by the selected source profile.`;coverage.push({capability:'sources',collector:id,execution:'not-applicable',result:'not-consulted',expected:false,reason});continue;}const adapter=registry.find(a=>a.id===id);if(!adapter)throw Error(`Unknown enrichment adapter ${id}`);const startedAt=Date.now();try{opts.onEnrichmentProgress?.({source:id,completed:0,total:matches.length});const result=await adapter.run(matches,opts);opts.onEnrichmentProgress?.({source:id,completed:matches.length,total:matches.length});if(!result||typeof result.complete!=='boolean')throw Error('Invalid enrichment result');coverage.push({capability:'sources',collector:id,execution:result.notApplicable?'not-applicable':result.complete?'completed':'partial',result:result.notApplicable?'not-applicable':result.complete?(result.result||'available'):'indeterminate',...dataDate(result,id),...(result.notApplicable?{expected:false,reason:result.reason}:!result.complete?{reason:result.reason}:{}),...(!result.complete && result.savedData?{kind:result.kind,savedData:result.savedData}:{})});if(!result.complete)warnings.push({type:'source-unavailable',capability:'sources',source:id,message:result.reason||`${id} unavailable`,...(result.savedData?{kind:result.kind,savedData:result.savedData}:{})});}catch(e){coverage.push({capability:'sources',collector:id,execution:'partial',result:'indeterminate',reason:e.message});warnings.push({type:'source-unavailable',capability:'sources',source:id,message:`${id}: ${e.message}`});}coverage.at(-1).durationMs=Date.now()-startedAt;}
 const selectedEuropean=european.filter(a=>selected.includes(a.id) || (a.parent && selected.includes(a.parent)));
 if(selectedEuropean.length){const result=await require('../findings/enrichment').enrichEuropeanFindings(matches,{...opts,europeanAdapters:selectedEuropean});coverage.push(...result.coverage);warnings.push(...result.warnings);}
 return {coverage,warnings};
}
module.exports={enrichArtifactFindings,enrichmentAdapters,cveId};
