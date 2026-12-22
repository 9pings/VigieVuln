'use strict';
// Alpine's tracker combines CPE rules and distro fix data. Its `fixed:false`
// rows are *possibly vulnerable*, not an Alpine affected verdict.
const crypto=require('node:crypto');
const {createCacheRepository}=require('../../cache/repository');
const {getCacheDir}=require('../../cache/directory');
const ORIGIN='https://security.alpinelinux.org';
const CVE=/^CVE-\d{4}-\d{4,}$/;
function key(kind,id){return `alpine-tracker-${kind}-${crypto.createHash('sha256').update(id).digest('hex')}`;}
function branch(distribution){const m=/^(\d+)\.(\d+)(?:\.\d+)?$/.exec(distribution?.versionId||'');return distribution?.id==='alpine'&&m?`${m[1]}.${m[2]}`:null;}
function packageUrl(name,version){if(!/^[a-z0-9][a-z0-9+_.-]*$/.test(name)||!/^[A-Za-z0-9][A-Za-z0-9+_.~-]*$/.test(version))throw Error('invalid Alpine source package identity');return `${ORIGIN}/srcpkg/${encodeURIComponent(name)}/${encodeURIComponent(version)}`;}
function cveId(url){try{const u=new URL(url);if(u.origin!==ORIGIN)return null;const m=/^\/vuln\/(CVE-\d{4}-\d{4,})$/.exec(u.pathname);return m?.[1]||null;}catch{return null;}}
// Tracker package indexes include historical rules for every release. Discard a
// rule only when a literal numeric bound excludes the installed upstream version.
// Complex upstream version schemes still need the tracker record.
function mayMatchRule(rule, sourceVersion) {
 const version = sourceVersion.replace(/-r\d+$/, '');
 const numeric = /^\d{1,9}(?:\.\d{1,9}){0,6}$/;
 if (!numeric.test(version)) return true;
 for (const side of ['minimumVersion', 'maximumVersion']) {
  const bound = rule[side], op = rule[side+'Op'];
  if (!numeric.test(bound) || !['==','<','<=','>','>='].includes(op)) continue;
  const parts=version.split('.').map(Number), other=bound.split('.').map(Number);
  // Equal prefixes with different lengths can have product-specific semantics.
  let diff=0;
  for (let i=0; i<Math.min(parts.length,other.length) && !diff; i++) diff=parts[i]-other[i];
  if (!diff && parts.length!==other.length) continue;
  if ((op==='==' && diff!==0) || (op==='<' && diff>=0) || (op==='<=' && diff>0) ||
      (op==='>' && diff<=0) || (op==='>=' && diff<0)) return false;
 }
 return true;
}
async function boundedJson(response,maxBytes){if(!response.body)throw Error('empty Alpine tracker response');const chunks=[];let n=0;for await(const chunk of response.body){n+=chunk.length;if(n>maxBytes)throw Error('Alpine tracker response exceeds configured limit');chunks.push(Buffer.from(chunk));}return JSON.parse(Buffer.concat(chunks).toString('utf8'));}
async function assessAlpineTracker(packages,distribution,options={}){
 const release=branch(distribution);if(!release)return {observations:[],coverage:{source:'alpine-tracker',execution:'not-applicable',reason:'Alpine release identity is unavailable.'},diagnostics:[]};
 const repo=options.cacheRepository||createCacheRepository(options.cacheDir||getCacheDir()),ttl=options.ttlMs??86400000,maxBytes=options.maxBytes??8*1024*1024,maxCves=options.maxCves??1000,concurrency=options.concurrency??6;
 if(![ttl,maxBytes,maxCves,concurrency].every(v=>Number.isSafeInteger(v)&&v>0))throw Error('invalid Alpine tracker limits');
 const groups=new Map(),diagnostics=[],observations=[],memo=new Map(),limit=require('p-limit')(concurrency);let unscoped=0;
 for(const p of packages||[]){if(p.manager!=='apk' || p.packageMetadata?.virtual)continue;if(!p.sourceName||!p.sourceVersion){unscoped++;continue;}try{packageUrl(p.sourceName,p.sourceVersion);}catch{unscoped++;continue;}const id=JSON.stringify([p.sourceName,p.sourceVersion]);if(!groups.has(id))groups.set(id,{name:p.sourceName,version:p.sourceVersion,packages:[]});groups.get(id).packages.push(p.name);}
 async function get(kind,id,url){const memoKey=kind+':'+id;if(memo.has(memoKey))return memo.get(memoKey);
  const promise=limit(async()=>{const k=key(kind,id),cached=repo.get('catalogue',k)?.value,age=Date.now()-(cached?.fetchedAt||0);
   // The tracker's 404 (no entry under that name) is saved like an entry: an offline replay states
   // it as the online scan did, instead of a missing observation.
   const notListed=()=>Object.assign(Error('Alpine tracker HTTP 404'),{status:404});
   // --max-advisory-age: an older entry is no answer, as if nothing were saved (asked again online).
   const policy=require('../../cache/policy'),usable=!!cached&&policy.withinMaxAge(cached.fetchedAt);
   // Offline, saved data missing or too old is a limit of the replay (savedData), not a failure.
   const unsaved=(message,state)=>Object.assign(Error(message),policy.savedDataNote(true,'alpine-tracker',state,state==='too-old'?cached.fetchedAt:null));
   if(options.offline){if((cached?.document||cached?.notListed)&&!usable)throw unsaved(policy.tooOld('Saved Alpine tracker entry',cached.fetchedAt),'too-old');if(cached?.document)return cached;if(cached?.notListed)throw notListed();throw unsaved('Alpine tracker observation is not cached','missing');}
   if((cached?.document||cached?.notListed)&&!cached.stale&&age>=0&&usable&&(age<ttl&&!policy.pastMaxAge(cached.fetchedAt,Date.now(),'alpine')||policy.reuseSaved(cached.fetchedAt,Date.now(),'alpine'))){if(cached.notListed)throw notListed();return cached;}
   const signal=options.signal?AbortSignal.any([options.signal,AbortSignal.timeout(options.timeoutMs??30000)]):AbortSignal.timeout(options.timeoutMs??30000);
   const type=kind==='package'?'package':'vulnerability',params=kind==='package'?{name:id}:{id};
   const response=await require('..').getResource('alpine',type,params,{fetcher:options.fetcher,signal,streaming:true,noStore:true});
   if(!response.ok){await response.body?.cancel();
    // A 404, or an absence the proxy remembers (HTTP 410, source_not_found): the tracker's answer.
    const absent=response.status===404||response.vigievulnFailure?.class==='source-not-found';
    if(absent){const proxy=require('..').hasProxyRoute(),stamp=Date.parse(response.headers?.get?.('x-fad-proxy-fetched-at')||''),valid=Number.isFinite(stamp)&&stamp>0&&stamp<=Date.now()+300000;
     if(!proxy||valid&&response.headers?.get?.('x-fad-proxy')!=='stale')repo.put('catalogue',k,{notListed:true,fetchedAt:proxy?stamp:Date.now(),stale:false,url});}
    if(absent)throw notListed();
    throw Object.assign(Error(`Alpine tracker HTTP ${response.status}`),{status:response.status});}
   const document=await boundedJson(response,maxBytes);
   if(document?.id!==url||!Array.isArray(kind==='package'?document.cpeMatch:document.state))throw Error('invalid Alpine tracker response');
   const proxy=require('..').hasProxyRoute(),stamp=Date.parse(response.headers?.get?.('x-fad-proxy-fetched-at')||''),valid=Number.isFinite(stamp)&&stamp>0&&stamp<=Date.now()+300000;
   const entry={document,fetchedAt:proxy?(valid?stamp:Date.now()):Date.now(),stale:proxy&&(!valid||response.headers?.get?.('x-fad-proxy')==='stale'),url};repo.put('catalogue',k,entry);return entry;
  });memo.set(memoKey,promise);return promise;
 }
 const indexes=await Promise.all([...groups.values()].map(async group=>{const sourceUrl=`${ORIGIN}/srcpkg/${encodeURIComponent(group.name)}`;try{const index=await get('package',group.name,sourceUrl);if(index.document?.id!==sourceUrl||!Array.isArray(index.document.cpeMatch))throw Error('invalid Alpine package index');return {group,sourceUrl,index};}catch(error){diagnostics.push({source:'alpine-tracker',code:error.status===404?'record-not-listed':options.offline?'cache-missing':'source-request-failed',reason:error.status===404?'No entry published by the Alpine tracker (HTTP 404); this does not establish absence of vulnerabilities.':error.message,...(error.savedData?{kind:error.kind,savedData:error.savedData}:{}),resources:[sourceUrl]});return null;}}));
 const work=[];let truncated=false;
 for(const index of indexes.filter(Boolean)){const {group,sourceUrl}=index,ids=[...new Set(index.index.document.cpeMatch.filter(m=>m.package===sourceUrl && mayMatchRule(m,group.version)).map(m=>cveId(m.vuln)).filter(Boolean))];for(const id of ids){if(work.length>=maxCves){truncated=true;break;}work.push({...index,id});}}
 await Promise.all(work.map(async({group,sourceUrl,index,id})=>{const url=`${ORIGIN}/vuln/${id}`;let entry;try{entry=await get('vulnerability',id,url);if(entry.document?.id!==url||!Array.isArray(entry.document.state))throw Error('invalid Alpine vulnerability record');}catch(error){diagnostics.push({source:'alpine-tracker',code:error.status===404?'record-not-listed':options.offline?'cache-missing':'source-request-failed',reason:error.status===404?'No entry published by the Alpine tracker (HTTP 404); this does not establish absence of vulnerabilities.':error.message,...(error.savedData?{kind:error.kind,savedData:error.savedData}:{}),resources:[url]});return;}
  const expectedVersion=packageUrl(group.name,group.version),states=entry.document.state.filter(s=>s.packageVersion===expectedVersion&&typeof s.repo==='string'&&s.repo.startsWith(`${release}-`)&&typeof s.fixed==='boolean');
  const scoped=options.alpineRepository?states.filter(s=>s.repo===`${release}-${options.alpineRepository}`):states,statuses=new Set(scoped.map(s=>s.fixed?'fixed':'possible')),status=statuses.size===1?[...statuses][0]:'unknown';
  observations.push({id,source:'alpine-tracker',status,sourceName:group.name,sourceVersion:group.version,distribution:{id:'alpine',versionId:distribution.versionId,branch:release},repository:options.alpineRepository||null,repositoryVerified:!!options.alpineRepository,packages:[...new Set(group.packages)],sourceUrl:url,packageUrl:sourceUrl,observedAt:new Date(entry.fetchedAt).toISOString(),stale:!!entry.stale||!!index.stale,states:scoped.map(s=>({repo:s.repo,fixed:s.fixed,sourceUrl:s.id||null})),scope:'source-package',advisoryVerdict:false});
 }));
 observations.sort((a,b)=>a.sourceName.localeCompare(b.sourceName)||a.id.localeCompare(b.id));
 if(truncated)diagnostics.push({source:'alpine-tracker',code:'request-limit',reason:`Alpine tracker candidate limit ${maxCves} reached.`,resources:[]});
 // Offline, saved data that is used is not reported stale: the replay states the date of its data.
 const notListed=diagnostics.filter(d=>d.code==='record-not-listed').length,missing=diagnostics.filter(d=>!['request-limit','record-not-listed'].includes(d.code)).length,stale=options.offline?0:observations.filter(o=>o.stale).length,incomplete=!!(missing||truncated||unscoped||stale);
 // Saved data missing or too old offline (and nothing else) leaves the check open as a limit.
 const saved=diagnostics.filter(d=>d.savedData),onlySaved=options.offline&&missing>0&&saved.length===missing&&!truncated&&!unscoped;
 const dates=observations.map(o=>Date.parse(o.observedAt)).filter(Number.isFinite),oldest=dates.length?Math.min(...dates):null;
 const savedData=onlySaved?require('../../cache/policy').savedDataNote(true,'alpine-tracker',saved.some(d=>d.savedData.state==='too-old')?'too-old':'missing',saved.map(d=>d.savedData.fetchedAt).filter(Number.isFinite).sort((a,b)=>a-b)[0]??null):null;
 return {observations,coverage:{source:'alpine-tracker',execution:incomplete?'partial':'completed',result:incomplete?'indeterminate':'consulted',scope:'cpe-candidates',...(!missing&&!truncated&&!stale?{affectsCompleteness:false}:{}),...(savedData||{}),...(oldest!=null?{fetchedAt:oldest}:{}),notListed,packages:groups.size,candidates:work.length,missing,unscoped,stale,reason:incomplete?[missing && (savedData?missing+' tracker entries not usable from saved data: '+[...new Set(saved.map(d=>d.reason))].join('; '):missing+' tracker requests failed'),truncated && 'candidate budget reached',unscoped && unscoped+' package identities outside the tracker namespace',stale && stale+' stale observations'].filter(Boolean).join(', '):'Consulted Alpine tracker rules for the installed source versions.'},diagnostics};
}
module.exports={assessAlpineTracker};
