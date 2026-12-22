'use strict';
const {createHash}=require('node:crypto');
const {calendarDate}=require('../../system-inventory/android/properties');
const SOURCE='android-security-updates',NAMESPACE=SOURCE+':v1',TTL=4*3600000,MAX_BYTES=4*1024*1024;
const plain=value=>!!value&&typeof value==='object'&&!Array.isArray(value);
const parseJson=bytes=>JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes));
function demand(ok,reason){if(!ok)throw Error('Invalid Android feed: '+reason);}
function strings(value,pattern,max=10000){return Array.isArray(value)&&value.length>0&&value.length<=max&&value.every(v=>typeof v==='string'&&v.length<=200&&pattern.test(v));}
function projectFeed(body){
 demand(plain(body)&&plain(body.vulnerabilities),'missing vulnerabilities');
 demand(Object.keys(body).every(k=>['vulnerabilities','kernel_lts_versions','projection'].includes(k)),'unsupported document fields');
 const entries=Object.entries(body.vulnerabilities);demand(entries.length>0&&entries.length<=2000,'patch date count');
 let rejected=body.projection?.rejected??0,read=0;
 demand(Number.isSafeInteger(rejected)&&rejected>=0&&rejected<=100000,'rejected count');
 const priorUnknown=body.projection?.indeterminateCves??[];
 demand(Array.isArray(priorUnknown)&&priorUnknown.length<=100000&&priorUnknown.every(id=>typeof id==='string'&&/^CVE-\d{4}-\d{4,}$/.test(id)),'indeterminate CVE set');
 const indeterminateCves=new Set(priorUnknown);
 const reject=group=>{rejected++;if(strings(group?.cve_identifiers,/^CVE-\d{4}-\d{4,}$/))for(const id of group.cve_identifiers)indeterminateCves.add(id);};
 const vulnerabilities={};
 for(const [date,groups] of entries){
  if(!calendarDate(date)||!Array.isArray(groups)){if(Array.isArray(groups)){demand(groups.length<=1000,'group count');for(const group of groups)reject(group);}else rejected++;continue;}
  demand(groups.length<=1000,'group count');const rows=[];
  for(const group of groups){
   demand(++read<=100000,'record count');
   // This feed publishes fixing levels, not arbitrary OSV intervals. An extension carrying
   // withdrawals or range semantics must not silently become the familiar simple rule.
   if(!plain(group)||Object.keys(group).some(k=>!['cve_identifiers','asb_identifiers','severity','components'].includes(k))||
    !strings(group.cve_identifiers,/^CVE-\d{4}-\d{4,}$/)||!strings(group.asb_identifiers,/^ASB-[A-Za-z0-9_-]+$/)||
    !strings(group.components,/^[a-z][a-z0-9._-]*$/,100)||!['critical','high','moderate','low'].includes(group.severity)){
    reject(group);continue;
   }
   rows.push({cve_identifiers:[...new Set(group.cve_identifiers)],asb_identifiers:[...new Set(group.asb_identifiers)],severity:group.severity,components:[...new Set(group.components)]});
  }
  vulnerabilities[date]=rows;
 }
 demand(Object.keys(vulnerabilities).length>0,'no valid patch dates');
 // Kernel LTS lists are not per-CVE applicability evidence and are deliberately omitted.
 demand(indeterminateCves.size<=100000,'indeterminate CVE count');
 return {vulnerabilities,projection:{rejected,indeterminateCves:[...indeterminateCves].sort()}};
}
async function readFeed(response,limit=MAX_BYTES,signal){
 if(!response.ok){await response.body?.cancel();throw Error(`Android feed HTTP ${response.status}`);}
 if(!response.body)throw Error('Empty Android feed');
 if(Number(response.headers.get('content-length'))>limit){await response.body.cancel();throw Error('Android feed exceeds byte limit');}
 const chunks=[];let size=0;
 for await(const chunk of response.body){signal?.throwIfAborted();size+=chunk.length;if(size>limit)throw Error('Android feed exceeds byte limit');chunks.push(chunk);}
 signal?.throwIfAborted();const bytes=Buffer.concat(chunks,size);
 return {data:projectFeed(parseJson(bytes)),sha256:createHash('sha256').update(bytes).digest('hex')};
}
function createSource(options={}){
 const repo=options.cacheRepository||require('../../cache/repository').createCacheRepository(options.cacheDir||require('../../cache/directory').getCacheDir());
 const router=require('..'),origin=router.resourceOrigin();
 return {async feed(sdk){
  require('./index').build('sdk-feed',{sdk});
  const key='sdk:'+sdk,issues=[];let saved=null,failure=null,refreshed=false;
  try{
   saved=repo.get(NAMESPACE,key)?.value;
   if(saved&&(!options.offline&&saved.origin!==origin))saved=null;
   if(saved){saved={...saved,data:projectFeed(saved.data)};demand(saved.sdk===sdk,'cached SDK scope');}
  }catch(error){saved=null;issues.push(error.message);}
  const policy=require('../../cache/policy'),readFailed=issues.length>0;let refused=null;
  // --max-advisory-age: a feed older than the bound is no answer, as if nothing were saved.
  const bound=()=>{if(saved&&!policy.withinMaxAge(saved.fetchedAt)){refused=saved.fetchedAt;saved=null;}};
  bound();
  const now=Date.now(),fresh=saved&&!saved.stale&&saved.fetchedAt>0&&saved.fetchedAt<=now&&(now-saved.fetchedAt<TTL&&!policy.pastMaxAge(saved.fetchedAt,now,'android')||policy.reuseSaved(saved.fetchedAt,now,'android'));
  if(!options.offline&&(!fresh||options.refresh||options.forceUpdate)){
   try{
    const signal=options.signal?AbortSignal.any([options.signal,AbortSignal.timeout(options.timeoutMs??30000)]):AbortSignal.timeout(options.timeoutMs??30000);
    const response=await router.getResource('android','sdk-feed',{sdk},{fetcher:options.fetcher,streaming:true,noStore:true,forceRefresh:true,signal});
    const parsed=await readFeed(response,MAX_BYTES,signal),proxy=router.hasProxyRoute();
    const stamp=Date.parse(response.headers.get('x-fad-proxy-fetched-at')||''),valid=Number.isFinite(stamp)&&stamp>0&&stamp<=Date.now();
    const stale=response.headers.get('x-fad-proxy')==='stale'||proxy&&!valid;
    const sourceHash=response.headers.get('x-vigievuln-source-sha256');
    saved={...parsed,sdk,origin,fetchedAt:proxy?(valid?stamp:0):Date.now(),stale,
     sourceSha256:/^[a-f0-9]{64}$/.test(sourceHash||'')?sourceHash:proxy?null:parsed.sha256,
     validators:{etag:response.headers.get('etag'),lastModified:response.headers.get('last-modified')},
     staleReason:stale?'Relay feed is stale or its retrieval time is unavailable':null};
    repo.put(NAMESPACE,key,saved,{fetchedAt:saved.fetchedAt,stale});repo.delete(NAMESPACE,'failure:'+key);refreshed=true;
   }catch(error){
    if(options.signal?.aborted)throw error;failure=error.message;
    repo.put(NAMESPACE,'failure:'+key,{origin,reason:failure});
    if(saved){saved={...saved,stale:true,staleReason:failure};repo.put(NAMESPACE,key,saved,{fetchedAt:saved.fetchedAt||0,stale:true});}
   }
  }
  bound();if(!saved&&refused!=null)issues.push(policy.tooOld('Saved Android security bulletin feed',refused));
  // A cache read failure, a missing feed and rejected records are failures; so is data that is not
  // current after this run tried to refresh it. An offline replay of saved data states its date:
  // the user chose the saved data, and an earlier refresh failure is information on that data.
  // Offline, a feed missing, too old or undated is a limit of the replay (savedData), not a failure.
  const failures=[...issues];let savedNote=null;
  if(options.offline){const prior=repo.get(NAMESPACE,'failure:'+key)?.value;if(prior&&(!saved||prior.origin===saved.origin))failure=prior.reason;}
  if(failure){issues.push(failure);if(!options.offline)failures.push(failure);}
  if(saved?.staleReason&&!issues.includes(saved.staleReason)){issues.push(saved.staleReason);if(!options.offline)failures.push(saved.staleReason);}
  const undated=saved&&(!Number.isFinite(saved.fetchedAt)||saved.fetchedAt<=0||saved.fetchedAt>Date.now());
  if(saved&&(undated||Date.now()-saved.fetchedAt>=TTL&&!policy.reuseSaved(saved.fetchedAt)||saved.stale)&&(!options.offline||undated)){
   issues.push('Feed freshness is not established');
   // Saved data without a trustworthy date is not current data, offline or not.
   if(options.offline)savedNote=policy.savedDataNote(true,SOURCE,'stale',null);else failures.push('Feed freshness is not established');
  }
  if(!saved){issues.push('No Android SDK feed available');if(options.offline&&!readFailed)savedNote=policy.savedDataNote(true,SOURCE,refused!=null?'too-old':'missing',refused);else failures.push('No Android SDK feed available');}
  if(saved?.data.projection.rejected){const rejected=`${saved.data.projection.rejected} feed record(s) rejected`;issues.push(rejected);failures.push(rejected);}
  const current=saved&&Number.isFinite(saved.fetchedAt)&&saved.fetchedAt>0&&saved.fetchedAt<=Date.now()&&Date.now()-saved.fetchedAt<TTL;
  return {data:saved?.data??null,issues,failures:[...new Set(failures)],savedData:!!saved&&!refreshed,...(savedNote?{savedNote}:{}),consulted:saved?{source:SOURCE,sdk,url:require('./index').build('sdk-feed',{sdk}).url,
   fetchedAt:saved.fetchedAt,sha256:saved.sha256,sourceSha256:saved.sourceSha256,validators:saved.validators,stale:!!saved.stale||!current,partial:saved.data.projection.rejected>0}:null};
 }};
}
module.exports={SOURCE,NAMESPACE,projectFeed,parseJson,readFeed,createSource};
