'use strict';
const {createHash}=require('node:crypto');
const {createCacheRepository}=require('../../cache/repository');
const {getCacheDir}=require('../../cache/directory');
const SOURCE='msrc-security-updates',NAMESPACE=SOURCE+':v2';
// A projection records the rule that counted its omitted records. Rule 3 counts only records that may carry a
// Windows security update; a projection counted by an earlier rule (none recorded is rule 2) is not reused when
// it counted omissions: without any, both rules give the same projection.
const PROJECTION_RULE=3;
const earlierRule=data=>!!data?.Projection&&data.Projection.rule<PROJECTION_RULE&&data.Projection.skippedVulnerabilities>0;
const plain=x=>!!x && typeof x==='object' && !Array.isArray(x);
const text=x=>typeof x==='string';
const windowsProduct=name=>/^Windows (?:Server\b|\d+(?:\.\d+)?\b|Vista\b|XP\b|RT\b|Embedded\b)/i.test(name);
const version=x=>text(x) && /^\d{1,10}(?:\.\d{1,10}){3}$/.test(x);
const family=x=>version(x)?x.split('.').slice(0,3).map(Number).join('.'):null;
const documentDate=value=>Date.parse(value+(/T[0-9:.]+$/.test(value)?'Z':''));
function compare(a,b){if(!version(a)||!version(b))return null;const x=a.split('.').map(Number),y=b.split('.').map(Number);for(let i=0;i<4;i++)if(x[i]!==y[i])return x[i]<y[i]?-1:1;return 0;}
function demand(ok,what){if(!ok)throw Error('Invalid MSRC '+what);}
function parseJson(bytes){return JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes));}
function compactScopes(items){
 const groups=new Map();
 for(const {ProductID,...fields} of items){
  const key=JSON.stringify(fields),prior=groups.get(key);
  if(!prior)groups.set(key,{...fields,...(ProductID?{ProductID:new Set(ProductID)}:{})});
  else if(!ProductID)delete prior.ProductID;
  else if(prior.ProductID)for(const id of ProductID)prior.ProductID.add(id);
 }
 return [...groups.values()].map(({ProductID,...fields})=>({...fields,...(ProductID?{ProductID:[...ProductID]}:{})}));
}
function projectIndex(body){
 demand(plain(body)&&Array.isArray(body.value)&&body.value.length>0&&body.value.length<=10000,'index');
 const ids=new Set(),urls=new Set(),provider=require('./index');
 return {value:body.value.map(r=>{
  demand(plain(r)&&text(r.ID)&&r.ID.length>0&&r.ID.length<=100&&text(r.DocumentTitle)&&provider.revision(r.InitialReleaseDate)&&provider.revision(r.CurrentReleaseDate)&&provider.documentUrl(r.CvrfUrl),'index entry');
  demand(!ids.has(r.ID)&&!urls.has(r.CvrfUrl),'duplicate index entry');ids.add(r.ID);urls.add(r.CvrfUrl);
  return {ID:r.ID,Alias:text(r.Alias)?r.Alias:r.ID,DocumentTitle:r.DocumentTitle,InitialReleaseDate:r.InitialReleaseDate,CurrentReleaseDate:r.CurrentReleaseDate,CvrfUrl:r.CvrfUrl};
 }).sort((a,b)=>Date.parse(b.InitialReleaseDate)-Date.parse(a.InitialReleaseDate)||a.ID.localeCompare(b.ID))};
}
function projectProducts(tree){
 demand(Array.isArray(tree?.FullProductName),'product tree');
 const products=[],ids=new Set();
 for(const p of tree.FullProductName){demand(plain(p)&&text(p.ProductID)&&p.ProductID.length>0&&text(p.Value)&&!ids.has(p.ProductID),'product');ids.add(p.ProductID);if(windowsProduct(p.Value))products.push({ProductID:p.ProductID,Value:p.Value});}
 return products;
}
function vulnerabilityProjector(products){
 const windows=new Set(products.map(p=>p.ProductID)),vulnerabilities=[],cves=new Set();
 let skipped=0;
 const scoped=(items,kind)=>{
  demand(Array.isArray(items),kind);const out=[];
  for(const item of items){
   demand(plain(item)&&(item.ProductID==null||Array.isArray(item.ProductID)&&item.ProductID.every(text)),kind+' product scope');
   if(kind==='Remediations'&&!item.ProductID?.length){demand(Number.isInteger(item.Type)&&item.Type!==2,'security update product scope');continue;}
   const ProductID=item.ProductID?.length?item.ProductID.filter(id=>windows.has(id)):undefined;if(ProductID&&!ProductID.length)continue;
   const r=ProductID?{ProductID}:{};
   if(kind==='CVSSScoreSets'){
    demand(typeof item.BaseScore==='number'&&Number.isFinite(item.BaseScore)&&item.BaseScore>=0&&item.BaseScore<=10&&text(item.Vector),'CVSS score');Object.assign(r,{BaseScore:item.BaseScore,Vector:item.Vector});
   }else{
    demand(Number.isInteger(item.Type),'record type');r.Type=item.Type;
    if(item.Description!==undefined){demand(plain(item.Description)&&(item.Description.Value===undefined||text(item.Description.Value)),'description');r.Description=item.Description.Value===undefined?{}:{Value:item.Description.Value};}
    if(kind==='Remediations'){
     for(const key of ['SubType','URL','Supercedence','FixedBuild'])if(item[key]!=null){demand(text(item[key]),'remediation '+key);if(item[key])r[key]=item[key];}
     // Microsoft gives some fixes a "build" that is not one ("1.000" for an Internet Explorer rollup on a
     // Windows served by KB lists): such a remediation names no build to compare with.
     if(r.FixedBuild&&!version(r.FixedBuild))delete r.FixedBuild;
    }
   }
   out.push(r);
  }
  return compactScopes(out);
 };
 function add(v){
  try{
  demand(plain(v)&&text(v.CVE)&&/^[A-Za-z0-9][A-Za-z0-9._:-]{0,99}$/.test(v.CVE),'vulnerability identifier');
  demand(v.Title==null||plain(v.Title)&&(v.Title.Value==null||text(v.Title.Value)),'vulnerability title');
  const Remediations=scoped(v.Remediations,'Remediations'),Threats=scoped(v.Threats??[],'Threats'),CVSSScoreSets=scoped(v.CVSSScoreSets??[],'CVSSScoreSets');
  // Microsoft lists some CVE twice in one guide (Chromium ones, under two titles): the entries are one
  // vulnerability, and what the second adds for the Windows products joins the first.
  if(cves.has(v.CVE)){
   const first=vulnerabilities.find(x=>x.CVE===v.CVE);
   if(first)for(const [list,more] of [[first.Remediations,Remediations],[first.Threats,Threats],[first.CVSSScoreSets,CVSSScoreSets]]){const seen=new Set(list.map(x=>JSON.stringify(x)));for(const item of more)if(!seen.has(JSON.stringify(item)))list.push(item);}
   else if(Remediations.length)demand(false,'vulnerability repeated with other content');
   return;
  }
  demand(v.ReleaseDate==null||text(v.ReleaseDate),'release date');
  const CWE=v.CWE??[];demand(Array.isArray(CWE)&&CWE.every(c=>plain(c)&&text(c.ID)&&(c.Value==null||text(c.Value))),'CWE');
  const ReleaseDate=v.ReleaseDateSpecified===false||!v.ReleaseDate||v.ReleaseDate.startsWith('0001-')?null:v.ReleaseDate;
  demand(ReleaseDate===null||Number.isFinite(documentDate(ReleaseDate)),'release date');
  cves.add(v.CVE);
  // Global metadata alone does not establish Windows applicability.
  if(!Remediations.length&&!Threats.some(r=>r.ProductID?.length)&&!CVSSScoreSets.some(r=>r.ProductID?.length))return;
  vulnerabilities.push({CVE:v.CVE,Title:{Value:v.Title?.Value||v.CVE},ReleaseDate,CWE:CWE.map(c=>({ID:c.ID,...(c.Value ? {Value:c.Value} : {})})),Threats,CVSSScoreSets,Remediations});
  }catch(error){if(!error.message.startsWith('Invalid MSRC '))throw error;if(mayFixWindows(v))skipped++;}
 }
 // An unreadable record is an omission only if it may carry a Windows security update. Microsoft leaves stray
 // records in some guides, such as "CVE-2023-38039 mariner - do not use this one" (CBL-Mariner fixes only, beside
 // the real CVE-2023-38039 record) or an empty "CVE-2023-32002 - M": they cannot change a Windows assessment.
 function mayFixWindows(v){
  if(!plain(v)||!Array.isArray(v.Remediations))return true;
  return v.Remediations.some(r=>!plain(r)||!Number.isInteger(r.Type)||r.Type===2&&(!Array.isArray(r.ProductID)||!r.ProductID.length||r.ProductID.some(id=>!text(id)||windows.has(id))));
 }
 return {add,result:()=>({Vulnerability:vulnerabilities,skipped})};
}
function projectDocument(body){
 demand(plain(body)&&text(body.DocumentTitle?.Value)&&plain(body.DocumentTracking)&&Array.isArray(body.ProductTree?.FullProductName)&&Array.isArray(body.Vulnerability),'document structure');
 const tracking=body.DocumentTracking;
 demand(text(tracking.InitialReleaseDate)&&Number.isFinite(documentDate(tracking.InitialReleaseDate))&&text(tracking.CurrentReleaseDate)&&Number.isFinite(documentDate(tracking.CurrentReleaseDate)),'document dates');
 const products=projectProducts(body.ProductTree),projector=vulnerabilityProjector(products);
 let skipped=body.Projection?.skippedVulnerabilities??0;
 demand(Number.isSafeInteger(skipped)&&skipped>=0,'projection omission count');
 // Projecting a projection keeps the rule that counted its omissions; a Microsoft document is counted now.
 const rule=body.Projection?body.Projection.rule??2:PROJECTION_RULE;
 demand(Number.isSafeInteger(rule)&&rule>=1,'projection rule');
 for(const v of body.Vulnerability)projector.add(v);
 const result=projector.result();skipped+=result.skipped;
 return {DocumentTitle:{Value:body.DocumentTitle.Value},DocumentTracking:{InitialReleaseDate:tracking.InitialReleaseDate,CurrentReleaseDate:tracking.CurrentReleaseDate},ProductTree:{FullProductName:products},Vulnerability:result.Vulnerability,Projection:{skippedVulnerabilities:skipped,rule}};
}
async function readJson(response,limit,signal){
 if(!response.ok){await response.body?.cancel();throw Error(`MSRC HTTP ${response.status}`);}
 if(!response.body)throw Error('Empty MSRC response');
 if(Number(response.headers.get('content-length'))>limit){await response.body.cancel();throw Error('MSRC response exceeds byte limit');}
 const chunks=[];let size=0;
 for await(const chunk of response.body){signal?.throwIfAborted();size+=chunk.length;if(size>limit)throw Error('MSRC response exceeds byte limit');chunks.push(chunk);}
 signal?.throwIfAborted();const bytes=Buffer.concat(chunks,size);
 chunks.length=0;
 return {body:parseJson(bytes),sha256:createHash('sha256').update(bytes).digest('hex')};
}
function positive(value,name,max=Number.MAX_SAFE_INTEGER){if(!Number.isSafeInteger(value)||value<1||value>max)throw Error('Invalid MSRC '+name);return value;}
function createSource(opts={}){
 const ttl=positive(opts.msrcIndexTtlMs??opts.msrcTtlMs??4*3600000,'index TTL'),indexLimit=positive(opts.msrcIndexMaxBytes??4*1024*1024,'index byte limit',64*1024*1024),documentLimit=positive(opts.msrcDocumentMaxBytes??opts.msrcMaxBytes??64*1024*1024,'document byte limit',256*1024*1024);
 const repo=opts.cacheRepository||opts.repository||createCacheRepository(opts.cacheDir||getCacheDir()),router=require('..'),origin=router.resourceOrigin();
 async function load(type,entry){
  opts.signal?.throwIfAborted();
  const key=type==='index'?'index':'document:'+entry.CvrfUrl,project=type==='index'?projectIndex:projectDocument,issues=[];
  let saved=null,failure=null;
  try{saved=repo.get(NAMESPACE,key)?.value;if(saved&&(!opts.offline&&saved.origin!==origin))saved=null;if(saved){saved={...saved,data:project(saved.data)};if(type==='document')demand(require('./index').revision(saved.revision),'cached document revision');}}catch(error){saved=null;issues.push(`Cached MSRC ${type}: ${error.message}`);}
  // --max-advisory-age bounds the index, as any saved answer (no fallback online, no answer offline).
  // A document is dated by its revision, which the index (so bounded) confirms.
  const policy=require('../../cache/policy');
  let refused=null;
  if(saved&&type==='index'&&policy.refreshPolicy().maxAgeMs&&!policy.usableAge(saved.fetchedAt)){refused=saved.fetchedAt;saved=null;if(opts.offline)issues.push(policy.tooOld('The saved MSRC index',refused));}
  const now=Date.now(),outdated=saved&&type==='document'&&Date.parse(saved.revision)<Date.parse(entry.CurrentReleaseDate);
  const fresh=saved&&!saved.stale&&Number.isFinite(saved.fetchedAt)&&saved.fetchedAt>0&&saved.fetchedAt<=now&&(type==='document'?!outdated&&!earlierRule(saved.data):now-saved.fetchedAt<ttl||policy.reuseSaved(saved.fetchedAt));
  let refreshed=false;
  if(!opts.offline&&(!fresh||opts.forceUpdate||opts.refresh)){
   try{
    const signal=opts.signal?AbortSignal.any([opts.signal,AbortSignal.timeout(opts.timeoutMs??120000)]):AbortSignal.timeout(opts.timeoutMs??120000);
    const params=type==='index'?{}:{url:entry.CvrfUrl,revision:entry.CurrentReleaseDate};
    const requestOptions={fetcher:opts.fetcher,streaming:true,noStore:true,forceRefresh:true,signal};
    const res=await (opts.fetchResource?opts.fetchResource(type,params,requestOptions):router.getResource('msrc',type,params,requestOptions));
    const parsed=type==='index'?await readJson(res,indexLimit,signal):await require('./stream').readDocument(res,documentLimit,signal),data=type==='index'?project(parsed.body):parsed.body;
    parsed.body=null;
    signal.throwIfAborted();
    const proxy=router.hasProxyRoute(),stamp=Date.parse(res.headers.get('x-fad-proxy-fetched-at')||''),valid=Number.isFinite(stamp)&&stamp>0&&stamp<=Date.now();
    const behind=type==='document'&&documentDate(data.DocumentTracking.CurrentReleaseDate)<Date.parse(entry.CurrentReleaseDate);
    const stale=res.headers.get('x-fad-proxy')==='stale'||proxy&&!valid||behind;
    const staleReason=behind?'Returned MSRC document predates the revision in the index':stale?(res.headers.get('x-fad-proxy-reason')==='refresh-failed'?'proxy refresh failed':'proxy freshness unavailable'):null;
    saved={data,origin,revision:entry?.CurrentReleaseDate??null,fetchedAt:proxy?(valid?stamp:0):Date.now(),stale,staleReason,sha256:parsed.sha256};
    repo.put(NAMESPACE,key,saved,{fetchedAt:saved.fetchedAt,stale});repo.delete(NAMESPACE,'failure:'+key);refreshed=true;
   }catch(error){
    if(opts.signal?.aborted)throw error;failure=error.message;
    repo.put(NAMESPACE,'failure:'+key,{origin,reason:failure});
    if(saved){saved={...saved,stale:true,staleReason:failure};repo.put(NAMESPACE,key,saved,{fetchedAt:saved.fetchedAt||0,stale:true});}
   }
  }
  // Offline the saved data is taken as it is: a failure it records, its staleness or an older revision are
  // not issues; a missing (or refused) one is a limit of the saved data (savedData, lib/scan/freshness.js).
  if(opts.offline){const prior=repo.get(NAMESPACE,'failure:'+key)?.value;if(prior&&!saved)failure=prior.reason;}
  if(failure)issues.push(failure);
  if(!opts.offline&&saved?.staleReason&&!issues.includes(saved.staleReason))issues.push(saved.staleReason);
  if(!opts.offline&&saved?.stale&&!saved.staleReason)issues.push('Cached MSRC data is stale');
  // A saved guide older than the revision the saved index lists is used, and said: the newer revision is not saved.
  const behind=opts.offline&&type==='document'&&/predates the revision/.test(saved?.staleReason||'');
  if((outdated||behind)&&opts.offline)issues.push('Cached MSRC document predates the revision in the cached index');
  if(!saved&&!(opts.offline&&refused))issues.push(`No MSRC ${type} cached${opts.offline?' for offline assessment':''}`);
  const savedData=opts.offline&&(!saved||outdated||behind)?(refused?'too-old':saved?'stale':'missing'):null;
  const skipped=saved?.data?.Projection?.skippedVulnerabilities||0;
  if(skipped&&earlierRule(saved.data))issues.push(refreshed?`The relay projected this guide with an earlier VigieVuln rule, which counted ${skipped} omitted record(s); a relay of this release counts only records that may carry a Windows security update.`
   :`The cached guide was projected by an earlier VigieVuln rule, which counted ${skipped} omitted record(s); it must be fetched once online to count only records that may carry a Windows security update.`);
  else if(skipped)issues.push(`Skipped ${skipped} malformed vulnerability record(s); document coverage is incomplete.`);
  return {data:saved?.data??null,issues,failed:!!failure&&!opts.offline,partial:skipped>0,...(savedData?{savedData}:{})};
 }
 return {index:()=>load('index'),document:entry=>load('document',entry)};
}
module.exports={SOURCE,NAMESPACE,PROJECTION_RULE,version,family,compare,positive,parseJson,projectIndex,projectProducts,vulnerabilityProjector,projectDocument,readJson,createSource};
