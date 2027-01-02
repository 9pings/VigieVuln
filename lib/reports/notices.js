'use strict';
// Closing note of every report. The licence already says "as is", but whoever receives only a
// report never read the licence: the report has to say what it is and what it does not promise.
const DISCLAIMER='This report is an automated aid to analysis, not a security audit. It is built from public vulnerability data and from the files given to the scan, as they stood on the date shown: that data may be incomplete, late or wrong, and a component that is absent from the report is not thereby free of vulnerabilities. Check the findings that matter before acting on them. The report is provided as is, without warranty of any kind; the authors and publishers of VigieVuln accept no liability for decisions taken or damage suffered on the basis of its content.';
// Said of every inspected system (host, disk, image, device), whatever it holds and whatever was found.
const SYSTEM_NOTICE={en:'VigieVuln is not an antivirus. It compares the software and versions it can detect with known vulnerabilities. It does not search for hidden malicious programs, and software it could not detect is not in this report: a report without findings does not mean that the system is clean.',
 fr:'VigieVuln n’est pas un antivirus. Il compare les logiciels et les versions qu’il sait détecter aux vulnérabilités connues. Il ne recherche pas les programmes malveillants cachés, et un logiciel qu’il n’a pas pu détecter ne figure pas dans ce rapport\u00a0: un rapport sans résultat ne veut pas dire que le système est sain.'};
const {isInformational}=require('../scan/diagnostics');
// Older data did not mark ordinary cached observations as informational. Only
// this exact dated, neutral wording is a compatibility notice; refresh failures,
// stale/unknown-age data and explicit warning severities remain warnings.
function legacyFreshness(w){
 if(w?.severity && w.severity!=='info')return null;
 if(w?.type!=='source-stale' || typeof w.message!=='string')return null;
 const match=/^([A-Za-z][\w.-]*): cached data from (\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z) was used\.$/.exec(w.message);
 return match ? {source:match[1],at:match[2],message:w.message}:null;
}
function partitionReportNotices(values=[]){
 const warnings=[],notices=[],freshness=[];
 for(const item of values){
  if(isInformational(item)){notices.push(item);continue;}
  const legacy=legacyFreshness(item);if(legacy){freshness.push(legacy);continue;}
  warnings.push(item);
 }
 return {warnings,notices,freshness};
}
// The CVE-record enrichment summary is shared across scans, even when its
// underlying records include image findings. All other image diagnostics are
// identified by their explicit image identity or image-specific type.
function warningScope(item,systemIds) {
 if(item?.type==='cve-enrichment-summary')return 'global';
 const ids=item?.artifactTargetIds?.length ? item.artifactTargetIds : [item?.artifactTargetId];
 if(systemIds && ids.every(id=>systemIds.has(id)) && !['image-scan-failed','image-unpinned','image-source-unavailable'].includes(item.type))return 'system';
 if(item?.artifactTargetId || item?.artifactTargetIds?.length || item?.type==='image-unpinned' || item?.type==='image-source-unavailable' || item?.type==='image-scan-failed')return 'image';
 return 'project';
}
// One incomplete check reaches the scan data up to three times: the warning of the assessor
// that found the gap, the per-capability fallback ("collector: reason; coverage is
// incomplete.") and the per-check reliability warning ("collector: reason (capability).").
// The report shows it once, naming the check and its capability, with every distinct detail
// and the blocking flag of any of them. The JSON keeps each raw warning.
const CHECK_ID=/^[a-z0-9][\w.@-]*$/i;
const PER_CHECK=/^([a-z0-9][\w.@-]*): ([\s\S]+) \((inventory|advisories|sources|maintenance|lifecycle|recipes|integrity)\)\.$/i;
const PER_CAPABILITY=/^([a-z0-9][\w.@-]*): ([\s\S]+); coverage is incomplete\.$/i;
function checkOf(w){
 if(typeof w?.message!=='string')return null;
 let m=w.type==='scan-reliability' && PER_CHECK.exec(w.message);
 if(m)return {collector:m[1],capability:m[3],detail:m[2],generic:true};
 m=['dependency-coverage','source-unavailable'].includes(w.type) && w.capability && PER_CAPABILITY.exec(w.message);
 if(m)return {collector:m[1],capability:w.capability,detail:m[2],generic:true};
 if(w.collector && w.capability)return {collector:w.collector,capability:w.capability,detail:w.message};
 // An assessor names the check it reports on in `reason` (android-vendor, android-feed-horizon…).
 if(['dependency-coverage','source-coverage'].includes(w.type) && w.capability && typeof w.reason==='string' && CHECK_ID.test(w.reason) && w.reason.includes('-'))
  return {collector:w.reason,capability:w.capability,detail:w.message};
 return null;
}
const bare=text=>String(text||'').trim().replace(/[.;]+$/,'').trim();
function foldCheckWarnings(values=[]){
 const groups=new Map(),out=[];
 for(const w of values){
  const check=checkOf(w);
  if(!check){out.push(w);continue;}
  const key=JSON.stringify([w.artifactTargetId||null,w.applicationId||null,check.collector,check.capability==='sources'?'advisories':check.capability]);
  if(!groups.has(key)){const group=[];groups.set(key,group);out.push(group);}
  groups.get(key).push({w,check});
 }
 return out.map(group=>{
  if(!Array.isArray(group))return group;
  if(group.length===1 && group[0].w._check)return group[0].w;
  // The assessor's own warning carries the most context; the generic ones only repeat it.
  const rank=({w,check})=>check.generic ? (w.type==='scan-reliability' ? 2 : 1) : 0;
  const {w:first,check}=[...group].sort((a,b)=>rank(a)-rank(b))[0];
  const details=[...new Map(group.map(({check})=>[bare(check.detail),check.detail])).values()].filter(d=>bare(d));
  const blocking=group.some(({w})=>w.reliabilityFailure===true);
  const {details:_previous,...rest}=first;
  return {...rest,collector:check.collector,capability:check.capability,
   message:details.length>1 ? details.map(d=>/[.!?…)]$/.test(d.trim()) ? d.trim() : d.trim()+'.').join(' ') : check.detail,
   ...(details.length>1 ? {details} : {}),...(blocking ? {reliabilityFailure:true} : {}),_check:true};
 });
}
// Group causes for presentation, retaining every distinct location and detail.
// Raw diagnostics remain available in JSON; unrelated causes never collapse
// merely because they share a broad warning type.
function groupReportWarnings(values=[],systemIds) {
 values=foldCheckWarnings(values);
 const imageIssues=[],other=[];
 for(const w of values) {
  if(w.type==='image-source-unavailable')imageIssues.push(...(w.diagnostics||[w]));
  else if(w.type==='image-scan-failed' || (warningScope(w,systemIds)==='image' && ['source-unavailable','source-stale','osv-coverage'].includes(w.type)))imageIssues.push(w);
  else other.push(w);
 }
 if(imageIssues.length){
  const byImage=new Map();
  for(const w of imageIssues){
   const entries=w.items?.length?w.items:w.artifactTargetIds?.length?w.artifactTargetIds.map(id=>({id,artifactTargetId:id})):[{id:w.artifactTargetId||w.manifestPath||w.source||'',...(w.artifactTargetId?{artifactTargetId:w.artifactTargetId}:{}),...(w.manifestPath&&!w.artifactTargetId?{pathItem:true}:{})}];
   for(const entry of entries){
    const item={...(typeof entry==='string'?{id:entry}:entry)};
    if(w.artifactTargetId)item.artifactTargetId ||= w.artifactTargetId;
    const key=item.artifactTargetId||item.id;
    if(!byImage.has(key))byImage.set(key,{...item,id:key,details:new Set(),paths:new Set(),resources:new Set()});
    const image=byImage.get(key);
    image.details.add([w.source||w.collector,item.detail||w.message].filter(Boolean).join(': '));
    for(const path of item.manifestPaths||[])image.paths.add(path);
    if(item.artifactTargetId && item.id!==key)image.resources.add(item.id);
   }
  }
  const items=[...byImage.values()].map(({details,paths,resources,...item})=>({...item,detail:[...details].join('; '),manifestPaths:[...paths],resources:[...resources]}));
  other.push({type:'image-source-unavailable',count:items.length,items,diagnostics:imageIssues,artifactTargetIds:[...new Set(items.map(x=>x.artifactTargetId).filter(Boolean))],
   affectsCompleteness:imageIssues.some(w=>w.affectsCompleteness!==false),
   message:'Some images or their advisory data are unavailable from public sources. See the affected images and reasons below.',_groupedDiagnostics:true});
 }
 values=other;
 const groups=new Map(),out=[];
 for(const item of values) {
  if(item._groupedDiagnostics){out.push(item);continue;}
  const perManifest=item.type==='no-lockfile'||item.type==='parse-error';
  const cause=perManifest ? null : item.reason||item.code||item.message;
  const key=JSON.stringify([warningScope(item,systemIds),item.type,item.severity,item.source||item.sourceId,item.capability,item.applicationId,cause,item.cause,item.status,item.refreshFailure]);
  if(!groups.has(key)){const group=[];groups.set(key,group);out.push(group);}
  groups.get(key).push(item);
 }
 return out.map(group=>{
  if(!Array.isArray(group))return group;
  if(group.length===1)return group[0];
  const messages=new Set(group.map(w=>w.message||'')),items=[],seen=new Set();
  for(const w of group){
   const entries=[...(w.items||[])];
   if(w.manifestPath||w.path||w.artifactTargetId||messages.size>1)entries.unshift({id:w.manifestPath||w.path||w.artifactId||w.artifactTargetId||'',...(w.artifactTargetId?{artifactTargetId:w.artifactTargetId,...((w.manifestPath||w.path)?{manifestPaths:[w.manifestPath||w.path]}:{})}:{}),...((w.manifestPath||w.path)?{pathItem:true}:{}),...(messages.size>1?{detail:w.message||''}:{})});
   for(const entry of entries){const key=JSON.stringify(entry);if(!seen.has(key)){seen.add(key);items.push(entry);}}
  }
  const {manifestPath,path,artifactTargetId,...first}=group[0];
  return {...first,artifactTargetIds:[...new Set(group.flatMap(w=>[w.artifactTargetId,...(w.artifactTargetIds||[])]).filter(Boolean))],message:messages.size===1?first.message:'',count:group.reduce((n,w)=>n+(w.count||1),0),items,_groupedDiagnostics:true};
 });
}
module.exports={legacyFreshness,partitionReportNotices,groupReportWarnings,foldCheckWarnings,warningScope,DISCLAIMER,SYSTEM_NOTICE};
