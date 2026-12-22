'use strict';
// Fetch only npm identities involved in this scan. The proxy returns raw CVE
// records, never pre-digested ranges; offline scans consume the stored records.
const {osvPkgName}=require('../osv/query');
const tuple=name=>({source:'cveproject',ecosystem:'npm',name,version:'*'});
function packageNames(resolved){return [...new Set([...resolved.values()].filter(d=>['npm','yarn'].includes(d.ecosystem)&&d.provenance!=='binary').map(osvPkgName).filter(Boolean).map(s=>s.toLowerCase()))].sort();}
// A consultation within its TTL but older than --max-advisory-age is asked again.
async function refreshNpmCves(resolved,store,{ttlMs=4 * 3600000,getResource=require('..').getResource}={}){
 const names=packageNames(resolved),needed=names.filter(name=>{const policy=require('../../cache/policy'),q=store.getQuery(tuple(name),{ttlMs});return policy.shouldForceUpdate() || !q?.fresh || policy.pastMaxAge(q.fetchedAt,Date.now(),'cveproject');});let incomplete=false,received=0;
 for(let i=0;i<needed.length;i+=200){
  const batch=needed.slice(i,i+200),res=await getResource('github','cve-npm',{names:batch},{forceRefresh:true});
  if(!res.ok)throw Error(`npm CVE proxy HTTP ${res.status}`);
  const body=await res.json();if(!Array.isArray(body.records)||typeof body.complete!=='boolean')throw Error('invalid npm CVE proxy response');
  const at=Date.parse(res.headers?.get('x-fad-proxy-fetched-at')||'');
  if(!Number.isFinite(at)||at<=0||at>Date.now()+300000)throw Error('npm CVE proxy response has no trustworthy source timestamp');
  const stale=res.headers?.get('x-fad-proxy')==='stale' || Date.now()-at >= require('../../cache/policy').DEFAULT_TTL_MS, idsByName=new Map(batch.map(name=>[name,new Set()])),records=[];
  for(const raw of body.records){
   const record=require('../../advisories/native').cveEnvelope(raw,{fetchedAt:at,provenance:{transport:'proxy',stale}});
   for(const p of record.packages.filter(p=>p.ecosystem==='npm'))if(idsByName.has(p.name.toLowerCase()))idsByName.get(p.name.toLowerCase()).add(record.id);
   if(!record.packages.some(p=>p.ecosystem==='npm'&&idsByName.has(p.name.toLowerCase())))throw Error('npm CVE proxy returned an unrelated record');
   records.push(record);
  }
  const unique=new Map(records.map(x=>[x.id,x]));if(unique.size!==records.length)throw Error('npm CVE proxy returned duplicate records');
  const queries=body.complete&&!stale?batch.map(name=>({...tuple(name),ids:[...idsByName.get(name)].sort(),fetchedAt:at,complete:true,provenance:{transport:'proxy'}})):[];
  store.commit({records,queries});received+=records.length;
  if(!body.complete||stale)incomplete=true;
 }
 return {packages:names.length,requested:needed.length,received,incomplete};
}
module.exports={refreshNpmCves,packageNames,tuple};
