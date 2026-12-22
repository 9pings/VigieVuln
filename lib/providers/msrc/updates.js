'use strict';
const {SOURCE,version,family,compare,positive,createSource}=require('./data');
const core=name=>/\(Server Core installation\)$/i.test(name);
const architecture=value=>({amd64:'x64',x86_64:'x64',x64:'x64',arm64:'arm64',aarch64:'arm64',x86:'x86',ia32:'x86',i386:'x86'})[String(value||'').toLowerCase()]||null;
const productArchitecture=name=>/\bARM64\b/i.test(name)?'arm64':/\bx64\b/i.test(name)?'x64':/\b(?:32-bit|x86)\b/i.test(name)?'x86':null;
const fixes=(v,id,buildFamily)=>v.Remediations.filter(r=>r.Type===2&&r.ProductID.includes(id)&&family(r.FixedBuild)===buildFamily);
function rememberProducts(document,buildFamily,known){
 const ids=new Set();for(const v of document.Vulnerability)for(const r of v.Remediations)if(r.Type===2&&family(r.FixedBuild)===buildFamily)for(const id of r.ProductID)ids.add(id);
 for(const p of document.ProductTree.FullProductName)if(ids.has(p.ProductID)&&!known.has(p.ProductID))known.set(p.ProductID,{id:p.ProductID,name:p.Value});
}
function productCandidates(known,distribution,opts){
 const type=distribution.installationType,arch=architecture(distribution.architecture??distribution.arch??opts.architecture);
 let candidates=[...known.values()];
 if(['Server Core','Nano Server'].includes(type))candidates=candidates.filter(p=>/^Windows Server\b/i.test(p.name)&&core(p.name));
 else if(type==='Server')candidates=candidates.filter(p=>/^Windows Server\b/i.test(p.name)&&!core(p.name));
 else if(type==='Client')candidates=candidates.filter(p=>!/^Windows Server\b/i.test(p.name));
 if(arch)candidates=candidates.filter(p=>!productArchitecture(p.name)||productArchitecture(p.name)===arch);
 return candidates;
}
function chooseProduct(known,distribution,opts){
 const candidates=productCandidates(known,distribution,opts);
 return candidates.length===1?{...candidates[0],...(distribution.installationType==='Nano Server'?{approximation:'nano-server'}:{})}:null;
}
function classify(remediations,system){const comparisons=remediations.map(r=>compare(r.FixedBuild,system));return comparisons.every(c=>c<=0)?'installed':comparisons.every(c=>c>0)?'missing':'indeterminate';}
const severityRank=value=>({critical:4,important:3,moderate:2,low:1})[String(value).toLowerCase()]||0;
function flag(threats,key){
 const values=[];for(const t of threats){const m=new RegExp('(?:^|;)\\s*'+key+':\\s*(Yes|No)(?:;|$)','i').exec(t.Description?.Value||'');if(m)values.push(m[1].toLowerCase()==='yes');}
 return values.includes(true)?true:values.includes(false)?false:null;
}
function evidence(v,product,remediations,document){
 const sorted=[...remediations].sort((a,b)=>compare(a.FixedBuild,b.FixedBuild)),r=sorted[0],threats=v.Threats.filter(t=>!t.ProductID||t.ProductID.includes(product.id));
 const severity=threats.filter(t=>t.Type===3&&t.Description?.Value).map(t=>t.Description.Value).sort((a,b)=>severityRank(b)-severityRank(a))[0]||null;
 const scores=v.CVSSScoreSets.filter(s=>!s.ProductID||s.ProductID.includes(product.id)).sort((a,b)=>b.BaseScore-a.BaseScore),score=scores[0];
 const exploit=threats.filter(t=>t.Type===1);
 const out={id:v.CVE,title:v.Title.Value,fixedBuild:r.FixedBuild,kb:r.Description?.Value||null,url:r.URL||null,severity,cvss:score?{baseScore:score.BaseScore,vector:score.Vector}:null,
  exploited:flag(exploit,'Exploited'),publiclyDisclosed:flag(exploit,'Publicly Disclosed'),releaseDate:v.ReleaseDate&&!v.ReleaseDate.startsWith('0001-')?v.ReleaseDate:null,document};
 const alternatives=[...new Map(sorted.map(x=>[x.FixedBuild+':'+x.Description?.Value,{fixedBuild:x.FixedBuild,kb:x.Description?.Value||null,url:x.URL||null}])).values()];
 if(alternatives.length>1)out.fixes=alternatives;
 return out;
}
function grouped(matches){
 const groups=new Map();
 for(const m of matches)for(const fix of m.fixes||[m]){
  const key=fix.fixedBuild+':'+fix.kb;let group=groups.get(key);
  if(!group){group={kb:fix.kb,fixedBuild:fix.fixedBuild,url:fix.url,released:m.document.initialReleaseDate,cves:0,maxSeverity:null,exploited:0};groups.set(key,group);}
  // An update is dated by the guide that carries most of its fixes: an older guide can name it for one
  // late fix, and a newer one can list it again.
  const date=m.document.initialReleaseDate;group.guides ||= new Map();group.guides.set(date,(group.guides.get(date)||0)+1);
  group.cves++;if(!group.maxSeverity||severityRank(m.severity)>severityRank(group.maxSeverity))group.maxSeverity=m.severity;if(m.exploited===true)group.exploited++;
 }
 return [...groups.values()].map(({guides,...group})=>({...group,released:[...guides].sort((a,b)=>b[1]-a[1]||Date.parse(a[0])-Date.parse(b[0]))[0][0]}))
  .sort((a,b)=>compare(b.fixedBuild,a.fixedBuild)||String(a.kb).localeCompare(String(b.kb)));
}
async function assessWindowsUpdates(distribution,opts={}){
 const result={status:'unavailable',product:null,consulted:{from:null,to:null,documents:[]},missingUpdates:[],matches:[],indeterminate:[],coverage:[],warnings:[]};
 // Offline, guides (or the index) that are not saved are a limit of the saved data: savedState is set while every
 // issue of the walk is of that kind, and the warnings and the check then carry savedData (lib/scan/freshness.js).
 let savedState=null,otherIssue=false;
 const policy=require('../../cache/policy');
 const warn=(message,document,state)=>result.warnings.push({type:'source-coverage',source:SOURCE,message,...(document?{document}: {}),...(state?policy.savedDataNote(true,SOURCE,state):{})});
 const finish=(execution,reason)=>{result.coverage.push({source:SOURCE,execution,result:execution==='completed'&&result.status!=='unknown-product'?'consulted':'indeterminate',...(reason?{reason}:{}),...(execution!=='completed'&&execution!=='not-applicable'&&savedState&&!otherIssue?policy.savedDataNote(true,SOURCE,savedState):{})});return result;};
 if(distribution?.id!=='windows'||!version(distribution.versionId)){const reason='An exact Windows version including its update revision is required.';warn(reason);return finish('not-applicable',reason);}
 // No default document cap: the walk ends at boundaries the guides establish (below), so an old build reads
 // every guide since its own; an explicit maximum is an override whose list is then a lower bound.
 const beyond=positive(opts.msrcMonthsBeyond??3,'months beyond',10000),buildFamily=family(distribution.versionId);
 const maximum=opts.msrcMaxDocuments==null?Infinity:positive(opts.msrcMaxDocuments,'maximum documents',10000);
 let source,index;
 try{source=createSource(opts);index=await source.index();}catch(error){if(opts.signal?.aborted)throw error;warn(error.message);return finish('failed',error.message);}
 let incomplete=index.issues.length>0,failed=index.failed;
 if(index.savedData)savedState=index.savedData;else if(index.issues.length)otherIssue=true;
 for(const issue of index.issues)warn('MSRC index: '+issue,undefined,index.savedData);
 if(!index.data)return finish(index.failed?'failed':'not-run',index.issues.join('; '));
 const entries=index.data.value,known=new Map(),seen=new Map(),pending=new Map();
 let consecutive=0,anchor=null,stopped=false,lastMissing=false,read=0,windowsGuides=0,firstProductGuide=null,lastUpdate=null;
 // productSeen: a guide held a fix for the product; pastProduct: guides since then holding none;
 // unreadable: consecutive guides that could not be read.
 let productSeen=false,pastProduct=0,unreadable=0,unavailableStop=false;
 for(const entry of entries){
  if(result.consulted.documents.length>=maximum)break;
  opts.signal?.throwIfAborted();
  const document={id:entry.ID,title:entry.DocumentTitle,initialReleaseDate:entry.InitialReleaseDate,currentReleaseDate:entry.CurrentReleaseDate,url:entry.CvrfUrl};
  let loaded;try{loaded=await source.document(entry);}catch(error){if(opts.signal?.aborted)throw error;loaded={data:null,issues:[error.message],failed:true};}
  failed ||= loaded.failed;
  if(loaded.savedData)savedState=savedState==='too-old'?savedState:loaded.savedData;else if(loaded.issues.length)otherIssue=true;
  for(const issue of loaded.issues)warn(`MSRC ${entry.ID}: ${issue}`,document,loaded.savedData);
  if(loaded.issues.length){incomplete=true;consecutive=0;pastProduct=0;}
  result.consulted.documents.push({...document,status:!loaded.data?'unavailable':loaded.partial?'partial':loaded.issues.length?'stale':'consulted',...(loaded.partial?{skippedVulnerabilities:loaded.data.Projection.skippedVulnerabilities}:{})});
  result.consulted.to ||= entry.InitialReleaseDate;result.consulted.from=entry.InitialReleaseDate;
  // A source that fails guide after guide (unreachable, or offline without them) is not walked to its end:
  // each failure may cost a full request timeout, and the result is incomplete either way.
  if(!loaded.data){lastMissing=false;if(++unreadable>=3){unavailableStop=true;break;}continue;}
  unreadable=0;
  rememberProducts(loaded.data,buildFamily,known);const candidates=productCandidates(known,distribution,opts),product=chooseProduct(known,distribution,opts);
  read++;
  if(loaded.data.Vulnerability.some(v=>v.Remediations.some(r=>r.Type===2&&version(r.FixedBuild))))windowsGuides++;
  // Products are only ever added, so an ambiguous choice stays ambiguous; and after three guides with Windows
  // fixes, none of them for one product of this build and installation type, none is expected further back.
  if(!product&&(candidates.length>1||windowsGuides>=3)){stopped=true;break;}
  if(!product){
   // A later guide may identify a product whose newer remediation lacks a build.
   for(const v of loaded.data.Vulnerability)for(const id of new Set(v.Remediations.filter(r=>r.Type===2&&!version(r.FixedBuild)).flatMap(r=>r.ProductID))){
    if(!pending.has(id))pending.set(id,[]);pending.get(id).push({id:v.CVE,title:v.Title.Value,document,fixedBuilds:[],reason:'MSRC lists a security update without a comparable fixed build.'});
   }
   consecutive=0;anchor=null;continue;
  }
  for(const finding of pending.get(product.id)||[])if(!seen.has(finding.id)){seen.set(finding.id,{status:'indeterminate',builds:[]});result.indeterminate.push(finding);}
  pending.clear();
  const applicable=loaded.data.Vulnerability.flatMap(v=>fixes(v,product.id,buildFamily));
  const unknownFix=v=>v.Remediations.some(r=>r.Type===2&&r.ProductID.includes(product.id)&&!version(r.FixedBuild)),unknownFixes=loaded.data.Vulnerability.some(unknownFix);
  lastMissing=applicable.some(r=>compare(r.FixedBuild,distribution.versionId)>0)||unknownFixes;
  // Only findings and CVE identifiers survive this iteration, not the monthly body.
  for(const v of loaded.data.Vulnerability){
   const remediations=fixes(v,product.id,buildFamily),unknown=unknownFix(v);if(!remediations.length&&!unknown)continue;
   if(remediations.length&&firstProductGuide===null)firstProductGuide=read-1;
   for(const r of remediations)if(!lastUpdate||compare(r.FixedBuild,lastUpdate.fixedBuild)>0)lastUpdate={fixedBuild:r.FixedBuild,released:document.initialReleaseDate};
   const status=unknown?'indeterminate':classify(remediations,distribution.versionId),builds=[...new Set(remediations.map(r=>r.FixedBuild))],prior=seen.get(v.CVE);
   // Newer guides supply metadata, but disagreement about installed fixes is a gap.
   if(prior){
    if(prior.status!==status&&prior.status!=='indeterminate'){
     const match=result.matches.find(m=>m.id===v.CVE)||(remediations.length?evidence(v,product,remediations,document):{id:v.CVE,title:v.Title.Value,document});
     result.matches=result.matches.filter(m=>m.id!==v.CVE);
     result.indeterminate.push({...match,fixedBuild:null,kb:null,url:null,fixedBuilds:[...new Set([...prior.builds,...builds])],reason:'Consulted MSRC guides disagree about whether the fixing builds are installed.'});
     seen.set(v.CVE,{status:'indeterminate',builds});
    }
    continue;
   }
   seen.set(v.CVE,{status,builds});
   if(unknown){result.indeterminate.push({id:v.CVE,title:v.Title.Value,document,fixedBuilds:remediations.map(r=>r.FixedBuild),reason:'MSRC lists a security update without a comparable fixed build.'});continue;}
   if(status==='installed')continue;
   const match=evidence(v,product,remediations,document);
   if(status==='missing')result.matches.push(match);
   else result.indeterminate.push({...match,fixedBuild:null,kb:null,url:null,fixedBuilds:[...new Set(remediations.map(r=>r.FixedBuild))],reason:'The installed version lies between fixes on different servicing branches.'});
  }
  // The installed update's date is not in the inventory. Establish a conservative
  // boundary only at a guide whose product fixes are all installed. Empty guides
  // cannot establish this boundary; later-built fixes in older guides reset the run.
  if(lastMissing){consecutive=0;}
  else if(!loaded.issues.length){
   if(anchor&&Date.parse(entry.InitialReleaseDate)<Date.parse(anchor))consecutive++;
   else if(applicable.length&&!anchor)anchor=entry.InitialReleaseDate;
  }
  // A build older than every fix never meets that boundary: the walk then ends once the guides have gone past
  // the product's first build, when consecutive older guides no longer hold any fix for it.
  if(applicable.length||unknownFixes){productSeen=true;pastProduct=0;}
  else if(productSeen&&!loaded.issues.length)pastProduct++;
  if(consecutive>=beyond||pastProduct>=beyond){stopped=true;break;}
 }
 const sourceIncomplete=incomplete,remaining=entries.length>result.consulted.documents.length;
 if(unavailableStop&&remaining){incomplete=true;warn('MSRC assessment stopped after 3 consecutive guides could not be read; the missing-update list is a lower bound.');}
 else if(!stopped&&remaining){incomplete=true;warn(`MSRC assessment reached the requested maximum of ${maximum} documents${lastMissing?' while still finding missing fixes':''}; the missing-update list is a lower bound.`);}
 result.product=chooseProduct(known,distribution,opts);
 if(!result.product){
  const reason=known.size?`MSRC knows Windows build family ${buildFamily}, but the installation type or architecture does not identify one unambiguous product.`:`No fixes for Windows build family ${buildFamily} were found in the guides read; this may be an old or unsupported Windows version.`;
  result.matches=[];result.indeterminate=[];result.status=sourceIncomplete?'unavailable':'unknown-product';warn(reason);return finish(incomplete?(read?'partial':failed?'failed':'not-run'):'completed',reason);
 }
 if(firstProductGuide>0){result.product.lastUpdate=lastUpdate;warn(`Microsoft publishes no updates for ${result.product.name} in the newest guides read; the last observed update is ${lastUpdate.fixedBuild} (${lastUpdate.released}).`);}
 if(result.indeterminate.length){incomplete=true;warn(`MSRC servicing branches or missing fixed builds leave ${result.indeterminate.length} CVE assessment(s) indeterminate.`);}
 result.missingUpdates=grouped(result.matches);
 result.status=result.matches.length?'missing-updates':incomplete?'unavailable':'up-to-date';
 return finish(incomplete?'partial':'completed',incomplete?'Some guides or servicing branches could not be assessed completely.':undefined);
}
module.exports={assessWindowsUpdates,chooseProduct,classify};
