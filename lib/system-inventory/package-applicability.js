'use strict';

const headerPackages = {
 deb:/^linux-(?:libc-dev|headers(?:-|$))/,
 apk:/^linux-headers$/,
 rpm:/^kernel-(?:headers|devel)(?:-|$)/,
};
const distributions = new Map([
 ['ubuntu','ubuntu'],['debian','debian'],['alpine linux','alpine'],
 ['red hat enterprise linux','rhel'],['suse linux enterprise','sles'],
]);

function sourceOnlyReason(match, record) {
 const dep=match.dep,manager=dep?.packageType || ({dpkg:'deb',apk:'apk',rpm:'rpm'})[dep?.manager];
 if(dep?.ecosystem!=='system')return null;
 const affected=record?.cveMetadata?.state==='PUBLISHED' ? record.containers?.cna?.affected || [] : [];
 // Distribution identity describes the package implementation and its patches.
 // It is independent of the runtime prerequisites assumed by the CPE policy.
 const declared=affected.map(a=>distributions.get(String(a.vendor||'').toLowerCase()));
 const installed=dep.distribution?.id;
 // The installed distribution's own advisory for this release is its statement about its own
 // package: a CNA record that lists another vendor's builds (CVE-2026-3497 names Ubuntu's
 // OpenSSH, Debian tracks the same GSSAPI patch) does not withdraw it.
 const releaseProof=match.cve?.historicalEvidence?.scope==='release-specific' || match.cve?.vendorEvidence || match.cve?.distributionAdvisory;
 if(installed && declared.length && declared.every(Boolean) && !declared.includes(installed) && !releaseProof)
  return {code:'different-package-distribution',message:'The advisory identifies '+[...new Set(declared)].join(', ')+' packages; the installed package is from '+installed+'.'};
 if(!headerPackages[manager]?.test(dep.name||''))return null;
 const explicit=affected.some(a=>[a.packageName,a.product].includes(dep.name));
 if(explicit)return null;
 return {code:'kernel-headers-source-association',message:'The installed package supplies kernel development headers. A source-package kernel advisory alone does not identify vulnerable executable code in these headers.'};
}

// The upstream kernel release a distribution kernel package is, when its version says so. Debian builds its
// kernel from the upstream stable release its version names (linux 6.1.153-1 is 6.1.153 with Debian's patches;
// linux-6.1 6.1.153-1~deb11u1 is that kernel for the release before; a signed image declares linux, see
// collect.js). Ubuntu's kernels are not upstream releases: 6.8.0-147.147 is Ubuntu's own line, which takes fixes
// and code from later upstream branches. On the Ubuntu 24.04 minimal cloud image of 2026-12-14 (6.8.0-147.147),
// the kernel CNA's records place 304 of the 5,266 kernel CVEs Ubuntu states outside every upstream 6.8 release,
// and Ubuntu has published a fix in a later 6.8.0 kernel for 124 of them (CVE-2026-72463, introduced upstream
// in 7.0: noble "released 6.8.0-149.149"). Ubuntu's statement stands there, as for the other distributions.
// Before 3.0 a stable release had four numbers (2.6.32.71) and Debian named its kernels after the mainline
// release they followed (2.6.32-48squeeze20): no upstream release is read from those.
function upstreamKernel(dep) {
 const manager=dep?.packageType || ({dpkg:'deb'})[dep?.manager];
 if(dep?.ecosystem!=='system' || manager!=='deb' || dep.distribution?.id!=='debian' || !/^linux(?:-\d+\.\d+)?$/.test(dep.sourceName||''))return null;
 const upstream=(/^(\d+\.\d+(?:\.\d+)?)-\d[A-Za-z0-9.+~]*$/.exec(dep.sourceVersion||'')||[])[1];
 return upstream && Number(upstream.split('.')[0])>=3 ? upstream : null;
}
const KERNEL_CODE='kernel-cna-upstream-version';
const statementText=s=>s.lessThan!=null ? (s.version==='0' ? 'before '+s.lessThan : `${s.version} to before ${s.lessThan}`)
 : s.lessThanOrEqual!=null ? (s.lessThanOrEqual==='*' ? `${s.version} and later` : /\.\*$/.test(s.lessThanOrEqual) ? `${s.version} and later ${s.lessThanOrEqual.slice(0,-2)} releases` : `${s.version} to ${s.lessThanOrEqual}`) : s.version;
// A Debian kernel CVE the distribution's records state from "introduced 0" (they cannot say where the flaw came
// in), which the kernel CNA's own record places outside the installed upstream release
// (lib/providers/cveproject/kernel-cna.js): CVE-2026-139072 reached 6.1.y with 6.1.160 and left it with 6.1.193,
// so 6.1.153-1 never had it. Only a record that decides clearly withdraws the finding.
function kernelRecordReason(match,record) {
 const upstream=upstreamKernel(match.dep);if(!upstream || !record)return null;
 const result=require('../providers/cveproject/kernel-cna').kernelRecordVerdict(record,upstream);
 if(result.verdict!==false)return null;
 const branch=upstream.split('.').slice(0,2).join('.');
 const parts=[...result.statements.map(s=>'not affected '+statementText(s)),
  ...(result.branchRanges.length ? ['affected in '+branch+' only '+result.branchRanges.map(statementText).join(', ')] : result.byDefaultStatus ? ['no affected range in '+branch] : [])];
 return {code:KERNEL_CODE,status:'not-affected',message:`The Linux kernel CNA's CVE record states upstream release ${upstream} not affected: ${parts.join('; ')}.`,
  evidence:{upstreamVersion:upstream,statements:result.statements,branchRanges:result.branchRanges,...(result.byDefaultStatus?{byDefaultStatus:true}:{}),recordUpdated:result.recordUpdated}};
}

function reconcileSystemFindings(matches,store) {
 const accepted=[],observations=[],records=new Map();
 for(const match of matches){
  if(match.dep?.ecosystem!=='system'){accepted.push(match);continue;}
  const ids=[...new Set([match.cve?.id,...(match.cve?.upstream||[]),...(match.cve?.aliases||[])].filter(id=>/^CVE-\d{4}-\d+$/.test(id||'')))];
  let reason;
  if(ids.length===1){
   const id=ids[0];
   if(!records.has(id))records.set(id,store.getRecord('cveproject',id)?.document);
   reason=sourceOnlyReason(match,records.get(id)) || kernelRecordReason(match,records.get(id));
  }else reason=sourceOnlyReason(match,null);
  if(!reason){accepted.push(match);continue;}
  observations.push({dep:match.dep,cveId:match.cve.id,source:match.source,status:reason.status||'source-package-only',reason:reason.message,
   evidence:{code:reason.code,distribution:match.dep.distribution,sourceName:match.dep.sourceName,sourceVersion:match.dep.sourceVersion,
    historicalEvidence:match.cve.historicalEvidence || null,sourceAdvisoryId:match.cve.sourceAdvisoryId || match.advisoryId || null,...(reason.evidence||{})}});
 }
 return {matches:accepted,observations};
}
module.exports={sourceOnlyReason,upstreamKernel,kernelRecordReason,reconcileSystemFindings};
