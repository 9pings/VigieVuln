'use strict';

// Informational observations describe the chosen scan context, not failed work.
// Keep them available for provenance without counting them as alerts or gaps.
const isInformational = diagnostic => diagnostic?.severity === 'info' || (!diagnostic?.severity &&
 (diagnostic?.informational === true || diagnostic?.reason === 'image-content-unverified'));
function partitionDiagnostics(diagnostics = []) {
 const warnings = [], notices = [];
 for (const diagnostic of diagnostics) (isInformational(diagnostic) ? notices : warnings).push(diagnostic);
 return {warnings, notices};
}
// A comparison can be indeterminate even after every requested record arrived.
// Keep the candidates for review without describing this as a retrieval failure.
// Each item names what it concerns (advisory and aliases, package, version, ecosystem, target) beside
// its display string `id`: a comparison of two documents leaves unknown only the findings an item names
// (lib/findings/diff.js). Documents written before have the display string only ("id · name@version").
function advisoryEvidenceDiagnostic(values = []) {
 const records = new Map();
 for (const value of values) {
  const advisory=value.id || value.advisory || '', name=value.package || value.name || '', key=JSON.stringify([value.artifactTargetId||'',advisory,name,value.version||'']);
  if(!records.has(key))records.set(key,{...value,advisory,name});
 }
 const text=v=>typeof v==='string' && v ? v : undefined;
 const items=[...records.values()].map(v=>{
  const aliases=Array.isArray(v.aliases)?[...new Set(v.aliases.filter(a=>typeof a==='string' && a && a!==v.advisory))]:[];
  return {id:[v.advisory,v.name && `${v.name}@${v.version||'?'}`].filter(Boolean).join(' · '),
   ...(text(v.advisory)?{advisory:v.advisory}:{}),...(aliases.length?{aliases}:{}),...(text(v.name)?{package:v.name}:{}),
   ...(v.name && text(v.version)?{version:v.version}:{}),...(text(v.ecosystem)?{ecosystem:v.ecosystem}:{}),
   ...(v.artifactTargetId?{artifactTargetId:v.artifactTargetId}:{}),detail:v.reason || 'Available advisory data does not establish whether this version is affected.'};
 });
 return {type:'advisory-evidence',severity:'info',affectsCompleteness:false,affectsAssessment:true,count:items.length,items,
  message:`${items.length} advisory package/version comparison(s) remain undecidable with the available data; no affected or unaffected verdict is inferred.`};
}
module.exports = {isInformational, partitionDiagnostics, advisoryEvidenceDiagnostic};
