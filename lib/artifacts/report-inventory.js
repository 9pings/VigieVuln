'use strict';

// Presentation only. Acquisition snapshots retain the full inventory for
// advisory matching and offline replay.
const componentIdentity = dep => JSON.stringify([
 dep.packageType || dep.ecosystem || '', dep.namespace || '',
 dep.name || dep.artifactId || dep.coord || '', dep.version || '', dep.architecture || '',
 ...(dep.installEvidence?.source==='windows-registry' ? [dep.installEvidence.view,dep.installEvidence.key] : []),
 ...(dep.binaryEvidence?.product ? [dep.artifactPath || dep.binaryEvidence.binaryPath,dep.binaryEvidence.resourceOffset ?? null] : []),
]);
const occurrence = dep => JSON.stringify([dep.coordKey || componentIdentity(dep),dep.artifactPath || dep.manifestPaths?.[0] || '']);
const needsAdvisory = dep => dep.ecosystem === 'system' || dep.ecosystem === 'binary' ||
 dep.provenance === 'binary' || dep.provenance === 'embedded' || dep.osPackageOwners?.length > 0;
function reportedComponents(artifact, matches = []) {
 if (artifact.metadata?.systemApplications) {
  const affected = new Set(matches.filter(m=>m.dep?.artifactTargetId===artifact.id &&
   !m.suppressed && !m.cpeFiltered && (m.cve?.id || m.advisoryId)).map(m=>occurrence(m.dep)));
  return (artifact.components || []).filter(dep=>dep.systemSection==='runtime' || affected.has(occurrence(dep)));
 }
 const affected = new Set(matches.filter(match =>
  (match.dep?.artifactTargetId || match.artifactTargetId) === artifact.id &&
  !match.cpeFiltered && (match.cve?.id || match.advisoryId)
 ).map(match => componentIdentity(match.dep || {})));
 return (artifact.components || []).filter(dep => {
  if(dep.installEvidence?.source==='windows-registry')return true;
  if(require('./product-catalog').imageProduct(dep))return true;
  if(affected.has(componentIdentity(dep)))return true;
  if(dep.imageRole==='transitive')return false;
  return !needsAdvisory(dep);
 });
}
function reportArtifacts(artifacts, matches) {
 return artifacts.map(artifact => {
  if (!Array.isArray(artifact.components)) return artifact;
  const components = reportedComponents(artifact, matches);
  // A distribution comparison needs the package database path and package identity.
  // The full installed file list can be megabytes and repeats for each advisory.
  const advisoryObservations = artifact.advisoryObservations?.map(item => {
   if (!item.dep?.ownedPaths) return item;
   const {ownedPaths,...dep} = item.dep;
   return {...item,dep};
  });
  return {...artifact, ...(advisoryObservations ? {advisoryObservations} : {}), componentCount:artifact.componentCount ?? artifact.components.length, components,
   componentDetailsFiltered:!!artifact.componentDetailsFiltered || components.length !== artifact.components.length};
 });
}
// Presentation only: keep the file observations in snapshots and JSON exports.
function windowsSoftwareFolders(target, files) {
 if (!require('./component-scope').isWindowsTarget(target)) return files;
 const normalize = value => String(value || '').replace(/\\/g,'/').replace(/^[a-z]:/i,'').replace(/^\/+|\/+$/g,'');
 const drive = /^[a-z]:/i.exec(target.metadata?.source || target.root || '')?.[0].toLowerCase() || 'c:';
 const installations = (target.deps || target.components || []).filter(d=>d.installEvidence?.source==='windows-registry' && d.installEvidence.kind==='program')
  .map(d=>({name:d.name,version:d.version,key:d.installEvidence.key,view:d.installEvidence.view,location:d.installEvidence.installLocation}))
  .filter(p=>p.location && !p.location.includes('%') && !/^\\\\/.test(p.location) && !p.location.split(/[\\/]/).includes('..'))
  .map(p=>({...p,folder:normalize(p.location),drive:/^[a-z]:/i.exec(p.location)?.[0].toLowerCase() || drive}))
  .filter(p=>p.folder).sort((a,b)=>b.folder.length-a.folder.length);
 const groups = new Map(), systemDirectories=target.metadata?.systemDirectories || [];
 const systemDirectoriesUnknown=!systemDirectories.length;
 for (const file of files) {
  const location=normalize(file.artifactPath || file.path || file.manifestPaths?.[0]), lower=location.toLowerCase();
  const fileDrive=/^[a-z]:/i.exec(file.artifactPath || file.path || '')?.[0].toLowerCase() || drive;
  const under=folder=>lower.startsWith(folder.toLowerCase()+'/');
  const system=systemDirectories.some(folder=>under(normalize(folder)));
  const declarations=file.binaryMetadata?.versionStrings || [];
  const windowsOperatingSystem=!system && declarations.some(v=>/^Microsoft Windows Operating System$/i.test(String(v?.ProductName || '').replace(/[®™]/g,'').trim()));
  const owner=installations.find(p=>p.drive===fileDrive && under(p.folder));
  const parts=location.split('/'), special=/^(?:Program Files(?: \(x86\))?|ProgramData)$/i.test(parts[0]);
  const folder=owner?.folder || (parts.length===1 ? '/' : parts.slice(0,special && parts.length>2 ? 2 : 1).join('/'));
  const key=windowsOperatingSystem ? 'windows-operating-system' : fileDrive+':'+folder.toLowerCase();
  if(!groups.has(key))groups.set(key,{artifactTargetId:target.id,folder:windowsOperatingSystem ? null : folder,windowsOperatingSystem,systemDirectoriesUnknown,
   fileCount:0,contentMismatchCount:0,products:[],productsTruncated:false,metadataUnavailable:0,registryPrograms:windowsOperatingSystem || !owner ? [] : installations.filter(p=>p.drive===fileDrive && p.folder.toLowerCase()===owner.folder.toLowerCase()).map(({name,version,key,view})=>({name,version,key,view}))});
  const group=groups.get(key);group.fileCount++;
  if(file.contentMismatch)group.contentMismatchCount++;
  if(!file.binaryMetadata || file.binaryMetadata.status==='unavailable' || file.binaryMetadata.partial)group.metadataUnavailable++;
  for(const values of declarations) {
   if (typeof values?.ProductName==='string' && values.ProductName.length>512 || typeof values?.ProductVersion==='string' && values.ProductVersion.length>512)group.productsTruncated=true;
   const product={name:typeof values?.ProductName==='string' ? values.ProductName.slice(0,512) : null,version:typeof values?.ProductVersion==='string' ? values.ProductVersion.slice(0,512) : null};
   if(!product.name && !product.version)continue;
   if(group.products.some(p=>p.name===product.name && p.version===product.version))continue;
   if(group.products.length<32)group.products.push(product);else group.productsTruncated=true;
  }
 }
 return [...groups.values()];
}
function reportedUnmanagedInventory(files, artifacts) {
 const windows=new Map(artifacts.filter(a=>require('./component-scope').isWindowsTarget(a)).map(a=>[a.id,a]));
 const out=files.filter(f=>!windows.has(f.artifactTargetId));
 for(const [id,target] of windows) {
  const unknown=target.productInventory?.unidentified;
  const paths=unknown && new Set(unknown.map(f=>f.path));
  const native=files.filter(f=>f.artifactTargetId===id && f.provenance==='binary' && (!paths || paths.has(f.path)));
  out.push(...windowsSoftwareFolders(target,native));
  out.push(...files.filter(f=>f.artifactTargetId===id && f.provenance!=='binary').map(f=>({...f,hashLookup:'not-consulted'})));
 }
 return out;
}
module.exports = {componentIdentity, occurrence, reportedComponents, reportArtifacts, windowsSoftwareFolders, reportedUnmanagedInventory};
