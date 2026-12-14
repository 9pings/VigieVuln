'use strict';

// Project exports retain the complete advisory history for every resolved
// package, including versions other than the one in the descriptor.
const path=require('node:path');
const {openCacheDb}=require('./db');
const {packageName}=require('../advisories/store');
const packageScope=(ecosystem,name)=>'project-package:'+JSON.stringify([ecosystem,ecosystem==='Maven'?name:packageName(ecosystem,name)]);

function buildProjectScope(resolved,{cves=[],imageReferences=[],images=true,preferSbom=false}={}){
 const refs=require("../inventory/deps-descriptor").serializeImageReferences(imageReferences,{images});
 const {osvEcosystemFor,osvPkgName}=require('../providers/osv/query');
 const packages=new Map();
 for(const d of resolved.values()){
  if(d.scope==='parent'||d.provenance==='binary'||d.ecosystem==='binary')continue;
  const ecosystem=osvEcosystemFor(d),name=osvPkgName(d);
  // Source dependencies without a registry ecosystem have no package scope.
  if(ecosystem===null)continue;
  if(typeof name!=='string'||!name||name.includes('undefined'))continue;
  packages.set(JSON.stringify([ecosystem,name]),{ecosystem,name});
 }
 const project={schema:1,packages:[...packages.values()],cves:[...new Set(cves.filter(id=>/^CVE-\d{4}-\d{4,7}$/.test(id||'')))],imageReferences:refs,imagePreferSbom:!!preferSbom};
 return project;
}

function imageInventoryKeys(item,preferSbom=false){
 const crypto=require('node:crypto'),hash=x=>crypto.createHash('sha256').update(JSON.stringify(x)).digest('hex');
 const p=require('../images/registry').parseReference(item.reference),canonical=`${p.registry}/${p.repository}@${p.reference}`;
 return [hash([canonical,item.platform||null,!!preferSbom]),hash([item.reference,item.platform||null,!!preferSbom])];
}
function validateImageSnapshotCompleteness(scope,repository){
 const refs=require('../inventory/deps-descriptor').serializeImageReferences(scope?.imageReferences);
 if(scope?.imageReferences != null && (!Array.isArray(scope.imageReferences) || scope.imageReferences.length!==refs.length))throw Error('invalid prepared image references');
 for(const item of refs){
  const entries=imageInventoryKeys(item,scope.imagePreferSbom).map(key=>repository.get('image-inventory',key)).filter(Boolean);
  if(!entries.length)throw Error(`prepared image inventory is missing: ${item.reference}`);
  let valid=false;
  for(const entry of entries)try{require('../artifacts/scan').validateSnapshot(entry.value);valid=true;break}catch{}
  if(!valid)throw Error(`prepared image inventory is invalid: ${item.reference}`);
 }
 return {images:refs.length};
}

function buildProjectSnapshot(sourceDir,targetDir,project,accessed=require('./access-log').accessLog(sourceDir)){
 if(project?.schema!==1||!Array.isArray(project.packages)||(!project.packages.length && !project.imageReferences?.length && require('./access-log').isEmpty(accessed)))throw Error('invalid or empty prepared project scope');
 const imageRefs=require('../inventory/deps-descriptor').serializeImageReferences(project.imageReferences);
 if(project.imageReferences?.length && imageRefs.length!==project.imageReferences.length)throw Error('invalid prepared image reference');
 if(imageRefs.length)validateImageSnapshotCompleteness(project,require('./repository').createCacheRepository(sourceDir));
 const db=openCacheDb({cacheDir:targetDir});
 const quote=s=>`'${s.replace(/'/g,"''")}'`;
 try{
  db.exec(`ATTACH DATABASE ${quote(path.join(sourceDir,'cache.sqlite'))} AS source`);
  // Pin one source snapshot while collecting identities and copying records.
  db.exec('BEGIN');
  db.exec('CREATE TEMP TABLE wanted_packages(ecosystem TEXT, package_key TEXT, query_key TEXT, PRIMARY KEY(ecosystem,query_key)) WITHOUT ROWID; CREATE TEMP TABLE wanted_advisories(source TEXT,id TEXT,PRIMARY KEY(source,id)) WITHOUT ROWID; CREATE TEMP TABLE wanted_cves(cve TEXT PRIMARY KEY) WITHOUT ROWID;');
  // The cache holds what every scan of this machine fetched: POMs, publisher advisories,
  // system trackers, CVE records. Beside the advisories of the project packages, only
  // what the preparation read or wrote is exported. A namespace described by a snapshot
  // is one dataset: it is exported whole, so the snapshot stays true.
  db.exec(`CREATE TEMP TABLE wanted_entries(namespace TEXT,key TEXT,PRIMARY KEY(namespace,key)) WITHOUT ROWID; CREATE TEMP TABLE wanted_snapshots(namespace TEXT PRIMARY KEY) WITHOUT ROWID;`);
  const addEntry=db.prepare('INSERT OR IGNORE INTO wanted_entries VALUES(?,?)'),addSnapshot=db.prepare('INSERT OR IGNORE INTO wanted_snapshots VALUES(?)');
  for(const [namespace,keys] of accessed.entries)for(const key of keys)addEntry.run(namespace,key);
  for(const namespace of accessed.snapshots)addSnapshot.run(namespace);
  db.exec('INSERT OR IGNORE INTO wanted_entries SELECT e.namespace,e.key FROM source.cache_entries e JOIN wanted_snapshots s ON s.namespace=e.namespace');
  // The GCVE index describes the GCVE records, which are exported whole.
  addEntry.run('catalogue','gcve');
  const add=db.prepare('INSERT OR IGNORE INTO wanted_packages VALUES(?,?,?)');
  for(const p of project.packages){if(!p||typeof p.ecosystem!=='string'||typeof p.name!=='string'||!p.name)throw Error('invalid project package');add.run(p.ecosystem,packageName(p.ecosystem,p.name),p.ecosystem==='Maven'?p.name:packageName(p.ecosystem,p.name));}
  // A package the preparation looked up without the descriptor listing it (a system
  // package, the module of an identified binary, an artifact found in an image) is
  // exported like a project package. Product names are looked up for Maven artifacts only.
  for(const [ecosystem,keys] of accessed.packages)if(ecosystem!=='CVEProduct')for(const pair of keys){const [packageKey,queryKey]=JSON.parse(pair);add.run(ecosystem,packageKey,queryKey);}
  db.exec(`INSERT OR IGNORE INTO wanted_advisories SELECT source,id FROM source.advisory_records WHERE source NOT IN ('osv','vigievuln','cveproject','cveproject-legacy');
   INSERT OR IGNORE INTO wanted_advisories SELECT p.source,p.id FROM source.advisory_packages p JOIN wanted_packages w ON w.ecosystem=p.ecosystem AND w.package_key=p.name_key;
   INSERT OR IGNORE INTO wanted_advisories SELECT p.source,p.id FROM source.advisory_packages p JOIN wanted_packages w ON w.ecosystem='Maven' AND p.ecosystem='CVEProduct' AND p.name_key=lower(substr(w.package_key,instr(w.package_key,':')+1));
   INSERT OR IGNORE INTO wanted_advisories SELECT q.source,q.id FROM source.advisory_query_ids q JOIN wanted_packages w ON w.ecosystem=q.ecosystem AND w.query_key=q.name_key;
   INSERT OR IGNORE INTO wanted_cves SELECT DISTINCT l.cve FROM source.cve_lookup l JOIN wanted_packages w ON w.ecosystem='Maven' AND ((l.kind='package' AND l.lookup_key=lower(w.package_key)) OR (l.kind='product' AND l.lookup_key=lower(substr(w.package_key,instr(w.package_key,':')+1))));`);
  const addRecord=db.prepare('INSERT OR IGNORE INTO wanted_advisories SELECT source,id FROM source.advisory_records WHERE source=? AND id=?');
  for(const [source,ids] of accessed.records)for(const id of ids)addRecord.run(source,id);
  const {decompress}=require('./advisory-compression');
  const addCve=db.prepare('INSERT OR IGNORE INTO wanted_cves VALUES(?)');
  // Some findings (for example a vendored JS advisory) have no retained
  // package advisory or CVE lookup entry. Their explicitly warmed NVD records
  // must still travel with the project snapshot.
  for(const id of Array.isArray(project.cves)?project.cves:[]) {
   if(/^CVE-\d{4}-\d{4,7}$/.test(id||'')) addCve.run(id);
  }
  for(const id of accessed.cves)if(/^CVE-\d{4}-\d{4,7}$/.test(id))addCve.run(id);
  // A CMS instance is matched offline, against the real tree, from the publisher
  // advisories warmed here: the records of the CVEs they name travel with them.
  const zlib=require('node:zlib');
  for(const row of db.prepare("SELECT e.encoding,e.payload FROM source.cache_entries e JOIN wanted_entries w ON w.namespace=e.namespace AND w.key=e.key WHERE e.namespace='application-snapshot'").all()){
   const body=row.encoding.endsWith('+deflate')?zlib.inflateRawSync(Buffer.from(row.payload),{maxOutputLength:134217728}):Buffer.from(row.payload);
   for(const id of body.toString('utf8').match(/CVE-\d{4}-\d{4,7}/g)||[])addCve.run(id);
  }
  const rows=db.prepare('SELECT r.envelope_deflate,r.envelope_bytes FROM source.advisory_records r JOIN wanted_advisories w USING(source,id)');
  for(const row of rows.all()){
   const text=decompress(row.envelope_deflate,row.envelope_bytes).toString('utf8');
   for(const id of text.match(/CVE-\d{4}-\d{4,}/g)||[])addCve.run(id);
  }
  // Keep native revisions, including withdrawals, for retained index buckets.
  db.exec("INSERT OR IGNORE INTO wanted_advisories SELECT r.source,r.id FROM source.advisory_records r JOIN wanted_cves c ON c.cve=r.id WHERE r.source IN ('cveproject','cveproject-legacy')");
  {
   db.exec(`INSERT INTO advisory_records SELECT r.* FROM source.advisory_records r JOIN wanted_advisories w USING(source,id);
    INSERT INTO advisory_packages SELECT p.* FROM source.advisory_packages p JOIN wanted_advisories w USING(source,id);
    INSERT INTO advisory_observations SELECT o.* FROM source.advisory_observations o JOIN wanted_advisories w USING(source,id);
    INSERT INTO advisory_queries SELECT q.* FROM source.advisory_queries q JOIN wanted_packages w ON w.ecosystem=q.ecosystem AND w.query_key=q.name_key;
    INSERT INTO advisory_query_ids SELECT q.* FROM source.advisory_query_ids q JOIN wanted_packages w ON w.ecosystem=q.ecosystem AND w.query_key=q.name_key;
    INSERT INTO advisory_coverage SELECT * FROM source.advisory_coverage WHERE source<>'osv';
    INSERT INTO cache_entries SELECT e.* FROM source.cache_entries e JOIN wanted_entries w ON w.namespace=e.namespace AND w.key=e.key WHERE e.namespace NOT IN ('airgap-project','airgap-cve-index','image-inventory','auxiliary') AND NOT (e.namespace='catalogue' AND (e.key IN ('euvd-targeted','certfr-targeted','kev-targeted','epss') OR e.key GLOB 'image-tags-*'));
    INSERT INTO cache_snapshots SELECT * FROM source.cache_snapshots WHERE namespace='cve_lookup' OR namespace IN (SELECT namespace FROM wanted_snapshots);
    INSERT INTO cve_lookup SELECT l.* FROM source.cve_lookup l WHERE EXISTS(SELECT 1 FROM wanted_packages w WHERE w.ecosystem='Maven' AND ((l.kind='package' AND l.lookup_key=lower(w.package_key)) OR (l.kind='product' AND l.lookup_key=lower(substr(w.package_key,instr(w.package_key,':')+1)))));
    INSERT INTO package_versions SELECT * FROM source.package_versions;
    INSERT INTO resource_bodies SELECT * FROM source.resource_bodies;
    INSERT INTO resource_chunks SELECT * FROM source.resource_chunks;
    INSERT INTO resources SELECT * FROM source.resources;`);
   // The CVE-record lane (lib/advisories/product-records.js) read the local CVE list under the identity keys of
   // the catalogued runtimes and services of the targets: those rows travel, not the other products'.
   const {KEY_PREFIX}=require('../advisories/product-records');
   const recordKeys=[...(accessed.cveRecordKeys||[])].filter(key=>typeof key==='string'&&key.startsWith(KEY_PREFIX)).sort();
   const insertRecordRows=db.prepare("INSERT OR IGNORE INTO cve_lookup SELECT * FROM source.cve_lookup WHERE kind='product' AND lookup_key=?");
   for(const key of recordKeys)insertRecordRows.run(key);
   // Image inventories are scoped to reviewed references and platforms; other
   // projects' registry identities and inventories must not enter the archive.
   const insertImage=db.prepare("INSERT OR IGNORE INTO cache_entries SELECT * FROM source.cache_entries WHERE namespace='image-inventory' AND key=?");
   for(const item of imageRefs)for(const prefer of [false,true])for(const key of imageInventoryKeys(item,prefer))insertImage.run(key);
   const insertRegistry=db.prepare("INSERT OR IGNORE INTO cache_entries SELECT * FROM source.cache_entries WHERE namespace='catalogue' AND key=?");
   for(const item of imageRefs){const ref=require('../images/registry').parseReference(item.reference),key='image-tags-'+require('node:crypto').createHash('sha256').update(`${ref.registry}/${ref.repository}`).digest('hex');insertRegistry.run(key);}
   db.exec("UPDATE advisory_coverage SET complete=0,entry_json=json_set(entry_json,'$.complete',json('false')) WHERE source IN ('cveproject','cveproject-legacy')");
   // A project index proves coverage only for its exported package buckets.
   // Preserve the source timestamp and never claim global index completeness.
   const indexSnapshot=db.prepare("SELECT * FROM source.cache_snapshots WHERE namespace='cve_lookup'").get();
   if(indexSnapshot){
    const indexMeta=JSON.parse(indexSnapshot.metadata_json);indexMeta.projectScoped=true;
    db.prepare("UPDATE cache_snapshots SET complete=0,metadata_json=? WHERE namespace='cve_lookup'").run(JSON.stringify(indexMeta));
    const marker=db.prepare("INSERT OR REPLACE INTO cache_entries(namespace,key,fetched_at,expires_at,stale,encoding,payload,metadata_json) VALUES('airgap-cve-index',?,?,NULL,?,'json',?,'{}')");
    const existing=db.prepare("SELECT fetched_at,stale FROM source.cache_entries WHERE namespace='airgap-cve-index' AND key=?");
    for(const p of db.prepare("SELECT query_key FROM wanted_packages WHERE ecosystem='Maven'").all()){
     const coord=p.query_key.toLowerCase(),artifact=coord.slice(coord.indexOf(':')+1);
     const coverage=indexSnapshot.complete===1?indexSnapshot:existing.get(`p:${coord}`);
     if(coverage){
      marker.run(`p:${coord}`,coverage.fetched_at,coverage.stale,Buffer.from('{}'));
      const productCoverage=indexSnapshot.complete===1?indexSnapshot:existing.get(`a:${artifact}`);
      if(productCoverage)marker.run(`a:${artifact}`,productCoverage.fetched_at,productCoverage.stale,Buffer.from('{}'));
     }
    }
    // A record-lane key is covered as a Maven product bucket is ("a:" + lookup key; no artifactId holds a colon),
    // and only when the list read held the complete archive: otherwise the lane stays partial offline.
    const sourceMeta=JSON.parse(indexSnapshot.metadata_json);
    for(const key of recordKeys){
     const coverage=indexSnapshot.complete===1&&sourceMeta.fullArchive?indexSnapshot:existing.get(`a:${key}`);
     if(coverage)marker.run(`a:${key}`,coverage.fetched_at,coverage.stale,Buffer.from('{}'));
    }
   }
   // Outside Maven, the complete archive is what proves online that a package was
   // consulted. The project snapshot is not that corpus, so the consultation is
   // recorded for each exported package; an offline scan would otherwise report
   // every package as lacking its second advisory source.
   if(indexSnapshot && indexSnapshot.complete===1){
    const sourceMeta=JSON.parse(indexSnapshot.metadata_json);
    const native=db.prepare("SELECT entry_json FROM source.advisory_coverage WHERE source='cveproject' AND ecosystem='*' AND slot='current'").get();
    if(sourceMeta.fullArchive && sourceMeta.releaseTag && JSON.parse(native?.entry_json||'{}').provenance?.releaseTag===sourceMeta.releaseTag){
     const provenance=JSON.stringify({transport:'project-archive',stale:indexSnapshot.stale===1,releaseTag:sourceMeta.releaseTag,documentHashes:{}});
     db.prepare("INSERT OR IGNORE INTO advisory_queries SELECT 'cveproject',ecosystem,query_key,'*',query_key,?,?,? FROM wanted_packages WHERE ecosystem<>'Maven'").run(indexSnapshot.fetched_at,indexSnapshot.stale,provenance);
     db.exec(`INSERT OR IGNORE INTO advisory_query_ids SELECT 'cveproject',w.ecosystem,w.query_key,'*',p.id,row_number() OVER (PARTITION BY w.ecosystem,w.query_key ORDER BY p.id)-1,NULL
      FROM wanted_packages w JOIN source.advisory_packages p ON p.source='cveproject' AND p.ecosystem=w.ecosystem AND p.name_key=w.package_key
      JOIN advisory_records r ON r.source='cveproject' AND r.id=p.id WHERE w.ecosystem<>'Maven'`);
    }
   }
   // These per-CVE enrichments may contain observations from other projects.
   // Keep only the CVEs of this descriptor: encountered while preparing it, or named
   // by the advisories it exports.
   const keep=new Set(db.prepare('SELECT cve FROM wanted_cves').all().map(row=>row.cve));
   const cached=db.prepare("SELECT * FROM source.cache_entries WHERE namespace='catalogue' AND key IN ('euvd-targeted','certfr-targeted','kev-targeted','epss')").all();
   const insertCache=db.prepare('INSERT INTO cache_entries(namespace,key,fetched_at,expires_at,stale,encoding,payload,metadata_json) VALUES(?,?,?,?,?,?,?,?)');
   const decode=row=>{
    const raw=row.encoding==='json+deflate'?zlib.inflateRawSync(row.payload,{maxOutputLength:134217728}):row.encoding==='json'?row.payload:null;
    return raw?JSON.parse(Buffer.from(raw).toString('utf8')):undefined;
   };
   const insertValue=(row,value)=>{
    const bytes=Buffer.from(JSON.stringify(value)),compressed=bytes.length>=4096,metadata=JSON.parse(row.metadata_json);
    delete metadata.uncompressedBytes;if(compressed)metadata.uncompressedBytes=bytes.length;
    insertCache.run(row.namespace,row.key,row.fetched_at,row.expires_at,row.stale,compressed?'json+deflate':'json',compressed?zlib.deflateRawSync(bytes,{level:1}):bytes,JSON.stringify(metadata));
   };
   const isMap=value=>!!value && !!value.entries && typeof value.entries==='object' && !Array.isArray(value.entries);
   for(const row of cached){
    const value=decode(row);
    if(value===undefined)throw Error(`invalid ${row.key} cache encoding`);
    if(!isMap(value))throw Error(`invalid ${row.key} cache`);
    value.entries=Object.fromEntries(Object.entries(value.entries).filter(([id])=>keep.has(id)));
    insertValue(row,value);
   }
   // A shared registry map (existence, latest versions, licences, end of life) holds
   // the packages of every scan under one entry: keep the keys this preparation used.
   const copyEntry=db.prepare('INSERT INTO cache_entries SELECT * FROM source.cache_entries WHERE namespace=? AND key=?');
   for(const row of db.prepare("SELECT e.* FROM source.cache_entries e JOIN wanted_entries w ON w.namespace=e.namespace AND w.key=e.key WHERE e.namespace='auxiliary'").all()){
    const value=decode(row);
    if(!isMap(value)){copyEntry.run(row.namespace,row.key);continue;}
    const used=accessed.maps.get(row.key)||new Set(),kept=object=>Object.fromEntries(Object.entries(object).filter(([name])=>used.has(name)));
    value.entries=kept(value.entries);
    if(value.fetchedAt && typeof value.fetchedAt==='object')value.fetchedAt=kept(value.fetchedAt);
    insertValue(row,value);
   }
   db.exec('INSERT INTO nvd_records SELECT n.* FROM source.nvd_records n JOIN wanted_cves w USING(cve)');
   const global=db.prepare("SELECT slot,fetched_at,complete,stale,entry_json FROM source.advisory_coverage WHERE source='osv' AND ecosystem=?");
   const insert=db.prepare('INSERT OR REPLACE INTO advisory_coverage(source,ecosystem,slot,fetched_at,complete,stale,entry_json) VALUES(?,?,?,?,?,?,?)');
   for(const p of db.prepare('SELECT ecosystem,query_key FROM wanted_packages').all())for(const row of global.all(p.ecosystem)){
    const ecosystem=packageScope(p.ecosystem,p.query_key),entry=JSON.parse(row.entry_json);entry.ecosystem=ecosystem;
    insert.run('osv',ecosystem,row.slot,row.fetched_at,row.complete,row.stale,JSON.stringify(entry));
   }
  }
  db.exec('COMMIT');
  db.exec('DETACH DATABASE source');
  db.exec('PRAGMA wal_checkpoint(TRUNCATE); PRAGMA journal_mode=DELETE');
 }finally{db.close()}
 return {packages:project.packages.length,images:imageRefs.length};
}
module.exports={buildProjectScope,buildProjectSnapshot,validateImageSnapshotCompleteness,imageInventoryKeys,packageScope};
