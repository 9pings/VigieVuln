'use strict';
// Conservative local GCVE matching. This module never performs network I/O.
// Records and typed relationships are retained; only explicit package coordinates
// are indexed. Unrecognised formats/versions remain unknown, never "not affected".
const path = require('node:path');
const { compareMavenVersions } = require('../../codecs/maven/version');
const { osvEcosystemFor, osvPkgName } = require('../osv/query');
const FORMAT = 'vigievuln-gcve-index/1';
const MAX_RECORD = 16 * 1024 * 1024;
const validId = id => typeof id === 'string' && id.length <= 255 && /^GCVE-[0-9]+-[\x22-\x7e]+$/i.test(id);
const gcveKey = id => String(id || '').replace(/^gcve-/i, 'GCVE-');

function extensions(record) {
 const blocks = [record?.x_gcve, record?.containers?.cna?.x_gcve];
 for (const x of (record?.containers?.adp || [])) blocks.push(x?.x_gcve);
 return blocks.flatMap(x => Array.isArray(x) ? x : x && typeof x === 'object' ? [x] : []);
}
function identity(record, gna) {
 const extensionsFound = extensions(record).filter(x => validId(x?.vulnId));
 const rawId = record?.cveMetadata?.vulnId || extensionsFound[0]?.vulnId;
 if (!validId(rawId)) throw Error('GCVE record is missing a valid identifier');
 const id = gcveKey(rawId), m = /^GCVE-([0-9]+)-/i.exec(id);
 if (gna != null && String(Number(m[1])) !== String(Number(gna))) throw Error('GCVE record namespace does not match GNA');
 if (extensionsFound.some(x => gcveKey(x.vulnId).toLowerCase() !== id.toLowerCase())) throw Error('ambiguous GCVE record identifiers');
 const recordTypes = [...new Set(extensionsFound.map(x => String(x.recordType || 'advisory').toLowerCase()))];
 const recordType = recordTypes.length ? (recordTypes.length === 1 ? recordTypes[0] : 'unknown') : 'advisory';
 const relationships = extensionsFound.flatMap(x => Array.isArray(x.relationships) ? x.relationships : []);
 // Only an explicit equal relationship or CVE ID carried by the very same CVE
 // record is an alias. Opposes/subset/superset/related must not be merged.
 const aliases = new Set();
 const cve = record?.cveMetadata?.cveId;
 if (typeof cve === 'string' && /^CVE-\d{4}-\d{4,}$/i.test(cve) && !relationships.some(r =>
   String(r?.destId || '').toLowerCase() === cve.toLowerCase() && String(r?.type || '').toLowerCase() !== 'equal')) aliases.add(cve.toUpperCase());
 for (const r of relationships) if (String(r?.type || '').toLowerCase() === 'equal' &&
     (!r.srcId || String(r.srcId).toLowerCase() === id.toLowerCase()) &&
     typeof r.destId === 'string' && (/^CVE-\d{4}-\d{4,}$/i.test(r.destId) || validId(r.destId)))
  aliases.add(/^CVE-/i.test(r.destId) ? r.destId.toUpperCase() : gcveKey(r.destId));
 return { id, gna: Number(m[1]), recordType, aliases:[...aliases], relationships };
}

function explicitPackage(a) {
 // A purl unambiguously declares its ecosystem; never infer from a product name.
 const purl = typeof a?.packageURL === 'string' ? a.packageURL : typeof a?.purl === 'string' ? a.purl : null;
 if (purl) {
  const m = /^pkg:([a-z]+)\/([^?#@]+)$/i.exec(purl);
  if (!m) return null;
  let value; try { value = decodeURIComponent(m[2]); } catch { return null; }
  const eco = {maven:'Maven',npm:'npm',pypi:'PyPI',composer:'Packagist',nuget:'NuGet',golang:'Go',gem:'RubyGems',cargo:'crates.io'}[m[1].toLowerCase()];
  if (!eco) return null;
  if (eco === 'Maven') { const n=value.lastIndexOf('/'); if(n<1 || n===value.length-1) return null; value=value.slice(0,n)+':'+value.slice(n+1); }
  return { ecosystem:eco, name:value };
 }
 // CVE Records sometimes carry a Maven g:a and a declared Maven collection.
 if (typeof a?.packageName === 'string' && /^[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+$/.test(a.packageName) &&
     typeof a.collectionURL === 'string' && /^https:\/\/(?:repo\.maven\.apache\.org|repo1\.maven\.org)\/maven2\/?$/i.test(a.collectionURL))
  return { ecosystem:'Maven', name:a.packageName };
 return null;
}
const keyOf = (eco, name) => `${eco}:${['npm','NuGet'].includes(eco) ? name.toLowerCase() : eco === 'PyPI' ? name.toLowerCase().replace(/[-_.]+/g, '-') : name}`;

function buildGcveIndex(sources) {
 const byPackage = Object.create(null), records = [], coverage = [];
 for (const source of sources || []) {
  if (!source || !Number.isSafeInteger(source.gna) || source.gna < 0 || !Array.isArray(source.records)) throw Error('invalid GCVE source snapshot');
  let matched = 0, unindexed = 0;
  for (const raw of source.records) {
   if (Buffer.byteLength(JSON.stringify(raw)) > MAX_RECORD) throw Error('GCVE record exceeds size limit');
   const ident = identity(raw, source.gna);
   const stored = { ...ident, sourceUrl:source.sourceUrl || null, collectedAt:source.collectedAt || null, raw };
   records.push(stored);
   if (ident.recordType !== 'advisory' || raw?.cveMetadata?.state !== 'PUBLISHED') { unindexed++; continue; }
   let found = false;
   for (const a of (raw?.containers?.cna?.affected || [])) {
    const p = explicitPackage(a);
    if (!p) continue;
    const k = keyOf(p.ecosystem, p.name);
    (byPackage[k] ||= []).push({ record:stored, affected:a }); found = true;
   }
   if (found) matched++; else unindexed++;
  }
  coverage.push({ gna:source.gna, sourceUrl:source.sourceUrl || null, collectedAt:source.collectedAt || null,
   complete:source.complete === true, records:source.records.length, indexed:matched, unindexed });
 }
 const times = coverage.map(c => Date.parse(c.collectedAt)).filter(Number.isFinite);
 return {format:FORMAT, builtAt:new Date().toISOString(), ...(times.length === coverage.length && times.length ? {_fadSnapshot:{collectedAt:new Date(Math.min(...times)).toISOString()}} : {}), coverage, byPackage, records};
}

function bound(v) { return typeof v === 'string' && v.length <= 256 && /^[0-9][A-Za-z0-9._+-]*$/.test(v) && !/\d{16}/.test(v); }
// true/false/null = affected/unaffected/undecidable for ONE affected entry.
function affectedVersion(version, a, ecosystem) {
 if (typeof version !== 'string' || !version || !a || !Array.isArray(a.versions)) return null;
 let unknown = false; const statuses = [];
 for (const v of a.versions) {
  if (!v || !['affected','unaffected','unknown'].includes(v.status) || typeof v.version !== 'string') { unknown=true; continue; }
  const ranged = v.lessThan != null || v.lessThanOrEqual != null;
  if (v.lessThan != null && v.lessThanOrEqual != null) { unknown=true; continue; }
  if (!ranged) {
   if (version === v.version) statuses.push(v.status);
   else if (ecosystem === 'Maven' && String(v.versionType || '').toLowerCase() === 'maven' && bound(version) && bound(v.version)) {
    if (compareMavenVersions(version,v.version) === 0) statuses.push(v.status);
   } else unknown=true;
   continue;
  }
  if (ecosystem !== 'Maven' || !bound(version) || String(v.versionType || '').toLowerCase() !== 'maven' ||
      !(v.version === '0' || bound(v.version)) || !(v.lessThan === '*' || bound(v.lessThan ?? v.lessThanOrEqual))) { unknown=true; continue; }
  const lower = v.version === '0' || compareMavenVersions(version, v.version) >= 0;
  const upper = v.lessThan === '*' || (v.lessThan != null ? compareMavenVersions(version, v.lessThan) < 0 : compareMavenVersions(version, v.lessThanOrEqual) <= 0);
  if (!lower || !upper) continue;
  let state = v.status;
  if (v.changes != null) {
   if (!Array.isArray(v.changes) || v.changes.some(c => !bound(c?.at) || !['affected','unaffected','unknown'].includes(c.status))) { unknown=true; continue; }
   const changes = [...v.changes].sort((a,b)=>compareMavenVersions(a.at,b.at));
   for (const change of changes) if (compareMavenVersions(version,change.at) >= 0) state=change.status;
  }
  statuses.push(state);
 }
 if (statuses.includes('unknown') || (statuses.includes('affected') && statuses.includes('unaffected'))) return null;
 if (unknown) return null;
 if (statuses.includes('affected')) return true;
 if (statuses.includes('unaffected')) return false;
 if (a.defaultStatus === 'affected') return true;
 if (a.defaultStatus === 'unaffected') return false;
 return null;
}

function gcveMetrics(cna) {
 for (const key of ['cvssV4_0', 'cvssV3_1', 'cvssV3_0', 'cvssV2_0']) {
  for (const metric of Array.isArray(cna.metrics) ? cna.metrics : []) {
   const cvss = metric?.[key], score = cvss?.baseScore;
   if (typeof score !== 'number' || !Number.isFinite(score) || score < 0 || score > 10) continue;
   const severity = key === 'cvssV2_0'
    ? (score < 4 ? 'LOW' : score < 7 ? 'MEDIUM' : 'HIGH')
    : (score === 0 ? 'NONE' : score < 4 ? 'LOW' : score < 7 ? 'MEDIUM' : score < 9 ? 'HIGH' : 'CRITICAL');
   return { severity, score, cvssVector: typeof cvss.vectorString === 'string' ? cvss.vectorString : null };
  }
 }
 return { severity:'UNKNOWN', score:null };
}

function matchGcveDeps(deps, index) {
 if (!index || index.format !== FORMAT || !index.byPackage || !Array.isArray(index.coverage)) throw Error('invalid GCVE index');
 const matches = [], unknown = [], seen = new Set();
 for (const dep of deps.values()) {
  if (dep.provenance === 'binary' || !['maven','npm','yarn','nuget','composer','pypi','go','ruby','cargo'].includes(dep.ecosystem)) continue;
  const ecosystem = osvEcosystemFor(dep), name = osvPkgName(dep);
  if (!ecosystem || !name) continue;
  for (const ver of ((dep.versions?.length ? dep.versions : [dep.version]) || [])) {
   if (!ver || /\$\{/.test(String(ver))) continue;
   for (const item of index.byPackage[keyOf(ecosystem,name)] || []) {
    const itemKey = `${dep.coordKey || name}|${ver}|${item.record.id}`;
    if (seen.has(itemKey)) continue;
    const result = affectedVersion(String(ver),item.affected,ecosystem);
    if (result === null) { unknown.push({ id:item.record.id, package:name, version:ver }); continue; }
    if (!result) continue;
    seen.add(itemKey);
    const meta = item.record, raw = meta.raw, cna = raw?.containers?.cna || {};
    const description = (cna.descriptions || []).find(x => String(x.lang || '').startsWith('en'))?.value || (cna.descriptions || [])[0]?.value || '';
    const realCve = meta.aliases.find(x=>/^CVE-\d{4}-\d{4,}$/i.test(x));
    matches.push({ dep:ver === dep.version ? dep : {...dep,version:ver}, source:`GCVE:GNA-${meta.gna}`, confidence:'exact',
     cve:{id:realCve || meta.id, gcve:meta.id, aliases:meta.aliases.filter(x=>x!==realCve).concat(realCve ? [meta.id] : []),
      ...gcveMetrics(cna), description:String(description), published:raw?.cveMetadata?.datePublished || null,
      modified:raw?.cveMetadata?.dateUpdated || null, fixVersion:null, fixEvaluation:'unknown', gcveSource:meta.sourceUrl, gcveRecordType:meta.recordType, gcveRelationships:meta.relationships} });
   }
  }
 }
 return {matches,unknown,coverage:index.coverage};
}

function readGcveIndex(file) {
 const parent=path.dirname(file),cacheDir=path.basename(parent)==='gcve-data'?path.dirname(parent):parent;
 const value=require('../../cache/repository').createCacheRepository(cacheDir).get('catalogue','gcve')?.value;
 if (value?.format !== FORMAT || !Array.isArray(value.coverage) || !value.byPackage || typeof value.byPackage !== 'object') throw Error('invalid GCVE index');
 return value;
}
/** The date of a saved GCVE index: its oldest GNA collection; null when one is undated. */
function gcveIndexDate(index) {
 const times=(Array.isArray(index?.coverage)?index.coverage:[]).map(c=>Date.parse(c?.collectedAt));
 return times.length && times.every(t=>Number.isFinite(t) && t>0) ? Math.min(...times) : null;
}
/** --max-advisory-age: why saved GCVE data of this date is not used (as if none were saved), or null. */
function gcveTooOld(fetchedAt, what='The saved GCVE index') {
 const policy=require('../../cache/policy');
 return policy.withinMaxAge(fetchedAt) ? null : policy.tooOld(what,fetchedAt);
}
function writeGcveIndex(file, index) {
 if (index?.format !== FORMAT) throw Error('invalid GCVE index');
 const parent=path.dirname(file),cacheDir=path.basename(parent)==='gcve-data'?path.dirname(parent):parent;
 require('../../cache/repository').createCacheRepository(cacheDir).put('catalogue','gcve',index);
}

module.exports = { FORMAT, validId, identity, explicitPackage, buildGcveIndex, affectedVersion, matchGcveDeps, readGcveIndex, writeGcveIndex, gcveIndexDate, gcveTooOld };
