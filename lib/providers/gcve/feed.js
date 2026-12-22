'use strict';
// Signed GCVE directory + bounded, explicit GNA origin allowlist. A verified
// directory establishes entry provenance, not trust in each GNA's assertions.
const crypto = require('node:crypto');
const { buildGcveIndex, readGcveIndex, writeGcveIndex, gcveIndexDate, gcveTooOld } = require('./local-index');
const DIRECTORY = 'https://gcve.eu/dist/gcve.json';
const SIGNATURE = 'https://gcve.eu/dist/gcve.json.sigsha512';
const TRUSTED_KEY = `-----BEGIN PUBLIC KEY-----
MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAuZrjI/aiXgAd4rnrWfnR
FLeUzLZNfu6G+ytNQfRSI6NdAD2mBatwEbGtdDxO27DycgRiOmv6ILxpbMjCvtaD
TQwUuTKbPK/c3E827p0Ohe0zKUz2IE5WHNg6JGAvFiCkdTo3ALlsw+thB0IfkBEV
DYJ0OpQ1J7qXL2FJWcfC0PmYDasIfv/17t4UTe2T+TcpyYfL/B/wg3gzbCys9wk6
H0jbJI/PQTzVusb4rWTOLYafTtuQ7ihXhXoJT1bFYzn+Vi5hnV/zhJyvh6CIRutR
KWYHw6Ok+FzzJWESsG+SUd+ZprwDPpGhSLLM1vnNh6EZi8g9Ji1jXZnINCWd/iKd
/gnK0gvplHGh6m0FWb3/KNLnbmoQNjiisuq/rqsZLUt+Vg193i0xSjJBFT9hEYr8
D36OOmJyToyi9DVk2T5BbP8miNCdHJUdp78a4gez8k2Vxq4eOmmc0RHH7KZZg3vu
OX/Le9FU5h6BkZSeH4r5pDF06dd9hyH2q0zaOZ6gH5/vsl0rIzIzj/auhJoaxtWz
Qux/wIPbm1M7cQdeDyXATtKzaTDWCZdmkbCxW9qXpAsyEPo4FPUobiAYPdX7CzYE
SG5WO4MKf+BKqwi7y/EdIrMK0x+jB41/MulDrXdtnRNfgAwQVpqP4rqBAPeALNGW
xOT6PS8T0M9j11ZSP9ShiX0CAwEAAQ==
-----END PUBLIC KEY-----`;
const DEFAULT_ORIGINS = Object.freeze(['https://vulnerability.circl.lu']);
const MAX_DIRECTORY = 2 * 1024 * 1024, MAX_DUMP = 128 * 1024 * 1024, MAX_RECORD = 16 * 1024 * 1024;

async function readBounded(url, max, fetcher) {
 const response = await fetcher(url, {redirect:'error', signal:AbortSignal.timeout(120000), headers:{'user-agent':'vigievuln-gcve/1'}});
 if (!response.ok || !response.body) throw Error(`GCVE source returned HTTP ${response.status}`);
 const length = Number(response.headers.get('content-length'));
 if (Number.isFinite(length) && length > max) { await response.body.cancel(); throw Error('GCVE response exceeds size limit'); }
 let size=0; const chunks=[];
 for await (const chunk of response.body) { size+=chunk.length; if(size>max) throw Error('GCVE response exceeds size limit'); chunks.push(Buffer.from(chunk)); }
 return Buffer.concat(chunks);
}
function verifyDirectory(data, signature, key = TRUSTED_KEY) {
 const text = Buffer.from(signature).toString('ascii').replace(/[\r\n \t]/g,'');
 if (!/^[A-Za-z0-9+/]+={0,2}$/.test(text) || !crypto.verify('RSA-SHA512', data, key, Buffer.from(text,'base64'))) throw Error('GCVE directory signature invalid');
 const parsed = JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(data));
 if (!Array.isArray(parsed) || parsed.some(x => !x || !Number.isSafeInteger(x.id) || x.id < 0)) throw Error('invalid GCVE directory');
 const ids = new Set();
 for (const x of parsed) { if (ids.has(x.id)) throw Error('duplicate GCVE GNA identifier'); ids.add(x.id); }
 return parsed;
}
function dumpUrl(entry, allowedOrigins) {
 if (!entry?.gcve_pull_api) return null;
 let base; try { base = new URL(entry.gcve_pull_api); } catch { return null; }
 if (base.protocol !== 'https:' || base.username || base.password || base.search || base.hash || !allowedOrigins.includes(base.origin)) return null;
 // Do not allow an entry's path to select an unrelated handler.
 if (base.pathname !== '/') return null;
 return new URL(`/dumps/gna-${entry.id}.ndjson`,base).href;
}
function parseDump(bytes) {
 const text = new TextDecoder('utf-8',{fatal:true}).decode(bytes), lines = text.split('\n');
 const records = [];
 for (let i=0;i<lines.length;i++) {
  const line=lines[i].trim(); if (!line) continue;
  if (Buffer.byteLength(line)>MAX_RECORD) throw Error('GCVE record exceeds size limit');
  try { records.push(JSON.parse(line)); } catch { throw Error(`invalid GCVE NDJSON at line ${i+1}`); }
 }
 return records;
}
async function collectGcveIndex({fetcher=globalThis.fetch, allowedOrigins=DEFAULT_ORIGINS, trustedKey=TRUSTED_KEY} = {}) {
 const [data,sig] = await Promise.all([readBounded(DIRECTORY,MAX_DIRECTORY,fetcher),readBounded(SIGNATURE,65536,fetcher)]);
 const directory = verifyDirectory(data,sig,trustedKey), sources=[], diagnostics=[];
 for (const gna of directory) {
  if (!gna.gcve_pull_api || gna.id === 0) continue;
  const url=dumpUrl(gna,allowedOrigins);
  if (!url) { diagnostics.push({gna:gna.id,code:'not_collected',reason:'GNA origin not explicitly trusted or unsupported'}); continue; }
  const bytes=await readBounded(url,MAX_DUMP,fetcher);
  const records=parseDump(bytes);
  sources.push({gna:gna.id,sourceUrl:url,collectedAt:new Date().toISOString(),complete:true,records});
 }
 if (!sources.length) throw Error('no configured GCVE GNA feed could be collected');
 const index=buildGcveIndex(sources);
 index.directory = { url:DIRECTORY, sha256:crypto.createHash('sha256').update(data).digest('hex'),
  verified:true, eligible:directory.filter(x=>x.id!==0 && x.gcve_pull_api).length, notCollected:diagnostics.length, diagnostics };
 return {index,diagnostics};
}
function proxyGcveFetcher(url,{signal}={}){
 const {getResource}=require('..');
 let type,params={};
 if(url===DIRECTORY)type='directory';
 else if(url===SIGNATURE)type='signature';
 else {
  const match=/^https:\/\/vulnerability\.circl\.lu\/dumps\/gna-([1-9][0-9]*)\.ndjson$/.exec(url);
  if(!match)throw Error('GCVE proxy source URL is not allowed');
  type='gna-dump';params={gna:Number(match[1])};
 }
 return getResource('gcve',type,params,{signal,streaming:true,requestTimeoutMs:120000});
}
/** Refresh atomically; failure preserves the old index. Offline never calls fetch. */
async function updateGcveIndex({cacheFile, offline=false, fetcher=globalThis.fetch, allowedOrigins=DEFAULT_ORIGINS, trustedKey=TRUSTED_KEY} = {}) {
 if (!cacheFile) throw Error('GCVE cache file is required');
 if (offline) {
  // An index older than --max-advisory-age is no answer: as if none were saved.
  const index=readGcveIndex(cacheFile), at=gcveIndexDate(index), tooOld=gcveTooOld(at);
  if (tooOld) throw Object.assign(Error(tooOld),{code:'CACHE_TOO_OLD'},require('../../cache/policy').savedDataNote(true,'gcve','too-old',at));
  return {index, diagnostics:[], offline:true};
 }
 const {index,diagnostics} = await collectGcveIndex({fetcher,allowedOrigins,trustedKey});
 const path = require('node:path');
 const parent = path.dirname(cacheFile);
 const store = require('../../advisories/store').openAdvisoryStore({cacheDir:path.basename(parent) === 'gcve-data' ? path.dirname(parent) : parent});
 try { await require('../../advisories/native').importGcveIndex(store,index); }
 finally { store.close(); }
 writeGcveIndex(cacheFile,index);
 return {index,diagnostics,offline:false};
}
module.exports = { DIRECTORY, SIGNATURE, TRUSTED_KEY, DEFAULT_ORIGINS, readBounded, verifyDirectory, dumpUrl, parseDump, collectGcveIndex, proxyGcveFetcher, updateGcveIndex };
