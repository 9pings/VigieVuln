'use strict';
// Each archive is reduced to what an exact comparison needs: the SHA-256 of the listed files, the listed package names,
// and for each the name the list gives, its kind and its reference. Domains, rules and certificates are not kept.
const { createHash } = require('node:crypto');
const { gunzipSync } = require('node:zlib');
const { LISTS, MAX_BYTES } = require('./index');
const policy = require('../../cache/policy');
const SOURCE = 'app-indicators', NAMESPACE = SOURCE + ':v1', SCHEMA = 'app-indicators/1', TTL = 24 * 3600 * 1000;
const MAX_EXPANDED = 256 * 1024 * 1024, MAX_ENTRY = 32 * 1024 * 1024, MAX_RECORDS = 500000;
const KINDS = new Set(['malware', 'stalkerware', 'watchware']);
const HASH = /^[0-9a-f]{64}$/, PACKAGE = /^[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)*$/;
function demand(ok, reason) { if (!ok) throw Error('Invalid application indicators: ' + reason); }
const text = bytes => new TextDecoder('utf-8').decode(bytes);
const clean = value => String(value || '').replace(/[\x00-\x1f\x7f-\x9f]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 200);
const safeUrl = value => typeof value === 'string' && value.length <= 1000 && /^https:\/\/[^\s<>"']+$/.test(value) ? value : null;

/** The files of the archive a list is read from: path inside the repository → bytes. */
async function readArchive(bytes, wanted) {
 const files = new Map(), extract = require('tar-stream').extract();
 const done = new Promise((resolve, reject) => {
  extract.on('entry', (header, stream, next) => {
   const name = header.name.replace(/^[^/]+\//, '');
   if (header.type !== 'file' || !wanted(name)) { stream.on('end', next); stream.resume(); return; }
   if (header.size > MAX_ENTRY) { reject(Error('Invalid application indicators: entry size')); stream.resume(); return; }
   const chunks = [];
   stream.on('data', chunk => chunks.push(chunk)); stream.on('error', reject);
   stream.on('end', () => { files.set(name, Buffer.concat(chunks)); next(); });
  });
  extract.on('finish', resolve); extract.on('error', reject);
 });
 extract.end(gunzipSync(bytes, { maxOutputLength: MAX_EXPANDED }));
 await done;
 return files;
}

function createProjection(list) {
 const names = [], ids = new Map(), files = new Map(), packages = new Map(); let records = 0;
 const note = (map, key, index) => { demand(++records <= MAX_RECORDS, 'record count'); const all = map.get(key) || []; if (!all.includes(index)) all.push(index); map.set(key, all); };
 return {
  name(key, name, kind, reference) {
   const id = kind + '\0' + key;
   if (!ids.has(id)) { ids.set(id, names.length); names.push({ key: clean(key).replace(/[^\w.-]+/g, '-'), name: clean(name) || clean(key), kind, reference }); }
   return ids.get(id);
  },
  file: (hash, index) => note(files, hash, index), package: (name, index) => note(packages, name, index),
  hasFile: hash => files.has(hash),
  result() { return validateProjection(list, { schema: SCHEMA, list, names, files: Object.fromEntries(files), packages: Object.fromEntries(packages) }); },
 };
}
// A STIX 2 bundle: an indicator holds one pattern and a relationship names what it indicates.
function readStix(bytes, reference, out) {
 const all = JSON.parse(text(bytes)).objects;
 demand(Array.isArray(all), 'STIX bundle');
 // A bundle may hold several revisions of an object: the last one counts, also when it withdraws it.
 const latest = new Map(), when = o => Date.parse(o.modified || '') || 0;
 all.forEach((o, i) => { const id = o?.id || i, known = latest.get(id); if (o && (!known || when(o) >= when(known))) latest.set(id, o); });
 const objects = [...latest.values()];
 const malware = new Map(objects.filter(o => o?.type === 'malware' && o.revoked !== true && typeof o.name === 'string').map(o => [o.id, o]));
 const target = new Map(objects.filter(o => o?.type === 'relationship' && o.relationship_type === 'indicates' && o.revoked !== true).map(o => [o.source_ref, malware.get(o.target_ref)]));
 for (const o of objects) {
  if (o?.type !== 'indicator' || typeof o.pattern !== 'string') continue;
  // Withdrawn by its author, or given for a time that is over or has not begun.
  if (o.revoked === true || Date.parse(o.valid_until || '') <= Date.now() || Date.parse(o.valid_from || '') > Date.now()) continue;
  // app:cert and the other patterns identify something else than the file or its package.
  const m = /^\[(file:hashes\.(?:sha256|'SHA-256')|app:id)\s*=\s*'([^']{1,255})'\]$/.exec(o.pattern), of = m && target.get(o.id);
  if (!of) continue;
  const kind = /^watchware/i.test(of.description || '') ? 'watchware' : /^stalkerware/i.test(of.description || '') ? 'stalkerware' : 'malware';
  const index = out.name(of.name, of.name, kind, reference);
  if (m[1] === 'app:id') { if (PACKAGE.test(m[2])) out.package(m[2], index); }
  else if (HASH.test(m[2].toLowerCase())) out.file(m[2].toLowerCase(), index);
 }
}
// One SHA-256 per line, alone or as the first column of a CSV file.
const hashLines = bytes => text(bytes).split('\n').map(l => /^([0-9a-fA-F]{64})(?:\s*$|,)/.exec(l)?.[1].toLowerCase()).filter(Boolean);
function title(bytes) {
 const heading = clean(/^(?:=+|#+)\s+(.+)$/m.exec(text(bytes || Buffer.alloc(0)))?.[1]), at = heading.search(/Indicators? of Compromise/i);
 return at < 0 ? heading : heading.slice(0, at).replace(/[\s\-–—:]+$/, '');
}
const folderOf = name => name.slice(0, Math.max(0, name.lastIndexOf('/')));

async function projectArchive(list, bytes) {
 demand(Object.hasOwn(LISTS, list), 'list');
 const { repository, branch } = LISTS[list], out = createProjection(list), page = folder => `https://github.com/${repository}${folder ? `/tree/${branch}/${folder.split('/').map(encodeURIComponent).join('/')}` : ''}`;
 const files = await readArchive(bytes, name => list === 'echap' ? name === 'generated/stalkerware.stix2'
  : /\.stix2$/.test(name) || /(?:^|\/)README\.(?:md|adoc)$/.test(name) || name === 'indicators.yaml' || /(?:^|\/)(?:samples\.sha256|(?:sha256|samples)\.(?:txt|csv))$/.test(name));
 const references = new Map();
 if (files.has('indicators.yaml')) for (const entry of require('js-yaml').load(text(files.get('indicators.yaml')))?.indicators || [])
  if (`${entry?.github?.owner}/${entry?.github?.repo}` === repository) references.set(entry.github.path, safeUrl(entry.references?.[0]));
 for (const [name, body] of files) if (/\.stix2$/.test(name)) readStix(body, references.get(name) || page(list === 'echap' ? '' : folderOf(name)), out);
 // A campaign without a STIX bundle, or whose bundle leaves hashes out.
 if (list !== 'echap') for (const [name, body] of files) {
  if (!/\.(?:sha256|txt|csv)$/.test(name)) continue;
  const hashes = hashLines(body).filter(h => !out.hasFile(h));
  if (!hashes.length) continue;
  const folder = folderOf(name), top = name.split('/')[0];
  // A heading may be as vague as "Technical Report": Amnesty's folder names say the campaign.
  const heading = [folder, top].flatMap(f => [f + '/README.md', f + '/README.adoc']).map(f => title(files.get(f))).find(Boolean);
  const index = out.name(folder || list, heading ? heading + (list === 'amnesty' ? ` (${top})` : '') : folder, 'malware', page(folder));
  for (const hash of hashes) out.file(hash, index);
 }
 return out.result();
}
/** A projection read from the cache or from a relay is checked like the archive it came from. */
function validateProjection(list, value) {
 demand(value && value.schema === SCHEMA && value.list === list && Array.isArray(value.names) && value.names.length <= 20000, 'projection');
 const names = value.names.map(n => { demand(n && KINDS.has(n.kind) && typeof n.name === 'string' && /^[\w.-]{1,200}$/.test(n.key || ''), 'name'); return { key: n.key, name: clean(n.name), kind: n.kind, reference: safeUrl(n.reference) }; });
 const index = (entries, pattern) => {
  const all = Object.entries(entries || {}); demand(all.length <= MAX_RECORDS, 'record count');
  for (const [key, of] of all) demand(pattern.test(key) && Array.isArray(of) && of.length && of.every(i => Number.isInteger(i) && i >= 0 && i < names.length), 'record');
  return Object.fromEntries(all);
 };
 const files = index(value.files, HASH), packages = index(value.packages, PACKAGE);
 // A repository laid out differently must be noticed, never read as a list that knows nothing.
 demand(Object.keys(files).length > 0, 'no file hash found in the list');
 return { schema: SCHEMA, list, names, files, packages };
}

async function readBody(response, signal) {
 const chunks = []; let size = 0;
 for await (const chunk of response.body || []) { signal?.throwIfAborted(); size += chunk.length; if (size > MAX_BYTES) throw Error('the list exceeds its byte limit'); chunks.push(chunk); }
 return Buffer.concat(chunks, size);
}
async function download(list, saved, options) {
 const router = require('..'), limit = AbortSignal.timeout(options.timeoutMs ?? 120000), signal = options.signal ? AbortSignal.any([options.signal, limit]) : limit;
 const ask = direct => {
  const conditional = saved?.etag && (direct || !router.hasProxyRoute()) ? { headers: { 'if-none-match': saved.etag } } : {};
  return router.getResource(SOURCE, 'archive', { list }, { fetcher: options.fetcher, streaming: true, noStore: true, forceRefresh: true, noSourceRetry: true, savedCopy: !!saved, signal, ...conditional, ...(direct ? { direct: true } : {}) });
 };
 let response = await ask(false), proxied = router.hasProxyRoute();
 // A proxy older than this request refuses it. The public archive is then read at its source: the address names no application.
 if (proxied && [400, 404].includes(response.status)) {
  await response.body?.cancel();
  try { response = await ask(true); proxied = false; }
  catch (e) { throw /^proxy-only:/.test(e.message) ? Object.assign(Error('the proxy in use does not serve this list yet'), { code: 'NOT_SERVED' }) : e; }
 }
 if (response.status === 304 && saved && !proxied) { await response.body?.cancel(); return { ...saved, fetchedAt: Date.now() }; }
 if (!response.ok) { await response.body?.cancel(); throw Error(router.failureText(response)); }
 const body = await readBody(response, signal), stamp = Date.parse(response.headers.get('x-fad-proxy-fetched-at') || '');
 demand(body.length > 2, 'empty answer');
 return { data: body[0] === 0x1f && body[1] === 0x8b ? await projectArchive(list, body) : validateProjection(list, JSON.parse(text(body))),
  // A relay states when it read the source; without that the age of its copy is unknown.
  fetchedAt: proxied ? (stamp > 0 && stamp <= Date.now() ? stamp : 0) : Date.now(),
  sha256: createHash('sha256').update(body).digest('hex'), etag: proxied ? null : response.headers.get('etag') };
}
/** One list: {list, data|null, fetchedAt, error, current}. `current`: its check counts under the freshness policy of the run. */
async function readList(list, options = {}) {
 const repo = options.cacheRepository || require('../../cache/repository').createCacheRepository(options.cacheDir || require('../../cache/directory').getCacheDir());
 let saved = null, error = null, notServed = false;
 try { const value = repo.get(NAMESPACE, list)?.value; if (value) saved = { ...value, data: validateProjection(list, value.data) }; } catch (e) { saved = null; error = e.message; }
 if (!options.offline && (!saved || options.refresh || options.forceUpdate || !policy.reusable(saved.fetchedAt, TTL, Date.now(), SOURCE))) {
  try { saved = await download(list, saved, options); error = null; repo.put(NAMESPACE, list, saved, { fetchedAt: saved.fetchedAt }); }
  catch (e) { if (options.signal?.aborted) throw e; error = e.message; notServed = e.code === 'NOT_SERVED'; }
 }
 const freshness = require('../../freshness/policy');
 return { list, data: saved?.data || null, fetchedAt: saved?.fetchedAt || null, sha256: saved?.sha256 || null, error, notServed,
  current: !!saved && (saved.fetchedAt > 0 ? freshness.decide(freshness.current(), SOURCE, saved.fetchedAt).counts : !!options.offline) };
}
/** Every list, except those whose operator is outside the region the user asked for (or of no established region). */
const readLists = (options = {}) => Promise.all(Object.keys(LISTS).map(list => ['eu', 'us'].includes(options.distributionSourceRegion) && LISTS[list].operatorRegion !== options.distributionSourceRegion
 ? { list, data: null, fetchedAt: null, error: null, current: false, excluded: true } : readList(list, options)));
module.exports = { SOURCE, NAMESPACE, projectArchive, validateProjection, readList, readLists };
