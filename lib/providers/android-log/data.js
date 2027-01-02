'use strict';
// The saved copy of the log and the comparison of installed files with it.
const crypto = require('node:crypto');
const { LOGS, TTL, TILE, CHUNK, HASH, MAX_LEAVES } = require('./index');
const SOURCE = 'android-log', NAMESPACE = 'android-log:v1', PARALLEL = 32;
const sha256 = (...parts) => { const h = crypto.createHash('sha256'); for (const p of parts) h.update(p); return h.digest(); };
const LEAF = Buffer.from([0]), NODE = Buffer.from([1]);
function demand(ok, reason) { if (!ok) throw Error('Google application log: ' + reason); }

/** The signed state of the log: `{size, root}`. Throws unless Google's own signature is valid. */
function readCheckpoint(text, log) {
 demand(typeof text === 'string' && text.length <= 65536, 'checkpoint too large');
 const end = text.indexOf('\n\n'), body = text.slice(0, end + 1), lines = body.split('\n');
 demand(end > 0 && lines.length >= 4 && lines[0] === log.origin && /^[1-9]\d{0,15}$/.test(lines[1]) && /^[A-Za-z0-9+/]{43}=$/.test(lines[2]), 'unexpected checkpoint');
 const size = Number(lines[1]);
 demand(size <= MAX_LEAVES, 'more entries than supported');
 const [name, id, ...rest] = log.key.split('+'), raw = Buffer.from(rest.join('+'), 'base64');
 const key = crypto.createPublicKey({ key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), raw.subarray(1)]), format: 'der', type: 'spki' });
 const signed = text.slice(end + 2).split('\n').some(line => {
  const match = /^\u2014 (\S+) ([A-Za-z0-9+/]+={0,2})$/.exec(line), bytes = match && match[1] === name ? Buffer.from(match[2], 'base64') : null;
  return !!bytes && bytes.length === 68 && bytes.toString('hex', 0, 4) === id && crypto.verify(null, Buffer.from(body), key, bytes.subarray(4));
 });
 demand(signed, 'the signature of the checkpoint is not valid');
 return { size, root: lines[2] };
}
// RFC 6962, for `count` nodes read with at(i): the largest power of two below the count goes left.
function treeHash(at, from, count) {
 if (count === 1) return at(from);
 let left = 1; while (left * 2 < count) left *= 2;
 return sha256(NODE, treeHash(at, from, left), treeHash(at, from + left, count - left));
}
const leavesHash = bytes => treeHash(i => bytes.subarray(i * HASH, (i + 1) * HASH), 0, bytes.length / HASH);
// Every chunk but the last is a complete subtree: their hashes give the root without reading the leaves again.
const rootOf = hashes => treeHash(i => hashes[i], 0, hashes.length).toString('base64');
/** The leaf of one released file, as the log computes it. */
const leafOf = (sha, name, versionCode) => sha256(LEAF, `${sha}\nSHA256(APK)\n${name}\n${versionCode}\n`);

async function boundedText(response) {
 const parts = []; let size = 0;
 for await (const part of response.body) { size += part.length; demand(size <= 65536, 'checkpoint too large'); parts.push(part); }
 return Buffer.concat(parts, size).toString('utf8');
}
async function bytesOf(response, length) {
 if (!response.ok) { await response.body?.cancel(); throw Object.assign(Error(`Google application log: HTTP ${response.status}`), { status: response.status }); }
 const parts = []; let size = 0;
 for await (const part of response.body) { size += part.length; demand(size <= length, 'answer larger than announced'); parts.push(part); }
 demand(size === length, 'truncated answer');
 return Buffer.concat(parts, size);
}
/** The leaves `from`..`leaves` of a chunk, tile by tile; `get(type, params)` sends one request. Used by a proxy too. */
async function assembleChunk(get, log, chunk, leaves, from = 0) {
 const out = Buffer.alloc((leaves - from) * HASH), tiles = []; for (let at = from; at < leaves; at += TILE) tiles.push(at);
 let next = 0;
 await Promise.all(Array.from({ length: Math.min(PARALLEL, tiles.length) }, async () => {
  while (next < tiles.length) {
   const at = tiles[next++], width = Math.min(TILE, leaves - at);
   const bytes = await bytesOf(await get('tile', { log, tile: (chunk * CHUNK + at) / TILE, leaves: width }), width * HASH);
   bytes.copy(out, (at - from) * HASH);
  }
 }));
 return out;
}

/**
 * The log brought up to date: `{id, size, fetchedAt, current, error, chunks()}` or data missing (`size` 0).
 * Only new entries are requested. A copy that does not give the signed root is never saved.
 */
async function readLog(id, options = {}) {
 const log = options.log || LOGS[id], repo = options.cacheRepository || require('../../cache/repository').createCacheRepository(options.cacheDir || require('../../cache/directory').getCacheDir());
 const router = require('..'), policy = require('../../cache/policy'), signal = options.signal, now = Date.now();
 // An entry the cache cannot decode is a damaged one.
 const entry = key => { try { return repo.get(NAMESPACE, key)?.value; } catch { return null; } };
 const state = () => {
  const s = entry(id);
  if (!s || !Number.isSafeInteger(s.size) || s.size <= 0 || !Array.isArray(s.chunks) || s.chunks.length !== Math.ceil(s.size / CHUNK)) return null;
  const whole = s.chunks.every((c, n) => c?.leaves === Math.min(CHUNK, s.size - n * CHUNK) && /^[0-9a-f]{64}$/.test(c.hash) && /^[0-9a-f]{64}$/.test(c.sum));
  return whole && rootOf(s.chunks.map(c => Buffer.from(c.hash, 'hex'))) === s.root ? s : null;
 };
 // A chunk as it was saved, or null: a damaged copy is read again, never compared with.
 const intact = c => { const bytes = entry(`${id}:${c.hash}`); return bytes?.length === c.leaves * HASH && sha256(bytes).toString('hex') === c.sum ? bytes : null; };
 let saved = state(), error = null, notServed = false, direct = false;
 const fresh = s => !!s && s.fetchedAt > 0 && s.fetchedAt <= now && (now - s.fetchedAt < TTL && !policy.pastMaxAge(s.fetchedAt, now, SOURCE) || policy.reuseSaved(s.fetchedAt, now, SOURCE));
 const damaged = !!saved && !saved.chunks.every(intact);
 if (!options.offline && (damaged || !fresh(saved) || options.refresh || options.forceUpdate)) try {
  const get = (type, params) => router.getResource(SOURCE, type, params, { fetcher: options.fetcher, streaming: true, noStore: true, forceRefresh: true, savedCopy: !!saved, ...(direct ? { direct: true } : {}),
   signal: signal ? AbortSignal.any([signal, AbortSignal.timeout(60000)]) : AbortSignal.timeout(60000) });
  let answer = await get('checkpoint', { log: id });
  // A proxy older than this request refuses it: the public log is then read at its source, where the scan allows it.
  if (router.hasProxyRoute() && [400, 404].includes(answer.status)) {
   await answer.body?.cancel(); direct = true;
   try { answer = await get('checkpoint', { log: id }); }
   catch (e) { if (!/^proxy-only:/.test(e.message)) throw e; notServed = true; throw Error('the proxy in use does not serve this log yet'); }
  }
  if (!answer.ok) { await answer.body?.cancel(); throw Error(`Google application log: HTTP ${answer.status}`); }
  const text = await boundedText(answer), head = readCheckpoint(text, log);
  demand(!saved || head.size >= saved.size, 'the log is shorter than the saved copy');
  const chunks = [];
  for (let n = 0; n * CHUNK < head.size; n++) {
   const leaves = Math.min(CHUNK, head.size - n * CHUNK), known = saved?.chunks[n];
   if (known && known.leaves === leaves && (!damaged || intact(known))) { chunks.push(known); continue; }
   // Whole tiles already held stay; the last, partial one is read again.
   const kept = known ? Math.floor(known.leaves / TILE) * TILE : 0, held = kept ? intact(known) : null, from = held ? kept : 0;
   const added = router.hasProxyRoute() && !direct ? (await bytesOf(await get('chunk', { log: id, chunk: n, leaves }), leaves * HASH)).subarray(from * HASH) : await assembleChunk(get, id, n, leaves, from);
   const bytes = from ? Buffer.concat([held.subarray(0, from * HASH), added]) : added, hash = leavesHash(bytes).toString('hex');
   // Saved under its own hash, before the state names it: an interrupted download resumes and never mixes two versions.
   repo.put(NAMESPACE, `${id}:${hash}`, bytes); chunks.push({ leaves, hash, sum: sha256(bytes).toString('hex') });
  }
  demand(rootOf(chunks.map(c => Buffer.from(c.hash, 'hex'))) === head.root, 'the entries read do not match the signed root');
  const prior = saved; saved = { size: head.size, root: head.root, fetchedAt: now, chunks };
  repo.put(NAMESPACE, id, saved, { fetchedAt: now });
  for (const c of prior?.chunks || []) if (!chunks.some(x => x.hash === c.hash)) repo.delete(NAMESPACE, `${id}:${c.hash}`);
 } catch (failure) { if (signal?.aborted) throw failure; error = failure.message; }
 if (saved && !policy.withinMaxAge(saved.fetchedAt)) { error ||= policy.tooOld('Saved Google application log', saved.fetchedAt); saved = null; }
 return { id, size: saved?.size || 0, fetchedAt: saved?.fetchedAt || 0, current: !!saved && !error, error, notServed,
  *chunks() { for (const c of saved?.chunks || []) { const bytes = intact(c); demand(bytes, 'the saved copy is damaged'); yield bytes; } } };
}
/** Which of `files` ({sha256, name, versionCode}) the log holds: an array of booleans. */
function findFiles(log, files) {
 const wanted = new Map(), found = files.map(() => false);
 files.forEach((f, i) => { const leaf = leafOf(f.sha256, f.name, f.versionCode), k = leaf.readUInt32LE(0); wanted.set(k, [...(wanted.get(k) || []), { leaf, i }]); });
 for (const bytes of log.chunks()) for (let at = 0; at < bytes.length; at += HASH) {
  const list = wanted.get(bytes.readUInt32LE(at));
  if (list) for (const w of list) if (w.leaf.compare(bytes, at, at + HASH) === 0) found[w.i] = true;
 }
 return found;
}
module.exports = { SOURCE, NAMESPACE, readCheckpoint, treeHash, leavesHash, rootOf, leafOf, assembleChunk, readLog, findFiles };
