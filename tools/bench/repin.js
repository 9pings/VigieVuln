'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { json, write, digest } = require('./core');
const { readRegular, parseJson, directoryEntries } = require('./container');

function corpusFiles(dir = __dirname) {
  const extra = path.join(dir, 'corpus.d');
  return [path.join(dir, 'corpus.json'), ...(fs.existsSync(extra)
    ? directoryEntries(extra).map(e => e.name).filter(f => f.endsWith('.json')).sort().map(f => path.join(extra, f)) : [])];
}
function dateOnly(value) {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(value) || !Number.isFinite(Date.parse(value)) ||
      new Date(value).toISOString().slice(0, 10) !== value) throw Error(`Invalid as-of date: ${value}`);
  return value;
}
function tagDate(tag, pattern) {
  const match = new RegExp(pattern).exec(tag);
  if (!match || match[0] !== tag) return null;
  const value = match.groups?.date || match[1];
  if (!/^\d{8}$/.test(value || '')) throw Error('tagPattern must capture YYYYMMDD as date or its first group');
  try { return dateOnly(`${value.slice(0, 4)}-${value.slice(4, 6)}-${value.slice(6)}`); } catch { return null; }
}
function selectTag(tags, pattern, asOf) {
  return tags.map(tag => ({ tag, date: tagDate(tag, pattern) })).filter(t => t.date && t.date <= asOf)
    .sort((a, b) => b.date.localeCompare(a.date) || b.tag.localeCompare(a.tag, 'en', { numeric: true }))[0]?.tag;
}
async function request(fetcher, url, headers = {}) {
  const signal = AbortSignal.timeout(30000);
  let response;
  for (let redirects = 0; ; redirects++) {
    const target = new URL(url);
    if (target.protocol !== 'https:' || target.username || target.password) throw Error('Public HTTPS required');
    response = await fetcher(url, { headers, signal, redirect: 'manual' });
    if (![301, 302, 303, 307, 308].includes(response.status)) break;
    await response.body?.cancel();
    if (redirects >= 5 || !response.headers.get('location')) throw Error('Metadata redirect limit');
    const next = new URL(response.headers.get('location'), url);
    if (next.origin !== target.origin) headers = {};
    url = next.href;
  }
  if (response.status === 429 || (response.status === 403 &&
      (response.headers.get('x-ratelimit-remaining') === '0' || response.headers.has('retry-after')))) {
    await response.body?.cancel();
    throw Object.assign(Error('Rate limit; stopped without retry'), { rateLimit: true });
  }
  const chunks = []; let size = 0;
  for await (const chunk of response.body || []) {
    size += chunk.length;
    if (size > 10_000_000) throw Error('Metadata size limit');
    chunks.push(chunk);
  }
  const body = new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks));
  if (!response.ok) {
    if (response.status === 403 && /rate limit/i.test(body)) throw Object.assign(Error('Rate limit; stopped without retry'), { rateLimit: true });
    throw Error(`HTTP ${response.status}: ${url}`);
  }
  return { headers: response.headers, text: async () => body, json: async () => parseJson(body) };
}
async function imagePin(input, asOf, fetcher) {
  if (!input.tagPattern || input.registry !== 'registry-1.docker.io' || !/^library\/[a-z0-9-]+$/.test(input.repository)) return null;
  const auth = await (await request(fetcher, `https://auth.docker.io/token?service=registry.docker.io&scope=repository:${input.repository}:pull`)).json();
  const headers = { Authorization: `Bearer ${auth.token || auth.access_token}` };
  const base = `https://registry-1.docker.io/v2/${input.repository}`;
  // One bounded tag listing, never a crawl. Refuse an incomplete listing rather than guess the newest date.
  const listing = await request(fetcher, `${base}/tags/list?n=10000`, headers);
  if (listing.headers.has('link')) throw Error('Tag list exceeds one page; cannot establish newest dated tag');
  const tag = selectTag((await listing.json()).tags || [], input.tagPattern, asOf);
  if (!tag) throw Error(`No matching dated tag at or before ${asOf}`);
  const manifestHeaders = { ...headers,
    Accept: 'application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json' };
  const response = await request(fetcher, `${base}/manifests/${encodeURIComponent(tag)}`, manifestHeaders);
  const body = await response.text(), manifest = parseJson(body);
  const [os, architecture, variant] = input.platform.split('/');
  const matches = manifest.manifests?.filter(m => m.platform?.os === os && m.platform?.architecture === architecture && (!variant || m.platform.variant === variant));
  if (matches && matches.length !== 1) throw Error(`No unique platform manifest for ${input.platform}`);
  const pin = matches ? matches[0].digest : 'sha256:' + digest(body);
  if (!/^sha256:[a-f0-9]{64}$/.test(pin)) throw Error('Invalid registry digest');
  const originUrl = `${base}/manifests/${encodeURIComponent(pin)}`;
  let platformManifest = manifest;
  if (matches) {
    const body = await (await request(fetcher, originUrl, manifestHeaders)).text();
    if ('sha256:' + digest(body) !== pin) throw Error('Platform manifest digest mismatch');
    platformManifest = parseJson(body);
  }
  if (!platformManifest.config || !Array.isArray(platformManifest.layers)) throw Error('Missing platform manifest sizes');
  const sizes = [platformManifest.config, ...platformManifest.layers].map(d => d.size);
  const sizeBytes = sizes.reduce((total, size) => total + size, 0);
  if (sizes.some(size => !Number.isSafeInteger(size) || size < 0) || !Number.isSafeInteger(sizeBytes) || sizeBytes <= 0) throw Error('Invalid platform manifest sizes');
  return { digest: pin, tag, sizeBytes, sizeBasis: 'Compressed config and layer descriptor sizes from platform manifest', originUrl };
}
async function repin({ dir = __dirname, inputs, asOf, dryRun = false, fetcher = (...args) => require('./egress-proxy').publicFetch(...args), now = new Date(), token = process.env.GITHUB_TOKEN } = {}) {
  asOf = dateOnly(asOf || new Date(now.getTime() - 30 * 86400000).toISOString().slice(0, 10));
  const files = corpusFiles(dir).map(file => ({ file, original: readRegular(file), corpus: json(file), changed: false }));
  const entries = files.flatMap(owner => owner.corpus.inputs.map(input => ({ owner, input })));
  if (inputs?.some(id => !entries.some(e => e.input.id === id))) throw Error('Unknown repin input');
  const selected = entries.filter(e => !inputs || inputs.includes(e.input.id));
  const rows = []; let remaining = 0;
  for (const [index, { owner, input }] of selected.entries()) {
    const row = { input: input.id, old: input.commit || input.digest, new: input.commit || input.digest };
    rows.push(row);
    if (input.pin === 'fixed') { row.status = 'fixed'; continue; }
    try {
      let patch;
      if (input.kind === 'source' && input.repository) {
        // Omitting sha asks GitHub for its default branch, without a second repository request.
        const query = new URLSearchParams({ ...(input.branch ? { sha: input.branch } : {}), until: asOf + 'T23:59:59Z', per_page: '1' });
        const headers = token ? { Authorization: `Bearer ${token}` } : {};
        const commits = await (await request(fetcher, `https://api.github.com/repos/${input.repository}/commits?${query}`, headers)).json();
        if (!/^[a-f0-9]{40}$/.test(commits[0]?.sha || '')) throw Error('No commit at or before as-of date');
        patch = { commit: commits[0].sha };
      } else if (input.kind === 'image') patch = await imagePin(input, asOf, fetcher);
      if (!patch) { row.status = 'not re-pinnable (no supported dated tagPattern)'; continue; }
      row.new = patch.commit || patch.digest; row.status = dryRun ? 'dry-run' : 'pinned';
      if (patch.commit && patch.commit !== input.commit) delete input.archiveSha256;
      Object.assign(input, patch, { pinnedAt: now.toISOString(), pinnedAsOf: asOf }); owner.changed = true;
    } catch (error) {
      row.status = error.message;
      if (error.rateLimit) { remaining = selected.slice(index).filter(e => e.input.pin !== 'fixed').length; break; }
      row.error = true;
    }
  }
  if (!dryRun) for (const owner of files.filter(f => f.changed)) {
    if (readRegular(owner.file) !== owner.original) throw Error(`Corpus changed during repin: ${owner.file}`);
    write(owner.file, owner.corpus);
  }
  return { asOf, rows, remaining, failed: remaining > 0 || rows.some(r => r.error) };
}
module.exports = { corpusFiles, dateOnly, tagDate, selectTag, repin };
