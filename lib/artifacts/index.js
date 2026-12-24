'use strict';
// An OCI 1.1 manifest or descriptor may state its artifactType. One that names the image config
// type is an ordinary image (cgr.dev publishes its indexes that way); any other is an artifact.
const IMAGE_CONFIG_TYPES = ['application/vnd.oci.image.config.v1+json', 'application/vnd.docker.container.image.v1+json'];
const foreignArtifact = type => !!type && !IMAGE_CONFIG_TYPES.includes(type);

// Image archives are untrusted data. Nothing in them is executed, and no archive
// path is ever handed directly to a host filesystem API.
const fs = require('node:fs');
const fsp = fs.promises;
const path = require('node:path');
const os = require('node:os');
const crypto = require('node:crypto');
const zlib = require('node:zlib');
const { Transform } = require('node:stream');
const { pipeline } = require('node:stream/promises');
const tar = require('tar-stream');
const fzstd = require('fzstd');

const DEFAULT_LIMITS = Object.freeze({ maxBytes: 20 * 1024 ** 3, maxFileBytes: 8 * 1024 ** 3, maxEntries: 1000000, maxMetadataBytes: 16 * 1024 ** 2, maxDepth: 256 });
function limits(options) {
  const result = { ...DEFAULT_LIMITS, ...(options.limits || {}) };
  for (const [k, v] of Object.entries(result)) if (!Number.isSafeInteger(v) || v < 1) throw new Error(`Invalid artifact limit ${k}`);
  return result;
}
// Backslashes and drive prefixes are ordinary file name characters on POSIX
// (systemd ships `system-systemd\x2dcryptsetup.slice`); on Windows they would
// be separators or drives, so such entries are skipped there before extraction.
const hostUnsafe = value => path.sep !== '/' && (value.includes('\\') || /^[A-Za-z]:/.test(value));
function cleanName(value, lim) {
  if (typeof value !== 'string' || value.includes('\0') || hostUnsafe(value) || value.startsWith('/')) throw new Error(`Unsafe archive path: ${value}`);
  const parts = value.split('/').filter(p => p && p !== '.');
  if (parts.includes('..') || parts.length > lim.maxDepth) throw new Error(`Unsafe archive path: ${value}`);
  return parts.join('/');
}
function digest(buffer) { return crypto.createHash('sha256').update(buffer).digest('hex'); }
function digestVerifier(value, options) {
  const match = /^([a-z][a-z0-9]*):([a-f0-9]+)$/.exec(String(value));
  const algorithms = { sha256: () => crypto.createHash('sha256'), sha512: () => crypto.createHash('sha512'), ...(options.digestAlgorithms || {}) };
  if (!match || !Object.hasOwn(algorithms, match[1]) || typeof algorithms[match[1]] !== 'function') throw new Error('Unsupported or invalid image digest');
  const hash = algorithms[match[1]]();
  if (!hash || typeof hash.update !== 'function' || typeof hash.digest !== 'function') throw new Error('Invalid digest adapter');
  return { algorithm: match[1], expected: match[2], hash };
}
async function hashFile(file, algorithm = 'sha256') {
  const h = crypto.createHash(algorithm); for await (const c of fs.createReadStream(file)) h.update(c); return h.digest('hex');
}
// What the image declares is information on the input, not a failure of the reader (lib/scan/reliability.js):
// the layers are still read. Such notices travel apart from the reader's warnings.
const DIFF_IDS_NOTICE = 'Image configuration does not declare layer diff_ids; uncompressed layer content is not bound to the configuration.';
function separateNotices(metadata) {
  if (!metadata.warnings.includes(DIFF_IDS_NOTICE)) return;
  metadata.warnings = metadata.warnings.filter(w => w !== DIFF_IDS_NOTICE);
  metadata.notices = [...(metadata.notices || []), { reason: 'layer-diff-ids-undeclared', message: DIFF_IDS_NOTICE }];
}
function layerDiffIds(config, count, state) {
  const ids = config.rootfs?.diff_ids;
  if (ids === undefined) { state.warnings.push(DIFF_IDS_NOTICE); return null; }
  if (!Array.isArray(ids) || ids.length !== count || ids.some(id => typeof id !== 'string')) throw new Error('Image configuration layer diff_ids count or format is invalid');
  if (config.rootfs?.type && config.rootfs.type !== 'layers') throw new Error('Unsupported image rootfs type');
  return ids;
}
async function decompressor(file, options) {
  const fd = await fsp.open(file, 'r'); const head = Buffer.alloc(4); await fd.read(head, 0, 4, 0); await fd.close();
  if (head[0] === 0x1f && head[1] === 0x8b) return zlib.createGunzip();
  if (head.readUInt32LE(0) === 0xfd2fb528) {
    if (!options.preferPortableZstd && typeof zlib.createZstdDecompress === 'function') return zlib.createZstdDecompress();
    let decoder; return new Transform({
      construct(cb) { decoder = new fzstd.Decompress(chunk => this.push(Buffer.from(chunk))); cb(); },
      transform(chunk, enc, cb) { try { decoder.push(chunk); cb(); } catch (e) { cb(e); } },
      flush(cb) { try { decoder.push(new Uint8Array(0), true); cb(); } catch (e) { cb(e); } }
    });
  }
  for (const codec of options.compressions || []) {
    if (typeof codec.probe !== 'function' || typeof codec.create !== 'function') throw new Error('Invalid compression adapter');
    if (await codec.probe(head, file)) return codec.create();
  }
  return new Transform({ transform(c, e, cb) { cb(null, c); } });
}
// Windows resolves names without regard to case, and the extraction host may not: every path of an
// image keeps the spelling under which it first appeared, so that a later layer replacing, deleting
// or linking `PACKAGE.JSON` reaches the `package.json` of an earlier one. A whiteout names what it deletes.
function windowsSpelling(name, names) {
  const out = []; let key = '';
  for (const part of name.split('/')) {
    if (!part || part === '.wh..wh..opq') { out.push(part); continue; }
    const whiteout = part.startsWith('.wh.'), plain = whiteout ? part.slice(4) : part;
    key += '/' + plain.toLowerCase();
    if (!names.has(key)) names.set(key, plain);
    out.push((whiteout ? '.wh.' : '') + names.get(key));
  }
  return out.join('/');
}
// Windows keeps its own files in the component store (Windows/WinSxS) and hard-links them to where they
// are used: a file outside Windows/ that is such a link is a file of Windows. The set follows the layers:
// a later entry that replaces or deletes a path removes it.
const inSystem = name => /^windows\//i.test(name);
function trackSystemLinks(links, name, type, linkname) {
  const base = path.posix.basename(name), dir = path.posix.dirname(name);
  if (base.startsWith('.wh.')) {
    const gone = base === '.wh..wh..opq' ? (dir === '.' ? '' : dir) : path.posix.join(dir, base.slice(4));
    for (const link of links) if (!gone || link === gone || link.startsWith(gone + '/')) links.delete(link);
  } else if (type === 'link' && typeof linkname === 'string' && !inSystem(name) && (inSystem(linkname) || links.has(linkname))) links.add(name);
  else if (type === 'link' && typeof linkname === 'string' && inSystem(name) && !inSystem(linkname)) links.add(linkname);
  else if (type !== 'directory') links.delete(name);
}
function windowsPath(value, lim, names) {
  const name = cleanName(value, { ...lim, maxDepth: lim.maxDepth + 1 }), section = name.split('/')[0];
  return { section, name: section === 'Files' ? windowsSpelling(cleanName(name.slice(6), lim), names) : name };
}
async function readTar(file, workspace, state, options, expectedDiffId, windowsLayer) {
  const verifier = expectedDiffId !== undefined ? digestVerifier(expectedDiffId, options) : null;
  const entries = []; const extract = tar.extract(); let failure, unknownEntries = 0, firstUnknown;
  extract.on('entry', (header, stream, next) => {
    (async () => {
      let linkname = header.linkname;
      // Junction targets use Windows separators even when the extraction host does not.
      if (windowsLayer && header.type === 'symlink' && typeof linkname === 'string') {
        linkname = linkname.replace(/\\/g, '/').replace(/^[A-Za-z]:\//, '/');
        if (linkname.startsWith('/') && !linkname.includes('\0') && !linkname.split('/').includes('..')) linkname = '/' + windowsSpelling(linkname.slice(1), windowsLayer.names);
      }
      const skip = typeof header.name === 'string' && (hostUnsafe(header.name) || (['symlink', 'link'].includes(header.type) && hostUnsafe(String(linkname || ''))));
      const mapped = windowsLayer && !skip ? windowsPath(header.name, state.limits, windowsLayer.names) : null;
      const name = skip ? header.name : mapped ? mapped.name : cleanName(header.name, state.limits);
      if (Buffer.byteLength(header.name) + Buffer.byteLength(header.linkname || '') + Buffer.byteLength(JSON.stringify(header.pax || {})) > state.limits.maxMetadataBytes) throw new Error('Archive metadata size limit exceeded');
      if (++state.entries > state.limits.maxEntries) throw new Error('Archive entry limit exceeded');
      if (!Number.isSafeInteger(header.size) || header.size < 0 || header.size > state.limits.maxFileBytes) throw new Error(`Archive file size limit exceeded: ${name}`);
      state.bytes += header.size;
      if (state.bytes > state.limits.maxBytes) throw new Error('Archive decompressed size limit exceeded');
      if (skip) { state.warnings.push(`Skipped archive entry whose name cannot be represented on this host: ${header.name}`); for await (const _ of stream) {} next(); return; }
      if (mapped && mapped.section !== 'Files' && mapped.section !== 'Hives') {
        if (mapped.section === 'UtilityVM') windowsLayer.layout.utilityVmEntries++;
        else { unknownEntries++; firstUnknown ??= header.name; }
        for await (const _ of stream) {} next(); return;
      }
      if (mapped?.section === 'Hives' && !['file', 'contiguous-file'].includes(header.type)) {
        if (header.type !== 'directory') state.warnings.push(`Skipped unsupported Windows registry entry ${header.type}: ${header.name}`);
        for await (const _ of stream) {} next(); return;
      }
      if (mapped && header.type === 'link') {
        const target = windowsPath(linkname, state.limits, windowsLayer.names);
        if (target.section !== 'Files') {
          state.warnings.push(`Skipped Windows hardlink ${header.name} to excluded target: ${linkname}`);
          for await (const _ of stream) {} next(); return;
        }
        linkname = target.name;
      }
      if (mapped) trackSystemLinks(windowsLayer.systemLinks, name, header.type, linkname);
      const entry = { name, type: header.type, linkname, size: header.size };
      if (header.type === 'file' || header.type === 'contiguous-file') {
        entry.file = path.join(workspace, `entry-${state.serial++}`);
        await pipeline(stream, fs.createWriteStream(entry.file, { mode: 0o600, flags: 'wx' }));
      } else { for await (const _ of stream) {} }
      if (mapped?.section === 'Hives') {
        Object.defineProperty(windowsLayer.registry.hives, name.slice(6), { value: entry.file, enumerable: true, configurable: true, writable: true });
      } else {
        if (mapped && ['file', 'contiguous-file', 'link', 'symlink'].includes(header.type) && /^Windows\/System32\/config\/[^/.]+$/i.test(name)) {
          // A later layer whites this file out of the drive (its registry is the base hive plus deltas): keep the file itself.
          // A hive written as a link has no file of its own here: null says that this layer replaced the hive, to be read from the drive.
          Object.defineProperty(windowsLayer.registry.fullHives, path.posix.basename(name), { value: entry.file || null, enumerable: true, configurable: true, writable: true });
        }
        entries.push(entry);
      }
      next();
    })().catch(e => { failure = e; stream.destroy(); extract.destroy(e); });
  });
  const decoder = await decompressor(file, options);
  // Count the full uncompressed stream, including padding and metadata headers.
  let streamBytes = 0;
  const counter = new Transform({ transform(c, e, cb) { if (verifier) verifier.hash.update(c); streamBytes += c.length; if (streamBytes > state.limits.maxBytes + state.limits.maxEntries * 2048) cb(new Error('Archive stream size limit exceeded')); else cb(null, c); } });
  try { await pipeline(fs.createReadStream(file), decoder, counter, extract); } catch (e) { throw failure || e; }
  if (verifier && verifier.hash.digest('hex') !== verifier.expected) throw new Error(`Image layer diff_id mismatch: ${expectedDiffId}`);
  if (unknownEntries) state.warnings.push(`Skipped ${unknownEntries} unrecognized Windows layer entries in layer ${windowsLayer.registry.layer}; first: ${firstUnknown}`);
  return entries;
}
async function applyImageLayer(root, file, workspace, state, options, diffId, windows, index) {
  const registry = windows ? { layer: index, hives: {}, fullHives: {} } : null;
  await applyLayer(root, await readTar(file, workspace, state, options, diffId, windows && { layout: windows.layout, names: windows.names, systemLinks: windows.systemLinks, registry }), state, true);
  if (registry && (Object.keys(registry.hives).length || Object.keys(registry.fullHives).length)) windows.registry.layers.push(registry);
}
async function safePath(root, name, lim, followFinal = false) {
  let parts = cleanName(name, lim).split('/').filter(Boolean), resolved = [], hops = 0;
  while (parts.length) {
    const p = parts.shift();
    // Like Linux at `/`, `..` at the artifact root stays at the root.
    if (p === '..') { resolved.pop(); continue; }
    if (!p || p === '.') continue;
    const candidate = path.join(root, ...resolved, p); let st;
    try { st = await fsp.lstat(candidate); } catch (e) { if (e.code !== 'ENOENT' && e.code !== 'ENOTDIR') throw e; }
    if (st && st.isSymbolicLink() && (parts.length || followFinal)) {
      if (++hops > 40) throw new Error('Too many symbolic links');
      // Links are stored relative, in the host's spelling: on Windows, with its separator.
      const link = path.sep === '/' ? await fsp.readlink(candidate) : (await fsp.readlink(candidate)).replace(/\\/g, '/');
      if (hostUnsafe(link) || link.includes('\0')) throw new Error('Unsafe symbolic link');
      if (link.startsWith('/')) resolved = [];
      parts = [...link.split('/'), ...parts]; continue;
    }
    resolved.push(p);
  }
  return path.join(root, ...resolved);
}
async function remove(p) { await fsp.rm(p, { recursive: true, force: true }); }
async function parents(root, name, lim) {
  const parts = cleanName(name, lim).split('/').filter(Boolean); parts.pop(); let current = '';
  for (const part of parts) {
    current = current ? `${current}/${part}` : part;
    const p = await safePath(root, current, lim, true); let st;
    try { st = await fsp.lstat(p); } catch (e) { if (e.code !== 'ENOENT') throw e; }
    if (st && !st.isDirectory()) await remove(p);
    await fsp.mkdir(p, { recursive: true, mode: 0o700 });
  }
}
async function applyLayer(root, entries, state, whiteouts) {
  const lim = state.limits;
  if (whiteouts) for (const e of entries) {
    const base = path.posix.basename(e.name), dir = path.posix.dirname(e.name);
    if (!base.startsWith('.wh.')) continue;
    if (base === '.wh..wh..opq') {
      // An opaque directory replaces what lower layers had at `dir`. A lower symlink
      // there is replaced by the directory itself, never followed to its target.
      const parent = await safePath(root, dir === '.' ? '' : dir, lim); let st;
      try { st = await fsp.lstat(parent); } catch (err) { if (err.code !== 'ENOENT' && err.code !== 'ENOTDIR') throw err; }
      if (st && !st.isDirectory()) { await remove(parent); await fsp.mkdir(parent, { mode: 0o700 }); continue; }
      let names = []; try { names = await fsp.readdir(parent); } catch (err) { if (err.code !== 'ENOENT' && err.code !== 'ENOTDIR') throw err; }
      for (const n of names) await remove(path.join(parent, n));
    } else {
      const name = base.slice(4); if (!name || name === '.' || name === '..') throw new Error('Invalid whiteout');
      await remove(await safePath(root, path.posix.join(dir, name), lim));
    }
  }
  const deferred = new Map();
  for (const e of entries) {
    if (!e.name || (whiteouts && path.posix.basename(e.name).startsWith('.wh.'))) continue;
    // Device nodes, pipes and sockets (dev/null, dev/console, dev/initctl) hold no content to inventory.
    if (['character-device', 'block-device', 'fifo', 'socket'].includes(e.type)) continue;
    if (!['file', 'contiguous-file', 'directory', 'symlink', 'link'].includes(e.type)) { state.warnings.push(`Unsupported archive entry type ${e.type}: ${e.name}`); continue; }
    deferred.delete(e.name);
    await parents(root, e.name, lim);
    const p = await safePath(root, e.name, lim);
    if (e.type === 'directory') {
      let st; try { st = await fsp.lstat(p); } catch (err) { if (err.code !== 'ENOENT') throw err; }
      if (st && !st.isDirectory()) await remove(p);
      await fsp.mkdir(p, { recursive: true, mode: 0o700 });
    } else if (e.type === 'link') {
      // The last entry at a path wins, including when an earlier hardlink is deferred.
      await remove(p);
      const target = await safePath(root, cleanName(e.linkname, lim), lim, true);
      let st; try { st = await fsp.stat(target); } catch (err) { if (err.code !== 'ENOENT') throw err; }
      if (st) { if (!st.isFile()) throw new Error(`Invalid hardlink target: ${e.linkname}`); await fsp.link(target, p); }
      else deferred.set(e.name, e);
    } else {
      await remove(p);
      if (e.type === 'symlink') {
        if (typeof e.linkname !== 'string' || e.linkname.includes('\0') || hostUnsafe(e.linkname)) throw new Error(`Unsafe link: ${e.name}`);
        // Store absolute container links as relative host links; `..` clamps at the root as on Linux.
        const targetParts = e.linkname.startsWith('/') ? [] : e.name.split('/').slice(0, -1);
        for (const segment of e.linkname.split('/')) { if (!segment || segment === '.') continue; if (segment === '..') targetParts.pop(); else targetParts.push(segment); }
        const target = path.join(root, ...targetParts); await fsp.symlink(path.relative(path.dirname(p), target) || '.', p);
      } else await fsp.copyFile(e.file, p);
    }
  }
  while (deferred.size) {
    let progress = false;
    for (const [name, e] of deferred) {
      const target = await safePath(root, cleanName(e.linkname, lim), lim, true);
      let st; try { st = await fsp.stat(target); } catch (err) { if (err.code === 'ENOENT') continue; throw err; }
      if (!st.isFile()) throw new Error(`Invalid hardlink target: ${e.linkname}`);
      await parents(root, name, lim);
      const p = await safePath(root, name, lim); await remove(p); await fsp.link(target, p);
      deferred.delete(name); progress = true;
    }
    if (!progress) throw new Error('Unresolved hardlink target');
  }
}
async function readJson(file, state) {
  const stat = await fsp.stat(file); if (stat.size > state.limits.maxMetadataBytes) throw new Error('Image metadata size limit exceeded');
  try { return JSON.parse(await fsp.readFile(file, 'utf8')); } catch (e) { throw new Error(`Invalid image metadata: ${e.message}`); }
}
function entryMap(entries) {
  const map = new Map(); for (const e of entries) { if (map.has(e.name)) throw new Error(`Duplicate archive entry: ${e.name}`); map.set(e.name, e); } return map;
}
function need(map, name, lim) { const e = map.get(cleanName(name, lim)); if (!e || !e.file) throw new Error(`Missing image archive entry: ${name}`); return e.file; }
async function openArtifact(input, options = {}) {
  const lim = limits(options); const abs = path.resolve(input); const stat = await fsp.stat(abs);
  for (const adapter of options.sources || []) {
    if (!adapter || typeof adapter.probe !== 'function' || typeof adapter.open !== 'function') throw new Error('Invalid artifact source adapter');
    if (await adapter.probe(abs, { stat, options })) {
      const result = await adapter.open(abs, options);
      if (!result || !Array.isArray(result.targets) || typeof result.cleanup !== 'function' || result.targets.some(t => !t || typeof t.id !== 'string' || typeof t.kind !== 'string' || typeof t.root !== 'string' || !t.metadata || typeof t.metadata !== 'object')) throw new Error('Invalid artifact source result');
      return result;
    }
  }
  const temp = require('../images/temp-roots').track(await fsp.mkdtemp(path.join(options.tmpdir || os.tmpdir(), 'vigievuln-artifact-')));
  const state = { limits: lim, entries: 0, bytes: 0, serial: 0, warnings: [] }; let cleaned = false;
  const cleanup = async () => { if (!cleaned) { cleaned = true; await remove(temp); require('../images/temp-roots').untrack(temp); } };
  try {
    const targets = [];
    const root = async () => { const dir = path.join(temp, `root-${targets.length}`); await fsp.mkdir(dir); return dir; };
    const makeTarget = (r, kind, id, metadata, windows) => targets.push({ id, kind, metadata: { ...metadata, ...(windows ? { windowsLayout: windows.layout } : {}), warnings: [...state.warnings] }, root: r, ...(windows ? { windowsRegistry: windows.registry, windowsSystemFiles: windows.systemLinks } : {}) });
    let map, layoutDir;
    if (stat.isDirectory()) {
      if (fs.existsSync(path.join(abs, 'oci-layout')) && fs.existsSync(path.join(abs, 'index.json'))) layoutDir = abs;
      else { makeTarget(abs, 'rootfs', `rootfs:${abs}`, { format: 'directory', source: abs }); return { targets, cleanup }; }
    } else if (stat.isFile()) {
      require('../system-inventory/android/formats').refuseFile(abs);
      const entries = await readTar(abs, temp, state, options);
      const names = new Set(entries.map(e => e.name));
      if (!names.has('manifest.json') && !(names.has('oci-layout') && names.has('index.json'))) {
        const r = await root(); await applyLayer(r, entries, state, false);
        makeTarget(r, 'rootfs', `rootfs:sha256:${await hashFile(abs)}`, { format: 'rootfs-archive', source: abs });
        return { targets, cleanup };
      }
      map = entryMap(entries);
    } else throw new Error('Artifact must be a directory or archive file');
    const get = async name => {
      name = cleanName(name, lim);
      if (map) return need(map, name, lim);
      const p = path.join(layoutDir, ...name.split('/')); const real = await fsp.realpath(p), base = await fsp.realpath(layoutDir);
      if (real !== base && !real.startsWith(base + path.sep)) throw new Error(`OCI path escapes layout: ${name}`);
      return real;
    };
    if (map && map.has('manifest.json')) {
      const manifest = await readJson(await get('manifest.json'), state);
      if (!Array.isArray(manifest) || !manifest.length) throw new Error('Invalid Docker image manifest');
      for (const item of manifest) {
        if (!item || !Array.isArray(item.Layers) || typeof item.Config !== 'string') throw new Error('Invalid Docker image manifest entry');
        const warningStart = state.warnings.length;
        const configFile = await get(item.Config), config = await readJson(configFile, state), configHash = await hashFile(configFile);
        const diffIds = layerDiffIds(config, item.Layers.length, state), r = await root();
        const windows = config.os === 'windows' ? { layout: { utilityVmEntries: 0 }, names: new Map(), systemLinks: new Set(), registry: { layers: [] } } : null;
        for (const [index, layer] of item.Layers.entries()) await applyImageLayer(r, await get(layer), temp, state, options, diffIds?.[index], windows, index);
        makeTarget(r, 'image', `docker:sha256:${configHash}`, { format: 'docker-save', source: abs, tags: item.RepoTags || [], platform: { os: config.os, architecture: config.architecture, variant: config.variant, ...(Object.hasOwn(config, 'os.version') ? { 'os.version': config['os.version'] } : {}) }, imageConfig: { labels: Object.fromEntries(['org.opencontainers.image.source','org.opencontainers.image.version','org.opencontainers.image.revision'].filter(k=>typeof config.config?.Labels?.[k]==='string').map(k=>[k,config.config.Labels[k]])) }, configDigest: `sha256:${configHash}`, layers: item.Layers }, windows);
        targets[targets.length - 1].metadata.warnings = state.warnings.slice(warningStart);
        separateNotices(targets[targets.length - 1].metadata);
      }
    } else {
      const layout = await readJson(await get('oci-layout'), state); if (!layout.imageLayoutVersion) throw new Error('Invalid OCI layout');
      const blob = async desc => {
        if (!desc || typeof desc.digest !== 'string' || !Number.isSafeInteger(desc.size) || desc.size < 0) throw new Error('Invalid OCI descriptor');
        const verifier = digestVerifier(desc.digest, options);
        const file = await get(`blobs/${verifier.algorithm}/${verifier.expected}`), st = await fsp.stat(file);
        if (st.size !== desc.size) throw new Error(`OCI descriptor integrity mismatch: ${desc.digest}`);
        for await (const chunk of fs.createReadStream(file)) verifier.hash.update(chunk);
        if (verifier.hash.digest('hex') !== verifier.expected) throw new Error(`OCI descriptor integrity mismatch: ${desc.digest}`);
        return file;
      };
      const index = await readJson(await get('index.json'), state), globalWarnings = [];
      const visit = async (desc, ancestry = [], platform) => {
        if (foreignArtifact(desc.artifactType) || desc.annotations?.['vnd.docker.reference.type'] === 'attestation-manifest' || (desc.platform?.os === 'unknown' && desc.platform?.architecture === 'unknown')) {
          globalWarnings.push(`Skipped non-image artifact ${desc.digest || '(unknown digest)'}`); return;
        }
        if (ancestry.includes(desc.digest) || ancestry.length >= lim.maxDepth) throw new Error('OCI index cycle or depth limit');
        const document = await readJson(await blob(desc), state);
        if (Array.isArray(document.manifests)) { for (const child of document.manifests) await visit(child, [...ancestry, desc.digest], child.platform || platform); return; }
        if (foreignArtifact(document.artifactType) || document.subject || (document.config?.mediaType && !['application/vnd.oci.image.config.v1+json', 'application/vnd.docker.container.image.v1+json'].includes(document.config.mediaType))) {
          globalWarnings.push(`Skipped non-image artifact ${desc.digest}`); return;
        }
        if (!document.config || !Array.isArray(document.layers)) throw new Error('Invalid OCI image manifest');
        const warningStart = state.warnings.length;
        const config = await readJson(await blob(document.config), state), diffIds = layerDiffIds(config, document.layers.length, state), r = await root();
        const windows = config.os === 'windows' ? { layout: { utilityVmEntries: 0 }, names: new Map(), systemLinks: new Set(), registry: { layers: [] } } : null;
        for (const [index, layer] of document.layers.entries()) await applyImageLayer(r, await blob(layer), temp, state, options, diffIds?.[index], windows, index);
        makeTarget(r, 'image', `oci:${desc.digest}`, { format: 'oci-layout', source: abs, digest: desc.digest, imageIndex: ancestry.at(-1) || 'index.json', tags: desc.annotations?.['org.opencontainers.image.ref.name'] ? [desc.annotations['org.opencontainers.image.ref.name']] : [], platform: { ...(platform || { os: config.os, architecture: config.architecture, variant: config.variant }), ...(Object.hasOwn(config, 'os.version') ? { 'os.version': config['os.version'] } : {}) }, imageConfig: { labels: Object.fromEntries(['org.opencontainers.image.source','org.opencontainers.image.version','org.opencontainers.image.revision'].filter(k=>typeof config.config?.Labels?.[k]==='string').map(k=>[k,config.config.Labels[k]])) }, configDigest: document.config.digest, layers: document.layers.map(l => l.digest) }, windows);
        targets[targets.length - 1].metadata.warnings = state.warnings.slice(warningStart);
        separateNotices(targets[targets.length - 1].metadata);
      };
      if (!Array.isArray(index.manifests) || !index.manifests.length) throw new Error('Invalid OCI index');
      for (const desc of index.manifests) await visit(desc, [], desc.platform);
      if (!targets.length) throw new Error('OCI index contains no runnable image manifests');
      for (const target of targets) target.metadata.warnings.push(...globalWarnings);
    }
    return { targets, cleanup };
  } catch (e) {
    await cleanup();
    if (e.code === 'ENOSPC') throw Object.assign(new Error(
      'Temporary space exhausted while extracting the image in ' + path.dirname(temp) +
      '. Set TMPDIR to a filesystem with more free space.', { cause: e }), { code: e.code });
    throw e;
  }
}
module.exports = { openArtifact, DEFAULT_LIMITS };
