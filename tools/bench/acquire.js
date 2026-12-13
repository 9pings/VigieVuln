'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { ROOT, mkdir, json, write, digest, hashFile, execute, budget } = require('./core');
const { fetchRegistryImage } = require('../../lib/images/registry');

function safePath(value) {
  if (typeof value !== 'string' || !value || value.includes('\\') || /[\p{Cc}\p{Cf}\p{Cs}:]/u.test(value) ||
      path.isAbsolute(value) || value.split('/').some(part => !part || part === '..' || part === '.')) {
    throw Error('Unsafe relative path');
  }
  return value;
}

async function download(url, file, { expected, maxBytes, deadline = Infinity, reuse = false } = {}) {
  if (!Number.isSafeInteger(maxBytes) || maxBytes <= 0) throw Error('Missing download size limit');
  const receipt = async () => ({ url, bytes: fs.statSync(file).size, sha256: await hashFile(file) });
  if (reuse && expected && fs.existsSync(file)) {
    const saved = await receipt();
    if (saved.bytes <= maxBytes && saved.sha256 === expected) return saved;
    throw Error('Cached download checksum or size mismatch');
  }
  budget(maxBytes); mkdir(path.dirname(file));
  const timeoutMs = Math.min(180000, deadline - Date.now());
  if (timeoutMs <= 0) throw Error('Acquisition deadline reached');
  const partial = file + '.partial';
  let fd;
  try {
    const signal = AbortSignal.timeout(Math.ceil(timeoutMs));
    let response, current = url;
    for (let redirects = 0; ; redirects++) {
      const target = new URL(current);
      if (target.protocol !== 'https:' || target.username || target.password) throw Error('Public HTTPS required');
      response = await require('./egress-proxy').publicFetch(current, { signal });
      if (![301, 302, 303, 307, 308].includes(response.status)) break;
      await response.body?.cancel();
      if (redirects >= 5 || !response.headers.get('location')) throw Error('Download redirect limit');
      current = new URL(response.headers.get('location'), current).href;
    }
    if (!response.ok) throw Error(`HTTP ${response.status}: ${url}`);
    let bytes = 0;
    fd = require('./container').openRegular(partial, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_TRUNC);
    for await (const chunk of response.body) {
      bytes += chunk.length;
      if (bytes > maxBytes) throw Error('Download size limit exceeded');
      fs.writeSync(fd, chunk);
    }
    fs.closeSync(fd); fd = undefined;
    if (expected && await hashFile(partial) !== expected) throw Error('Download checksum mismatch');
    fs.renameSync(partial, file);
    return { ...await receipt(), fetchedAt: new Date().toISOString(), checksumPinned: !!expected };
  } finally {
    if (fd !== undefined) fs.closeSync(fd);
    fs.rmSync(partial, { force: true });
  }
}

async function extract(archive, destination, { maxBytes, strip = 0, member, deadline = Infinity } = {}) {
  if (!require('./container').enabled()) throw Error('Refusing extraction outside containers');
  budget(maxBytes); mkdir(destination);
  const result = await execute('python3', [path.join(__dirname, 'extract.py'), archive, destination, String(maxBytes), String(strip),
    ...(member === undefined ? [] : ['--member', safePath(member)])],
    { dir: destination + '-extraction', readable: [archive], writable: [destination], timeoutMs: Math.min(180000, deadline - Date.now()) });
  if (result.exitCode !== 0 || result.failure) throw Error(`Archive extraction failed: ${destination}-extraction/stderr.log`);
  // Links are never written: the receipt says how many members the tree lacks for that reason.
  let links = 0;
  try { links = Number(/skipped (\d+) link member/.exec(require('./container').readRegular(path.join(destination + '-extraction', 'stderr.log'), 1024 * 1024))?.[1] || 0); } catch { /* no log: none skipped */ }
  return { skippedLinks: links };
}

async function hashes(base) {
  const result = Object.create(null); let count = 0, total = 0;
  async function walk(dir, depth = 0) {
    if (depth > 64 || !fs.lstatSync(dir).isDirectory()) throw Error('Unsafe acquired directory');
    mkdir(dir);
    for (const entry of require('./container').directoryEntries(dir, 200000 - count).sort((a, b) => a.name.localeCompare(b.name))) {
      if (++count > 200000) throw Error('Acquired file count limit');
      safePath(entry.name);
      const file = path.join(dir, entry.name);
      if (file === path.join(base, 'receipt.json')) continue;
      if (entry.isDirectory()) await walk(file, depth + 1);
      else if (entry.isFile()) {
        total += fs.lstatSync(file).size;
        if (total > 30_000_000_000) throw Error('Acquired size limit');
        result[path.relative(base, file)] = await hashFile(file);
      }
      else throw Error('Unexpected non-regular acquired file');
    }
  }
  await walk(base);
  return result;
}

async function packImage(input, base, options) {
  const layout = path.join(base, 'oci'), target = path.join(base, 'image.tar');
  const timeoutMs = Math.min(180000, (options.deadline ?? Infinity) - Date.now());
  // Syft rejects a root './' entry. Name OCI members explicitly without that wrapper.
  require('./container').writeRegular(target, '');
  const packed = await execute('tar', ['-cf', target, '-C', layout, 'oci-layout', 'index.json', 'blobs'],
    { dir: path.join(base, 'pack'), timeoutMs, readable: [layout], writable: [target] });
  if (packed.exitCode !== 0 || packed.failure) throw Error('OCI archive creation failed');
  if (input.system !== 'windows') {
    // OSV's image loader expects a Docker manifest; reuse the exact verified config
    // and compressed layer blobs. No filesystem layer is executed or rebuilt.
    const blob = value => {
      if (!/^sha256:[a-f0-9]{64}$/.test(value)) throw Error('Invalid image blob digest');
      return 'blobs/sha256/' + value.slice(7);
    };
    const index = json(path.join(layout, 'index.json'));
    if (index.manifests.length !== 1) throw Error('Expected one pinned image platform');
    const manifest = json(path.join(layout, blob(index.manifests[0].digest)));
    const metadata = mkdir(path.join(base, 'docker'));
    write(path.join(metadata, 'manifest.json'), [{ Config: blob(manifest.config.digest), RepoTags: [],
      Layers: manifest.layers.map(layer => blob(layer.digest)) }]);
    require('./container').writeRegular(path.join(base, 'docker.tar'), '');
    const docker = await execute('tar', ['-cf', path.join(base, 'docker.tar'), '-C', metadata, 'manifest.json', '-C', layout, 'blobs'],
      { dir: path.join(base, 'pack-docker'), timeoutMs, readable: [metadata, layout], writable: [path.join(base, 'docker.tar')] });
    if (docker.exitCode !== 0 || docker.failure) throw Error('Docker archive creation failed');
  }
  return target;
}

function validateFile(input) {
  const url = new URL(input.url);
  if (url.protocol !== 'https:' || url.username || url.password) throw Error('File URL must use HTTPS without credentials');
  if (!/^[a-f0-9]{64}$/.test(input.sha256)) throw Error('Missing file SHA-256');
  for (const limit of [input.downloadCeilingBytes, input.expandedCeilingBytes]) {
    if (!Number.isSafeInteger(limit) || limit <= 0) throw Error('Missing file size limit');
  }
  if (!['sbom', 'disk', 'android'].includes(input.fileType)) throw Error('Unknown file type');
  safePath(path.posix.basename(url.pathname));
  if (input.member !== undefined) safePath(input.member);
  if (input.filename !== undefined && safePath(input.filename).includes('/')) throw Error('File name must be a basename');
}

async function acquire(input, options = {}) {
  if (!require('./container').enabled()) throw Error('Refusing acquisition outside containers');
  safePath(input.id);
  if (input.kind === 'file') validateFile(input);
  const base = path.join(ROOT, 'inputs', input.id), receiptFile = path.join(base, 'receipt.json');
  // What decides the bytes acquired, and nothing of the input's description: a new pin is acquired again, a changed
  // comment is not. The file name also decides where a file input lands.
  const fingerprint = digest(JSON.stringify(['kind', 'repository', 'commit', 'subdir', 'overlay', 'archiveSha256', 'registry', 'digest', 'platform', 'url', 'sha256', 'member', 'filename']
    .map(key => [key, input[key] ?? null])));
  if (options.reuse && fs.existsSync(receiptFile) && json(receiptFile).fingerprint !== fingerprint) {
    if (options.runDir) write(path.join(options.runDir, 'replaced-inputs', input.id + '.json'), json(receiptFile));
    fs.rmSync(base, { recursive: true });
  }
  if (options.reuse && fs.existsSync(receiptFile)) {
    const receipt = json(receiptFile);
    if (JSON.stringify(await hashes(base)) !== JSON.stringify(receipt.hashes)) throw Error('Cached input hash inventory mismatch');
    if (input.kind === 'image' && receipt.imageFormatVersion !== 2) {
      budget(input.sizeBytes + 16_000_000);
      receipt.path = await packImage(input, base, options);
      receipt.imageFormatVersion = 2;
      receipt.hashes = await hashes(base);
      write(receiptFile, receipt);
    }
    return receipt;
  }
  if (fs.existsSync(receiptFile)) throw Error('Input already acquired; use --reuse');
  // A retry only replaces this bench-owned, incomplete input directory.
  if (fs.existsSync(base)) fs.rmSync(base, { recursive: true });
  mkdir(base);
  let target, provenance, skippedLinks = 0;
  if (input.kind === 'source') {
    budget(input.downloadCeilingBytes + input.expandedCeilingBytes);
    const archive = path.join(base, 'source.tar.gz');
    provenance = await download(`https://codeload.github.com/${input.repository}/tar.gz/${input.commit}`, archive,
      { ...options, expected: input.archiveSha256, maxBytes: input.downloadCeilingBytes });
    const tree = path.join(base, 'tree');
    skippedLinks = (await extract(archive, tree, { maxBytes: input.expandedCeilingBytes, strip: 1, deadline: options.deadline })).skippedLinks;
    target = input.subdir ? path.join(tree, safePath(input.subdir)) : tree;
    if (!fs.lstatSync(target).isDirectory()) throw Error('Source subtree is not a directory');
    mkdir(target);
    provenance.overlays = [];
    for (const [name, content] of Object.entries(input.overlay || {})) {
      const file = path.join(target, safePath(name));
      const beforeSha256 = fs.existsSync(file) ? await hashFile(file) : null;
      require('./container').writeRegular(file, content);
      provenance.overlays.push({ file: name, beforeSha256, afterSha256: await hashFile(file) });
    }
  } else if (input.kind === 'file') {
    budget(input.downloadCeilingBytes + input.expandedCeilingBytes);
    const archive = path.join(base, 'download', input.filename || path.posix.basename(new URL(input.url).pathname));
    provenance = await download(input.url, archive,
      { ...options, expected: input.sha256, maxBytes: input.downloadCeilingBytes });
    if (input.member !== undefined) {
      const tree = path.join(base, 'tree');
      await extract(archive, tree, { maxBytes: input.expandedCeilingBytes, member: input.member, deadline: options.deadline });
      target = path.join(tree, input.member);
      if (!fs.lstatSync(target).isFile()) throw Error('Selected member is not a regular file');
    } else {
      if (provenance.bytes > input.expandedCeilingBytes) throw Error('File size limit exceeded');
      target = archive;
    }
  } else {
    // Reserve the layout and the archive representations needed by the runners.
    const maxBytes = input.sizeBytes + 16_000_000;
    budget((input.system === 'windows' ? 2 : 3) * maxBytes);
    const timeoutMs = Math.min(180000, (options.deadline ?? Infinity) - Date.now());
    if (timeoutMs <= 0) throw Error('Acquisition deadline reached');
    const result = await fetchRegistryImage(`${input.registry}/${input.repository}@${input.digest}`, {
      fetcher: (...args) => require('./egress-proxy').publicFetch(...args),
      platform: input.platform, tmpDir: mkdir(path.join(ROOT, 'tmp')),
      limits: { totalBytes: maxBytes, blobBytes: maxBytes, timeoutMs: Math.ceil(timeoutMs) },
    });
    const layout = path.join(base, 'oci');
    fs.renameSync(result.path, layout);
    provenance = result.metadata;
    target = await packImage(input, base, options);
  }
  const receipt = { fingerprint, identity: input.commit || input.digest || input.sha256, path: target, provenance, ...(skippedLinks ? { skippedLinks } : {}),
    hashes: await hashes(base), acquiredAt: new Date().toISOString(),
    ...(input.kind === 'image' ? { imageFormatVersion: 2 } : {}) };
  write(receiptFile, receipt);
  return receipt;
}

module.exports = { hashes, packImage, safePath, validateFile, download, extract, source: acquire, image: acquire, file: acquire };
