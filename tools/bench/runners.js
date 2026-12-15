'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { ROOT, REPO, mkdir, write, json, hashFile, execute } = require('./core');
const { download, extract } = require('./acquire');
const { outputDir, readRegular } = require('./container');

// A directory that already holds the pinned executables (checked by their checksum) avoids downloading them.
const LEGACY = process.env.VIGIEVULN_BENCH_TOOLS || null;
const TOOLS = {
  vigievuln: { version: '1.5.1' },
  trivy: { version: '0.76.2', repository: 'aquasecurity/trivy', asset: 'trivy_0.76.2_Linux-64bit.tar.gz',
    archiveSha256: 'bc0fc726e017b8927a62b2d3531d7a84ee01769daf5c99ed866dced54089fdbf',
    sha256: '6a972c69606c7b3ea4c6bdcc6fc9332ea9ad38381624310c1e85cc77345909f3' },
  grype: { version: '0.122.1', repository: 'anchore/grype', asset: 'grype_0.122.1_linux_amd64.tar.gz',
    archiveSha256: 'f1ba7e2917ee1395618de20a98da0aa7c0fb1788927797651047c50502a37538',
    sha256: '322a7839c1c9f6c1b6ac0aa6b61a7d94139b7f24780b82a05b63caab56d4286b' },
  'osv-scanner': { version: '2.7.1', repository: 'google/osv-scanner', asset: 'osv-scanner_linux_amd64',
    sha256: 'fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8' },
};

async function setup(tool, options) {
  if (!require('./container').enabled()) throw Error('Refusing runner setup outside containers');
  const spec = TOOLS[tool]; let executable;
  if (tool === 'vigievuln') {
    if (json(path.join(REPO, 'package.json')).version !== spec.version) throw Error('VigieVuln version changed; explicitly update runner pin');
    executable = process.execPath;
  } else {
    if (process.platform !== 'linux' || process.arch !== 'x64') throw Error('Reference pins currently support Linux x86_64 only');
    const legacyDir = options.legacyDir === undefined ? LEGACY : options.legacyDir;
    const legacy = legacyDir && path.join(legacyDir, tool);
    const local = path.join(ROOT, 'tools', `${tool}-${spec.version}`, tool);
    // A local copy is taken into the data directory, the only place a scanner's container sees; it is checked
    // against the pinned checksum like a downloaded one.
    if (!fs.existsSync(local) && legacy && fs.existsSync(legacy)) { mkdir(path.dirname(local)); require('./container').writeRegular(local, readRegular(fs.realpathSync(legacy), 400_000_000, null)); }
    executable = local;
    if (!fs.existsSync(executable)) {
      const archive = path.join(ROOT, 'downloads', spec.asset);
      const url = `https://github.com/${spec.repository}/releases/download/v${spec.version}/${spec.asset}`;
      await download(url, archive, { ...options, expected: spec.archiveSha256 || spec.sha256, maxBytes: 150_000_000 });
      if (spec.archiveSha256) await extract(archive, path.dirname(local), { maxBytes: 500_000_000 });
      else { require('./container').writeRegular(local, readRegular(archive, 150_000_000, null)); }
    }
    if (await hashFile(executable) !== spec.sha256) throw Error(`Pinned executable checksum mismatch: ${tool}`);
    const fd = require('./container').openRegular(executable);
    try { fs.fchmodSync(fd, 0o755); } finally { fs.closeSync(fd); }
  }
  const dir = path.join(options.runDir, 'versions', tool);
  const command = await execute(executable, tool === 'vigievuln' ? [path.join(REPO, 'vigievuln.js'), '--version'] : ['--version'],
    { dir, tool, timeoutMs: 30000 });
  const versionOutput = readRegular(path.join(dir, 'stdout.log'), 1024 * 1024);
  if (command.exitCode !== 0 || !versionOutput.includes(spec.version)) throw Error(`Version check failed: ${tool}`);
  const record = { executable, ...spec, versionOutput, verifiedAt: new Date().toISOString() };
  write(path.join(dir, 'version.json'), record);
  return record;
}

function command(tool, input, target, dir, mode, executable) {
  dir = outputDir(dir);
  const offline = mode === 'offline';
  if (input.vigievulnArgs !== undefined && (!Array.isArray(input.vigievulnArgs) ||
      input.vigievulnArgs.some(arg => typeof arg !== 'string' || !arg || arg.includes('\0')))) throw Error('Invalid VigieVuln arguments');
  if (input.kind === 'image') {
    if (tool === 'trivy') target = path.join(path.dirname(target), 'oci');
    if (tool === 'osv-scanner') target = path.join(path.dirname(target), 'docker.tar');
  }
  const raw = path.join(dir, 'raw.json'), inventory = path.join(dir, 'inventory.cdx.json');
  let args, env = {};
  if (tool === 'vigievuln') {
    args = [path.join(REPO, 'vigievuln.js'), ...(input.kind === 'image' || input.kind === 'file' ? ['system', 'scan'] : ['scan']), target,
      '--report-json', raw, '--report-sbom', inventory, '--report-output', dir,
      ...(offline ? ['--offline'] : []), ...(input.kind === 'file' && input.fileType === 'sbom' ? ['--sbom'] : []), ...(input.vigievulnArgs || [])];
    // Both commands use the dedicated HOME. Source scan has no --cache-dir option.
  } else if (tool === 'trivy') {
    // Trivy's notice and telemetry endpoint is not a data source: it is switched off rather than allowed out.
    env.TRIVY_DISABLE_TELEMETRY = 'true'; env.TRIVY_SKIP_VERSION_CHECK = 'true';
    args = [input.kind === 'file' ? (input.fileType === 'sbom' ? 'sbom' : 'vm') : input.kind === 'image' ? 'image' : 'fs', '--scanners', 'vuln', '--format', 'json', '--output', raw,
      '--list-all-pkgs', '--skip-version-check', ...(input.kind === 'image' ? ['--input'] : []), target];
    if (offline) args.splice(1, 0, '--offline-scan', '--skip-db-update', '--skip-java-db-update');
  } else if (tool === 'grype') {
    args = [`${input.kind === 'file' ? 'sbom' : input.kind === 'image' ? 'oci-archive' : 'dir'}:${target}`, '-o', `json=${raw}`, '-o', `cyclonedx-json=${inventory}`];
    if (offline) env.GRYPE_DB_AUTO_UPDATE = 'false';
  } else if (tool === 'osv-scanner') {
    args = ['scan', input.kind === 'image' ? 'image' : 'source', '--format', 'json', '--output-file', raw,
      '--all-packages', '--no-call-analysis=go', '--no-call-analysis=rust',
      ...(input.kind === 'file' ? [] : input.kind === 'image' ? ['--archive'] : ['--recursive']),
      ...(mode === 'prepare' ? ['--offline', '--download-offline-databases'] : []),
      ...(offline ? ['--offline', '--offline-vulnerabilities'] : []), ...(input.kind === 'file' ? ['--lockfile', target] : [target])];
  }
  return { executable, args, env, raw, inventory };
}

function unsupported(tool, input) {
  if (input.kind === 'file' && tool !== 'vigievuln') {
    if (input.fileType === 'android') return 'Android raw/sparse ext4 system images and security-patch-level assessment are not supported by this reference runner.';
    if (input.fileType === 'disk' && (tool !== 'trivy' || input.diskFormat !== 'vmdk-stream-optimized')) return 'VM disk format is not supported by this reference runner; Trivy supports streamOptimized VMDK, not QCOW2/RAW, and Grype/OSV do not acquire VM disks.';
  }
  if (input.system === 'windows' && tool !== 'vigievuln') return 'Windows OS/MSRC cumulative-update assessment is not supported. Application-package scanning is outside this target.';
  if (input.id === 'traccar-unlocked' && ['trivy', 'grype', 'osv-scanner'].includes(tool)) {
    return 'No native resolution of an unlocked Gradle dependency graph; an empty scan is not evidence of no vulnerabilities.';
  }
  return null;
}

function databaseMetadata(tool) {
  // What a scanner's cache held before and after a scan. A cache can be one database file or half a million small
  // records (VigieVuln's unpacked CVE list): the top of the tree is listed file by file, the rest is counted, and
  // every entry is still checked (regular files and directories only, no hard link).
  const LISTED = 200, LISTED_DEPTH = 3, SAFETY = 5_000_000;
  const roots = [path.join(ROOT, 'caches', tool), path.join(ROOT, 'homes', tool)];
  const files = [], totals = { files: 0, bytes: 0, newest: null, vanished: 0 }; let visited = 0, truncated = false;
  // Scans run in parallel on one cache: an entry listed here can be a temporary file another scan removes before it
  // is examined (VigieVuln stages a CVE list refresh there). It is counted as vanished, not taken for a fault.
  const gone = (error) => { if (error.code !== 'ENOENT') throw error; totals.vanished++; return null; };
  function walk(dir, depth = 0) {
    let listing;
    try {
      if (depth > 64 || !fs.lstatSync(dir).isDirectory()) throw Error('Unsafe cache metadata tree');
      listing = require('./container').directoryEntries(dir, SAFETY - visited);
    } catch (error) { if (depth === 0 && error.code === 'ENOENT') return; gone(error); return; }
    for (const entry of listing) {
      if (++visited > SAFETY) throw Error('Cache entry limit');
      const file = path.join(dir, entry.name);
      if (!entry.isFile() && !entry.isDirectory()) throw Error('Non-regular cache entry');
      if (entry.isDirectory()) walk(file, depth + 1);
      else {
        let stat;
        try { stat = fs.lstatSync(file); } catch (error) { gone(error); continue; }
        // A file being deleted at that moment can report no link at all: it is vanishing, not hard-linked.
        if (stat.nlink === 0) { totals.vanished++; continue; }
        if (stat.nlink !== 1) throw Error('Hard-linked cache entry');
        totals.files++; totals.bytes += stat.size;
        const mtime = stat.mtime.toISOString(); if (!totals.newest || mtime > totals.newest) totals.newest = mtime;
        if (depth > LISTED_DEPTH || files.length >= LISTED) { truncated = true; continue; }
        files.push({ file: path.relative(ROOT, file), sizeBytes: stat.size, mtime, mode: stat.mode & 0o7777,
          metadata: entry.name.endsWith('.json') && stat.size < 100000 ? (() => { try { return json(file); } catch (error) { return { error: error.message }; } })() : null });
      }
    }
  }
  roots.forEach(root => walk(root));
  return { trust: 'Untrusted writable caches persist between invocations. Sizes, modes and timestamps are observations, not proof of authenticity; same-size and restored-mtime poisoning remains possible.', capturedAt: new Date().toISOString(), files, totals, truncated,
    note: 'mtime is a local cache timestamp, NOT a database publication date. Publication dates are only those explicitly present in metadata or raw report provenance; otherwise unknown.' };
}

module.exports = { TOOLS, setup, command, unsupported, databaseMetadata };
