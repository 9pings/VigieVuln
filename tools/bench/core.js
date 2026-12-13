'use strict';

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawn, execFileSync } = require('node:child_process');

// Everything the bench downloads, caches and writes goes under one directory, outside the repository. It must not be
// under a hidden directory: scanners skip those.
const ROOT = path.resolve(process.env.VIGIEVULN_BENCH_DATA || path.join(require('node:os').homedir(), 'vigievuln-bench-data'));
const REPO = path.resolve(__dirname, '../..');
// The data directory may not grow past this ceiling: a scan is stopped two gigabytes before it. A Windows Server
// Core image alone needs some fourteen gigabytes of temporary space while it is scanned.
const CEILING_GB = Number(process.env.VIGIEVULN_BENCH_MAX_GB) > 2 ? Number(process.env.VIGIEVULN_BENCH_MAX_GB) : 30;
const LIMIT = CEILING_GB * 1e9;
const STOP = LIMIT - 2e9;
let runDeadline = Infinity;
function setDeadline(value) { runDeadline = value; }
const json = file => JSON.parse(fs.readFileSync(file, 'utf8'));
const digest = value => crypto.createHash('sha256').update(value).digest('hex');
function mkdir(dir) { fs.mkdirSync(dir, { recursive: true }); return dir; }
function write(file, value) {
  mkdir(path.dirname(file));
  const temporary = file + '.tmp-' + process.pid;
  try {
    fs.writeFileSync(temporary, JSON.stringify(value, null, 2) + '\n');
    fs.renameSync(temporary, file);
  } finally { fs.rmSync(temporary, { force: true }); }
}
function bytes(measure = execFileSync) {
  let output;
  try {
    output = measure('python3', [path.join(__dirname, 'usage.py'), ROOT], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], env: { ...process.env, LC_ALL: 'C' } });
  } catch (error) {
    // Scanners prune temporary database files while the guard walks the cache.
    // Ignore only vanished entries; permission and I/O errors still stop the run.
    const lines = String(error.stderr || '').trim().split('\n');
    if (error.status !== 1 || !lines.every(line => /^du: cannot access .+: No such file or directory$/.test(line))) throw error;
    output = String(error.stdout || '');
  }
  const size = Number(output.trim().split(/\s/)[0]);
  if (!output.trim() || !Number.isSafeInteger(size) || size < 0) throw Error('Invalid storage measurement');
  return size;
}
function budget(reserve = 0) {
  if (bytes() + reserve >= STOP) throw Error(`Storage guard: ${CEILING_GB - 2} GB stopping threshold (${CEILING_GB} GB ceiling)`);
}
async function hashFile(file) {
  const hash = crypto.createHash('sha256');
  for await (const chunk of fs.createReadStream(file)) hash.update(chunk);
  return hash.digest('hex');
}
function environment(tool) {
  // Do not inherit credentials, proxy settings, scanner configuration or developer caches.
  const home = path.join(ROOT, 'homes', tool);
  const tmp = path.join(ROOT, 'tmp', tool);
  [home, tmp, path.join(home, '.cache'), path.join(home, '.config')].forEach(mkdir);
  return { PATH: `${path.dirname(process.execPath)}:/usr/local/bin:/usr/bin:/bin`,
    HOME: home, TMPDIR: tmp, TMP: tmp, TEMP: tmp, XDG_CACHE_HOME: path.join(home, '.cache'),
    XDG_CONFIG_HOME: path.join(home, '.config'), LANG: 'C.UTF-8', CI: 'true', NO_COLOR: '1',
    TRIVY_CACHE_DIR: path.join(ROOT, 'caches/trivy'), GRYPE_DB_CACHE_DIR: path.join(ROOT, 'caches/grype'),
    GRYPE_CHECK_FOR_APP_UPDATE: 'false' };
}

async function execute(command, args, { dir, tool = 'bench', timeoutMs = 300000, env = {}, offline = false } = {}) {
  timeoutMs = Math.min(timeoutMs, runDeadline - Date.now());
  if (timeoutMs <= 0) throw Object.assign(Error('Ten-minute quick deadline reached'), { code: 'BENCH_DEADLINE' });
  mkdir(dir); budget();
  const started = Date.now();
  // In a container (the rule for every corpus input): no network at all for acquisition and for the offline lane,
  // the bench's internal network and its proxy otherwise. Without containers, only for the bench's own fixtures.
  const container = require('./container');
  const contained = container.enabled() ? container.wrap(command, args, { tool, dir, network: !offline, root: ROOT, repo: REPO,
    env: { ...environment(tool), PATH: '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin', ...env } }) : null;
  const actual = contained ? contained.launcher : offline ? ['unshare', ['-Urn', '--', command, ...args]] : [command, args];
  const record = { command: [command, ...args], launcher: actual, cwd: dir, container: contained ? contained.name : null,
    startedAt: new Date(started).toISOString(), offlineNetworkNamespace: offline };
  const stdout = fs.openSync(path.join(dir, 'stdout.log'), 'w');
  const stderr = fs.openSync(path.join(dir, 'stderr.log'), 'w');
  await new Promise(resolve => {
    // The container engine's client gets what it needs to reach the engine, and nothing of the scanner's environment.
    const engine = Object.fromEntries(['PATH', 'HOME', 'DOCKER_HOST', 'DOCKER_CONFIG', 'XDG_RUNTIME_DIR'].filter(k => process.env[k]).map(k => [k, process.env[k]]));
    const child = spawn(actual[0], actual[1], { cwd: dir, env: contained ? engine : { ...environment(tool), ...env },
      detached: true, stdio: ['ignore', stdout, stderr] });
    let killed;
    const kill = reason => {
      killed = reason;
      // Killing the client does not stop the container.
      if (contained) container.kill(contained.name);
      try { process.kill(-child.pid, 'SIGKILL'); } catch { /* already exited */ }
    };
    const timer = setTimeout(() => kill('timeout'), Math.max(1, timeoutMs));
    const guard = setInterval(() => { try { budget(); } catch (error) {
      kill(error.message.startsWith('Storage guard:') ? 'storage-limit' : `storage-check-failed: ${error.message}`);
    } }, 1000);
    child.on('error', error => { record.error = error.message; });
    child.on('close', (code, signal) => {
      clearTimeout(timer); clearInterval(guard);
      // A killed scanner removes nothing: what it left in its temporary directory would count against every later scan.
      if (killed) { const tmp = path.join(ROOT, 'tmp', tool); try { fs.rmSync(tmp, { recursive: true, force: true }); mkdir(tmp); } catch { /* reported by the next storage check */ } }
      Object.assign(record, { exitCode: code, signal, failure: killed || record.error || null,
        durationMs: Date.now() - started, endedAt: new Date().toISOString() });
      resolve();
    });
  });
  fs.closeSync(stdout); fs.closeSync(stderr);
  write(path.join(dir, 'command.json'), record);
  return record;
}

module.exports = { ROOT, REPO, LIMIT, mkdir, write, json, digest, hashFile, bytes, budget, environment, execute, setDeadline };

// Preserve acquisition evidence before removing only this run's bench-owned inputs and scratch directories.
async function ephemeralCleanup(run, runDir, root = ROOT) {
  const receipts = {};
  for (const input of run.inputs) {
    if (!/^[a-z0-9-]+$/.test(input.id)) throw Error('Unsafe input ID during cleanup');
    const base = path.join(root, 'inputs', input.id), file = path.join(base, 'receipt.json');
    if (fs.existsSync(file)) receipts[input.id] = json(file);
    else if (fs.existsSync(base)) {
      const hashes = {};
      for (const entry of fs.readdirSync(base, { withFileTypes: true })) {
        if (entry.isFile() && /\.(?:tar|tar\.gz|zip)$/.test(entry.name)) hashes[entry.name] = await hashFile(path.join(base, entry.name));
      }
      receipts[input.id] = { incomplete: true, hashes };
    }
  }
  const evidence = path.join(runDir, 'acquisition-receipts.json');
  write(evidence, { ...(fs.existsSync(evidence) ? json(evidence) : {}), ...receipts });
  for (const input of run.inputs) fs.rmSync(path.join(root, 'inputs', input.id), { recursive: true, force: true });
  fs.rmSync(path.join(root, 'tmp'), { recursive: true, force: true });
}
function pruneRuns(keep, root = path.join(ROOT, 'runs')) {
  if (!Number.isInteger(keep) || keep < 1) throw Error('prune-runs must be a positive integer');
  if (!fs.existsSync(root)) return [];
  const runs = fs.readdirSync(root, { withFileTypes: true }).filter(e => e.isDirectory())
    .map(e => ({ dir: path.join(root, e.name), id: e.name }))
    .filter(r => fs.existsSync(path.join(r.dir, 'run.json')))
    .map(r => ({ ...r, run: json(path.join(r.dir, 'run.json')) }))
    .sort((a, b) => b.run.startedAt.localeCompare(a.run.startedAt) || b.id.localeCompare(a.id));
  const retained = new Set(runs.slice(0, keep).map(r => r.id));
  const removed = runs.filter(r => !retained.has(r.id));
  for (const run of removed) fs.rmSync(run.dir, { recursive: true });
  return removed.map(r => r.id);
}
module.exports.ephemeralCleanup = ephemeralCleanup;
module.exports.pruneRuns = pruneRuns;
