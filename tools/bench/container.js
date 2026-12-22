'use strict';
// Bench inputs are untrusted content, and so is whatever a scanner makes of them: no archive is unpacked and no scanner
// runs on the machine itself. Scanner/extraction processes run in containers; host orchestration and trusted helpers
// still require defensive I/O. Containers have a read-only root, no capability, are not
// root, the checkout and the inputs mounted read-only, and for network either none (extraction, the offline lane) or an
// internal network whose only exit is the bench's own proxy (egress-proxy.js): public HTTPS hosts only, all logged.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { execFileSync, spawnSync } = require('node:child_process');

const DOCKER = process.env.VIGIEVULN_BENCH_DOCKER || 'docker';
const MEMORY = process.env.VIGIEVULN_BENCH_MEMORY || '8g';
const CPUS = /^\d+(\.\d+)?$/.test(process.env.VIGIEVULN_BENCH_CPUS || '') ? process.env.VIGIEVULN_BENCH_CPUS : '4';
const PREFIX = 'vigievuln-bench-', OWN = `${PREFIX}${process.pid}`;
const SESSION = `${OWN}-${crypto.randomBytes(6).toString('hex')}`;
const EXIT = SESSION + '-exit';
const NETWORK = tool => SESSION + '-' + tool;
const PROXY = tool => NETWORK(tool) + '-proxy';
const TOOLS = ['vigievuln', 'trivy', 'grype', 'osv-scanner'];
// Off permits metadata/report commands only: execution and acquisition fail closed.
const enabled = () => process.env.VIGIEVULN_BENCH_CONTAINER !== 'off';
const docker = (args, options = {}) => execFileSync(DOCKER, args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], ...options });
const quiet = args => spawnSync(DOCKER, args, { stdio: 'ignore' }).status === 0;
let image, counter = 0, lockFile = null, lifecycleFailure = null;
const scanners = new Set();

// Host reads use directory descriptors so a rename cannot redirect a checked path component.
// Linux is required by the pinned runners; /proc/self/fd supplies openat semantics without a dependency.
function openRegular(file, flags = fs.constants.O_RDONLY) {
  const parts = path.resolve(file).split('/').filter(Boolean);
  let parent = fs.openSync('/', fs.constants.O_RDONLY | fs.constants.O_DIRECTORY);
  try {
    for (const part of parts.slice(0, -1)) {
      const next = fs.openSync(`/proc/self/fd/${parent}/${part}`,
        fs.constants.O_RDONLY | fs.constants.O_DIRECTORY | fs.constants.O_NOFOLLOW);
      fs.closeSync(parent); parent = next;
    }
    const fd = fs.openSync(`/proc/self/fd/${parent}/${parts.at(-1)}`,
      (flags & ~fs.constants.O_TRUNC) | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK, 0o600);
    const stat = fs.fstatSync(fd);
    if (!stat.isFile() || stat.nlink !== 1) { fs.closeSync(fd); throw Error('Expected single-link regular file'); }
    if (flags & fs.constants.O_TRUNC) fs.ftruncateSync(fd);
    return fd;
  } finally { fs.closeSync(parent); }
}
function mkdirSafe(dir) {
  let parent = fs.openSync('/', fs.constants.O_RDONLY | fs.constants.O_DIRECTORY);
  try {
    for (const part of path.resolve(dir).split('/').filter(Boolean)) {
      const target = `/proc/self/fd/${parent}/${part}`;
      try { fs.mkdirSync(target, { mode: 0o700 }); } catch (error) { if (error.code !== 'EEXIST') throw error; }
      const next = fs.openSync(target, fs.constants.O_RDONLY | fs.constants.O_DIRECTORY | fs.constants.O_NOFOLLOW);
      fs.closeSync(parent); parent = next;
    }
  } finally { fs.closeSync(parent); }
  return dir;
}
function directoryEntries(dir, maximum = 200000) {
  mkdirSafe(dir);
  const handle = fs.opendirSync(dir), entries = [];
  try {
    let entry;
    while ((entry = handle.readSync())) {
      if (entries.length >= maximum) throw Error('Directory entry limit');
      entries.push(entry);
    }
  } finally { handle.closeSync(); }
  return entries;
}
function writeRegular(file, value) {
  mkdirSafe(path.dirname(file));
  const fd = openRegular(file, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_TRUNC);
  try { fs.writeFileSync(fd, value); } finally { fs.closeSync(fd); }
}
function readRegular(file, maximum = 64 * 1024 * 1024, encoding = 'utf8') {
  const fd = openRegular(file);
  try {
    if (fs.fstatSync(fd).size > maximum) throw Error('Output size limit exceeded');
    const chunks = []; let total = 0;
    for (;;) {
      const chunk = Buffer.alloc(Math.min(65536, maximum + 1 - total));
      const size = fs.readSync(fd, chunk, 0, chunk.length, null);
      if (!size) break;
      total += size;
      if (total > maximum) throw Error('Output size limit exceeded');
      chunks.push(chunk.subarray(0, size));
    }
    const data = Buffer.concat(chunks);
    return encoding === null ? data : data.toString(encoding);
  } finally { fs.closeSync(fd); }
}
function checkData(value) {
  const pending = [[value, 0]]; let nodes = 0;
  while (pending.length) {
    const [item, depth] = pending.pop();
    if (++nodes > 30000000 || depth > 64) throw Error('JSON complexity limit exceeded');
    if (typeof item === 'number' && !Number.isFinite(item)) throw Error('Non-finite JSON number');
    if (typeof item === 'string' && item.length > 1000000) throw Error('JSON string size limit exceeded');
    if (item && typeof item === 'object') for (const key of Object.keys(item)) {
      if (['__proto__', 'prototype', 'constructor'].includes(key)) throw Error('Unsafe JSON key');
      pending.push([item[key], depth + 1]);
    }
  }
  return value;
}
function parseJson(text, maximum = 30000000) {
  // Count structure before JSON.parse allocates objects: byte limits alone allow millions of tiny objects.
  let depth = 0, tokens = 0, string = false, escaped = false, length = 0;
  for (const char of text) {
    if (string) {
      if (++length > 1000000) throw Error('JSON string size limit exceeded');
      if (escaped) escaped = false;
      else if (char === '\\') escaped = true;
      else if (char === '"') string = false;
    } else if (char === '"') { string = true; length = 0; }
    else if ('[{,:'.includes(char)) {
      if (++tokens > maximum) throw Error('JSON complexity limit exceeded');
      if ('[{'.includes(char) && ++depth > 64) throw Error('JSON depth limit exceeded');
    } else if (']}'.includes(char)) depth--;
  }
  return checkData(JSON.parse(text));
}
// A scanner's report on a large image reaches tens of megabytes: the ceiling bounds a runaway output, and parseJson
// bounds its structure.
const SCANNER_OUTPUT = 256 * 1024 * 1024;
const readJson = (file, maximum = 64 * 1024 * 1024) => parseJson(new TextDecoder('utf-8', { fatal: true }).decode(readRegular(file, maximum, null)));
// Only ENOENT is optional: a planted link or device must fail the scan, never become missing evidence.
function optionalJson(file, maximum) { try { return readJson(file, maximum); } catch (error) { if (error.code === 'ENOENT') return null; throw error; } }
const outputDir = dir => path.join(dir, 'output');
function recordOutput(runDir, record) {
  if (!/^[a-z0-9-]+$/.test(record.input) || !['recommended', 'offline'].includes(record.mode) ||
      !['vigievuln', 'trivy', 'grype', 'osv-scanner'].includes(record.tool)) throw Error('Invalid saved scan identity');
  const expected = path.join(runDir, record.input, record.mode, record.tool);
  if (record.dir !== expected) throw Error('Saved scan directory does not match identity');
  return outputDir(expected);
}

/** The bench image, built once from the Dockerfile beside this file and named after its content. */
function ensureImage() {
  if (image) return image;
  const file = fs.readFileSync(path.join(__dirname, 'Dockerfile'));
  const tag = 'vigievuln-bench:' + crypto.createHash('sha256').update(file).digest('hex').slice(0, 16);
  if (!quiet(['image', 'inspect', tag])) docker(['build', '--quiet', '--tag', tag, '-'], { input: file, stdio: ['pipe', 'pipe', 'pipe'] });
  return image = tag;
}
/** Bind only explicit inputs; recursive submounts could expose an unrelated host filesystem. */
function hardened(name, mounts, network, proxy = false) {
  const uid = process.getuid(), gid = process.getgid();
  if (!uid) throw Error('Run the bench as an unprivileged user');
  return ['run', '--rm', '--init', '--name', name, '--network', network, '--user', `${uid}:${gid}`, '--read-only',
    '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', '--ipc', 'private', '--cgroupns', 'private',
    '--pids-limit', proxy ? '64' : '2048', '--memory', proxy ? '256m' : MEMORY, '--memory-swap', proxy ? '256m' : MEMORY, '--cpus', proxy ? '0.5' : CPUS,
    '--ulimit', 'nofile=4096:4096', '--ulimit', 'core=0:0', '--ulimit', 'fsize=17179869184:17179869184',
    '--stop-timeout', '5', '--log-driver', 'none',
    ...(proxy ? [] : ['--sysctl', 'net.ipv6.conf.all.disable_ipv6=1']),
    '--tmpfs', '/tmp:rw,noexec,nosuid,nodev,size=256m',
    '--tmpfs', '/run:rw,noexec,nosuid,nodev,size=16m',
    ...mounts.flatMap(([source, destination, mode]) => {
      if (/[,:\x00-\x1f]/.test(source + destination)) throw Error('Unsafe bind path');
      return ['--mount', `type=bind,src=${source},dst=${destination},bind-recursive=disabled${mode === 'ro' ? ',readonly' : ''}`];
    })];
}
const activeNetworks = [], activeProxies = [], proxyAddresses = new Map(), proxyLogs = new Map();
/** One internal network and fixed proxy policy per tool: scanner-supplied Basic auth is not an identity. */
function startNetwork(runDir) {
  const engine = docker(['version', '--format', '{{.Server.Os}}/{{.Server.Version}}']).trim();
  if (!/^linux\/(\d+)\./.test(engine) || Number(engine.split('/')[1].split('.')[0]) < 28) {
    throw Error('Isolation requires Docker Engine 28+ on Linux (isolated bridge gateway mode)');
  }
  if (lockFile) throw Error('A bench network is already active');
  const lock = path.join(path.dirname(path.dirname(runDir)), '.bench-run.lock');
  mkdirSafe(path.dirname(lock));
  // A lock left by a process that no longer exists is cleared only when the engine shows nothing of its session:
  // no container, no network. Otherwise it stays, and a person looks.
  if (fs.existsSync(lock)) {
    let owner = null; try { owner = JSON.parse(readRegular(lock, 4096)); } catch { /* unreadable: kept */ }
    const alive = pid => { try { process.kill(pid, 0); return true; } catch (error) { return error.code === 'EPERM'; } };
    if (owner && Number.isInteger(owner.pid) && /^[\w.-]+$/.test(String(owner.session)) && !alive(owner.pid)) {
      const left = [docker(['container', 'ls', '--all', '--filter', `name=${owner.session}`, '--format', '{{.Names}}']),
        docker(['network', 'ls', '--filter', `name=${owner.session}`, '--format', '{{.Name}}'])].join('').trim();
      if (!left) fs.rmSync(lock);
    }
  }
  const fd = openRegular(lock, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL);
  try { fs.writeFileSync(fd, JSON.stringify({ pid: process.pid, session: SESSION, runDir }) + '\n'); } finally { fs.closeSync(fd); }
  lockFile = lock;
  try {
    removeStale();
    docker(['network', 'create', '--driver', 'bridge', EXIT]); activeNetworks.push(EXIT);
    for (const tool of TOOLS) {
      const network = NETWORK(tool), proxy = PROXY(tool);
      docker(['network', 'create', '--driver', 'bridge', '--internal', '--ipv6=false',
        '--opt', 'com.docker.network.bridge.gateway_mode_ipv4=isolated',
        '--opt', 'com.docker.network.bridge.gateway_mode_ipv6=isolated', network]); activeNetworks.push(network);
      const subnet = docker(['network', 'inspect', '--format', '{{(index .IPAM.Config 0).Subnet}}', network]).trim();
      const log = path.join(runDir, `egress-${tool}.jsonl`);
      // Resume keeps earlier egress evidence; only a genuinely absent log is created.
      try { readRegular(log, 16 * 1024 * 1024); } catch (error) {
        if (error.code !== 'ENOENT') throw error;
        writeRegular(log, '');
      }
      proxyLogs.set(tool, log);
      docker(['create', ...hardened(proxy, [[path.join(__dirname, 'egress-proxy.js'), '/bench/proxy.js', 'ro'],
        [path.join(__dirname, 'egress.json'), '/bench/egress.json', 'ro'], [log, '/bench/egress.jsonl', 'rw']], EXIT, true).slice(1),
        ensureImage(), 'node', '/bench/proxy.js', '/bench/egress.jsonl', '/bench/egress.json', tool, subnet, JSON.stringify(require('./egress-proxy').localNetworks())]);
      activeProxies.push(proxy);
      docker(['network', 'connect', '--alias', 'proxy', network, proxy]);
      docker(['start', proxy]);
      const address = docker(['inspect', '--format', `{{(index .NetworkSettings.Networks \"${network}\").IPAddress}}`, proxy]).trim();
      if (!require('node:net').isIPv4(address)) throw Error('Missing internal proxy address');
      proxyAddresses.set(tool, address);
    }
    return stopNetwork;
  } catch (error) { stopNetwork(); throw error; }
}
function stopNetwork() {
  proxyAddresses.clear(); proxyLogs.clear();
  let stopped = true;
  for (const name of scanners) { if (!quiet(['rm', '--force', name])) stopped = false; else scanners.delete(name); }
  for (const proxy of activeProxies.splice(0)) if (!quiet(['rm', '--force', proxy])) stopped = false;
  for (const network of activeNetworks.splice(0).reverse()) if (!quiet(['network', 'rm', network])) stopped = false;
  if (!stopped || lifecycleFailure) {
    lifecycleFailure ||= 'Cannot confirm container shutdown; inspect the engine before cleanup';
    throw Error(lifecycleFailure);
  }
  if (lockFile) { fs.unlinkSync(lockFile); lockFile = null; }
}
/** What a bench process that no longer exists left behind (it was killed): its containers, then its networks. */
function removeStale() {
  const alive = pid => { try { process.kill(pid, 0); return true; } catch (error) { return error.code === 'EPERM'; } };
  const stale = name => { const m = new RegExp(`^${PREFIX}(\\d+)-`).exec(name); return m && Number(m[1]) !== process.pid && !alive(Number(m[1])); };
  const list = args => { try { return docker(args).split('\n').filter(Boolean); } catch { return []; } };
  for (const name of list(['ps', '--all', '--format', '{{.Names}}']).filter(stale)) quiet(['rm', '--force', name]);
  for (const name of list(['network', 'ls', '--format', '{{.Name}}']).filter(stale)) quiet(['network', 'rm', name]);
}
function egressOffset(tool) {
  const log = proxyLogs.get(tool);
  return log ? Buffer.byteLength(readRegular(log, 16 * 1024 * 1024)) : 0;
}
function egressStatus(tool, offset) {
  const log = proxyLogs.get(tool);
  if (!log) return null;
  const data = readRegular(log, 512 * 1024 * 1024, null).subarray(offset).toString('utf8');
  const entries = data.trim() ? data.trim().split('\n').map(line => JSON.parse(line)) : [];
  const refused = entries.filter(entry => ['refused', 'failed'].includes(entry.verdict)).length;
  const completed = new Set(entries.filter(entry => ['allowed', 'refused', 'failed'].includes(entry.verdict)).map(entry => entry.requestId));
  const pending = entries.filter(entry => entry.verdict === 'requested' && !completed.has(entry.requestId)).length;
  const running = docker(['inspect', '--format', '{{.State.Running}}', PROXY(tool)]).trim() === 'true';
  return { log, requests: entries.length, refused, pending, running, // A request without verdict yet is not a failure: with several scans of a tool at once it is usually another
    // scan's request in flight. It is counted in the record.
    failure: !running ? 'egress-proxy-stopped' : refused ? 'egress-refused' : null };
}
/** Translate known host paths without exposing their parent directory names inside the container. */
function wrap(command, args, { tool, dir, env, network, root, repo, writable = [], readable = [], slot = 0 }) {
  if (lifecycleFailure) throw Error(lifecycleFailure);
  const name = `${SESSION}-${++counter}`;
  const output = mkdirSafe(outputDir(dir));
  const own = (sub, name = tool) => mkdirSafe(path.join(root, sub, name));
  // The cache belongs to the tool; home and temporary directory to this one of its scans running now.
  const mine = slot ? `${tool}.${slot}` : tool;
  const home = own('homes', mine), cache = own('caches'), tmp = own('tmp', mine);
  // Temporary plugins/configuration do not survive into the next invocation. The parent is host-owned.
  fs.rmSync(tmp, { recursive: true, force: true }); mkdirSafe(tmp);
  fs.rmSync(home, { recursive: true, force: true }); mkdirSafe(home);
  const config = mkdirSafe(path.join(root, 'configuration', tool));
  writeRegular(path.join(config, 'config.json'), '{}\n');
  mkdirSafe(path.join(home, '.config')); mkdirSafe(path.join(home, '.cache'));
  const mappings = [[output, '/bench/output'], [home, '/bench/home'], [tmp, '/bench/tmp'],
    [repo, '/bench/repo'], [root, '/bench/data']];
  const translate = value => {
    let result = String(value);
    for (const [source, target] of mappings) result = result.split(source).join(target);
    return result;
  };
  const mounts = [[home, '/bench/home', 'ro'], [config, '/bench/home/.config', 'ro'],
    [tmp, '/bench/tmp', 'rw'], [output, '/bench/output', 'rw']];
  if (tool !== 'bench') {
    for (const part of ['inputs', 'tools']) mounts.push([mkdirSafe(path.join(root, part)), `/bench/data/${part}`, 'ro']);
    mounts.push([cache, `/bench/data/caches/${tool}`, 'rw'], [mkdirSafe(path.join(cache, 'xdg')), '/bench/home/.cache', 'rw']);
    if (tool === 'vigievuln') {
      // Its own directories (lib/cache/directory.js): the configuration ~/.config/vigie-vuln (writable for its
      // locks, its config.json the empty read-only one), the cache ~/.cache/vigie-vuln inside the tool's cache.
      // Nothing in ~/.vigie-vuln, which 1.6 would try to move at every start.
      const state = mkdirSafe(path.join(cache, 'state')), xdgCache = mkdirSafe(path.join(cache, 'xdg', 'vigie-vuln'));
      // The cache database of the runs before 1.6 (in state/): moved once to the cache directory, not downloaded again.
      for (const name of ['cache.sqlite-wal', 'cache.sqlite']) {
        const old = path.join(state, name), now = path.join(xdgCache, name);
        if (fs.existsSync(old) && !fs.existsSync(path.join(xdgCache, 'cache.sqlite'))) fs.renameSync(old, now);
      }
      fs.rmSync(path.join(state, 'cache.sqlite-shm'), { force: true });
      // The configuration directory is mounted read-only: the directory a mount lands on inside it must exist beforehand.
      mkdirSafe(path.join(config, 'vigie-vuln'));
      writeRegular(path.join(state, 'config.json'), '{}\n');
      mounts.push([state, '/bench/home/.config/vigie-vuln', 'rw'], [path.join(config, 'config.json'), '/bench/home/.config/vigie-vuln/config.json', 'ro']);
      // The dependency directory may be a maintainer-owned symlink. Never mount the checkout's .git or dotfiles.
      for (const part of ['vigievuln.js', 'lib', 'data', 'package.json', 'node_modules']) {
        mounts.push([fs.realpathSync(path.join(repo, part)), `/bench/repo/${part}`, 'ro']);
      }
    }
  } else {
    mounts.push([path.join(__dirname, 'extract.py'), '/bench/repo/tools/bench/extract.py', 'ro']);
    for (const file of readable) mounts.push([file, translate(file), 'ro']);
    for (const file of writable) mounts.push([file, translate(file), 'rw']);
  }
  const online = network && tool !== 'bench';
  const proxy = 'http://proxy:3128';
  if (online && !proxyAddresses.has(tool)) throw Error('Proxy network not started');
  const variables = { ...env, ...(online ? { HTTPS_PROXY: proxy, https_proxy: proxy, HTTP_PROXY: proxy, http_proxy: proxy,
    NO_PROXY: '', no_proxy: '', NODE_USE_ENV_PROXY: '1' } : {}) };
  const executable = command === process.execPath ? 'node' : translate(command);
  scanners.add(name);
  return { name, launcher: [DOCKER, [...hardened(name, mounts, online ? NETWORK(tool) : 'none'),
    ...(online ? ['--dns', '127.0.0.1', '--dns-search', '.', '--add-host', `proxy:${proxyAddresses.get(tool)}`] : []), '--workdir', '/bench/output',
    ...Object.entries(variables).flatMap(([k, v]) => ['--env', `${k}=${translate(v)}`]),
    '--entrypoint', executable, ensureImage(), ...args.map(translate)]] };
}
const kill = name => { if (name) quiet(['kill', name]); };
function finish(name) {
  if (!name) return;
  try {
    const remaining = docker(['container', 'ls', '--all', '--filter', `name=^/${name}$`, '--format', '{{.Names}}']).trim();
    if (remaining) docker(['rm', '--force', name]);
    scanners.delete(name);
    return remaining ? 'container-outlived-client' : null;
  } catch (error) {
    lifecycleFailure = 'Cannot confirm container shutdown; stop and inspect the engine before reusing this data root';
    throw Error(lifecycleFailure);
  }
}
/** What the run records about its isolation: the engine, the image and its base. */
function describe() {
  return { engine: docker(['version', '--format', '{{.Server.Version}}']).trim(), image: ensureImage(),
    imageId: docker(['image', 'inspect', '--format', '{{.Id}}', ensureImage()]).trim(), memory: MEMORY, cpus: Number(CPUS), userNamespace: 'Engine default (rootless or daemon userns-remap recommended; never host)',
    securityOptions: docker(['info', '--format', '{{json .SecurityOptions}}']).trim(),
    bridgeGateway: 'isolated (Docker 28+); scanner IPv6 and external DNS disabled',
    persistence: 'Per-tool database caches only; home/configuration read-only; outputs are untrusted',
    egress: TOOLS.map(tool => ({ tool, network: NETWORK(tool), log: `egress-${tool}.jsonl` })) };
}
module.exports = { SCANNER_OUTPUT, parseJson, directoryEntries, finish, egressOffset, egressStatus, mkdirSafe, writeRegular, openRegular, readRegular, readJson, optionalJson, checkData, outputDir, recordOutput, hardened, enabled, ensureImage, startNetwork, stopNetwork, wrap, kill, describe };
