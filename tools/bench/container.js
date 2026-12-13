'use strict';
// Bench inputs are untrusted content, and so is whatever a scanner makes of them: no archive is unpacked and no scanner
// runs on the machine itself. Every process the bench starts runs in a container: read-only root, no capability, not
// root, the checkout and the inputs mounted read-only, and for network either none (extraction, the offline lane) or an
// internal network whose only exit is the bench's own proxy (egress-proxy.js): public HTTPS hosts only, all logged.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { execFileSync, spawnSync } = require('node:child_process');

const DOCKER = process.env.VIGIEVULN_BENCH_DOCKER || 'docker';
const MEMORY = process.env.VIGIEVULN_BENCH_MEMORY || '8g';
// One network pair and one proxy per bench process, named after it: two benches on a machine never share nor remove
// each other's.
const PREFIX = 'vigievuln-bench-', OWN = `${PREFIX}${process.pid}`;
const NETWORK = `${OWN}-internal`, EXIT = `${OWN}-exit`, PROXY = `${OWN}-proxy`;
// Off only for the bench's own unit tests, which handle archives they build themselves. run.js refuses to acquire or
// scan a corpus input without containers.
const enabled = () => process.env.VIGIEVULN_BENCH_CONTAINER !== 'off';
const docker = (args, options = {}) => execFileSync(DOCKER, args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], ...options });
const quiet = args => spawnSync(DOCKER, args, { stdio: 'ignore' }).status === 0;
let image, counter = 0;

/** The bench image, built once from the Dockerfile beside this file and named after its content. */
function ensureImage() {
  if (image) return image;
  const file = fs.readFileSync(path.join(__dirname, 'Dockerfile'));
  const tag = 'vigievuln-bench:' + crypto.createHash('sha256').update(file).digest('hex').slice(0, 16);
  if (!quiet(['image', 'inspect', tag])) docker(['build', '--quiet', '--tag', tag, '-'], { input: file, stdio: ['pipe', 'pipe', 'pipe'] });
  return image = tag;
}
/** The docker arguments that harden any bench container; `mounts` are [hostPath, mode] pairs kept at the same path. */
function hardened(name, mounts, network) {
  const uid = process.getuid(), gid = process.getgid();
  return ['run', '--rm', '--init', '--name', name, '--network', network, '--user', `${uid}:${gid}`, '--read-only',
    '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', '--pids-limit', '2048', '--memory', MEMORY,
    '--tmpfs', '/tmp:rw,noexec,nosuid,size=256m',
    ...mounts.flatMap(([dir, mode]) => ['--volume', `${dir}:${dir}:${mode}`])];
}
/**
 * Start the internal network and its proxy for one run; returns a function that stops them. The proxy's log
 * (egress.jsonl in the run directory) names every host a tool reached or was refused.
 */
function startNetwork(runDir, repo) {
  const allowFile = path.join(__dirname, 'egress.json'), log = path.join(runDir, 'egress.jsonl');
  removeStale(); stopNetwork();
  docker(['network', 'create', '--internal', NETWORK]);
  docker(['network', 'create', EXIT]);
  fs.writeFileSync(log, '');
  docker(['create', ...hardened(PROXY, [[repo, 'ro'], [runDir, 'rw']], EXIT).slice(1), '--network-alias', 'proxy', ensureImage(),
    'node', path.join(__dirname, 'egress-proxy.js'), log, allowFile]);
  docker(['network', 'connect', '--alias', 'proxy', NETWORK, PROXY]);
  docker(['start', PROXY]);
  return stopNetwork;
}
function stopNetwork() {
  quiet(['rm', '--force', PROXY]); quiet(['network', 'rm', NETWORK]); quiet(['network', 'rm', EXIT]);
}
/** What a bench process that no longer exists left behind (it was killed): its containers, then its networks. */
function removeStale() {
  const alive = pid => { try { process.kill(pid, 0); return true; } catch (error) { return error.code === 'EPERM'; } };
  const stale = name => { const m = new RegExp(`^${PREFIX}(\\d+)-`).exec(name); return m && Number(m[1]) !== process.pid && !alive(Number(m[1])); };
  const list = args => { try { return docker(args).split('\n').filter(Boolean); } catch { return []; } };
  for (const name of list(['ps', '--all', '--format', '{{.Names}}']).filter(stale)) quiet(['rm', '--force', name]);
  for (const name of list(['network', 'ls', '--format', '{{.Name}}']).filter(stale)) quiet(['network', 'rm', name]);
}
/**
 * The docker command that runs `command args` for `tool` in a container. `network` is false for a process that must
 * reach nothing. Paths are the same inside and outside, so the arguments need no translation.
 */
function wrap(command, args, { tool, dir, env, network, root, repo }) {
  const name = `${OWN}-${++counter}`;
  const own = sub => { const d = path.join(root, sub, tool); fs.mkdirSync(d, { recursive: true }); return d; };
  const inputs = path.join(root, 'inputs'), downloads = path.join(root, 'downloads'), pinned = path.join(root, 'tools');
  for (const d of [inputs, downloads, pinned]) fs.mkdirSync(d, { recursive: true });
  // Acquisition unpacks downloads into the inputs (and the pinned reference executables); a scanner only reads them.
  // A checkout whose dependencies are a link to another directory (a second working copy of the repository) needs
  // that directory too.
  let modules = null;
  try { const real = fs.realpathSync(path.join(repo, 'node_modules')); if (!real.startsWith(repo + path.sep)) modules = real; } catch { /* no dependencies installed */ }
  const mounts = [[repo, 'ro'], ...(modules ? [[modules, 'ro']] : []), [own('homes'), 'rw'], [own('tmp'), 'rw'],
    ...(tool === 'bench' ? [[downloads, 'ro'], [inputs, 'rw'], [pinned, 'rw']] : [[inputs, 'ro'], [own('caches'), 'rw'], [pinned, 'ro']]),
    [dir, 'rw']];
  const online = network && tool !== 'bench';
  const proxy = `http://${tool}:bench@proxy:3128`;
  const variables = { ...env, ...(online ? { HTTPS_PROXY: proxy, https_proxy: proxy, HTTP_PROXY: proxy, http_proxy: proxy, NO_PROXY: '', NODE_USE_ENV_PROXY: '1' } : {}) };
  // The host's Node is not in the image: VigieVuln runs with the image's.
  const executable = command === process.execPath ? 'node' : command;
  return { name, launcher: [DOCKER, [...hardened(name, mounts, online ? NETWORK : 'none'), '--workdir', dir,
    ...Object.entries(variables).flatMap(([k, v]) => ['--env', `${k}=${v}`]), '--entrypoint', executable, ensureImage(), ...args]] };
}
const kill = name => { quiet(['kill', name]); };
/** What the run records about its isolation: the engine, the image and its base. */
function describe() {
  return { engine: docker(['version', '--format', '{{.Server.Version}}']).trim(), image: ensureImage(),
    imageId: docker(['image', 'inspect', '--format', '{{.Id}}', ensureImage()]).trim(), memory: MEMORY };
}
module.exports = { enabled, ensureImage, startNetwork, stopNetwork, wrap, kill, describe };
