'use strict';
// scripts/vigievuln-collect.sh: the read-only POSIX shell collector for hosts without Node.js.
// It runs against a fake host root (VIGIEVULN_COLLECT_ROOT, a test hook), under sh, dash and
// busybox sh (with busybox's own utilities first in PATH) when they are installed.
const {test} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path'), zlib = require('node:zlib');
const {spawnSync} = require('node:child_process');
const tar = require('tar-stream');

const cwd = path.resolve(__dirname, '..'), cli = path.join(cwd, 'vigievuln.js');
const script = path.join(cwd, 'scripts', 'vigievuln-collect.sh');
const has = cmd => spawnSync(cmd, ['-c', 'true'], {stdio:'ignore'}).status === 0;
const hasBusybox = spawnSync('busybox', ['sh', '-c', 'true'], {stdio:'ignore'}).status === 0;
// On Windows the shell is Git for Windows' sh (MSYS): the collector is for POSIX hosts, so what only a POSIX
// host has is checked elsewhere: file modes (umask 077), a file the user cannot read, and paths the script
// compares with its root (MSYS writes C:\x as /c/x).
const posixHost = process.platform !== 'win32';

function temp(t) {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-shell-collect-'));
  t.after(() => { require('../lib/cache/db').closeCacheDbs(); fs.rmSync(d, {recursive:true, force:true}); });
  return d;
}
function put(root, rel, text) {
  const file = path.join(root, rel);
  fs.mkdirSync(path.dirname(file), {recursive:true});
  fs.writeFileSync(file, text);
}
const DPKG = 'Package: libc6\nStatus: install ok installed\nVersion: 2.36-9+deb12u7\nArchitecture: amd64\nSource: glibc\n\n'
  + 'Package: openssl\nStatus: install ok installed\nVersion: 3.0.15-1~deb12u1\nArchitecture: amd64\n\n';
function hostRoot(d, {projects = true} = {}) {
  const root = path.join(d, 'host');
  put(root, 'usr/lib/os-release', 'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\nID=debian\nVERSION_ID="12"\nVERSION_CODENAME=bookworm\n');
  put(root, 'etc/debian_version', '12.8\n');
  fs.symlinkSync('../usr/lib/os-release', path.join(root, 'etc/os-release'));
  put(root, 'etc/hostname', 'secret-host\n');
  put(root, 'etc/shadow', 'root:*:1:0:99999:7:::\n');
  put(root, 'var/lib/dpkg/status', DPKG);
  put(root, 'var/lib/dpkg/status.d/tzdata', 'Package: tzdata\nVersion: 2024a-0+deb12u1\nArchitecture: all\n');
  put(root, 'var/lib/dpkg/status.d/tzdata.md5sums', 'd41d8cd98f00b204e9800998ecf8427e  usr/share/zoneinfo/UTC\n');
  put(root, 'var/lib/dpkg/info/libc6:amd64.list', '/lib/x86_64-linux-gnu/libc.so.6\n');
  put(root, 'proc/version', 'Linux version 6.1.0-28-amd64 (debian-kernel@lists.debian.org) #1 SMP PREEMPT_DYNAMIC Debian 6.1.119-1\n');
  put(root, 'proc/sys/kernel/osrelease', '6.1.0-28-amd64\n');
  if (projects) {
    put(root, 'srv/app/Gemfile', "source 'https://rubygems.org'\ngem 'rack'\n");
    put(root, 'srv/app/Gemfile.lock', 'GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (2.2.8)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  rack\n');
    put(root, 'srv/app/.ruby-version', '3.2.2\n');
    put(root, 'srv/app/config/secrets.yml', 'production: {secret_key_base: x}\n');
    put(root, 'srv/app/node_modules/left-pad/package.json', '{"name":"left-pad","version":"1.3.0"}');
    put(root, 'srv/app/vendor/bundle/ruby/3.2.0/gems/rack-2.2.8/Gemfile', '');
    put(root, 'srv/app/.git/config', '[core]\n');
    put(root, 'srv/app/web/requirements-prod.txt', 'django==4.2.1\n');
    put(root, 'srv/app/a/b/c/d/e/f/g/h/package.json', '{"name":"too-deep"}');
    put(root, 'srv/.tool-versions', 'ruby 3.2.2\n');
    put(root, '.nvmrc', '20\n');
    put(root, 'opt/node-app/package-lock.json', '{"lockfileVersion":3,"packages":{"":{"name":"n"}}}');
  }
  return root;
}
// The shells available here; busybox runs with a PATH of its own applets only.
function shells(d) {
  const list = [['sh', ['sh'], process.env.PATH]];
  if (has('dash')) list.push(['dash', ['dash'], process.env.PATH]);
  if (hasBusybox) {
    const bin = path.join(d, 'busybox-bin');
    fs.mkdirSync(bin);
    const applets = spawnSync('busybox', ['--list'], {encoding:'utf8'}).stdout.split('\n').filter(Boolean);
    const busybox = spawnSync('sh', ['-c', 'command -v busybox'], {encoding:'utf8'}).stdout.trim();
    for (const name of applets) fs.symlinkSync(busybox, path.join(bin, name));
    list.push(['busybox', [busybox, 'sh'], bin]);
  }
  return list;
}
function collect(shell, args, {root, env = {}, input, pathEnv, dir = cwd} = {}) {
  const [cmd, ...pre] = shell;
  return spawnSync(cmd, [...pre, script, ...args], {
    cwd: dir, input, maxBuffer: 64 * 1024 * 1024,
    env: {PATH: pathEnv || process.env.PATH, HOME: os.tmpdir(), TMPDIR: os.tmpdir(), LC_ALL: 'C', ...(root ? {VIGIEVULN_COLLECT_ROOT: root} : {}), ...env},
  });
}
async function entries(buffer) {
  const out = new Map(), extract = tar.extract();
  extract.on('entry', (header, stream, next) => {
    const chunks = [];
    stream.on('data', c => chunks.push(c));
    stream.on('end', () => { out.set(header.name, {type: header.type, mode: header.mode, body: Buffer.concat(chunks).toString('utf8')}); next(); });
  });
  const done = new Promise((resolve, reject) => { extract.on('finish', resolve); extract.on('error', reject); });
  extract.end(zlib.gunzipSync(buffer));
  await done;
  return out;
}
const text = r => `${r.stderr}\n${r.stdout}`;
function assertHostTree(get) {
  assert.match(get('etc/os-release'), /^PRETTY_NAME="Debian GNU\/Linux 12/);
  assert.equal(get('usr/lib/os-release'), get('etc/os-release'));
  assert.equal(get('etc/debian_version'), '12.8\n');
  assert.equal(get('var/lib/dpkg/status'), DPKG);
  assert.match(get('var/lib/dpkg/status.d/tzdata'), /^Package: tzdata/);
  assert.match(get('proc/version'), /^Linux version 6\.1\.0-28-amd64/);
  assert.equal(get('proc/sys/kernel/osrelease'), '6.1.0-28-amd64\n');
  const manifest = get('vigievuln-collect.txt');
  assert.match(manifest, /^format: vigievuln-collect\/1$/m);
  assert.match(manifest, /^date: \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/m);
  assert.match(manifest, /^machine: \S+$/m);
  assert.match(manifest, /^collected: \/etc\/os-release$/m);
  assert.match(manifest, /^collected: \/var\/lib\/dpkg\/status\.d\/tzdata$/m);
  assert.match(manifest, /^absent: \/lib\/apk\/db\/installed$/m);
  assert.match(manifest, /^absent: \/etc\/redhat-release$/m);
  assert.doesNotMatch(manifest, /hostname|secret-host/);
  return manifest;
}

test('shell collector: tar.gz under every available shell holds what system scan reads, nothing else', async t => {
  const d = temp(t), root = hostRoot(d, {projects:false});
  for (const [name, shell, pathEnv] of shells(d)) {
    const out = path.join(d, `${name}.tar.gz`);
    const r = collect(shell, ['-o', out], {root, pathEnv});
    assert.equal(r.status, 0, `${name}: ${text(r)}`);
    assert.equal(r.stdout.length, 0, `${name}: messages go to stderr`);
    if (posixHost) assert.equal((fs.statSync(out).mode & 0o077), 0, `${name}: umask 077`);
    const files = await entries(fs.readFileSync(out));
    for (const entry of files.keys()) assert.match(entry, /^\.\/?/, `${name}: entries are relative to the tree: ${entry}`);
    const get = rel => { const e = files.get('./' + rel); assert.ok(e, `${name}: missing ./${rel} in ${[...files.keys()].join(' ')}`); assert.equal(e.type, 'file', `${name}: ${rel} is a copy`); return e.body; };
    assertHostTree(get);
    const regular = [...files].filter(([, e]) => e.type === 'file').map(([n]) => n).sort();
    assert.deepEqual(regular, ['./etc/debian_version', './etc/os-release', './proc/sys/kernel/osrelease', './proc/version',
      './usr/lib/os-release', './var/lib/dpkg/status', './var/lib/dpkg/status.d/tzdata', './vigievuln-collect.txt'], name);
    assert.ok(![...files.keys()].some(n => /hostname|shadow|md5sums|info\//.test(n)), name);
    // No staging directory is left beside the output.
    assert.deepEqual(fs.readdirSync(d).filter(n => n.startsWith('.vigievuln-collect')), [], name);
  }
});

test('shell collector: --hostname is the only way to record the host name', async t => {
  const d = temp(t), root = hostRoot(d, {projects:false}), out = path.join(d, 'named.tar.gz');
  const r = collect(['sh'], ['-o', out, '--hostname'], {root});
  assert.equal(r.status, 0, text(r));
  const manifest = (await entries(fs.readFileSync(out))).get('./vigievuln-collect.txt').body;
  assert.match(manifest, /^hostname: \S+$/m);
});

test('shell collector: directory output with --projects copies lock files, manifests and runtime versions only', t => {
  const d = temp(t), root = hostRoot(d);
  for (const [name, shell, pathEnv] of shells(d)) {
    const out = path.join(d, `tree-${name}`);
    // /srv/app/web is nested in /srv/app: its files are copied once.
    const r = collect(shell, ['-d', out, '--projects', '/srv/app,/srv/app/web', '-p', '/opt/node-app/'], {root, pathEnv});
    assert.equal(r.status, 0, `${name}: ${text(r)}`);
    const get = rel => fs.readFileSync(path.join(out, rel), 'utf8');
    const manifest = assertHostTree(get);
    for (const rel of ['srv/app/Gemfile', 'srv/app/Gemfile.lock', 'srv/app/.ruby-version', 'srv/app/web/requirements-prod.txt', 'opt/node-app/package-lock.json', 'srv/.tool-versions', '.nvmrc']) {
      assert.ok(fs.statSync(path.join(out, rel)).isFile(), `${name}: ${rel}`);
      assert.match(manifest, new RegExp(`^collected: /${rel.replace(/\./g, '\\.')}$`, 'm'), `${name}: manifest lists ${rel}`);
    }
    assert.equal(get('srv/app/.ruby-version'), '3.2.2\n');
    assert.equal(manifest.match(/^collected: \/srv\/app\/web\/requirements-prod\.txt$/gm).length, 1, `${name}: nested project copied once`);
    assert.equal(manifest.match(/^collected: \/\.nvmrc$/gm).length, 1, `${name}: parent runtime file copied once`);
    for (const rel of ['srv/app/config', 'srv/app/node_modules', 'srv/app/vendor', 'srv/app/.git', 'srv/app/a/b/c/d/e/f/g/h'])
      assert.equal(fs.existsSync(path.join(out, rel)), false, `${name}: ${rel} is not copied`);
    if (posixHost) assert.equal(fs.statSync(out).mode & 0o077, 0, name);
  }
  // Relative output names, from another working directory.
  for (const args of [['-d', 'relative-tree'], ['-o', 'relative.tar.gz']]) {
    const r = collect(['sh'], [...args, '-p', '/srv/app'], {root, dir: d});
    assert.equal(r.status, 0, text(r));
    assert.ok(fs.existsSync(path.join(d, args[1])), args[1]);
  }
  assert.equal(fs.readFileSync(path.join(d, 'relative-tree/srv/app/Gemfile.lock'), 'utf8').startsWith('GEM'), true);
  assert.equal(fs.existsSync(path.join(cwd, 'srv')), false);
});

test('shell collector: -o - writes the archive to stdout, as over ssh sh -s', async t => {
  const d = temp(t), root = hostRoot(d, {projects:false});
  // ssh host sh -s -- -o - < vigievuln-collect.sh > host.tar.gz
  const r = spawnSync('sh', ['-s', '--', '-o', '-'], {cwd: d, input: fs.readFileSync(script), maxBuffer: 64 * 1024 * 1024,
    env: {PATH: process.env.PATH, TMPDIR: d, LC_ALL: 'C', VIGIEVULN_COLLECT_ROOT: root}});
  assert.equal(r.status, 0, r.stderr.toString());
  assert.match(r.stderr.toString(), /collected/i);
  const files = await entries(r.stdout);
  assert.equal(files.get('./var/lib/dpkg/status').body, DPKG);
  assert.deepEqual(fs.readdirSync(d).filter(n => n.startsWith('.vigievuln-collect') || n.startsWith('vigievuln-collect')), [], 'staging removed');
});

test('shell collector: usage errors, refusals and an empty root', t => {
  const d = temp(t), root = hostRoot(d);
  const existing = path.join(d, 'existing.tar.gz');
  fs.writeFileSync(existing, 'keep');
  const cases = [
    [[], /-o|-d/],
    [['-o', existing], /exists/],
    [['-d', d], /exists/],
    [['-o', path.join(d, 'a.tar.gz'), '-d', path.join(d, 'b')], /one of/i],
    [['--bogus'], /unknown option|usage/i],
    [['-o'], /requires|missing|argument/i],
    [['-o', path.join(d, 'x.tar.gz'), '--projects', 'relative/dir'], /absolute/],
    [['-o', path.join(d, 'x.tar.gz'), '--projects', '/nowhere'], /not a directory|does not exist/],
    ...(posixHost ? [
      [['-d', path.join(root, 'srv/app/out'), '--projects', '/srv/app'], /inside/],
      [['-o', path.join(root, 'srv/app/out.tar.gz'), '--projects', '/srv/app'], /inside/],
      [['-d', path.join(root, 'var/lib/dpkg/copy')], /inside/],
    ] : []),
    [['-o', path.join(d, 'x.tar.gz'), '--max-depth', 'many'], /max-depth/],
  ];
  for (const [args, message] of cases) {
    const r = collect(['sh'], args, {root});
    assert.equal(r.status, 2, `${args.join(' ')}: ${text(r)}`);
    assert.match(r.stderr.toString(), message, args.join(' '));
  }
  assert.equal(fs.readFileSync(existing, 'utf8'), 'keep');
  assert.equal(fs.existsSync(path.join(d, 'x.tar.gz')), false);
  assert.equal(fs.existsSync(path.join(root, 'srv/app/out')), false);
  // stdout must not be a terminal for -o -; spawnSync's stdout is a pipe, so only the help is checked here.
  const help = collect(['sh'], ['--help'], {root});
  assert.equal(help.status, 0);
  assert.match(help.stdout.toString() + help.stderr.toString(), /vigievuln system scan/);
  // A root with neither os-release nor a package database: exit 2 and no output left behind.
  const empty = path.join(d, 'empty');
  fs.mkdirSync(path.join(empty, 'etc'), {recursive:true});
  for (const args of [['-o', path.join(d, 'empty.tar.gz')], ['-d', path.join(d, 'empty-tree')]]) {
    const r = collect(['sh'], args, {root: empty});
    assert.equal(r.status, 2, text(r));
    assert.match(r.stderr.toString(), /nothing|no os-release/i);
    assert.equal(fs.existsSync(args[1]), false, args[1]);
  }
  // An unreadable package database (not root): exit 1, nothing left behind.
  if (posixHost && process.getuid?.() !== 0) {
    fs.chmodSync(path.join(root, 'var/lib/dpkg/status'), 0);
    for (const args of [['-o', path.join(d, 'denied.tar.gz')], ['-d', path.join(d, 'denied-tree')]]) {
      const r = collect(['sh'], args, {root});
      assert.equal(r.status, 1, text(r));
      assert.match(r.stderr.toString(), /cannot read \/var\/lib\/dpkg\/status: run as root/);
      assert.equal(fs.existsSync(args[1]), false, args[1]);
      assert.deepEqual(fs.readdirSync(d).filter(n => n.startsWith('.vigievuln-collect')), []);
    }
  }
});

test('shell collector: RPM database as system scan reads it, journal reported', async t => {
  const d = temp(t), root = path.join(d, 'host');
  put(root, 'etc/os-release', 'ID=almalinux\nVERSION_ID="9.4"\n');
  put(root, 'etc/redhat-release', 'AlmaLinux release 9.4 (Seafoam Ocelot)\n');
  put(root, 'usr/lib/sysimage/rpm/rpmdb.sqlite', 'SQLite format 3\0');
  put(root, 'usr/lib/sysimage/rpm/rpmdb.sqlite-wal', 'pending');
  put(root, 'usr/lib/sysimage/rpm/rpmdb.sqlite-shm', 'shm');
  put(root, 'usr/lib/sysimage/rpm/Index.db', 'index');
  fs.mkdirSync(path.join(root, 'var/lib'), {recursive:true});
  fs.symlinkSync('../../usr/lib/sysimage/rpm', path.join(root, 'var/lib/rpm'));
  const out = path.join(d, 'rpm.tar.gz');
  const r = collect(['sh'], ['-o', out], {root});
  assert.equal(r.status, 0, text(r));
  assert.match(r.stderr.toString(), /rpmdb\.sqlite-wal.*not empty/);
  const files = await entries(fs.readFileSync(out));
  const names = [...files].filter(([, e]) => e.type === 'file').map(([n]) => n).sort();
  assert.deepEqual(names, ['./etc/os-release', './etc/redhat-release', './usr/lib/sysimage/rpm/rpmdb.sqlite', './usr/lib/sysimage/rpm/rpmdb.sqlite-wal', './vigievuln-collect.txt']);
  assert.match(files.get('./vigievuln-collect.txt').body, /^note: .*rpmdb\.sqlite-wal/m);
});

test('shell collector: system scan accepts the archive offline and inventories the packages', async t => {
  const d = temp(t), root = hostRoot(d, {projects:false}), archive = path.join(d, 'host.tar.gz');
  const r = collect(['sh'], ['-o', archive], {root});
  assert.equal(r.status, 0, text(r));
  const cache = path.join(d, 'cache'), out = path.join(d, 'report'), snap = path.join(d, 'inventory.json');
  const store = require('../lib/advisories/store').openAdvisoryStore({cacheDir: cache});
  store.commit({coverages:[{source:'cveproject', ecosystem:'*', complete:true, fetchedAt:Date.now()}]});
  store.close();
  await require('../lib/system-inventory').importSystemAdvisories([{id:'DEBIAN-test', affected:[{package:{ecosystem:'Debian:12', name:'other'}, versions:['1-1']}]}],
    {cacheDir: cache, distribution:{id:'debian', versionId:'12'}, complete:true});
  const scan = spawnSync(process.execPath, [cli, 'system', 'scan', archive, '--offline', '--no-distro-advisories', '--no-gcve', '--cache-dir', cache,
    '--report-output', out, '--export-inventory', snap], {cwd, encoding:'utf8', timeout:60000,
    env: {...process.env, HOME:d, USERPROFILE:d, NO_COLOR:'1', FAD_CHECKER_ENV:'', HTTP_PROXY:'http://127.0.0.1:9', HTTPS_PROXY:'http://127.0.0.1:9'}});
  assert.equal(scan.status, 0, scan.stderr + '\n' + scan.stdout);
  const report = JSON.parse(fs.readFileSync(path.join(out, 'findings.json'), 'utf8'));
  assert.equal(report.artifacts.length, 1);
  assert.equal(report.artifacts[0].metadata.format, 'rootfs-archive');
  assert.equal(report.artifacts[0].componentCount, 3);
  // The statement ends with the date of the collection, read from the collector's manifest.
  const date = /^date: (.+)$/m.exec((await entries(fs.readFileSync(archive))).get('./vigievuln-collect.txt').body)[1];
  assert.equal(report.verification.inventory.collectedAt, new Date(date).toISOString());
  assert.match(scan.stdout, new RegExp(`inventory of ${date.slice(0, 10)}`));
  const target = JSON.parse(fs.readFileSync(snap, 'utf8')).targets[0];
  assert.equal(target.distribution.id, 'debian');
  assert.equal(target.distribution.versionId, '12');
  assert.equal(target.distribution.codename, 'bookworm');
  assert.deepEqual(target.deps.filter(p => p.manager === 'dpkg').map(p => p.name).sort(), ['libc6', 'openssl', 'tzdata']);
});

test('shell collector: the scan of a collected tree is dated by the collection and named by --hostname', {skip: !posixHost}, async t => {
  const d = temp(t), root = hostRoot(d, {projects:false}), named = path.join(d, 'named.tar.gz'), plain = path.join(d, 'plain');
  assert.equal(collect(['sh'], ['-o', named, '--hostname'], {root}).status, 0);
  assert.equal(collect(['sh'], ['-d', plain], {root}).status, 0);
  const manifest = (await entries(fs.readFileSync(named))).get('./vigievuln-collect.txt').body;
  const date = /^date: (.+)$/m.exec(manifest)[1], hostname = /^hostname: (.+)$/m.exec(manifest)[1];
  // Read later than it was collected: the inventory keeps the collection's date.
  fs.writeFileSync(path.join(plain, 'vigievuln-collect.txt'), fs.readFileSync(path.join(plain, 'vigievuln-collect.txt'), 'utf8').replace(/^date: .+$/m, 'date: 2026-11-02T03:17:00Z'));
  const inventory = async input => {
    const out = path.join(d, `inv-${path.basename(input)}.json`);
    const r = spawnSync(process.execPath, [cli, 'system', 'collect', input, '-o', out], {cwd, encoding:'utf8', timeout:60000,
      env: {...process.env, HOME:d, USERPROFILE:d, NO_COLOR:'1', XDG_CONFIG_HOME:'', XDG_CACHE_HOME:''}});
    assert.equal(r.status, 0, r.stderr + r.stdout);
    return JSON.parse(fs.readFileSync(out, 'utf8')).targets[0];
  };
  const a = await inventory(named), b = await inventory(plain);
  assert.equal(a.inventoryAt, new Date(date).toISOString());
  assert.equal(a.metadata.hostname, hostname);
  assert.equal(require('../lib/artifacts/system-report').targetName(a), hostname);
  assert.equal(b.inventoryAt, '2026-11-02T03:17:00.000Z');
  assert.equal(b.metadata.hostname, undefined, 'no host name without --hostname');
  // A date that does not parse, or lies in the future, is left out: the tree is dated when it is read.
  const {shellCollection} = require('../lib/system-inventory/collect');
  assert.equal(shellCollection('date: 2026-13-45T99:00:00Z\n'), null);
  assert.equal(shellCollection('date: 2999-01-01T00:00:00Z\nhostname: -bad\n'), null);
});
