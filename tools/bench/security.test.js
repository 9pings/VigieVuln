'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const isolation = require('./container');
const scratch = fs.mkdtempSync(path.join(process.env.TMPDIR, 'bench-security-'));
process.env.VIGIEVULN_BENCH_DATA = path.join(scratch, 'data');
process.env.VIGIEVULN_BENCH_CONTAINER = 'on';
fs.mkdirSync(process.env.VIGIEVULN_BENCH_DATA);
test.after(() => fs.rmSync(scratch, { recursive: true, force: true }));

const fresh = () => fs.mkdtempSync(path.join(scratch, 'case-'));
test('host reads reject links at every component, hard links, FIFOs and oversized files', () => {
  const dir = fresh(), outside = path.join(dir, 'secret');
  fs.writeFileSync(outside, 'secret');
  fs.symlinkSync(outside, path.join(dir, 'raw.json'));
  assert.throws(() => isolation.readJson(path.join(dir, 'raw.json')));
  fs.symlinkSync(dir, path.join(dir, 'parent'));
  assert.throws(() => isolation.readRegular(path.join(dir, 'parent', 'secret')));
  fs.linkSync(outside, path.join(dir, 'hard'));
  assert.throws(() => isolation.writeRegular(path.join(dir, 'hard'), 'overwritten'));
  assert.equal(fs.readFileSync(outside, 'utf8'), 'secret');
  assert.equal(spawnSync('mkfifo', [path.join(dir, 'pipe')]).status, 0);
  assert.throws(() => isolation.readRegular(path.join(dir, 'pipe')));
  fs.writeFileSync(path.join(dir, 'large'), '12345');
  assert.throws(() => isolation.readRegular(path.join(dir, 'large'), 4), /size limit/);
  assert.equal(isolation.optionalJson(path.join(dir, 'absent')), null);
  assert.throws(() => isolation.optionalJson(path.join(dir, 'raw.json')));
});

test('bounded hostile JSON and saved output identities fail closed', () => {
  let value = {}; for (let i = 0; i < 65; i++) value = { value };
  assert.throws(() => isolation.checkData(value), /complexity/);
  assert.throws(() => isolation.checkData(JSON.parse('{"__proto__":{}}')), /Unsafe/);
  assert.throws(() => isolation.checkData('a'.repeat(1000001)), /string/);
  assert.throws(() => isolation.parseJson('['.repeat(65) + '0' + ']'.repeat(65)), /depth/);
  assert.throws(() => isolation.parseJson('[' + '0,'.repeat(1001) + '0]', 1000), /complexity/);
  assert.throws(() => isolation.parseJson('1e999'), /Non-finite/);
  const invalid = path.join(fresh(), 'invalid.json'); fs.writeFileSync(invalid, Buffer.from([34, 255, 34]));
  assert.throws(() => isolation.readJson(invalid), /encoded data/);
  const record = { input: 'fixture', mode: 'offline', tool: 'trivy', dir: '/runs/one/fixture/offline/trivy' };
  assert.equal(isolation.recordOutput('/runs/one', record), record.dir + '/output');
  assert.throws(() => isolation.recordOutput('/runs/one', { ...record, dir: '/etc' }));
  assert.throws(() => isolation.recordOutput('/runs/one', { ...record, input: '../other' }));
});

test('off refuses execute and setup before any downloaded executable can run', async () => {
  const previous = process.env.VIGIEVULN_BENCH_CONTAINER;
  process.env.VIGIEVULN_BENCH_CONTAINER = 'off';
  try {
    await assert.rejects(require('./core').execute('/bin/true', [], { dir: fresh() }), /outside containers/);
    await assert.rejects(require('./runners').setup('trivy', { runDir: fresh() }), /outside containers/);
    for (const kind of ['source', 'image', 'file']) {
      await assert.rejects(require('./acquire')[kind]({ id: 'fixture', kind }), /outside containers/);
    }
    await assert.rejects(require('./acquire').extract('/unused', '/unused', { maxBytes: 1 }), /outside containers/);
  } finally {
    if (previous === undefined) delete process.env.VIGIEVULN_BENCH_CONTAINER;
    else process.env.VIGIEVULN_BENCH_CONTAINER = previous;
  }
});

test('hostile report text remains text; findings counts are preserved', () => {
  const { normalize } = require('./normalize'), { render } = require('./report');
  const input = { id: 'fixture', kind: 'source' };
  const payload = '</script><img src=x onerror=alert(1)>[click](file:///etc/passwd)';
  const own = normalize('vigievuln', { schema: 'fad-findings/1', cve: [
    { id: 'CVE-2025-1234', dep: { ecosystem: '__proto__', coord: payload, version: '1' } }
  ] }, { components: [] }, input);
  const ref = normalize('trivy', { SchemaVersion: 2, ArtifactName: 'fixture', Results: [] }, null, input);
  const dir = fresh();
  const result = render({ id: 'fixture', inputs: [input], modes: ['recommended'] }, [own, ref].map(normalized =>
    ({ input: 'fixture', mode: 'recommended', tool: normalized.tool, status: 'completed', normalized })), [], { verdicts: {} }, dir);
  assert.equal(result.totals.recommended.onlyVigieVuln, 1);
  assert.equal(result.totals.recommended.common, 0);
  for (const file of ['report.md', 'report.html']) {
    const text = fs.readFileSync(path.join(dir, file), 'utf8');
    assert.ok(!text.includes(payload));
    assert.ok(!text.includes('<img src=x'));
  }
  assert.equal({}.common, undefined);
});

const proxy = require('./egress-proxy');
const net = require('node:net');
const { once } = require('node:events');
test('all private and noncanonical address forms fail closed, including mixed DNS', async () => {
  for (const address of ['127.0.0.1', '0.0.0.0', '10.1.1.1', '169.254.169.254', '172.18.0.2', '192.168.1.2',
    '100.64.1.2', '198.18.1.2', '192.0.2.1', '224.0.0.1', '255.255.255.255', '::', '::1', '0:0:0:0:0:0:0:1',
    '::ffff:127.0.0.1', '::ffff:7f00:1', '0:0:0:0:0:ffff:c0a8:101', 'fe80::1', 'fc00::1', 'ff02::1',
    '64:ff9b::7f00:1', '2002:7f00:1::', '2001::1', '2001:db8::1', 'invalid']) assert.equal(proxy.isPrivate(address), true, address);
  for (const address of ['1.1.1.1', '8.8.8.8', '2606:4700:4700::1111']) assert.equal(proxy.isPrivate(address), false, address);
  for (const host of ['127.1', '2130706433', '0177.0.0.1', '0x7f000001', 'public.example.', 'proxy', '[::1]', 'a..example', '-a.example']) {
    assert.throws(() => proxy.hostname(host), host);
  }
  await assert.rejects(proxy.publicAddress('public.example', async () => [{ address: '1.1.1.1' }, { address: '127.0.0.1' }]), /private/);
  assert.equal(proxy.inNetwork('2606:4700:4700::1111', '2606:4700:4700::/64'), true);
  assert.equal(proxy.inNetwork('2606:4700:4701::1111', '2606:4700:4700::/64'), false);
  await assert.rejects(proxy.publicAddress('machine.example', async () => [{ address: '1.1.1.1' }], ['1.1.1.0/24']), /private/);
  assert.equal(proxy.allowed('unknown', 'public.example', { vigievuln: null }), false);
  assert.equal(proxy.allowed('trivy', 'evil.example', { trivy: ['good.example'] }), false);
  assert.equal(proxy.allowed('trivy', 'notgood.example', { trivy: ['.good.example'] }), false);
});
test('AAAA-first DNS prefers checked IPv4 without weakening whole-answer validation', async () => {
  const ipv6 = { address: '2606:4700:4700::1111' }, ipv4 = { address: '1.1.1.1' };
  for (const answers of [[ipv6, ipv4], [ipv4, ipv6], [ipv4]]) {
    assert.equal(await proxy.publicAddress('good.example', async () => answers, []), ipv4.address);
  }
  assert.equal(await proxy.publicAddress('good.example', async () => [ipv6], []), ipv6.address);
  for (const answers of [[ipv6, ipv4, { address: '::1' }], [ipv4, { address: '127.0.0.1' }]]) {
    await assert.rejects(proxy.publicAddress('good.example', async () => answers, []), /private-address/);
  }
  await assert.rejects(proxy.publicAddress('good.example', async () => [ipv6, ipv4],
    ['2606:4700:4700::/64']), /private-address/);
});
function greeting(host) {
  const name = Buffer.from(host), sni = Buffer.alloc(9 + name.length);
  sni.writeUInt16BE(name.length + 5, 2); sni.writeUInt16BE(name.length + 3, 4);
  sni.writeUInt16BE(name.length, 7); name.copy(sni, 9);
  const body = Buffer.concat([Buffer.from([3, 3]), Buffer.alloc(32), Buffer.from([0, 0, 2, 0x13, 1, 1, 0]),
    Buffer.from([sni.length >> 8, sni.length & 255]), sni]);
  const header = Buffer.alloc(9); header[0] = 22; header[1] = 3; header[2] = 1;
  header.writeUInt16BE(body.length + 4, 3); header[5] = 1; header.writeUIntBE(body.length, 6, 3);
  return Buffer.concat([header, body]);
}
async function listen(server) { server.listen(0, '127.0.0.1'); await once(server, 'listening'); return server.address().port; }
async function exchange(port, request, afterConnect) {
  const socket = net.connect(port, '127.0.0.1'); let text = '', sent = false;
  socket.on('error', () => {});
  socket.on('data', chunk => {
    text += chunk.toString();
    if (afterConnect && !sent && text.includes('200 Connection Established')) { sent = true; socket.write(afterConnect); }
  });
  const timer = setTimeout(() => socket.destroy(), 500);
  socket.write(request); await new Promise(resolve => socket.once('close', resolve)); clearTimeout(timer); return text;
}
test('proxy local sockets reject smuggling, plain HTTP, spoofed tools and non-TLS; pin public DNS', async t => {
  const logs = [], destinations = [], received = [];
  const upstream = net.createServer(socket => { socket.on('data', data => { received.push(data); socket.end('tunnel-ok'); }); });
  const upstreamPort = await listen(upstream);
  const server = proxy.createProxy({ tool: 'trivy', allow: { trivy: ['good.example'], vigievuln: null }, log: entry => logs.push(entry),
    lookup: async () => [{ address: '2606:4700:4700::1111' }, { address: '1.1.1.1' }],
    connect: options => { destinations.push(options); return net.connect(upstreamPort, '127.0.0.1'); }, headerMs: 100 });
  const port = await listen(server);
  t.after(() => { server.destroyConnections(); server.close(); upstream.close(); });
  for (const request of ['GET http://good.example/ HTTP/1.1\r\nHost: good.example\r\n\r\n',
    'CONNECT good.example:80 HTTP/1.1\r\n\r\n', 'CONNECT proxy:443 HTTP/1.1\r\n\r\n',
    'CONNECT evil.example:443 HTTP/1.1\r\nProxy-Authorization: Basic ' + Buffer.from('vigievuln:bench').toString('base64') + '\r\n\r\n',
    'CONNECT good.example:443 HTTP/1.1\r\nContent-Length: 1\r\n\r\nx',
    'CONNECT good.example:443 HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n',
    'CONNECT good.example:443 HTTP/1.1\r\n\r\nGET / HTTP/1.1\r\n\r\n']) {
    assert.doesNotMatch(await exchange(port, request), /200 Connection/);
  }
  await exchange(port, 'CONNECT good.example:443 HTTP/1.1\r\n\r\n', Buffer.from('GET / HTTP/1.1\r\n\r\n'));
  await exchange(port, 'CONNECT good.example:443 HTTP/1.1\r\n\r\n', greeting('evil.example'));
  assert.equal(destinations.length, 0);
  const response = await exchange(port, 'CONNECT good.example:443 HTTP/1.1\r\n\r\n', greeting('good.example'));
  assert.match(response, /tunnel-ok/);
  assert.deepEqual(destinations, [{ host: '1.1.1.1', port: 443 }]);
  assert.equal(received[0].equals(greeting('good.example')), true);
  assert.ok(logs.some(entry => entry.verdict === 'allowed'));
  assert.ok(logs.filter(entry => entry.verdict === 'refused').length >= 9);
  assert.ok(logs.every(entry => entry.tool === 'trivy'));
});
test('proxy caps slow/oversized headers, connection count and idle tunnels', async t => {
  const logs = [];
  const server = proxy.createProxy({ tool: 'vigievuln', allow: { vigievuln: null }, log: entry => logs.push(entry),
    lookup: async () => [{ address: '1.1.1.1' }], headerMs: 40, maxConnections: 1 });
  const port = await listen(server); t.after(() => { server.destroyConnections(); server.close(); });
  const slow = net.connect(port, '127.0.0.1'); await once(slow, 'connect'); slow.write('CONNECT ');
  await exchange(port, 'CONNECT good.example:443 HTTP/1.1\r\n\r\n');
  if (!slow.destroyed) await once(slow, 'close');
  await exchange(port, 'GET / HTTP/1.1\r\nX-Test: ' + 'a'.repeat(10000) + '\r\n\r\n');
  await exchange(port, 'CONNECT good.example:443 HTTP/1.1\r\n\r\n');
  assert.ok(logs.some(entry => entry.reason === 'connection-limit'));
  assert.ok(logs.some(entry => entry.reason === 'header-timeout'));
  assert.ok(logs.some(entry => entry.reason === 'http-parser'));
});

test('archive fixtures reject traversal, links, special members, collisions, sparse files and bombs', () => {
  const cases = [
    [{ name: '../escape' }], [{ name: '/absolute' }], [{ name: 'a/../escape' }], [{ name: 'a\\b' }], [{ name: 'a\nspoof' }],
    [{ name: 'device', type: '3' }], [{ name: 'fifo', type: '6' }], [{ name: 'sparse', type: 'S' }],
    [{ name: 'File' }, { name: 'file' }], [{ name: 'Dir/a' }, { name: 'dir/b' }],
    [{ name: 'same' }, { name: 'same' }], [{ name: 'huge', size: 101 }],
    [{ name: 'a', size: 60 }, { name: 'b', size: 60 }], [{ name: 'a/'.repeat(65) + 'b' }]
  ];
  const make = (dir, members) => {
    const archive = path.join(dir, 'fixture.tar');
    const result = spawnSync('python3', ['-c', `import io,json,sys,tarfile
with tarfile.open(sys.argv[1],'w') as archive:
 for item in json.loads(sys.argv[2]):
  member=tarfile.TarInfo(item['name']); member.type=item.get('type','0').encode(); member.linkname=item.get('link','')
  member.size=item.get('size',1) if member.isfile() else 0; member.mode=0o6777
  archive.addfile(member,io.BytesIO(b'x'*member.size))`, archive, JSON.stringify(members)], { encoding: 'utf8' });
    assert.equal(result.status, 0, result.stderr); return archive;
  };
  for (const members of cases) {
    const dir = fresh(), archive = make(dir, members);
    const result = spawnSync('python3', [path.join(__dirname, 'extract.py'), archive, path.join(dir, 'tree'), '100', '0'], { encoding: 'utf8' });
    assert.notEqual(result.status, 0, JSON.stringify(members));
  }
  const dir = fresh(), archive = make(dir, [{ name: 'dir/file', size: 20 }]);
  const result = spawnSync('python3', [path.join(__dirname, 'extract.py'), archive, path.join(dir, 'tree'), '100', '0'], { encoding: 'utf8' });
  assert.equal(result.status, 0, result.stderr);
  assert.equal(fs.statSync(path.join(dir, 'tree/dir/file')).mode & 0o7777, 0o644);
  assert.equal(fs.statSync(path.join(dir, 'tree/dir/file')).size, 20);
  // Links are never written, whatever they point to: the rest of the tree is extracted and the count is said.
  for (const link of [{ name: 'link', type: '2', link: '/etc/passwd' }, { name: 'hard', type: '1', link: 'dir/file' }]) {
    const base = fresh(), tar = make(base, [{ name: 'dir/file', size: 20 }, link]);
    const run = spawnSync('python3', [path.join(__dirname, 'extract.py'), tar, path.join(base, 'tree'), '100', '0'], { encoding: 'utf8' });
    assert.equal(run.status, 0, run.stderr);
    assert.deepEqual(fs.readdirSync(path.join(base, 'tree')), ['dir']);
    assert.match(run.stderr, /skipped 1 link member/);
  }
});

test('hash walk and cache metadata reject planted directory links', async () => {
  const dir = fresh(); fs.symlinkSync(scratch, path.join(dir, 'tree'));
  await assert.rejects(require('./acquire').hashes(path.join(dir, 'tree')));
  fs.symlinkSync('/etc/passwd', path.join(dir, 'data'));
  await assert.rejects(require('./acquire').hashes(dir));
});

function memberFixture(dir, format, members = [{ name: 'nested/disk.raw', size: 20 }], count = 0) {
  const archive = path.join(dir, 'fixture.' + format);
  const result = spawnSync('python3', ['-c', `import gzip,json,lzma,stat,sys,zipfile
filename,kind,items,count=sys.argv[1:]; items=json.loads(items)
if kind == 'zip':
 with zipfile.ZipFile(filename,'w',compression=zipfile.ZIP_DEFLATED) as archive:
  for item in items:
   member=zipfile.ZipInfo(item['name'].replace(chr(0),chr(1))); member.create_system=3
   member.external_attr=(item.get('type',stat.S_IFREG)|0o6777)<<16
   archive.writestr(member,b'x'*item.get('size',1))
  for i in range(int(count)): archive.writestr('extra/'+str(i),b'')
 for item in items:
  if chr(0) in item['name']:
   with open(filename,'rb') as source: data=source.read()
   with open(filename,'wb') as output: output.write(data.replace(item['name'].replace(chr(0),chr(1)).encode(),item['name'].encode()))
else:
 with (gzip.open if kind=='gz' else lzma.open)(filename,'wb') as archive:
  archive.write(b'x'*items[0].get('size',20))`, archive, format, JSON.stringify(members), String(count)], { encoding: 'utf8' });
  assert.equal(result.status, 0, result.stderr);
  return archive;
}

function selectedMember(archive, dir, name = 'nested/disk.raw', maximum = 100) {
  return spawnSync('python3', [path.join(__dirname, 'extract.py'), archive, dir, String(maximum), '0', '--member', name], { encoding: 'utf8' });
}

test('ZIP, XZ and GZ member extraction preserves bytes with normalized modes', () => {
  for (const format of ['zip', 'xz', 'gz']) {
    const dir = fresh(), archive = memberFixture(dir, format), tree = path.join(dir, 'tree');
    const result = selectedMember(archive, tree);
    assert.equal(result.status, 0, result.stderr);
    assert.equal(result.stdout.trim(), '20');
    assert.equal(fs.readFileSync(path.join(tree, 'nested/disk.raw'), 'utf8'), 'x'.repeat(20));
    assert.equal(fs.statSync(path.join(tree, 'nested/disk.raw')).mode & 0o7777, 0o644);
    assert.equal(fs.statSync(path.join(tree, 'nested')).mode & 0o7777, 0o755);
  }
});

test('ZIP selection validates unselected paths, types, duplicates, collisions and limits', () => {
  const cases = [
    [{ name: '../escape' }], [{ name: '/absolute' }], [{ name: 'a\\b' }], [{ name: 'a:b' }],
    [{ name: 'control\nname' }], [{ name: 'format\u202ename' }], [{ name: 'nul\u0000name' }],
    [{ name: 'x'.repeat(256) }], [{ name: 'a/'.repeat(65) + 'b' }],
    [{ name: 'link', type: 0o120000 }], [{ name: 'device', type: 0o020000 }], [{ name: 'fifo', type: 0o010000 }],
    [{ name: 'File' }, { name: 'file' }], [{ name: 'Dir/a' }, { name: 'dir/b' }],
    [{ name: '\u00e9' }, { name: 'e\u0301' }], [{ name: 'same' }, { name: 'same' }],
    [{ name: 'nested/disk.raw' }], [{ name: 'huge', size: 101 }],
    [{ name: 'a', size: 60 }, { name: 'b', size: 60 }], [{ name: 'dir/', type: 0o040000, size: 1 }],
    [{ name: 'conflict' }, { name: 'conflict/child' }]
  ];
  for (const members of cases) {
    const dir = fresh(), archive = memberFixture(dir, 'zip', [{ name: 'nested/disk.raw' }, ...members]);
    const result = selectedMember(archive, path.join(dir, 'tree'));
    assert.notEqual(result.status, 0, JSON.stringify(members));
    assert.equal(fs.existsSync(path.join(dir, 'tree/nested/disk.raw')), false, 'validate before retaining selected content');
  }
  const dir = fresh(), archive = memberFixture(dir, 'zip', [{ name: 'nested/disk.raw' }], 100000);
  assert.match(selectedMember(archive, path.join(dir, 'tree')).stderr, /member count limit/);
});

test('single-member streams reject unsafe names, expansion overflow and existing destinations', () => {
  for (const format of ['gz', 'xz']) {
    const dir = fresh(), archive = memberFixture(dir, format, [{ name: 'unused', size: 101 }]);
    assert.match(selectedMember(archive, path.join(dir, 'overflow')).stderr, /expanded archive size limit/);
    for (const name of ['../escape', 'a\\b', 'a:b', 'a\nspoof', 'x'.repeat(256)]) {
      assert.match(selectedMember(archive, path.join(fresh(), 'tree'), name).stderr, /unsafe archive member name/);
    }
    const tree = path.join(dir, 'existing'); fs.mkdirSync(tree); fs.writeFileSync(path.join(tree, 'keep'), 'unchanged');
    assert.match(selectedMember(archive, tree).stderr, /empty regular directory/);
    assert.equal(fs.readFileSync(path.join(tree, 'keep'), 'utf8'), 'unchanged');
  }
});

test('a manifest followed by a symlink is acquired without the link, and the receipt says so', async t => {
  const dir = fresh(), archive = path.join(dir, 'two-members.tar');
  const built = spawnSync('python3', ['-c', `import io,sys,tarfile
with tarfile.open(sys.argv[1], 'w') as archive:
 member=tarfile.TarInfo('upstream/package.json'); body=b'{}'; member.size=len(body)
 archive.addfile(member,io.BytesIO(body))
 member=tarfile.TarInfo('upstream/link'); member.type=tarfile.SYMTYPE; member.linkname='package.json'
 archive.addfile(member)`, archive], { encoding: 'utf8' });
  assert.equal(built.status, 0, built.stderr);
  const body = fs.readFileSync(archive), core = require('./core');
  t.mock.method(proxy, 'publicFetch', async () => new Response(body));
  t.mock.method(isolation, 'wrap', (command, args) => ({ name: null, launcher: [command, args] }));
  const input = { id: 'manifest-and-link', kind: 'source', repository: 'fixture/source', commit: 'a'.repeat(40),
    archiveSha256: core.digest(body), downloadCeilingBytes: 20000, expandedCeilingBytes: 100 };
  const receipt = await require('./acquire').source(input);
  const base = path.join(core.ROOT, 'inputs', input.id);
  assert.equal(fs.readFileSync(path.join(base, 'tree/package.json'), 'utf8'), '{}');
  assert.equal(fs.existsSync(path.join(base, 'tree/link')), false);
  assert.equal(receipt.skippedLinks, 1);
  assert.equal(core.json(path.join(base, 'receipt.json')).skippedLinks, 1);
});

test('both generated reports describe contained offline execution accurately', () => {
  const dir = fresh();
  require('./report').render({ id: 'offline-fixture', inputs: [], modes: ['offline'] }, [], [], { verdicts: {} }, dir);
  for (const file of ['report.md', 'report.html']) {
    const text = fs.readFileSync(path.join(dir, file), 'utf8');
    assert.match(text, /--network none/);
    assert.doesNotMatch(text, /Linux user\/network namespace|when unavailable it is marked blocked/);
  }
});

test('stub engine exercises hardening, minimal mounts, per-tool proxy policies and hostile output separation', () => {
  const dir = fresh(), stub = path.join(dir, 'engine'), calls = path.join(dir, 'calls.jsonl');
  const root = path.join(dir, 'data'), repo = path.join(dir, 'repo'), scan = path.join(root, 'runs/one/fixture/recommended/vigievuln');
  fs.mkdirSync(repo);
  for (const part of ['lib', 'data']) fs.mkdirSync(path.join(repo, part));
  const modules = path.join(dir, 'linked-modules'); fs.mkdirSync(modules);
  fs.symlinkSync(modules, path.join(repo, 'node_modules'));
  for (const part of ['vigievuln.js', 'package.json']) fs.writeFileSync(path.join(repo, part), '{}');
  fs.writeFileSync(stub, `#!/usr/bin/python3
import json,sys
with open(${JSON.stringify(calls)},'a') as log: log.write(json.dumps(sys.argv[1:])+'\\n')
if sys.argv[1]=='version': print('linux/28.0.0')
if sys.argv[1:3]==['network','inspect']: print('172.30.0.0/16')
if sys.argv[1]=='inspect': print('172.30.0.2')
`);
  fs.chmodSync(stub, 0o700);
  const script = `const c=require(${JSON.stringify(path.join(__dirname, 'container.js'))});
const root=${JSON.stringify(root)}, repo=${JSON.stringify(repo)}, dir=${JSON.stringify(scan)};
const env={HOME:root+'/homes/vigievuln',TMPDIR:root+'/tmp/vigievuln'};
c.startNetwork(root+'/runs/one');
const run=c.wrap(process.execPath,[repo+'/vigievuln.js','scan',root+'/inputs/fixture','--report-json',dir+'/output/raw.json'],{tool:'vigievuln',dir,root,repo,env,network:true});
const extraction=c.wrap('python3',[repo+'/tools/bench/extract.py',root+'/downloads/a',root+'/inputs/a'],{tool:'bench',dir:root+'/extract',root,repo,env:{},network:false,readable:[root+'/downloads/a'],writable:[root+'/inputs/a']});
const off=c.wrap('/pinned/trivy',[],{tool:'trivy',dir:root+'/offline',root,repo,env:{},network:false});
c.stopNetwork(); console.log(JSON.stringify({run,extraction,off}));`;
  const result = spawnSync(process.execPath, ['-e', script], { encoding: 'utf8', env: { ...process.env, VIGIEVULN_BENCH_DOCKER: stub } });
  assert.equal(result.status, 0, result.stderr);
  const { run, extraction, off } = JSON.parse(result.stdout);
  const args = run.launcher[1], value = flag => args[args.indexOf(flag) + 1];
  for (const [flag, expected] of [['--ipc', 'private'], ['--cgroupns', 'private'], ['--cpus', '4'], ['--cap-drop', 'ALL'],
    ['--security-opt', 'no-new-privileges'], ['--pids-limit', '2048'], ['--memory', '8g'], ['--memory-swap', '8g'],
    ['--log-driver', 'none'], ['--dns', '127.0.0.1'], ['--dns-search', '.'], ['--add-host', 'proxy:172.30.0.2'], ['--sysctl', 'net.ipv6.conf.all.disable_ipv6=1'], ['--workdir', '/bench/output']]) assert.equal(value(flag), expected, flag);
  assert.ok(args.includes('--read-only')); assert.ok(args.includes('--init'));
  assert.ok(!args.includes('--privileged')); assert.ok(!args.includes('--userns')); assert.ok(!args.includes('--publish'));
  for (const limit of ['nofile=4096:4096', 'core=0:0', 'fsize=17179869184:17179869184']) assert.ok(args.includes(limit));
  assert.ok(args.includes('/tmp:rw,noexec,nosuid,nodev,size=256m'));
  assert.ok(args.includes('/run:rw,noexec,nosuid,nodev,size=16m'));
  assert.equal(value('--user'), `${process.getuid()}:${process.getgid()}`);
  const mounts = args.filter((arg, index) => args[index - 1] === '--mount');
  assert.ok(mounts.every(mount => mount.includes('bind-recursive=disabled')));
  assert.ok(mounts.includes(`type=bind,src=${modules},dst=/bench/repo/node_modules,bind-recursive=disabled,readonly`));
  assert.ok(mounts.some(mount => mount.includes('dst=/bench/home,') && mount.endsWith(',readonly')));
  assert.ok(mounts.some(mount => mount.includes('dst=/bench/home/.config/vigie-vuln/config.json,') && mount.endsWith(',readonly')));
  assert.ok(mounts.some(mount => mount.includes('dst=/bench/home/.config/vigie-vuln,') && !mount.endsWith(',readonly')));
  assert.ok(mounts.some(mount => mount.includes('dst=/bench/home/.cache,') && !mount.endsWith(',readonly')));
  // Nothing at ~/.vigie-vuln, which 1.6 moves at its start.
  assert.ok(!mounts.some(mount => mount.includes('/.vigie-vuln')));
  assert.ok(!mounts.some(mount => mount.includes('dst=/bench/repo,')));
  assert.ok(!mounts.some(mount => mount.includes('dst=/bench/data/runs')));
  assert.ok(mounts.some(mount => mount.includes('src=' + scan + '/output,')));
  assert.ok(!mounts.some(mount => mount.includes('src=' + scan + ',')));
  assert.ok(args.includes('/bench/output/raw.json')); assert.ok(args.includes('/bench/data/inputs/fixture'));
  assert.ok(!args.some(arg => !arg.startsWith('type=bind') && arg.includes(dir)));
  assert.equal(off.launcher[1][off.launcher[1].indexOf('--network') + 1], 'none');
  assert.equal(extraction.launcher[1][extraction.launcher[1].indexOf('--network') + 1], 'none');
  const extractionMounts = extraction.launcher[1].filter(arg => arg.startsWith('type=bind'));
  assert.ok(!extractionMounts.some(mount => mount.includes('src=' + root + '/tools,')));
  assert.ok(!extractionMounts.some(mount => mount.includes('src=' + root + '/inputs,')));
  const operations = fs.readFileSync(calls, 'utf8').trim().split('\n').map(JSON.parse);
  const internal = operations.filter(args => args[0] === 'network' && args[1] === 'create' && args.includes('--internal'));
  assert.equal(internal.length, 4);
  for (const args of internal) {
    assert.ok(args.includes('com.docker.network.bridge.gateway_mode_ipv4=isolated'));
    assert.ok(args.includes('com.docker.network.bridge.gateway_mode_ipv6=isolated'));
    assert.ok(args.includes('--ipv6=false'));
    assert.equal(args[args.indexOf('--driver') + 1], 'bridge');
  }
  const proxies = operations.filter(args => args[0] === 'create');
  assert.equal(proxies.length, 4);
  assert.equal(new Set(proxies.map(args => args[args.indexOf('--name') + 1])).size, 4);
  for (const args of proxies) {
    assert.equal(args[args.indexOf('--memory') + 1], '256m');
    assert.equal(args[args.indexOf('--cpus') + 1], '0.5');
    assert.ok(!args.includes('--publish'));
    assert.equal(args.filter(arg => arg.startsWith('type=bind') && !arg.endsWith(',readonly')).length, 1);
    assert.ok(args.some(arg => arg.includes('dst=/bench/egress.jsonl,')));
    assert.equal(args.at(-2), '172.30.0.0/16');
    assert.ok(Array.isArray(JSON.parse(args.at(-1))));
  }
});

test('stub scanner cannot overwrite host records through its output directory', async () => {
  const dir = fresh(), stub = path.join(dir, 'engine'), recordDir = path.join(dir, 'records'), secret = path.join(dir, 'secret');
  fs.writeFileSync(secret, 'unchanged');
  fs.mkdirSync(path.join(dir, 'data'));
  fs.writeFileSync(stub, `#!/usr/bin/python3
import os,sys
if sys.argv[1]=='run':
 for value in sys.argv:
  if value.startswith('type=bind,') and 'dst=/bench/output,' in value:
   output=value.split('src=')[1].split(',')[0]
   for name in ['command.json','status.json','normalized.json','stdout.log','stderr.log','raw.json','inventory.cdx.json']:
    os.symlink(${JSON.stringify(secret)},os.path.join(output,name))
 print('fixture output')
`);
  fs.chmodSync(stub, 0o700);
  const script = `require(${JSON.stringify(path.join(__dirname, 'core.js'))}).execute('fixture',[],{dir:${JSON.stringify(recordDir)},tool:'trivy',offline:true}).then(r=>console.log(JSON.stringify(r)));`;
  const result = spawnSync(process.execPath, ['-e', script], { encoding: 'utf8', env: { ...process.env,
    VIGIEVULN_BENCH_DATA: path.join(dir, 'data'), VIGIEVULN_BENCH_DOCKER: stub, VIGIEVULN_BENCH_CONTAINER: 'on' } });
  assert.equal(result.status, 0, result.stderr);
  assert.equal(fs.readFileSync(secret, 'utf8'), 'unchanged');
  assert.equal(JSON.parse(fs.readFileSync(path.join(recordDir, 'command.json'))).exitCode, 0);
  assert.equal(fs.readFileSync(path.join(recordDir, 'stdout.log'), 'utf8'), 'fixture output\n');
  assert.throws(() => isolation.readJson(path.join(recordDir, 'output/raw.json')));
});

test('host downloads pin the checked DNS address and reject private redirect/authentication destinations', async t => {
  const { PassThrough } = require('node:stream');
  const dns = require('node:dns').promises, https = require('node:https');
  let requests = 0;
  t.mock.method(dns, 'lookup', async host => [{ address: host === 'private.example' ? '192.168.1.1' : '1.1.1.1' }]);
  t.mock.method(https, 'request', (url, options, callback) => {
    requests++;
    options.lookup(url.hostname, { all: true }, (error, answers) => {
      assert.ifError(error); assert.deepEqual(answers, [{ address: '1.1.1.1', family: 4 }]);
    });
    const request = new PassThrough();
    request.end = () => { const response = new PassThrough(); response.statusCode = 200; response.headers = {}; callback(response); response.end('ok'); };
    return request;
  });
  for (const url of ['http://public.example', 'https://public.example:8443', 'https://user:pass@public.example',
    'https://127.0.0.1', 'https://0177.0.0.1', 'https://[::ffff:7f00:1]', 'https://private.example']) {
    await assert.rejects(proxy.publicFetch(url));
  }
  assert.equal(requests, 0);
  assert.equal(await (await proxy.publicFetch('https://public.example')).text(), 'ok');
  assert.equal(requests, 1);
  const calls = [];
  t.mock.method(proxy, 'publicFetch', async url => {
    calls.push(url);
    if (calls.length === 1) return new Response('', { status: 302, headers: { location: 'https://private.example/secret' } });
    throw Error('private-address');
  });
  await assert.rejects(require('./acquire').download('https://public.example', path.join(fresh(), 'download'), { maxBytes: 100 }), /private-address/);
  assert.deepEqual(calls, ['https://public.example', 'https://private.example/secret']);
});

test('report replay with containers off rejects a saved external directory or output link', () => {
  const root = fresh(), dir = path.join(root, 'runs/run'); fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'run.json'), JSON.stringify({ id: 'run', inputs: [{ id: 'nodegoat', kind: 'source' }], modes: ['recommended'] }));
  const record = { input: 'nodegoat', mode: 'recommended', tool: 'trivy', dir: '/etc', normalized: {} };
  fs.writeFileSync(path.join(dir, 'results.json'), JSON.stringify([record]));
  const run = () => spawnSync(process.execPath, [path.join(__dirname, 'run.js'), '--report', dir, '--renormalize'], {
    encoding: 'utf8', env: { ...process.env, VIGIEVULN_BENCH_DATA: root, VIGIEVULN_BENCH_CONTAINER: 'off' }
  });
  let result = run(); assert.equal(result.status, 2); assert.match(result.stderr, /directory does not match/);
  record.dir = path.join(dir, 'nodegoat/recommended/trivy'); fs.mkdirSync(path.join(record.dir, 'output'), { recursive: true });
  fs.symlinkSync('/etc/passwd', path.join(record.dir, 'output/raw.json'));
  fs.writeFileSync(path.join(dir, 'results.json'), JSON.stringify([record]));
  result = run(); assert.equal(result.status, 2); assert.match(result.stderr, /symbolic links|ELOOP/);
  assert.ok(!fs.existsSync(path.join(dir, 'report.html')));
});

test('binary reads preserve executable bytes and unsafe bind names cannot add mount options', () => {
  const dir = fresh(), file = path.join(dir, 'binary'), bytes = Buffer.from([0, 0xff, 0x80, 0xc3, 0x28]);
  fs.writeFileSync(file, bytes); assert.deepEqual(isolation.readRegular(file, 100, null), bytes);
  for (const name of ['/host,path', '/host:path', '/host\npath']) assert.throws(() => isolation.hardened('fixture', [[name, '/bench/output', 'rw']], 'none'), /bind path/);
});

test('hostile image blob digests never become paths or tar options', async t => {
  const core = require('./core'), acquisition = require('./acquire');
  for (const digest of ['../../escape', '--checkpoint-action=exec=id', 'sha256:' + '../'.repeat(22), 'sha256:' + 'g'.repeat(64)]) {
    const manifest = Buffer.from(JSON.stringify({ schemaVersion: 2, mediaType: 'application/vnd.oci.image.manifest.v1+json',
      config: { digest, size: 1 }, layers: [] }));
    const id = 'security-image-' + Math.random().toString(16).slice(2);
    t.after(() => fs.rmSync(path.join(core.ROOT, 'inputs', id), { recursive: true, force: true }));
    t.mock.method(proxy, 'publicFetch', async () => new Response(manifest));
    await assert.rejects(acquisition.image({ id, kind: 'image', registry: 'registry.example', repository: 'fixture/image',
      digest: 'sha256:' + core.digest(manifest), platform: 'linux/amd64', sizeBytes: manifest.length }, {}), /digest/);
  }
});

test('stub execution fails on egress denial, caps logs, and checks container shutdown', () => {
  const dir = fresh(), stub = path.join(dir, 'engine'), root = path.join(dir, 'data'), runDir = path.join(root, 'runs/one');
  fs.mkdirSync(runDir, { recursive: true });
  fs.writeFileSync(stub, `#!/usr/bin/python3
import json,sys
args=sys.argv[1:]
if args[0]=='version': print('linux/28.0.0')
if args[:2]==['network','inspect']: print('172.30.0.0/16')
if args[0]=='inspect': print('true' if '.State.Running' in args[2] else '172.30.0.2')
if args[0]=='run':
 if args[-1]=='flood':
  for _ in range(66): sys.stdout.buffer.write(b'x'*1024*1024)
 else:
  with open(${JSON.stringify(path.join(runDir, 'egress-trivy.jsonl'))},'a') as log: log.write(json.dumps({'verdict':'refused','reason':'not-in-allowlist'})+'\\n')
`);
  fs.chmodSync(stub, 0o700);
  const script = `const c=require(${JSON.stringify(path.join(__dirname, 'container.js'))}),core=require(${JSON.stringify(path.join(__dirname, 'core.js'))});
(async()=>{c.startNetwork(${JSON.stringify(runDir)});
const denied=await core.execute('fixture',[],{tool:'trivy',dir:${JSON.stringify(path.join(runDir, 'denied'))}});
const flood=await core.execute('fixture',['flood'],{tool:'trivy',offline:true,dir:${JSON.stringify(path.join(runDir, 'flood'))}});
c.stopNetwork(); console.log(JSON.stringify({denied,flood}));})().catch(e=>{console.error(e);process.exitCode=1;});`;
  const result = spawnSync(process.execPath, ['-e', script], { encoding: 'utf8', env: { ...process.env,
    VIGIEVULN_BENCH_DATA: root, VIGIEVULN_BENCH_DOCKER: stub, VIGIEVULN_BENCH_CONTAINER: 'on' }, timeout: 10000 });
  assert.equal(result.status, 0, result.stderr);
  const { denied, flood } = JSON.parse(result.stdout);
  assert.equal(denied.failure, 'egress-refused');
  assert.equal(flood.failure, 'log-size-limit');
  assert.ok(fs.statSync(path.join(runDir, 'flood/stdout.log')).size <= 64 * 1024 * 1024);
  assert.equal(fs.existsSync(path.join(root, '.bench-run.lock')), false);
});

test('an older engine is refused before any network creation', () => {
  const dir = fresh(), stub = path.join(dir, 'engine');
  fs.writeFileSync(stub, '#!/bin/sh\n[ "$1" = version ] || exit 99\nprintf "linux/27.5.0\\n"\n'); fs.chmodSync(stub, 0o700);
  const script = `require(${JSON.stringify(path.join(__dirname, 'container.js'))}).startNetwork(${JSON.stringify(path.join(dir, 'runs/one'))});`;
  const result = spawnSync(process.execPath, ['-e', script], { encoding: 'utf8', env: { ...process.env, VIGIEVULN_BENCH_DOCKER: stub } });
  assert.notEqual(result.status, 0); assert.match(result.stderr, /Docker Engine 28/);
  assert.equal(fs.existsSync(path.join(dir, '.bench-run.lock')), false);
});

test('failed offline preparation cannot become a completed scan', async t => {
  const core = require('./core'), runners = require('./runners'), acquisition = require('./acquire');
  const previousArgv = process.argv, previousCode = process.exitCode;
  const signals = new Map(['SIGINT', 'SIGTERM'].map(signal => [signal, process.listeners(signal)]));
  let runDir, executions = 0;
  t.mock.method(console, 'log', () => {});
  t.mock.method(isolation, 'enabled', () => true);
  t.mock.method(isolation, 'describe', () => ({ fixture: true }));
  t.mock.method(isolation, 'startNetwork', dir => { runDir = dir; return () => {}; });
  t.mock.method(acquisition, 'source', async () => ({ path: fresh() }));
  t.mock.method(runners, 'setup', async () => ({ executable: 'fixture' }));
  t.mock.method(runners, 'databaseMetadata', () => ({ fixture: true }));
  t.mock.method(core, 'execute', async () => { executions++; return { exitCode: 0, failure: 'egress-refused' }; });
  try {
    process.argv = [process.execPath, path.join(__dirname, 'run.js'), '--inputs', 'nodegoat', '--tools', 'osv-scanner', '--modes', 'recommended,offline', '--alias-limit', '0'];
    // Input acquisition and scanner execution above are fixtures; no corpus bytes are fetched or scanned.
    await require('./run').main();
    const records = isolation.readJson(path.join(runDir, 'results.json'));
    assert.equal(executions, 2); // Recommended scan and preparation; no offline scan after failed preparation.
    assert.equal(records.filter(record => record.status === 'completed').length, 0);
    assert.equal(records.filter(record => record.status === 'failed').length, 2);
    assert.ok(records.every(record => record.reason === 'egress-refused'));
  } finally {
    process.argv = previousArgv; process.exitCode = previousCode;
    for (const [signal, listeners] of signals) for (const listener of process.listeners(signal)) if (!listeners.includes(listener)) process.removeListener(signal, listener);
    if (runDir) fs.rmSync(runDir, { recursive: true, force: true });
  }
});

test('resume rejects linked, oversized and mismatched checkpoints before launching an engine', () => {
  const { write } = require('./core');
  const input = { id: 'fixture', kind: 'source', repository: 'public/example', commit: 'a'.repeat(40),
    originUrl: 'https://fixture.invalid', licence: 'CC0', why: 'Synthetic fixture', covers: ['npm'], downloadCeilingBytes: 100 };
  for (const attack of ['status-link', 'status-dangling', 'normalized-link', 'oversized', 'identity', 'input-path', 'run-link']) {
    const root = fresh(), dir = path.join(root, 'runs/run'), scan = path.join(dir, 'fixture/recommended/trivy');
    const run = { id: 'run', inputs: [input], tools: ['trivy'], modes: ['recommended'], options: {}, preparation: [] };
    write(path.join(dir, 'run.json'), run);
    const record = { input: 'fixture', mode: 'recommended', tool: 'trivy', dir: scan, status: 'completed' };
    write(path.join(scan, 'status.json'), record);
    write(path.join(scan, 'normalized.json'), { components: [], findings: [] });
    if (attack.endsWith('link') || attack === 'status-dangling') {
      const file = path.join(attack === 'run-link' ? dir : scan,
        attack === 'run-link' ? 'run.json' : attack === 'normalized-link' ? 'normalized.json' : 'status.json');
      const target = path.join(root, 'outside.json');
      if (attack !== 'status-dangling') fs.copyFileSync(file, target);
      fs.unlinkSync(file); fs.symlinkSync(target, file);
    } else if (attack === 'oversized') fs.truncateSync(path.join(scan, 'status.json'), 64 * 1024 * 1024 + 1);
    else if (attack === 'identity') write(path.join(scan, 'status.json'), { ...record, dir: '/etc' });
    else write(path.join(dir, 'run.json'), { ...run, inputs: [{ ...input, id: '../escape' }] });
    const result = spawnSync(process.execPath, [path.join(__dirname, 'run.js'), '--resume', 'run', '--alias-limit', '0'], {
      encoding: 'utf8', env: { ...process.env, VIGIEVULN_BENCH_DATA: root, VIGIEVULN_BENCH_DOCKER: '/nonexistent-engine' }
    });
    assert.equal(result.status, 2, attack);
    assert.match(result.stderr, /ELOOP|symbolic links|size limit|does not match|Invalid or duplicate input ID/, attack);
    assert.doesNotMatch(result.stderr, /nonexistent-engine/);
    assert.equal(fs.existsSync(path.join(dir, 'report.html')), false);
  }
});

test('baseline renormalization reads output only and refuses missing or redirected raw evidence', () => {
  const { write } = require('./core'), { previousRuns } = require('./baseline');
  const root = fresh(), dir = path.join(root, 'old'), scan = path.join(dir, 'fixture/recommended/trivy');
  const input = { id: 'fixture', kind: 'source' };
  write(path.join(dir, 'run.json'), { id: 'old', startedAt: '2026-01-01', inputs: [input] });
  const record = { input: input.id, tool: 'trivy', mode: 'recommended', dir: scan, status: 'completed', normalized: {} };
  write(path.join(dir, 'results.json'), [record]);
  const raw = { SchemaVersion: 2, ArtifactName: 'fixture', Results: [{ Type: 'npm', Packages: [{ Name: 'example', Version: '1' }], Vulnerabilities: [] }] };
  write(path.join(scan, 'output/raw.json'), raw);
  // The old layout must never be treated as fallback evidence.
  write(path.join(scan, 'raw.json'), { invalid: true });
  const replay = () => previousRuns({ id: 'new', startedAt: '2026-02-01' }, { root, baseline: 'old', renormalize: true });
  assert.equal(replay()[0].results[0].normalized.components.length, 1);
  fs.unlinkSync(path.join(scan, 'output/raw.json'));
  assert.throws(replay, /ENOENT/);
  fs.symlinkSync(path.join(scan, 'raw.json'), path.join(scan, 'output/raw.json'));
  assert.throws(replay, /ELOOP|symbolic links/);
  write(path.join(dir, 'results.json'), [{ ...record, dir: '/etc' }]);
  assert.throws(replay, /does not match/);
});

test('summary escapes hostile metadata and refuses linked destinations', () => {
  const dir = fresh(), summary = require('./summary');
  const payload = '<img src=x onerror=alert(1)>[click](file:///etc/passwd)\u202e';
  const comparison = { run: { id: payload, startedAt: payload, inputs: [], modes: [payload],
    worktree: { head: payload }, versions: { trivy: { version: payload } }, isolation: { image: payload } },
    perimeter: [{ id: payload, label: payload, inputs: [payload], proven: false, missing: [{ input: payload, reason: payload }], lanes: {} }],
    rows: [{ input: payload, mode: payload, comparable: true, statuses: { vigievuln: payload, trivy: payload }, inventories: [],
      common: payload, onlyVigieVuln: payload, absentNoted: payload, absentOneReference: payload, absentSeveralReferences: payload }],
    baseline: [], expectations: [], verdict: { exitCode: 1, reasons: [
      { reason: 'perimeter-not-proven', perimeter: payload, missing: [{ input: payload, reason: payload }] },
      { reason: 'broken-expectation', input: payload, mode: payload, expectation: payload, expected: payload, actual: payload },
      { reason: 'absent-from-vigievuln-all-references', input: payload, mode: payload, identifier: payload, component: payload, version: payload, references: [payload] }] } };
  comparison.run.corpusInputs = [{ id: payload, kind: 'image', repository: payload, tag: payload, digest: payload }];
  const text = summary.write(comparison, dir);
  assert.doesNotMatch(text, /<img|\[click\]|\u202e/);
  const sentinel = path.join(dir, 'sentinel'); fs.writeFileSync(sentinel, 'unchanged');
  fs.unlinkSync(path.join(dir, 'summary.md')); fs.symlinkSync(sentinel, path.join(dir, 'summary.md'));
  assert.throws(() => summary.write(comparison, dir), /ELOOP|symbolic links/);
  assert.equal(fs.readFileSync(sentinel, 'utf8'), 'unchanged');
});

test('stale cleanup removes every dead process tool network while preserving live process resources', () => {
  const dir = fresh(), stub = path.join(dir, 'engine'), calls = path.join(dir, 'calls.jsonl');
  const dead = 2147483647, live = process.pid;
  const staleNetworks = ['exit', 'internal', 'vigievuln', 'trivy', 'grype', 'osv-scanner'].map(suffix => `vigievuln-bench-${dead}-session-${suffix}`);
  const staleProxy = `vigievuln-bench-${dead}-session-trivy-proxy`, liveNetwork = `vigievuln-bench-${live}-session-trivy`;
  fs.writeFileSync(stub, `#!/usr/bin/python3
import json,sys
args=sys.argv[1:]
with open(${JSON.stringify(calls)},'a') as log: log.write(json.dumps(args)+'\\n')
if args[0]=='version': print('linux/28.0.0')
if args[0]=='ps': print(${JSON.stringify(staleProxy + '\n' + liveNetwork + '-proxy')})
if args[:2]==['network','ls']: print(${JSON.stringify(staleNetworks.join('\n') + '\n' + liveNetwork + '\nunrelated')})
if args[:2]==['network','inspect']: print('172.30.0.0/16')
if args[0]=='inspect': print('172.30.0.2')
`);
  fs.chmodSync(stub, 0o700);
  const script = `const c=require(${JSON.stringify(require.resolve('./container'))});c.startNetwork(${JSON.stringify(path.join(dir, 'data/runs/run'))});c.stopNetwork();`;
  const result = spawnSync(process.execPath, ['-e', script], { encoding: 'utf8', env: { ...process.env, VIGIEVULN_BENCH_DOCKER: stub } });
  assert.equal(result.status, 0, result.stderr);
  const ops = fs.readFileSync(calls, 'utf8').trim().split('\n').map(JSON.parse);
  const removals = ops.filter(a => a[0] === 'rm' || (a[0] === 'network' && a[1] === 'rm')).map(a => a.at(-1));
  for (const name of [...staleNetworks, staleProxy]) assert.ok(removals.includes(name), name);
  assert.ok(!removals.includes(liveNetwork)); assert.ok(!removals.includes(liveNetwork + '-proxy'));
  assert.ok(!removals.includes('unrelated'));
  const networks = ops.filter(a => a[0] === 'network' && a[1] === 'create').map(a => a.at(-1));
  assert.equal(networks.length, 5);
  assert.equal(new Set(networks.map(name => name.match(/^vigievuln-bench-\d+-[a-f0-9]+-/)[0])).size, 1);
});

test('atomic host checkpoints reject linked destinations and retain the prior record on write failure', () => {
  const { write, json } = require('./core'), dir = fresh(), file = path.join(dir, 'status.json');
  write(file, { status: 'completed' });
  assert.throws(() => write(file, { invalid: 1n }));
  assert.deepEqual(json(file), { status: 'completed' });
  assert.deepEqual(fs.readdirSync(dir), ['status.json']);
  const sentinel = path.join(dir, 'sentinel'); fs.writeFileSync(sentinel, 'unchanged');
  fs.unlinkSync(file); fs.symlinkSync(sentinel, file);
  assert.throws(() => write(file, {}), /ELOOP|symbolic links/);
  assert.equal(fs.readFileSync(sentinel, 'utf8'), 'unchanged');
  fs.unlinkSync(file); fs.linkSync(sentinel, file);
  assert.throws(() => write(file, {}), /single-link/);
  assert.equal(fs.readFileSync(sentinel, 'utf8'), 'unchanged');
});

test('run lock excludes a second owner and failed shutdown retains the lock and refuses further launches', () => {
  const dir = fresh(), stub = path.join(dir, 'engine'), failing = path.join(dir, 'fail'), root = path.join(dir, 'data');
  fs.writeFileSync(stub, `#!/usr/bin/python3
import os,sys
args=sys.argv[1:]
if args[0]=='version': print('linux/28.0.0')
if args[:2]==['network','inspect']: print('172.30.0.0/16')
if args[0]=='inspect': print('172.30.0.2')
if args[0]=='rm' and os.path.exists(${JSON.stringify(failing)}): sys.exit(1)
`);
  fs.chmodSync(stub, 0o700);
  const script = `
    const fs=require('node:fs'),assert=require('node:assert/strict'),{spawnSync}=require('node:child_process');
    const modulePath=${JSON.stringify(require.resolve('./container'))},root=${JSON.stringify(root)};
    fs.mkdirSync(root+'/runs/run',{recursive:true});
    const prior=JSON.stringify({event:'earlier-run'})+'\\n';
    fs.writeFileSync(root+'/runs/run/egress-trivy.jsonl',prior);
    const c=require(modulePath);c.startNetwork(root+'/runs/run');
    assert.equal(fs.readFileSync(root+'/runs/run/egress-trivy.jsonl','utf8'),prior);
    assert.equal(c.egressOffset('trivy'),Buffer.byteLength(prior));
    const second=spawnSync(process.execPath,['-e','require('+JSON.stringify(modulePath)+').startNetwork('+JSON.stringify(root+'/runs/second')+')'],{encoding:'utf8'});
    assert.notEqual(second.status,0);assert.match(second.stderr,/EEXIST/);
    fs.writeFileSync(${JSON.stringify(failing)},'fail');
    assert.throws(()=>c.stopNetwork(),/Cannot confirm container shutdown/);
    assert.ok(fs.existsSync(root+'/.bench-run.lock'));
    assert.throws(()=>c.wrap('fixture',[],{tool:'trivy'}),/Cannot confirm container shutdown/);
  `;
  const result = spawnSync(process.execPath, ['-e', script], { encoding: 'utf8', env: { ...process.env, VIGIEVULN_BENCH_DOCKER: stub } });
  assert.equal(result.status, 0, result.stderr);
});
