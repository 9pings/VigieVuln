'use strict';

// Only generated fixture bytes use the injected transport and launcher; production never falls back to the host.
process.env.VIGIEVULN_BENCH_CONTAINER = 'off';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const http = require('node:http');
const { execFileSync } = require('node:child_process');
const core = require('./core');
const acquisition = require('./acquire');
const runners = require('./runners');
const { validate } = require('./run');
const container = require('./container');
test.mock.method(container, 'enabled', () => true);
test.mock.method(container, 'wrap', (command, args) => ({ name: null, launcher: [command, args] }));

const scratch = fs.mkdtempSync(core.mkdir(path.join(core.ROOT, 'tests')) + '/file-');
test.after(() => fs.rmSync(scratch, { recursive: true, force: true }));
let sequence = 0;
function input(t, body, extra = {}) {
  const id = `file-fixture-${process.pid}-${sequence++}`;
  t.after(() => fs.rmSync(path.join(core.ROOT, 'inputs', id), { recursive: true, force: true }));
  return { id, kind: 'file', fileType: 'disk', url: 'https://fixture.invalid/disk.qcow2',
    sha256: core.digest(body), downloadCeilingBytes: 100000, expandedCeilingBytes: 100000,
    originUrl: 'https://fixture.invalid', licence: 'CC0-1.0', why: 'Local generated test data', covers: ['vm-disk'], ...extra };
}
async function server(t, body) {
  let requests = 0;
  const fixture = http.createServer((req, res) => {
    requests++;
    res.writeHead(200, { 'content-type': 'application/octet-stream' });
    res.end(body);
  });
  await new Promise(resolve => fixture.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise(resolve => { fixture.closeAllConnections(); fixture.close(resolve); }));
  const fetch = globalThis.fetch;
  // Only generated fixture bytes travel over loopback HTTP; production URLs remain HTTPS-only.
  t.mock.method(require('./egress-proxy'), 'publicFetch', (url, options) => {
    assert.equal(new URL(url).hostname, 'fixture.invalid');
    return fetch(`http://127.0.0.1:${fixture.address().port}/`, options);
  });
  return () => requests;
}
function archive(format, members) {
  const file = path.join(scratch, `fixture-${sequence++}.${format}`);
  execFileSync('python3', ['-c', `import gzip,lzma,sys,zipfile,json,stat
format,destination,members=sys.argv[1:]
members=json.loads(members)
if format == 'zip':
 with zipfile.ZipFile(destination, 'w', compression=zipfile.ZIP_DEFLATED) as out:
  for name,body in members:
   info=zipfile.ZipInfo(name)
   if body is None:
    info.create_system=3;info.external_attr=(stat.S_IFLNK|0o777)<<16;body='outside'
   out.writestr(info,body)
else:
 opener=lzma.open if format == 'xz' else gzip.open
 with opener(destination,'wb') as out:out.write(members[0][1].encode())
`, format, file, JSON.stringify(members)], { env: { ...process.env, TMPDIR: scratch } });
  return fs.readFileSync(file);
}

test('file: HTTPS, checksum, positive ceilings and safe member/name required before acquisition', async t => {
  const spec = input(t, Buffer.from('fixture'));
  for (const extra of [{ url: 'http://fixture.invalid/a' }, { url: 'https://user:pass@fixture.invalid/a' },
    { sha256: undefined }, { sha256: 'z'.repeat(64) }, { downloadCeilingBytes: 0 },
    { expandedCeilingBytes: Infinity }, { member: '../escape' }, { member: '/absolute' },
    { member: 'a\\b' }, { member: 'a/./b' }, { filename: '../receipt.json' }, { fileType: 'unknown' }]) {
    assert.throws(() => validate({ inputs: [{ ...spec, ...extra }] }));
    await assert.rejects(acquisition.file({ ...spec, ...extra }));
  }
  assert.equal(validate({ inputs: [spec] }).inputs, 1);
});

test('file: verified download, named SBOM, receipt, reuse and tamper refusal', async t => {
  const body = Buffer.from('{"bomFormat":"CycloneDX","components":[]}');
  const requests = await server(t, body);
  const spec = input(t, body, { fileType: 'sbom', filename: 'publisher.cdx.json' });
  const receipt = await acquisition.file(spec);
  assert.equal(path.basename(receipt.path), 'publisher.cdx.json');
  assert.equal(fs.readFileSync(receipt.path, 'utf8'), body.toString());
  assert.equal(receipt.identity, spec.sha256);
  assert.equal(receipt.provenance.sha256, spec.sha256);
  assert.equal(receipt.provenance.checksumPinned, true);
  assert.deepEqual(await acquisition.file(spec, { reuse: true }), JSON.parse(JSON.stringify(receipt)));
  assert.equal(requests(), 1);
  fs.appendFileSync(receipt.path, 'tampered');
  await assert.rejects(acquisition.file(spec, { reuse: true }), /hash inventory mismatch/);
});

test('file: bad checksum and streamed download ceiling publish no receipt or partial file', async t => {
  const body = Buffer.alloc(1024, 97);
  await server(t, body);
  for (const extra of [{ sha256: '0'.repeat(64) }, { downloadCeilingBytes: 100 }, { expandedCeilingBytes: 100 }]) {
    const spec = input(t, body, extra);
    await assert.rejects(acquisition.file(spec), /checksum mismatch|size limit exceeded/);
    const base = path.join(core.ROOT, 'inputs', spec.id);
    assert.equal(fs.existsSync(path.join(base, 'receipt.json')), false);
    assert.equal(fs.existsSync(path.join(base, 'download', 'disk.qcow2.partial')), false);
  }
});

test('file: reuse ignores descriptive edits and fetches again when the acquisition changes', async t => {
  const body = Buffer.from('generated disk');
  const requests = await server(t, body);
  const spec = input(t, body);
  const receipt = await acquisition.file(spec);
  assert.deepEqual(await acquisition.file({ ...spec, why: 'Updated explanation',
    evidence: ['Updated evidence'], expect: { components: 2 }, quick: true }, { reuse: true }), JSON.parse(JSON.stringify(receipt)));
  assert.equal(requests(), 1);
  // A change of what is acquired never reuses the old copy: the input is fetched again (and here refused, the new
  // checksum not being that of the bytes served).
  await assert.rejects(acquisition.file({ ...spec, sha256: '0'.repeat(64) }, { reuse: true }), /checksum mismatch/i);
  assert.equal(requests(), 2);
});

test('file: HTTPS redirects cannot downgrade to HTTP', async t => {
  const spec = input(t, Buffer.from('fixture'));
  let calls = 0;
  t.mock.method(require('./egress-proxy'), 'publicFetch', async () => {
    calls++;
    return new Response(null, { status: 302, headers: { location: 'http://fixture.invalid/plain' } });
  });
  await assert.rejects(acquisition.file(spec), /HTTPS/);
  assert.equal(calls, 1);
});

test('file: ZIP extracts only the named regular member', async t => {
  const body = archive('zip', [['partitions/system.img', 'generated ext4 placeholder'], ['unselected', 'ignore']]);
  await server(t, body);
  const spec = input(t, body, { member: 'partitions/system.img' });
  const receipt = await acquisition.file(spec);
  assert.equal(fs.readFileSync(receipt.path, 'utf8'), 'generated ext4 placeholder');
  assert.equal(fs.existsSync(path.join(path.dirname(path.dirname(receipt.path)), 'unselected')), false);
  assert.equal(receipt.provenance.sha256, spec.sha256);
  assert.deepEqual(await acquisition.file(spec, { reuse: true }), JSON.parse(JSON.stringify(receipt)));
  fs.appendFileSync(receipt.path, 'tampered');
  await assert.rejects(acquisition.file(spec, { reuse: true }), /hash inventory mismatch/);
});

for (const format of ['xz', 'gz']) test(`file: bounded ${format.toUpperCase()} stream extraction`, async t => {
  const body = archive(format, [['disk.raw', 'generated raw disk placeholder']]);
  await server(t, body);
  const receipt = await acquisition.file(input(t, body, { member: 'disk.raw' }));
  assert.equal(fs.readFileSync(receipt.path, 'utf8'), 'generated raw disk placeholder');
  await assert.rejects(acquisition.file(input(t, body, { member: 'disk.raw', expandedCeilingBytes: 4 })), /extraction failed|ENOTDIR|ELOOP/);
});

test('file: missing, duplicate, linked, oversized and unsafe ZIP members fail closed', async t => {
  const cases = [
    [['other', 'absent']],
    [['system.img', 'one'], ['system.img', 'two']],
    [['system.img', null]],
    [['system.img', 'a'.repeat(1024)]],
    [['../escape', 'unsafe'], ['system.img', 'safe']],
    [['/absolute', 'unsafe'], ['system.img', 'safe']],
    [['a\\b', 'unsafe'], ['system.img', 'safe']],
  ];
  for (const members of cases) {
    const body = archive('zip', members);
    t.mock.restoreAll();
    await server(t, body);
    const spec = input(t, body, { member: 'system.img', expandedCeilingBytes: 100 });
    await assert.rejects(acquisition.file(spec), /extraction failed|ENOTDIR|ELOOP/);
    assert.equal(fs.existsSync(path.join(core.ROOT, 'inputs', spec.id, 'receipt.json')), false);
  }
});

test('file: member extraction refuses existing symlink destinations and overwrites', async () => {
  const packed = path.join(scratch, 'paths.zip');
  fs.writeFileSync(packed, archive('zip', [['part/system.img', 'generated disk']]));
  const outside = core.mkdir(path.join(scratch, 'outside'));
  const sentinel = path.join(outside, 'sentinel');
  fs.writeFileSync(sentinel, 'unchanged');
  for (const kind of ['root', 'parent', 'target', 'existing']) {
    const root = path.join(scratch, 'symlink-' + kind);
    if (kind === 'root') fs.symlinkSync(outside, root);
    else {
      core.mkdir(root);
      if (kind === 'parent') fs.symlinkSync(outside, path.join(root, 'part'));
      else {
        core.mkdir(path.join(root, 'part'));
        const target = path.join(root, 'part/system.img');
        if (kind === 'target') fs.symlinkSync(sentinel, target);
        else fs.writeFileSync(target, 'unchanged');
      }
    }
    await assert.rejects(acquisition.extract(packed, root, { maxBytes: 100, member: 'part/system.img' }), /extraction failed|ENOTDIR|ELOOP/);
    assert.equal(fs.readFileSync(sentinel, 'utf8'), 'unchanged');
    assert.deepEqual(fs.readdirSync(outside), ['sentinel']);
    if (kind === 'existing') assert.equal(fs.readFileSync(path.join(root, 'part/system.img'), 'utf8'), 'unchanged');
  }
});

test('file: explicit scanner commands, unsupported reasons and project image opt-in', () => {
  const args = (tool, spec, mode = 'recommended') => runners.command(tool, spec, '/input/publisher.cdx.json', scratch, mode, tool).args;
  const sbom = { kind: 'file', fileType: 'sbom' };
  assert.deepEqual(args('vigievuln', sbom).slice(1, 4), ['system', 'scan', '/input/publisher.cdx.json']);
  assert.ok(args('vigievuln', sbom).includes('--sbom'));
  assert.equal(args('trivy', sbom)[0], 'sbom');
  assert.equal(args('grype', sbom)[0], 'sbom:/input/publisher.cdx.json');
  assert.deepEqual(args('osv-scanner', sbom).slice(-2), ['--lockfile', '/input/publisher.cdx.json']);
  assert.ok(args('osv-scanner', sbom, 'offline').includes('--offline-vulnerabilities'));
  for (const tool of ['trivy', 'grype', 'osv-scanner']) {
    assert.equal(runners.unsupported(tool, sbom), null);
    assert.match(runners.unsupported(tool, { kind: 'file', fileType: 'android' }), /Android/);
  }
  for (const tool of ['grype', 'osv-scanner']) assert.match(runners.unsupported(tool, { kind: 'file', fileType: 'disk' }), /VM disk/);
  assert.match(runners.unsupported('trivy', { kind: 'file', fileType: 'disk', diskFormat: 'qcow2' }), /QCOW2/);
  assert.equal(runners.unsupported('trivy', { kind: 'file', fileType: 'disk', diskFormat: 'vmdk-stream-optimized' }), null);
  assert.equal(args('trivy', { kind: 'file', fileType: 'disk', diskFormat: 'vmdk-stream-optimized' })[0], 'vm');
  assert.ok(args('vigievuln', { kind: 'source', vigievulnArgs: ['--images'] }).includes('--images'));
  assert.throws(() => args('vigievuln', { kind: 'source', vigievulnArgs: '--images' }), /arguments/);
});
