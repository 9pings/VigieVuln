'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const fsp = fs.promises;
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const zlib = require('node:zlib');
const tar = require('tar-stream');
const { openArtifact } = require('../lib/artifacts');

async function archive(entries) {
  const pack = tar.pack(), chunks = []; pack.on('data', b => chunks.push(b));
  const ended = new Promise((resolve, reject) => { pack.on('end', resolve); pack.on('error', reject); });
  for (const [name, body, type, linkname, pax] of entries) await new Promise((resolve, reject) => pack.entry({ name, type: type || 'file', linkname, ...(pax ? { pax } : {}) }, body || '', e => e ? reject(e) : resolve()));
  pack.finalize(); await ended; return Buffer.concat(chunks);
}
const digest = body => 'sha256:' + crypto.createHash('sha256').update(body).digest('hex');
async function image(t, format, entries, config = {}, platform) {
  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), 'windows-layers-test-')); t.after(() => fsp.rm(dir, { recursive: true, force: true }));
  const layers = await Promise.all(entries.map(e => Buffer.isBuffer(e) ? e : archive(e)));
  config = { os: 'windows', architecture: 'amd64', rootfs: { type: 'layers', diff_ids: layers.map(digest) }, ...config };
  if (format === 'docker-save') {
    const names = layers.map((_, i) => `layer-${i}.tar`), input = path.join(dir, 'image.tar');
    await fsp.writeFile(input, await archive([['manifest.json', JSON.stringify([{ Config: 'config.json', Layers: names }])], ['config.json', JSON.stringify(config)], ...layers.map((l, i) => [names[i], zlib.gzipSync(l)])]));
    return { input, dir };
  }
  const input = path.join(dir, 'layout'), blobs = path.join(input, 'blobs', 'sha256'); await fsp.mkdir(blobs, { recursive: true });
  const blob = async value => { const body = Buffer.isBuffer(value) ? value : Buffer.from(JSON.stringify(value)), hash = digest(body); await fsp.writeFile(path.join(blobs, hash.slice(7)), body); return { digest: hash, size: body.length }; };
  const layerDescriptors = await Promise.all(layers.map(l => blob(zlib.gzipSync(l))));
  const manifest = await blob({ schemaVersion: 2, config: await blob(config), layers: layerDescriptors });
  await fsp.writeFile(path.join(input, 'oci-layout'), JSON.stringify({ imageLayoutVersion: '1.0.0' }));
  await fsp.writeFile(path.join(input, 'index.json'), JSON.stringify({ manifests: [{ ...manifest, ...(platform ? { platform } : {}) }] }));
  if (format === 'oci-archive') {
    const files = [['oci-layout', await fsp.readFile(path.join(input, 'oci-layout'))], ['index.json', await fsp.readFile(path.join(input, 'index.json'))]];
    for (const name of await fsp.readdir(blobs)) files.push([`blobs/sha256/${name}`, await fsp.readFile(path.join(blobs, name))]);
    const packed = path.join(dir, 'oci.tar'); await fsp.writeFile(packed, await archive(files)); return { input: packed, dir };
  }
  return { input, dir };
}
async function open(t, input, options) { const result = await openArtifact(input, options); t.after(result.cleanup); return result; }
const forms = ['docker-save', 'oci-layout'];

test('Windows Files entries map to the C: root in Docker and OCI images', async t => {
  for (const format of [...forms, 'oci-archive']) await t.test(format, async t => {
    const { input } = await image(t, format, [[['Files/', '', 'directory'], ['Files/Windows/System32/kernel32.dll', 'kernel'], ['Files/Program Files/App/app.exe', 'app'], ['Files/Users/Admin/data', 'data']]]);
    const { targets: [target] } = await open(t, input);
    assert.deepEqual(await fsp.readdir(target.root), ['Program Files', 'Users', 'Windows']);
    assert.equal(await fsp.readFile(path.join(target.root, 'Windows/System32/kernel32.dll'), 'utf8'), 'kernel');
    assert.equal(await fsp.readFile(path.join(target.root, 'Program Files/App/app.exe'), 'utf8'), 'app');
    assert.deepEqual(target.metadata.warnings, []);
  });
});
test('Windows UtilityVM entries are drained, counted across layers and never spooled as files', async t => {
  for (const format of forms) await t.test(format, async t => {
    const marker = 'utility-only-content', { input } = await image(t, format, [
      [['UtilityVM/', '', 'directory'], ['UtilityVM/Files/', '', 'directory'], ['UtilityVM/Files/Windows/kernel', marker], ['UtilityVM/hard', '', 'link', 'UtilityVM/Files/Windows/kernel'], ['UtilityVM/junction', '', 'symlink', 'C:\\Users'], ['Files/keep', 'keep']],
      [['UtilityVM/extra', marker]]
    ]);
    const { targets: [target] } = await open(t, input);
    assert.deepEqual(target.metadata.windowsLayout, { utilityVmEntries: 6 });
    assert.deepEqual(await fsp.readdir(target.root), ['keep']); assert.deepEqual(target.metadata.warnings, []);
    for (const item of await fsp.readdir(path.dirname(target.root), { withFileTypes: true })) if (item.isFile()) {
      assert.notEqual(await fsp.readFile(path.join(path.dirname(target.root), item.name), 'utf8'), marker);
    }
  });
});
test('Windows registry deltas stay outside metadata and full hives retain image layer order until cleanup', async t => {
  for (const format of forms) await t.test(format, async t => {
    const { input } = await image(t, format, [
      [['Files/Windows/System32/config/SOFTWARE', 'full'], ['Files/windows/SYSTEM32/CONFIG/SYSTEM', 'system'], ['Files/Windows/System32/config/SOFTWARE.LOG1', 'log'], ['Files/Windows/System32/config/nested/NO', 'nested'], ['Files/old', 'old'], ['Files/replaced', 'before']],
      [['Hives/', '', 'directory'], ['Hives/Software_Delta', 'delta'], ['Files/.wh.old', ''], ['Files/replaced', 'after']],
      [['Files/unrelated', 'other']]
    ]);
    const opened = await open(t, input), [target] = opened.targets, registry = target.windowsRegistry;
    assert.deepEqual(registry.layers.map(l => ({ layer: l.layer, fullHives: Object.keys(l.fullHives) })), [{ layer: 0, fullHives: ['SOFTWARE', 'SYSTEM'] }, { layer: 1, fullHives: [] }]);
    // The file of a full hive is kept beside the drive: a later layer can white it out of the drive.
    for (const file of Object.values(registry.layers[0].fullHives)) assert.ok(fs.statSync(file).isFile());
    assert.deepEqual(registry.layers[0].hives, {});
    assert.deepEqual(Object.keys(registry.layers[1].hives), ['Software_Delta']);
    const hive = registry.layers[1].hives.Software_Delta;
    assert.ok(path.isAbsolute(hive)); assert.equal(path.dirname(hive), path.dirname(target.root));
    assert.equal(await fsp.readFile(hive, 'utf8'), 'delta');
    assert.equal(await fsp.readFile(path.join(target.root, 'Windows/System32/config/SOFTWARE'), 'utf8'), 'full');
    assert.equal(await fsp.readFile(path.join(target.root, 'replaced'), 'utf8'), 'after');
    assert.equal(fs.existsSync(path.join(target.root, 'old')), false); assert.equal(fs.existsSync(path.join(target.root, 'Hives')), false);
    assert.equal(Object.hasOwn(target.metadata, 'windowsRegistry'), false); assert.equal(JSON.stringify(target.metadata).includes(hive), false);
    assert.deepEqual(target.metadata.warnings, []);
    await opened.cleanup(); assert.equal(fs.existsSync(hive), false); assert.equal(fs.existsSync(target.root), false);
  });
});
test('Windows hardlinks map Files targets and warn when targets are excluded subtrees', async t => {
  for (const format of forms) await t.test(format, async t => {
    const { input } = await image(t, format, [[['Files/source', 'source'], ['Files/hard', '', 'link', 'Files/source'], ['Files/vm', '', 'link', 'UtilityVM/Files/source'], ['Files/hive', '', 'link', 'Hives/Software_Delta']]]);
    const { targets: [target] } = await open(t, input);
    assert.equal(await fsp.readFile(path.join(target.root, 'hard'), 'utf8'), 'source');
    assert.equal((await fsp.stat(path.join(target.root, 'source'))).ino, (await fsp.stat(path.join(target.root, 'hard'))).ino);
    assert.deepEqual(await fsp.readdir(target.root), ['hard', 'source']);
    assert.equal(target.metadata.warnings.length, 2);
    assert.match(target.metadata.warnings[0], /hardlink.*UtilityVM/); assert.match(target.metadata.warnings[1], /hardlink.*Hives/);
  });
});
test('Windows junctions normalize both separator spellings and any drive before host safety checks', async t => {
  for (const format of forms) await t.test(format, async t => {
    const pax = { 'MSWINDOWS.mountpoint': '1', 'MSWINDOWS.rawsd': 'security', 'MSWINDOWS.fileattr': '16', 'MSWINDOWS.xattr.test': 'value', 'LIBARCHIVE.creationtime': '1' };
    const { input } = await image(t, format, [[['Files/Users/name', 'user'], ['Files/Documents and Settings', '', 'symlink', 'C:\\Users', pax], ['Files/ProgramData/value', 'data'], ['Files/ProgramData/Application Data', '', 'symlink', 'C:/ProgramData', pax], ['Files/drive', '', 'symlink', 'z:\\Users', pax], ['Files/relative', '', 'symlink', 'Users\\name'], ['Files/nested/clamped', '', 'symlink', '..\\..\\..\\Users'], ['Files/Documents and Settings/written', 'inside']]]);
    const { targets: [target] } = await open(t, input);
    for (const name of ['Documents and Settings', 'drive', 'nested/clamped']) assert.equal(await fsp.readFile(path.join(target.root, name, 'name'), 'utf8'), 'user');
    assert.equal(await fsp.readFile(path.join(target.root, 'ProgramData/Application Data/value'), 'utf8'), 'data');
    assert.equal(await fsp.readFile(path.join(target.root, 'relative'), 'utf8'), 'user');
    assert.equal(await fsp.readFile(path.join(target.root, 'Users/written'), 'utf8'), 'inside');
    const link = path.join(target.root, 'Documents and Settings');
    assert.equal(path.resolve(path.dirname(link), await fsp.readlink(link)), path.join(target.root, 'Users'));
    assert.deepEqual(target.metadata.warnings, []);
  });
  await t.test('Windows host checks accept converted targets and still reject unsafe entry names', async t => {
    const filename = require.resolve('../lib/artifacts'), localRequire = require('node:module').createRequire(filename), mod = { exports: {} };
    const load = require('node:vm').runInThisContext('(function(require, module, exports) {' + await fsp.readFile(filename, 'utf8') + '\n})', { filename });
    load(id => id === 'node:path' ? { ...path, sep: '\\' } : localRequire(id), mod, mod.exports);
    const { input } = await image(t, 'docker-save', [[['Files/Users/name', 'user'], ['Files/backslash', '', 'symlink', 'C:\\Users'], ['Files/slash', '', 'symlink', 'C:/Users'], ['Files/bad\\name', 'ignored']]]);
    const opened = await mod.exports.openArtifact(input); t.after(opened.cleanup); const [target] = opened.targets;
    for (const name of ['backslash', 'slash']) assert.equal(await fsp.readFile(path.join(target.root, name, 'name'), 'utf8'), 'user');
    assert.equal(target.metadata.warnings.length, 1); assert.match(target.metadata.warnings[0], /cannot be represented.*bad\\name/);
  });
});
test('Windows unknown top-level entries produce a single counted warning per layer', async t => {
  for (const format of forms) await t.test(format, async t => {
    const { input } = await image(t, format, [[['unexpected/', '', 'directory'], ['unexpected/file', 'ignored'], ['root-file', 'ignored'], ['Files/keep', 'ok']], [['another', 'ignored']]]);
    const { targets: [target] } = await open(t, input);
    assert.deepEqual(await fsp.readdir(target.root), ['keep']); assert.equal(target.metadata.warnings.length, 2);
    assert.match(target.metadata.warnings[0], /Skipped 3 .*layer 0; first: unexpected\//);
    assert.match(target.metadata.warnings[1], /Skipped 1 .*layer 1; first: another/);
  });
});
test('Windows mapped layers preserve whiteouts, deferred hardlinks, integrity checks and safety limits', async t => {
  for (const format of forms) await t.test(`${format} ordering`, async t => {
    const { input } = await image(t, format, [
      [['Files/dir/old', 'old'], ['Files/removed', 'old'], ['Files/kept', 'kept'], ['Files/pivot', '', 'symlink', 'C:\\dir']],
      [['Files/dir/new', 'new'], ['Files/dir/.wh..wh..opq', ''], ['Files/.wh.removed', ''], ['Files/pivot/.wh..wh..opq', ''], ['Files/pivot/new', 'pivot'], ['Files/late', '', 'link', 'Files/chain'], ['Files/chain', '', 'link', 'Files/future'], ['Files/future', 'future'], ['Files/overwritten', '', 'link', 'Files/missing'], ['Files/overwritten', 'last']]
    ]);
    const { targets: [target] } = await open(t, input);
    assert.deepEqual(await fsp.readdir(path.join(target.root, 'dir')), ['new']); assert.equal(fs.existsSync(path.join(target.root, 'removed')), false);
    assert.equal(await fsp.readFile(path.join(target.root, 'kept'), 'utf8'), 'kept');
    assert.ok((await fsp.lstat(path.join(target.root, 'pivot'))).isDirectory());
    assert.equal(await fsp.readFile(path.join(target.root, 'pivot/new'), 'utf8'), 'pivot');
    for (const name of ['late', 'chain', 'future']) assert.equal(await fsp.readFile(path.join(target.root, name), 'utf8'), 'future');
    assert.equal(await fsp.readFile(path.join(target.root, 'overwritten'), 'utf8'), 'last'); assert.deepEqual(target.metadata.warnings, []);
  });
  for (const section of ['Files', 'UtilityVM', 'Hives', 'Unknown']) {
    const cases = [
      ['entries', [[`${section}/one`, '1'], [`${section}/two`, '2']], { maxEntries: 1 }, /entry limit/],
      ['file bytes', [[`${section}/one`, '12345']], { maxFileBytes: 4 }, /file size limit/],
      ['total bytes', [[`${section}/one`, '123'], [`${section}/two`, '456']], { maxBytes: 5 }, /decompressed size limit/],
      ['depth', [[`${section}/a/b/c/d`, '1']], { maxDepth: 3 }, /Unsafe archive path/],
      ['metadata', [[`${section}/one`, '1', 'file', undefined, { 'MSWINDOWS.rawsd': 'x'.repeat(2048) }]], { maxMetadataBytes: 1024 }, /Archive metadata size limit/]
    ];
    for (const [label, entries, limits, error] of cases) await t.test(`${section} ${label}`, async t => {
      const { input, dir } = await image(t, 'oci-layout', [entries]), tmpdir = path.join(dir, 'temp'); await fsp.mkdir(tmpdir);
      await assert.rejects(openArtifact(input, { limits, tmpdir }), error); assert.deepEqual(await fsp.readdir(tmpdir), []);
    });
  }
  await t.test('mapped depth is measured from the drive root', async t => {
    const { input } = await image(t, 'oci-layout', [[['Files/a/b/c', 'ok']]]);
    const { targets: [target] } = await open(t, input, { limits: { maxDepth: 3 } });
    assert.equal(await fsp.readFile(path.join(target.root, 'a/b/c'), 'utf8'), 'ok');
  });
  for (const format of forms) await t.test(`${format} skipped content and padding remain bound to diff_id`, async t => {
    const layer = await archive([['UtilityVM/secret', 'before']]);
    for (const changed of [await archive([['UtilityVM/secret', 'after!']]), Buffer.concat([layer, Buffer.alloc(512)])]) {
      const { input } = await image(t, format, [changed], { rootfs: { type: 'layers', diff_ids: [digest(layer)] } });
      await assert.rejects(openArtifact(input), /diff_id mismatch/);
    }
  });
  await t.test('full stream byte limit includes drained padding', async t => {
    const layer = Buffer.concat([await archive([['UtilityVM/file', 'x']]), Buffer.alloc(8192)]), { input } = await image(t, 'oci-layout', [layer]);
    await assert.rejects(openArtifact(input, { limits: { maxEntries: 1, maxBytes: 1024 } }), /stream size limit/);
  });
  for (const name of ['Files/../escape', 'UtilityVM/../escape', '/Files/absolute']) await t.test(`unsafe name ${name}`, async t => {
    const { input } = await image(t, 'oci-layout', [[[name, 'bad']]]); await assert.rejects(openArtifact(input), /Unsafe archive path/);
  });
  await t.test('unsafe mapped hardlink target', async t => {
    const { input } = await image(t, 'oci-layout', [[['Files/link', '', 'link', 'Files/../escape']]]); await assert.rejects(openArtifact(input), /Unsafe archive path/);
  });
});
test('image platform preserves os.version from configuration only when present', async t => {
  for (const format of forms) await t.test(format, async t => {
    for (const version of [undefined, '10.0.17763.9625']) for (const platform of [undefined, { os: 'windows', architecture: 'amd64', variant: 'v8' }]) {
      const { input } = await image(t, format, [[]], version === undefined ? {} : { 'os.version': version }, platform);
      const { targets: [target] } = await open(t, input);
      assert.deepEqual(target.metadata.platform, { os: 'windows', architecture: 'amd64', variant: format === 'oci-layout' ? platform?.variant : undefined, ...(version === undefined ? {} : { 'os.version': version }) });
      assert.equal(Object.hasOwn(target.metadata.platform, 'os.version'), version !== undefined);
    }
  });
});
test('non-Windows configuration keeps Files, Hives, UtilityVM and POSIX links unchanged', async t => {
  for (const format of forms) await t.test(format, async t => {
    for (const imageOs of ['linux', 'other', undefined]) {
      const { input } = await image(t, format, [[['Files/file', 'content'], ['Hives/Software_Delta', 'delta'], ['UtilityVM/file', 'vm'], ['Files/hard', '', 'link', 'Files/file'], ['Files/alias', '', 'symlink', '/Files/file']]], { os: imageOs }, { os: 'windows', architecture: 'amd64' });
      const { targets: [target] } = await open(t, input);
      assert.deepEqual(await fsp.readdir(target.root), ['Files', 'Hives', 'UtilityVM']);
      for (const name of ['file', 'hard', 'alias']) assert.equal(await fsp.readFile(path.join(target.root, 'Files', name), 'utf8'), 'content');
      assert.equal(await fsp.readFile(path.join(target.root, 'Hives/Software_Delta'), 'utf8'), 'delta');
      assert.equal(await fsp.readFile(path.join(target.root, 'UtilityVM/file'), 'utf8'), 'vm');
      assert.equal(Object.hasOwn(target, 'windowsRegistry'), false); assert.equal(Object.hasOwn(target.metadata, 'windowsLayout'), false); assert.deepEqual(target.metadata.warnings, []);
    }
  });
});

// The shape of Microsoft's own images: a base layer with the whole registry hives, then layers
// that white those files out of the drive and carry their changes as delta hives.
test('an image whose later layers white the base hive out is still identified from its registry', async t => {
  const hive = name => fs.readFileSync(path.join(__dirname, 'fixtures', 'windows-registry', name));
  const layers = [
    [['Files', '', 'directory'], ['Files/Windows/System32/config/SOFTWARE', hive('base.hive')], ['Files/Windows/System32/config/SYSTEM', 'x'], ['Files/Windows/System32/kernel32.dll', 'MZ'],
      ['UtilityVM/Files/Windows/System32/config/SOFTWARE', hive('delta2.hive')], ['Files/Program Files/App/readme.txt', 'app']],
    [['Files/Windows/System32/config/.wh.SOFTWARE', ''], ['Files/Windows/System32/config/.wh.SYSTEM', ''], ['Hives/Software_Delta', hive('delta1.hive')], ['Hives/System_Delta', 'x']],
    [['Hives/Software_Delta', hive('delta2.hive')]],
  ];
  for (const format of ['docker-save', 'oci-layout']) {
    const { input } = await image(t, format, layers, { 'os.version': '10.0.17763.300' });
    const opened = await openArtifact(input); t.after(opened.cleanup);
    const [target] = opened.targets;
    assert.equal(fs.existsSync(path.join(target.root, 'Windows', 'System32', 'config', 'SOFTWARE')), false, 'whited out of the drive, as in a container');
    assert.ok(fs.existsSync(path.join(target.root, 'Program Files', 'App', 'readme.txt')));
    const inventory = await require('../lib/artifacts/scan').inventoryTarget(target, {});
    assert.deepEqual(inventory.distribution, { id: 'windows', versionId: '10.0.17763.300', codename: null, idLike: null, name: 'Windows Server 2019', versionSource: 'registry',
      productName: 'Windows Server 2019 Datacenter', installationType: 'Server Core', editionId: 'ServerDatacenter' }, format);
    assert.deepEqual(inventory.warnings, []);
    assert.deepEqual(inventory.metadata.systemDirectories, ['Windows']);
    assert.equal(inventory.metadata.windowsLayout.utilityVmEntries, 1);
    assert.equal(JSON.stringify(inventory).includes(os.tmpdir()), false, 'no temporary path in the inventory');
  }
});

test('paths of a Windows image keep one spelling: a later layer reaches an earlier entry under another letter case', async t => {
  const layers = [
    [['Files/App/package.json', 'v1'], ['Files/App/Keep.txt', 'keep'], ['Files/App/Old/data.bin', 'old'], ['Files/Users/Public/a.txt', 'a']],
    [['Files/APP/.wh.PACKAGE.JSON', ''], ['Files/app/KEEP.TXT', 'replaced'], ['Files/APP/copy.txt', '', 'link', 'Files/app/keep.TXT'],
      ['Files/app/OLD/.wh..wh..opq', ''], ['Files/App/old/new.bin', 'new'], ['Files/Documents', '', 'symlink', 'c:\\users\\PUBLIC', { 'MSWINDOWS.mountpoint': '1' }]],
  ];
  for (const format of ['docker-save', 'oci-layout']) {
    const { input } = await image(t, format, layers);
    const opened = await openArtifact(input); t.after(opened.cleanup);
    const root = opened.targets[0].root, list = dir => fs.readdirSync(path.join(root, dir)).sort();
    assert.deepEqual(fs.readdirSync(root).sort(), ['App', 'Documents', 'Users'], format);
    assert.deepEqual(list('App'), ['Keep.txt', 'Old', 'copy.txt']);
    assert.equal(fs.readFileSync(path.join(root, 'App', 'Keep.txt'), 'utf8'), 'replaced');
    assert.equal(fs.readFileSync(path.join(root, 'App', 'copy.txt'), 'utf8'), 'replaced');
    assert.deepEqual(list('App/Old'), ['new.bin']);
    assert.equal(fs.readFileSync(path.join(root, 'Documents', 'a.txt'), 'utf8'), 'a', 'the junction reaches Users/Public');
    assert.deepEqual(opened.targets[0].metadata.warnings, []);
  }
  // A Linux image keeps the case-sensitive names it was built with.
  const linux = await image(t, 'docker-save', [[['app/readme', 'a'], ['APP/README', 'b']]], { os: 'linux' });
  const opened = await openArtifact(linux.input); t.after(opened.cleanup);
  if (process.platform === 'linux') assert.deepEqual(fs.readdirSync(opened.targets[0].root).sort(), ['APP', 'app']);
});

test('a layer that writes a hive as a link is recorded as having replaced it; the hive is then read from the drive', async t => {
  const hive = name => fs.readFileSync(path.join(__dirname, 'fixtures', 'windows-registry', name));
  const layers = [
    [['Files/Windows/System32/config/SOFTWARE', hive('delta2.hive')], ['Files/Staged/SOFTWARE.new', hive('base.hive')]],
    [['Hives/Software_Delta', hive('delta2.hive')]],
    [['Files/Windows/System32/config/SOFTWARE', '', 'link', 'Files/Staged/SOFTWARE.new']],
    [['Hives/Software_Delta', hive('delta1.hive')]],
  ];
  const { input } = await image(t, 'docker-save', layers, { 'os.version': '10.0.17763.200' });
  const opened = await openArtifact(input); t.after(opened.cleanup);
  const [target] = opened.targets;
  assert.deepEqual(target.windowsRegistry.layers.map(l => [l.layer, Object.keys(l.hives), Object.entries(l.fullHives).map(([name, file]) => [name, typeof file])]),
    [[0, [], [['SOFTWARE', 'string']]], [1, ['Software_Delta'], []], [2, [], [['SOFTWARE', 'object']]], [3, ['Software_Delta'], []]]);
  // The base is the linked hive of layer 2; only the delta of layer 3 applies to it.
  const inventory = await require('../lib/artifacts/scan').inventoryTarget(target, {});
  assert.equal(inventory.distribution.versionId, '10.0.17763.200');
  assert.equal(inventory.distribution.versionSource, 'registry');
});

test('an index descriptor naming Windows over a Linux configuration does not make a Windows system', async t => {
  const entries = [[['etc/os-release', 'ID=debian\nVERSION_ID="12"\nVERSION_CODENAME=bookworm\n'], ['var/lib/dpkg/status', 'Package: apt\nStatus: install ok installed\nVersion: 2.6.1\nArchitecture: amd64\n\n'], ['Files/x', 'kept']]];
  const { input } = await image(t, 'oci-layout', entries, { os: 'linux' }, { os: 'windows', architecture: 'amd64', 'os.version': '10.0.17763.1' });
  const opened = await openArtifact(input); t.after(opened.cleanup);
  const [target] = opened.targets;
  assert.equal(target.windowsRegistry, undefined);
  assert.ok(fs.existsSync(path.join(target.root, 'Files', 'x')), 'extracted as the Linux image its configuration describes');
  const inventory = await require('../lib/artifacts/scan').inventoryTarget(target, {});
  assert.equal(inventory.distribution.id, 'debian');
  assert.deepEqual(inventory.packages.map(p => p.name), ['apt']);
});

test('a hard link into a part of the layer that is not extracted is left out with a warning, whatever that part', async t => {
  const { input } = await image(t, 'docker-save', [[['Bogus/x', 'x'], ['Files/hard', '', 'link', 'Bogus/x'], ['Files/kept.txt', 'kept']]]);
  const opened = await openArtifact(input); t.after(opened.cleanup);
  const [target] = opened.targets;
  assert.deepEqual(fs.readdirSync(target.root), ['kept.txt']);
  assert.equal(target.metadata.warnings.filter(w => /Skipped Windows hardlink Files\/hard to excluded target: Bogus\/x/.test(w)).length, 1);
  assert.equal(target.metadata.warnings.filter(w => /Skipped 1 unrecognized Windows layer entries/.test(w)).length, 1);
});

test('files hard-linked to the component store of Windows are files of Windows, as long as a layer does not replace them', async t => {
  const pe = Buffer.concat([Buffer.from('MZ'), Buffer.alloc(200)]);
  const layers = [
    [['Files/Windows/WinSxS/amd64_ado/msado15.dll', pe], ['Files/Program Files/Common Files/System/ado/msado15.dll', '', 'link', 'Files/Windows/WinSxS/amd64_ado/msado15.dll'],
      // The link can be written in either direction, and chained.
      ['Files/Program Files/Tools/first.dll', pe], ['Files/Windows/WinSxS/amd64_tools/first.dll', '', 'link', 'Files/Program Files/Tools/first.dll'],
      ['Files/Program Files/Tools/second.dll', '', 'link', 'Files/Program Files/Tools/first.dll'],
      ['Files/Program Files/Replaced/a.dll', '', 'link', 'Files/Windows/WinSxS/amd64_ado/msado15.dll'], ['Files/Program Files/Gone/b.dll', '', 'link', 'Files/Windows/WinSxS/amd64_ado/msado15.dll'],
      ['Files/Program Files/Emptied/c.dll', '', 'link', 'Files/Windows/WinSxS/amd64_ado/msado15.dll'], ['Files/App/own.dll', pe], ['Files/App/copy.dll', '', 'link', 'Files/App/own.dll']],
    [['Files/Program Files/Replaced/a.dll', pe], ['Files/Program Files/Gone/.wh.b.dll', ''], ['Files/Program Files/Emptied/.wh..wh..opq', ''], ['Files/Program Files/Emptied/d.dll', pe]],
  ];
  const { input } = await image(t, 'docker-save', layers);
  const opened = await openArtifact(input); t.after(opened.cleanup);
  const [target] = opened.targets;
  assert.deepEqual([...target.windowsSystemFiles].sort(), ['Program Files/Common Files/System/ado/msado15.dll', 'Program Files/Tools/first.dll', 'Program Files/Tools/second.dll']);
  assert.equal(JSON.stringify(target.metadata).includes('msado15'), false);
  const inventory = await require('../lib/artifacts/scan').inventoryTarget(target, {});
  assert.deepEqual(inventory.metadata.systemFiles, { componentStoreLinks: 3 });
  // What a layer wrote itself, and what never was a link to the store, stay listed.
  assert.deepEqual(inventory.deps.filter(d => d.ecosystem === 'binary').map(d => d.artifactPath).sort(), ['App/copy.dll', 'App/own.dll', 'Program Files/Emptied/d.dll', 'Program Files/Replaced/a.dll']);
  assert.equal(inventory.coverage.find(c => c.collector === 'native-binaries').count, 4);
});
