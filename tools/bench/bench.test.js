'use strict';

// These tests unpack archives they build themselves: the only case that runs without containers.
process.env.VIGIEVULN_BENCH_CONTAINER = 'off';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { execFileSync, spawnSync } = require('node:child_process');
const core = require('./core');
const acquisition = require('./acquire');
const runners = require('./runners');
const { normalize, canonicalize, compare } = require('./normalize');

// Fixture execution is injected explicitly; the production off switch never executes code.
const container = require('./container');
test.mock.method(container, 'enabled', () => true);
test.mock.method(container, 'wrap', (command, args) => ({ name: null, launcher: [command, args] }));
const DATA = core.ROOT;
const scratch = fs.mkdtempSync(core.mkdir(path.join(DATA, 'tests')) + '/review-');
test.after(() => fs.rmSync(scratch, { recursive: true, force: true }));

function archive(files) {
  const file = path.join(scratch, `fixture-${Math.random()}.tgz`);
  execFileSync('python3', ['-c', `import io,json,sys,tarfile
with tarfile.open(sys.argv[1], 'w:gz') as out:
 for name,body in json.loads(sys.argv[2]).items():
  data=body.encode(); member=tarfile.TarInfo(name); member.size=len(data)
  out.addfile(member,io.BytesIO(data))`, file, JSON.stringify(files)]);
  return fs.readFileSync(file);
}

test('review 1/9: validate and list run without acquisition or network', () => {
  const extra = path.join(__dirname, 'corpus.d');
  const files = [path.join(__dirname, 'corpus.json'), ...(fs.existsSync(extra) ? fs.readdirSync(extra).filter(f => f.endsWith('.json')).map(f => path.join(extra, f)) : [])];
  const expected = files.flatMap(file => JSON.parse(fs.readFileSync(file, 'utf8')).inputs);
  for (const option of ['--validate', '--list']) {
    const result = spawnSync(process.execPath, [path.join(__dirname, 'run.js'), option], { encoding: 'utf8' });
    assert.equal(result.status, 0, result.stderr);
    if (option === '--validate') assert.equal(JSON.parse(result.stdout).inputs, expected.length);
    else assert.deepEqual(result.stdout.trim().split('\n').map(line => line.split('\t')[0]).sort(), expected.map(i => i.id).sort());
  }
});

test('CMS corpus: WordPress expectations include every bundled theme at each pin', () => {
  // Versions read from wp-content/themes/<slug>/style.css at these WordPress/WordPress commits.
  // Keep this metadata check offline; the public source trees must only be scanned in the hardened bench.
  const themes = ['twentytwenty', 'twentytwentyone', 'twentytwentytwo',
    'twentytwentythree', 'twentytwentyfour', 'twentytwentyfive'];
  const pins = [
    ['cms-wordpress-714', 'db96f5eaa77a8d3e8eec8923a518fa2326f0d46a', ['3.3', '2.9', '2.2', '1.7', '1.6', '1.5']],
    ['cms-wordpress-671', 'bb644a4ddf341029fb6ec9051aa91067bab6ce59', ['2.8', '2.4', '1.9', '1.6', '1.3', '1.0']],
  ];
  const corpus = core.json(path.join(__dirname, 'corpus.d/cms.json'));
  for (const [id, commit, versions] of pins) {
    const input = corpus.inputs.find(input => input.id === id);
    assert.equal(input.commit, commit, `${id}: recheck the theme headers when repinning`);
    assert.equal(input.expect.components, 2 + themes.length, `${id}: core, Hello Dolly and all themes`);
    for (const [index, theme] of themes.entries()) {
      assert.ok(input.why.includes(`${theme} (${versions[index]})`), `${id}: document ${theme} and its version`);
    }
  }
});

for (const id of ['jffi-committed-jars', 'cassandra-jars-fixed']) {
  test(`binary corpus: ${id} activates embedded JAR inventory in auto mode`, async t => {
    const { detectCodecs } = require('../../lib/codecs');
    const { zipSync, strToU8 } = require('fflate');
    const input = core.json(path.join(__dirname, 'corpus.d/ecosystems.json')).inputs.find(i => i.id === id);
    assert.ok(input, id);
    t.mock.method(globalThis, 'fetch', async () => { throw Error('Fixture must stay offline'); });
    const tree = core.mkdir(path.join(scratch, id));
    // Synthetic layouts mirror the verified upstream paths; no upstream binaries are read.
    if (id === 'jffi-committed-jars') {
      fs.writeFileSync(path.join(tree, 'pom.xml'), '<project><modelVersion>4.0.0</modelVersion><groupId>bench.fixture</groupId><artifactId>root</artifactId><version>1</version></project>');
    }
    const jar = path.join(tree, 'lib', id === 'jffi-committed-jars' ? 'junit_4/junit-4.11.jar' : 'log4j-1.2.16.jar');
    core.mkdir(path.dirname(jar));
    const [group, name, version] = id === 'jffi-committed-jars' ? ['junit', 'junit', '4.11'] : ['log4j', 'log4j', '1.2.16'];
    fs.writeFileSync(jar, zipSync({ [`META-INF/maven/${group}/${name}/pom.properties`]:
      strToU8(`groupId=${group}\nartifactId=${name}\nversion=${version}\n`) }));
    const target = input.subdir ? path.join(tree, input.subdir) : tree;
    for (const [file, body] of Object.entries(input.overlay || {})) {
      core.mkdir(path.dirname(path.join(target, file)));
      fs.writeFileSync(path.join(target, file), body);
    }
    const codecs = await detectCodecs(target);
    assert.ok(codecs.some(codec => codec.id === 'maven'), 'Selected subtree must activate the Maven JAR collector');
    const records = [];
    for (const codec of codecs) records.push(...(await codec.collect(target, { srcRoot: target })).deps.values());
    assert.equal(records.length, 1, 'The activation POM must not supply dependency records');
    assert.equal(records[0].provenance, 'embedded');
    assert.equal(records[0].namespace, group);
    assert.equal(records[0].name, name);
    assert.equal(records[0].version, version);
    assert.deepEqual(records[0].manifestPaths, [path.relative(target, jar)]);
  });
}

test('systems corpus: Wolfi meets its minimum with distinct pinned images', () => {
  const { loadCorpus } = require('./run');
  const inputs = loadCorpus().inputs.filter(input => input.covers.includes('image-wolfi'));
  const row = core.json(path.join(__dirname, 'perimeter.json')).rows.find(row => row.id === 'image-wolfi');
  assert.ok(inputs.length >= row.minimum && inputs.length <= 4);
  assert.equal(new Set(inputs.map(input => input.digest)).size, inputs.length);
  assert.ok(inputs.every(input => input.platform === 'linux/amd64' && /^sha256:[a-f0-9]{64}$/.test(input.digest)));
  const systems = core.json(path.join(__dirname, 'corpus.d/systems.json')).inputs;
  assert.ok(systems.reduce((sum, input) => sum + input.downloadCeilingBytes, 0) < 2_000_000_000);
});

test('systems corpus: SUSE pairs a November 2026 build with a fixed old baseline', () => {
  const inputs = core.json(path.join(__dirname, 'corpus.d/systems.json')).inputs.filter(input => input.covers.includes('image-suse'));
  assert.ok(inputs.some(input => input.pin === 'fixed'));
  assert.ok(inputs.some(input => input.pin !== 'fixed' && /^2026-11-\d\d/.test(input.pinDate)));
});

test('file inputs validate, acquire pinned plain files and selected streams, and verify reuse', async t => {
  const { gzipSync } = require('node:zlib');
  const { validate } = require('./run');
  for (const packed of [false, true]) {
    const body = Buffer.from('{"bomFormat":"CycloneDX","components":[]}');
    const download = packed ? gzipSync(body) : body;
    const input = { id: 'review-file-' + process.pid + (packed ? '-gz' : '-plain'), kind: 'file', fileType: 'sbom',
      url: 'https://fixture.example/published.sbom', sha256: core.digest(download), filename: 'published.cdx.json',
      ...(packed ? { member: 'nested/published.cdx.json' } : {}), downloadCeilingBytes: 10000, expandedCeilingBytes: 10000,
      originUrl: 'https://fixture.example', licence: 'fixture', why: 'synthetic SBOM', covers: ['sbom'] };
    t.mock.method(require('./egress-proxy'), 'publicFetch', async () => new Response(download));
    const base = path.join(DATA, 'inputs', input.id);
    t.after(() => fs.rmSync(base, { recursive: true, force: true }));
    assert.equal(validate({ inputs: [input] }).inputs, 1);
    const receipt = await acquisition.file(input);
    assert.equal(receipt.identity, input.sha256);
    assert.equal(fs.readFileSync(receipt.path, 'utf8'), body.toString());
    assert.equal((await acquisition.file(input, { reuse: true })).path, receipt.path);
    fs.writeFileSync(receipt.path, 'tampered');
    await assert.rejects(acquisition.file(input, { reuse: true }), /hash inventory mismatch/);
    for (const change of [{ url: 'http://fixture.example/file' }, { sha256: 'unverified' }, { member: '../escape' },
      { filename: '../escape' }, { expandedCeilingBytes: 0 }]) assert.throws(() => acquisition.validateFile({ ...input, ...change }));
  }
});

test('file runners preserve SBOM routing and explicitly unsupported disk formats', () => {
  const input = { kind: 'file', fileType: 'sbom' }, target = path.join(scratch, 'published.cdx.json');
  const vv = runners.command('vigievuln', input, target, scratch, 'offline', process.execPath);
  assert.deepEqual(vv.args.slice(1, 4), ['system', 'scan', target]);
  assert.ok(vv.args.includes('--sbom')); assert.ok(vv.args.includes('--offline'));
  assert.equal(vv.raw, path.join(scratch, 'output/raw.json'));
  assert.equal(runners.command('trivy', input, target, scratch, 'recommended', 'trivy').args[0], 'sbom');
  assert.equal(runners.command('grype', input, target, scratch, 'recommended', 'grype').args[0], 'sbom:' + target);
  const osv = runners.command('osv-scanner', input, target, scratch, 'offline', 'osv-scanner');
  assert.deepEqual(osv.args.slice(-2), ['--lockfile', target]); assert.ok(!osv.args.includes('--recursive'));
  for (const tool of ['trivy', 'grype', 'osv-scanner']) {
    assert.equal(runners.unsupported(tool, input), null);
    assert.match(runners.unsupported(tool, { kind: 'file', fileType: 'disk', diskFormat: 'qcow2' }), /not supported/);
  }
  assert.equal(runners.unsupported('trivy', { kind: 'file', fileType: 'disk', diskFormat: 'vmdk-stream-optimized' }), null);
});

test('review 3: storage guard and all scanner writable paths use the required root', () => {
  assert.equal(core.ROOT, DATA);
  const env = core.environment('bench-test');
  for (const key of ['HOME', 'TMPDIR', 'TMP', 'TEMP', 'XDG_CACHE_HOME', 'XDG_CONFIG_HOME', 'TRIVY_CACHE_DIR', 'GRYPE_DB_CACHE_DIR']) {
    assert.ok(env[key].startsWith(DATA + '/'), key);
  }
  // Measure a stable fixture: other test workers and real scans can write to the data root concurrently.
  const stable = core.mkdir(path.join(scratch, 'usage'));
  fs.writeFileSync(path.join(stable, 'bytes'), 'storage fixture');
  const measure = (command, args, options) => execFileSync(command, [...args.slice(0, -1), stable], options);
  assert.equal(core.bytes(measure), Number(execFileSync('du', ['-sb', stable], { encoding: 'utf8' }).split(/\s/)[0]));
});

test('review 3: cache files deleted during measurement do not become storage-limit failures', () => {
  const vanished = () => { throw Object.assign(Error('du exited 1'), { status: 1,
    stdout: '42\tdata\n', stderr: "du: cannot access 'data/cache.json': No such file or directory\n" }); };
  assert.equal(core.bytes(vanished), 42);
  const inaccessible = () => { throw Object.assign(Error('du exited 1'), { status: 1,
    stdout: '42\tdata\n', stderr: "du: cannot read directory 'data': Permission denied\n" }); };
  assert.throws(() => core.bytes(inaccessible));
});

test('review 3: mass cache cleanup cannot overflow the storage measurement buffer', () => {
  const bin = core.mkdir(path.join(scratch, 'fake-bin'));
  const fake = path.join(bin, 'du');
  fs.writeFileSync(fake, '#!/usr/bin/python3\nimport sys\nfor _ in range(20000):\n sys.stderr.write("du: cannot access \'data/" + "x"*200 + "\': No such file or directory\\n")\nprint("42\\tdata")\nsys.exit(1)\n');
  fs.chmodSync(fake, 0o700);
  const measure = (command, args, options) => execFileSync(command, args, { ...options,
    env: { ...options.env, PATH: bin + ':/usr/bin:/bin' } });
  let size;
  try { size = core.bytes(measure); } catch (error) { assert.fail(`Storage measurement aborted: ${error.code}`); }
  assert.equal(size, 42);
  fs.writeFileSync(fake, '#!/bin/sh\necho "du: cannot read directory: Permission denied" >&2\necho "42 data"\nexit 1\n');
  assert.throws(() => core.bytes(measure));
});

test('review 1/6: acquisition honours subtree and overlay, verifies reuse and checksums', async t => {
  const body = archive({ 'upstream/selected/gradle.lockfile': 'org.example:library:1.0=runtimeClasspath\n',
    'upstream/pom.xml': 'original', 'upstream/outside/package.json': '{}' });
  t.mock.method(require('./egress-proxy'), 'publicFetch', async () => new Response(body));
  const id = 'review-fixture-' + process.pid;
  const base = path.join(DATA, 'inputs', id);
  t.after(() => fs.rmSync(base, { recursive: true, force: true }));
  const input = { id, kind: 'source', repository: 'public/fixture', commit: 'a'.repeat(40),
    downloadCeilingBytes: 100000, expandedCeilingBytes: 100000, subdir: 'selected',
    archiveSha256: core.digest(body), overlay: { 'pom.xml': '<project><parent>private</parent></project>' } };
  const result = await acquisition.source(input, {});
  assert.equal(path.basename(result.path), 'selected');
  assert.equal(fs.readFileSync(path.join(result.path, 'pom.xml'), 'utf8'), input.overlay['pom.xml']);
  assert.ok(fs.existsSync(path.join(result.path, 'gradle.lockfile')));
  assert.equal(fs.existsSync(path.join(result.path, 'outside')), false);
  assert.equal(result.provenance.sha256, core.digest(body));
  assert.equal((await acquisition.source(input, { reuse: true })).path, result.path);
  fs.writeFileSync(path.join(result.path, 'extra.txt'), 'unexpected');
  await assert.rejects(acquisition.source(input, { reuse: true }), /hash|inventory/i);
  await assert.rejects(acquisition.download('https://example.test/fixture', path.join(scratch, 'bad.tgz'),
    { maxBytes: 100000, expected: '0'.repeat(64) }), /checksum/i);
  await assert.rejects(acquisition.download('https://example.test/fixture', path.join(scratch, 'oversize.tgz'),
    { maxBytes: 1 }), /size/i);
  assert.throws(() => acquisition.safePath('../escape'), /unsafe/i);
});

test('review 7: official-release fallback installs and verifies an extracted executable', async t => {
  const body = '#!/bin/sh\necho "Version: review-fixture"\n';
  const packed = archive({ trivy: body });
  const original = runners.TOOLS.trivy;
  runners.TOOLS.trivy = { version: 'review-fixture', repository: 'aquasecurity/trivy',
    asset: `review-fixture-${process.pid}.tgz`, archiveSha256: core.digest(packed), sha256: core.digest(body) };
  const install = path.join(DATA, 'tools/trivy-review-fixture');
  t.after(() => {
    runners.TOOLS.trivy = original;
    fs.rmSync(install, { recursive: true, force: true });
    fs.rmSync(path.join(DATA, 'downloads', `review-fixture-${process.pid}.tgz`), { force: true });
  });
  let url;
  t.mock.method(require('./egress-proxy'), 'publicFetch', async value => { url = value; return new Response(packed); });
  const result = await runners.setup('trivy', { runDir: scratch, legacyDir: path.join(scratch, 'no-legacy') });
  assert.match(url, /^https:\/\/github.com\/aquasecurity\/trivy\/releases\/download\//);
  assert.equal(await core.hashFile(result.executable), core.digest(body));
  assert.match(result.versionOutput, /review-fixture/);
});

test('review 1/4: image acquisition fetches the digest and emits a verifiable OCI archive', async t => {
  const config = Buffer.from(JSON.stringify({ architecture: 'amd64', os: 'linux', rootfs: { type: 'layers', diff_ids: [] } }));
  const configDigest = 'sha256:' + core.digest(config);
  const manifest = Buffer.from(JSON.stringify({ schemaVersion: 2, mediaType: 'application/vnd.oci.image.manifest.v1+json',
    config: { mediaType: 'application/vnd.oci.image.config.v1+json', digest: configDigest, size: config.length }, layers: [] }));
  const manifestDigest = 'sha256:' + core.digest(manifest);
  const requests = [];
  t.mock.method(require('./egress-proxy'), 'publicFetch', async url => {
    requests.push(url);
    return new Response(url.includes('/blobs/') ? config : manifest);
  });
  const id = 'review-image-' + process.pid;
  const base = path.join(DATA, 'inputs', id);
  t.after(() => fs.rmSync(base, { recursive: true, force: true }));
  const result = await acquisition.image({ id, kind: 'image', registry: 'registry.example.test', repository: 'public/image',
    digest: manifestDigest, platform: 'linux/amd64', sizeBytes: config.length }, {});
  assert.ok(requests.some(url => url.endsWith('/manifests/' + encodeURIComponent(manifestDigest))));
  assert.equal(result.provenance.digest, manifestDigest);
  assert.equal(result.hashes['image.tar'], await core.hashFile(result.path));
  const members = execFileSync('tar', ['-tf', result.path], { encoding: 'utf8' });
  assert.match(members, /^oci-layout$/m);
  assert.match(members, /^index.json$/m);
  assert.doesNotMatch(members, /^\.\//m);
  const docker = JSON.parse(execFileSync('tar', ['-xOf', path.join(base, 'docker.tar'), 'manifest.json'], { encoding: 'utf8' }));
  assert.equal(docker[0].Config, 'blobs/sha256/' + core.digest(config));
  assert.deepEqual(docker[0].Layers, []);
});

test('review 4: image runners use their supported acquired representation', () => {
  const input = { kind: 'image' }, target = path.join(scratch, 'image.tar');
  const grype = runners.command('grype', input, target, scratch, 'recommended', 'grype');
  assert.equal(grype.args[0], `oci-archive:${target}`);
  for (const [tool, expected] of [['trivy', path.join(scratch, 'oci')], ['osv-scanner', path.join(scratch, 'docker.tar')], ['vigievuln', target]]) {
    assert.ok(runners.command(tool, input, target, scratch, 'recommended', tool).args.includes(expected));
  }
});

test('review 2: OSV database preparation satisfies its offline-mode requirement', () => {
  const cmd = runners.command('osv-scanner', { kind: 'source' }, scratch, scratch, 'prepare', 'osv-scanner');
  assert.ok(cmd.args.includes('--download-offline-databases'));
  assert.ok(cmd.args.includes('--offline'));
});

test('review 2: the source lane uses the real CLI option parser and isolated outputs', () => {
  const target = core.mkdir(path.join(scratch, 'empty-source'));
  const dir = core.mkdir(path.join(scratch, 'source-probe'));
  const cmd = runners.command('vigievuln', { kind: 'source' }, target, dir, 'offline', process.execPath);
  assert.equal(cmd.args[1], 'scan');
  assert.ok(cmd.args.includes(target));
  assert.ok(cmd.args.includes('--offline'));
  assert.equal(cmd.raw, path.join(dir, 'output/raw.json'));
  assert.equal(cmd.args[cmd.args.indexOf('--report-output') + 1], path.join(dir, 'output'));
  // Evaluate only the trusted CLI's option declarations, never its scan/startup body.
  const cli = path.join(core.REPO, 'vigievuln.js'), source = fs.readFileSync(cli, 'utf8');
  const start = source.indexOf('\nprogram\n'), end = source.indexOf('\n// The -d / -a vocabularies', start);
  assert.ok(start >= 0 && end > start, 'CLI option declaration boundaries must exist');
  const { Command } = require('commander');
  const program = new Command().exitOverride().configureOutput({ writeOut() {}, writeErr() {} });
  require('node:vm').runInNewContext(source.slice(start, end), {
    program, require: require('node:module').createRequire(cli), pkg: require('../../package.json'),
    USAGE: '', TITLE_LINE: '', chalk: { cyan: text => text }
  });
  const { routeArguments } = require('../../lib/cli-command-routing');
  const parse = args => program.parse(routeArguments(args).args, { from: 'user' });
  assert.doesNotThrow(() => parse(cmd.args.slice(1)));
  assert.equal(program.opts().offline, true);
  assert.equal(program.opts().src, target);
  assert.equal(program.opts().reportJson, cmd.raw);
  assert.equal(program.opts().reportSbom, cmd.inventory);
  assert.throws(() => parse(cmd.args.slice(1).map(arg => arg === '--report-json' ? '--obsolete-report-json' : arg)),
    /unknown option.*obsolete-report-json/);
});

function difference() {
  const input = { id: 'fixture', kind: 'source' };
  const vv = normalize('vigievuln', { schema: 'fad-findings/1', cve: [
    { id: 'CVE-2025-1234', dep: { ecosystem: 'pypi', coord: 'example', version: '1' } }], summary: { scanReliable: true } }, { components: [] }, input);
  const ref = normalize('trivy', { SchemaVersion: 2, ArtifactName: 'fixture', Results: [] }, null, input);
  return [vv, ref];
}

test('review 2: known first-run limits remain visible in both report formats', () => {
  const { render } = require('./report');
  const note = 'RPM publisher namespaces are not reconciled; UBI differences need review.';
  const docs = difference();
  const dir = path.join(scratch, 'report');
  render({ id: 'fixture', inputs: [{ id: 'fixture' }], modes: ['recommended'], notes: [note] },
    docs.map(normalized => ({ input: 'fixture', mode: 'recommended', tool: normalized.tool, status: 'completed', normalized })),
    [], { verdicts: {} }, dir);
  for (const file of ['report.md', 'report.html']) assert.ok(fs.readFileSync(path.join(dir, file), 'utf8').includes(note));
});

test('review 5: shipped adjudication schema is read and a verdict survives report replay', () => {
  const { loadAdjudication } = require('./run');
  const template = core.json(path.join(__dirname, 'adjudication.json'));
  assert.ok(template.verdicts);
  const docs = difference(), statuses = { vigievuln: 'completed', trivy: 'completed' };
  const id = compare(docs, statuses).differences[0].id;
  template.verdicts[id] = { verdict: 'indeterminate', reviewer: 'fixture', rationale: 'Regression fixture' };
  const file = path.join(scratch, 'adjudication.json');
  core.write(file, template);
  assert.deepEqual(compare(docs, statuses, loadAdjudication(file)).differences[0].verdict, template.verdicts[id]);
  core.write(file, { decisions: { [id]: template.verdicts[id] } });
  assert.throws(() => loadAdjudication(file), /verdicts/);
});

test('review 8: Trivy python and jar without PURLs do not create two false differences', () => {
  for (const [type, ecosystem, name] of [['python', 'pypi', 'example'], ['jar', 'maven', 'org.example:library']]) {
    const input = { id: 'fixture', kind: 'source' };
    const vv = normalize('vigievuln', { schema: 'fad-findings/1', cve: [{ id: 'CVE-2025-1234', dep: { ecosystem, coord: name, version: '1' } }] }, { components: [] }, input);
    const ref = normalize('trivy', { SchemaVersion: 2, ArtifactName: 'fixture', Results: [{ Type: type,
      Packages: [{ Name: name, Version: '1' }], Vulnerabilities: [{ PkgName: name, InstalledVersion: '1', VulnerabilityID: 'CVE-2025-1234' }] }] }, null, input);
    const result = compare(canonicalize([vv, ref]).documents, { vigievuln: 'completed', trivy: 'completed' });
    assert.equal(result.commonAll, 1);
    assert.equal(result.onlyVigieVuln, 0);
    assert.equal(result.missedByVigieVuln, 0);
  }
});

test('review 10: obsolete competing entry points are absent; extraction is reachable', () => {
  for (const file of ['common.js', 'pin.js', 'tools.json']) assert.equal(fs.existsSync(path.join(__dirname, file)), false, file);
  assert.match(fs.readFileSync(path.join(__dirname, 'acquire.js'), 'utf8'), /extract\.py/);
});

// Comparison rules added after reading the first run: each of these made VigieVuln look as if it missed findings it reports.
{
  const { normalize: norm, canonicalize: canon, compare: cmp } = require('./normalize');
  const image = { id: 'img', kind: 'image', system: 'redhat', platform: 'linux/amd64' }, source = { id: 'src', kind: 'source' };
  const vv = (cve, components = []) => norm('vigievuln', { schema: 'fad-findings/1', cve, summary: { scanReliable: true } }, { components }, cve[0]?.dep?.packageType ? image : source);
  const osv = (input, packages) => norm('osv-scanner', { results: [{ source: { path: 'x' }, packages }] }, null, input);
  const result = (documents, statuses = {}) => cmp(canon(documents).documents, { vigievuln: 'completed', 'osv-scanner': 'completed', trivy: 'completed', ...statuses });

  test('findings meet through any shared identifier, a Go or Composer "v" prefix and a distribution CVE prefix', () => {
    const own = vv([
      { id: 'CVE-2026-4867', aliases: ['CVE-2024-45296', 'GHSA-9wv6-86v2-598j'], dep: { purl: 'pkg:npm/path-to-regexp@0.1.7' } },
      { id: 'CVE-2024-1', aliases: [], dep: { purl: 'pkg:golang/golang.org/x/net@0.1.0' } },
      { id: 'CVE-2024-2', aliases: [], dep: { purl: 'pkg:composer/twig/twig@3.3.10' } }]);
    const theirs = osv(source, [
      { package: { name: 'path-to-regexp', version: '0.1.7', ecosystem: 'npm' }, vulnerabilities: [{ id: 'GHSA-9wv6-86v2-598j', aliases: ['CVE-2024-45296'] }] },
      { package: { name: 'golang.org/x/net', version: 'v0.1.0', ecosystem: 'Go' }, vulnerabilities: [{ id: 'GO-2024-1', aliases: ['CVE-2024-1'] }] },
      { package: { name: 'twig/twig', version: 'v3.3.10', ecosystem: 'Packagist' }, vulnerabilities: [{ id: 'DEBIAN-CVE-2024-2', aliases: [] }] }]);
    const r = result([own, theirs]);
    assert.deepEqual([r.common, r.onlyVigieVuln, r.missedByVigieVuln], [3, 0, 0]);
  });

  test('an erratum that lists its CVE states them; one that does not is counted apart, never as a miss', () => {
    const dep = { coord: 'openssl-libs', version: '1:3.2.2-6.el9', purl: 'pkg:rpm/rhel/openssl-libs@1%3A3.2.2-6.el9', packageType: 'rpm' };
    const own = vv([{ id: 'RHSA-2026:1473', aliases: [], upstream: ['CVE-2025-1', 'CVE-2025-2'], dep }]);
    const trivy = norm('trivy', { SchemaVersion: 2, ArtifactName: 'x', Results: [{ Type: 'redhat', Target: 't', Packages: [], Vulnerabilities: [
      { VulnerabilityID: 'CVE-2025-1', PkgName: 'openssl-libs', InstalledVersion: '1:3.2.2-6.el9', PkgIdentifier: { PURL: 'pkg:rpm/redhat/openssl-libs@1%3A3.2.2-6.el9' } },
      { VulnerabilityID: 'CVE-2025-2', PkgName: 'openssl-libs', InstalledVersion: '1:3.2.2-6.el9', PkgIdentifier: { PURL: 'pkg:rpm/redhat/openssl-libs@1%3A3.2.2-6.el9' } },
      { VulnerabilityID: 'TEMP-0000-ABCDEF', PkgName: 'openssl-libs', InstalledVersion: '1:3.2.2-6.el9', PkgIdentifier: { PURL: 'pkg:rpm/redhat/openssl-libs@1%3A3.2.2-6.el9' } }] }] }, null, image);
    const r = result([own, trivy]);
    assert.deepEqual([r.common, r.onlyVigieVuln, r.missedByVigieVuln, r.errata.trivy], [2, 0, 0, 1]);
  });

  test('an erratum states only the CVEs it lists for the package, not those its release does not have', () => {
    // USN-8702-1 on Ubuntu 24.04: CVE-2026-3184 "only affected Ubuntu 26.04 LTS"; VigieVuln lists it apart.
    const dep = { coord: 'bsdutils', version: '1:2.39.3-9ubuntu6.3', purl: 'pkg:deb/ubuntu/bsdutils@1%3A2.39.3-9ubuntu6.3', packageType: 'deb' };
    const own = vv([{ id: 'USN-8702-1', aliases: [], upstream: ['CVE-2026-13595', 'UBUNTU-CVE-2026-13595'], upstreamOmitted: ['CVE-2026-3184'], dep }]);
    const trivy = norm('trivy', { SchemaVersion: 2, ArtifactName: 'x', Results: [{ Type: 'ubuntu', Target: 't', Packages: [], Vulnerabilities: [
      { VulnerabilityID: 'CVE-2026-13595', PkgName: 'bsdutils', InstalledVersion: '1:2.39.3-9ubuntu6.3', PkgIdentifier: { PURL: 'pkg:deb/ubuntu/bsdutils@1%3A2.39.3-9ubuntu6.3' } }] }] }, null, image);
    const r = result([own, trivy]);
    assert.deepEqual([r.common, r.onlyVigieVuln, r.missedByVigieVuln], [1, 0, 0]);
  });

  test('a status stated once for a source package is read for each installed package it names', () => {
    const dep = { coord: 'glibc', version: '2.34-1.el9', purl: 'pkg:rpm/rhel/glibc@2.34-1.el9', packageType: 'rpm' };
    const own = vv([{ id: 'CVE-2026-9', aliases: [], distributionStatus: { state: 'Affected', packages: ['glibc', 'glibc-common'] }, dep }],
      [{ name: 'glibc', version: '2.34-1.el9', purl: 'pkg:rpm/rhel/glibc@2.34-1.el9' }, { name: 'glibc-common', version: '2.34-1.el9', purl: 'pkg:rpm/rhel/glibc-common@2.34-1.el9' }]);
    const theirs = osv(image, ['glibc', 'glibc-common'].map(name => ({ package: { name, version: '2.34-1.el9', ecosystem: 'Red Hat' }, vulnerabilities: [{ id: 'CVE-2026-9' }] })));
    // OSV-Scanner's ecosystem label is not a package type: give it the same identity through its PURL-less name.
    for (const f of [...theirs.findings, ...theirs.components]) f.ecosystem = 'rpm';
    const r = result([own, theirs]);
    assert.deepEqual([r.common, r.missedByVigieVuln], [2, 0]);
  });

  test('a finding VigieVuln sets aside (older kernel, distribution-dismissed, other origin) is noted with its status, never missed', () => {
    const deb = { id: 'deb', kind: 'image', system: 'debian', platform: 'linux/amd64' };
    const dep = (name, version) => ({ coord: name, version, purl: `pkg:deb/debian/${name}@${version}`, packageType: 'deb', ecosystem: 'system' });
    const own = norm('vigievuln', { schema: 'fad-findings/1', summary: { scanReliable: true }, cve: [
      { id: 'CVE-2026-1', aliases: [], dep: dep('linux-image-6.1.0-9-amd64', '6.1.38-1'), suppressed: true, suppressionStatus: 'kernel-not-running',
        suppressedReason: 'Kernel image installed beside the one that runs: no exposure while it does not run (remove it).' },
      { id: 'CVE-2026-2', aliases: ['GHSA-aaaa-bbbb-cccc'], dep: dep('libtiff6', '4.5.0-6'), suppressed: true, suppressionStatus: 'distribution-dismissed',
        suppressedReason: 'debian rates it "unimportant": no security impact for the distribution (shown with --include-minor).',
        distributionStatus: { state: 'open', packages: ['libtiff6', 'libtiffxx6'] } },
      { id: 'CVE-2026-3', aliases: [], dep: dep('nginx', '1.27.0-1~bookworm'), suppressed: true, suppressionStatus: 'other-origin-undecided',
        suppressedReason: 'From another archive (nginx.org): the distribution\'s record does not decide this version and no upstream range does.' },
      { id: 'CVE-2026-4', aliases: [], dep: dep('openssl', '3.0.15-1') }] },
    { components: [{ name: 'libtiffxx6', version: '4.5.0-6', purl: 'pkg:deb/debian/libtiffxx6@4.5.0-6' }] }, deb);
    assert.deepEqual(own.findings.map(f => f.identifier), ['CVE-2026-4']);
    assert.deepEqual(own.observations.map(o => [o.component, o.identifier, o.status]), [
      ['linux-image-6.1.0-9-amd64', 'CVE-2026-1', 'kernel-not-running'], ['libtiff6', 'CVE-2026-2', 'distribution-dismissed'],
      ['libtiff6', 'GHSA-aaaa-bbbb-cccc', 'distribution-dismissed'], ['libtiffxx6', 'CVE-2026-2', 'distribution-dismissed'],
      ['libtiffxx6', 'GHSA-aaaa-bbbb-cccc', 'distribution-dismissed'], ['nginx', 'CVE-2026-3', 'other-origin-undecided']]);
    const trivy = norm('trivy', { SchemaVersion: 2, ArtifactName: 'x', Results: [{ Type: 'debian', Target: 't', Packages: [], Vulnerabilities: [
      ['linux-image-6.1.0-9-amd64', '6.1.38-1', 'CVE-2026-1'], ['libtiff6', '4.5.0-6', 'CVE-2026-2'], ['libtiffxx6', '4.5.0-6', 'CVE-2026-2'],
      ['nginx', '1.27.0-1~bookworm', 'CVE-2026-3'], ['openssl', '3.0.15-1', 'CVE-2026-4']]
      .map(([name, version, id]) => ({ VulnerabilityID: id, PkgName: name, InstalledVersion: version, PkgIdentifier: { PURL: `pkg:deb/debian/${name}@${version}` } })) }] }, null, deb);
    const r = cmp(canon([own, trivy]).documents, { vigievuln: 'completed', trivy: 'completed' });
    assert.deepEqual([r.common, r.missedByVigieVuln, r.absentNoted, r.absentOneReference], [1, 4, 4, 0]);
    const noted = r.differences.find(d => d.component === 'nginx').notedByVigieVuln;
    assert.equal(noted.status, 'other-origin-undecided');
    assert.match(noted.reason, /another archive/);
  });

  test('a Go standard library advisory set aside for its absent functions is noted, under each of its identifiers', () => {
    const img = { id: 'redis', kind: 'image', system: 'debian', platform: 'linux/amd64' };
    const own = norm('vigievuln', { schema: 'fad-findings/1', cve: [], summary: { scanReliable: true }, warnings: [{ type: 'go-functions-absent', severity: 'info', items: [
      { id: 'GO-2022-0525 · usr/local/bin/gosu (Go 1.18.2)', advisory: 'GO-2022-0525', aliases: ['CVE-2022-1705'], detail: 'net/http is not in the binary.',
        component: { coord: 'stdlib', version: 'v1.18.2', purl: 'pkg:golang/stdlib@v1.18.2', ecosystem: 'go' } }, { id: 'no component' }] }] }, null, img);
    assert.deepEqual(own.observations.map(o => [o.component, o.version, o.identifier, o.code]),
      [['stdlib', '1.18.2', 'GO-2022-0525', 'go-functions-absent'], ['stdlib', '1.18.2', 'CVE-2022-1705', 'go-functions-absent']]);
    assert.equal(own.observations[0].detail, 'net/http is not in the binary.');
  });

  test('the CVEs an erratum lists that the release does not have are noted for the component', () => {
    const img = { id: 'ubuntu', kind: 'image', system: 'ubuntu', platform: 'linux/amd64' };
    const dep = { name: 'bsdutils', version: '2.39.3', purl: 'pkg:deb/ubuntu/bsdutils@2.39.3' };
    const own = norm('vigievuln', { schema: 'fad-findings/1', summary: { scanReliable: true },
      cve: [{ id: 'CVE-2026-1', aliases: [], dep, upstreamOmitted: ['CVE-2026-3184'] }] }, null, img);
    assert.deepEqual(own.observations.map(o => [o.component, o.identifier, o.code]), [['bsdutils', 'CVE-2026-3184', 'erratum-cve-other-release']]);
  });

  test('a finding the references read only from a test fixture VigieVuln did not read is noted; one read elsewhere too is not', () => {
    const src = { id: 'poetry', kind: 'source' };
    const own = norm('vigievuln', { schema: 'fad-findings/1', cve: [], summary: { scanReliable: true },
      excludedDirs: [{ dir: 'tests/fixtures', type: 'test-fixture', manifests: ['tests/fixtures/a/poetry.lock'] }, { dir: 'node_modules', type: 'default' }],
      provenance: { notices: [{ type: 'go-functions-absent', items: [{ advisory: 'GO-1', aliases: [], component: { coord: 'stdlib', version: 'v1.2.3', ecosystem: 'go' } }] }] } }, null, src);
    assert.deepEqual(own.fixtureDirs, ['tests/fixtures']);
    assert.deepEqual(own.observations.map(o => [o.component, o.identifier, o.code]), [['stdlib', 'GO-1', 'go-functions-absent']]);
    const pkg = (name, path) => ({ package: { name, version: '1.0.0', ecosystem: 'PyPI' }, vulnerabilities: [{ id: `CVE-2026-${name.length}` }], path });
    const theirs = norm('osv-scanner', { results: [
      { source: { path: '/bench/data/inputs/poetry/tree/tests/fixtures/a/poetry.lock', type: 'lockfile' }, packages: [pkg('certifi')] },
      { source: { path: '/bench/data/inputs/poetry/tree/poetry.lock', type: 'lockfile' }, packages: [pkg('requests')] }] }, null, src);
    const r = cmp(canon([own, theirs]).documents, { vigievuln: 'completed', 'osv-scanner': 'completed' });
    const fixture = r.differences.find(d => d.component === 'certifi'), project = r.differences.find(d => d.component === 'requests');
    assert.equal(fixture?.notedByVigieVuln?.code, 'test-fixture', JSON.stringify(fixture));
    assert.match(fixture.notedByVigieVuln.reason, /test fixture directory/);
    assert.equal(project?.notedByVigieVuln, undefined);
  });

  test('what is absent from VigieVuln is split: noted with its reason, reported by one reference, by several', () => {
    const deb = { id: 'deb', kind: 'image', system: 'debian', platform: 'linux/amd64' };
    const headers = { name: 'linux-libc-dev', version: '6.1.115-1', ecosystem: 'system', packageType: 'deb' };
    const own = norm('vigievuln', { schema: 'fad-findings/1', cve: [], summary: { scanReliable: true }, artifacts: [{ advisoryObservations: [
      { dep: headers, cveId: 'CVE-2023-1', status: 'source-package-only', reason: 'Kernel headers.', evidence: { code: 'kernel-headers-source-association' } },
      { id: 'CVE-2023-2', status: 'unknown', source: 'tracker', packages: ['busybox', 'not-installed'] }, { status: 'unknown' }] }] },
    { components: [{ name: 'busybox', version: '1.35.0-r13', purl: 'pkg:deb/debian/busybox@1.35.0-r13' }] }, deb);
    assert.deepEqual(own.observations.map(o => [o.component, o.version, o.identifier, o.code]),
      [['linux-libc-dev', '6.1.115-1', 'CVE-2023-1', 'kernel-headers-source-association'], ['busybox', '1.35.0-r13', 'CVE-2023-2', null]]);
    const report = (tool, ids) => norm('trivy', { SchemaVersion: 2, ArtifactName: 'x', Results: [{ Type: 'debian', Target: 't', Packages: [],
      Vulnerabilities: ids.map(([name, version, id]) => ({ VulnerabilityID: id, PkgName: name, InstalledVersion: version })) }] }, null, deb);
    const trivy = report('trivy', [['linux-libc-dev', '6.1.115-1', 'DEBIAN-CVE-2023-1'], ['busybox', '1.35.0-r13', 'CVE-2023-2'],
      ['busybox', '1.35.0-r13', 'CVE-2023-3'], ['busybox', '1.35.0-r13', 'CVE-2023-4']]);
    const second = { ...report('trivy', [['busybox', '1.35.0-r13', 'CVE-2023-4']]), tool: 'grype' };
    for (const f of second.findings) f.tool = 'grype';
    const r = cmp(canon([own, trivy, second]).documents, { vigievuln: 'completed', trivy: 'completed', grype: 'completed' });
    assert.deepEqual([r.missedByVigieVuln, r.absentNoted, r.absentOneReference, r.absentSeveralReferences, r.missedByAllReferences], [4, 2, 1, 1, 1]);
    assert.deepEqual(r.references, ['trivy', 'grype']);
    const noted = r.differences.find(d => d.identifier === 'CVE-2023-1');
    assert.deepEqual(noted.notedByVigieVuln, { status: 'source-package-only', code: 'kernel-headers-source-association', reason: 'Kernel headers.', source: null });
    assert.equal(r.differences.find(d => d.identifier === 'CVE-2023-3').notedByVigieVuln, undefined);
    // A finding VigieVuln reports is common whatever it also noted; a report without observations splits in two parts only.
    const plain = result([vv([]), osv(source, [{ package: { name: 'a', version: '1.0.0', ecosystem: 'npm' }, vulnerabilities: [{ id: 'CVE-2024-3' }] }])]);
    assert.deepEqual([plain.absentNoted, plain.absentOneReference, plain.absentSeveralReferences], [0, 1, 0]);
  });

  test('the agreement measure counts what two references or more report, errata apart, and what VigieVuln reports of it', () => {
    const { agreement } = require('./report');
    const finding = (component, identifier, extra = {}) => ({ input: 'i', target: 'source-tree', ecosystem: 'npm', component, version: '1', identifier, ...extra });
    const docs = [
      { tool: 'vigievuln', findings: [finding('a', 'CVE-1'), finding('c', 'CVE-3')] },
      { tool: 'trivy', findings: [finding('a', 'CVE-1'), finding('c', 'CVE-3'), finding('d', 'DLA-1', { erratum: true })] },
      { tool: 'grype', findings: [finding('a', 'CVE-1'), finding('b', 'CVE-2'), finding('d', 'DLA-1', { erratum: true })] },
      { tool: 'osv-scanner', findings: [finding('b', 'CVE-2')] }];
    const all = { vigievuln: 'partial', trivy: 'completed', grype: 'completed', 'osv-scanner': 'completed' };
    assert.deepEqual(agreement(docs, all), { references: ['trivy', 'grype', 'osv-scanner'], vigievulnReport: true, agreed: 2, reported: 1 });
    // A VigieVuln scan that failed counts against it; a reference that did not complete does not take part.
    assert.deepEqual(agreement(docs, { ...all, vigievuln: 'failed' }), { references: ['trivy', 'grype', 'osv-scanner'], vigievulnReport: false, agreed: 2, reported: 0 });
    assert.deepEqual(agreement(docs, { ...all, grype: 'partial' }), { references: ['trivy', 'osv-scanner'], vigievulnReport: true, agreed: 0, reported: 0 });
    assert.equal(agreement(docs, { ...all, grype: 'failed', 'osv-scanner': 'empty-inventory' }), null);
  });

  test('a difference reviewed as a reference error is not counted as missed and is listed with its rationale', () => {
    const { summarize } = require('./summary');
    const input = { id: 'rocky', kind: 'image', repository: 'library/rocky', tag: '9', digest: 'sha256:' + 'c'.repeat(64) };
    const listed = tool => ({ tool, cause: 'inventoried, advisory not reported' });
    const differences = [
      { id: 'a'.repeat(64), direction: 'missedByVigieVuln', component: 'libcap', version: '2.48-10.el9_7.1', identifier: 'CVE-2026-4878', present: ['grype', 'osv-scanner'], causes: [listed('vigievuln')],
        verdict: { verdict: 'not-affected', rationale: 'The installed build is the fixed one (RHSA-2026:12441).' } },
      { id: 'b'.repeat(64), direction: 'missedByVigieVuln', component: 'zlib', version: '1', identifier: 'CVE-2026-9', present: ['grype', 'osv-scanner'], causes: [listed('vigievuln')], verdict: { verdict: 'unreviewed' } }];
    const text = summarize({ run: { id: 'run', startedAt: '2026-12-15T00:00:00Z', inputs: [input], modes: ['recommended'], worktree: { head: 'c'.repeat(40), status: '' }, versions: {} },
      perimeter: [{ id: 'images', label: 'Images', inputs: ['rocky'], proven: true }],
      rows: [{ input: 'rocky', mode: 'recommended', comparable: true, statuses: { vigievuln: 'completed', trivy: 'completed', grype: 'completed', 'osv-scanner': 'completed' },
        inventories: [{ tool: 'vigievuln', canonicalCount: 10 }, { tool: 'trivy', canonicalCount: 8 }, { tool: 'grype', canonicalCount: 12 }, { tool: 'osv-scanner', canonicalCount: 12 }],
        agreement: { references: ['trivy', 'grype', 'osv-scanner'], vigievulnReport: true, agreed: 10, reported: 8 }, onlyVigieVuln: 0, differences }],
      baseline: [], verdict: { exitCode: 0, reasons: [] } });
    assert.match(text, /VigieVuln \*\*misses \[1\]\(#missed-by-vigievuln\)\*\*\./);
    assert.match(text, /It reports 8 of them \(80(?:\.0)?%\), and does not report \[1\]\(#reviewed-references-wrong\)/);
    assert.match(text, /## Reviewed: the references are wrong[\s\S]*libcap 2\.48-10\.el9&#95;7\.1 \| CVE-2026-4878 \| Grype and OSV-Scanner \| not-affected \| The installed build is the fixed one/);
    assert.match(text, /## Missed by VigieVuln[\s\S]*zlib 1 \| CVE-2026-9/);
  });

  test('a set-aside status stating several reasons is one line naming the status, the most frequent reason as an example', () => {
    const { summarize } = require('./summary');
    const image = { id: 'image', kind: 'image', repository: 'library/example', tag: '1', digest: 'sha256:' + 'c'.repeat(64) };
    const noted = (component, reason) => ({ direction: 'missedByVigieVuln', component, version: '1', identifier: 'CVE-2026-1', present: ['trivy', 'grype'],
      causes: [], notedByVigieVuln: { status: 'distribution-dismissed', code: 'distribution-dismissed', reason, source: null } });
    const text = summarize({ run: { id: 'run', startedAt: '2026-12-24T00:00:00Z', inputs: [image], modes: ['recommended'], versions: {} },
      perimeter: [{ id: 'images', label: 'Images', inputs: ['image'], proven: true }],
      rows: [{ input: 'image', mode: 'recommended', comparable: true, statuses: { vigievuln: 'completed', trivy: 'completed', grype: 'completed', 'osv-scanner': 'not-supported' },
        inventories: [{ tool: 'vigievuln', canonicalCount: 1 }, { tool: 'trivy', canonicalCount: 4 }, { tool: 'grype', canonicalCount: 4 }],
        agreement: { references: ['trivy', 'grype'], vigievulnReport: true, agreed: 4, reported: 1 }, onlyVigieVuln: 0,
        differences: [noted('a', 'Freexian rates it "unimportant".'), noted('b', 'Freexian rates it "unimportant".'), noted('c', 'Ubuntu rates it "negligible".')] }],
      verdict: { exitCode: 0, reasons: [] } });
    assert.match(text, /\| Status distribution-dismissed, 2 reasons stated; the most frequent: Freexian rates it "unimportant"\. \| 3 \| 3 \|/);
  });

  test('the summary leads with the agreement measure, names what VigieVuln misses and sets aside, and ends with the check', () => {
    const { summarize } = require('./summary');
    const input = { id: 'project', kind: 'source', repository: 'public/example', commit: 'a'.repeat(40) };
    const image = { id: 'image', kind: 'image', repository: 'library/example', tag: '1', digest: 'sha256:' + 'c'.repeat(64) };
    const broken = { id: 'broken', kind: 'source', repository: 'public/broken', commit: 'd'.repeat(40) };
    const disk = { id: 'disk', kind: 'file', url: 'https://example.invalid/disk.img', sha256: 'b'.repeat(64) };
    const listed = tool => ({ tool, cause: 'inventoried, advisory not reported' });
    const differences = [
      { id: 'e'.repeat(64), direction: 'missedByVigieVuln', component: 'lib', version: '1', identifier: 'CVE-2026-1', present: ['grype', 'osv-scanner'], causes: [listed('vigievuln')] },
      { direction: 'missedByVigieVuln', component: 'popt', version: '2', identifier: 'CVE-2026-2', present: ['grype', 'osv-scanner'], causes: [listed('vigievuln')],
        notedByVigieVuln: { status: 'possible', code: null, reason: 'Under investigation.', source: 'oval' } },
      { direction: 'missedByVigieVuln', component: 'headers', version: '3', identifier: 'CVE-2026-3', present: ['osv-scanner'], causes: [listed('vigievuln'), listed('grype')],
        notedByVigieVuln: { status: 'source-package-only', code: 'kernel-headers-source-association', reason: 'Kernel headers.', source: null } },
      { direction: 'missedByVigieVuln', component: 'zlib', version: '4', identifier: 'CVE-2026-4', present: ['grype'], causes: [listed('vigievuln'), listed('osv-scanner')], fix: { stated: null, state: 'not-fixed' } },
      { direction: 'missedByVigieVuln', component: 'glibc', version: '5', identifier: 'CVE-2026-5', present: ['osv-scanner'], causes: [listed('vigievuln'), listed('grype')], viaErratum: 'RHSA-1' },
      { direction: 'onlyVigieVuln', component: 'a', version: '1', identifier: 'CVE-2026-6', present: ['vigievuln'], causes: [{ tool: 'grype', cause: 'component not inventoried' }, { tool: 'osv-scanner', cause: 'component inventoried at another version' }] },
      { direction: 'onlyVigieVuln', component: 'b', version: '1', identifier: 'CVE-2026-7', present: ['vigievuln'], causes: [listed('grype'), { tool: 'osv-scanner', cause: 'component not inventoried' }], fix: { stated: true, state: null } },
      { direction: 'onlyVigieVuln', component: 'c', version: '1', identifier: 'CVE-2026-8', present: ['vigievuln'], causes: [listed('grype'), listed('osv-scanner')], viaErratum: 'DSA-1' }];
    const absent = mode => ({ reason: 'absent-from-vigievuln-all-references', input: 'project', mode, identifier: 'CVE-2026-1', component: 'lib', version: '1', references: ['grype'] });
    const comparison = { run: { id: 'run', startedAt: '2026-12-13T00:00:00Z', inputs: [input, image, broken, disk], modes: ['recommended', 'offline'],
      worktree: { head: 'c'.repeat(40), status: '?? node_modules\n' }, versions: {} },
    perimeter: [{ id: 'npm', label: 'npm', inputs: ['project', 'broken'], proven: true }, { id: 'images', label: 'Images', inputs: ['image'], proven: true },
      { id: 'vm', label: 'VM disks', inputs: ['disk'], proven: false, missing: [{ input: 'disk', reason: 'scan failed (failed)' }] }],
    rows: [{ input: 'project', mode: 'recommended', comparable: true, statuses: { vigievuln: 'partial', trivy: 'failed', grype: 'completed', 'osv-scanner': 'completed' },
      inventories: [{ tool: 'vigievuln', canonicalCount: 12, errata: 2 }, { tool: 'grype', canonicalCount: 7, errata: 0 }, { tool: 'osv-scanner', canonicalCount: 8, errata: 0 }],
      agreement: { references: ['grype', 'osv-scanner'], vigievulnReport: true, agreed: 6, reported: 4 }, onlyVigieVuln: 3, differences },
    { input: 'image', mode: 'recommended', comparable: true, statuses: { vigievuln: 'completed', trivy: 'completed', grype: 'completed', 'osv-scanner': 'not-supported' },
      inventories: [{ tool: 'vigievuln', canonicalCount: 5 }, { tool: 'trivy', canonicalCount: 6 }, { tool: 'grype', canonicalCount: 5 }],
      agreement: { references: ['trivy', 'grype'], vigievulnReport: true, agreed: 5, reported: 5 }, onlyVigieVuln: 0, differences: [] },
    { input: 'broken', mode: 'recommended', comparable: false, statuses: { vigievuln: 'failed', trivy: 'completed', grype: 'completed', constructor: 'x' },
      inventories: [{ tool: 'trivy', canonicalCount: 3 }, { tool: 'grype', canonicalCount: 2 }], agreement: { references: ['trivy', 'grype'], vigievulnReport: false, agreed: 2, reported: 0 } },
    { input: 'disk', mode: 'recommended', comparable: false, statuses: { vigievuln: 'completed', trivy: 'not-supported', grype: 'not-supported', 'osv-scanner': 'not-supported' },
      inventories: [{ tool: 'vigievuln', canonicalCount: 9 }], agreement: null }],
    baseline: [{ input: 'project', mode: 'recommended', comparable: true, lost: [], gained: [{}] }], verdict: { exitCode: 1, reasons: [
      { reason: 'perimeter-not-proven', perimeter: 'vm', missing: [{ input: 'disk', reason: 'scan failed (failed)' }] },
      { reason: 'broken-expectation', input: 'disk', mode: 'recommended', expectation: 'report', expected: { components: 1 }, actual: 'failed' },
      { reason: 'broken-expectation', input: 'project', mode: 'recommended', expectation: 'incomplete', expected: true, actual: false },
      { reason: 'broken-expectation', input: 'project', mode: 'offline', expectation: 'incomplete', expected: true, actual: false },
      absent('recommended'), absent('offline')] } };
    const text = summarize(comparison);
    // The headline: 9 of the 13 agreed findings; 1 missed on project, 2 on the input whose VigieVuln scan failed; 1 set aside.
    assert.match(text, /\*\*On 4 inputs covering 3 rows of the perimeter:\*\*/);
    assert.match(text, /Of the \*\*13 findings at least two of the reference tools agree on\*\* \(on the 3 inputs that two references or more read\), VigieVuln \*\*misses \[3\]\(#missed-by-vigievuln\)\*\*\./);
    assert.match(text, /It reports 9 of them \(69\.2%\), and sets \[1\]\(#set-aside-by-vigievuln\) aside with a reason its report states\. It did not read 1 of these inputs/);
    assert.match(text, /It reports \*\*3 findings that no reference reports\*\* on the same input \(\[one tool alone\]\(#reported-by-one-tool-alone\)\), and 9 on the 1 input that no reference could read\./);
    assert.match(text, /\*\*It did not read 1 input\*\*: broken \(failed\)\./);
    assert.match(text, /\| Findings reported, on the inputs each tool read \| 24 \| 9 \| 14 \| 8 \|\n\| Inputs read, of 4 \| 3 \| 2 \| 3 \| 1 \|\n\| Of these findings, \[set aside by VigieVuln\]\(#set-aside-by-vigievuln\) with a stated reason \| — \| 0 \| 1 \| 2 \|/);
    // One line per row of the perimeter and per project, with the same columns; no mark on a report that states it is incomplete.
    assert.match(text, /\| npm \| 2 \| 50\.0% \(4 of 8, 1 set aside\); 1 input not read by VigieVuln \| \[3\]\(#missed-by-vigievuln\) \| 10 \(1 of 2 inputs; failed on the other\) \| 3 \(1 of 2 inputs\) \| 9 \| 8 \(1 of 2 inputs\) \| 3 \|/);
    assert.match(text, /\| VM disks \| 1 \| — \| — \| 9 \| not supported \| not supported \| not supported \| — \|/);
    assert.match(text, /\| project \| public\/example @ aaaaaaaaaaaa \| 66\.6% \(4 of 6, 1 set aside\) \| \[1\]\(#missed-by-vigievuln\) \| 10 \| failed \| 7 \| 8 \| 3 \|/);
    assert.match(text, /\| broken \| public\/broken @ dddddddddddd \| 0\.0% \(0 of 2\); 1 input not read by VigieVuln \| \[2\]\(#missed-by-vigievuln\) \| failed \| 3 \| 2 \| not run \| — \|/);
    assert.match(text, /\| image \| library\/example:1 @ sha256:cccccccccccc \| 100% \(5 of 5\) \| 0 \| 5 \| 6 \| 5 \| not supported \| 0 \|/);
    assert.doesNotMatch(text, /†/);
    // What VigieVuln misses, what it sets aside, what one tool alone reports.
    assert.match(text, /\| project \| lib 1 \| CVE-2026-1 \| Grype and OSV-Scanner \| VigieVuln lists the component at this version and does not report the advisory \| eeeeeeeeeeee \|/);
    assert.match(text, /\| broken \| 2 findings \| \| Trivy and Grype \| VigieVuln did not read the input \(failed\) \| \|/);
    assert.match(text, /\| Kernel headers\. \(status source-package-only\) \| 1 \| 0 \| OSV-Scanner 1 \| project 1 \|/);
    assert.match(text, /\| Status possible from oval; for example: Under investigation\. \| 1 \| 1 \| Grype 1, OSV-Scanner 1 \| project 1 \|/);
    assert.match(text, /\| project \| popt 2 \| CVE-2026-2 \| Grype and OSV-Scanner \| possible: Under investigation\. \|/);
    assert.match(text, /\| VigieVuln \| 3 \| 1 \| 0 \| 1 \| 0 \| 1 \| project 3 \|/);
    assert.match(text, /\| Trivy \| 0 \| 0 \| 0 \| 0 \| 0 \| 0 \| — \|/);
    assert.match(text, /\| Grype \| 1 \| 0 \| 0 \| 0 \| 1 \(not-fixed 1\) \| 0 \| project 1 \|/);
    assert.match(text, /\| OSV-Scanner \| 1 \| 1 \| 0 \| 0 \| 0 \| 0 \| project 1 \|/);
    // The verdict, last, as a check: each point named once.
    assert.ok(text.indexOf('## Check: failed, 3 points to look at') > text.indexOf('## Reproducing these figures'));
    assert.match(text, /\| Every row of the perimeter is proven[^|]*\| \*\*no\*\* \| 2 of 3 rows \|/);
    assert.match(text, /\| No finding is lost since the previous run at the same pins \| yes \| recommended: 0 lost, 1 gained on 1 input compared; offline: 0 lost, 0 gained on 0 inputs compared \|/);
    assert.match(text, /\| Perimeter not proven \| VM disks \| disk: scan failed \(failed\) \|/);
    assert.match(text, /\| Expectation not met \| project \| incomplete: expected true, got false \(recommended, offline\) \|/);
    assert.match(text, /\| project \| CVE-2026-1 on lib 1, reported by grype \(recommended, offline\) \|/);
    assert.match(text, /6 entries/);
    assert.doesNotMatch(text, /with local changes/);
    assert.match(summarize({ run: { id: 'r', startedAt: '2026', inputs: [], modes: ['recommended'], worktree: { status: ' M lib/x.js\n' } }, verdict: { exitCode: 0, reasons: [] } }), /with local changes\.[\s\S]*## Check: passed/);
  });

  test('the Go standard library of a binary is one component under the three spellings of the tools', () => {
    const own = vv([{ id: 'CVE-2024-9', aliases: [], dep: { purl: 'pkg:golang/stdlib@v1.18.2' } }]);
    const theirs = osv(source, [{ package: { name: 'go', version: '1.18.2', ecosystem: 'Go' }, vulnerabilities: [{ id: 'GO-2024-9', aliases: ['CVE-2024-9'] }] }]);
    const grype = norm('grype', { descriptor: {}, matches: [{ artifact: { name: 'stdlib', version: 'go1.18.2', type: 'go-module', purl: 'pkg:golang/stdlib@1.18.2' }, vulnerability: { id: 'CVE-2024-9' } }] }, { components: [] }, source);
    const r = cmp(canon([own, theirs, grype]).documents, { vigievuln: 'completed', 'osv-scanner': 'completed', grype: 'completed' });
    assert.deepEqual([r.common, r.commonAll, r.onlyVigieVuln, r.missedByVigieVuln], [1, 1, 0, 0]);
    // A module that merely is named "go" elsewhere keeps its name.
    assert.equal(require('./normalize').identity({ name: 'go', version: '1.0.0', ecosystem: 'npm' }, source).component, 'go');
  });

  test('a Conan requirement is the same component for VigieVuln (generic package URL) and for a reference (conan)', () => {
    const own = vv([{ id: 'CVE-2023-1', aliases: [], dep: { ecosystem: 'cpp', coord: 'openssl', version: '1.1.1t', purl: 'pkg:generic/openssl@1.1.1t?occurrence=abc',
      packageMetadata: { cpp: { package: { manager: 'conan', name: 'openssl' } } } } }]);
    const grype = norm('grype', { descriptor: {}, matches: [{ artifact: { name: 'openssl', version: '1.1.1t', type: 'conan', purl: 'pkg:conan/openssl@1.1.1t' }, vulnerability: { id: 'CVE-2023-1' } }] }, { components: [] }, source);
    const r = cmp(canon([own, grype]).documents, { vigievuln: 'completed', grype: 'completed' });
    assert.deepEqual([r.common, r.onlyVigieVuln, r.missedByVigieVuln], [1, 0, 0]);
    // A C/C++ component that is not a Conan requirement keeps its own identity.
    assert.equal(require('./normalize').identity({ ecosystem: 'cpp', coord: 'trantor', version: '1', purl: 'pkg:generic/trantor@1' }, source).ecosystem, 'generic');
  });

  test('a runtime identified from its binary is the same component as the generic package a reference names', () => {
    const own = vv([{ id: 'CVE-2025-1', aliases: [], dep: { ecosystem: 'binary', coord: 'node', version: '22.14.0', binaryEvidence: { product: 'node' } } }]);
    const grype = norm('grype', { descriptor: {}, matches: [{ artifact: { name: 'node', version: '22.14.0', type: 'binary', purl: 'pkg:generic/node@22.14.0' }, vulnerability: { id: 'CVE-2025-1' } }] }, { components: [] }, source);
    const r = cmp(canon([own, grype]).documents, { vigievuln: 'completed', grype: 'completed' });
    assert.deepEqual([r.common, r.onlyVigieVuln, r.missedByVigieVuln], [1, 0, 0]);
  });

  test('a Chainguard record pairs a CVE with its GHSA: one finding; a record naming several CVEs joins none of them', () => {
    const wolfi = { id: 'wolfi', kind: 'image', system: 'wolfi', platform: 'linux/amd64' };
    const apk = (name, version) => ({ name, version, type: 'apk', purl: `pkg:apk/wolfi/${name}@${version}` });
    const own = norm('vigievuln', { schema: 'fad-findings/1', summary: { scanReliable: true }, cve: ['CVE-2026-34180', 'CVE-2026-1', 'CVE-2023-39810'].map(id =>
      ({ id, aliases: [], dep: { coord: 'libssl3', version: '3.6.0-r4', purl: 'pkg:apk/wolfi/libssl3@3.6.0-r4', packageType: 'apk' } })) }, null, wolfi);
    // Grype reports each identifier of the secfixes entry apart.
    const grype = norm('grype', { descriptor: {}, matches: ['CVE-2026-34180', 'GHSA-3c8f-qq7h-7qv6', 'CVE-2026-2', 'GHSA-aaaa-bbbb-cccc', 'GHSA-mm53-x3wx-jgr2']
      .map(id => ({ artifact: apk('libssl3', '3.6.0-r4'), vulnerability: { id } })) }, { components: [] }, wolfi);
    const records = [
      { id: 'CGA-3c8f', upstream: ['CVE-2026-34180', 'GHSA-3c8f-qq7h-7qv6'] },
      // An erratum lists several CVEs: neither becomes the other.
      { id: 'ALSA-2026:1', upstream: ['CVE-2026-1', 'CVE-2026-2'] },
      // One GHSA two records pair with two different CVEs names neither.
      { id: 'CGA-x1', upstream: ['CVE-2026-1', 'GHSA-aaaa-bbbb-cccc'] }, { id: 'CGA-x2', upstream: ['CVE-2026-3', 'GHSA-aaaa-bbbb-cccc'] }];
    // The pairing an OSV-Scanner finding states (a CGA record's upstream) is read as well, without a fetched record.
    const osvScanner = norm('osv-scanner', { results: [{ source: { path: 'x' }, packages: [{ package: { name: 'libssl3', version: '3.6.0-r4', ecosystem: 'Wolfi' },
      vulnerabilities: [{ id: 'CGA-rw68', upstream: ['CVE-2023-39810', 'GHSA-mm53-x3wx-jgr2'] }] }] }] }, null, wolfi);
    for (const f of [...osvScanner.findings, ...osvScanner.components]) f.ecosystem = 'apk';
    const canonical = canon([own, grype, osvScanner], records);
    const r = cmp(canonical.documents, { vigievuln: 'completed', grype: 'completed', 'osv-scanner': 'completed' });
    assert.deepEqual(r.differences.filter(d => d.direction === 'missedByVigieVuln').map(d => d.identifier).sort(), ['CVE-2026-2', 'GHSA-aaaa-bbbb-cccc']);
    assert.equal(canonical.documents.find(d => d.tool === 'grype').duplicateCount, 1);
    assert.equal(r.differences.some(d => d.rawIdentifier === 'GHSA-mm53-x3wx-jgr2'), false);
    assert.equal(canonical.unresolved.length, 0);
  });

  test('a file a reference names by its catalogue name is VigieVuln\'s binary product at the same path and version', () => {
    const img = { id: 'spip', kind: 'image', system: 'debian', platform: 'linux/amd64' };
    const own = norm('vigievuln', { schema: 'fad-findings/1', summary: { scanReliable: true }, cve: ['CVE-2024-8928', 'CVE-2024-9'].map(id => ({ id, aliases: [],
      dep: { ecosystem: 'binary', coord: 'php', version: '8.4.27', manifestPaths: ['usr/local/bin/php'], binaryEvidence: { product: 'php' } } })) }, { components: [] }, img);
    const file = (name, path, product, version = '8.4.27') => ({ name, version, type: 'binary', purl: `pkg:generic/${name}@${version}`,
      locations: [{ path, accessPath: path }], cpes: [`cpe:2.3:a:${product}:${product}:${version}:*:*:*:*:*:*:*`] });
    const grype = norm('grype', { descriptor: {}, matches: [
      { artifact: file('php-cli', '/usr/local/bin/php', 'php'), vulnerability: { id: 'CVE-2024-8928' } },
      // The same product in another file, another product at the same path, the same file at another version: not joined.
      { artifact: file('libphp', '/usr/lib/apache2/modules/libphp.so', 'php'), vulnerability: { id: 'CVE-2024-8928' } },
      { artifact: file('perl', '/usr/local/bin/php', 'perl'), vulnerability: { id: 'CVE-2024-7' } },
      { artifact: file('php-cli', '/usr/local/bin/php', 'php', '8.4.26'), vulnerability: { id: 'CVE-2024-8' } }] }, { components: [] }, img);
    const r = cmp(canon([own, grype]).documents, { vigievuln: 'completed', grype: 'completed' });
    assert.equal(r.common, 1);
    assert.deepEqual(r.differences.map(d => [d.direction, d.component, d.version, d.identifier]).sort(), [
      ['missedByVigieVuln', 'libphp', '8.4.27', 'CVE-2024-8928'], ['missedByVigieVuln', 'perl', '8.4.27', 'CVE-2024-7'],
      ['missedByVigieVuln', 'php-cli', '8.4.26', 'CVE-2024-8'], ['onlyVigieVuln', 'php', '8.4.27', 'CVE-2024-9']]);
    const joined = canon([own, grype]).documents.find(d => d.tool === 'grype').findings.find(f => f.component === 'php');
    assert.equal(joined.rawComponent, 'php-cli');
  });

  test('a C/C++ product record VigieVuln could not evaluate for the version is noted with its warning, not missed', () => {
    const evidence = (name, version) => ({ package: { manager: 'conan', name, version } });
    const warning = (reason, name, version, assessment, message) => ({ type: 'dependency-coverage', ecosystem: 'cpp', source: reason.includes('records') ? 'cveproject' : 'nvd',
      reason, component: name, evidence: { ...evidence(name, version), productAssessment: assessment }, message });
    const libsndfile = 'C/C++: libsndfile 1.2.2 has 1 NVD record(s) naming libsndfile_project:libsndfile whose version conditions could not be evaluated (CVE-2022-33065); they are not counted as clean.';
    const own = norm('vigievuln', { schema: 'fad-findings/1', summary: { scanReliable: true }, cve: [], warnings: [
      warning('conancenter-product-configurations-undetermined', 'libsndfile', '1.2.2', { reason: 'conancenter-product-configurations-undetermined', undetermined: ['CVE-2022-33065'] }, libsndfile),
      warning('conancenter-product-records-undetermined', 'ffmpeg', '7.1.5', { undetermined: ['CVE-2005-4048'], records: { undetermined: ['CVE-2025-59730'] } }, 'C/C++: ffmpeg 7.1.5 has 1 CVE record(s) …'),
      // A notice that only says the component was assessed states nothing undetermined.
      { type: 'dependency-coverage', ecosystem: 'cpp', reason: 'conancenter-upstream-repository-unmapped', component: 'zlib',
        evidence: { ...evidence('zlib', '1.3'), productAssessment: { undetermined: ['CVE-2026-1'] } }, message: 'C/C++: zlib 1.3 …' }] }, null, source);
    assert.deepEqual(own.observations.map(o => [o.ecosystem, o.component, o.version, o.identifier, o.code]), [
      ['conan', 'libsndfile', '1.2.2', 'CVE-2022-33065', 'conancenter-product-configurations-undetermined'],
      ['conan', 'ffmpeg', '7.1.5', 'CVE-2025-59730', 'conancenter-product-records-undetermined']]);
    const conan = (name, version, id) => ({ artifact: { name, version, type: 'conan', purl: `pkg:conan/${name}@${version}` }, vulnerability: { id } });
    const grype = norm('grype', { descriptor: {}, matches: [conan('libsndfile', '1.2.2', 'CVE-2022-33065'), conan('ffmpeg', '7.1.5', 'CVE-2025-59730'),
      conan('ffmpeg', '7.1.5', 'CVE-2005-4048'), conan('zlib', '1.3', 'CVE-2026-1')] }, { components: [] }, source);
    const r = cmp(canon([own, grype]).documents, { vigievuln: 'completed', grype: 'completed' });
    assert.deepEqual([r.missedByVigieVuln, r.absentNoted, r.absentOneReference], [4, 2, 2]);
    const noted = r.differences.find(d => d.component === 'libsndfile').notedByVigieVuln;
    assert.deepEqual(noted, { status: 'undetermined', code: 'conancenter-product-configurations-undetermined', reason: libsndfile, source: 'nvd' });
  });

  test('a malicious-package advisory VigieVuln did not apply to a package resolved elsewhere is noted under any identifier', () => {
    const message = 'MAL-2023-1035 designates the registry package flot-axis; this project resolves flot-axis from https://codeload.github.com/markrcote/flot-axislabels/tar.gz/a181e09, another artifact of the same name. The malicious-package advisory was not applied.';
    const own = norm('vigievuln', { schema: 'fad-findings/1', summary: { scanReliable: true }, cve: [],
      provenance: { sourceLimitations: [{ source: 'CVEProject', message: 'Available native npm records were assessed.' }, { source: 'OSV', message }] } },
    { components: [{ name: 'flot-axis', version: '0.0.0', purl: 'pkg:npm/flot-axis@0.0.0' }, { name: 'flot', version: '0.8.3', purl: 'pkg:npm/flot@0.8.3' }] }, source);
    assert.deepEqual(own.observations.map(o => [o.component, o.version, o.identifier, o.code]), [['flot-axis', '0.0.0', 'MAL-2023-1035', 'malicious-package-other-artifact']]);
    const npm = (name, version, id, description) => ({ artifact: { name, version, type: 'npm', purl: `pkg:npm/${name}@${version}` }, vulnerability: { id, description } });
    // Grype names GitHub's malware advisory, not the OSV MAL- record; an ordinary advisory of the same package stays missed.
    const grype = norm('grype', { descriptor: {}, matches: [npm('flot-axis', '0.0.0', 'GHSA-8348-2q94-ffjx', 'Malware in flot-axis'),
      npm('flot-axis', '0.0.0', 'GHSA-1111-2222-3333', 'Cross-site scripting in flot-axis'), npm('flot', '0.8.3', 'GHSA-4444-5555-6666', 'Malware in flot')] }, { components: [] }, source);
    const r = cmp(canon([own, grype]).documents, { vigievuln: 'completed', grype: 'completed' });
    assert.deepEqual([r.missedByVigieVuln, r.absentNoted, r.absentOneReference], [3, 1, 2]);
    const noted = r.differences.find(d => d.identifier === 'GHSA-8348-2q94-ffjx').notedByVigieVuln;
    assert.deepEqual(noted, { status: 'not-applied', code: 'malicious-package-other-artifact', reason: message, source: 'OSV' });
  });

  test('an incomplete VigieVuln report takes part and is flagged; a failed one does not', () => {
    const own = vv([{ id: 'CVE-2024-1', aliases: [], dep: { purl: 'pkg:npm/a@1.0.0' } }]);
    const theirs = osv(source, [{ package: { name: 'a', version: '1.0.0', ecosystem: 'npm' }, vulnerabilities: [{ id: 'CVE-2024-1' }, { id: 'CVE-2024-3' }] }]);
    const partial = result([own, theirs], { vigievuln: 'partial' });
    assert.equal(partial.comparable, true); assert.equal(partial.vigievulnIncomplete, true);
    assert.deepEqual([partial.common, partial.missedByVigieVuln, partial.missedByAllReferences, partial.pairwise['osv-scanner'].onlyReference], [1, 1, 1, 1]);
    assert.equal(result([own, theirs], { vigievuln: 'failed' }).comparable, false);
  });
}

test('cache observation: an entry another scan removes while it is listed is counted as vanished', () => {
  const runners = require('./runners');
  const tool = 'fixture-cache-' + process.pid, dir = core.mkdir(path.join(core.ROOT, 'caches', tool, 'state'));
  try {
    fs.writeFileSync(path.join(dir, 'kept.json'), '{}');
    fs.writeFileSync(path.join(dir, 'staging.json'), '{}');
    core.mkdir(path.join(dir, 'staging-dir'));
    const lstat = fs.lstatSync;
    fs.lstatSync = (file, ...rest) => { if (/staging/.test(String(file))) throw Object.assign(Error('ENOENT: no such file or directory, lstat'), { code: 'ENOENT' }); return lstat(file, ...rest); };
    let observed;
    try { observed = runners.databaseMetadata(tool); } finally { fs.lstatSync = lstat; }
    const text = JSON.stringify(observed);
    assert.match(text, /"vanished":2/); assert.match(text, /kept\.json/); assert.doesNotMatch(text, /staging/);
    // Anything else than a vanished entry is still a fault.
    fs.lstatSync = (file, ...rest) => { if (/kept/.test(String(file))) throw Object.assign(Error('EACCES'), { code: 'EACCES' }); return lstat(file, ...rest); };
    try { assert.throws(() => runners.databaseMetadata(tool), /EACCES/); } finally { fs.lstatSync = lstat; }
  } finally { fs.rmSync(path.join(core.ROOT, 'caches', tool), { recursive: true, force: true }); }
});
