'use strict';
const { test, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs'), path = require('node:path'), os = require('node:os');
const codec = require('../lib/codecs/cpp.codec');
const { parseText } = require('../lib/codecs/cpp/conan-text');
const { parseLock } = require('../lib/codecs/cpp/conan-lock');
const { parseWrap } = require('../lib/codecs/cpp/meson');
const { repositoryQuery } = require('../lib/codecs/cpp/identity');
const fixtures = path.join(__dirname, 'fixtures/cpp');
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-cpp-parse-'));
after(() => fs.rmSync(tmp, { recursive: true, force: true }));
const counts = result => ({ inventory: result.deps.size, matchable: [...result.deps.values()].filter(repositoryQuery).length });

test('Conan text inventories exact/range/tool/test declarations, never executes Python', async () => {
	const result = await codec.collect(path.join(fixtures, 'conan-text'));
	assert.deepEqual(counts(result), { inventory: 6, matchable: 0 });
	const deps = [...result.deps.values()];
	assert.equal(deps.find(d => d.name === 'openssl').version, null);
	assert.deepEqual(deps.find(d => d.name === 'openssl').versions, []);
	assert.equal(deps.find(d => d.name === 'zlib').versionRelations['1.2.11'][0], 'direct');
	assert.equal(deps.find(d => d.name === 'cmake').scope, 'build');
	assert.equal(deps.find(d => d.name === 'gtest').scope, 'test');
	assert.equal(result.parsedManifests.length, 1);
	assert.ok(result.warnings.some(w => w.reason === 'executable-declaration-not-read'));
	assert.equal(fs.existsSync(path.join(fixtures, 'conan-text/EXECUTED')), false);
	assert.deepEqual(counts(await codec.collect(path.join(fixtures, 'conan-text'), { ignoreTest: true })), { inventory: 5, matchable: 0 });
});

test('Conan 1 graph preserves contexts, direct edges, partial nodes and packaging revisions', async () => {
	const result = await codec.collect(path.join(fixtures, 'conan-v1'));
	assert.deepEqual(counts(result), { inventory: 4, matchable: 0 });
	const deps = [...result.deps.values()], zlib = deps.find(d => d.name === 'zlib'), helper = deps.find(d => d.name === 'helper');
	assert.equal(zlib.packageMetadata.cpp.commit, null);
	assert.equal(zlib.packageMetadata.cpp.package.recipeRevision, 'a'.repeat(40));
	assert.equal(zlib.packageMetadata.cpp.evidence[0].packageRevision, 'packaging-revision');
	assert.deepEqual(zlib.versionRelations['1.2.11'], ['direct']);
	assert.deepEqual(helper.versionRelations['2.0'], ['transitive']);
	assert.equal(helper.packageMetadata.cpp.package.packageRevision, 'binary-revision');
	assert.ok(deps.some(d => d.packageMetadata.cpp.assessment.reason === 'partial-lock-node'));
});

test('Conan 2 merged versions are separate identities with unknown directness', async () => {
	const result = await codec.collect(path.join(fixtures, 'conan-v2'));
	assert.deepEqual(counts(result), { inventory: 5, matchable: 0 });
	const deps = [...result.deps.values()];
	assert.deepEqual(deps.filter(d => d.name === 'zlib').map(d => d.version), ['1.2.11', '1.2.13']);
	assert.ok(deps.every(d => d.versionRelations[d.version][0] === 'unknown'));
	assert.equal(deps[0].packageMetadata.cpp.package.timestamp, '1670000000.1');
});

test('Meson reads only subprojects wraps, retains archives/patches and rejects path escape', async () => {
	const result = await codec.collect(path.join(fixtures, 'meson'));
	assert.deepEqual(counts(result), { inventory: 5, matchable: 2 });
	const deps = [...result.deps.values()], archive = deps.find(d => d.name === 'zlib');
	assert.equal(archive.version, null);
	assert.ok(archive.packageMetadata.cpp.modifications.patch_url);
	assert.ok(result.warnings.some(w => w.type === 'parse-error' && /unsafe wrap directory/.test(w.message)));
	for (const revision of ['HEAD', 'main', 'v1.2.11', 'release-1', '1234567']) assert.equal(parseWrap(`[wrap-git]\nurl=https://github.com/madler/zlib\nrevision=${revision}`, 'z').reason, 'ambiguous-git-revision');
	for (const field of ['directory', 'source_filename', 'patch_filename', 'patch_directory', 'diff_files']) assert.throws(() => parseWrap(`[wrap-file]\n${field}=../../outside`, 'z'), /unsafe/);
});

test('archive submodules retain missing commits and relative URLs as unknown', async () => {
	const result = await codec.collect(path.join(fixtures, 'submodules'));
	assert.deepEqual(counts(result), { inventory: 2, matchable: 0 });
	assert.ok(result.warnings.every(w => /Git metadata unavailable/.test(w.reason)));
});

test('malformed, unsupported, oversized, symlink inputs and exclusions stay bounded', async () => {
	for (const text of ['{', '{"version":"9"}', '{"version":"0.5","requires":{}}', '{"version":"0.4","graph_lock":{"nodes":[]}}']) assert.throws(() => parseLock(text));
	assert.throws(() => parseText('[requires]\nzlib/1\n[requires]\nzlib/2'), /duplicate/);
	const root = fs.mkdtempSync(path.join(tmp, 'tree-'));
	fs.mkdirSync(path.join(root, 'subprojects')); fs.mkdirSync(path.join(root, 'build')); fs.mkdirSync(path.join(root, 'excluded'));
	fs.writeFileSync(path.join(root, 'build/conanfile.txt'), '[requires]\nbuild/1');
	fs.writeFileSync(path.join(root, 'excluded/conanfile.txt'), '[requires]\nexcluded/1');
	fs.writeFileSync(path.join(root, 'unrelated.wrap'), '[wrap-git]\nrevision=HEAD');
	fs.writeFileSync(path.join(root, 'conan.lock'), ' '.repeat(2 * 1024 * 1024 + 1));
	fs.symlinkSync(path.join(fixtures, 'conan-text/conanfile.txt'), path.join(root, 'conanfile.txt'));
	fs.symlinkSync(fixtures, path.join(root, 'linked-directory'));
	const result = await codec.collect(root, { excludePath: ['excluded/**'] });
	assert.deepEqual(counts(result), { inventory: 2, matchable: 0 });
	assert.equal(result.parsedManifests.length, 0);
	assert.ok(result.warnings.some(w => /symlink/.test(w.message)));
	assert.ok(result.warnings.some(w => /bounded regular file/.test(w.message)));
	const full = await codec.collect(root, { defaultExcludes: false, excludePath: ['excluded/**'] });
	assert.equal(full.deps.size, 3);
});

test('registry and codec discovery include only the supported declarations', async () => {
	const { getCodec, detectCodecs } = require('../lib/codecs');
	assert.equal(getCodec('cpp'), codec);
	assert.ok((await detectCodecs(path.join(fixtures, 'meson'))).some(c => c.id === 'cpp'));
	const root = fs.mkdtempSync(path.join(tmp, 'unrelated-'));
	fs.writeFileSync(path.join(root, 'random.wrap'), '[wrap-git]');
	assert.equal((await detectCodecs(root)).some(c => c.id === 'cpp'), false);
});


test('partial graph edges, bounded declaration counts and duplicate evidence never disappear silently', async () => {
	const partial = parseLock(JSON.stringify({ version: '0.4', graph_lock: { nodes: { '0': { requires: ['1'] } } } }));
	assert.equal(partial.length, 1);
	assert.equal(partial[0].reason, 'partial-lock-node');
	assert.throws(() => parseText('[requires]\n' + 'x/1\n'.repeat(10001)), /limit/);
	assert.throws(() => parseLock(JSON.stringify({ version: '0.5', requires: Array(10001).fill('x/1') })), /limit/);
	const root = fs.mkdtempSync(path.join(tmp, 'duplicates-'));
	fs.writeFileSync(path.join(root, 'conanfile.txt'), '[requires]\nzlib/1.2.11\nzlib/1.2.11');
	fs.writeFileSync(path.join(root, 'conan.lock'), JSON.stringify({ version: '0.5', requires: ['zlib/1.2.11'] }));
	const result = await codec.collect(root), dep = [...result.deps.values()][0];
	assert.equal(result.deps.size, 1);
	assert.equal(dep.manifestPaths.length, 2);
	assert.equal(dep.packageMetadata.cpp.evidence.length, 3);
	assert.deepEqual(new Set(dep.versionRelations['1.2.11']), new Set(['direct', 'unknown']));
});
