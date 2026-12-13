'use strict';
const { test, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs'), path = require('node:path'), os = require('node:os');
const crypto = require('node:crypto'), zlib = require('node:zlib');
const { parseIndex, readGitlinks, objectHash } = require('../lib/codecs/cpp/git');
const { collect } = require('../lib/codecs/cpp.codec');
const { repositoryQuery } = require('../lib/codecs/cpp/identity');
const { parseModules } = require('../lib/codecs/cpp/submodules');
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-cpp-git-'));
after(() => fs.rmSync(tmp, { recursive: true, force: true }));
const commit = '09155eaa2f9270dc4ed1fa13e2b4b2613e6e4851';
const modules = '[submodule "zlib"]\npath = third_party/zlib\nurl = https://github.com/madler/zlib\n';
const digest = bytes => crypto.createHash('sha1').update(bytes).digest();
function index(entries, version = 2, extension = Buffer.alloc(0)) {
	const header = Buffer.alloc(12); header.write('DIRC'); header.writeUInt32BE(version, 4); header.writeUInt32BE(entries.length, 8);
	const parts = entries.map(({ name, oid, mode = 0o160000, stage = 0 }) => {
		const size = 62 + Buffer.byteLength(name) + 1, bytes = Buffer.alloc(Math.ceil(size / 8) * 8);
		bytes.writeUInt32BE(mode, 24); Buffer.from(oid, 'hex').copy(bytes, 40);
		bytes.writeUInt16BE((stage << 12) | Buffer.byteLength(name), 60); bytes.write(name, 62); return bytes;
	});
	const bytes = Buffer.concat([header, ...parts, extension]);
	return Buffer.concat([bytes, digest(bytes)]);
}
function setup({ oid = commit, headOid, noIndex = false, corrupt = false } = {}) {
	const root = fs.mkdtempSync(path.join(tmp, 'tree-')), git = path.join(root, '.git');
	fs.mkdirSync(path.join(git, 'objects'), { recursive: true }); fs.writeFileSync(path.join(git, 'config'), '[core]\nrepositoryformatversion = 0\n');
	fs.writeFileSync(path.join(root, '.gitmodules'), modules);
	const entries = [{ name: '.gitmodules', mode: 0o100644, oid: objectHash('blob', Buffer.from(modules)) }, { name: 'third_party/zlib', oid }];
	if (!noIndex) {
		const bytes = index(entries); if (corrupt) bytes[15] ^= 1;
		fs.writeFileSync(path.join(git, 'index'), bytes);
	}
	function object(type, bytes) {
		bytes = Buffer.from(bytes); const oid = objectHash(type, bytes), file = path.join(git, 'objects', oid.slice(0, 2), oid.slice(2));
		fs.mkdirSync(path.dirname(file), { recursive: true });
		fs.writeFileSync(file, zlib.deflateSync(Buffer.concat([Buffer.from(`${type} ${bytes.length}\0`), bytes]))); return oid;
	}
	if (headOid) {
		const child = object('tree', Buffer.concat([Buffer.from('160000 zlib\0'), Buffer.from(headOid, 'hex')]));
		const tree = object('tree', Buffer.concat([Buffer.from('100644 .gitmodules\0'), Buffer.from(object('blob', modules), 'hex'), Buffer.from('40000 third_party\0'), Buffer.from(child, 'hex')]));
		const head = object('commit', `tree ${tree}\nauthor Fixture <fixture@example.org> 1 +0000\n\nfixture\n`);
		fs.writeFileSync(path.join(git, 'HEAD'), head + '\n');
	}
	return { root, git, object, entries };
}

test('index v2/v3 gitlinks establish recorded commits without invoking Git', async () => {
	for (const version of [2, 3]) {
		const s = setup(); fs.writeFileSync(path.join(s.git, 'index'), index(s.entries, version));
		const result = await collect(s.root), dep = [...result.deps.values()][0];
		assert.equal(result.deps.size, 1); assert.equal(repositoryQuery(dep).commit, commit);
		assert.equal(dep.packageMetadata.cpp.observation, 'index');
		assert.equal(dep.packageMetadata.cpp.evidence[0].headComparison, 'unavailable');
		assert.deepEqual(dep.versionRelations[commit], ['direct']);
	}
});

test('loose commit/tree fallback and index agreement; staged disagreement stays unknown', async () => {
	for (const noIndex of [false, true]) {
		const s = setup({ headOid: commit, noIndex }), result = await collect(s.root), dep = [...result.deps.values()][0];
		assert.equal(repositoryQuery(dep).commit, commit);
		assert.equal(dep.packageMetadata.cpp.observation, noIndex ? 'tree' : 'index');
	}
	const s = setup({ headOid: 'a'.repeat(40) }), dep = [...(await collect(s.root)).deps.values()][0];
	assert.equal(repositoryQuery(dep), null);
	assert.match(dep.packageMetadata.cpp.assessment.reason, /index\/HEAD disagreement/);
});

test('corrupt/truncated indices, conflict stages, mandatory extensions and traversal are not pins', async () => {
	const s = setup({ corrupt: true }), result = await collect(s.root);
	assert.equal(result.deps.size, 1); assert.equal(repositoryQuery([...result.deps.values()][0]), null);
	assert.ok(result.warnings.some(w => /corrupt Git index/.test(w.reason)));
	assert.throws(() => parseIndex(Buffer.from('DIRC')), /corrupt/);
	assert.throws(() => parseIndex(index(s.entries, 4)), /unsupported/);
	assert.throws(() => parseIndex(index([{ name: '../escape', oid: commit }])), /invalid/);
	assert.equal(parseIndex(index([{ name: 'x', oid: commit, stage: 1 }])).get('x').conflict, true);
	assert.throws(() => parseIndex(index([], 2, Buffer.from('link\0\0\0\0'))), /mandatory/);
	const valid = index(s.entries).subarray(0, -20); valid.writeUInt32BE(500, 8);
	assert.throws(() => parseIndex(Buffer.concat([valid, digest(valid)])), /truncated/);
});

test('working .gitmodules conflicts, external gitdir pointers and metadata symlinks are explicit gaps', async () => {
	const s = setup(); fs.appendFileSync(path.join(s.root, '.gitmodules'), '# modified\n');
	assert.match([...(await collect(s.root)).deps.values()][0].packageMetadata.cpp.assessment.reason, /differs from the index/);
	const root = fs.mkdtempSync(path.join(tmp, 'pointer-')); fs.writeFileSync(path.join(root, '.git'), `gitdir: ${s.git}\n`);
	assert.match(readGitlinks(root, ['third_party/zlib'], modules).get('third_party/zlib').reason, /external gitdir/);
	const symlink = fs.mkdtempSync(path.join(tmp, 'symlink-')); fs.symlinkSync(s.git, path.join(symlink, '.git'));
	assert.match(readGitlinks(symlink, ['third_party/zlib'], modules).get('third_party/zlib').reason, /symlink/);
	for (const text of ['[include]\npath=/etc/passwd', '[submodule "x"]\npath=../escape\nurl=https://example.org/a', '[submodule "x"]\npath=x\npath=y']) assert.throws(() => parseModules(text));
});

test('tag objects are not commits, corrupt loose objects and SHA-256 metadata remain unavailable', () => {
	const s = setup({ noIndex: true });
	const tag = s.object('tag', `object ${commit}\ntype commit\ntag v1\n\nfixture\n`);
	fs.writeFileSync(path.join(s.git, 'HEAD'), tag);
	assert.match(readGitlinks(s.root, ['third_party/zlib'], modules).get('third_party/zlib').reason, /not a commit/);
	fs.writeFileSync(path.join(s.git, 'objects', tag.slice(0, 2), tag.slice(2)), zlib.deflateSync(Buffer.from('bad')));
	assert.match(readGitlinks(s.root, ['third_party/zlib'], modules).get('third_party/zlib').reason, /invalid/);
	fs.writeFileSync(path.join(s.git, 'config'), '[extensions]\nobjectformat = sha256\n');
	assert.match(readGitlinks(s.root, ['third_party/zlib'], modules).get('third_party/zlib').reason, /SHA-256/);
});
