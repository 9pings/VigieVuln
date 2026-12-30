const root = require('./helpers/isolated-cache')('cargo');
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const cargo = require('../lib/codecs/cargo.codec');
const P = require('../lib/codecs/cargo/parse');
const { attributeMatchOrigins } = require('../lib/findings/attribution');
const fixture = name => path.join(__dirname, 'fixtures', `cargo-${name}`);
const text = name => fs.readFileSync(path.join(fixture(name), 'Cargo.lock'), 'utf8');
function matched(dep, version) { const m = { dep: { ...dep, version } }; attributeMatchOrigins([m]); return m.dep; }

test('Cargo lock versions 1–4 retain sources, checksums, commits and disambiguated edges', () => {
	for (const version of [1, 2, 3, 4]) {
		const lock = P.parseCargoLock(text('workspace').replace('version = 3', `version = ${version}`));
		assert.equal(lock.version, version); assert.deepEqual(lock.warnings, []);
		const app = lock.nodes.get('workspace-app 0.1.0');
		assert.equal(app.edges.length, 10);
		assert.equal([...lock.nodes.values()].find(n => n.commit)?.commit, 'abcdef123456');
		assert.equal([...lock.nodes.values()].find(n => n.name === 'serde' && P.isPublicSource(n.source)).checksum, 'a'.repeat(64));
	}
	const legacy = P.parseCargoLock(`[root]\nname="app"\nversion="0.1.0"\ndependencies=["lib 1.0.0 (${P.CRATES_IO})"]\n[[package]]\nname="lib"\nversion="1.0.0"\nsource="${P.CRATES_IO}"\n[metadata]\n"checksum lib 1.0.0 (${P.CRATES_IO})"="${'b'.repeat(64)}"`);
	assert.equal(legacy.version, 1);
	assert.equal(legacy.nodes.get('app 0.1.0').edges.length, 1);
	assert.equal(legacy.nodes.get(`lib 1.0.0 (${P.CRATES_IO})`).checksum, 'b'.repeat(64));
	assert.throws(() => P.parseCargoLock('version=5'), /unsupported/);
});

test('Cargo workspace graph retains every chain, directness, dev/build scopes and declaration conditions', async () => {
	const { deps, warnings, parsedManifests } = await cargo.collect(fixture('workspace'), { offline: true });
	assert.equal(cargo.detect(fixture('workspace')), true);
	assert.equal(deps.size, 13);
	assert.ok(![...deps.values()].some(d => d.name.startsWith('workspace-')));
	assert.equal(deps.get('cargo:cc').scope, 'build');
	assert.equal(deps.get('cargo:cc').isDev, false);
	assert.equal(deps.get('cargo:test-kit').isDev, true);
	assert.deepEqual(deps.get('cargo:real-crate').versionRelations['2.1.0'], ['direct']);
	assert.equal(deps.get('cargo:real-crate').declaredName, 'renamed');
	assert.equal(deps.get('cargo:optional-crate').cargoDeclarations[0].optional, true);
	assert.equal(deps.get('cargo:winapi').cargoDeclarations[0].target, 'cfg(windows)');
	const shared = deps.get('cargo:shared');
	assert.deepEqual(new Set(shared.versions), new Set(['1.0.0', '2.0.0']));
	const prod = matched(shared, '2.0.0'), dev = matched(shared, '1.0.0');
	assert.deepEqual(prod.viaPaths, [['cargo:serde'], ['cargo:real-crate'], ['cargo:helper', 'cargo:middle']]);
	assert.equal(prod.isDev, false);
	assert.deepEqual(dev.viaPaths, [['cargo:test-kit']]);
	assert.equal(dev.isDev, true); assert.equal(dev.scope, 'transitive');
	assert.deepEqual(dev.manifestPaths, [path.join(fixture('workspace'), 'crates/app/Cargo.toml')]);
	assert.deepEqual(shared.versionRelations['1.0.0'], ['transitive']);
	assert.equal(deps.get('cargo:serde').versionPaths['1.0.200'].length, 2);
	assert.equal(deps.get('cargo:serde').cargoPackages[0].dependencies.length, 1);
	assert.equal(parsedManifests.length, 5);
	assert.deepEqual(warnings.map(w => w.type), ['cargo-conditions', 'dependency-coverage', 'dependency-coverage', 'dependency-coverage']);
	assert.match(warnings[1].message, /No matching declaration.*internal.*scope is uncertain/);
	assert.match(warnings[2].message, /Cargo declaration internal.*no matching locked/);
});

test('Cargo public names do not merge with git, path or alternate-registry identities', async () => {
	const { deps } = await cargo.collect(fixture('workspace'));
	const privateDeps = [...deps.values()].filter(d => !cargo.osvPackageName(d));
	assert.equal(privateDeps.length, 3);
	const git = privateDeps.find(d => d.cargoSource.startsWith('git+'));
	assert.equal(git.cargoCommit, 'abcdef123456');
	assert.deepEqual(deps.get('cargo:serde').versions, ['1.0.200']);
	assert.deepEqual(deps.get('cargo:git-child').via, [git.coordKey]);
	const registry = await cargo.checkRegistry(deps, { offline: true, cacheDir: root, fetcher: () => assert.fail('network') });
	assert.equal(registry.private.length, 3);
	const coverage = require('../lib/scan/reliability').createDiscoveryCoverage();
	assert.equal(coverage.publicDependencies(deps, {}).size, deps.size - 3);
});

test('Cargo manifest-only requirements retain unresolved versions without inventing pins', async () => {
	const { deps, warnings } = await cargo.collect(fixture('no-lock'), { offline: true });
	assert.equal(deps.get('cargo:serde').version, null);
	assert.deepEqual(deps.get('cargo:serde').versions, []);
	assert.equal(deps.get('cargo:actual').version, null);
	assert.equal(deps.get('cargo:pinned').version, '1.2.3');
	assert.equal(deps.get('cargo:test-kit').isDev, true);
	assert.ok(warnings.some(w => w.type === 'no-lockfile'));
	assert.equal(deps.get('cargo:serde').cargoDeclarations[0].requirement, '1.0.100');
});

test('Cargo requirement matching uses caret defaults, zero-major ranges, wildcards and comparisons', () => {
	for (const [v, req, expected] of [['1.2.4', '1.2.3', true], ['2.0.0', '1.2.3', false], ['0.2.9', '0.2', true],
		['0.3.0', '0.2', false], ['0.0.4', '0.0.3', false], ['1.3.0', '~1.2', false], ['1.2.3', '1.*', true],
		['2.0.0', '>=1, <2', false], ['1.9.9', '>=1, <2', true], ['1.2.4', '=1.2.3', false],
		['1.2.3-beta.1', '^1.2.3-beta.0', true], ['1.3.0-beta.1', '^1.2.3-beta.0', false], ['1.0.0', 'garbage', null],
		// Prereleases, as Cargo's semver crate answers: judged over the whole requirement.
		['1.5.0-alpha', '>=1, <2', false], ['1.2.3-beta', '^1.2.3-alpha, ^1.2', true], ['1.2.3-beta', '^1.2.3-alpha, ~1.2', false],
		['2.0.0-beta', '^1.2.3, >=2.0.0-alpha', false], ['1.0.0-alpha', '*', false], ['1.0.0-alpha', 'garbage', null],
		['1.5.0', '>1', false], ['1.5.0', '<=1', true]])
		assert.equal(P.satisfies(v, req), expected, `${v} ${req}`);
});

test('Cargo separate projects retain version-specific manifests and scopes', async () => {
	const dir = path.join(root, 'multi'); fs.mkdirSync(dir);
	fs.cpSync(fixture('workspace'), path.join(dir, 'a'), { recursive: true });
	fs.cpSync(fixture('v4'), path.join(dir, 'b'), { recursive: true });
	const { deps } = await cargo.collect(dir);
	const serde = deps.get('cargo:serde');
	assert.deepEqual(new Set(serde.versions), new Set(['1.0.200', '1.0.100']));
	const older = matched(serde, '1.0.100');
	assert.equal(older.isDev, true); assert.equal(older.scope, 'dev');
	assert.deepEqual(older.manifestPaths, [path.join(dir, 'b/Cargo.toml')]);
	assert.deepEqual(matched(deps.get('cargo:shared'), '0.5.0').viaPaths, [['cargo:serde']]);
});

test('Cargo malformed and ambiguous evidence warns while valid projects continue', async () => {
	const dir = path.join(root, 'broken'); fs.mkdirSync(dir);
	fs.writeFileSync(path.join(dir, 'Cargo.toml'), '[workspace]\nmembers=4');
	fs.writeFileSync(path.join(dir, 'Cargo.lock'), text('workspace').replace('"shared 2.0.0"', '"shared"'));
	fs.cpSync(fixture('v4'), path.join(dir, 'valid'), { recursive: true });
	const { deps, warnings } = await cargo.collect(dir);
	assert.ok(warnings.some(w => w.type === 'parse-error'));
	assert.ok(warnings.some(w => /Cannot resolve Cargo.lock edge/.test(w.message)));
	assert.ok(deps.get('cargo:serde').versions.includes('1.0.100'));
	assert.ok(!deps.has('cargo:workspace-app'));
});

test('Cargo workspace paths are implicit members and excludes stay separate', async () => {
	const dir = path.join(root, 'implicit'); fs.mkdirSync(dir);
	fs.writeFileSync(path.join(dir, 'Cargo.toml'), '[workspace]\nmembers=["app"]\n[workspace.dependencies]\nshared={path="shared"}');
	for (const name of ['app', 'shared']) { fs.mkdirSync(path.join(dir, name)); fs.writeFileSync(path.join(dir, name, 'Cargo.toml'), `[package]\nname="${name}"\nversion="0.1.0"\n${name === 'app' ? '[dependencies]\nshared.workspace=true' : ''}`); }
	assert.equal((await cargo.collect(dir)).deps.size, 0);
	const excluded = await cargo.collect(fixture('workspace'), { excludePath: ['crates/core'] });
	assert.ok(!excluded.parsedManifests.includes(path.join(fixture('workspace'), 'crates/core/Cargo.toml')));
	assert.ok(excluded.warnings.some(w => /not crates.io/.test(w.message)));
});

test('Cargo cycles terminate and unknown edges remain visible instead of losing packages', async () => {
	const dir = path.join(root, 'cycles'); fs.mkdirSync(dir);
	fs.writeFileSync(path.join(dir, 'Cargo.toml'), '[package]\nname="app"\nversion="0.1.0"\n[dependencies]\na="1"\nb="1"');
	fs.writeFileSync(path.join(dir, 'Cargo.lock'), 'version=4\n' + [
		['app', null, ['a', 'b']], ['a', P.CRATES_IO, ['child']], ['b', P.CRATES_IO, ['child']],
		['child', P.CRATES_IO, ['a', 'missing']], ['orphan', P.CRATES_IO, []],
	].map(([name, source, edges]) => `[[package]]\nname="${name}"\nversion="${name === 'app' ? '0.1.0' : '1.0.0'}"\n${source ? `source="${source}"\n` : ''}dependencies=${JSON.stringify(edges)}\n`).join(''));
	const { deps, warnings } = await cargo.collect(dir);
	assert.deepEqual(deps.get('cargo:child').viaPaths, [['cargo:a'], ['cargo:b']]);
	assert.deepEqual(deps.get('cargo:orphan').versionRelations['1.0.0'], ['unknown']);
	assert.ok(warnings.some(w => /missing/.test(w.message)));
	assert.ok(warnings.some(w => /No workspace chain/.test(w.message)));
});
