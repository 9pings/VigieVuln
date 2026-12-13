const root = require('./helpers/isolated-cache')('cargo-review');
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const cargo = require('../lib/codecs/cargo.codec');
const P = require('../lib/codecs/cargo/parse');
const { serializeDeps, deserializeDeps } = require('../lib/inventory/deps-descriptor');
const { attributeMatchOrigins } = require('../lib/findings/attribution');
const { purlFor } = require('../lib/inventory/purl');
const fixture = path.join(__dirname, 'fixtures/cargo-review');
function attributed(dep, version = dep.version) {
	const item = { dep: { ...dep, version } };
	attributeMatchOrigins([item]);
	return item.dep;
}
async function healthy() {
	return cargo.collect(fixture, { excludePath: ['broken'] });
}

test('review 1: malformed package.workspace warns without discarding healthy inventory', async () => {
	for (const value of ['true', 'false', '4', '0', '[]', '{}']) {
		assert.throws(() => P.parseCargoToml(`[package]\nname="bad"\nworkspace=${value}`), /package.workspace/);
	}
	assert.equal(P.parseCargoToml('[package]\nname="ok"\nworkspace=".."').package.workspace, '..');
	const { deps, warnings } = await cargo.collect(fixture);
	assert.ok(deps.has('cargo:serde'));
	const warning = warnings.find(w => w.type === 'parse-error');
	assert.match(warning.message, /package.workspace/);
	assert.equal(warning.manifestPath, path.join(fixture, 'broken/Cargo.toml'));
	assert.equal(require('../lib/scan/reliability').publication(warnings, { inventoryCount: deps.size }).incomplete, true);
});

test('review 2: repeated private crate names survive descriptor round trips separately', async () => {
	const { deps } = await healthy();
	let descriptor = serializeDeps(deps);
	assert.ok(!JSON.stringify(descriptor).includes('example.test'));
	for (let i = 0; i < 2; i++) {
		const { resolved } = deserializeDeps(descriptor);
		assert.equal(resolved.size, deps.size);
		const privateSerde = [...resolved.values()].filter(d => d.name === 'serde' && !cargo.osvPackageName(d));
		assert.equal(privateSerde.length, 2);
		assert.equal(new Set(privateSerde.map(d => d.coordKey)).size, 2);
		assert.deepEqual(privateSerde.map(d => d.versions), [['1.0.0'], ['1.0.0']]);
		const registry = await cargo.checkRegistry(resolved, { offline: true, cacheDir: root, fetcher: () => assert.fail('network') });
		assert.equal(registry.private.length, 2);
		descriptor = serializeDeps(resolved);
	}
});

test('review 3: legacy Cargo descriptors preserve direct prod, dev and build scope', async () => {
	for (const scope of ['compile', 'dev', 'build', 'transitive']) {
		const { resolved } = deserializeDeps({ schema: 'fad-deps/1', deps: [
			{ ecosystem: 'cargo', name: 'serde', version: '1.0.0', scope, isDev: scope === 'dev' },
		] });
		assert.equal(attributed(resolved.get('cargo:serde')).scope, scope);
		const result = await cargo.checkRegistry(resolved, { cacheDir: root,
			fetcher: async () => new Response('{"name":"serde","vers":"1.1.0","yanked":false}') });
		assert.equal(result.outdated[0].dep.scope, scope);
	}
});

test('review 3: Cargo descriptor attribution retains per-version directness and dev scope', async () => {
	const dir = path.join(root, 'multi');
	fs.cpSync(path.join(__dirname, 'fixtures/cargo-workspace'), path.join(dir, 'a'), { recursive: true });
	fs.cpSync(path.join(__dirname, 'fixtures/cargo-v4'), path.join(dir, 'b'), { recursive: true });
	const { deps } = await cargo.collect(dir);
	const descriptor = serializeDeps(deps);
	assert.ok(!JSON.stringify(descriptor).includes(dir));
	assert.ok(!JSON.stringify(descriptor).includes('example.test'));
	const { resolved } = deserializeDeps(descriptor);
	for (const key of ['cargo:serde', 'cargo:shared', 'cargo:cc', 'cargo:test-kit']) {
		for (const version of deps.get(key).versions) {
			const before = attributed(deps.get(key), version), after = attributed(resolved.get(key), version);
			assert.equal(after.scope, before.scope, `${key}@${version}`);
			assert.equal(after.isDev, before.isDev, `${key}@${version}`);
		}
	}
});

test('review 4: redacted Cargo sources have no invented repository URL in SBOM or CSAF', () => {
	const { resolved } = deserializeDeps({ schema: 'fad-deps/1', deps: [
		{ ecosystem: 'cargo', name: 'serde', version: '1.0.0', versions: ['1.0.0', '1.1.0'], cargoNonPublic: true },
		{ ecosystem: 'cargo', name: 'serde', version: '1.0.0', cargoNonPublic: true },
		{ ecosystem: 'cargo', name: 'serde', version: '1.0.0' },
	] });
	const privateDep = [...resolved.values()].find(d => !cargo.osvPackageName(d));
	assert.equal(purlFor(privateDep), null);
	const sbom = require('../lib/reports/sbom-export').buildCycloneDx(resolved, []);
	assert.equal(sbom.components.length, 4);
	assert.equal(new Set(sbom.components.map(c => c['bom-ref'])).size, 4);
	assert.ok(sbom.components.every(c => c['bom-ref']));
	assert.equal(sbom.components.filter(c => c.purl).length, 1);
	const csaf = require('../lib/reports/csaf-export').buildCsaf(resolved, []);
	assert.equal(csaf.product_tree.full_product_names.length, 4);
	assert.ok(!JSON.stringify(csaf).includes('repository_url=non-public'));
});

test('review 5: unmatched locked dev declarations retain unknown scope down their chains', async () => {
	const { deps, warnings } = await healthy();
	for (const name of ['stale', 'unsupported']) {
		const dep = deps.get(`cargo:${name}`);
		assert.equal(dep.scope, 'unknown');
		assert.equal(attributed(dep).scope, 'unknown');
		assert.deepEqual(dep.versionRelations['1.0.0'], ['direct']);
		assert.deepEqual(dep.versionScopes['1.0.0'], ['unknown']);
		assert.ok(warnings.some(w => w.message.includes(name) && /scope is uncertain/.test(w.message)));
	}
	assert.deepEqual(deps.get('cargo:child').versionScopes['1.0.0'], ['unknown']);
});

test('review 6: named alternate registries do not attribute declarations to unrelated sources', async () => {
	const { deps, warnings } = await healthy();
	const git = [...deps.values()].find(d => d.cargoSource.startsWith('git+'));
	assert.deepEqual(git.cargoDeclarations.map(d => d.name), ['fork']);
	const other = [...deps.values()].find(d => d.cargoSource.includes('other.example.test'));
	assert.deepEqual(other.cargoDeclarations, []);
	assert.ok(warnings.some(w => /Cargo declaration internal.*no matching locked/.test(w.message)));
});

test('review 7: cold offline metadata reports one bounded warning for many crates', async () => {
	const { makeDepRecord } = require('../lib/inventory/dep-record');
	const deps = new Map(Array.from({ length: 200 }, (_, i) => {
		const dep = makeDepRecord({ ecosystem: 'cargo', name: `crate-${i}`, version: '1.0.0' });
		return [dep.coordKey, dep];
	}));
	const warnings = [];
	await cargo.checkRegistry(deps, { offline: true, cacheDir: root, onWarning: w => warnings.push(w), fetcher: () => assert.fail('network') });
	assert.equal(warnings.length, 1);
	assert.match(warnings[0].message, /200.*unknown offline/);
	assert.ok(JSON.stringify(warnings).length < 1000);
});
