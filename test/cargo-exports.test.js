require('./helpers/isolated-cache')('cargo-exports');
const { test } = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const cargo = require('../lib/codecs/cargo.codec');
const { purlFor } = require('../lib/inventory/purl');
const { attributeMatchOrigins } = require('../lib/findings/attribution');

test('Cargo CycloneDX, CSAF, SARIF and JSON preserve version and source identity', async () => {
	const { deps } = await cargo.collect(path.join(__dirname, 'fixtures/cargo-workspace'));
	const matches = [{ dep: { ...deps.get('cargo:shared'), version: '1.0.0' }, source: 'osv', cve: { id: 'CVE-2099-1111', severity: 'HIGH', score: 7.5, fixVersion: '1.0.1' } }];
	attributeMatchOrigins(matches);
	assert.equal(purlFor(deps.get('cargo:serde')), 'pkg:cargo/serde@1.0.200');
	const git = [...deps.values()].find(d => d.cargoSource.startsWith('git+'));
	assert.match(purlFor(git), /^pkg:cargo\/serde@9\.0\.0\?repository_url=git/);
	const sbom = require('../lib/reports/sbom-export').buildCycloneDx(deps, matches);
	const shared = sbom.components.filter(c => c.name === 'shared');
	assert.deepEqual(new Set(shared.map(c => c.version)), new Set(['1.0.0', '2.0.0']));
	assert.equal(shared[0].hashes[0].content, 'a'.repeat(64));
	assert.ok(sbom.vulnerabilities[0].affects.some(a => a.ref === 'pkg:cargo/shared@1.0.0'));
	assert.ok(!sbom.vulnerabilities[0].affects.some(a => a.ref === 'pkg:cargo/shared@2.0.0'));
	assert.equal(new Set(sbom.components.map(c => c['bom-ref'])).size, sbom.components.length);
	const imported = require('../lib/artifacts/sbom').readSbom(sbom);
	assert.equal([...imported.deps.values()].filter(d => !cargo.osvPackageName(d)).length, 3);
	const csaf = require('../lib/reports/csaf-export').buildCsaf(deps, matches);
	const products = csaf.product_tree.full_product_names;
	const old = products.find(p => p.product_identification_helper?.purl === 'pkg:cargo/shared@1.0.0');
	assert.ok(products.some(p => p.product_identification_helper?.purl === 'pkg:cargo/shared@2.0.0'));
	assert.deepEqual(csaf.vulnerabilities[0].product_status.known_affected, [old.product_id]);
	const sarif = require('../lib/reports/sarif-export').buildSarif(matches);
	assert.ok(JSON.stringify(sarif).includes('pkg:cargo/shared@1.0.0'));
	assert.ok(JSON.stringify(sarif).includes('crates/app/Cargo.toml'));
	const json = require('../lib/reports/json-export').buildFindings({ resolvedDeps: deps, cveMatches: matches });
	assert.ok(JSON.stringify(json).includes('cargo:test-kit'));
	assert.ok(JSON.stringify(json).includes('registry+https://github.com/rust-lang/crates.io-index'));
});

test('Cargo report label, fix recipe, discovery and CLI vocabularies are registered', async () => {
	const { getCodec, detectCodecs } = require('../lib/codecs');
	assert.equal(getCodec('cargo'), cargo);
	assert.ok((await detectCodecs(path.join(__dirname, 'fixtures/cargo-v4'))).some(c => c.id === 'cargo'));
	assert.deepEqual(require('../lib/codecs/select').resolveActiveCodecs('cargo', ['cargo', 'npm']), ['cargo']);
	const opts = {};
	assert.deepEqual(require('../lib/cli-groups').applyGroups(opts, { disable: 'cargo' }).errors, []);
	assert.equal(opts.cargo, false);
	assert.match(cargo.recipe.snippet([{ artifactId: 'serde', fixVersion: '1.0.201' }]), /cargo update -p serde --precise 1\.0\.201/);
	const { deps } = await cargo.collect(path.join(__dirname, 'fixtures/cargo-v4'));
	const dep = deps.get('cargo:serde');
	const html = require('../lib/reports/cve-report').generateHtmlReport({ resolvedDeps: deps,
		cveMatches: [{ dep, cve: { id: 'CVE-2099-2222', severity: 'HIGH', fixVersion: '1.0.201' } }],
		devCveMatches: [], embeddedMatches: [], retireMatches: [], eolResults: [], obsoleteResults: [], outdatedResults: [], licenseResults: null, projectInfo: { name: 'cargo' }, warnings: [] });
	assert.match(html, /Rust \(Cargo\)/);
});

test('Cargo descriptors retain private classification without transferring source URLs', async () => {
	const { deps } = await cargo.collect(path.join(__dirname, 'fixtures/cargo-workspace'));
	const { serializeDeps, deserializeDeps } = require('../lib/inventory/deps-descriptor');
	const descriptor = serializeDeps(deps);
	assert.ok(!JSON.stringify(descriptor).includes('example.test'));
	assert.equal(descriptor.deps.filter(d => d.cargoNonPublic).length, 3);
	const { resolved } = deserializeDeps(descriptor);
	assert.equal([...resolved.values()].filter(d => !cargo.osvPackageName(d)).length, 3);
	assert.equal(resolved.get('cargo:serde').version, '1.0.200');
	const project = require('../lib/inventory/project-descriptor').buildProjectDescriptor(deps);
	assert.equal(project.deps.find(d => d.name === 'shared' && d.version === '1.0.0').relation, 'transitive');
	assert.equal(project.deps.find(d => d.name === 'shared' && d.version === '1.0.0').isDev, true);
	assert.equal(project.deps.find(d => d.name === 'test-kit').relation, 'direct');
	assert.equal(project.deps.filter(d => d.cargoNonPublic).length, 3);
});

test('Cargo descriptor references locate aliases, inherited declarations and exact locked versions', async () => {
	const fs = require('node:fs');
	const { findInText } = require('../lib/inventory/descriptor-refs');
	const dir = path.join(__dirname, 'fixtures/cargo-workspace');
	const { deps } = await cargo.collect(dir);
	const manifest = path.join(dir, 'crates/app/Cargo.toml');
	const renamed = deps.get('cargo:real-crate');
	assert.ok(findInText(manifest, fs.readFileSync(manifest, 'utf8'), renamed).some(x => x.text === 'renamed.workspace = true'));
	const lock = path.join(dir, 'Cargo.lock');
	const shared = { ...deps.get('cargo:shared'), version: '1.0.0' };
	assert.equal(findInText(lock, fs.readFileSync(lock, 'utf8'), shared).length, 1);
	assert.equal(findInText(manifest, fs.readFileSync(manifest, 'utf8'), shared).length, 0);
	assert.equal(require('../lib/inventory/module-names').moduleNameFor(manifest), 'workspace-app');
});
