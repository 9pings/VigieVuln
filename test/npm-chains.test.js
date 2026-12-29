'use strict';
// What brings a transitive npm package (lib/codecs/npm/chains.js), from the lockfile to the report; the
// projects named as they name themselves, with their path.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
const { collectNpmDeps } = require('../lib/codecs/npm/collect');
const { attributeMatchOrigins } = require('../lib/findings/attribution');
const { buildFindings } = require('../lib/reports/json-export');
const { buildReportModel } = require('../lib/reports/model');

function project(t, files) {
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'npm-chains-'));
	t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
	for (const [name, body] of Object.entries(files)) {
		fs.mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
		fs.writeFileSync(path.join(dir, name), typeof body === 'string' ? body : JSON.stringify(body));
	}
	return dir;
}
const lock = (pkg, packages) => ({ name: pkg.name, lockfileVersion: 3, packages: { '': pkg, ...packages } });
const shop = { name: 'shop', dependencies: { soap: '1.0.0', feed: '1.0.0' }, devDependencies: { tool: '1.0.0' } };
const shopLock = lock(shop, {
	'node_modules/soap': { version: '1.0.0', dependencies: { mid: '1' } },
	'node_modules/mid': { version: '1.0.0', dependencies: { xml2js: '0.4', loop: '1' } },
	'node_modules/loop': { version: '1.0.0', dependencies: { mid: '1' } },
	'node_modules/feed': { version: '1.0.0', dependencies: { xml2js: '0.5' } },
	'node_modules/feed/node_modules/xml2js': { version: '0.5.0' },
	'node_modules/xml2js': { version: '0.4.4' },
	'node_modules/tool': { version: '1.0.0', dev: true, dependencies: { xml2js: '0.4', only: '1' } },
	'node_modules/only': { version: '1.0.0', dev: true },
});

test('package-lock: each version has its own chains, production first, cycles ignored', t => {
	const deps = collectNpmDeps(project(t, { 'package.json': shop, 'package-lock.json': shopLock }));
	const xml = deps.get('npm:xml2js').versionViaPaths;
	assert.deepEqual(xml['0.4.4'], [['npm:soap', 'npm:mid']]);
	assert.deepEqual(xml['0.5.0'], [['npm:feed']]);
	assert.deepEqual(deps.get('npm:only').versionViaPaths['1.0.0'], [['npm:tool']]);
	assert.equal(deps.get('npm:soap').versionViaPaths?.['1.0.0'], undefined, 'a direct dependency is brought by nobody');
});

test('package-lock v1 and yarn.lock give the same chains', t => {
	const pkg = { name: 'a', dependencies: { soap: '1.0.0' } };
	const v1 = collectNpmDeps(project(t, { 'package.json': pkg, 'package-lock.json': { name: 'a', lockfileVersion: 1, dependencies: {
		soap: { version: '1.0.0', requires: { xml2js: '0.4.4' } }, xml2js: { version: '0.4.4' } } } }));
	const yarn = collectNpmDeps(project(t, { 'package.json': pkg, 'yarn.lock': '# yarn lockfile v1\n\nsoap@1.0.0:\n  version "1.0.0"\n  dependencies:\n    xml2js "0.4.4"\n\nxml2js@0.4.4:\n  version "0.4.4"\n' }));
	for (const deps of [v1, yarn]) assert.deepEqual(deps.get('npm:xml2js').versionViaPaths['0.4.4'], [['npm:soap']]);
});

test('no chain is dropped: a package brought by 60 direct dependencies has 60', t => {
	const names = Array.from({ length: 60 }, (_, i) => 'd' + i);
	const pkg = { name: 'wide', dependencies: Object.fromEntries(names.map(n => [n, '1.0.0'])) };
	const deps = collectNpmDeps(project(t, { 'package.json': pkg, 'package-lock.json': lock(pkg, {
		...Object.fromEntries(names.map(n => ['node_modules/' + n, { version: '1.0.0', dependencies: { deep: '1' } }])), 'node_modules/deep': { version: '1.0.0' } }) }));
	assert.equal(deps.get('npm:deep').versionViaPaths['1.0.0'].length, 60);
});

test('report: the plan names the direct dependency, the obsolete package says what brings it, the project has its name and path', t => {
	const other = { name: '@acme/api', dependencies: { report: '1.0.0' } };
	const dir = project(t, { 'package.json': shop, 'package-lock.json': shopLock, 'api/package.json': other,
		'api/package-lock.json': lock(other, { 'node_modules/report': { version: '1.0.0', dependencies: { xml2js: '0.4' } }, 'node_modules/xml2js': { version: '0.4.4' } }) });
	const deps = collectNpmDeps(dir), dep = deps.get('npm:xml2js');
	const cveMatches = [{ dep: { ...dep, version: '0.4.4' }, cve: { id: 'CVE-2023-0842', severity: 'HIGH', score: 7.5, fixVersion: '0.5.0', description: 'x' } }];
	attributeMatchOrigins(cveMatches);
	const payload = { projectInfo: { name: 'root', src: dir }, resolvedDeps: deps, cveMatches, obsoleteResults: [{ dep: { ...dep, version: '0.4.4', manifestPaths: dep.manifestPaths }, reason: 'unmaintained' }],
		parsedManifests: ['package-lock.json', 'api/package-lock.json'].map(f => ({ path: path.join(dir, f), ecosystemType: 'npm' })) };
	const doc = buildFindings(payload);
	assert.deepEqual(doc.descriptors.map(d => [d.path, d.name]), [['api/package-lock.json', '@acme/api'], ['package-lock.json', 'shop']]);
	const owners = new Map(doc.remediation.owners.map(o => [o.location, o.changes.map(c => c.component)]));
	assert.deepEqual(owners.get('package-lock.json'), ['npm:soap']);
	assert.deepEqual(owners.get('api/package-lock.json'), ['npm:report']);
	assert.ok(!JSON.stringify(doc).includes(dir), 'no absolute path is exported');
	const { core } = buildReportModel([JSON.parse(JSON.stringify(doc))]);
	const named = name => core.targets.find(x => x.name === name);
	assert.equal(named('shop').location, 'package-lock.json');
	assert.equal(named('@acme/api').location, 'api/package-lock.json');
	const via = x => core.maintenance.find(m => m.type === 'obsolete' && m.t === x.index).via;
	assert.deepEqual(via(named('shop')), [['npm:soap', 'npm:mid']]);
	assert.deepEqual(via(named('@acme/api')), [['npm:report']]);
});

test('a declared package that others use too is direct in its project, transitive in the project next to it', t => {
	const a = { name: 'a', dependencies: { leaf: '1.0.0', mid: '1.0.0' } }, b = { name: 'b', dependencies: { mid: '1.0.0' } };
	const tree = { 'node_modules/mid': { version: '1.0.0', dependencies: { leaf: '1' } }, 'node_modules/leaf': { version: '1.0.0' } };
	const dir = project(t, { 'a/package.json': a, 'a/package-lock.json': lock(a, tree), 'b/package.json': b, 'b/package-lock.json': lock(b, tree) });
	const deps = collectNpmDeps(dir), cveMatches = [{ dep: { ...deps.get('npm:leaf'), version: '1.0.0' }, cve: { id: 'CVE-2024-0001', severity: 'HIGH', fixVersion: '1.0.1' } }];
	attributeMatchOrigins(cveMatches);
	const doc = JSON.parse(JSON.stringify(buildFindings({ projectInfo: { name: 'root', src: dir }, resolvedDeps: deps, cveMatches })));
	assert.deepEqual(doc.remediation.owners.map(o => [o.location, o.changes.map(c => c.component), o.exceptions.length]).sort(), [['a/package-lock.json', ['npm:leaf'], 0], ['b/package-lock.json', ['npm:mid'], 0]]);
	const { core } = buildReportModel([doc]);
	const rel = Object.fromEntries(core.F.t.map((ti, i) => [core.targets[ti].name, [core.F.rel[i], core.dict.loc[core.F.loc[i]]]]));
	assert.deepEqual(rel, { a: ['direct', 'a/package-lock.json'], b: ['transitive', 'b/package-lock.json'] });
});
