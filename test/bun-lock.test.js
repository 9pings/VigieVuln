'use strict';
/**
 * bun.lock (Bun 1.2 and later). The shapes are those Bun 1.3 and 1.5 write; the parser was compared with
 * `bun pm ls --all` and with what `bun install --production` installs on real projects.
 */
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
const npm = require('../lib/codecs/npm.codec');
const { parseBunLock } = require('../lib/codecs/npm/parse');
const { findDeclarations } = require('../lib/inventory/descriptor-refs');

const LOCK = `{
  "lockfileVersion": 1,
  // trailing commas and comments, "a, }" in a string
  "workspaces": {
    "": {
      "name": "shop",
      "dependencies": { "app-prod": "^1.0.0", "lodash-old": "npm:lodash@4.17.15", "local": "file:./vendor/local", "from-git": "github:user/from-git#v1", },
      "devDependencies": { "jest-fake": "1.0.0", "archive": "https://registry.npmjs.org/archive/-/archive-2.0.1.tgz" },
    },
    "packages/api": {
      "name": "@shop/api",
      "dependencies": { "ms": "2.0.0", "@shop/lib": "workspace:*" },
      "optionalDependencies": { "deep": "99.0.0" },
      "unresolved": ["deep"],
    },
    "packages/lib": { "name": "@shop/lib", "dependencies": { "shared": "^1.0.0" } },
  },
  "packages": {
    "@shop/api": ["@shop/api@workspace:packages/api"],

    "@shop/lib": ["@shop/lib@workspace:packages/lib"],

    "app-prod": ["app-prod@1.2.0", "", { "dependencies": { "ms": "^2.1.0", "@s/pkg": "^1.0.0" }, "peerDependencies": { "host": "*", "absent": "*" }, "optionalPeers": ["host", "absent"] }, "sha512-a=="],

    "archive": ["archive@https://registry.npmjs.org/archive/-/archive-2.0.1.tgz", {}, "sha512-b=="],

    "deep": ["deep@1.0.1", "", {}, "sha512-c=="],

    "from-git": ["from-git@github:user/from-git#abc1234", { "dependencies": { "shared": "^1.0.0" } }, "user-from-git-abc1234"],

    "host": ["host@3.0.0", "", {}, "sha512-d=="],

    "jest-fake": ["jest-fake@1.0.0", "", { "dependencies": { "host": "^3.0.0", "deep": "^1.0.0", "ms": "1.0.0" } }, "sha512-e=="],

    "local": ["local@file:vendor/local", { "dependencies": { "qs": "6.5.2" } }],

    "lodash-old": ["lodash@4.17.15", "", {}, "sha512-f=="],

    "ms": ["ms@2.1.3", "", {}, "sha512-g=="],

    "qs": ["qs@6.5.2", "https://npm.example/", {}, "sha512-h=="],

    "@s/pkg": ["@s/pkg@1.0.0", "", { "dependencies": { "ms": "0.7.0" } }, "sha512-i=="],

    "shared": ["shared@1.0.0", "", {}, "sha512-j=="],

    "@s/pkg/ms": ["ms@0.7.0", "", {}, "sha512-k=="],

    "@shop/api/ms": ["ms@2.0.0", "", {}, "sha512-l=="],

    "jest-fake/ms": ["ms@1.0.0", "", {}, "sha512-m=="],
  }
}
`;
const project = (t, files) => {
	const root = fs.mkdtempSync(path.join(os.tmpdir(), 'fad-bun-'));
	t.after(() => fs.rmSync(root, { recursive: true, force: true }));
	for (const [file, text] of Object.entries(files)) {
		fs.mkdirSync(path.dirname(path.join(root, file)), { recursive: true });
		fs.writeFileSync(path.join(root, file), text);
	}
	return root;
};

test('bun.lock: every package under its real name, with its scope and what brings it', t => {
	const root = project(t, { 'bun.lock': LOCK });
	const lock = parseBunLock(path.join(root, 'bun.lock'));
	const got = Object.fromEntries(lock.deps.map(d => [`${d.name}@${d.version}`, `${d.scope}${d.isDev ? ' dev' : ''}${d.via?.length ? ' ' + d.via.join('>') : ''}`]));
	assert.deepEqual(got, {
		'app-prod@1.2.0': 'prod',
		'archive@2.0.1': 'dev dev',
		'deep@1.0.1': 'transitive dev npm:jest-fake', // the optional one of @shop/api was not resolved
		'from-git@null': 'prod',
		'host@3.0.0': 'transitive npm:app-prod', // an optional peer: installed in production
		'jest-fake@1.0.0': 'dev dev',
		'lodash@4.17.15': 'prod',
		'ms@2.1.3': 'transitive npm:app-prod',
		'ms@2.0.0': 'prod',
		'ms@0.7.0': 'transitive npm:app-prod>npm:@s/pkg',
		'ms@1.0.0': 'transitive dev npm:jest-fake',
		'qs@6.5.2': 'prod', // declared by a folder of the project
		'@s/pkg@1.0.0': 'transitive npm:app-prod',
		'shared@1.0.0': 'prod',
	});
	assert.equal(lock.deps.find(d => d.name === 'lodash').alias, 'lodash-old');
	assert.equal(lock.deps.find(d => d.name === 'qs').resolved, 'https://npm.example/');
	assert.deepEqual(lock.importers, ['packages/api', 'packages/lib']);
	assert.deepEqual(findDeclarations(path.join(root, 'bun.lock'), { ecosystem: 'npm', namespace: '', name: 'lodash', artifactId: 'lodash' }).length, 1);
});

test('bun.lock: a scan reads it once for the whole workspace', async t => {
	const manifest = (name, more) => JSON.stringify({ name, version: '1.0.0', ...more });
	const root = project(t, {
		'bun.lock': LOCK, 'package.json': manifest('shop', { workspaces: ['packages/*'], dependencies: { 'app-prod': '^1.0.0' } }),
		'packages/api/package.json': manifest('@shop/api', { dependencies: { ms: '2.0.0' } }), 'packages/lib/package.json': manifest('@shop/lib', { dependencies: { shared: '^1.0.0' } }),
	});
	assert.equal(npm.detect(root), true);
	const { deps, warnings, parsedManifests } = await npm.collect(root);
	assert.deepEqual(warnings, []);
	assert.ok(parsedManifests.includes(path.join(root, 'bun.lock')));
	const ms = deps.get('npm:ms');
	assert.deepEqual([...ms.versions].sort(), ['0.7.0', '1.0.0', '2.0.0', '2.1.3']);
	assert.deepEqual(ms.versionPaths['2.0.0'], [path.join(root, 'bun.lock')]);
	assert.deepEqual(ms.versionViaPaths['0.7.0'], [['npm:app-prod', 'npm:@s/pkg']]);
	const production = await npm.collect(root, { ignoreTest: true });
	assert.equal(production.deps.has('npm:jest-fake'), false);
	assert.equal(production.deps.has('npm:host'), true);
});

test('bun.lock: a lock that cannot be read is said, and so is the binary format', async t => {
	const manifest = JSON.stringify({ name: 'x', dependencies: { a: '1.0.0', b: '^2.0.0' } });
	for (const text of ['{ "lockfileVersion": 1, <<<<<<< HEAD', '[]', '{"workspaces":{},"packages":{"a":"a@1.0.0"}}']) {
		const { deps, warnings } = await npm.collect(project(t, { 'package.json': manifest, 'bun.lock': text }));
		assert.ok(warnings.some(w => w.type === 'parse-error' && /bun\.lock could not be read/.test(w.message)), text);
		assert.equal(deps.get('npm:a').version, '1.0.0');
	}
	const { warnings } = await npm.collect(project(t, { 'package.json': manifest, 'bun.lockb': 'binary' }));
	assert.match(warnings[0].message, /bun\.lockb is not read: run "bun install --save-text-lockfile/);
});

test('npm: npm-shrinkwrap.json is read, before the package-lock.json beside it', async t => {
	const lock = version => JSON.stringify({ name: 'x', lockfileVersion: 3, packages: { '': { dependencies: { a: '*' } }, 'node_modules/a': { version } } });
	const { deps } = await npm.collect(project(t, { 'npm-shrinkwrap.json': lock('1.0.0'), 'package-lock.json': lock('2.0.0') }));
	assert.deepEqual(deps.get('npm:a').versions, ['1.0.0']);
});
