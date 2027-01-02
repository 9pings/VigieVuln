'use strict';
// The lockfiles of npm, Yarn, pnpm and Bun (lib/codecs/npm/lockfile.js): what cannot be read is said by the source and
// the system collection alike, an empty project stays silent, and each version keeps its own origin and its own scope.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
const npm = require('../lib/codecs/npm.codec');
const { collectNpmDeps } = require('../lib/codecs/npm/collect');
const { parseBunLock, parsePackageLock } = require('../lib/codecs/npm/parse');
const { withoutForeignMalicious, resolvedOutsideRegistry } = require('../lib/findings/malware');
const { findInText } = require('../lib/inventory/descriptor-refs');

const text = body => typeof body === 'string' ? body : JSON.stringify(body, null, 2);
function project(t, files) {
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'npm-locks-'));
	t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
	for (const [name, body] of Object.entries(files)) {
		fs.mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
		fs.writeFileSync(path.join(dir, name), text(body));
	}
	return dir;
}
const collectSystem = root => require('../lib/cli-collect').collectSystemTarget({ root: fs.realpathSync(root), kind: 'rootfs', metadata: { format: 'directory' } }, { source: 'fixture' });
const names = deps => [...deps.values()].flatMap(d => d.versions.map(v => `${d.name}@${v}`)).sort();

const PINNED = { name: 'x', dependencies: { lodash: '4.17.15' } };
const CONFLICT = '<<<<<<< HEAD\n=======\n>>>>>>> other\n';
const BROKEN = {
	'bun.lock without packages': ['bun.lock', { workspaces: { '': { dependencies: { lodash: '4.17.15' } } } }],
	'bun.lock with an array': ['bun.lock', { workspaces: { '': {} }, packages: [] }],
	'shrinkwrap array': ['npm-shrinkwrap.json', []],
	'package-lock array': ['package-lock.json', []],
	'package-lock null': ['package-lock.json', 'null'],
	'package-lock {}': ['package-lock.json', {}],
	'package-lock v3 without packages': ['package-lock.json', { lockfileVersion: 3 }],
	'package-lock v3 without the declared package': ['package-lock.json', { lockfileVersion: 3, packages: { '': PINNED } }],
	'package-lock v1 of strings': ['package-lock.json', { lockfileVersion: 1, dependencies: { lodash: '4.17.15' } }],
	'package-lock conflict': ['package-lock.json', `{\n${CONFLICT}}`],
	'yarn.lock conflict': ['yarn.lock', CONFLICT],
	'yarn.lock text': ['yarn.lock', 'not a lockfile\n'],
	'yarn.lock blank beside declared packages': ['yarn.lock', '# yarn lockfile v1\n\n'],
	'Berry invalid YAML': ['yarn.lock', '__metadata:\n  version: 8\nfoo: [\n'],
	'Berry conflict': ['yarn.lock', `__metadata:\n  version: 8\n${CONFLICT}`],
	'pnpm text': ['pnpm-lock.yaml', 'not a lockfile'],
	'pnpm list': ['pnpm-lock.yaml', '- a\n- b\n'],
	'pnpm without packages': ['pnpm-lock.yaml', "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      lodash:\n        specifier: 4.17.15\n        version: 4.17.15\n"],
	'pnpm conflict': ['pnpm-lock.yaml', `lockfileVersion: '9.0'\n${CONFLICT}`],
};

test('a lockfile that cannot be read is said, and the exact pins of package.json are kept: source', async t => {
	for (const [label, [file, body]] of Object.entries(BROKEN)) {
		const root = project(t, { 'package.json': PINNED, [file]: body });
		const { deps, warnings } = await npm.collect(root);
		const said = warnings.filter(w => w.type === 'parse-error');
		assert.equal(said.length, 1, label);
		assert.equal(said[0].manifestPath, path.join(root, file), label);
		assert.match(said[0].message, /could not be read \(.+\): the versions it locks are not in this report/, label);
		assert.deepEqual(names(deps), ['lodash@4.17.15'], label);
	}
});

test('a lockfile that cannot be read is said, and the exact pins of package.json are kept: system', async t => {
	for (const [label, [file, body]] of Object.entries(BROKEN)) {
		const target = await collectSystem(project(t, { 'srv/app/package.json': PINNED, [`srv/app/${file}`]: body }));
		const said = target.warnings.filter(w => w.type === 'parse-error');
		assert.deepEqual(said.map(w => w.manifestPath), [`srv/app/${file}`], label);
		const check = target.coverage.find(c => c.collector === 'project-lockfiles');
		assert.deepEqual([check.execution, check.result], ['partial', 'indeterminate'], label);
		assert.deepEqual(target.deps.filter(d => d.name === 'lodash').map(d => `${d.version} ${d.artifactPath}`), ['4.17.15 srv/app/package.json'], label);
	}
});

// As each tool writes it for a project that depends on nothing, or on its own folders only.
const EMPTY = {
	'npm 6': ['package-lock.json', { name: 'x', version: '1.0.0', lockfileVersion: 1 }],
	'npm 4 shrinkwrap': ['npm-shrinkwrap.json', { name: 'x', version: '1.0.0' }],
	'npm 7': ['package-lock.json', { name: 'x', lockfileVersion: 2, requires: true, packages: {} }],
	'npm 9': ['package-lock.json', { name: 'x', lockfileVersion: 3, requires: true, packages: { '': { name: 'x' } } }],
	'Yarn 1': ['yarn.lock', '# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.\n# yarn lockfile v1\n\n\n'],
	'Yarn project root marker': ['yarn.lock', ''],
	'Berry': ['yarn.lock', '# This file\n\n__metadata:\n  version: 8\n  cacheKey: 10c0\n\n"x@workspace:.":\n  version: 0.0.0-use.local\n  resolution: "x@workspace:."\n  languageName: unknown\n  linkType: soft\n'],
	'pnpm 5': ['pnpm-lock.yaml', 'lockfileVersion: 5.4\n\nspecifiers: {}\n'],
	'pnpm 8': ['pnpm-lock.yaml', "lockfileVersion: '6.0'\n\nsettings:\n  autoInstallPeers: true\n"],
	'pnpm 9': ['pnpm-lock.yaml', "lockfileVersion: '9.0'\n\nsettings:\n  autoInstallPeers: true\n\nimporters:\n\n  .: {}\n"],
	'Bun': ['bun.lock', '{\n  "lockfileVersion": 1,\n  "workspaces": {\n    "": {\n      "name": "x",\n    },\n  },\n  "packages": {}\n}\n'],
};
test('the lock of a project that depends on nothing is read, silent and complete', async t => {
	for (const [label, [file, body]] of Object.entries(EMPTY)) {
		for (const manifest of [{ name: 'x' }, { name: 'x', dependencies: { own: 'file:./own' }, optionalDependencies: { maybe: '1.0.0' } }]) {
			const { deps, warnings } = await npm.collect(project(t, { 'package.json': manifest, [file]: '\uFEFF' + text(body) }));
			assert.deepEqual([warnings, deps.size], [[], 0], label);
			const target = await collectSystem(project(t, { 'srv/app/package.json': manifest, [`srv/app/${file}`]: body }));
			assert.deepEqual(target.warnings.filter(w => /lock|shrinkwrap/.test(w.message)), [], label);
			assert.equal(target.coverage.find(c => c.collector === 'project-lockfiles').execution, 'completed', label);
		}
	}
	// The members of a Yarn 1 workspace that only depend on each other: nothing to lock.
	const { warnings } = await npm.collect(project(t, { 'package.json': { private: true, workspaces: ['packages/*'] }, 'yarn.lock': '# yarn lockfile v1\n',
		'packages/a/package.json': { name: '@x/a', dependencies: { '@x/b': '1.0.0' } }, 'packages/b/package.json': { name: '@x/b' } }));
	assert.deepEqual(warnings, []);
});

test('a lockfile read in part keeps what it gives, and is said', async t => {
	const yarn = `# yarn lockfile v1\n\n<<<<<<< HEAD\nlodash@^4.17.0:\n  version "4.17.20"\n=======\nlodash@^4.17.0:\n  version "4.17.21"\n>>>>>>> other\n\nms@2.0.0:\n  version "2.0.0"\n`;
	const { deps, warnings } = await npm.collect(project(t, { 'package.json': { name: 'x', dependencies: { lodash: '^4.17.0', ms: '2.0.0', qs: '6.5.2' } }, 'yarn.lock': yarn }));
	assert.deepEqual(names(deps), ['lodash@4.17.20', 'lodash@4.17.21', 'ms@2.0.0', 'qs@6.5.2']);
	assert.match(warnings.find(w => w.type === 'parse-error').message, /yarn\.lock could be read in part only \(merge conflict markers\)/);

	const lock = { lockfileVersion: 3, packages: { '': { dependencies: { a: '1', b: '1' }, optionalDependencies: { c: '1' } }, 'node_modules/a': { version: '1.0.0' } } };
	const npmLock = await npm.collect(project(t, { 'package-lock.json': lock }));
	assert.deepEqual(names(npmLock.deps), ['a@1.0.0']);
	assert.match(npmLock.warnings[0].message, /1 declared package without an entry/);
});

test('the members of a workspace whose lockfile is broken keep their exact pins', async t => {
	const { deps } = await npm.collect(project(t, { 'package.json': { name: 'root', workspaces: ['packages/*'] }, 'yarn.lock': CONFLICT,
		'packages/a/package.json': { name: 'a', dependencies: { lodash: '4.17.15' } } }));
	assert.deepEqual(names(deps), ['lodash@4.17.15']);
});

test('a broken lockfile does not resolve the findings of the baseline', async t => {
	const { fromScan } = require('../lib/freshness/from-scan'), { buildVerification } = require('../lib/freshness/verification');
	const { diffFindings } = require('../lib/findings/diff');
	const finding = { id: 'CVE-2020-8203', source: 'osv', severity: 'HIGH', dep: { ecosystem: 'npm', coord: 'lodash', version: '4.17.15' } };
	const verify = warnings => buildVerification(fromScan({ warnings }));
	const sound = (await npm.collect(project(t, { 'package.json': { name: 'x' }, 'bun.lock': EMPTY.Bun[1] }))).warnings;
	for (const [label, [file, body]] of Object.entries(BROKEN)) {
		const { warnings } = await npm.collect(project(t, { 'package.json': { name: 'x', dependencies: { lodash: '^4.17.15' } }, [file]: body }));
		const { cve } = diffFindings({ cve: [finding], verification: verify(sound) }, { cve: [], verification: verify(warnings) });
		assert.deepEqual([cve.removed.length, cve.unassessed.length], [0, 1], label);
	}
});

test('an absolute path in a package-lock ends the search for an ancestor', { timeout: 20000 }, async t => {
	const script = `require(${JSON.stringify(require.resolve('../lib/codecs/npm/collect'))}).collectNpmDeps(process.argv[1]).warnings.forEach(w => console.log(w.type))`;
	for (const file of ['package-lock.json', 'npm-shrinkwrap.json']) for (const key of ['/', '/srv/x', '//', 'C:/x', '../x', '.']) {
		const root = project(t, { [file]: { lockfileVersion: 3, packages: { [key]: { dependencies: { x: '*' } } } } });
		const run = require('node:child_process').spawnSync(process.execPath, ['-e', script, root], { encoding: 'utf8', timeout: 10000 });
		assert.equal(run.status, 0, key);
		assert.equal(run.stdout.trim(), key.startsWith('/') ? 'parse-error' : '', key);
	}
});

test('bun.lock: text made to be searched again and again is read in one pass', t => {
	const started = Date.now();
	for (const body of ['{"a": "' + '\\"'.repeat(300000), '/*'.repeat(300000), ','.repeat(300000) + ' '.repeat(300000)])
		assert.throws(() => parseBunLock(path.join(project(t, { 'bun.lock': body }), 'bun.lock')), /parse failed/);
	assert.ok(Date.now() - started < 10000);
});

// npm's own reading (Arborist) of this tree: lodash.dev === false.
const SHARED = { '': { dependencies: { app: '1.0.0' }, devDependencies: { lodash: '4.17.15', tool: '1.0.0' } },
	'node_modules/app': { version: '1.0.0', dependencies: { lodash: '4.17.15' } }, 'node_modules/lodash': { version: '4.17.15' },
	'node_modules/tool': { version: '1.0.0', dev: true, dependencies: { only: '1' } }, 'node_modules/only': { version: '1.0.0', dev: true } };
test('what production needs is production, even declared for development: v1, v2, v3', async t => {
	const manifest = { name: 'x', ...SHARED[''] };
	const v1 = { app: { version: '1.0.0', requires: { lodash: '4.17.15' } }, lodash: { version: '4.17.15' },
		tool: { version: '1.0.0', dev: true, requires: { only: '1' } }, only: { version: '1.0.0', dev: true } };
	for (const [label, lock] of Object.entries({ v1: { lockfileVersion: 1, dependencies: v1 }, 'v1, stale flag': { lockfileVersion: 1, dependencies: { ...v1, lodash: { version: '4.17.15', dev: true } } },
		v2: { lockfileVersion: 2, packages: SHARED, dependencies: v1 }, v3: { lockfileVersion: 3, packages: SHARED } })) {
		const root = project(t, { 'package.json': manifest, 'npm-shrinkwrap.json': lock });
		assert.deepEqual(names((await npm.collect(root, { ignoreTest: true })).deps), ['app@1.0.0', 'lodash@4.17.15'], label);
		const { deps } = await npm.collect(root);
		assert.deepEqual(deps.get('npm:lodash').versionScopes['4.17.15'].includes('dev'), false, label);
		assert.equal(deps.get('npm:only').isDev, true, label);
	}
});

test('a workspace member ships its own version of a package the root has for development', t => {
	const root = project(t, { 'package-lock.json': { lockfileVersion: 3, packages: { '': { workspaces: ['packages/*'], devDependencies: { lodash: '4.17.21' } },
		'node_modules/lodash': { version: '4.17.21', dev: true }, 'node_modules/a': { resolved: 'packages/a', link: true },
		'packages/a': { name: 'a', dependencies: { lodash: '3.0.0' }, devDependencies: { tool: '1' } },
		'packages/a/node_modules/lodash': { version: '3.0.0' }, 'node_modules/tool': { version: '1.0.0', dev: true } } } });
	assert.deepEqual(Object.fromEntries(parsePackageLock(path.join(root, 'package-lock.json')).deps.map(d => [`${d.name}@${d.version}`, d.isDev])),
		{ 'lodash@4.17.21': true, 'lodash@3.0.0': false, 'tool@1.0.0': true });
});

test('a lock without npm flags: the declaration decides, scoped names included', t => {
	const root = project(t, { 'package-lock.json': { lockfileVersion: 3, packages: { '': { dependencies: { app: '1' }, devDependencies: { '@s/tool': '1', lint: '1' } },
		'node_modules/app': { version: '1.0.0' }, 'node_modules/@s/tool': { version: '1.0.0' }, 'node_modules/lint': { version: '1.0.0' } } } });
	assert.deepEqual(parsePackageLock(path.join(root, 'package-lock.json')).deps.map(d => [d.name, d.scope, d.isDev]), [['app', 'prod', false], ['@s/tool', 'dev', true], ['lint', 'dev', true]]);
});

const mal = dep => ({ dep, cve: { id: 'MAL-2026-1234' } });
test('a malicious-package advisory is set aside only when every copy of that version comes from elsewhere', async t => {
	const bun = { workspaces: { '': { dependencies: { widget: '1.0.0', other: '1.0.0' } } }, packages: {
		widget: ['widget@1.0.0', '', {}, 'sha512-test'],
		other: ['other@1.0.0', '', { dependencies: { widget: 'github:org/widget#tag' } }, 'sha512-test'],
		'other/widget': ['widget@github:org/widget#1234567', {}, 'org-widget-1234567'] } };
	const { deps } = await npm.collect(project(t, { 'bun.lock': bun }));
	const widget = deps.get('npm:widget');
	assert.equal(resolvedOutsideRegistry(widget), false, 'its registry metadata is looked up');
	assert.equal(withoutForeignMalicious([mal(widget)]).matches.length, 1);
	assert.equal(withoutForeignMalicious([mal({ ...widget, version: null })]).matches.length, 1, 'no version: every copy counts');

	const git = 'git+ssh://git@github.com/org/widget.git#1234567', tgz = 'https://registry.npmjs.org/widget/-/widget-1.0.0.tgz';
	const lock = (...resolved) => ({ lockfileVersion: 3, packages: Object.fromEntries(resolved.map(([version, url], i) => [`node_modules/p${i}/node_modules/widget`, { version, ...(url ? { resolved: url } : {}) }])) });
	for (const [label, entries, dropped] of [
		['all Git', [['1.0.0', git], ['1.0.0', git]], 1], ['Git, then registry', [['1.0.0', git], ['1.0.0', tgz]], 0], ['Git, then unknown', [['1.0.0', git], ['1.0.0', null]], 0],
		['another version from the registry', [['2.0.0', tgz], ['1.0.0', git]], 1], ['another version from Git', [['2.0.0', git], ['1.0.0', tgz]], 0]]) {
		const record = collectNpmDeps(project(t, { 'package-lock.json': lock(...entries) })).get('npm:widget');
		const result = withoutForeignMalicious([mal({ ...record, version: '1.0.0' })]);
		assert.equal(result.dropped.length, dropped, label);
		if (dropped) assert.equal(result.dropped[0].dep.resolved, git, label);
	}
});

test('a deep graph is stored in the size of the graph, and no chain is shortened', async t => {
	const n = 20000, packages = Object.fromEntries(Array.from({ length: n }, (_, i) => [`p${i}`, [`p${i}@1.0.0`, '', i + 1 < n ? { dependencies: { [`p${i + 1}`]: '1' } } : {}, 'sha512-a']]));
	const root = project(t, { 'bun.lock': { workspaces: { '': { dependencies: { p0: '1' } } }, packages } });
	const before = process.memoryUsage().heapUsed;
	const { deps } = await npm.collect(root);
	assert.ok(process.memoryUsage().heapUsed - before < 400e6); // 200 million stored path elements before
	const last = deps.get(`npm:p${n - 1}`);
	assert.equal(last.via.length, n - 1);
	assert.deepEqual([last.viaPaths.length, last.viaPaths[0].at(-1), last.versionViaPaths['1.0.0'][0].length], [1, `npm:p${n - 2}`, n - 1]);
});

test('system collection: npm-shrinkwrap.json is read, not the package-lock.json beside it', async t => {
	const lock = version => ({ lockfileVersion: 3, packages: { 'node_modules/lodash': { version } } });
	const target = await collectSystem(project(t, { 'srv/app/npm-shrinkwrap.json': lock('4.17.21'), 'srv/app/package-lock.json': lock('4.17.15'), 'srv/b/package-lock.json': lock('4.17.20') }));
	assert.deepEqual(target.deps.filter(d => d.name === 'lodash').map(d => d.version).sort(), ['4.17.20', '4.17.21']);
});

test('the declaration shown is the one of the version, in every lockfile', () => {
	const lines = (file, body, version) => findInText(file, text(body), { ecosystem: 'npm', name: 'next', version }).map(h => h.line);
	const bun = '{\n "packages": {\n  "next": ["next@15.1.0", "", {}, "sha512-a"],\n  "web/next": ["next@12.0.0", "", {}, "sha512-b"],\n  "tgz/next": ["next@https://x.example/next/-/next-9.0.0.tgz", {}, "sha512-c"],\n }\n}';
	assert.deepEqual(['15.1.0', '12.0.0', '9.0.0', '1.0.0', undefined].map(v => lines('bun.lock', bun, v)), [[3], [4], [5], [], [3, 4, 5]]);
	const npmLock = { packages: { 'node_modules/next': { version: '15.1.0', dependencies: { version: '12.0.0' } }, 'node_modules/web/node_modules/next': { version: '12.0.0' } } };
	assert.deepEqual(['15.1.0', '12.0.0'].map(v => lines('package-lock.json', npmLock, v)), [[3], [9]]);
	const v1 = { dependencies: { next: { version: '15.1.0' }, web: { version: '1.0.0', dependencies: { next: { version: '12.0.0' } } } } };
	assert.deepEqual(['15.1.0', '12.0.0'].map(v => lines('package-lock.json', v1, v)), [[3], [9]]);
	assert.deepEqual(['15.1.0', '12.0.0'].map(v => lines('yarn.lock', 'next@^15.0.0:\n  version "15.1.0"\n\nnext@^12.0.0:\n  version "12.0.0"\n', v)), [[1], [4]]);
	assert.deepEqual(['15.1.0', '12.0.0'].map(v => lines('yarn.lock', '"next@npm:^15.0.0":\n  version: 15.1.0\n\n"next@npm:^12.0.0":\n  version: 12.0.0\n', v)), [[1], [4]]);
	assert.deepEqual(['15.1.0', '12.0.0'].map(v => lines('pnpm-lock.yaml', 'packages:\n  next@15.1.0(react@19.0.0):\n    a: 1\n  /next/12.0.0_react@17.0.0:\n    a: 1\n', v)), [[2], [4]]);
});

test('bun.lockb alone is said once, with the command that converts it', async t => {
	const alone = project(t, { 'bun.lockb': 'binary' });
	assert.equal(npm.detect(alone), true);
	assert.deepEqual((await npm.collect(alone)).warnings.map(w => [w.type, w.manifestPath, /bun install --save-text-lockfile/.test(w.message)]), [['no-lockfile', path.join(alone, 'bun.lockb'), true]]);

	const root = project(t, { 'bun.lockb': 'binary', 'package.json': { name: 'r', workspaces: ['packages/*'] }, 'packages/a/package.json': { name: 'a', dependencies: { lodash: '4.17.15', ms: '^2.0.0' } } });
	const { deps, warnings } = await npm.collect(root);
	assert.deepEqual(names(deps), ['lodash@4.17.15']);
	assert.equal(warnings.filter(w => /--save-text-lockfile/.test(w.message)).length, 1);
	assert.ok(warnings.every(w => !/npm install|yarn install/.test(w.message)));
	assert.deepEqual((await npm.collect(project(t, { 'bun.lockb': 'binary', 'bun.lock': EMPTY.Bun[1] }))).warnings, []);

	const target = await collectSystem(project(t, { 'srv/app/bun.lockb': 'binary' }));
	assert.deepEqual(target.warnings.filter(w => /--save-text-lockfile/.test(w.message)).map(w => [w.type, w.manifestPath]), [['no-lockfile', 'srv/app/bun.lockb']]);
	assert.equal(target.coverage.find(c => c.collector === 'project-lockfiles').execution, 'completed');
});

test('Yarn 1 writes a dependency of empty range with its name alone: it is read, not an unreadable entry', async t => {
	const lock = '# yarn lockfile v1\n\n\noauth:\n  version "0.9.14"\n\n"@a/b":\n  version "1.0.0"\n  dependencies:\n    oauth ""\n\nms@^2.0.0:\n  version "2.1.0"\n';
	const { deps, warnings } = await npm.collect(project(t, { 'yarn.lock': lock, 'package.json': { name: 'x', dependencies: { '@a/b': '', ms: '^2.0.0' } } }));
	assert.deepEqual([names(deps), warnings], [['@a/b@1.0.0', 'ms@2.1.0', 'oauth@0.9.14'], []]);
	assert.deepEqual(findInText('yarn.lock', lock, { ecosystem: 'npm', name: 'oauth', version: '0.9.14' }).map(e => e.line), [4]);
});

// A lockfile behind its package.json: what it lacks is said once, and the report stays complete.
const LOCKS = {
	'package-lock.json v3': ['package-lock.json', { lockfileVersion: 3, packages: { '': { dependencies: { a: '1.0.0' } }, 'node_modules/a': { version: '1.0.0' } } }],
	'package-lock.json v1': ['package-lock.json', { lockfileVersion: 1, dependencies: { a: { version: '1.0.0' } } }],
	'yarn.lock v1': ['yarn.lock', '# yarn lockfile v1\n\na@1.0.0:\n  version "1.0.0"\n'],
	'yarn.lock berry': ['yarn.lock', '__metadata:\n  version: 8\n"a@npm:1.0.0":\n  version: 1.0.0\n  resolution: "a@npm:1.0.0"\n"x@workspace:.":\n  version: 0.0.0-use.local\n  resolution: "x@workspace:."\n  dependencies:\n    a: "npm:1.0.0"\n'],
	'pnpm-lock.yaml': ['pnpm-lock.yaml', "lockfileVersion: '9.0'\noverrides:\n  gone@1: '-'\nimporters:\n  .:\n    dependencies:\n      a:\n        specifier: 1.0.0\n        version: 1.0.0\nsnapshots:\n  a@1.0.0: {}\n"],
	'bun.lock': ['bun.lock', { workspaces: { '': { dependencies: { a: '1.0.0' } } }, packages: { a: ['a@1.0.0', '', {}, 'sha512-a'] } }],
};
test('a lockfile behind package.json is said once, its exact pins are assessed and nothing is unreadable', async t => {
	const { warningKind } = require('../lib/scan/reliability');
	for (const [label, [file, body]] of Object.entries(LOCKS)) {
		const manifest = { name: 'x', dependencies: { a: '1.0.0', b: '2.0.0', real: 'npm:alias-target@3.0.0', c: '^3.0.0', any: '*' }, devDependencies: { d: '1' } };
		const root = project(t, { 'package.json': manifest, [file]: body }), { deps, warnings } = await npm.collect(root);
		assert.deepEqual(names(deps), ['a@1.0.0', 'alias-target@3.0.0', 'b@2.0.0'], label);
		assert.deepEqual(warnings.map(w => [w.type, w.manifestPath, warningKind(w)]), [['no-lockfile', path.join(root, file), 'limit']], label);
		assert.match(warnings[0].message, /is behind package\.json: 5 declared package\(s\) not in it \(b, real, c, …\) — best-effort: 2 pinned dep\(s\) scanned, 3 range\(s\) skipped \(run "(?:npm|yarn|pnpm|bun) install"/, label);
		assert.match((await npm.collect(root, { ignoreTest: true })).warnings[0].message, /4 declared package/, label);

		const target = await collectSystem(project(t, { 'srv/app/package.json': manifest, [`srv/app/${file}`]: body }));
		assert.deepEqual(target.deps.map(d => `${d.name}@${d.version} ${d.artifactPath}`).sort(), [`a@1.0.0 srv/app/${file}`, 'alias-target@3.0.0 srv/app/package.json', 'b@2.0.0 srv/app/package.json'], label);
		assert.deepEqual(target.warnings.filter(w => /behind package\.json/.test(w.message)).map(w => [w.type, w.manifestPath]), [['no-lockfile', `srv/app/${file}`]], label);
		assert.equal(target.coverage.find(c => c.collector === 'project-lockfiles').execution, 'completed', label);
	}
});

test('what a package manager does not write in an up-to-date lockfile is not missing from it', async t => {
	for (const [label, [file, body]] of Object.entries(LOCKS)) {
		const manifest = { name: 'x', dependencies: { a: '1.0.0', maybe: '1.0.0', f: 'file:./f', l: 'link:../l', w: 'workspace:*', p: 'portal:../p', h: './h', ...(file === 'pnpm-lock.yaml' ? { gone: '1.0.0' } : {}) },
			optionalDependencies: { maybe: '1.0.0', 'os-only': '1.0.0' }, peerDependencies: { react: '18.0.0' } };
		const { deps, warnings } = await npm.collect(project(t, { 'package.json': manifest, [file]: body }));
		assert.deepEqual([names(deps), warnings], [['a@1.0.0'], []], label);
	}
	// A member of a Yarn 1 workspace depends on another one, whose directory the walk does not enter.
	const members = { 'package.json': { private: true, workspaces: ['packages/*'] }, 'yarn.lock': LOCKS['yarn.lock v1'][1], 'packages/build/package.json': { name: '@x/build' } };
	assert.deepEqual((await npm.collect(project(t, { ...members, 'packages/web/package.json': { name: 'web', dependencies: { '@x/build': '1.0.0', a: '1.0.0' } } }))).warnings, []);
	// Another lockfile of the project is up to date.
	const both = await npm.collect(project(t, { 'package.json': { name: 'x', dependencies: { a: '1.0.0', b: '2.0.0' } }, 'package-lock.json': LOCKS['package-lock.json v3'][1], 'yarn.lock': LOCKS['yarn.lock v1'][1] + '\nb@2.0.0:\n  version "2.0.0"\n' }));
	assert.deepEqual([names(both.deps), both.warnings], [['a@1.0.0', 'b@2.0.0'], []]);
});

test('the members of a workspace are compared with its lockfile, each at its own place', async t => {
	const files = { 'package.json': { name: 'r', workspaces: ['packages/*'] }, 'packages/web/package.json': { name: 'web', dependencies: { a: '1.0.0', b: '2.0.0' } },
		'package-lock.json': { lockfileVersion: 3, packages: { '': { name: 'r', workspaces: ['packages/*'] }, 'node_modules/web': { resolved: 'packages/web', link: true }, 'packages/web': { dependencies: { a: '1.0.0' } },
			'node_modules/a': { version: '1.0.0', dependencies: { b: '1' } }, 'node_modules/a/node_modules/b': { version: '1.0.0' } } } };
	const root = project(t, files), { deps, warnings } = await npm.collect(root);
	assert.deepEqual(names(deps), ['a@1.0.0', 'b@1.0.0', 'b@2.0.0'], 'the b of another package is not the one web declares');
	assert.deepEqual(deps.get('npm:b').versionPaths['2.0.0'], [path.join(root, 'packages/web/package.json')]);
	assert.equal(warnings.length, 1);
});

test('a lockfile without a package that another one needs is read in part, as npm and pnpm refuse it', async t => {
	const lock = entry => ({ lockfileVersion: 3, packages: { '': { dependencies: { a: '1' } }, 'node_modules/a': { version: '1.0.0', dependencies: { b: '2' }, ...entry } } });
	const types = async (file, body) => (await npm.collect(project(t, { [file]: body }))).warnings.map(w => w.type);
	assert.deepEqual(await types('package-lock.json', lock({})), ['parse-error']);
	for (const healthy of [{ optional: true }, { inBundle: true }, { bundleDependencies: ['b'] }, { optionalDependencies: { b: '2' } }]) assert.deepEqual(await types('package-lock.json', lock(healthy)), [], JSON.stringify(healthy));
	const pnpm = section => `lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      a:\n        specifier: 1.0.0\n        version: 1.0.0\nsnapshots:\n  a@1.0.0:\n    ${section}:\n      b: 2.0.0\n`;
	assert.deepEqual(await types('pnpm-lock.yaml', pnpm('dependencies')), ['parse-error']);
	assert.deepEqual(await types('pnpm-lock.yaml', pnpm('optionalDependencies')), []);
});

test('the system collection keeps the same pins as the source one: shrinkwrap, members of a workspace', async t => {
	const pin = { name: 'web', dependencies: { pin: '1.2.3' } }, workspace = { name: 'r', workspaces: ['packages/*'] };
	for (const [label, files, expected] of [
		['a readable package-lock.json that npm ignores', { 'package.json': pin, 'npm-shrinkwrap.json': '{', 'package-lock.json': { lockfileVersion: 3, packages: { 'node_modules/other': { version: '1.0.0' } } } }, 'package.json'],
		['Yarn workspace', { 'package.json': workspace, 'packages/web/package.json': pin, 'yarn.lock': CONFLICT }, 'packages/web/package.json'],
		['pnpm workspace', { 'package.json': { name: 'r' }, 'pnpm-workspace.yaml': 'packages:\n  - packages/*\n', 'packages/web/package.json': pin, 'pnpm-lock.yaml': CONFLICT }, 'packages/web/package.json'],
	]) {
		assert.deepEqual(names((await npm.collect(project(t, files))).deps), ['pin@1.2.3'], label);
		const target = await collectSystem(project(t, Object.fromEntries(Object.entries(files).map(([file, body]) => [`srv/app/${file}`, body]))));
		assert.deepEqual(target.deps.map(d => `${d.name}@${d.version} ${d.artifactPath}`), [`pin@1.2.3 srv/app/${expected}`], label);
	}
	// A member directory written in the lockfile stays within the project.
	const root = project(t, { 'srv/app/package.json': { name: 'r' }, 'srv/out/package.json': pin,
		'srv/app/pnpm-lock.yaml': "lockfileVersion: '9.0'\nimporters:\n  ../out:\n    dependencies: {}\n  linked:\n    dependencies: {}\npackages:\n  a@1.0.0: {}\n" });
	fs.symlinkSync(path.join(root, 'srv/out'), path.join(root, 'srv/app/linked'), 'junction');
	assert.deepEqual((await collectSystem(root)).deps.map(d => d.name), ['a']);
});

test('only a full version is a pin: "1", "2.0" and "1.2.x" are ranges for npm', async t => {
	const manifest = { name: 'x', dependencies: { one: '1', two: '2.0', star: '1.2.x', hyphen: '1.2.3 - 2.0.0', either: '1.2.3||2.0.0', exact: '1.2.3', equal: '=1.2.4', v: 'v1.2.5', pre: '1.0.0-rc.1' } };
	const expected = ['equal@1.2.4', 'exact@1.2.3', 'pre@1.0.0-rc.1', 'v@1.2.5'];
	const { deps, warnings } = await npm.collect(project(t, { 'package.json': manifest }));
	assert.deepEqual(names(deps), expected);
	assert.match(warnings[0].message, /4 pinned dep\(s\) scanned, 5 range\(s\) skipped/);
	assert.deepEqual(names((await collectSystem(project(t, { 'srv/app/package.json': manifest, 'srv/app/bun.lock': '{' }))).deps.map(d => ({ ...d, versions: [d.version] }))), expected);
});
