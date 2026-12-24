'use strict';
// The air-gapped workflow (docs/USAGE.md "Air-gapped audit"): the date of the imported archive in the
// statement of an offline scan, and saved Maven data that stays in force when the network is absent.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { createCacheRepository } = require('../lib/cache/repository');
const { closeCacheDbs } = require('../lib/cache/db');
const { exportCache, importCache } = require('../lib/cache/archive');
const archiveImport = require('../lib/cache/archive-import');
const P = require('../lib/freshness/policy');
const { buildVerification } = require('../lib/freshness/verification');
const { statement, render } = require('../lib/freshness/statement');
const policy = require('../lib/cache/policy');

const H = 3600e3, D = 24 * H;
function dirs(t) {
	const base = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-airgap-'));
	t.after(() => { closeCacheDbs(); fs.rmSync(base, { recursive: true, force: true }); });
	return { base, source: path.join(base, 'source'), target: path.join(base, 'target'), archive: path.join(base, 'cache.tar.gz') };
}

test('cache import records the archive date in the cache itself; an offline scan reads it, an online one does not', async t => {
	const f = dirs(t);
	createCacheRepository(f.source).put('fixture', 'key', 'value', { fetchedAt: Date.now() - H });
	const before = Date.now();
	await exportCache(f.archive, { sourceDir: f.source });
	await importCache(f.archive, { targetDir: f.target });
	const record = archiveImport.read(f.target);
	assert.ok(record, 'the import is recorded');
	assert.ok(Date.parse(record.createdAt) >= before - 1000 && Date.parse(record.createdAt) <= Date.now());
	// Only the database is kept in the cache directory (lib/cache/startup.js): the record lives in it.
	assert.deepEqual(fs.readdirSync(f.target).filter(n => !n.startsWith('cache.sqlite')), []);
	assert.deepEqual(archiveImport.forVerification({ offline: true, cacheDir: f.target }), { createdAt: record.createdAt });
	assert.equal(archiveImport.forVerification({ offline: false, cacheDir: f.target }), null);
	// A merge keeps the newer archive's date; a replacing import starts over.
	archiveImport.record(f.target, '2026-01-01T00:00:00.000Z');
	assert.equal(archiveImport.read(f.target).createdAt, record.createdAt);
	archiveImport.record(f.target, '2026-01-01T00:00:00.000Z', { replace: true });
	assert.equal(archiveImport.read(f.target).createdAt, '2026-01-01T00:00:00.000Z');
	// A cache that never imported an archive has nothing to say, and nothing is created for it.
	assert.equal(archiveImport.forVerification({ offline: true, cacheDir: path.join(f.base, 'none') }), null);
	assert.equal(fs.existsSync(path.join(f.base, 'none')), false);
});

test('"archive of <date>" follows the statement of an offline scan whose data is no newer than the archive', () => {
	const NOW = Date.UTC(2026, 11, 24, 12), units = [{ id: 'lodash@4.17.15', kind: 'npm', ecosystem: 'npm', scope: 'npm', name: 'lodash', version: '4.17.15', checks: { osv: NOW - 3 * D } }];
	const offline = P.resolve({ preset: 'offline' });
	const v = buildVerification({ policy: offline, now: NOW, offline: true, units, archive: { createdAt: new Date(NOW - 3 * D + H).toISOString() } });
	assert.equal(render(statement(v))[0], '✔ Complete as of 2026-12-21 · 1 package checked · archive of 2026-12-21');
	assert.equal(render(statement(v, { lang: 'fr' }))[0], '✔ Complet au 2026-12-21 · 1 paquet vérifié · archive du 2026-12-21');
	// Data refreshed after the import is not "the archive".
	const newer = buildVerification({ policy: offline, now: NOW, offline: true, units, archive: { createdAt: new Date(NOW - 5 * D).toISOString() } });
	assert.equal(newer.archive, null);
	assert.equal(render(statement(newer))[0], '✔ Complete as of 2026-12-21 · 1 package checked');
});

test('a saved POM of a published version is not asked again for its age, and a failed refresh keeps it', async t => {
	const f = dirs(t);
	t.after(() => policy.setForceUpdate(false));
	const { fetchPom } = require('../lib/codecs/maven/transitive');
	const repos = [{ name: 'central', url: 'https://repo1.maven.org/maven2/', central: true }, { name: 'mirror', url: 'https://mirror.example.test/maven2/', central: true, mirror: true }];
	const repo = createCacheRepository(f.base);
	const old = Date.now() - 3 * D;
	repo.put('maven-pom', 'org.example__lib__1.0.pom', '<project><artifactId>lib</artifactId></project>', { fetchedAt: old });
	repo.put('maven-pom', 'org.example__lib__1.1-SNAPSHOT.pom', '<project><artifactId>snap</artifactId></project>', { fetchedAt: old });
	let calls = 0;
	const down = async () => { calls++; throw Object.assign(new TypeError('fetch failed'), { cause: { code: 'EAI_AGAIN' } }); };
	const opts = { cacheDir: path.join(f.base, 'poms-cache'), repos, fetcher: down };
	assert.equal(await fetchPom('org.example', 'lib', '1.0', opts), '<project><artifactId>lib</artifactId></project>');
	assert.equal(calls, 0, 'a published POM three days old is current');
	// A SNAPSHOT past its refresh is asked again; without an answer the saved POM stays.
	assert.equal(await fetchPom('org.example', 'lib', '1.1-SNAPSHOT', opts), '<project><artifactId>snap</artifactId></project>');
	assert.ok(calls > 0, 'the SNAPSHOT was asked again');
	// Asked again on request (--refresh-after 0), without network: the saved POM stays.
	policy.setForceUpdate(true); calls = 0;
	assert.equal(await fetchPom('org.example', 'lib', '1.0', opts), '<project><artifactId>lib</artifactId></project>');
	assert.ok(calls > 0, 'asked again on request');
});

test('a failed refresh of Maven version lists keeps the saved ones (outdated, version ranges)', t => {
	const f = dirs(t);
	// The module captures the cache directory at load time: run it in a child with its own home.
	execFileSync(process.execPath, ['-e', `
const assert = require('node:assert/strict'), path = require('node:path');
require('node:os').homedir = () => process.argv[1];
const dir = require('./lib/cache/directory').getCacheDir();
const cache = require('./lib/cache/json'), repo = require('./lib/cache/repository').createCacheRepository(dir);
const stale = Date.now() - 3 * 24 * 3600e3;
cache.save(dir, 'version-cache.json', { meta: { fetchedAt: stale }, entries: { 'org.example:demo': { latest: '2.0.0', releaseDate: '2026-01-01', source: 'central' } } });
repo.put('maven-metadata', 'org.example__demo__maven-metadata-repos.xml', '<metadata><versioning><versions><version>1.0.0</version><version>1.5.0</version></versions></versioning></metadata>', { fetchedAt: stale });
globalThis.fetch = async () => { throw Object.assign(new TypeError('fetch failed'), { cause: { code: 'EAI_AGAIN' } }); };
const repos = [{ name: 'central', url: 'https://repo1.maven.org/maven2/', central: true }];
(async () => {
	const dep = { ecosystem: 'maven', groupId: 'org.example', artifactId: 'demo', name: 'demo', version: '1.0.0', scope: 'compile' };
	const out = await require('./lib/maintenance/outdated').checkOutdatedDeps(new Map([['demo', dep]]), { repos, onProgress() {} });
	assert.deepEqual(out.map(r => r.latest), ['2.0.0'], 'the saved latest version stays when Maven Central does not answer');
	assert.deepEqual(await require('./lib/codecs/maven/transitive').fetchMetadataVersions('org.example', 'demo', { repos, cacheDir: path.join(dir, 'poms-cache') }), ['1.0.0', '1.5.0']);
})().catch(error => { console.error(error); process.exitCode = 1; });
`, f.base], { cwd: path.resolve(__dirname, '..'), encoding: 'utf8', env: { ...process.env, HOME: f.base, USERPROFILE: f.base, XDG_CACHE_HOME: '', XDG_CONFIG_HOME: '' } });
});
