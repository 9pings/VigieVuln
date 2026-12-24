'use strict';
// The air-gapped workflow (docs/USAGE.md "Air-gapped audit"): the date of the imported archive in the
// statement of an offline scan, and saved Maven data that stays in force when the network is absent.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { createCacheRepository } = require('../lib/cache/repository');
const { closeCacheDbs } = require('../lib/cache/db');
const { exportCache, importCache } = require('../lib/cache/archive');
const archiveImport = require('../lib/cache/archive-import');
const P = require('../lib/freshness/policy');
const { buildVerification } = require('../lib/freshness/verification');
const { statement, render } = require('../lib/freshness/statement');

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
