'use strict';
// Independent fixes of the freshness study (lot 0): saved data is never lost when a refresh fails,
// a registry's metadata or a distribution no lane covers is no failure, and a saved copy at hand
// makes a refresh one capped attempt, never a retry schedule.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'vv-lot0-'));
const DAY = 86400000;
// The cache databases are closed before their directory is removed: Windows refuses to delete an open file (EBUSY).

test('EPSS: saved scores past their lifetime stay the answer when the refresh fails', async () => {
	const dir = tmp();
	try {
		const { createCacheRepository } = require('../lib/cache/repository');
		const savedAt = Date.now() - 2 * DAY;
		createCacheRepository(dir).put('catalogue', 'epss', { meta: { fetchedAt: savedAt }, entries: { 'CVE-9999-10001': { score: 0.42, percentile: 0.9 } } });
		const { enrichEpss } = require('../lib/providers/epss/enrich');
		const matches = [{ cve: { id: 'CVE-9999-10001' } }];
		let calls = 0;
		await enrichEpss(matches, { cacheDir: dir, offline: false, fetcher: async () => { calls++; throw Object.assign(new Error('down'), { code: 'ECONNREFUSED' }); } });
		assert.ok(calls >= 1, 'the source was asked again');
		assert.equal(matches[0].cve.epssScore, 0.42);
		assert.equal(matches[0].cve.epssPercentile, 0.9);
		// The saved scores are kept for the next run, with their own date.
		const after = createCacheRepository(dir).get('catalogue', 'epss').value;
		assert.equal(after.entries['CVE-9999-10001'].score, 0.42);
		assert.ok(after.meta.fetchedAt <= savedAt);
	} finally { require('../lib/cache/db').closeCacheDbs(); fs.rmSync(dir, { recursive: true, force: true }); }
});

test('KEV: a failed refresh falls back to the saved catalogue, dated', async () => {
	const dir = tmp();
	try {
		const { createCacheRepository } = require('../lib/cache/repository');
		const savedAt = Date.now() - 2 * DAY;
		createCacheRepository(dir).put('catalogue', 'kev', { _fetchedAt: savedAt, body: { byId: { 'CVE-9999-10002': { dateAdded: '2026-01-01' } } } });
		const { enrichKev } = require('../lib/providers/kev/enrich');
		const matches = [{ cve: { id: 'CVE-9999-10002' } }];
		const checked = [];
		await enrichKev(matches, { cacheDir: dir, offline: false, fetcher: async () => { throw new Error('down'); }, onChecked: c => checked.push(c) });
		assert.equal(matches[0].cve.kev, true);
		assert.deepEqual(checked, [{ source: 'kev', checkedAt: savedAt }]);
	} finally { require('../lib/cache/db').closeCacheDbs(); fs.rmSync(dir, { recursive: true, force: true }); }
});

test('npm registry metadata that could not be read is a note on maintenance, never a failed advisory source', () => {
	const src = fs.readFileSync(path.join(__dirname, '../lib/codecs/npm/registry.js'), 'utf8');
	const warning = src.slice(src.indexOf("type:'source-unavailable', source:'npm'"), src.indexOf('items:unavailable'));
	assert.match(warning, /kind:'limit'/);
	assert.match(warning, /affectsCompleteness:false/);
	assert.equal(require('../lib/scan/reliability').sourceFailed({ type: 'source-unavailable', source: 'npm', capability: 'registry', kind: 'limit', severity: 'info', affectsCompleteness: false }), false);
});

test('a distribution no lane covers is a limit, not a failure', async () => {
	const { assessSystemInventory } = require('../lib/system-inventory/advisories');
	const out = await assessSystemInventory({ distribution: { id: 'nosuchos', versionId: '1' }, packages: [{ manager: 'rpm', name: 'a', version: '1' }] }, { offline: true });
	assert.equal(out.coverage[0].kind, 'limit');
	assert.equal(require('../lib/scan/reliability').checkKind({ ...out.coverage[0], execution: 'partial' }), 'limit');
});

test('a saved copy at hand: one capped attempt, no retry schedule', async () => {
	const { createSourceHealth, guardedFetch, SAVED_COPY } = require('../lib/scan/source-health');
	const health = createSourceHealth();
	let calls = 0, slept = 0;
	const guarded = guardedFetch({ health, retries: 5, sleep: async () => { slept++; }, fetch: async () => { calls++; return new Response('', { status: 503 }); } });
	const res = await guarded('https://api.osv.dev/v1/querybatch', { method: 'POST', [SAVED_COPY]: 1000 });
	assert.equal(res.status, 503);
	assert.equal(calls, 1);
	assert.equal(slept, 0);
	// Without a saved copy, the ordinary schedule retries.
	calls = 0;
	const health2 = createSourceHealth();
	const guarded2 = guardedFetch({ health: health2, retries: 2, sleep: async () => {}, fetch: async () => { calls++; return new Response('', { status: 503 }); } });
	await guarded2('https://api.osv.dev/v1/querybatch', { method: 'POST' }).catch(() => {});
	assert.ok(calls > 1);
});
