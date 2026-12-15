const isolatedTestCache = require('./helpers/isolated-cache')('osv-offline-replay');
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
const { queryBatch } = require('../lib/providers/osv/query');
const { openAdvisoryStore, documentHash } = require('../lib/advisories/store');

// An offline scan replays the answers the online scan saved. PyPI and Packagist ranges cannot be
// evaluated locally (vulnVerdict), so the saved consultation of a version is the only evidence that
// an advisory of its package does not name it.
const pkg = version => ({ ecosystem: 'pypi', name: 'demo', version, versions: [version] });
const modified = new Date(Date.now() - 10 * 86400e3).toISOString();
// OSV's API returns the free-form maps of a record with their keys in varying order.
const advisory = order => ({
	id: 'GHSA-demo-0001', modified, published: modified, summary: 'Synthetic advisory',
	database_specific: order ? { severity: 'HIGH', github_reviewed: true, cwe_ids: ['CWE-79'] } : { cwe_ids: ['CWE-79'], github_reviewed: true, severity: 'HIGH' },
	affected: [{ package: { ecosystem: 'PyPI', name: 'demo' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '1.5' }] }], versions: ['1.0'] }],
});
const json = body => ({ ok: true, status: 200, json: async () => body });
function source({ listed, order = true }) {
	return async (url, init) => {
		if (url.includes('querybatch')) {
			const queries = JSON.parse(init.body).queries;
			return json({ results: queries.map(q => listed.includes(q.version) ? { vulns: [{ id: 'GHSA-demo-0001' }] } : {}) });
		}
		if (url.endsWith('/v1/vulns/GHSA-demo-0001')) return json(advisory(order));
		throw Error(`unexpected request ${url}`);
	};
}
function fixture(t) {
	const cacheDir = fs.mkdtempSync(path.join(isolatedTestCache, 'osv-replay-'));
	t.after(() => { require('../lib/cache/db').closeCacheDbs(); fs.rmSync(cacheDir, { recursive: true, force: true }); });
	return cacheDir;
}
async function scan(cacheDir, deps, opts = {}) {
	const consulted = [], warnings = [];
	const matches = await queryBatch(deps, { cacheDir, allowStaleFallback: true, onConsulted: (d, s) => consulted.push(`${d.version}:${s}`),
		onWarning: w => warnings.push(w), ...opts });
	return { matches, consulted, warnings };
}
const tick = () => new Promise(resolve => setTimeout(resolve, 5));

test('the same record in another key order is not a revision', t => {
	const cacheDir = fixture(t), store = openAdvisoryStore({ cacheDir });
	t.after(() => store.close());
	const first = Date.now() - 60000;
	store.commit({ records: [{ source: 'osv', document: advisory(true), fetchedAt: first }],
		queries: [{ source: 'osv', ecosystem: 'PyPI', name: 'demo', version: '2.0', ids: [], fetchedAt: first + 1000, complete: true }] });
	store.commit({ records: [{ source: 'osv', document: advisory(false), fetchedAt: first + 30000 }] });
	const record = store.getRecord('osv', 'GHSA-demo-0001');
	assert.notEqual(JSON.stringify(record.document), JSON.stringify(advisory(true)), 'the response as received is kept');
	assert.equal(record.contentChangedAt, first, 'reordered keys do not date a new revision');
	assert.equal(documentHash(advisory(true)), documentHash(advisory(false)));
	assert.equal(store.getPackageView({ source: 'osv', ecosystem: 'PyPI', name: 'demo', version: '2.0' }).querySuperseded, false);
});

test('offline replay keeps a consultation after another scan fetched its records again in another key order', async t => {
	const cacheDir = fixture(t);
	await scan(cacheDir, [pkg('1.0')], { fetcher: source({ listed: ['1.0'], order: true }) });
	await tick();
	const online = await scan(cacheDir, [pkg('2.0')], { fetcher: source({ listed: ['1.0'], order: true }) });
	assert.deepEqual(online.consulted, ['2.0:osv']);
	await tick();
	// A concurrent scan of the other version reads the advisory again: same revision, other key order.
	await scan(cacheDir, [pkg('1.0')], { forceUpdate: true, fetcher: source({ listed: ['1.0'], order: false }) });
	const offline = await scan(cacheDir, [pkg('2.0')], { offline: true, fetcher: () => assert.fail('network') });
	assert.deepEqual(offline.consulted, ['2.0:osv'], 'the saved consultation still answers offline');
	assert.equal(offline.matches.length, 0);
	assert.ok(!offline.warnings.some(w => w.type === 'advisory-evidence'), 'nothing is left undecidable');
});

test('offline replay of a cold cache keeps every version consulted in one refresh', async t => {
	const cacheDir = fixture(t);
	const online = await scan(cacheDir, [pkg('1.0'), pkg('2.0')], { fetcher: source({ listed: ['1.0'] }) });
	assert.deepEqual(online.consulted.sort(), ['1.0:osv', '2.0:osv']);
	assert.deepEqual(online.matches.map(m => m.dep.version), ['1.0']);
	const offline = await scan(cacheDir, [pkg('1.0'), pkg('2.0')], { offline: true, fetcher: () => assert.fail('network') });
	assert.deepEqual(offline.consulted.sort(), ['1.0:osv', '2.0:osv'], 'the advisory read for 1.0 does not leave 2.0 undecided');
	assert.deepEqual(offline.matches.map(m => m.dep.version), ['1.0'], 'offline states what the online scan stated');
	assert.ok(!offline.warnings.some(w => w.type === 'advisory-evidence'));
});

test('offline replay keeps a consultation when another scan saves the package\'s advisories afterwards', async t => {
	// Two scans of one cold cache: the first asks OSV about 2.0 (nothing listed), the second, a moment
	// later, about 1.0, and saves its advisory. OSV dated that revision ten days earlier: the first
	// consultation was answered against it.
	const cacheDir = fixture(t);
	const first = await scan(cacheDir, [pkg('2.0')], { fetcher: source({ listed: ['1.0'] }) });
	assert.deepEqual(first.consulted, ['2.0:osv']);
	await tick();
	await scan(cacheDir, [pkg('1.0')], { fetcher: source({ listed: ['1.0'] }) });
	const offline = await scan(cacheDir, [pkg('2.0')], { offline: true, fetcher: () => assert.fail('network') });
	assert.deepEqual(offline.consulted, ['2.0:osv']);
	assert.equal(offline.matches.length, 0);
	assert.ok(!offline.warnings.some(w => w.type === 'advisory-evidence'));
});

test('online, a newer consultation saved by a concurrent scan keeps its answer', async t => {
	// Two scans ask OSV about demo@2.0 at the same time; the other one saves its consultation during
	// this one's refresh, and this one then reads that newer consultation. The advisory this scan
	// saves afterwards for 1.0 was dated by OSV long before: the other consultation was answered
	// against it, and 2.0 keeps OSV's answer online as well.
	const cacheDir = fixture(t), store = openAdvisoryStore({ cacheDir });
	t.after(() => store.close());
	const live = source({ listed: ['1.0'] });
	const fetcher = async (url, init) => {
		const response = await live(url, init);
		if (url.includes('querybatch')) {
			await tick();
			store.commit({ queries: [{ source: 'osv', ecosystem: 'PyPI', name: 'demo', version: '2.0', ids: [], fetchedAt: Date.now(), complete: true }] });
			await tick();
		}
		return response;
	};
	const online = await scan(cacheDir, [pkg('1.0'), pkg('2.0')], { fetcher });
	assert.deepEqual(online.consulted.sort(), ['1.0:osv', '2.0:osv']);
	assert.deepEqual(online.matches.map(m => m.dep.version), ['1.0']);
});

test('a revision saved after the consultation is still not covered by it', async t => {
	const cacheDir = fixture(t);
	await scan(cacheDir, [pkg('2.0')], { fetcher: source({ listed: [] }) });
	await tick();
	const store = openAdvisoryStore({ cacheDir });
	const revised = { ...advisory(true), modified: new Date().toISOString(), affected: [{ ...advisory(true).affected[0], versions: ['1.0', '2.0'] }] };
	store.commit({ records: [{ source: 'osv', document: revised, fetchedAt: Date.now() }] });
	store.close();
	const offline = await scan(cacheDir, [pkg('2.0')], { offline: true, fetcher: () => assert.fail('network') });
	assert.deepEqual(offline.matches.map(m => m.cve.id), ['GHSA-demo-0001'], 'the later revision names 2.0 and is matched');
});
