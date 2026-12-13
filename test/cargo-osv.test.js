const root = require('./helpers/isolated-cache')('cargo-osv');
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { rangeVerdict, vulnVerdict, newOsvIndex, addOsvRecord, matchOsvDbDeps, matchOsvDbRecords } = require('../lib/providers/osv/db');
const { queryBatch, queryOsvForDeps } = require('../lib/providers/osv/query');
const { makeDepRecord } = require('../lib/inventory/dep-record');
const cargo = require('../lib/codecs/cargo.codec');
const record = { id: 'RUSTSEC-2099-0001', aliases: ['CVE-2099-12345'], affected: [{
	package: { ecosystem: 'crates.io', name: 'serde' },
	ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '1.0.0-rc.1' }, { fixed: '1.0.201' }] }],
}] };

test('Cargo advisory ranges use semver ordering, exclusive fixes, last-affected, limits and build metadata', () => {
	const range = record.affected[0].ranges[0];
	for (const [v, expected] of [['1.0.0-beta.9', false], ['1.0.0-rc.1', true], ['1.0.0', true], ['1.0.200', true], ['1.0.201', false], ['1.0.201+build', false]])
		assert.equal(rangeVerdict(v, range, 'crates.io'), expected, v);
	assert.equal(rangeVerdict('1.0.0', { type: 'ECOSYSTEM', events: [{ introduced: '0' }, { last_affected: '1.0.0' }] }, 'crates.io'), true);
	assert.equal(rangeVerdict('1.0.0', { type: 'ECOSYSTEM', events: [{ introduced: '0' }, { limit: '1.0.0' }] }, 'crates.io'), false);
	assert.equal(rangeVerdict('1.*', range, 'crates.io'), null);
	assert.equal(rangeVerdict('1.0.0', { type: 'GIT', events: [{ introduced: '0' }] }, 'crates.io'), null);
	assert.equal(vulnVerdict('1.0.0+build', { affected: [{ versions: ['1.0.0'] }] }, 'crates.io'), true);
});

test('Cargo online, warm offline, indexed and streamed OSV assessments agree and reject private names', async () => {
	const answers = new Map([['1.0.0-beta.1', false], ['1.0.0-rc.1', true], ['1.0.0', true], ['1.0.200', true], ['1.0.201', false]]);
	const deps = [...answers.keys()].map(version => makeDepRecord({ ecosystem: 'cargo', name: 'serde', version }));
	const { deps: workspace } = await cargo.collect(path.join(__dirname, 'fixtures/cargo-workspace'));
	const privateDeps = [...workspace.values()].filter(d => !cargo.osvPackageName(d));
	const cacheDir = path.join(root, 'query');
	let queries = 0;
	const live = await queryBatch([...deps, ...privateDeps], { cacheDir, onProgress() {}, fetcher: async (url, init) => {
		if (url.endsWith('/querybatch')) return Response.json({ results: JSON.parse(init.body).queries.map(q => {
			queries++; assert.deepEqual(q.package, { name: 'serde', ecosystem: 'crates.io' });
			assert.ok(answers.has(q.version));
			return answers.get(q.version) ? { vulns: [{ id: record.id }] } : {};
		}) });
		return Response.json(record);
	} });
	assert.equal(queries, answers.size);
	const versions = matches => matches.map(m => m.dep.version).sort();
	assert.deepEqual(versions(live), [...answers].filter(([, hit]) => hit).map(([v]) => v).sort());
	assert.ok(live.every(m => m.cve.fixVersion === '1.0.201'));
	const warm = await queryBatch([...deps, ...privateDeps], { cacheDir, offline: true, fetcher: () => assert.fail('offline network') });
	const combined = { ...deps[0], versions: [...answers.keys()] };
	const inventory = new Map([[combined.coordKey, combined], ...privateDeps.map(d => [d.coordKey, d])]);
	const index = newOsvIndex('crates.io'); addOsvRecord(index, record);
	const bytes = Buffer.from(JSON.stringify(record) + '\n'), recordsFile = path.join(root, 'records.jsonl');
	fs.writeFileSync(recordsFile, bytes);
	const seed = { recordsFile, ecosystem: 'crates.io', recordCount: 1, sha256: crypto.createHash('sha256').update(bytes).digest('hex') };
	for (const result of [warm, matchOsvDbDeps(inventory, index), await matchOsvDbRecords(inventory, seed)]) assert.deepEqual(versions(result), versions(live));
	assert.deepEqual(await queryOsvForDeps(new Map(privateDeps.map(d => [d.coordKey, d])), { cacheDir, fetcher: () => assert.fail('private network') }), []);
	assert.equal(require('../lib/advisories/native-package-match').depIdentity(privateDeps[0]), null);
});

test('Cargo OSV matching expands every locked version and keeps attribution', async () => {
	const { deps } = await cargo.collect(path.join(__dirname, 'fixtures/cargo-workspace'));
	const index = newOsvIndex('crates.io');
	addOsvRecord(index, { id: 'RUSTSEC-2099-0002', affected: [{ package: { ecosystem: 'crates.io', name: 'shared' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '2.0.0' }] }] }] });
	const matches = matchOsvDbDeps(deps, index);
	require('../lib/findings/attribution').attributeMatchOrigins(matches);
	assert.equal(matches.length, 1);
	assert.equal(matches[0].dep.version, '1.0.0');
	assert.equal(matches[0].dep.isDev, true);
	assert.deepEqual(matches[0].dep.viaPaths, [['cargo:test-kit']]);
});
