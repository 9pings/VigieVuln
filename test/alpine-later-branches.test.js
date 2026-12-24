'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
const { scope, importSystemAdvisories, assessSystemInventory } = require('../lib/system-inventory/advisories');

// Alpine 3.20 ended on 2026-04-01; zlib CVE-2026-85091 is fixed in 1.3.2-r1 on 3.21 to 3.24 and has no entry on 3.20.
const osv = (id, branch, name, fixed) => ({ id, aliases: [], affected: [{ package: { ecosystem: 'Alpine:' + branch, name },
	ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed }] }] }] });
const cveRecord = (id, product, versions) => ({ cveMetadata: { cveId: id, state: 'PUBLISHED' }, containers: { cna: { providerMetadata: { shortName: 'test' },
	affected: [{ vendor: product, product, defaultStatus: 'unaffected', versions }] } } });

async function setup(t) {
	const cacheDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-alpine-later-'));
	t.after(() => { require('../lib/cache/db').closeCacheDbs(); fs.rmSync(cacheDir, { recursive: true, force: true }); });
	const distribution = { id: 'alpine', versionId: '3.20.3', name: 'Alpine Linux' };
	await importSystemAdvisories([
		osv('ALPINE-CVE-2024-0001', 'v3.20', 'zlib', '1.3.1-r1'),
		osv('ALPINE-CVE-2026-85091', 'v3.21', 'zlib', '1.3.2-r1'), osv('ALPINE-CVE-2026-85091', 'v3.22', 'zlib', '1.3.2-r1'),
		// Stated by 3.20 itself (its own fix): left to it.
		osv('ALPINE-CVE-2024-0001', 'v3.21', 'zlib', '1.3.1-r1'),
		// Fixed in a later branch below the installed version: nothing missing.
		osv('ALPINE-CVE-2022-0002', 'v3.21', 'zlib', '1.2.13-r0'),
		// The record's range stops before 1.3.1, and one record is not available.
		osv('ALPINE-CVE-2026-0003', 'v3.21', 'zlib', '1.3.2-r0'), osv('ALPINE-CVE-2026-0004', 'v3.21', 'zlib', '1.3.2-r0'),
		// An earlier branch is not a later one.
		osv('ALPINE-CVE-2026-0005', 'v3.19', 'zlib', '1.3.2-r0'),
	], { distribution, cacheDir, complete: true });
	const store = require('../lib/advisories/store').openAdvisoryStore({ cacheDir }), env = require('../lib/advisories/native').cveEnvelope;
	store.commit({ records: [
		cveRecord('CVE-2026-85091', 'zlib', [{ version: '1.2.11', lessThanOrEqual: '1.3.2', status: 'affected', versionType: 'custom' }]),
		cveRecord('CVE-2026-0003', 'zlib', [{ version: '1.2.0', lessThan: '1.3.0', status: 'affected', versionType: 'custom' }]),
		cveRecord('CVE-2026-0005', 'zlib', [{ version: '1.0', lessThan: '*', status: 'affected', versionType: 'custom' }]),
	].map(raw => env(raw, { fetchedAt: Date.now() })) });
	store.close();
	const inventory = { distribution, packages: [{ name: 'zlib', version: '1.3.1-r1', manager: 'apk', ecosystem: 'system', sourceName: 'zlib', sourceVersion: '1.3.1-r1', architecture: 'x86_64' }] };
	return { cacheDir, inventory };
}

test('Alpine data is fixes only; a branch past its end of life is read with the fixes of its later branches', async t => {
	assert.equal(scope({ id: 'alpine', versionId: '3.22.8' }).fixedOnly, true, 'the Alpine security database lists fixes only');
	const { cacheDir, inventory } = await setup(t);
	const eol = await assessSystemInventory(inventory, { cacheDir, offline: true, branchLifecycle: { status: 'eol', eol: '2026-04-01' } });
	assert.deepEqual(eol.matches.map(m => [m.cve.id, m.cve.fixVersion, m.cve.distributionStatus?.state]), [
		['CVE-2026-85091', null, 'No fix in v3.20 (end of life); fixed in v3.21 1.3.2-r1']]);
	const cve = eol.matches[0].cve;
	assert.deepEqual(cve.laterBranchFix, { branch: 'v3.20', eol: '2026-04-01', fixes: [{ branch: 'v3.21', version: '1.3.2-r1' }, { branch: 'v3.22', version: '1.3.2-r1' }] });
	assert.equal(cve.applicabilityEvidence[0].kind, 'later-branch-fix');
	const note = eol.warnings.find(w => w.reason === 'related-package-fix-undetermined');
	assert.deepEqual(note.items.map(i => i.advisory), ['CVE-2026-0004']);
	// A maintained branch: a missing entry may be a fix still to come or a version not affected; nothing is inferred.
	const maintained = await assessSystemInventory(inventory, { cacheDir, offline: true, branchLifecycle: { status: 'ok' } });
	assert.deepEqual(maintained.matches, []);
	const unknown = await assessSystemInventory(inventory, { cacheDir, offline: true });
	assert.deepEqual(unknown.matches, []);
	// The lifecycle is asked once, and only when a later branch records a fix the installed branch does not state.
	let asked = 0;
	const lazy = await assessSystemInventory(inventory, { cacheDir, offline: true, branchLifecycle: async () => { asked++; return { status: 'eol', eol: '2026-04-01' }; } });
	assert.deepEqual([asked, lazy.matches.map(m => m.cve.id)], [1, ['CVE-2026-85091']]);
	const current = { ...inventory, packages: [{ ...inventory.packages[0], version: '1.3.2-r1', sourceVersion: '1.3.2-r1' }] };
	await assessSystemInventory(current, { cacheDir, offline: true, branchLifecycle: async () => { asked++; return null; } });
	assert.equal(asked, 1, 'nothing later is missing from 1.3.2-r1: the lifecycle is not asked');
});

test('an Alpine image past its end of life: the later-branch fix is reported, the notice and the update advice say so', async t => {
	const work = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-alpine-eol-image-'));
	const outdated = require('../lib/maintenance/outdated'), original = outdated.getEolCycles;
	t.after(() => { outdated.getEolCycles = original; require('../lib/cache/db').closeCacheDbs(); fs.rmSync(work, { recursive: true, force: true }); });
	// The lifecycle lane's data (endoflife.date), as saved.
	outdated.getEolCycles = async product => product === 'alpine' ? [{ cycle: '3.20', eol: '2026-04-01', latest: '3.20.8' }, { cycle: '3.21', eol: '2026-11-01' }] : null;
	const root = path.join(work, 'root'), cacheDir = path.join(work, 'cache');
	const put = (p, body) => { const f = path.join(root, p); fs.mkdirSync(path.dirname(f), { recursive: true }); fs.writeFileSync(f, body); };
	put('etc/os-release', 'ID=alpine\nNAME="Alpine Linux"\nVERSION_ID=3.20.3\nPRETTY_NAME="Alpine Linux v3.20"\n');
	put('lib/apk/db/installed', 'P:zlib\nV:1.3.1-r1\nA:x86_64\no:zlib\n\n');
	const distribution = { id: 'alpine', versionId: '3.20.3' };
	await importSystemAdvisories([osv('ALPINE-CVE-2024-0001', 'v3.20', 'zlib', '1.3.1-r1'), osv('ALPINE-CVE-2026-85091', 'v3.21', 'zlib', '1.3.2-r1')], { distribution, cacheDir, complete: true });
	const store = require('../lib/advisories/store').openAdvisoryStore({ cacheDir });
	store.commit({ records: [require('../lib/advisories/native').cveEnvelope(cveRecord('CVE-2026-85091', 'zlib',
		[{ version: '1.2.11', lessThanOrEqual: '1.3.2', status: 'affected', versionType: 'custom' }]), { fetchedAt: Date.now() })] });
	store.close();
	const { acquireInventories, assessInventories } = require('../lib/artifacts/scan');
	const targets = await acquireInventories(root, { offline: true });
	const result = await assessInventories(targets, { offline: true, cacheDir, fetcher: () => { throw Error('network called'); } });
	const finding = result.cveMatches.find(m => m.cve.id === 'CVE-2026-85091');
	assert.equal(finding.cve.distributionStatus.state, 'No fix in v3.20 (end of life); fixed in v3.21 1.3.2-r1');
	const notice = [...result.warnings, ...(result.notices || [])].find(w => w.reason === 'distribution-fixed-advisories-only');
	assert.match(notice.message, /security database, which lists fixes only\. .* is not listed, except, past the end of life of this branch, those a later branch fixes for the same package\./);
	const plan = require('../lib/findings/remediation-plan').buildRemediationPlan({ cveMatches: result.cveMatches, resolvedDeps: result.resolvedDeps, projectInfo: { artifacts: result.artifacts } });
	assert.ok(plan.owners.flatMap(o => o.exceptions || []).some(e => e.reason === 'fixed-in-later-branch-only'));
});

test('a later-branch fix whose CVE record is restricted to another platform is not reported', async t => {
	const cacheDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-alpine-platform-'));
	t.after(() => { require('../lib/cache/db').closeCacheDbs(); fs.rmSync(cacheDir, { recursive: true, force: true }); });
	const distribution = { id: 'alpine', versionId: '3.20.3' };
	await importSystemAdvisories([osv('ALPINE-CVE-2024-0001', 'v3.20', 'zlib', '1.3.1-r1'), osv('ALPINE-CVE-2026-0007', 'v3.21', 'zlib', '1.3.2-r1'), osv('ALPINE-CVE-2026-0008', 'v3.21', 'zlib', '1.3.2-r1')], { distribution, cacheDir, complete: true });
	const store = require('../lib/advisories/store').openAdvisoryStore({ cacheDir }), env = require('../lib/advisories/native').cveEnvelope;
	const restricted = (id, platforms) => { const r = cveRecord(id, 'zlib', [{ version: '1.2.11', lessThan: '1.3.2', status: 'affected', versionType: 'custom' }]); r.containers.cna.affected[0].platforms = platforms; return r; };
	store.commit({ records: [restricted('CVE-2026-0007', ['Windows']), restricted('CVE-2026-0008', ['Linux'])].map(raw => env(raw, { fetchedAt: Date.now() })) });
	store.close();
	const inventory = { distribution, packages: [{ name: 'zlib', version: '1.3.1-r1', manager: 'apk', ecosystem: 'system', sourceName: 'zlib', sourceVersion: '1.3.1-r1', architecture: 'x86_64' }] };
	const result = await assessSystemInventory(inventory, { cacheDir, offline: true, branchLifecycle: { status: 'eol', eol: '2026-04-01' } });
	assert.deepEqual(result.matches.map(m => m.cve.id), ['CVE-2026-0008']);
});
