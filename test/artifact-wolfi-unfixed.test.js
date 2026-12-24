'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
const { acquireInventories, assessInventories } = require('../lib/artifacts/scan');
const { syncSystemAdvisories } = require('../lib/system-inventory/advisories');

function write(root, p, body) { const file = path.join(root, p); fs.mkdirSync(path.dirname(file), { recursive: true }); fs.writeFileSync(file, body); }

// A Wolfi root file system, offline: the renamed-package fix (openssl-4.0), Chainguard's unfixed record (busybox),
// the notice that says where each comes from, and the remediation gesture of a renamed-package fix.
test('a Wolfi image reports fixes filed under a renamed package and Chainguard\'s unfixed records, and says so', async t => {
	const work = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-wolfi-image-'));
	t.after(() => { require('../lib/cache/db').closeCacheDbs(); fs.rmSync(work, { recursive: true, force: true }); });
	const root = path.join(work, 'root'), cacheDir = path.join(work, 'cache');
	write(root, 'etc/os-release', 'ID=wolfi\nNAME="Wolfi"\nVERSION_ID=20230201\n');
	write(root, 'lib/apk/db/installed', 'P:libcrypto3\nV:3.6.0-r4\nA:x86_64\no:openssl\n\nP:busybox\nV:1.37.0-r50\nA:x86_64\no:busybox\n\n');
	const wolfi = { id: 'wolfi', versionId: '20230201', name: 'Wolfi' };
	await syncSystemAdvisories(wolfi, { cacheDir, fetcher: async () => Response.json({ packages: [
		{ pkg: { name: 'openssl', secfixes: { '3.6.3-r0': ['CVE-2026-1001'] } } },
		{ pkg: { name: 'openssl-4.0', secfixes: { '4.0.2-r0': ['CVE-2026-1002', 'GHSA-bbbb-bbbb-bbbb'] } } },
		{ pkg: { name: 'busybox', secfixes: { '1.37.0-r60': ['CVE-2026-3009'] } } }] }) });
	const store = require('../lib/advisories/store').openAdvisoryStore({ cacheDir });
	store.commit({ records: [require('../lib/advisories/native').cveEnvelope({ cveMetadata: { cveId: 'CVE-2026-1002', state: 'PUBLISHED' },
		containers: { cna: { affected: [{ vendor: 'OpenSSL', product: 'OpenSSL', defaultStatus: 'unaffected',
			versions: [{ version: '3.6.0', lessThan: '3.6.4', status: 'affected', versionType: 'semver' }] }] } } }, { fetchedAt: Date.now() })] });
	store.close();
	// Chainguard's OSV consultation, saved online, replayed offline below.
	const pending = { id: 'CGA-pend-0001', upstream: ['CVE-2026-3001'], affected: [{ package: { ecosystem: 'Wolfi', name: 'busybox', purl: 'pkg:apk/wolfi/busybox?arch=x86_64' },
		ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }] }], ecosystem_specific: { components: [{ latest_event_status: 'pending_upstream_fix' }] } }] };
	const targets = await acquireInventories(root, { offline: true });
	const packages = targets[0].packages;
	await require('../lib/providers/wolfi/unfixed').assessChainguardUnfixed({ distribution: targets[0].distribution, packages }, { cacheDir, fetcher: async (url, init) => {
		if (String(url).endsWith('/querybatch')) return Response.json({ results: JSON.parse(init.body).queries.map(q => q.package.name === 'busybox' ? { vulns: [{ id: pending.id }] } : {}) });
		return Response.json(pending);
	} });
	const result = await assessInventories(targets, { offline: true, cacheDir, fetcher: () => { throw Error('network called'); } });
	const rows = result.cveMatches.map(m => [m.dep.name, m.cve.id, m.cve.fixVersion || null, m.cve.distributionStatus?.state || null]).sort((a, b) => a[1].localeCompare(b[1]));
	assert.deepEqual(rows, [
		['libcrypto3', 'CVE-2026-1001', '3.6.3-r0', null],
		['libcrypto3', 'CVE-2026-1002', null, 'Fixed in the renamed package openssl-4.0 4.0.2-r0'],
		['busybox', 'CVE-2026-3001', null, 'Pending upstream fix'],
		['busybox', 'CVE-2026-3009', '1.37.0-r60', null]]);
	const said = [...result.warnings, ...(result.notices || [])];
	const notices = said.filter(w => /^distribution-(unfixed|fixed)/.test(w.reason || '')).map(w => w.reason);
	assert.deepEqual(notices, ['distribution-unfixed-from-chainguard']);
	assert.match(said.find(w => w.reason === 'distribution-unfixed-from-chainguard').message, /Chainguard's OSV records/);
	// The gesture: no update of libcrypto3 closes CVE-2026-1002; the plan says it is fixed in a renamed package.
	const plan = require('../lib/findings/remediation-plan').buildRemediationPlan({ cveMatches: result.cveMatches, resolvedDeps: result.resolvedDeps,
		projectInfo: { artifacts: result.artifacts } });
	const reasons = plan.owners.flatMap(o => o.exceptions || []).map(e => e.reason).sort();
	assert.ok(reasons.includes('fixed-in-renamed-package'), JSON.stringify(reasons));
	// The JSON export carries where the fix is.
	const exported = require('../lib/reports/json-export').buildFindings({ cveMatches: result.cveMatches, resolvedDeps: result.resolvedDeps, projectInfo: { name: 'x', artifacts: result.artifacts } });
	const renamed = exported.cve.find(f => f.id === 'CVE-2026-1002');
	assert.deepEqual(renamed.renamedPackageFix, { origin: 'openssl', fixes: [{ stream: 'openssl-4.0', version: '4.0.2-r0' }] });
});

test('without Chainguard\'s records, the Wolfi notice says unfixed vulnerabilities may be missing', async t => {
	const work = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-wolfi-image-'));
	t.after(() => { require('../lib/cache/db').closeCacheDbs(); fs.rmSync(work, { recursive: true, force: true }); });
	const root = path.join(work, 'root'), cacheDir = path.join(work, 'cache');
	write(root, 'etc/os-release', 'ID=wolfi\nNAME="Wolfi"\nVERSION_ID=20230201\n');
	write(root, 'lib/apk/db/installed', 'P:busybox\nV:1.37.0-r50\nA:x86_64\no:busybox\n\n');
	await syncSystemAdvisories({ id: 'wolfi', versionId: '20230201' }, { cacheDir, fetcher: async () => Response.json({ packages: [{ pkg: { name: 'busybox', secfixes: { '1.37.0-r60': ['CVE-2026-3009'] } } }] }) });
	const targets = await acquireInventories(root, { offline: true });
	const result = await assessInventories(targets, { offline: true, cacheDir, fetcher: () => { throw Error('network called'); } });
	const notice = [...result.warnings, ...(result.notices || [])].find(w => w.reason === 'distribution-fixed-advisories-only');
	assert.match(notice.message, /lists fixes only, and Chainguard's OSV records of vulnerabilities without a fix could not all be read/);
});
