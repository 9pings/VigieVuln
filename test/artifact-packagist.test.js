'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
const { acquireInventories, assessInventories } = require('../lib/artifacts/scan');

// Composer packages installed in an image are checked against Packagist's advisories as in a source tree: an
// advisory filed there only (symfony/filesystem CVE-2026-135803, >=5.4.0,<5.4.56, unreviewed GHSA without a range on OSV)
// was missed in the SPIP image of the comparison bench (2026-12-24).
test('Composer packages of an image are checked against Packagist, online then offline from the saved answer', async t => {
	const work = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-image-packagist-'));
	t.after(() => { require('../lib/cache/db').closeCacheDbs(); fs.rmSync(work, { recursive: true, force: true }); });
	const root = path.join(work, 'root'), cacheDir = path.join(work, 'cache');
	const put = (p, body) => { const f = path.join(root, p); fs.mkdirSync(path.dirname(f), { recursive: true }); fs.writeFileSync(f, body); };
	put('usr/src/app/composer.json', JSON.stringify({ name: 'example/app', version: '1.0.0', require: { 'symfony/filesystem': '5.4.54' } }));
	put('usr/src/app/vendor/composer/installed.json', JSON.stringify({ packages: [{ name: 'symfony/filesystem', version: 'v5.4.54' }] }));
	put('usr/src/app/vendor/symfony/filesystem/composer.json', '{"name":"symfony/filesystem"}');
	const [target] = await acquireInventories(root, { offline: true });
	assert.ok(target.deps.some(d => d.ecosystem === 'composer' && d.name === 'filesystem'), JSON.stringify(target.deps.map(d => [d.ecosystem, d.namespace, d.name])));
	const asked = [];
	const fetcher = async url => {
		url = String(url); asked.push(url);
		if (url.startsWith('https://packagist.org/api/security-advisories/')) return Response.json({ advisories: { 'symfony/filesystem': [{ advisoryId: 'PKSA-test-0001',
			packageName: 'symfony/filesystem', cve: 'CVE-2026-135803', title: 'Path traversal', link: 'https://symfony.com/cve-2026-135803',
			affectedVersions: '>=5.4.0,<5.4.56|>=6.0.0,<6.4.30', severity: 'high', reportedAt: '2026-11-01 00:00:00', source: 'Symfony', sources: [{ name: 'Symfony', remoteId: 'x' }] }] } });
		return Response.json({ results: [] });
	};
	const opts = { cacheDir, enrich: [], disableCveProject: true, disableGcve: true, osv: false, distroAdvisories: false, eol: false };
	const online = await assessInventories([target], { ...opts, fetcher });
	const ids = r => r.cveMatches.filter(m => m.dep.ecosystem === 'composer').map(m => [m.cve.id, m.cve.fixVersion]);
	assert.deepEqual(ids(online), [['CVE-2026-135803', '5.4.56']]);
	assert.ok(asked.some(u => u.includes('packages%5B%5D=symfony%2Ffilesystem') || u.includes('packages[]=symfony%2Ffilesystem')), asked.join('\n'));
	assert.equal(online.artifacts[0].coverage.find(c => c.collector === 'packagist').execution, 'completed');
	const offline = await assessInventories([target], { ...opts, offline: true, fetcher: () => assert.fail('network') });
	assert.deepEqual(ids(offline), ids(online));
	// -d packagist-audit leaves it out, as in a source scan.
	const off = await assessInventories([target], { ...opts, offline: true, packagistAudit: false, fetcher: () => assert.fail('network') });
	assert.deepEqual(ids(off), []);
	assert.deepEqual(require('../lib/system-inventory/source-switches').applySystemDisable({ disable: 'packagist-audit' }).packagistAudit, false);
});
