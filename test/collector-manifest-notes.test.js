'use strict';
// F12, the scan side: what the shell collector left out under its own cap (--max-depth), noted in
// vigievuln-collect.txt, makes the scan of the collected tree incomplete and is said.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { collectSystemInventory } = require('../lib/system-inventory/collect');

function tree(t, manifest) {
	const root = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-collect-notes-'));
	t.after(() => fs.rmSync(root, { recursive: true, force: true }));
	fs.mkdirSync(path.join(root, 'etc')); fs.mkdirSync(path.join(root, 'var/lib/dpkg'), { recursive: true });
	fs.writeFileSync(path.join(root, 'etc/os-release'), 'ID=debian\nVERSION_ID=12\n');
	fs.writeFileSync(path.join(root, 'var/lib/dpkg/status'), 'Package: tar\nStatus: install ok installed\nVersion: 1.34-1\nArchitecture: amd64\n\n');
	if (manifest != null) fs.writeFileSync(path.join(root, 'vigievuln-collect.txt'), manifest);
	return root;
}

test('a note of the shell collector is an incomplete inventory, said', async t => {
	const note = 'project search under /srv/app stopped at --max-depth 6: 3 directories below it were not searched (raise --max-depth to collect them)';
	const r = await collectSystemInventory(tree(t, `VigieVuln shell collector 1\nformat: vigievuln-collect/1\ndate: 2026-12-22T00:00:00Z\ncollected: /etc/os-release\nnote: ${note}\n`));
	assert.deepEqual(r.coverage.filter(c => c.collector === 'shell-collector'), [{ collector: 'shell-collector', status: 'incomplete', reason: note }]);
	assert.ok(r.warnings.includes(`Shell collector: ${note}`));
	// No note, or a file that is not the collector's: nothing.
	assert.equal((await collectSystemInventory(tree(t, 'VigieVuln shell collector 1\nformat: vigievuln-collect/1\n'))).coverage.some(c => c.collector === 'shell-collector'), false);
	assert.equal((await collectSystemInventory(tree(t, 'note: hello\n'))).coverage.some(c => c.collector === 'shell-collector'), false);
});

test('system scan of a collected tree with a note: the report is incomplete and says why', async t => {
	const { spawnSync } = require('node:child_process');
	const home = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-collect-notes-scan-'));
	t.after(() => { require('../lib/cache/db').closeCacheDbs(); fs.rmSync(home, { recursive: true, force: true }); });
	const cache = path.join(home, 'cache'), root = tree(t, 'VigieVuln shell collector 1\nformat: vigievuln-collect/1\nnote: project search under /srv/app stopped at --max-depth 6: 3 directories below it were not searched (raise --max-depth to collect them)\n');
	fs.writeFileSync(path.join(root, 'etc/os-release'), 'ID=debian\nVERSION_ID=12\nVERSION_CODENAME=bookworm\n');
	const store = require('../lib/advisories/store').openAdvisoryStore({ cacheDir: cache });
	store.commit({ coverages: [{ source: 'cveproject', ecosystem: '*', complete: true, fetchedAt: Date.now() }] }); store.close();
	await require('../lib/system-inventory').importSystemAdvisories([{ id: 'DEBIAN-CVE-2026-0002', aliases: ['CVE-2026-0002'],
		affected: [{ package: { ecosystem: 'Debian:12', name: 'tar' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '1.35-1' }] }] }] }],
	{ cacheDir: cache, distribution: { id: 'debian', versionId: '12' }, complete: true });
	require('../lib/cache/db').closeCacheDbs();
	const out = path.join(home, 'out');
	const r = spawnSync(process.execPath, [path.join(__dirname, '../vigievuln.js'), 'system', 'scan', root, '-r', 'json', '--report-output', out], { encoding: 'utf8', timeout: 120000,
		env: { ...process.env, HOME: home, USERPROFILE: home, NO_COLOR: '1', VIGIEVULN_ENV: `--offline --no-distro-advisories --no-gcve --cache-dir ${cache}`, HTTP_PROXY: 'http://127.0.0.1:9', HTTPS_PROXY: 'http://127.0.0.1:9' } });
	const doc = JSON.parse(fs.readFileSync(path.join(out, 'findings.json'), 'utf8'));
	assert.equal(doc.summary.scanReliable, false, r.stdout + r.stderr);
	assert.match(JSON.stringify(doc.warnings) + JSON.stringify(doc.artifacts.map(a => a.coverage)), /stopped at --max-depth 6/);
});
