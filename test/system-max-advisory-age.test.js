'use strict';
// system scan: --max-advisory-age bounds the distribution advisories (bulk snapshot and per-version
// consultations) as every other saved answer, and --reuse-cache spares a usable bulk snapshot.
const root = require('./helpers/isolated-cache')('system-max-age');
const {test, afterEach} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const policy = require('../lib/cache/policy');
const {importSystemAdvisories, assessTargetedSystemInventory} = require('../lib/system-inventory');
const {acquireInventories, assessInventories, incompleteCapabilities} = require('../lib/artifacts/scan');

// No lookup leaves the machine: a lane that uses the global fetch fails at once.
globalThis.fetch = async () => { throw Error('network'); };
const DAY = 86400000, realNow = Date.now;
let shift = 0;
Date.now = () => realNow() + shift;
afterEach(() => { shift = 0; policy.setRefreshPolicy({}); });

const distribution = {id: 'debian', versionId: '12'};
const record = {id: 'DEBIAN-CVE-X', aliases: ['CVE-2024-12345'], affected: [{package: {ecosystem: 'Debian:12', name: 'foo', purl: 'pkg:deb/debian/foo?arch=source'}, ranges: [{type: 'ECOSYSTEM', events: [{introduced: '0'}, {fixed: '1.0-2'}]}]}]};
const pkg = {manager: 'dpkg', name: 'libfoo', sourceName: 'foo', sourceVersion: '1.0-1', version: '1.0-1', architecture: 'amd64'};
let serial = 0;
const dir = () => fs.mkdtempSync(path.join(root, `c${++serial}-`));
// A root file system with one Debian package, as the image scan test builds it.
async function targets() {
	const rootfs = dir(), write = (p, body) => { const file = path.join(rootfs, p); fs.mkdirSync(path.dirname(file), {recursive: true}); fs.writeFileSync(file, body); };
	write('etc/os-release', 'ID=debian\nVERSION_ID=12.4\n');
	write('var/lib/dpkg/status', 'Package: libfoo\nStatus: install ok installed\nVersion: 1.0-1\nArchitecture: amd64\nSource: foo (1.0-1)\n');
	return acquireInventories(rootfs, {offline: true});
}

test('bulk snapshot: offline, a snapshot older than --max-advisory-age is not used', async () => {
	const cacheDir = dir();
	await importSystemAdvisories([record], {distribution, cacheDir, complete: true});
	shift = 300 * DAY;
	const before = await assessInventories(await targets(), {offline: true, cacheDir});
	assert.equal(before.cveMatches.length, 1, 'without a bound, the saved snapshot is read offline');
	policy.setRefreshPolicy({maxAgeMs: 3600000});
	const result = await assessInventories(await targets(), {offline: true, cacheDir});
	assert.equal(result.cveMatches.length, 0, 'a snapshot 300 days old was used under --max-advisory-age 1h');
	// Offline the saved data is all there is: its refusal is a limit, folded into the one freshness warning.
	// Nothing at all was left to check the package against: nothing reliable to show, as with an empty cache.
	assert.ok(result.warnings.some(w => w.code === 'package-advisory-coverage' && w.fatal));
	const {warnings} = require('../lib/scan/freshness').fold(result.warnings, result.freshness, {offline: true});
	const notices = warnings.filter(w => w.code === 'saved-data-freshness');
	assert.equal(notices.length, 1);
	assert.equal(notices[0].kind, 'limit');
	assert.match(notices[0].items.map(i => i.detail).join('\n'), /older than --max-advisory-age/);
	assert.ok(!warnings.some(w => w.savedData), 'the individual saved-data warnings are folded');
});

function osvFetcher() {
	const f = async (url, init) => {
		f.calls++;
		if (String(url).endsWith('/querybatch')) return Response.json({results: JSON.parse(init.body).queries.map(() => ({vulns: [{id: 'DEBIAN-CVE-X'}]}))});
		if (String(url).endsWith('/DEBIAN-CVE-X')) return Response.json(record);
		throw Error('unexpected endpoint ' + url);
	};
	f.calls = 0;
	return f;
}

test('per-version consultations: older than --max-advisory-age they are no answer, offline or after a failed refresh', async () => {
	const cacheDir = dir(), inventory = {distribution, packages: [pkg]};
	const first = await assessTargetedSystemInventory(inventory, {cacheDir, fetcher: osvFetcher()});
	assert.equal(first.coverage[0].status, 'complete');
	shift = 300 * DAY;
	const offline = await assessTargetedSystemInventory(inventory, {cacheDir, offline: true});
	assert.equal(offline.coverage[0].status, 'complete', 'offline without a bound, saved consultations are read');
	assert.ok(Math.abs(offline.coverage[0].fetchedAt - realNow()) < 60000, 'the coverage of saved consultations carries their date');
	policy.setRefreshPolicy({maxAgeMs: 3600000});
	const bounded = await assessTargetedSystemInventory(inventory, {cacheDir, offline: true});
	assert.notEqual(bounded.coverage[0].status, 'complete', 'consultations 300 days old were used under --max-advisory-age 1h');
	assert.equal(bounded.matches.length, 0);
	const failed = await assessTargetedSystemInventory(inventory, {cacheDir, fetcher: async () => new Response('', {status: 503})});
	assert.notEqual(failed.coverage[0].status, 'complete');
	assert.equal(failed.matches.length, 0, 'consultations older than the bound were the fallback of a failed refresh');
});

test('--reuse-cache: a usable bulk snapshot is not downloaded again', async () => {
	const cacheDir = dir();
	shift = -2 * DAY; // a snapshot saved two days ago
	await importSystemAdvisories([record], {distribution, cacheDir, complete: true});
	shift = 0;
	policy.setRefreshPolicy({noRefresh: true});
	const asked = [];
	const result = await assessInventories(await targets(), {cacheDir, enrich: [], distroAdvisories: false, publisherAdvisories: false, eol: false, fetcher: async url => { asked.push(String(url)); throw Error('network'); }});
	assert.deepEqual(asked.filter(u => /osv-vulnerabilities|all\.zip/.test(u)), [], '--reuse-cache downloaded the bulk snapshot again');
	assert.equal(result.cveMatches.length, 1);
});
