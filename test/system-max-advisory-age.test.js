'use strict';
// system scan: --max-advisory-age (now an alias of --max-age) no longer sets aside the distribution
// advisories (bulk snapshot and per-version consultations): they are used and dated, and the verification
// says which units are past the limit. The cached strategy (formerly --reuse-cache) spares a usable bulk snapshot.
const root = require('./helpers/isolated-cache')('system-max-age');
const {test, afterEach} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const policy = require('../lib/cache/policy');
const freshness = require('../lib/freshness/policy');
const {importSystemAdvisories, assessTargetedSystemInventory} = require('../lib/system-inventory');
const {acquireInventories, assessInventories, incompleteCapabilities} = require('../lib/artifacts/scan');

// No lookup leaves the machine: a lane that uses the global fetch fails at once.
globalThis.fetch = async () => { throw Error('network'); };
const DAY = 86400000, realNow = Date.now;
let shift = 0;
Date.now = () => realNow() + shift;
afterEach(() => { shift = 0; policy.setRefreshPolicy({}); freshness.install(null); });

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

// The verification of a system scan, as lib/cli-image.js builds it.
function verify(result, offline = true) {
	const {fromScan} = require('../lib/freshness/from-scan'), coverage = result.artifacts.flatMap(a => a.coverage || []);
	return require('../lib/freshness/verification').buildVerification({...fromScan({units: result.verificationUnits || [], warnings: result.warnings, coverage,
		matches: result.cveMatches, options: {enrich: []}, offline}), policy: freshness.current(), offline});
}

test('bulk snapshot: offline, a snapshot older than --max-advisory-age is still used; the verification says it is past the limit', async () => {
	const cacheDir = dir();
	await importSystemAdvisories([record], {distribution, cacheDir, complete: true});
	shift = 300 * DAY;
	freshness.install(freshness.resolve({preset: 'offline'}));
	const before = await assessInventories(await targets(), {offline: true, cacheDir, enrich: []});
	assert.equal(before.cveMatches.length, 1, 'without a bound, the saved snapshot is read offline');
	assert.equal(verify(before).state, 'complete', 'offline without a limit, saved data counts whatever its age');
	// --offline --max-advisory-age 1h (an alias of --max-age 1h).
	freshness.install(freshness.resolve({preset: 'offline', maxAge: '1h'}));
	const result = await assessInventories(await targets(), {offline: true, cacheDir, enrich: []});
	assert.equal(result.cveMatches.length, 1, 'the snapshot 300 days old is still used: its finding is reported');
	assert.ok(!result.warnings.some(w => w.code === 'package-advisory-coverage'), 'no discovery warning: the verification decides');
	assert.ok(!result.warnings.some(w => w.savedData?.state === 'too-old'));
	const v = verify(result);
	assert.equal(v.state, 'partial');
	assert.equal(v.nothingChecked, false, 'past the user\'s limit is not "nothing checked"');
	const unit = v.units.find(u => u.id === 'libfoo@1.0-1');
	assert.equal(unit.state, 'unverified');
	assert.equal(unit.cause, 'expired');
	assert.ok(Math.abs(Date.parse(unit.lastCheckAt) - realNow()) < 60000, 'the date of the saved snapshot');
	assert.ok(v.unverified.some(g => g.cause === 'expired' && g.explicit === true && g.limit === '1h'));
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

test('per-version consultations: older than --max-advisory-age they are still used and dated, offline or after a failed refresh', async () => {
	const cacheDir = dir(), inventory = {distribution, packages: [pkg]};
	const first = await assessTargetedSystemInventory(inventory, {cacheDir, fetcher: osvFetcher()});
	assert.equal(first.coverage[0].status, 'complete');
	shift = 300 * DAY;
	const offline = await assessTargetedSystemInventory(inventory, {cacheDir, offline: true});
	assert.equal(offline.coverage[0].status, 'complete', 'offline without a bound, saved consultations are read');
	assert.ok(Math.abs(offline.coverage[0].fetchedAt - realNow()) < 60000, 'the coverage of saved consultations carries their date');
	policy.setRefreshPolicy({maxAgeMs: 3600000});
	const bounded = await assessTargetedSystemInventory(inventory, {cacheDir, offline: true});
	assert.equal(bounded.coverage[0].status, 'complete', 'offline, the saved consultations are read whatever their age');
	assert.equal(bounded.matches.length, 1);
	assert.ok(Math.abs(bounded.coverage[0].fetchedAt - realNow()) < 60000, 'with their date, for the verification to judge');
	let asked = 0;
	const failed = await assessTargetedSystemInventory(inventory, {cacheDir, fetcher: async () => { asked++; return new Response('', {status: 503}); }});
	assert.ok(asked > 0, 'online, the consultations older than the bound are asked again');
	assert.equal(failed.matches.length, 1, 'the saved consultations are the fallback of the failed refresh');
	assert.ok(Math.abs(failed.coverage[0].fetchedAt - realNow()) < 60000, 'dated as saved');
});

test('cached strategy (formerly --reuse-cache): a usable bulk snapshot is not downloaded again', async () => {
	const cacheDir = dir();
	shift = -2 * DAY; // a snapshot saved two days ago
	await importSystemAdvisories([record], {distribution, cacheDir, complete: true});
	shift = 0;
	policy.setRefreshPolicy({noRefresh: true});
	const asked = [];
	const result = await assessInventories(await targets(), {cacheDir, enrich: [], distroAdvisories: false, publisherAdvisories: false, eol: false, fetcher: async url => { asked.push(String(url)); throw Error('network'); }});
	assert.deepEqual(asked.filter(u => /osv-vulnerabilities|all\.zip/.test(u)), [], 'the cached strategy downloaded the bulk snapshot again');
	assert.equal(result.cveMatches.length, 1);
});
