'use strict';
// system scan: --max-advisory-age bounds the saved data of every distribution lane (Debian
// security tracker history and current candidates, Freexian ELA, tracker and release evidence,
// Red Hat errata and OVAL, Azure Linux OVAL, NGINX vendor advisories, the bulk OSV snapshot).
// Saved data older than the bound is no answer: the lane reports what it reports when nothing is
// saved, and says why. Online (a refresh failed) that is a failure; offline the saved data is all
// there is: a limit, tagged savedData so that the scan folds it into its one freshness warning.
const root = require('./helpers/isolated-cache')('max-age-distribution-lanes');
const {test, afterEach} = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const policy = require('../lib/cache/policy');
const {createCacheRepository} = require('../lib/cache/repository');
const {checkKind} = require('../lib/scan/reliability');

// No lookup leaves the machine: a lane that asks a source fails at once.
globalThis.fetch = async () => { throw Error('network'); };
const failing = async () => { throw Error('network'); };
const HOUR = 3600000, DAY = 24 * HOUR, OLD = Date.now() - 30 * DAY;
afterEach(() => policy.setRefreshPolicy({}));
let serial = 0;
const fresh = () => { const cacheDir = fs.mkdtempSync(path.join(root, `c${++serial}-`)); return {cacheDir, repository: createCacheRepository(cacheDir)}; };
const TOO_OLD = /older than --max-advisory-age/;
const said = result => [...(result.warnings || []).map(w => typeof w === 'string' ? w : w.message), ...(result.coverage || []).map(c => c.reason || '')].join('\n');
const bound = () => policy.setRefreshPolicy({maxAgeMs: DAY});
// Offline: a limit carrying savedData 'too-old'; online, after a failed refresh: a failure.
function refusedAs(result, offline) {
	const check = {...result.coverage[0], capability: 'advisories'};
	assert.equal(checkKind(check), offline ? 'limit' : 'failure', JSON.stringify(result.coverage[0]));
	if (offline) assert.ok([...result.warnings, ...result.coverage].some(x => x?.savedData?.state === 'too-old'), 'offline refusal is tagged savedData too-old');
}

const debian = {id: 'debian', versionId: '10', codename: 'buster'};
const dpkg = {manager: 'dpkg', name: 'libfoo', version: '1.0-1', sourceName: 'foo', sourceVersion: '1.0-1', architecture: 'amd64'};
const origin = () => require('../lib/providers').resourceOrigin();

test('system-osv: a bulk snapshot older than the bound is no answer, and says so', async () => {
	const {importSystemAdvisories, assessSystemInventory} = require('../lib/system-inventory');
	const {cacheDir} = fresh(), distribution = {id: 'debian', versionId: '12'};
	await importSystemAdvisories([{id: 'DEBIAN-CVE-X', aliases: ['CVE-2024-12345'], affected: [{package: {ecosystem: 'Debian:12', name: 'foo'}, ranges: [{type: 'ECOSYSTEM', events: [{introduced: '0'}, {fixed: '1.0-2'}]}]}]}], {distribution, cacheDir, complete: true});
	createCacheRepository(cacheDir).db.prepare("UPDATE cache_snapshots SET fetched_at=?").run(OLD);
	createCacheRepository(cacheDir).db.prepare("UPDATE cache_entries SET fetched_at=? WHERE namespace LIKE 'system-osv:%'").run(OLD);
	const inventory = {distribution, packages: [dpkg]};
	assert.equal((await assessSystemInventory(inventory, {cacheDir, offline: true})).matches.length, 1, 'without a bound the snapshot is read');
	bound();
	const result = await assessSystemInventory(inventory, {cacheDir, offline: true});
	assert.equal(result.matches.length, 0);
	assert.equal(result.coverage[0].status, 'missing');
	assert.match(said(result), TOO_OLD);
});

test('Debian tracker history: a snapshot older than the bound is not used offline, nor after a failed refresh', async () => {
	const {importHistoricalDebian} = require('../lib/providers/debian/historical');
	const {adapters} = require('../lib/system-inventory/distribution-sources');
	const adapter = adapters.find(a => a.id === 'debian-security-tracker-history');
	const {cacheDir, repository} = fresh();
	const CVE = 'CVE-2020-1000\n\t[buster] - foo 1.0-2\n';
	await importHistoricalDebian({CVE, DSA: '', DLA: ''}, {repository, distribution: debian, commit: 'a'.repeat(40), cutoff: '2022-06-30', fetchedAt: OLD, packages: ['foo']});
	const inventory = {distribution: debian, packages: [dpkg]};
	const before = await adapter.assess(inventory, {repository, offline: true});
	assert.equal(before.matches.length, 1, 'without a bound the saved snapshot is read');
	bound();
	for (const options of [{offline: true}, {fetcher: failing}]) {
		const result = await adapter.assess(inventory, {repository, ...options});
		assert.equal(result.matches.length, 0, `snapshot 30 days old used under a 1-day bound (${JSON.stringify(Object.keys(options))})`);
		assert.match(said(result), TOO_OLD);
		refusedAs(result, !!options.offline);
	}
});

test('Debian current candidates: a snapshot older than the bound is not used offline', async () => {
	const historical = require('../lib/providers/debian/historical'), current = require('../lib/providers/debian/current');
	const {repository} = fresh();
	await historical.importHistoricalDebian({CVE: 'CVE-2020-1000\n\t[buster] - foo 1.0-2\n', DSA: '', DLA: ''}, {repository, distribution: debian, commit: 'a'.repeat(40), cutoff: '2022-06-30', packages: ['foo']});
	const ns = current.namespace({versionId: '10', codename: 'buster'});
	repository.put(ns, 'foo', [{id: 'CVE-2024-2000', description: '', statuses: [], fixes: [], globalNotes: [{kind: 'fixed', version: '1.0-3', note: '', source: 'CVE/list'}], contextNotes: []}], {fetchedAt: OLD});
	repository.putSnapshot(ns, {fetchedAt: OLD, complete: false, recordCount: 1, metadata: {distribution: debian, parserVersion: current.VERSION, commit: 'b'.repeat(40), commitTimestamp: new Date(OLD).toISOString(), queriedPackages: ['foo'], historicalCutoff: '2022-06-30'}});
	const inventory = {distribution: debian, packages: [dpkg]};
	assert.equal((await current.assessCurrentDebianCandidates(inventory, {repository, offline: true})).observations.length, 1, 'without a bound the saved candidates are read');
	bound();
	const result = await current.assessCurrentDebianCandidates(inventory, {repository, offline: true});
	assert.equal(result.observations.length, 0);
	assert.match(said(result), TOO_OLD);
	refusedAs(result, true);
});

test('Freexian ELA: a saved observation older than the bound is not used, offline or after a failed refresh', async () => {
	const {assessFreexianEla} = require('../lib/providers/freexian/ela');
	const {repository} = fresh(), cutoff = '2022-06-30';
	const key = crypto.createHash('sha256').update(JSON.stringify(['10', 'buster', cutoff, ['foo']])).digest('hex');
	repository.put('catalogue', `freexian-ela-${key}`, {records: [{id: 'ELA-1-1', package: 'foo', fixed: ['1.0-2'], cves: ['CVE-2023-1111'], url: 'https://www.freexian.com/lts/extended/updates/ela-1-1-foo/', publishedAt: '2023-01-01T00:00:00.000Z', sha256: 'c'.repeat(64)}], cutoff, observedAt: OLD, stale: false, pages: 1, names: ['foo']});
	const inventory = {distribution: debian, packages: [dpkg]};
	assert.equal((await assessFreexianEla(inventory, {cacheRepository: repository, elaCutoff: cutoff, offline: true})).matches.length, 1);
	bound();
	for (const options of [{offline: true}, {fetcher: failing}]) {
		const result = await assessFreexianEla(inventory, {cacheRepository: repository, elaCutoff: cutoff, ...options});
		assert.equal(result.matches.length, 0);
		assert.match(said(result), TOO_OLD);
		refusedAs(result, !!options.offline);
	}
});

test('Freexian ELA: a saved release cutoff older than the bound is not used offline', async () => {
	const {assessFreexianEla} = require('../lib/providers/freexian/ela');
	const {repository} = fresh();
	repository.put('catalogue', 'freexian-lifecycle-10-buster', {cutoff: '2022-06-30', source: 'https://endoflife.date/api/debian.json', observedAt: OLD, stale: false});
	const inventory = {distribution: debian, packages: [dpkg]};
	assert.doesNotMatch((await assessFreexianEla(inventory, {cacheRepository: repository, offline: true})).coverage[0].reason || '', /cutoff unavailable/);
	bound();
	const result = await assessFreexianEla(inventory, {cacheRepository: repository, offline: true});
	assert.match(said(result), TOO_OLD);
	refusedAs(result, true);
});

test('Freexian tracker: a snapshot older than the bound is not used, offline or after a failed refresh', async () => {
	const {assessFreexianTracker} = require('../lib/providers/freexian/tracker');
	const {repository} = fresh();
	const packages = {foo: {'CVE-2023-2222': {description: 'x', releases: {buster: {status: 'resolved', fixed_version: '1.0-2', urgency: 'medium', repositories: {}}}}}};
	repository.put('freexian-tracker:v1:10:buster', 'snapshot', {packages, sha256: 'd'.repeat(64), queriedPackages: ['foo'], fetchedAt: OLD, stale: false, staleReason: null, origin: origin()}, {fetchedAt: OLD});
	const inventory = {distribution: debian, packages: [dpkg]};
	assert.equal((await assessFreexianTracker(inventory, {repository, offline: true})).matches.length, 1);
	bound();
	for (const options of [{offline: true}, {fetcher: failing}]) {
		const result = await assessFreexianTracker(inventory, {repository, ...options});
		assert.equal(result.matches.length, 0);
		assert.match(said(result), TOO_OLD);
		refusedAs(result, !!options.offline);
	}
});

test('Freexian release evidence: a saved page older than the bound is not used', async () => {
	const {resolveReleaseEvidence} = require('../lib/providers/freexian/release-evidence');
	const {repository} = fresh();
	repository.put('freexian-release-evidence:v1', 'CVE-2023-3333', {rows: [{package: 'foo', type: 'source', release: 'buster', fixedVersion: '1.0-1'}], notes: [], origin: origin(), fetchedAt: OLD, stale: false, sha256: 'e'.repeat(64)}, {fetchedAt: OLD});
	const input = {id: 'CVE-2023-3333', sourceName: 'foo', sourceVersion: '1.0-1', distribution: debian};
	assert.equal((await resolveReleaseEvidence(input, {repository, offline: true})).status, 'fixed');
	bound();
	for (const options of [{offline: true}, {fetchResource: failing}]) {
		const proof = await resolveReleaseEvidence(input, {repository, ...options});
		assert.equal(proof.status, 'unknown');
		assert.match(JSON.stringify(proof.evidence), TOO_OLD);
	}
});

const rocky = {id: 'rocky', versionId: '9.3', name: 'Rocky Linux 9.3'};
const rpm = {manager: 'rpm', name: 'bar', version: '1.0', release: '1.el9', sourceName: 'bar', sourceVersion: '1.0-1.el9'};

test('Red Hat OVAL: saved statements older than the bound are not used, offline or after a failed refresh', async () => {
	const {assessRedHatUnfixed} = require('../lib/providers/redhat/unfixed');
	const {repository} = fresh();
	repository.put('redhat-oval:9', 'unfixed', {format: 1, fetchedAt: OLD, published: '2026-01-01', count: 1, advisories: {'CVE-2025-1111': {title: 'bar flaw', severity: 'MODERATE'}}, components: {bar: [['CVE-2025-1111', 0]]}}, {fetchedAt: OLD});
	const inventory = {distribution: rocky, packages: [rpm]};
	assert.equal((await assessRedHatUnfixed(inventory, {repository, offline: true})).matches.length, 1);
	bound();
	for (const options of [{offline: true}, {fetcher: failing}]) {
		const result = await assessRedHatUnfixed(inventory, {repository, ...options});
		assert.equal(result.matches.length, 0);
		assert.match(said(result), TOO_OLD);
		refusedAs(result, !!options.offline);
	}
});

test('Red Hat errata: a saved errata snapshot older than the bound is not used offline', async () => {
	const {assessRedHatErrata} = require('../lib/providers/redhat/errata');
	const {importSystemAdvisories} = require('../lib/system-inventory');
	const {cacheDir, repository} = fresh();
	await importSystemAdvisories([{id: 'RHSA-2025:1', aliases: ['CVE-2025-2222'], affected: [{package: {ecosystem: 'Red Hat:enterprise_linux:9::baseos', name: 'bar'}, ranges: [{type: 'ECOSYSTEM', events: [{introduced: '0'}, {fixed: '0:1.0-2.el9'}]}]}]}], {distribution: {id: 'rhel', versionId: '9.3'}, cacheDir, complete: true});
	repository.db.prepare('UPDATE cache_snapshots SET fetched_at=?').run(OLD);
	repository.db.prepare('UPDATE cache_entries SET fetched_at=?').run(OLD);
	const inventory = {distribution: rocky, packages: [rpm]};
	const before = await assessRedHatErrata(inventory, {repository, cacheDir, offline: true});
	assert.notEqual(before.coverage[0].execution, 'not-run', JSON.stringify(before.coverage));
	bound();
	const result = await assessRedHatErrata(inventory, {repository, cacheDir, offline: true});
	assert.equal(result.matches.length, 0);
	assert.match(said(result), TOO_OLD);
	refusedAs(result, true);
});

test('Azure Linux OVAL: saved definitions older than the bound are not used offline', async () => {
	const {assessAzureLinuxOval} = require('../lib/providers/azurelinux/assess');
	const {repository} = fresh();
	repository.put('azurelinux-oval:3.0', 'definitions', {format: 1, fetchedAt: OLD, published: '2026-01-01', count: 0, packages: {}}, {fetchedAt: OLD});
	const inventory = {distribution: {id: 'azurelinux', versionId: '3.0'}, packages: [{manager: 'rpm', name: 'baz', version: '1.0', release: '1.azl3'}]};
	assert.equal((await assessAzureLinuxOval(inventory, {repository, offline: true})).coverage[0].execution, 'completed');
	bound();
	const result = await assessAzureLinuxOval(inventory, {repository, offline: true});
	assert.match(said(result), TOO_OLD);
	refusedAs(result, true);
});

test('NGINX vendor advisories: a snapshot older than the bound is not used, offline or after a failed refresh', async () => {
	const {assessNginxAdvisories} = require('../lib/providers/nginx/advisories');
	const {repository} = fresh();
	repository.put('catalogue', 'nginx-advisories', {records: [], parserVersion: 2, sha256: 'f'.repeat(64), sourceURL: 'https://nginx.org/en/security_advisories.html', observedAt: OLD, stale: false});
	const packages = [{manager: 'dpkg', name: 'nginx', version: '1.24.0-1', sourceName: 'nginx', sourceVersion: '1.24.0-1'}];
	assert.equal((await assessNginxAdvisories(packages, {cacheRepository: repository, offline: true})).coverage[0].execution, 'completed');
	bound();
	for (const options of [{offline: true}, {fetcher: failing}]) {
		const result = await assessNginxAdvisories(packages, {cacheRepository: repository, ...options});
		assert.match(said(result), TOO_OLD);
		refusedAs(result, !!options.offline);
	}
});
