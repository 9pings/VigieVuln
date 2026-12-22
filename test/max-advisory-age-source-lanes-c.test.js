'use strict';
// --max-advisory-age (now an alias of --max-age) on the remaining advisory lanes: online, saved data
// past the run's max-age is asked again, whatever the lane's own TTL; offline, or after a failed refresh,
// it is used as it is and carries its date, so that the verification judges whether the check counts
// (lib/freshness/verification.js). Offline, nothing saved is still a limit (kind 'limit', savedData
// state 'missing'). Saved data used offline, whatever its age, carries no warning about it.
const root = require('./helpers/isolated-cache')('max-age-lanes-c');
const {test, afterEach} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const policy = require('../lib/cache/policy');
const reliability = require('../lib/scan/reliability');
const {configureResourceRoute} = require('../lib/providers');
const {openAdvisoryStore} = require('../lib/advisories/store');

const DAY = 864e5;
afterEach(() => { policy.setRefreshPolicy({}); configureResourceRoute({proxyUrl: null, hosted: false, token: null, store: null, hostedStore: null, health: null, fetcher: null}); });
let serial = 0;
const cacheDir = () => fs.mkdtempSync(path.join(root, `c${++serial}-`));
function withClock(offset, fn) { const real = Date.now; Date.now = () => real() + offset; return Promise.resolve().then(fn).finally(() => { Date.now = real; }); }
function assertNoAgeRefusal(r) {
	assert.ok(!(r.warnings || r.diagnostics || []).some(w => w.savedData || /max-advisory-age/.test(w.message || '')), 'nothing is refused for its age');
}

// ---- OSV repository consultations (C/C++ declared sources), lib/providers/osv/repository-query.js
const {makeSourceDependency} = require('../lib/codecs/cpp/identity');
const {queryOsvForDeps} = require('../lib/providers/osv/query');
const repository = 'https://github.com/madler/zlib';
const advisory = {id: 'CVE-2022-37434', modified: '2026-01-01T00:00:00Z', aliases: [], affected: [
	{ranges: [{type: 'GIT', repo: repository, events: [{introduced: '0'}, {fixed: 'f'.repeat(40)}]}], versions: ['v1.2.11']}]};
function cpp() {
	const dir = cacheDir(), store = openAdvisoryStore({cacheDir: dir});
	const dep = makeSourceDependency({name: 'zlib', format: 'meson-wrap', manifestPath: '/project/subprojects/zlib.wrap', repository, tag: 'v1.2.11'});
	let calls = 0;
	const fetcher = async url => { calls++; return Response.json(url.endsWith('/query') ? {vulns: [{id: advisory.id}]} : advisory); };
	const run = async extra => { const warnings = [], consulted = []; const matches = await queryOsvForDeps(new Map([[dep.coordKey, dep]]), {store, cacheDir: dir, fetcher, queryTtlMs: 30 * DAY, onWarning: w => warnings.push(w), onConsulted: (...a) => consulted.push(a), ...extra}); return {matches, warnings, consulted}; };
	return {store, run, calls: () => calls};
}

test('OSV repository: online, a consultation within its TTL but older than --max-advisory-age is asked again', async t => {
	const s = cpp(); t.after(() => s.store.close());
	await withClock(-2 * DAY, () => s.run());
	assert.equal(s.calls() > 0, true);
	const before = s.calls();
	await s.run();
	assert.equal(s.calls(), before, 'without the bound, a consultation within --advisory-query-ttl and the default max-age (7d) is reused');
	policy.setRefreshPolicy({maxAgeMs: DAY});
	const r = await s.run();
	assert.ok(s.calls() > before, 'a consultation saved 2 days ago was reused under --max-advisory-age 1d');
	assert.equal(r.matches.length, 1);
	assert.ok(Date.now() - r.consulted.at(-1)[3] < 60000, 'the new consultation carries its own date');
});

test('OSV repository offline: a saved consultation is used without age warning, whatever the bound, with its date', async t => {
	const s = cpp(); t.after(() => s.store.close());
	const at = await withClock(-10 * DAY, async () => { await s.run(); return Date.now(); });
	const used = await s.run({offline: true, fetcher: () => assert.fail('offline network')});
	assert.equal(used.matches.length, 1);
	assert.deepEqual(used.warnings.filter(w => w.type === 'source-stale'), [], 'saved data used offline carries no age warning');
	policy.setRefreshPolicy({maxAgeMs: DAY});
	const bounded = await s.run({offline: true, fetcher: () => assert.fail('offline network')});
	assert.equal(bounded.matches.length, 1, 'the consultation saved 10 days ago is still used offline');
	assertNoAgeRefusal(bounded);
	assert.ok(bounded.consulted.length > 0);
	assert.ok(bounded.consulted.every(c => Math.abs(c[3] - at) < 60000), 'consulted with the date of the saved consultation');
});

test('OSV repository online: after a failed refresh, a consultation older than the bound is still the answer, dated', async t => {
	const s = cpp(); t.after(() => s.store.close());
	const at = await withClock(-10 * DAY, async () => { await s.run(); return Date.now(); });
	policy.setRefreshPolicy({maxAgeMs: DAY});
	const before = s.calls();
	const r = await s.run({fetcher: async () => new Response('', {status: 503})});
	assert.equal(r.matches.length, 1, 'the saved consultation still answers');
	assert.ok(r.warnings.some(w => w.type === 'source-unavailable' && /HTTP 503|503/.test(w.message)), 'the failed refresh is stated');
	assertNoAgeRefusal(r);
	assert.equal(s.calls(), before, 'the counting fetcher was replaced');
	assert.ok(Math.abs(s.store.getQuery(require('../lib/providers/osv/repository-query').queryTuple('repository-tag', {repository, tag: 'v1.2.11'})).fetchedAt - at) < 60000, 'the saved consultation keeps its date');
});

// ---- Packagist security advisories, lib/providers/packagist/audit.js
const {queryPackagistAudit} = require('../lib/providers/packagist/audit');
const {makeDepRecord} = require('../lib/inventory/dep-record');
const ADV = [{advisoryId: 'PKSA-test-1', packageName: 'twig/twig', title: 'Fixture', cve: 'CVE-2026-46636', affectedVersions: '>=3.0.0,<3.27.0', severity: 'medium'}];
function composerDeps() { const d = makeDepRecord({ecosystem: 'composer', namespace: 'twig', name: 'twig', version: '3.10.0'}); return new Map([[d.coordKey, d]]); }
function savePackagist(dir, at) { require('../lib/cache/repository').createCacheRepository(dir).put('packagist-audit', 'twig/twig', {_schema: 2, _fetchedAt: at, body: ADV}); }

test('Packagist offline: saved advisories are used without age warning, whatever the bound, with their date', async () => {
	const dir = cacheDir(), at = Date.now() - 10 * DAY;
	savePackagist(dir, at);
	const run = async (d = dir) => { const warnings = [], unknown = [], consulted = []; const matches = await queryPackagistAudit(composerDeps(), {offline: true, cacheDir: d, fetcher: () => assert.fail('network'), onWarning: w => warnings.push(w), onUnknown: n => unknown.push(...n), onConsulted: (...a) => consulted.push(a)}); return {matches, warnings, unknown, consulted}; };
	const used = await run();
	assert.equal(used.matches.length, 1);
	assert.deepEqual(used.warnings, []);
	assert.equal(used.consulted[0][3], at, 'the date of the data used is passed to onConsulted');
	policy.setRefreshPolicy({maxAgeMs: DAY});
	const bounded = await run();
	assert.equal(bounded.matches.length, 1, 'advisories saved 10 days ago are still used');
	assert.deepEqual(bounded.warnings, []);
	assert.deepEqual(bounded.unknown, []);
	assert.equal(bounded.consulted[0][3], at, 'with their date, for the verification to judge');
	const none = await run(cacheDir());
	assert.deepEqual(none.unknown, ['twig/twig'], 'nothing saved: the package is not checked');
	assert.deepEqual(none.consulted, []);
});

test('Packagist online: after a failed refresh, saved advisories older than the bound are the fallback, dated', async () => {
	const dir = cacheDir(), at = Date.now() - 10 * DAY;
	savePackagist(dir, at);
	let asked = 0;
	const run = async () => { const warnings = [], consulted = []; const matches = await queryPackagistAudit(composerDeps(), {cacheDir: dir, fetcher: async () => { asked++; return new Response('', {status: 503}); }, onWarning: w => warnings.push(w), onConsulted: (...a) => consulted.push(a)}); return {matches, warnings, consulted}; };
	assert.equal((await run()).matches.length, 1, 'without the bound, saved advisories are the fallback of a failed refresh');
	policy.setRefreshPolicy({maxAgeMs: DAY});
	const before = asked;
	const r = await run();
	assert.ok(asked > before, 'the old advisories are asked again');
	assert.equal(r.matches.length, 1, 'and still answer when the refresh fails');
	assert.equal(r.consulted[0][3], at);
	assertNoAgeRefusal(r);
});

// ---- VigieVuln reviewed advisories, lib/providers/vigievuln/advisories.js
test('reviewed advisories: online, a consultation within its TTL but older than --max-advisory-age is asked again', async t => {
	const {refreshReviewed} = require('../lib/providers/vigievuln/advisories');
	const store = openAdvisoryStore({cacheDir: cacheDir()}); t.after(() => store.close());
	store.commit({queries: [{source: 'vigievuln', ecosystem: 'npm', name: 'left-pad', version: '*', ids: [], fetchedAt: Date.now() - 2 * DAY, complete: true, provenance: {transport: 'vigievuln-proxy'}}]});
	const resolved = new Map([['npm:left-pad', {ecosystem: 'npm', name: 'left-pad', version: '1.0.0'}]]);
	let asked = 0;
	const getResource = async () => { asked++; return Response.json({complete: true, records: []}, {headers: {'x-fad-proxy-fetched-at': new Date().toISOString()}}); };
	assert.equal((await refreshReviewed(resolved, store, {ttlMs: 30 * DAY, getResource})).requested, 0);
	policy.setRefreshPolicy({maxAgeMs: DAY});
	assert.equal((await refreshReviewed(resolved, store, {ttlMs: 30 * DAY, getResource})).requested, 1);
	assert.equal(asked, 1);
});

// ---- CMS advisory snapshots cached by an earlier live scan, lib/applications/plugins/runner.js
test('CMS offline: a cached advisory snapshot older than --max-advisory-age is still used, dated; the scan goes on', async () => {
	const composer = require('../lib/codecs/composer.codec'), drupal = require('../lib/applications/plugins/drupal');
	const {runApplicationPlugins} = require('../lib/applications/plugins/runner');
	const snapshots = path.join(cacheDir(), 'advisory-snapshots'), at = Date.parse('2026-09-24T08:00:00.000Z');
	fs.mkdirSync(snapshots, {recursive: true});
	fs.writeFileSync(path.join(snapshots, 'drupal-security-advisories.json'), JSON.stringify({queriedPackages: ['drupal/core'],
		advisories: {'drupal/core': [{advisoryId: 'SA-CORE-2099-001', packageName: 'drupal/core', title: 'Fixture', link: '', cve: null, affectedVersions: '>=10.3.0 <10.3.2'}]},
		_fadSnapshot: {collectedAt: new Date(at).toISOString(), completeness: 'tool-fetched', sourceUrl: 'https://packages.drupal.org/8/security-advisories'}}));
	const src = path.join(__dirname, 'fixtures', 'drupal-custom'), {deps} = await composer.collect(src);
	// The CLI no longer passes a lane bound (vigievuln.js sets maxAdvisoryAgeMs to 0): the run's policy applies.
	const run = () => runApplicationPlugins(src, {plugins: [drupal], selection: 'drupal', resolvedDeps: deps, activeCodecIds: ['composer'], offline: true, advisoryCacheDir: snapshots, maxAdvisoryAgeMs: 0, now: at + 10 * DAY});
	assert.equal((await run()).findings.length, 1, 'without the bound, the cached snapshot is used offline');
	policy.setRefreshPolicy({maxAgeMs: DAY});
	const r = await run();
	assert.equal(r.findings.length, 1, 'the snapshot collected 10 days ago is still used');
	assertNoAgeRefusal(r);
	assert.ok(r.coverage.filter(c => c.capability === 'advisories').every(c => reliability.checkKind(c) !== 'failure'));
	assert.ok(JSON.stringify(r.coverage).includes('2026-09-24'), 'the date of the snapshot is stated');
});

// ---- WPVulnerability answers cached per component, lib/providers/wpvulnerability/assess.js
test('WPVulnerability: online an answer older than --max-advisory-age is asked again; offline it is used, dated', async () => {
	const {assess} = require('../lib/providers/wpvulnerability/assess');
	const core = {id: 'wp:core', applicationId: 'wp', kind: 'core', version: '6.6.2', visibility: 'public'};
	const answer = {error: 0, message: null, updated: '1795693948', data: {core: '6.6.2', name: 'WordPress', vulnerability: [{uuid: 'u1', operator: {min_version: null, min_operator: null, max_version: '6.6.3', max_operator: 'lt', unfixed: '0'},
		source: [{id: 'CVE-2025-12345', name: 'CVE-2025-12345', link: 'https://www.cve.org/CVERecord?id=CVE-2025-12345', description: 'Fixture'}], impact: {cvss3: {score: '6.1', severity: 'medium', version: '3.1'}}}]}};
	const advisoryCacheDir = path.join(cacheDir(), 'advisory-snapshots');
	let asked = 0;
	const fetchImpl = async () => { asked++; return Response.json(answer); };
	await assess([core], {advisoryCacheDir, snapshotCache: new Map(), fetchImpl});
	assert.equal(asked, 1);
	const later = Date.now() + 2 * 3600000;
	await assess([core], {advisoryCacheDir, snapshotCache: new Map(), fetchImpl, now: later});
	assert.equal(asked, 1, 'without the bound, an answer within its 4-hour lifetime is reused');
	policy.setRefreshPolicy({maxAgeMs: 3600000});
	await assess([core], {advisoryCacheDir, snapshotCache: new Map(), fetchImpl, now: later});
	assert.equal(asked, 2, 'an answer saved 2 hours ago was reused under --max-advisory-age 1h');
	policy.setRefreshPolicy({});
	const offline = extra => assess([core], {advisoryCacheDir, snapshotCache: new Map(), offline: true, fetchImpl: () => assert.fail('network'), ...extra});
	const used = await offline({now: Date.now() + 5 * DAY});
	assert.equal(used.findings.length, 1, 'offline, a saved answer past its lifetime is used as it is');
	assert.deepEqual(used.diagnostics, []);
	policy.setRefreshPolicy({maxAgeMs: DAY});
	const bounded = await offline({now: Date.now() + 5 * DAY});
	assert.equal(bounded.findings.length, 1, 'offline, the answer is used whatever the bound');
	assert.deepEqual(bounded.diagnostics, []);
	assert.equal(bounded.coverage[0].execution, 'completed');
	assert.equal(bounded.coverage[0].savedData, undefined);
	assert.ok(Math.abs(Date.parse(bounded.coverage[0].sourceSnapshot.collectedAt) - Date.now()) < 60000, 'the check carries the date of the saved answer');
	const none = await assess([core], {advisoryCacheDir: path.join(cacheDir(), 'none'), snapshotCache: new Map(), offline: true});
	assert.equal(reliability.checkKind(none.coverage[0]), 'limit', 'offline, nothing saved is a limit');
	assert.equal(none.coverage[0].savedData.state, 'missing');
});

// ---- GitHub publisher advisories of a Go main module, lib/artifacts/go-publisher-advisories.js
const goDep = {ecosystem: 'go', name: 'github.com/acme/tool', version: '1.0.0', binaryEvidence: {source: 'go-vcs-and-module-proxy', verification: 'vcs-metadata-consistent', proxyOrigin: {URL: 'https://github.com/acme/tool'}}};
const goSnapshot = {advisories: [{ghsa_id: 'GHSA-aaaa-bbbb-cccc', cve_id: 'CVE-2025-11111', severity: 'high', vulnerabilities: [{package: {ecosystem: 'go', name: 'github.com/acme/tool'}, vulnerable_version_range: '< 1.2.0', patched_versions: '1.2.0'}]}]};
function savePublisher(dir, at, stale = false) { require('../lib/cache/repository').createCacheRepository(dir).put('publisher-go-advisories', 'acme/tool', goSnapshot, {fetchedAt: at, stale}); }

test('GitHub publisher (Go) offline: saved advisories are used without age warning, whatever the bound, with their date', async () => {
	const {assessGoPublisherAdvisories} = require('../lib/artifacts/go-publisher-advisories');
	const dir = cacheDir(), at = Date.now() - 10 * DAY;
	savePublisher(dir, at, true);
	const run = async () => { const consulted = []; const r = await assessGoPublisherAdvisories([goDep], {cacheDir: dir, offline: true, onPackageConsulted: (...a) => consulted.push(a)}); return {...r, consulted}; };
	const used = await run();
	assert.equal(used.matches.length, 1);
	assert.deepEqual(used.warnings, [], 'saved advisories used offline carry no stale warning');
	assert.equal(used.coverage[0].execution, 'completed');
	assert.equal(used.consulted[0][2], at, 'the date of the data used is passed to onPackageConsulted');
	policy.setRefreshPolicy({maxAgeMs: DAY});
	const bounded = await run();
	assert.equal(bounded.matches.length, 1, 'advisories saved 10 days ago are still used');
	assert.deepEqual(bounded.warnings, []);
	assert.equal(bounded.coverage[0].execution, 'completed');
	assert.equal(bounded.consulted[0][2], at);
	const none = await assessGoPublisherAdvisories([goDep], {cacheDir: cacheDir(), offline: true});
	assert.equal(none.warnings[0].savedData.state, 'missing');
	assert.equal(reliability.warningKind(none.warnings[0]), 'limit');
});

test('GitHub publisher (Go) online: after a failed refresh, saved advisories older than the bound are the fallback, dated', async () => {
	const {assessGoPublisherAdvisories} = require('../lib/artifacts/go-publisher-advisories');
	const dir = cacheDir(), at = Date.now() - 10 * DAY;
	savePublisher(dir, at);
	const fetcher = async () => new Response('', {status: 503});
	assert.equal((await assessGoPublisherAdvisories([goDep], {cacheDir: dir, fetcher})).matches.length, 1, 'without the bound, saved advisories are the fallback');
	savePublisher(dir, at);
	policy.setRefreshPolicy({maxAgeMs: DAY});
	const r = await assessGoPublisherAdvisories([goDep], {cacheDir: dir, fetcher});
	assert.equal(r.matches.length, 1, 'the saved advisories still answer');
	assertNoAgeRefusal(r);
	assert.ok(r.warnings.some(w => /HTTP 503/.test(w.message)), 'the failed refresh is stated');
});
