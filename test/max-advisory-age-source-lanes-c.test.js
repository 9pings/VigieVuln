'use strict';
// --max-advisory-age on the remaining advisory lanes: online, saved data older than the bound is asked
// again; offline (or after a failed refresh) it is not used, as if nothing were saved. Offline that is a
// limit stated with its date (kind 'limit', savedData); online, no usable data stays a failure. Saved data
// used offline, whatever its age, carries no warning about it.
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
const day = at => new Date(at).toISOString().slice(0, 10);
let serial = 0;
const cacheDir = () => fs.mkdtempSync(path.join(root, `c${++serial}-`));
function withClock(offset, fn) { const real = Date.now; Date.now = () => real() + offset; return Promise.resolve().then(fn).finally(() => { Date.now = real; }); }
function assertTooOld(w, source, at) {
	assert.ok(w, 'no warning states why the saved data was not used');
	assert.equal(reliability.warningKind(w), 'limit');
	assert.equal(w.savedData.source, source);
	assert.equal(w.savedData.state, 'too-old');
	assert.equal(w.savedData.fetchedAt, at);
	assert.match(w.message, new RegExp(`\\(${day(at)}\\): older than --max-advisory-age, not used`));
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
	await withClock(-10 * DAY, () => s.run());
	assert.equal(s.calls() > 0, true);
	const before = s.calls();
	await s.run();
	assert.equal(s.calls(), before, 'without the bound, a consultation within --advisory-query-ttl is reused');
	policy.setRefreshPolicy({maxAgeMs: DAY});
	const r = await s.run();
	assert.ok(s.calls() > before, 'a consultation saved 10 days ago was reused under --max-advisory-age 1d');
	assert.equal(r.matches.length, 1);
});

test('OSV repository offline: a saved consultation is used without age warning; older than --max-advisory-age it is not used, a dated limit', async t => {
	const s = cpp(); t.after(() => s.store.close());
	const at = await withClock(-10 * DAY, async () => { await s.run(); return Date.now(); });
	const used = await s.run({offline: true, fetcher: () => assert.fail('offline network')});
	assert.equal(used.matches.length, 1);
	assert.deepEqual(used.warnings.filter(w => w.type === 'source-stale'), [], 'saved data used offline carries no age warning');
	policy.setRefreshPolicy({maxAgeMs: DAY});
	const refused = await s.run({offline: true, fetcher: () => assert.fail('offline network')});
	assert.equal(refused.matches.length, 0, 'a consultation older than the bound was used offline');
	assert.deepEqual(refused.consulted, []);
	assertTooOld(refused.warnings.find(w => w.savedData), 'osv', s.store.getQuery(require('../lib/providers/osv/repository-query').queryTuple('repository-tag', {repository, tag: 'v1.2.11'})).fetchedAt);
	assert.ok(Math.abs(refused.warnings.find(w => w.savedData).savedData.fetchedAt - at) < 60000);
});

test('OSV repository online: after a failed refresh, a consultation older than the bound is not used and stays a failure', async t => {
	const s = cpp(); t.after(() => s.store.close());
	await withClock(-10 * DAY, () => s.run());
	policy.setRefreshPolicy({maxAgeMs: DAY});
	const r = await s.run({fetcher: async () => new Response('', {status: 503})});
	assert.equal(r.matches.length, 0);
	assert.ok(r.warnings.some(w => reliability.warningKind(w) !== 'limit' && w.type === 'source-unavailable'));
	assert.equal(r.warnings.some(w => w.savedData), false, 'online, no usable data is a failure, not a saved-data limit');
});

// ---- Packagist security advisories, lib/providers/packagist/audit.js
const {queryPackagistAudit} = require('../lib/providers/packagist/audit');
const {makeDepRecord} = require('../lib/inventory/dep-record');
const ADV = [{advisoryId: 'PKSA-test-1', packageName: 'twig/twig', title: 'Fixture', cve: 'CVE-2026-46636', affectedVersions: '>=3.0.0,<3.27.0', severity: 'medium'}];
function composerDeps() { const d = makeDepRecord({ecosystem: 'composer', namespace: 'twig', name: 'twig', version: '3.10.0'}); return new Map([[d.coordKey, d]]); }
function savePackagist(dir, at) { require('../lib/cache/repository').createCacheRepository(dir).put('packagist-audit', 'twig/twig', {_schema: 2, _fetchedAt: at, body: ADV}); }

test('Packagist offline: saved advisories are used without age warning, older than --max-advisory-age they are not, a dated limit', async () => {
	const dir = cacheDir(), at = Date.now() - 10 * DAY;
	savePackagist(dir, at);
	const run = async () => { const warnings = [], unknown = [], consulted = []; const matches = await queryPackagistAudit(composerDeps(), {offline: true, cacheDir: dir, fetcher: () => assert.fail('network'), onWarning: w => warnings.push(w), onUnknown: n => unknown.push(...n), onConsulted: (...a) => consulted.push(a)}); return {matches, warnings, unknown, consulted}; };
	const used = await run();
	assert.equal(used.matches.length, 1);
	assert.deepEqual(used.warnings, []);
	assert.equal(used.consulted[0][3], at, 'the date of the data used is passed to onConsulted');
	policy.setRefreshPolicy({maxAgeMs: DAY});
	const refused = await run();
	assert.equal(refused.matches.length, 0, 'advisories saved 10 days ago were used under --max-advisory-age 1d');
	assert.deepEqual(refused.unknown, ['twig/twig']);
	assert.deepEqual(refused.consulted, []);
	assertTooOld(refused.warnings.find(w => w.savedData), 'packagist', at);
});

test('Packagist online: after a failed refresh, saved advisories older than the bound are no fallback, a failure', async () => {
	const dir = cacheDir(), at = Date.now() - 10 * DAY;
	savePackagist(dir, at);
	const run = async () => { const warnings = []; const matches = await queryPackagistAudit(composerDeps(), {cacheDir: dir, fetcher: async () => new Response('', {status: 503}), onWarning: w => warnings.push(w)}); return {matches, warnings}; };
	assert.equal((await run()).matches.length, 1, 'without the bound, saved advisories are the fallback of a failed refresh');
	policy.setRefreshPolicy({maxAgeMs: DAY});
	const r = await run();
	assert.equal(r.matches.length, 0);
	assert.ok(r.warnings.some(w => w.type === 'source-unavailable' && reliability.warningKind(w) !== 'limit'));
	assert.ok(r.warnings.some(w => new RegExp(`\\(${day(at)}\\): older than --max-advisory-age`).test(w.message)), 'the reason is stated');
	assert.equal(r.warnings.some(w => w.kind === 'limit'), false);
});

// ---- VigieVuln reviewed advisories, lib/providers/vigievuln/advisories.js
test('reviewed advisories: online, a consultation within its TTL but older than --max-advisory-age is asked again', async t => {
	const {refreshReviewed} = require('../lib/providers/vigievuln/advisories');
	const store = openAdvisoryStore({cacheDir: cacheDir()}); t.after(() => store.close());
	store.commit({queries: [{source: 'vigievuln', ecosystem: 'npm', name: 'left-pad', version: '*', ids: [], fetchedAt: Date.now() - 10 * DAY, complete: true, provenance: {transport: 'vigievuln-proxy'}}]});
	const resolved = new Map([['npm:left-pad', {ecosystem: 'npm', name: 'left-pad', version: '1.0.0'}]]);
	let asked = 0;
	const getResource = async () => { asked++; return Response.json({complete: true, records: []}, {headers: {'x-fad-proxy-fetched-at': new Date().toISOString()}}); };
	assert.equal((await refreshReviewed(resolved, store, {ttlMs: 30 * DAY, getResource})).requested, 0);
	policy.setRefreshPolicy({maxAgeMs: DAY});
	assert.equal((await refreshReviewed(resolved, store, {ttlMs: 30 * DAY, getResource})).requested, 1);
	assert.equal(asked, 1);
});

// ---- CMS advisory snapshots cached by an earlier live scan, lib/applications/plugins/runner.js
test('CMS offline: a cached advisory snapshot older than --max-advisory-age is not used, a dated limit; the scan goes on', async () => {
	const composer = require('../lib/codecs/composer.codec'), drupal = require('../lib/applications/plugins/drupal');
	const {runApplicationPlugins} = require('../lib/applications/plugins/runner');
	const snapshots = path.join(cacheDir(), 'advisory-snapshots'), at = Date.parse('2026-09-24T08:00:00.000Z');
	fs.mkdirSync(snapshots, {recursive: true});
	fs.writeFileSync(path.join(snapshots, 'drupal-security-advisories.json'), JSON.stringify({queriedPackages: ['drupal/core'],
		advisories: {'drupal/core': [{advisoryId: 'SA-CORE-2099-001', packageName: 'drupal/core', title: 'Fixture', link: '', cve: null, affectedVersions: '>=10.3.0 <10.3.2'}]},
		_fadSnapshot: {collectedAt: new Date(at).toISOString(), completeness: 'tool-fetched', sourceUrl: 'https://packages.drupal.org/8/security-advisories'}}));
	const src = path.join(__dirname, 'fixtures', 'drupal-custom'), {deps} = await composer.collect(src);
	const run = maxAdvisoryAgeMs => runApplicationPlugins(src, {plugins: [drupal], selection: 'drupal', resolvedDeps: deps, activeCodecIds: ['composer'], offline: true, advisoryCacheDir: snapshots, maxAdvisoryAgeMs, now: at + 10 * DAY});
	assert.equal((await run(0)).findings.length, 1, 'without the bound, the cached snapshot is used offline');
	policy.setRefreshPolicy({maxAgeMs: DAY});
	const r = await run(DAY);
	assert.equal(r.findings.length, 0, 'a snapshot collected 10 days ago was used under --max-advisory-age 1d');
	const note = r.diagnostics.find(d => d.savedData);
	assert.ok(note, JSON.stringify(r.diagnostics));
	assert.equal(note.kind, 'limit');
	assert.deepEqual(note.savedData, {source: 'drupal', state: 'too-old', fetchedAt: at});
	assert.match(note.message, /\(2026-09-24\): older than --max-advisory-age, not used/);
	assert.ok(r.coverage.filter(c => c.capability === 'advisories').every(c => reliability.checkKind(c) !== 'failure'), 'nothing saved is no failure offline');
});

// ---- WPVulnerability answers cached per component, lib/providers/wpvulnerability/assess.js
test('WPVulnerability: online an answer older than --max-advisory-age is asked again; offline it is not used, a dated limit', async () => {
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
	await assess([core], {advisoryCacheDir, snapshotCache: new Map(), fetchImpl, now: later, maxAdvisoryAgeMs: 3600000});
	assert.equal(asked, 2, 'an answer saved 2 hours ago was reused under --max-advisory-age 1h');
	policy.setRefreshPolicy({});
	const offline = extra => assess([core], {advisoryCacheDir, snapshotCache: new Map(), offline: true, fetchImpl: () => assert.fail('network'), ...extra});
	const used = await offline({now: Date.now() + 5 * DAY});
	assert.equal(used.findings.length, 1, 'offline, a saved answer past its lifetime is used as it is');
	assert.deepEqual(used.diagnostics, []);
	policy.setRefreshPolicy({maxAgeMs: DAY});
	const refused = await offline({now: Date.now() + 5 * DAY, maxAdvisoryAgeMs: DAY});
	assert.equal(refused.findings.length, 0);
	assert.equal(reliability.checkKind(refused.coverage[0]), 'limit');
	assert.equal(refused.coverage[0].savedData.state, 'too-old');
	assert.match(refused.diagnostics[0].message, /: older than --max-advisory-age, not used/);
	const none = await assess([core], {advisoryCacheDir: path.join(cacheDir(), 'none'), snapshotCache: new Map(), offline: true});
	assert.equal(reliability.checkKind(none.coverage[0]), 'limit', 'offline, nothing saved is a limit');
	assert.equal(none.coverage[0].savedData.state, 'missing');
});

// ---- GitHub publisher advisories of a Go main module, lib/artifacts/go-publisher-advisories.js
const goDep = {ecosystem: 'go', name: 'github.com/acme/tool', version: '1.0.0', binaryEvidence: {source: 'go-vcs-and-module-proxy', verification: 'vcs-metadata-consistent', proxyOrigin: {URL: 'https://github.com/acme/tool'}}};
const goSnapshot = {advisories: [{ghsa_id: 'GHSA-aaaa-bbbb-cccc', cve_id: 'CVE-2025-11111', severity: 'high', vulnerabilities: [{package: {ecosystem: 'go', name: 'github.com/acme/tool'}, vulnerable_version_range: '< 1.2.0', patched_versions: '1.2.0'}]}]};
function savePublisher(dir, at, stale = false) { require('../lib/cache/repository').createCacheRepository(dir).put('publisher-go-advisories', 'acme/tool', goSnapshot, {fetchedAt: at, stale}); }

test('GitHub publisher (Go) offline: saved advisories are used without age warning; older than --max-advisory-age they are not, a dated limit', async () => {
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
	const refused = await run();
	assert.equal(refused.matches.length, 0);
	assertTooOld(refused.warnings[0], 'github-publisher', at);
	assert.equal(reliability.checkKind(refused.coverage[0]), 'limit');
	const none = await assessGoPublisherAdvisories([goDep], {cacheDir: cacheDir(), offline: true});
	assert.equal(none.warnings[0].savedData.state, 'missing');
	assert.equal(reliability.warningKind(none.warnings[0]), 'limit');
});

test('GitHub publisher (Go) online: after a failed refresh, saved advisories older than the bound are no fallback, a failure', async () => {
	const {assessGoPublisherAdvisories} = require('../lib/artifacts/go-publisher-advisories');
	const dir = cacheDir(), at = Date.now() - 10 * DAY;
	savePublisher(dir, at);
	const fetcher = async () => new Response('', {status: 503});
	assert.equal((await assessGoPublisherAdvisories([goDep], {cacheDir: dir, fetcher})).matches.length, 1, 'without the bound, saved advisories are the fallback');
	savePublisher(dir, at);
	policy.setRefreshPolicy({maxAgeMs: DAY});
	const r = await assessGoPublisherAdvisories([goDep], {cacheDir: dir, fetcher});
	assert.equal(r.matches.length, 0);
	assert.notEqual(reliability.warningKind(r.warnings[0]), 'limit');
	assert.equal(r.warnings[0].savedData, undefined);
	assert.match(r.warnings[0].message, /: older than --max-advisory-age, not used/);
});
