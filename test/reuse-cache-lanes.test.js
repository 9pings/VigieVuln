'use strict';
// The cached strategy (--freshness cached; the unreleased --reuse-cache is gone, and
// setRefreshPolicy({noRefresh: true}) installs this strategy): a lane that judges the lifetime of its own
// saved data uses it past that lifetime, within the run's max-age (advisories 7 d), and asks the source
// nothing; the online strategy asks again. Each lane below has saved data two days old, past its lifetime
// (4 to 24 hours). Past the max-age, the cached strategy asks again too: such a check would not count.
const root = require('./helpers/isolated-cache')('reuse-cache-lanes');
const {test, afterEach} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const policy = require('../lib/cache/policy');
const {createCacheRepository} = require('../lib/cache/repository');

globalThis.fetch = async () => { throw Error('network'); };
const HOUR = 3600000, DAY = 24 * HOUR, OLD = Date.now() - 2 * DAY;
afterEach(() => policy.setRefreshPolicy({}));
let serial = 0;
const dir = name => fs.mkdtempSync(path.join(root, `${name}-${++serial}-`));
// A fetcher that counts and fails: the lane falls back to its saved data, if it uses it at all.
const counting = () => { const f = async () => { f.calls++; throw Error('network'); }; f.calls = 0; return f; };
const reuse = () => {
	policy.setRefreshPolicy({noRefresh: true});
	assert.equal(require('../lib/freshness/policy').current().preset, 'cached');
};
function backdate(cacheDir, namespace, match, at) {
	const repo = createCacheRepository(cacheDir);
	for (const [key, entry] of [...repo.entries(namespace)]) {
		if (!match(key)) continue;
		const value = entry.value && typeof entry.value === 'object' && !Buffer.isBuffer(entry.value) && 'fetchedAt' in entry.value ? {...entry.value, fetchedAt: at} : entry.value;
		repo.put(namespace, key, value, {fetchedAt: at, stale: entry.stale});
	}
}

test('RubySec: a saved database past its lifetime is used under the cached strategy, asked again without', async () => {
	const ruby = require('../lib/providers/rubysec/advisories');
	const cacheDir = dir('rubysec');
	const rack = {gem: 'rack', id: 'CVE-2099-0001', aliases: [], file: 'gems/rack/CVE-2099-0001.yml', title: 'F', description: 'F', url: null, date: '2099-01-01', score: 7.5, patched: ['>= 2.0.0'], unaffected: [], related: []};
	createCacheRepository(cacheDir).put('rubysec', 'advisory-db', {format: 1, fetchedAt: OLD, count: 1, gems: {rack: [rack]}}, {fetchedAt: OLD});
	const gems = new Map([['ruby:rack', {ecosystem: 'ruby', name: 'rack', version: '1.0.0', coordKey: 'ruby:rack'}]]);
	const without = counting();
	await ruby.queryRubyAdvisories(gems, {cacheDir, fetcher: without}).catch(() => {});
	assert.equal(without.calls, 1, 'past its lifetime, asked again by default');
	reuse();
	const fetcher = counting();
	assert.equal((await ruby.queryRubyAdvisories(gems, {cacheDir, fetcher})).length, 1);
	assert.equal(fetcher.calls, 0);
});

test('Alpine tracker: saved entries past their lifetime are used under the cached strategy', async () => {
	const {assessAlpineTracker} = require('../lib/providers/alpine/tracker');
	const ALPINE = 'https://security.alpinelinux.org', cacheDir = dir('alpine');
	const apk = [{manager: 'apk', name: 'zlib', sourceName: 'zlib', sourceVersion: '1.3.1-r0'}], alpine = {id: 'alpine', versionId: '3.19.1'};
	await assessAlpineTracker(apk, alpine, {cacheDir, fetcher: async url => url.includes('/srcpkg/')
		? Response.json({id: url, cpeMatch: [{package: url, vuln: `${ALPINE}/vuln/CVE-2026-27171`}]})
		: Response.json({id: url, state: [{packageVersion: `${ALPINE}/srcpkg/zlib/1.3.1-r0`, repo: '3.19-main', fixed: false}]})});
	backdate(cacheDir, 'catalogue', key => key.startsWith('alpine-tracker-'), OLD);
	reuse();
	const fetcher = counting(), result = await assessAlpineTracker(apk, alpine, {cacheDir, fetcher});
	assert.equal(fetcher.calls, 0);
	assert.equal(result.observations.length, 1);
	assert.equal(result.coverage.execution, 'completed');
});

test('Android bulletins: a saved feed past its lifetime is used under the cached strategy, not reported unestablished', async () => {
	const {assessAndroidUpdates} = require('../lib/providers/android');
	const {NAMESPACE} = require('../lib/providers/android/data');
	const feed = () => JSON.parse(fs.readFileSync(path.join(__dirname, 'fixtures/android/sdk34-june2025.json'), 'utf8'));
	const spl = '2025-05-05', identity = {id: 'android', versionId: '14', android: {schema: 'android-identity/1', sdk: 34, codename: 'REL', securityPatch: spl, vendorSecurityPatch: null, origin: 'filesystem-properties',
		evidence: Object.entries({release: '14', sdk: '34', codename: 'REL', security_patch: spl}).map(([key, value]) => ({key: 'ro.build.version.' + key, value, partition: 'system', path: 'system/build.prop'})), conflicts: [], issues: []}};
	const cacheDir = dir('android');
	await assessAndroidUpdates(identity, {cacheDir, fetcher: async () => Response.json(feed())});
	backdate(cacheDir, NAMESPACE, key => key === 'sdk:34', OLD);
	reuse();
	const fetcher = counting(), result = await assessAndroidUpdates(identity, {cacheDir, fetcher});
	assert.equal(fetcher.calls, 0);
	assert.equal(result.status, 'missing-updates');
	const check = result.coverage.find(c => c.collector === 'android-security-updates');
	assert.equal(check.execution, 'completed', JSON.stringify(check));
});

const rocky = {id: 'rocky', versionId: '9.3', name: 'Rocky Linux 9.3'};
const rpm = {manager: 'rpm', name: 'bar', version: '1.0', release: '1.el9', sourceName: 'bar', sourceVersion: '1.0-1.el9'};

test('Red Hat OVAL and errata, Azure Linux OVAL: saved data past its lifetime is used under the cached strategy', async () => {
	const {assessRedHatUnfixed} = require('../lib/providers/redhat/unfixed');
	const {assessRedHatErrata} = require('../lib/providers/redhat/errata');
	const {assessAzureLinuxOval} = require('../lib/providers/azurelinux/assess');
	const {importSystemAdvisories} = require('../lib/system-inventory');
	const cacheDir = dir('rpm'), repository = createCacheRepository(cacheDir);
	repository.put('redhat-oval:9', 'unfixed', {format: 1, fetchedAt: OLD, published: '2026-01-01', count: 1, advisories: {'CVE-2025-1111': {title: 'bar flaw', severity: 'MODERATE'}}, components: {bar: [['CVE-2025-1111', 0]]}}, {fetchedAt: OLD});
	await importSystemAdvisories([{id: 'RHSA-2025:1', aliases: ['CVE-2025-2222'], affected: [{package: {ecosystem: 'Red Hat:enterprise_linux:9::baseos', name: 'bar'}, ranges: [{type: 'ECOSYSTEM', events: [{introduced: '0'}, {fixed: '0:1.0-2.el9'}]}]}]}], {distribution: {id: 'rhel', versionId: '9.3'}, cacheDir, complete: true});
	repository.db.prepare("UPDATE cache_snapshots SET fetched_at=?").run(OLD);
	repository.db.prepare("UPDATE cache_entries SET fetched_at=? WHERE namespace LIKE 'system-osv:%'").run(OLD);
	repository.put('azurelinux-oval:3.0', 'definitions', {format: 1, fetchedAt: OLD, published: '2026-01-01', count: 0, packages: {}}, {fetchedAt: OLD});
	const inventory = {distribution: rocky, packages: [rpm]}, azure = {distribution: {id: 'azurelinux', versionId: '3.0'}, packages: [{manager: 'rpm', name: 'baz', version: '1.0', release: '1.azl3'}]};
	const lanes = [
		['Red Hat OVAL', f => assessRedHatUnfixed(inventory, {repository, fetcher: f})],
		['Red Hat errata', f => assessRedHatErrata(inventory, {repository, cacheDir, fetcher: f, fetchResource: f})],
		['Azure Linux OVAL', f => assessAzureLinuxOval(azure, {repository, fetcher: f})],
	];
	const globalFetch = globalThis.fetch;
	for (const [name, run] of lanes) {
		let global = 0;
		globalThis.fetch = async () => { global++; throw Error('network'); };
		try {
			const without = counting();
			await run(without);
			assert.ok(without.calls + global > 0, `${name}: past its lifetime, asked again by default`);
			reuse(); global = 0;
			const fetcher = counting(), result = await run(fetcher);
			assert.equal(fetcher.calls + global, 0, `${name}: asked under the cached strategy`);
			assert.ok(!(result.warnings || []).some(w => w.type === 'source-unavailable'), `${name}: ${JSON.stringify(result.warnings)}`);
		} finally { globalThis.fetch = globalFetch; policy.setRefreshPolicy({}); }
	}
});

test('NGINX advisories and Debian current candidates: saved data past its lifetime is used under the cached strategy', async () => {
	const {assessNginxAdvisories} = require('../lib/providers/nginx/advisories');
	const historical = require('../lib/providers/debian/historical'), current = require('../lib/providers/debian/current');
	const repository = createCacheRepository(dir('nginx-debian'));
	repository.put('catalogue', 'nginx-advisories', {records: [], parserVersion: 2, sha256: 'f'.repeat(64), sourceURL: 'https://nginx.org/en/security_advisories.html', observedAt: OLD, stale: false});
	const packages = [{manager: 'dpkg', name: 'nginx', version: '1.24.0-1', sourceName: 'nginx', sourceVersion: '1.24.0-1'}];
	const debian = {id: 'debian', versionId: '10', codename: 'buster'}, dpkg = {manager: 'dpkg', name: 'libfoo', version: '1.0-1', sourceName: 'foo', sourceVersion: '1.0-1', architecture: 'amd64'};
	await historical.importHistoricalDebian({CVE: 'CVE-2020-1000\n\t[buster] - foo 1.0-2\n', DSA: '', DLA: ''}, {repository, distribution: debian, commit: 'a'.repeat(40), cutoff: '2022-06-30', packages: ['foo']});
	const ns = current.namespace({versionId: '10', codename: 'buster'});
	repository.put(ns, 'foo', [{id: 'CVE-2024-2000', description: '', statuses: [], fixes: [], globalNotes: [{kind: 'fixed', version: '1.0-3', note: '', source: 'CVE/list'}], contextNotes: []}], {fetchedAt: OLD});
	repository.putSnapshot(ns, {fetchedAt: OLD, complete: false, recordCount: 1, metadata: {distribution: debian, parserVersion: current.VERSION, commit: 'b'.repeat(40), commitTimestamp: new Date(OLD).toISOString(), queriedPackages: ['foo'], historicalCutoff: '2022-06-30'}});
	const inventory = {distribution: debian, packages: [dpkg]};
	const nginxWithout = counting(), debianWithout = counting();
	await assessNginxAdvisories(packages, {cacheRepository: repository, fetcher: nginxWithout, fetchResource: nginxWithout});
	await current.assessCurrentDebianCandidates(inventory, {repository, fetcher: debianWithout, fetchResource: debianWithout});
	assert.ok(nginxWithout.calls > 0 && debianWithout.calls > 0, 'past their lifetime, asked again by default');
	reuse();
	const nginx = counting(), deb = counting();
	const n = await assessNginxAdvisories(packages, {cacheRepository: repository, fetcher: nginx, fetchResource: nginx});
	const d = await current.assessCurrentDebianCandidates(inventory, {repository, fetcher: deb, fetchResource: deb});
	assert.equal(nginx.calls, 0); assert.equal(deb.calls, 0);
	assert.equal(n.coverage[0].execution, 'completed');
	assert.equal(d.observations.length, 1);
});

test('OSV per-package consultations past their lifetime are used under the cached strategy, and count as checked', async t => {
	const dep = require('../lib/inventory/dep-record').makeDepRecord({ecosystem: 'npm', name: 'example', version: '1.0.0'});
	const {queryBatch} = require('../lib/providers/osv/query');
	const saved = () => {
		const store = require('../lib/advisories/store').openAdvisoryStore({cacheDir: dir('osv')});
		t.after(() => store.close());
		store.commit({queries: [{source: 'osv', ecosystem: 'npm', name: 'example', version: '1.0.0', ids: [], fetchedAt: OLD, complete: true}]});
		return store;
	};
	let calls = 0;
	const fetcher = async () => { calls++; return Response.json({results: [{}]}); };
	await queryBatch([dep], {store: saved(), fetcher});
	assert.equal(calls, 1, 'past its lifetime, asked again by default');
	reuse(); calls = 0;
	const consulted = [];
	await queryBatch([dep], {store: saved(), fetcher, onConsulted: (d, source, version, at) => consulted.push([source, at])});
	assert.equal(calls, 0);
	assert.deepEqual(consulted, [['osv', OLD]], 'checked, with the date of the saved consultation');
});

test('the cached strategy asks again what is past the max-age, and uses it if the source does not answer', async () => {
	const ruby = require('../lib/providers/rubysec/advisories');
	const cacheDir = dir('rubysec-old'), at = Date.now() - 10 * DAY;
	const rack = {gem: 'rack', id: 'CVE-2099-0001', aliases: [], file: 'gems/rack/CVE-2099-0001.yml', title: 'F', description: 'F', url: null, date: '2099-01-01', score: 7.5, patched: ['>= 2.0.0'], unaffected: [], related: []};
	createCacheRepository(cacheDir).put('rubysec', 'advisory-db', {format: 1, fetchedAt: at, count: 1, gems: {rack: [rack]}}, {fetchedAt: at});
	const gems = new Map([['ruby:rack', {ecosystem: 'ruby', name: 'rack', version: '1.0.0', coordKey: 'ruby:rack'}]]);
	reuse();
	const fetcher = counting(), consulted = [];
	const found = await ruby.queryRubyAdvisories(gems, {cacheDir, fetcher, onConsulted: (d, source, version, fetchedAt) => consulted.push(fetchedAt)});
	assert.equal(fetcher.calls, 1, 'ten days old: past the 7-day max-age, asked again');
	assert.equal(found.length, 1, 'the failed refresh falls back to the saved database');
	assert.deepEqual(consulted, [at], 'dated: the verification says it is past the max-age');
});
