'use strict';
// Offline the scan takes the saved data as it is: used data, whatever its age, its freshness mark or an
// explicit --max-advisory-age (now an alias of --max-age), is no warning and leaves its lane complete (its
// date is in the data-source table; the verification judges whether its check counts). Saved data that is
// missing is a limit (kind 'limit', savedData state 'missing'), never a failure. Online, a source that
// should have answered and has no saved data stays a failure.
const root = require('./helpers/isolated-cache')('offline-saved-data');
const {test, afterEach} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {spawnSync} = require('node:child_process');
const policy = require('../lib/cache/policy');
const reliability = require('../lib/scan/reliability');
const {createCacheRepository} = require('../lib/cache/repository');
const {enrichArtifactFindings} = require('../lib/artifacts/enrichment');

const DAY = 864e5, ID = 'CVE-2024-12345';
afterEach(() => policy.setRefreshPolicy({}));
const day = at => new Date(at).toISOString().slice(0, 10);
let serial = 0;
const cacheDir = () => fs.mkdtempSync(path.join(root, `cache-${++serial}-`));
const run = async (dir, enrich, opts = {}) => { const m = [{source: 'osv', cve: {id: ID}}]; const r = await enrichArtifactFindings(m, {enrich, offline: true, cacheDir: dir, ...opts}); return {cve: m[0].cve, ...r}; };
const lane = (r, id) => r.coverage.find(c => c.collector === id);
function assertLimit(r, id, state, fetchedAt = null) {
	const c = lane(r, id), w = r.warnings.find(x => x.source === id);
	assert.equal(c.kind, 'limit', `${id}: ${JSON.stringify(c)}`);
	assert.equal(reliability.checkKind(c), 'limit');
	assert.equal(c.savedData.source, id);
	assert.equal(c.savedData.state, state);
	assert.equal(c.savedData.fetchedAt, fetchedAt);
	assert.ok(w, `${id}: no warning states the saved data`);
	assert.equal(reliability.warningKind(w), 'limit');
	assert.deepEqual(w.savedData, c.savedData);
}

test('system scan offline: saved KEV and EPSS data past its lifetime or marked stale is used, without warning', async () => {
	const dir = cacheDir(), repo = createCacheRepository(dir), at = Date.now() - 10 * DAY;
	repo.put('catalogue', 'kev', {_fetchedAt: at, body: {byId: {[ID]: {dateAdded: '2024-01-01', dueDate: '2024-02-01', ransomware: false}}}});
	repo.put('catalogue', 'epss', {meta: {fetchedAt: at}, entries: {[ID]: {score: 0.5, percentile: 0.9, stale: true}}});
	const r = await run(dir, ['kev', 'epss']);
	assert.equal(r.cve.kev, true);
	assert.equal(r.cve.epssScore, 0.5);
	for (const id of ['kev', 'epss']) assert.equal(lane(r, id).execution, 'completed', `${id}: ${lane(r, id).reason}`);
	assert.deepEqual(r.warnings, []);
});

test('system scan offline: a KEV observation the proxy served stale or undated is used, without warning', async () => {
	const dir = cacheDir(), repo = createCacheRepository(dir);
	repo.put('catalogue', 'kev-targeted', {entries: {[ID]: {item: {dateAdded: '2024-01-01', dueDate: '2024-02-01', ransomware: false}, fetchedAt: null, stale: true}}});
	const r = await run(dir, ['kev']);
	assert.equal(r.cve.kev, true);
	assert.equal(lane(r, 'kev').execution, 'completed');
	assert.deepEqual(r.warnings, []);
});

test('system scan offline: no saved KEV, EPSS or NVD data is a limit, not a failure', async () => {
	const r = await run(cacheDir(), ['kev', 'epss', 'nvd']);
	for (const id of ['kev', 'epss', 'nvd']) assertLimit(r, id, 'missing');
	assert.equal(lane(r, 'kev').savedData.count, 1);
});

test('system scan offline: saved data older than --max-advisory-age is still used, without warning, with its date', async () => {
	const dir = cacheDir(), repo = createCacheRepository(dir), at = Date.now() - 10 * DAY;
	repo.put('catalogue', 'kev', {_fetchedAt: at, body: {byId: {[ID]: {dateAdded: '2024-01-01', dueDate: '2024-02-01', ransomware: false}}}});
	repo.put('catalogue', 'epss', {meta: {fetchedAt: at}, entries: {[ID]: {score: 0.5, percentile: 0.9}}});
	require('../lib/providers/nvd/enrich').writeCache(ID, {id: ID, published: '2024-01-01', modified: '2024-02-01', description: 'old'}, at, dir);
	policy.setRefreshPolicy({maxAgeMs: DAY});
	const record = require('../lib/freshness/record');
	record.begin();
	const r = await run(dir, ['kev', 'epss', 'nvd']);
	assert.equal(r.cve.kev, true, 'the KEV catalogue saved 10 days ago is used');
	assert.equal(r.cve.epssScore, 0.5, 'and the EPSS scores');
	for (const id of ['kev', 'epss', 'nvd']) {
		assert.equal(lane(r, id).execution, 'completed', `${id}: ${lane(r, id).reason}`);
		assert.equal(lane(r, id).savedData, undefined);
	}
	assert.deepEqual(r.warnings, []);
	assert.equal(record.scopes().find(x => x.source === 'kev')?.at, at, 'the KEV check is recorded with the date of the saved catalogue');
});

test('system scan online: KEV with nothing saved and an unreachable source stays a failure', async () => {
	const r = await enrichArtifactFindings([{source: 'osv', cve: {id: ID}}], {enrich: ['kev'], cacheDir: cacheDir(), hostedProxy: false, fetcher: async () => new Response('', {status: 503})});
	const w = r.warnings.find(x => x.source === 'kev');
	assert.ok(w);
	assert.equal(w.savedData, undefined);
	assert.notEqual(reliability.warningKind(w), 'limit');
});

test('EUVD offline: a saved mapping marked stale or older than --max-advisory-age is used without warning; a missing one is a limit', async () => {
	const {enrichEuropeanFindings, europeanAdapters} = require('../lib/findings/enrichment');
	const euvd = europeanAdapters.filter(a => a.id === 'euvd');
	const enrich = async dir => { const m = [{cve: {id: ID}}]; const r = await enrichEuropeanFindings(m, {offline: true, cacheDir: dir, hostedProxy: false, europeanAdapters: euvd}); return r; };
	const dir = cacheDir(), repo = createCacheRepository(dir), at = Date.now() - 10 * DAY;
	repo.put('catalogue', 'euvd-targeted', {entries: {[ID]: {item: {id: 'EUVD-2024-1', exploitedSince: null}, fetchedAt: at, stale: true}}});
	const used = await enrich(dir);
	assert.equal(lane(used, 'euvd').execution, 'completed', lane(used, 'euvd').reason);
	assert.deepEqual(used.warnings, []);
	const missing = await enrich(cacheDir());
	assertLimit(missing, 'euvd', 'missing');
	policy.setRefreshPolicy({maxAgeMs: DAY});
	const bounded = await enrich(dir);
	assert.equal(lane(bounded, 'euvd').execution, 'completed');
	assert.equal(lane(bounded, 'euvd').result, 'enriched');
	assert.equal(lane(bounded, 'euvd').savedData, undefined);
	assert.deepEqual(bounded.warnings, []);
});

test('EPSS and KEV providers offline: unsaved data is reported to onSavedData, used data is not, whatever its age', async () => {
	const {enrichEpss} = require('../lib/providers/epss/enrich'), {enrichKev} = require('../lib/providers/kev/enrich');
	const dir = cacheDir(), repo = createCacheRepository(dir), at = Date.now() - 10 * DAY;
	const notes = async () => { const seen = []; const opts = {offline: true, cacheDir: dir, onSavedData: n => seen.push(n)}; await enrichEpss([{cve: {id: ID}}], opts); await enrichKev([{cve: {id: ID}}], opts); return seen; };
	assert.deepEqual((await notes()).map(n => [n.kind, n.savedData.source, n.savedData.state, n.savedData.count]), [['limit', 'epss', 'missing', 1], ['limit', 'kev', 'missing', 1]]);
	repo.put('catalogue', 'kev', {_fetchedAt: at, body: {byId: {}}});
	repo.put('catalogue', 'epss', {meta: {fetchedAt: at}, entries: {[ID]: {score: 0.5, percentile: 0.9}}});
	assert.deepEqual(await notes(), [], 'saved data, whatever its age, is used as it is');
	policy.setRefreshPolicy({maxAgeMs: DAY});
	assert.deepEqual(await notes(), [], 'older than --max-advisory-age too: nothing is refused for its age');
});

test('scan --offline: saved EPSS and KEV data past its lifetime is used without any warning or notice about its age', () => {
	const dir = fs.mkdtempSync(path.join(root, 'cli-')), src = path.join(dir, 'src'), out = path.join(dir, 'out');
	fs.mkdirSync(src);
	fs.writeFileSync(path.join(src, 'composer.json'), JSON.stringify({require: {'example/widget': '1.0.0'}}));
	fs.writeFileSync(path.join(src, 'composer.lock'), JSON.stringify({packages: [{name: 'example/widget', version: '1.0.0'}]}));
	const hook = path.join(dir, 'hook.cjs');
	fs.writeFileSync(hook, `require('node:os').homedir=()=>__dirname;
const id=${JSON.stringify(ID)};
globalThis.fetch=async url=>{const u=new URL(url);
 if(process.env.VV_NO_NETWORK)throw Error('network forbidden '+url);
 if(u.hostname==='api.osv.dev' && u.pathname.endsWith('querybatch'))return Response.json({results:[{}]});
 if(u.hostname==='packagist.org' && u.pathname.includes('security-advisories'))return Response.json({advisories:{'example/widget':[{advisoryId:'PKSA-example-test',packageName:'example/widget',title:'Example advisory',cve:id,affectedVersions:'<2.0.0',severity:'high'}]}});
 if(u.hostname.endsWith('packagist.org'))return Response.json({package:{name:'example/widget',versions:{'1.0.0':{name:'example/widget',version:'1.0.0'}}},packages:{'example/widget':[{name:'example/widget',version:'1.0.0'}]}});
 if(u.hostname==='api.first.org')return Response.json({total:1,data:[{cve:id,epss:'0.5',percentile:'0.9'}]});
 if(u.hostname==='www.cisa.gov')return Response.json({count:1,vulnerabilities:[{cveID:id,dateAdded:'2024-01-01',dueDate:'2024-02-01',knownRansomwareCampaignUse:'Unknown'}]});
 throw Error('Unexpected external request '+url);
};`);
	const home = require('../lib/cache/directory').appDirs({env: {}, home: dir}).cache;
	const journal = require('../lib/advisories/store').openAdvisoryStore({cacheDir: home});
	journal.commit({queries: [{source: 'cveproject', ecosystem: 'Packagist', name: 'example/widget', version: '*', ids: [], fetchedAt: Date.now(), complete: true}]});
	journal.close();
	const args = ['--require', hook, path.join(__dirname, '../vigievuln.js'), 'scan', src, '--ecosystem', 'composer',
		'-d', 'eol,nvd,euvd,certfr,retire,transitive,all-libs,gcve,nvd-mirror', '--no-binaries', '--no-certs', '--cve-offline', '--retries', '0', '--report-json', '-o', out];
	const env = {PATH: process.env.PATH, HOME: dir, TMPDIR: process.env.TMPDIR || '', FORCE_COLOR: '0'};
	const online = spawnSync(process.execPath, args, {cwd: dir, encoding: 'utf8', timeout: 60000, env});
	assert.equal(online.status, 0, online.stdout + online.stderr);
	const repo = createCacheRepository(home), at = Date.now() - 10 * DAY;
	const kev = repo.get('catalogue', 'kev').value, epss = repo.get('catalogue', 'epss').value;
	repo.put('catalogue', 'kev', {...kev, _fetchedAt: at});
	repo.put('catalogue', 'epss', {...epss, meta: {...epss.meta, fetchedAt: at}});
	require('../lib/cache/db').closeCacheDbs();
	const offline = spawnSync(process.execPath, [...args, '--offline'], {cwd: dir, encoding: 'utf8', timeout: 60000, env: {...env, VV_NO_NETWORK: '1'}});
	assert.equal(offline.status, 0, offline.stdout + offline.stderr);
	const report = JSON.parse(fs.readFileSync(path.join(out, 'findings.json'), 'utf8'));
	const cve = report.cve.find(f => f.id === ID);
	assert.equal(cve.epss, 0.5);
	assert.equal(cve.kev, true);
	const about = [...report.warnings, ...report.provenance.notices || []].filter(w => /^(epss|kev)\b/i.test(w.message || '') || ['epss', 'kev'].includes(w.source));
	assert.deepEqual(about, []);
	assert.equal(report.summary.scanReliable, true);
	const sources = Object.fromEntries(report.provenance.dataSources.map(s => [s.id, s]));
	for (const id of ['epss', 'kev']) assert.equal(day(Date.parse(sources[id].asOf)), day(at), 'the date of the saved data is in the data-source table');
});
