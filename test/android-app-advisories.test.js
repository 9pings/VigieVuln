'use strict';
// The CVE records of installed Android applications: real records (test/fixtures/android-apps, the affected, description
// and metrics of each container) read for the package names of data/android-app-products.json.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
const { applications, loadTable, installedVersion, assessApplicationRecords } = require('../lib/advisories/android-app-records');
const { productIdentityKeys, catalogueIdentityKeys } = require('../lib/advisories/product-records');
const { addProductRecords, buildCveIndex } = require('../lib/providers/cveproject/download');
const { importProductRecordsFromRelay } = require('../lib/providers/cveproject/product-records-proxy');
const { assessPublisherRecords } = require('../lib/artifacts/android-application-advisories');
const { buildRemediationPlan } = require('../lib/findings/remediation-plan');
const FIXTURES = path.join(__dirname, 'fixtures', 'android-apps');
const all = fs.readdirSync(FIXTURES).map(name => JSON.parse(fs.readFileSync(path.join(FIXTURES, name), 'utf8')));
const index = { byProductRecord: {} };
for (const raw of all) addProductRecords(index, raw, new Set(catalogueIdentityKeys()));

// The result of one record for an installed version: true, false, null, or undefined when it does not concern the application.
function read(packageName, versionName, id, options) {
  const app = applications.get(packageName);
  return assessApplicationRecords(index, app, installedVersion(app, versionName), options).find(r => r.id === id);
}
const verdict = (...args) => read(...args)?.verdict;
function temp(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-android-apps-'));
  t.after(() => { require('../lib/cache/db').closeCacheDbs(); fs.rmSync(dir, { recursive: true, force: true }); });
  return dir;
}

test('the table holds exact package names and vendor/product pairs, and refuses anything else', () => {
  assert.ok(applications.size > 60);
  const keys = new Set(catalogueIdentityKeys());
  for (const app of applications.values()) assert.ok(productIdentityKeys(app).length && productIdentityKeys(app).every(k => keys.has(k)), app.id);
  const good = { name: 'X', cveProduct: [{ vendor: 'V', product: 'P' }], evidence: 'https://example.org/' };
  assert.equal(loadTable({ 'org.example.app': good }).size, 1);
  for (const [name, entry] of [['Example App', good], ['org.example.app', { ...good, cveProduct: [] }], ['org.example.app', { ...good, evidence: 'none' }],
    ['org.example.app', { ...good, reading: 'guess' }], ['org.example.app', { ...good, extra: 1 }], ['org.example.app', { ...good, regional: ['x'] }]])
    assert.throws(() => loadTable({ [name]: entry }), /Invalid Android application entry/);
});

test('installed versions: build notes are dropped, pre-releases and missing names give no version', () => {
  const v = (pkg, name) => installedVersion(applications.get(pkg), name);
  assert.equal(v('com.whatsapp', '26.49.34 (260800-1047245551)'), '26.49.34');
  assert.equal(v('com.whatsapp', '55.1.15-34 [0] [PR] 1047245551'), '55.1.15');
  assert.equal(v('com.google.android.googlequicksearchbox', '16.9.50.ve.x86_64'), '16.9.50');
  assert.equal(v('io.homeassistant.companion.android', '2026.4.1-full'), '2026.4.1');
  assert.equal(v('com.microsoft.teams', '1416/1.0.0.2026224502'), '2026.224502');
  for (const bad of ['162.0b3', '162.0-beta1', '162.0 nightly', 'Nightly', '', null, undefined, '694313738x']) assert.equal(v('org.mozilla.firefox', bad), null, String(bad));
  assert.equal(v('com.microsoft.emmx', '145.0'), null);
});

test('Chrome: the system is read from the text, and no extension exists on Android', () => {
  const old = '133.0.6943.137';
  assert.equal(verdict('com.android.chrome', old, 'CVE-2026-106195'), undefined, 'on Mac');
  assert.equal(verdict('com.android.chrome', old, 'CVE-2026-13788'), true, 'on Android');
  assert.equal(verdict('com.android.chrome', old, 'CVE-2026-102299'), true, 'no system: all of them');
  assert.equal(read('com.android.chrome', old, 'CVE-2026-102299').fixVersion, '154.0.8037.92');
  assert.equal(verdict('com.android.chrome', old, 'CVE-2026-13774'), null, 'needs a malicious extension');
  for (const id of ['CVE-2026-13788', 'CVE-2026-102299', 'CVE-2026-13774', 'CVE-2023-4762', 'CVE-2016-9652'])
    assert.equal(verdict('com.android.chrome', '159.0.8154.112', id), false, id);
  assert.equal(verdict('com.android.chrome', '54.0.2840.85', 'CVE-2016-9652'), true, 'the fixed version is in the text alone');
});

test('Chrome: a lower last number in the desktop build decides nothing before milestone 153', () => {
  assert.equal(verdict('com.android.chrome', '133.0.6943.137', 'CVE-2025-9479'), null);
  assert.equal(verdict('com.android.chrome', '133.0.6943.141', 'CVE-2025-9479'), false);
  assert.equal(verdict('com.android.chrome', '132.0.6834.163', 'CVE-2025-9479'), true);
  assert.equal(verdict('com.android.chrome', '153.0.8010.20', 'CVE-2026-87429'), true, 'same numbers on both systems since 153');
});

test('WebView: the engine is shared with Chrome, the browser around it is not', () => {
  for (const pkg of ['com.google.android.webview', 'com.android.webview']) {
    assert.equal(verdict(pkg, '133.0.6943.137', 'CVE-2026-102299'), true, 'V8');
    assert.equal(verdict(pkg, '133.0.6943.137', 'CVE-2026-106212'), null, 'Autofill');
    assert.equal(verdict(pkg, '159.0.8154.112', 'CVE-2026-106212'), false);
  }
});

test('Firefox: release bounds, extended support branches, and flaws of other systems', () => {
  const r = read('org.mozilla.firefox', '140.0.4', 'CVE-2026-100756');
  assert.deepEqual([r.verdict, r.fixVersion], [true, '157']);
  assert.equal(verdict('org.mozilla.firefox', '153.0.1', 'CVE-2026-100756'), true, 'a release, not the 153 support branch');
  assert.equal(verdict('org.mozilla.firefox', '157.0', 'CVE-2026-100756'), false);
  assert.equal(verdict('org.mozilla.firefox', '60.0', 'CVE-2019-11751'), undefined, 'only Firefox on Windows');
  assert.equal(verdict('org.mozilla.firefox', '72.0', 'CVE-2020-6796'), true);
  assert.equal(verdict('org.mozilla.firefox', '162.0.2', 'CVE-2020-6796'), false, 'the ESR68.5 bound is no obstacle');
  assert.equal(verdict('org.mozilla.firefox', '68.11.0', 'CVE-2020-6796'), null, 'Fennec 68 followed the support branch');
  assert.equal(verdict('org.mozilla.firefox', '162.0.2', 'CVE-2013-5594'), null, '"before 2013" is no release');
});

test('a text that contradicts the structure forbids an "affected" verdict', () => {
  assert.equal(verdict('org.mozilla.firefox', '115.2.1', 'CVE-2025-12380'), null, '"Starting with Firefox 142"');
  assert.equal(verdict('org.mozilla.firefox', '143.0', 'CVE-2025-12380'), true);
  assert.equal(verdict('org.mozilla.firefox', '115.2.1', 'CVE-2024-0752'), null, 'a crash on macOS');
  assert.equal(verdict('org.mozilla.firefox', '140.0.4', 'CVE-2025-11713'), undefined, '"did not affect ... other operating systems"');
  assert.equal(verdict('org.mozilla.focus', '97.2.0', 'CVE-2023-29541'), null, 'Focus is listed, the text says Firefox for Linux only');
  // Samsung Pass: 1.0.00.33 in the text, 4.0.00.33 in the structure.
  assert.deepEqual(['0.9.0.1', '3.0.0.1', '4.0.00.33'].map(v => verdict('com.samsung.android.samsungpass', v, 'CVE-2022-30730')), [true, null, false]);
});

test('WhatsApp: the first version of the old records is the fix; the iOS and desktop ranges are not read', () => {
  const r = read('com.whatsapp', '2.18.200', 'CVE-2018-6339');
  assert.deepEqual([r.verdict, r.fixVersion], [true, '2.18.295']);
  assert.equal(verdict('com.whatsapp', '2.18.100', 'CVE-2018-6339'), false, 'before the flaw came in');
  assert.equal(verdict('com.whatsapp', '2.26.49.34 (260800-)', 'CVE-2018-6339'), false);
  assert.equal(verdict('com.whatsapp.w4b', '2.18.160', 'CVE-2018-6339'), false);
  assert.equal(verdict('com.whatsapp', '2.26.49.34', 'CVE-2023-38537'), false);
});

test('Samsung: fixed versions stated as unaffected, one line per Android release', () => {
  assert.deepEqual([verdict('com.sec.android.easyMover', '3.7.74.10', 'CVE-2026-144629'), verdict('com.sec.android.easyMover', '3.7.75.0', 'CVE-2026-144629')], [true, false]);
  const voice = (version, androidRelease) => read('com.sec.android.app.voicenote', version, 'CVE-2025-21063', { androidRelease });
  assert.deepEqual([voice('21.5.73.10', '15').verdict, voice('21.5.73.10', '15').fixVersion], [true, '21.5.73.12']);
  assert.equal(voice('21.5.74.12', '15').verdict, false);
  assert.equal(voice('21.5.74.12', '16').verdict, true);
  assert.equal(voice('21.5.60.01', '14').verdict, null, 'no fixed version stated for Android 14');
  assert.equal(voice('21.5.74.12', null).verdict, null, 'the Android release is not known');
  assert.equal(verdict('com.sec.android.app.voicenote', '21.4.51.02', 'CVE-2024-20839', { androidRelease: '14' }), false);
  assert.equal(verdict('com.sec.android.app.voicenote', '21.4.51.02', 'CVE-2024-20839', { androidRelease: '13' }), true);
  assert.equal(verdict('com.sec.android.app.myfiles', '13.1.03.501', 'CVE-2025-20926', { androidRelease: '12' }), null, 'the release is in the text alone');
  assert.equal(verdict('com.samsung.android.bixby.agent', '3.7.44.0', 'CVE-2026-21055', { androidRelease: '15' }), null, '4.x is the line of another Android release');
  assert.equal(verdict('com.samsung.android.voc', '5.8.31.4', 'CVE-2023-30703'), null, 'the edition for China');
});

test('shared products need the record to name Android; the other publishers by their own ranges', () => {
  assert.deepEqual([verdict('us.zoom.videomeetings', '7.0.3.1', 'CVE-2026-53408'), verdict('us.zoom.videomeetings', '7.0.4.1', 'CVE-2026-53408')], [true, false]);
  assert.equal(verdict('us.zoom.videomeetings', '7.2.5.1', 'CVE-2023-39199'), null, '"see references"');
  assert.deepEqual([verdict('com.zhiliaoapp.musically', '34.5.4', 'CVE-2024-45240'), verdict('com.zhiliaoapp.musically', '43.1.4', 'CVE-2024-45240')], [true, false]);
  assert.deepEqual([verdict('org.telegram.messenger', '10.14.4', 'CVE-2024-7014'), verdict('org.telegram.messenger', '10.14.5', 'CVE-2024-7014')], [true, false]);
  assert.equal(read('org.telegram.messenger', '10.14.4', 'CVE-2024-7014').fixVersion, null);
  assert.deepEqual([verdict('io.element.android.x', '25.03.1', 'CVE-2026-55080'), verdict('io.element.android.x', '26.12.3', 'CVE-2026-55080')], [true, false]);
  assert.equal(read('com.microsoft.teams', '1416/1.0.0.2026173602', 'CVE-2026-69901').fixVersion, '1416/1.0.0.2026202302');
  assert.equal(verdict('com.microsoft.teams', '1416/1.0.0.2026224502', 'CVE-2026-69901'), false);
  assert.equal(verdict('com.microsoft.emmx', '145.0.3800.99', 'CVE-2026-26133'), null, 'the bound lacks a number');
  assert.equal(verdict('com.microsoft.emmx', '144.0.3719.1', 'CVE-2026-26133'), true);
  // An entry of the same product for another system never answers for the Android application.
  const ios = { byProductRecord: {} }, zoom = JSON.parse(JSON.stringify(all.find(r => r.cveMetadata.cveId === 'CVE-2026-53408')));
  for (const a of zoom.containers.cna.affected) a.platforms = ['iOS'];
  addProductRecords(ios, zoom, new Set(catalogueIdentityKeys()));
  assert.deepEqual(assessApplicationRecords(ios, applications.get('us.zoom.videomeetings'), '7.0.3'), []);
  for (const a of zoom.containers.cna.affected) delete a.platforms;
  ios.byProductRecord = {}; addProductRecords(ios, zoom, new Set(catalogueIdentityKeys()));
  assert.equal(assessApplicationRecords(ios, applications.get('us.zoom.videomeetings'), '7.0.3')[0].verdict, null, 'no system stated');
});

const apk = (name, versionName, version = '7') => ({ ecosystem: 'system', namespace: 'android', groupId: 'android', name, artifactId: name, version, versions: [version], manager: 'android-apk', artifactTargetId: 'phone',
  coordKey: `artifact:phone:${JSON.stringify(['android-apk', name, version])}`, installEvidence: { source: 'adb-package-manager', packageName: name, versionCode: version, ...(versionName ? { versionName } : {}) } });
const device = deps => ({ id: 'phone', kind: 'rootfs', distribution: { id: 'android', versionId: '16' }, metadata: {}, deps, packages: [], coverage: [] });
async function localCache(t) {
  const cacheDir = path.join(temp(t), 'cache');
  await buildCveIndex(FIXTURES, { cacheDir, fullArchive: true, releaseTag: 'fixture' });
  return cacheDir;
}

test('a device: findings on the applications known, one sentence for the others, one action per application', async t => {
  const cacheDir = await localCache(t);
  const target = device([apk('com.android.chrome', '133.0.6943.137', '694313738'), apk('org.videolan.vlc', '3.5.4'), apk('com.brave.browser', '1.101.68'), apk('com.whatsapp', null), apk('org.example.unknown', '1.0')]);
  target.androidApplications = { outside: [{ package: 'org.videolan.vlc', origin: 'adb' }], known: { exact: [] } };
  const { matches, coverage, warnings } = await assessPublisherRecords(target, { cacheDir, offline: true });
  assert.deepEqual([...new Set(matches.map(m => m.dep.name))].sort(), ['com.android.chrome', 'org.videolan.vlc']);
  assert.ok(matches.every(m => m.cve.cveRecordEvidence.localList === 'complete' && m.dep.installEvidence.versionCode));
  assert.equal(target.deps[0].version, '133.0.6943.137', 'the release the user sees');
  assert.equal(target.deps[4].version, '7', 'an application that is not assessed keeps its record');
  const checks = coverage.filter(c => c.collector === 'cve-record-android-application');
  assert.deepEqual(checks.map(c => [c.product, c.execution, c.result]), [['com.android.chrome', 'completed', 'affected'], ['org.videolan.vlc', 'completed', 'affected'], ['com.brave.browser', 'completed', 'no-match']]);
  const said = code => warnings.filter(w => w.reason === code).map(w => w.message);
  assert.deepEqual(said('android-application-scope'), ['Android applications: 3 of 5 checked against the CVE records of their publishers (Brave, Google Chrome, VLC for Android); the other 2 and the libraries embedded in applications are not assessed.']);
  assert.match(said('android-application-version')[0], /^WhatsApp: the inventory holds no version name/);
  assert.match(said('android-application-engine')[0], /^Brave: .*Chromium engine/);
  assert.match(said('android-application-undetermined')[0], /^Google Chrome 133\.0\.6943\.137: \d+ other CVE record/);
  assert.deepEqual(said('android-application-identity'), ["VLC for Android: recognised by package name, no official store being established; the CVE records apply if the program is the publisher's."]);
  // A file listed as malicious is not the publisher's program.
  const fake = device([apk('org.videolan.vlc', '3.5.4')]);
  fake.androidApplications = { outside: [], known: { exact: [{ package: 'org.videolan.vlc', kind: 'malware', files: [{ sha256: 'e'.repeat(64) }] }] } };
  fake.deps[0].installEvidence.files = [{ name: 'base.apk', sha256: 'e'.repeat(64) }];
  assert.equal((await assessPublisherRecords(fake, { cacheDir, offline: true })).matches.length, 0);
  const { localizeMessage } = require('../lib/reports/tool-messages');
  for (const w of warnings) { assert.equal(w.kind, 'limit'); assert.notEqual(localizeMessage(w.message, 'fr'), w.message, w.message); }

  const plan = buildRemediationPlan({ cveMatches: matches, projectInfo: { artifacts: [{ ...target, metadata: { source: 'phone' } }] } });
  const changes = plan.owners.flatMap(o => o.changes), exceptions = plan.owners.flatMap(o => o.exceptions);
  assert.deepEqual(changes.map(c => [c.kind, c.component, c.installed, c.target, c.targetStatus]).sort(), [
    ['android-app-update', 'Google Chrome (com.android.chrome)', '133.0.6943.137', '155.0.8059.39', 'verified'], // the highest fixed release
    ['android-app-update', 'VLC for Android (org.videolan.vlc)', '3.5.4', '3.7.0', 'verified']]);
  assert.deepEqual(exceptions, []);
});

test('without the CVE list the check is not run, never clean', async t => {
  const target = device([apk('org.videolan.vlc', '3.5.4')]);
  const { matches, coverage, warnings } = await assessPublisherRecords(target, { cacheDir: path.join(temp(t), 'empty'), offline: true });
  assert.equal(matches.length, 0);
  assert.deepEqual([coverage[0].execution, coverage[0].result, coverage[0].savedData.state], ['not-run', 'indeterminate', 'missing']);
  assert.deepEqual(warnings.map(w => w.message), ['Android applications (1 inventoried): none was checked against CVE records; their vulnerabilities and the libraries embedded in applications are not assessed.']);
  const excluded = await assessPublisherRecords(device([apk('org.videolan.vlc', '3.5.4')]), { cacheDir: path.join(temp(t), 'empty'), disableCveProject: true });
  assert.equal(excluded.coverage[0].execution, 'not-applicable');
});

// The service deployed in 2026 answers every identity but refuses more than 16 MB at once, which Chrome's records exceed.
test('a relay that refuses one product too large still answers for the others, and the refusal is stated', async t => {
  const cacheDir = path.join(temp(t), 'relay'), asked = [];
  const chrome = 'cve-record:pair:["google","chrome"]';
  const getResource = async (provider, type, { identities }) => {
    asked.push(identities);
    if (identities.includes(chrome)) return new Response(JSON.stringify({ error: 'CVE product record response limit exceeded', code: 'result_limit' }), { status: 503, headers: { 'content-type': 'application/json' } });
    const wanted = new Set(identities), { entryIdentityKeys } = require('../lib/advisories/product-records');
    return new Response(JSON.stringify({ complete: true, records: all.filter(r => r.containers.cna.affected.some(a => entryIdentityKeys(a).some(k => wanted.has(k)))) }),
      { headers: { 'x-fad-proxy-fetched-at': new Date().toISOString() } });
  };
  const wanted = ['com.android.chrome', 'org.videolan.vlc', 'org.mozilla.firefox'].map(id => applications.get(id));
  await assert.rejects(importProductRecordsFromRelay(wanted, { cacheDir, getResource }), /does not answer for \["google","chrome"\]: more records/);
  const target = device([apk('com.android.chrome', '133.0.6943.137'), apk('org.videolan.vlc', '3.5.4')]);
  const { matches, coverage } = await assessPublisherRecords(target, { cacheDir, offline: true });
  assert.deepEqual(matches.map(m => [m.dep.name, m.cve.id]), [['org.videolan.vlc', 'CVE-2026-26227']]);
  assert.deepEqual(coverage.slice(0, 2).map(c => c.execution), ['not-run', 'completed']);
  // Through the network layer: asked once per key, never retried, and no outage of a source.
  const providers = require('../lib/providers'), outages = []; let calls = 0;
  const health = { markOutage: (...a) => outages.push(a), markStale() {}, recover() {} };
  providers.configureResourceRoute({ proxyUrl: 'https://relay.invalid', hosted: true, token: 'x', health, fetcher: async (url, init) => { calls++; return getResource('github', 'cve-product-records', JSON.parse(init.body).params); } });
  try { await assert.rejects(importProductRecordsFromRelay(wanted, { cacheDir: path.join(cacheDir, 'layer') }), /more records than it returns at once/); }
  finally { providers.configureResourceRoute({ proxyUrl: null, hosted: false, token: null, health: null, fetcher: null }); }
  assert.deepEqual([calls, outages], [1 + new Set(wanted.flatMap(productIdentityKeys)).size, []]);
  await assert.rejects(importProductRecordsFromRelay(wanted, { cacheDir: path.join(cacheDir, 'x'), getResource: async () => new Response('{}', { status: 503 }) }), /HTTP 503/, 'another refusal is not split');
});

test('comparing two scans of a device: an updated application is resolved, one that was not checked is not', () => {
  const { diffFindings } = require('../lib/findings/diff');
  const doc = (id, version, { execution = 'completed', serial = 'R5', present = true, findings = [], undecidableIds } = {}) => ({
    cve: findings.map(cve => ({ id: cve, source: 'CVEProject+nvd', dep: { ecosystem: 'system', coord: 'com.android.chrome', version, artifactTargetId: id } })),
    artifacts: [{ id, kind: 'rootfs', distribution: { id: 'android', versionId: '16' }, metadata: { acquisition: { kind: 'adb-server', serial } },
      components: [{ name: 'Android' }, ...(present ? [{ name: 'com.android.chrome' }] : [])],
      coverage: present && execution ? [{ capability: 'advisories', collector: 'cve-record-android-application', product: 'com.android.chrome', version, execution, ...(undecidableIds ? { affectsAssessment: true, undecidableIds } : {}) }] : [] }],
    warnings: [{ type: 'dependency-coverage', kind: 'limit', capability: 'inventory', reason: 'android-partitions', artifactTargetId: id, message: 'Inventory read from the device properties.' }] });
  const before = doc('device-a', '133.0.6943.137', { findings: ['CVE-2026-1', 'CVE-2026-2'] });
  const counts = after => { const { cve } = diffFindings(before, after); return [cve.added.length, cve.removed.length, cve.unassessed.length]; };
  assert.deepEqual(counts(doc('device-b', '159.0.8154.112')), [0, 2, 0], 'updated');
  assert.deepEqual(counts(doc('device-b', null, { present: false })), [0, 2, 0], 'uninstalled');
  assert.deepEqual(counts(doc('device-b', '159.0.8154.112', { execution: 'not-run' })), [0, 0, 2], 'the CVE list was missing');
  assert.deepEqual(counts(doc('device-b', null, { execution: null })), [0, 0, 2], 'no version name any more');
  assert.deepEqual(counts(doc('device-b', '159.0.8154.112', { undecidableIds: ['CVE-2026-2'] })), [0, 1, 1], 'a record not decided for the new version');
  assert.deepEqual(counts(doc('device-b', '159.0.8154.112', { serial: 'R6' })), [0, 0, 2], 'another device');
});

// ---- After the independent review of 2027-01-02 ----
test('texts that exclude Android, platforms with a release, and the release that closes every record', () => {
  const { applications, assessApplicationRecords, installedVersion, releaseToInstall } = require('../lib/advisories/android-app-records');
  const { productIdentityKeys } = require('../lib/advisories/product-records');
  const index = (app, entries) => ({ byProductRecord: { [productIdentityKeys(app)[0]]: entries.map((e, i) => ({ recordLane: 1, id: 'CVE-2099-100' + i, container: { kind: 'cna' }, entry: 0, ...app.cveProduct[0], defaultStatus: 'unaffected', ...e })) } });
  const range = (lessThan, version = '0') => ({ version, lessThan, status: 'affected' });
  const verdict = (name, version, entry) => { const app = applications.get(name); return assessApplicationRecords(index(app, [entry]), app, installedVersion(app, version)).map(r => r.verdict); };
  assert.deepEqual(verdict('com.android.chrome', '154.0.1000.20', { description: 'Bug in V8 in Google Chrome prior to 155.0.1000.30. This issue affects only Windows.', versions: [range('155.0.1000.30')] }), [null]);
  assert.deepEqual(verdict('org.mozilla.firefox', '107.0', { description: 'Firefox for Android is not affected. This issue only affects Firefox on Windows.', versions: [range('120')] }), []);
  assert.deepEqual(verdict('us.zoom.videomeetings', '7.0.1', { description: 'x', platforms: ['Android 15'], versions: [range('7.0.2')] }), [null]);  // no release known for the device
  assert.deepEqual(verdict('com.whatsapp', '2.3.0', { description: 'x', versions: [{ version: '2.1.0', status: 'affected' }, range('2.5.0', '2.2.0')] }), [true]);
  const app = applications.get('org.telegram.messenger'), all = index(app, [{ versions: [range('2.0', '1.0'), range('4.0', '3.0')] }, { versions: [range('3.1', '1.0')] }]);
  assert.equal(releaseToInstall(all, app, assessApplicationRecords(all, app, '1.5')), '4.0', '3.1 would bring the first flaw back');
});
test('a statement the text contradicts decides nothing, a long version list is read at once, another copy of a listed file is assessed', async () => {
  const { applications, assessApplicationRecords } = require('../lib/advisories/android-app-records'), { productIdentityKeys } = require('../lib/advisories/product-records');
  const read = (name, version, entry) => { const app = applications.get(name); return assessApplicationRecords({ byProductRecord: { [productIdentityKeys(app)[0]]: [{ recordLane: 1, id: 'CVE-2099-1', container: { kind: 'cna' }, entry: 0, ...app.cveProduct[0], ...entry }] } }, app, version).map(r => r.verdict); };
  assert.deepEqual(read('com.android.chrome', '154.0.1000.20', { defaultStatus: 'affected', description: 'Bug in V8 in Google Chrome prior to 155.0.1000.30.', versions: [{ version: '154.0.1000.20', status: 'unaffected' }] }).includes(true), false);
  const start = performance.now();
  read('com.samsung.android.samsungpass', '1.2', { versions: [{ version: '1.0, '.repeat(40) + 'unknown', status: 'unaffected' }] });
  assert.ok(performance.now() - start < 1000);
  const { assessPublisherRecords } = require('../lib/artifacts/android-application-advisories'), copy = sha => ({ name: 'org.videolan.vlc', manager: 'android-apk', installEvidence: { versionName: null, files: [{ name: 'base.apk', sha256: sha }] } });
  const target = { deps: [copy('a'), copy('b')], androidApplications: { known: { exact: [{ package: 'org.videolan.vlc', kind: 'malware', files: [{ sha256: 'b' }] }] } } };
  assert.equal((await assessPublisherRecords(target, { offline: true })).warnings.filter(w => w.reason === 'android-application-version').length, 1);
});

test('second review: releases named by a platform, clauses, lists, ranges, and every record before "verified"', async t => {
  const { applications, assessApplicationRecords, releaseToInstall } = require('../lib/advisories/android-app-records'), { productIdentityKeys } = require('../lib/advisories/product-records');
  const range = (version, lessThan) => ({ version, lessThan, status: 'affected' });
  const index = (name, entries) => ({ byProductRecord: { [productIdentityKeys(applications.get(name))[0]]: entries.map((e, i) => ({ id: 'CVE-2099-' + i, entry: 0, recordLane: 1, container: { kind: 'cna' }, ...applications.get(name).cveProduct[0], defaultStatus: 'unaffected', ...e })) } });
  const read = (name, version, androidRelease, ...entries) => assessApplicationRecords(index(name, entries), applications.get(name), version, { androidRelease }).map(r => r.verdict);
  for (const [platform, release, verdict] of [['Android 15', '15', true], ['Android 15', '14', null], ['Android 12 and above', '14', true], ['Android 12 and above', '11', null], ['Android', '14', true], ['Android 15 QPR1', '15', null], ['Android 8.1', '8.0.0', null], ['Android 8.1', '8.1.0', true], ['Android 8', '8.1.0', true], ['Android 8.1 and above', '8.0.0', null], ['Android 8.1 and above', '14', true]])
    assert.deepEqual(read('us.zoom.videomeetings', '7.0.1', release, { platforms: [platform], versions: [range('0', '7.0.2')] }), [verdict], platform + ' on ' + release);
  const firefox = description => read('org.mozilla.firefox', '107.0', '14', { description, versions: [range('0', '120')] });
  assert.deepEqual(firefox('Firefox for Android is affected, but Windows and Linux are not affected.'), [true]);
  assert.deepEqual(firefox('Firefox for Android is not affected.'), []);
  assert.deepEqual(firefox('This does not affect Firefox for iOS and Android.'), []);
  assert.deepEqual(read('com.samsung.android.samsungpass', '1.0', '14', { versions: [{ version: '2.0,3.0', status: 'unaffected' }] }), [true]);
  assert.deepEqual(read('com.whatsapp', '2.4.0', '14', { versions: [{ version: '2.3.0', status: 'affected' }, range('2.2.0', '2.5.0')] }), [true]);
  const description = 'Bug in V8 in Google Chrome on Android prior to 155.0.1000.30.', fixed = { version: '155.0.1000.30', status: 'unaffected' };
  assert.deepEqual(read('com.android.chrome', '154.0.1000.20', '14', { description, versions: [range('0', '155.0.1000.30'), fixed] }), [true]);
  // A later record that the installed release does not have, but its proposed update does.
  const app = applications.get('org.telegram.messenger'), records = index(app.id, [{ versions: [range('1.0', '2.0')] }, { versions: [range('2.0', '3.1')] }]);
  assert.equal(releaseToInstall(records, app, assessApplicationRecords(records, app, '1.5').filter(r => r.verdict)), '3.1');
  // Two files of one release, one of them listed: the other is still the publisher's.
  const cacheDir = await localCache(t), observation = (path, sha256) => ({ path, files: [{ path, sha256 }] });
  const both = device([apk('org.videolan.vlc', '3.5.4')]), listed = { outside: [], known: { exact: [{ package: 'org.videolan.vlc', kind: 'malware', files: [{ sha256: 'e' }] }] } };
  both.androidApplications = listed; both.deps[0].installEvidence.observations = [observation('a', 'e'), observation('b', 'f')];
  assert.ok((await assessPublisherRecords(both, { cacheDir, offline: true })).matches.length > 0);
});
