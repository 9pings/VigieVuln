'use strict';
// What the report says of a system whose findings the exposure rules partly set aside (lib/findings/exposure.js), and of
// the platforms of one image: one unit on the synthesis (a vulnerability per CVE and source package), no update proposed
// when no fix is published, the older kernels as one maintenance item, the set-aside notes translated and said once,
// every platform named, the same action of several platforms said once.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { applyExposure } = require('../lib/findings/exposure');
const { buildFindings } = require('../lib/reports/json-export');
const { buildReportModel } = require('../lib/reports/model');

const pkg = (target, name, version, sourceName) => ({ ecosystem: 'system', manager: 'dpkg', packageType: 'deb', name, artifactId: name, version, sourceName, sourceVersion: version,
	architecture: 'amd64', artifactTargetId: target, coordKey: `artifact:${target}:${name}:${version}`, manifestPaths: ['/var/lib/dpkg/status'], artifactPath: '/var/lib/dpkg/status' });
const m = (dep, id, extra = {}) => ({ dep, source: 'osv', cve: { id, severity: 'HIGH', ...extra } });
const deb = value => ({ distributionUrgency: { source: 'Debian', release: 'Debian:13', value } });
// The first screen as served, without the embedded data and dictionaries.
const visible = html => html.replace(/<script[\s\S]*?<\/script>/g, '').replace(/<style[\s\S]*?<\/style>/g, '');
const coverage = [{ capability: 'inventory', collector: 'dpkg', execution: 'completed', count: 5 }];

// A workstation: an older kernel beside the running one, a CVE Debian rates "unimportant", two binary packages of glibc
// with the same CVE, and no published fix anywhere.
function workstation() {
	const T = 'host-1';
	const k63 = pkg(T, 'linux-image-6.12.63+deb13-amd64', '6.12.63-1', 'linux'), k48 = pkg(T, 'linux-image-6.12.48+deb13-amd64', '6.12.48-1', 'linux');
	const libc = pkg(T, 'libc6', '2.41-12', 'glibc'), libcBin = pkg(T, 'libc-bin', '2.41-12', 'glibc'), tar = pkg(T, 'tar', '1.35-3', 'tar');
	const matches = [m(k63, 'CVE-2026-0001'), m(k48, 'CVE-2026-0001'), m(k48, 'CVE-2026-0002'), m(libc, 'CVE-2026-0005', { severity: 'CRITICAL' }), m(libcBin, 'CVE-2026-0005', { severity: 'CRITICAL' }),
		m(tar, 'CVE-2005-2541', deb('unimportant'))];
	const artifacts = [{ id: T, kind: 'rootfs', distribution: { id: 'debian', versionId: '13', name: 'Debian GNU/Linux 13 (trixie)' },
		metadata: { source: 'host', runningKernel: { release: '6.12.63+deb13-amd64', source: 'proc/version' }, systemApplications: { applications: [], inventory: [], relations: [] } },
		components: [k63, k48, libc, libcBin, tar], coverage }];
	const payload = { cveMatches: matches, artifacts, projectInfo: { artifacts, src: '(artifact inventory)' }, eolResults: [], warnings: [] };
	const exposure = applyExposure(payload);
	payload.warnings.push(...exposure.notes);
	return { payload, doc: buildFindings(payload), exposure };
}

test('no published fix: no update is proposed, the synthesis says so plainly, the older kernels are one maintenance item', () => {
	const { doc } = workstation();
	assert.ok(!doc.remediation.owners[0].changes.some(c => c.kind === 'system-packages'), 'the plan proposes no update that fixes nothing');
	const { core } = buildReportModel([doc]);
	assert.equal(core.actions.filter(a => a.kind === 'system-packages').length, 0);
	const kernels = core.maintenance.find(x => x.type === 'kernels');
	assert.ok(kernels, 'the older kernels are a maintenance item');
	assert.equal(kernels.images, 1);
	assert.deepEqual(kernels.packages, ['linux-image-6.12.48+deb13-amd64 6.12.48-1']);
	assert.equal(kernels.command, 'sudo apt purge linux-image-6.12.48+deb13-amd64');
	// Set aside: never a limit, said once each, counted on the synthesis line.
	assert.ok(!core.scans[0].limits.some(l => /kernel|without security impact/.test(l.message)));
	assert.deepEqual(core.scans[0].setAside.map(x => x.type).sort(), ['distribution-dismissed', 'kernel-not-running']);
	assert.deepEqual({ k: core.lanes.system.setAside.kernelImages, d: core.lanes.system.setAside.dismissed, dist: core.lanes.system.setAside.distributions }, { k: 1, d: 1, dist: ['Debian'] });
	for (const lang of ['fr', 'en']) {
		const html = visible(require('../lib/reports/html').renderHtml([doc], { lang }).html);
		assert.match(html, lang === 'fr' ? /Aucune mise à jour à faire/ : /No update to make/);
		assert.match(html, lang === 'fr' ? /Non comptés/ : /Not counted/);
		assert.doesNotMatch(html, lang === 'fr' ? /Appliquer les mises à jour des paquets système/ : /Apply the system package updates/);
	}
	// A plan written before 1.6 kept the update over every finding: the report does not propose it either.
	const old = JSON.parse(JSON.stringify(doc));
	old.remediation.owners[0].changes.push({ id: 'rem-old', ownerId: old.remediation.owners[0].id, kind: 'system-packages', component: 'System package updates', installed: '2 packages', target: null,
		targetStatus: 'unknown', reason: null, cveCount: 2, worstSeverity: 'CRITICAL', exploitedCveIds: [], components: [] });
	assert.equal(buildReportModel([old]).core.actions.filter(a => a.kind === 'system-packages').length, 0);
});

test('the system charts and the headline use one unit: a vulnerability per CVE and source package', () => {
	const { doc } = workstation();
	const { core } = buildReportModel([doc]);
	assert.equal(core.lanes.system.findings, doc.summary.cve.total);
	for (const lang of ['en', 'fr']) for (const row of core.charts[lang].filter(r => r.prefix === 'host-')) for (const chart of row.charts) {
		const total = chart.slices.reduce((n, s) => n + s.value, 0);
		assert.equal(total, core.lanes.system.findings, `${lang} ${chart.id}: ${total} counted as the headline`);
		assert.match(chart.subtitle, lang === 'fr' ? /une par paquet source/ : /one per source package/);
	}
	// "No fix published", never "not established": the distribution's record says it.
	const fix = core.charts.en.find(r => r.prefix === 'host-').charts.find(c => c.id === 'fix');
	assert.deepEqual(fix.slices.map(s => s.label), ['No fix published']);
	assert.equal(core.charts.fr.find(r => r.prefix === 'host-').charts.find(c => c.id === 'fix').slices[0].label, 'Aucun correctif publié');
	// Priority bands are worded as priorities.
	assert.ok(core.charts.fr.find(r => r.prefix === 'host-').charts.find(c => c.id === 'priority').slices.every(s => !/^(Critiques|Majeures)$/.test(s.label)));
});

test('the set-aside notes are written in English whatever --lang and read in French in a French report', () => {
	const { exposure } = workstation();
	for (const note of exposure.notes) assert.doesNotMatch(note.message, /noyau|CVE que/);
	const { localizeMessage } = require('../lib/reports/tool-messages');
	const fr = exposure.notes.map(n => localizeMessage(n.message, 'fr'));
	assert.match(fr.find(x => /noyau/.test(x)), /^1 noyau\(x\) plus ancien\(s\) installé\(s\), qui ne tourne\(nt\) pas\s: aucune de leurs vulnérabilités n’est comptée \(2 occurrence\(s\)\)\. Les supprimer\s: linux-image-6\.12\.48\+deb13-amd64\.$/);
	assert.match(fr.find(x => /CVE que/.test(x)), /^1 CVE que la distribution classe sans impact de sécurité/);
	const plain = s => s.replace(/[\u00a0\u202f]/g, ' ');
	assert.equal(plain(localizeMessage('Kernel image installed beside the one that runs: no exposure while it does not run (remove it).', 'fr')),
		'Noyau installé à côté de celui qui tourne : aucune exposition tant qu’il ne tourne pas (le supprimer).');
	assert.equal(plain(localizeMessage('Debian rates it "unimportant": no security impact for the distribution (shown with --include-minor).', 'fr')),
		'Debian la classe « unimportant » : sans impact de sécurité pour la distribution (montrée avec --include-minor).');
});

// One image, two platforms: the same findings, one more occurrence on one of them.
function multiPlatform() {
	const artifacts = ['amd64', 'arm64'].map(arch => ({ id: 'oci:' + arch, kind: 'image', distribution: { id: 'debian', versionId: '11', name: 'Debian GNU/Linux 11 (bullseye)' },
		metadata: { reference: 'nginx:1.24.0', tags: ['nginx:1.24.0'], platform: { os: 'linux', architecture: arch, ...(arch === 'arm64' ? { variant: 'v8' } : {}) } },
		imageUpdate: { status: 'current', currentTag: '1.24.0', reference: 'nginx:1.24.0' }, components: [], coverage }));
	const matches = [];
	for (const a of artifacts) {
		const libc = pkg(a.id, 'libc6', '2.31-13', 'glibc'), zlib = pkg(a.id, 'zlib1g', '1.2.11', 'zlib'), extra = pkg(a.id, 'libc-bin', '2.31-13', 'glibc');
		matches.push(m(libc, 'CVE-2026-0100', { fixVersion: '2.31-14' }), m(zlib, 'CVE-2026-0101', deb('unimportant')));
		if (a.id === 'oci:arm64') matches.push(m(extra, 'CVE-2026-0101', deb('unimportant')));
	}
	const payload = { cveMatches: matches, artifacts, projectInfo: { artifacts, src: '(artifact inventory)' }, eolResults: [], warnings: [] };
	const exposure = applyExposure(payload);
	payload.warnings.push(...exposure.notes);
	return { payload, exposure, doc: buildFindings(payload) };
}

test('the platforms of one image: each target names its platform, one action and one note say what they share', () => {
	const { doc, exposure } = multiPlatform();
	const dismissed = exposure.notes.filter(n => n.type === 'distribution-dismissed');
	assert.equal(dismissed.length, 1, 'one note per document, never one per platform');
	assert.deepEqual(dismissed[0].artifactTargetIds, ['oci:amd64', 'oci:arm64']);
	assert.equal(dismissed[0].findings, 3);
	assert.equal(dismissed[0].items.length, 2, 'the counts differ: the detail per platform is folded under the note');
	const { core } = buildReportModel([doc]);
	assert.deepEqual(core.targets.map(t => t.name), ['nginx:1.24.0 · linux/amd64', 'nginx:1.24.0 · linux/arm64/v8']);
	const html = visible(require('../lib/reports/html').renderHtml([doc], { lang: 'fr' }).html);
	const first = html.slice(html.indexOf('À faire en premier'), html.indexOf('</section>', html.indexOf('À faire en premier')));
	assert.equal((first.match(/Changer de branche ou reconstruire/g) || []).length, 1, 'the same action of two platforms is said once');
	assert.match(first, /nginx:1\.24\.0 · linux\/amd64, linux\/arm64\/v8/);
	assert.match(first, /data-ids="[^"]+,[^"]+"/, 'its ticket covers both');
});

test('a lifecycle note is tagged as such, never as a scan-reliability issue', () => {
	const src = require('node:fs').readFileSync(require.resolve('../lib/artifacts/system-maintenance.js'), 'utf8');
	for (const code of ['distribution-eol', 'windows-eol', 'windows-lifecycle-unknown']) assert.match(src, new RegExp(`type:'lifecycle',artifactTargetId:target\\.id,code:'${code}'`));
	const reliability = require('../lib/scan/reliability');
	assert.equal(reliability.warningKind({ type: 'lifecycle', code: 'distribution-eol', kind: 'limit', message: 'x' }), 'limit');
	assert.equal(reliability.warningKind({ type: 'lifecycle', code: 'windows-lifecycle-unknown', severity: 'info', affectsCompleteness: false, message: 'x' }), 'limit');
});

// One reference, three platforms: amd64 and 386 identical, arm64 with one more vulnerability.
function threePlatforms() {
	const archs = ['amd64', 'arm64', '386'];
	const artifacts = archs.map(arch => ({ id: 'oci:' + arch, kind: 'image', distribution: { id: 'debian', versionId: '11', name: 'Debian GNU/Linux 11 (bullseye)' },
		metadata: { reference: 'nginx:1.24.0', tags: ['nginx:1.24.0'], platform: { os: 'linux', architecture: arch } },
		imageUpdate: { status: 'current', currentTag: '1.24.0', reference: 'nginx:1.24.0' }, components: [], coverage }));
	const matches = [];
	for (const a of artifacts) {
		matches.push(m(pkg(a.id, 'libc6', '2.31-13', 'glibc'), 'CVE-2026-0100', { fixVersion: '2.31-14', severity: 'CRITICAL', kev: true }),
			m(pkg(a.id, 'libc-bin', '2.31-13', 'glibc'), 'CVE-2026-0100', { fixVersion: '2.31-14', severity: 'CRITICAL', kev: true }));
		if (a.id === 'oci:arm64') matches.push(m(pkg(a.id, 'tar', '1.34', 'tar'), 'CVE-2026-0102'));
	}
	const payload = { cveMatches: matches, artifacts, projectInfo: { artifacts, src: '(artifact inventory)' }, eolResults: [], warnings: [] };
	return { payload, doc: buildFindings(payload) };
}

test('the platforms of one image reference count once: the union of their (CVE, source package) pairs, everywhere the document counts', () => {
	const { doc } = threePlatforms();
	assert.equal(doc.summary.cve.total, 2, 'CVE-2026-0100 on glibc once for the image, CVE-2026-0102 of arm64');
	assert.equal(doc.summary.cve.kev, 1);
	assert.equal(doc.summary.cve.critical, 1);
	assert.deepEqual(doc.summary.systems.map(s => s.findings.vulnerabilitySourcePairs), [1, 2, 1], 'each platform keeps its own counts');
	const { core } = buildReportModel([doc]);
	assert.deepEqual([core.lanes.system.findings, core.lanes.system.xp, core.lanes.system.units, core.lanes.system.platformGroups], [2, 1, 1, [{ name: 'nginx:1.24.0', n: 3 }]]);
	assert.deepEqual(core.targets.map(t => [t.findings, (t.same || []).length]), [[1, 2], [2, 0], [1, 2]], 'amd64 and 386 are identical, arm64 is not');
	for (const row of core.charts.en.filter(r => r.prefix === 'host-' || r.prefix === 'image-')) for (const chart of row.charts)
		assert.equal(chart.slices.reduce((n, s) => n + s.value, 0), 2, chart.id);
	const html = visible(require('../lib/reports/html').renderHtml([doc], { lang: 'fr' }).html);
	assert.match(html, /image nginx:1\.24\.0, 3 plateformes/);
	assert.match(html, /identique sur 2 plateformes/);
});

test('watch and diff: one event per vulnerability of the image, naming its platforms', () => {
	const { compareChecks } = require('../lib/watch/compare');
	const before = threePlatforms().doc, after = JSON.parse(JSON.stringify(before));
	// A new critical vulnerability on every platform.
	const seen = new Set();
	for (const f of before.cve.filter(f => f.id === 'CVE-2026-0100' && !seen.has(f.dep.artifactTargetId) && seen.add(f.dep.artifactTargetId))) after.cve.push({ ...JSON.parse(JSON.stringify(f)), id: 'CVE-2026-0200', findingId: null, kev: false });
	const r = compareChecks({ previous: before, current: after, alerted: compareChecks({ current: before, level: 'low', baseline: true }).alerted, level: 'low', complete: true });
	const news = r.events.filter(e => e.type === 'new');
	assert.equal(news.length, 1, JSON.stringify(news.map(e => e.target)));
	assert.deepEqual(news[0].platforms, ['linux/amd64', 'linux/arm64', 'linux/386']);
	assert.match(news[0].target, /^nginx:1\.24\.0 \(linux\/amd64, linux\/arm64, linux\/386\)$/);
	const delta = require('../lib/reports/delta').buildDelta(before, after, { level: 'low' });
	// Without a verification the diff cannot settle an addition: it is not comparable, once for the image.
	assert.equal(delta.events.length + delta.unassessed.length, 1);
	assert.deepEqual((delta.events[0] || delta.unassessed[0]).platforms, ['linux/amd64', 'linux/arm64', 'linux/386']);
	assert.equal(delta.summary.unchanged, 2, 'unchanged findings of the image, not of each platform');
});

test('"Apply the system package updates" counts the CVEs it closes: the system packages\' own fixes, never an application\'s library', () => {
	const T = 'host-1';
	const libc = pkg(T, 'libc6', '2.41-1', 'glibc');
	const stdlib = { ecosystem: 'go', name: 'stdlib', artifactId: 'stdlib', version: '1.20', artifactTargetId: T, coordKey: `artifact:${T}:go:stdlib:1.20:/opt/a`, manifestPaths: ['/opt/a'], artifactPath: '/opt/a' };
	const lodash = { ecosystem: 'npm', name: 'lodash', artifactId: 'lodash', version: '4.0.0', artifactTargetId: T, coordKey: `artifact:${T}:npm:lodash:4.0.0`, manifestPaths: ['/opt/app/node_modules/lodash/package.json'], artifactPath: '/opt/app/node_modules/lodash/package.json' };
	const matches = [m(libc, 'CVE-2026-9001', { fixVersion: '2.41-2', severity: 'LOW' }), m(stdlib, 'CVE-2026-9002', { fixVersion: '1.21', severity: 'CRITICAL', kev: true }), m(lodash, 'CVE-2026-9003', { fixVersion: '4.17.21' })];
	const artifacts = [{ id: T, kind: 'rootfs', distribution: { id: 'debian', versionId: '13', name: 'Debian GNU/Linux 13 (trixie)' },
		metadata: { source: 'host', systemApplications: { applications: [], inventory: [], relations: [] } }, components: [libc], coverage }];
	const payload = { cveMatches: matches, artifacts, projectInfo: { artifacts, src: '(artifact inventory)' }, eolResults: [], warnings: [] };
	payload.warnings.push(...applyExposure(payload).notes);
	const doc = buildFindings(payload);
	const change = doc.remediation.owners[0].changes.find(c => c.kind === 'system-packages');
	assert.deepEqual(change.cveIds, ['CVE-2026-9001']);
	const { core } = buildReportModel([doc]);
	const action = core.actions.find(a => a.kind === 'system-packages');
	assert.equal(action.n, 1, 'one CVE: the Go standard library and the npm package are not updated by apt');
	assert.equal(action.sev, 3, 'its worst severity is the LOW one it closes, not the critical of the Go binary');
	assert.deepEqual(action.f.map(i => core.dict.adv[core.F.a[i]]), ['CVE-2026-9001']);
	assert.deepEqual(action.xp, []);
});
