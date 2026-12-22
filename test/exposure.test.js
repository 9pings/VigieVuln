'use strict';
// What a system really exposes (lib/findings/exposure.js): the kernels installed beside the one that runs
// give no finding but one maintenance change; with the running kernel unknown, the newest installed image
// is assessed; CVEs the distribution rates without security impact are not counted unless --include-minor,
// KEV always is; "no-dsa" and "not yet assigned" stay; counts go per (vulnerability, source package).
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { applyExposure, dismissal } = require('../lib/findings/exposure');
const { buildFindings } = require('../lib/reports/json-export');
const { compareChecks } = require('../lib/watch/compare');

const T = 'host-1';
const pkg = (name, version, sourceName) => ({ ecosystem: 'system', manager: 'dpkg', packageType: 'deb', name, artifactId: name, version, sourceName, sourceVersion: version,
	architecture: 'amd64', artifactTargetId: T, coordKey: `artifact:${T}:${name}:${version}`, manifestPaths: ['/var/lib/dpkg/status'], artifactPath: '/var/lib/dpkg/status' });
const k57 = pkg('linux-image-6.12.57+deb13-amd64', '6.12.57-1', 'linux'), k63 = pkg('linux-image-6.12.63+deb13-amd64', '6.12.63-1', 'linux');
const k48 = pkg('linux-image-6.12.48+deb13-amd64', '6.12.48-1', 'linux');
const libc = pkg('libc6', '2.41-12', 'glibc'), libcBin = pkg('libc-bin', '2.41-12', 'glibc'), tar = pkg('tar', '1.35-3', 'tar'), vim = pkg('vim', '9.1-1', 'vim');
const components = [k57, k63, k48, libc, libcBin, tar, vim];
const deb = value => ({ distributionUrgency: { source: 'Debian', release: 'Debian:13', value } });
const m = (dep, id, extra = {}) => ({ dep, source: 'osv', cve: { id, severity: 'HIGH', ...extra } });
const scenario = kernel => {
	const matches = [
		m(k57, 'CVE-2026-0001', { fixVersion: '6.12.70-1' }), m(k63, 'CVE-2026-0001', { fixVersion: '6.12.70-1' }), m(k48, 'CVE-2026-0001', { fixVersion: '6.12.70-1' }),
		m(k48, 'CVE-2026-0002', { fixVersion: '6.12.50-1', kev: true }),
		m(libc, 'CVE-2019-1010022', deb('unimportant')), m(libcBin, 'CVE-2019-1010022', deb('unimportant')),
		m(tar, 'CVE-2005-2541', { ...deb('unimportant'), kev: true }),
		m(vim, 'CVE-2026-0003', deb('not yet assigned')), m(vim, 'CVE-2026-0004', { historicalEvidence: { annotations: [{ kind: 'no-dsa', note: '(Minor issue)' }] } }),
		m(libc, 'CVE-2026-0005', { ...deb('low'), fixVersion: '2.41-13' }), m(libcBin, 'CVE-2026-0005', { ...deb('low'), fixVersion: '2.41-13' }),
	];
	const artifacts = [{ id: T, kind: 'rootfs', distribution: { id: 'debian', versionId: '13' }, metadata: { ...(kernel ? { runningKernel: { release: kernel, source: 'proc/version' } } : {}) }, components, coverage: [] }];
	return { matches, artifacts, payload: { cveMatches: matches, artifacts, projectInfo: { artifacts, src: '(artifact inventory)' }, eolResults: [], warnings: [] } };
};
const active = list => list.filter(x => !x.suppressed).map(x => `${x.cve.id} ${x.dep.name}`).sort();

test('the older kernels that do not run give no finding; the running one keeps its own; one change removes them', () => {
	const s = scenario('6.12.63+deb13-amd64');
	const r = applyExposure(s.payload);
	assert.deepEqual(active(s.matches).filter(x => x.includes('linux')), ['CVE-2026-0001 linux-image-6.12.63+deb13-amd64']);
	assert.equal(s.matches[3].suppressionStatus, 'kernel-not-running', 'a KEV entry of an image that does not run is no exposure either');
	assert.deepEqual(r.kernel.images.map(i => i.name).sort(), [k48.name, k57.name].sort());
	assert.match(r.notes.find(n => n.type === 'kernel-not-running').message, /2 older kernel image\(s\) installed, not running: none of their vulnerabilities is counted \(3 occurrence\(s\)\)/);
	const plan = require('../lib/findings/remediation-plan').buildRemediationPlan(s.payload);
	const remove = plan.owners[0].changes.find(c => c.kind === 'remove-old-kernels');
	assert.deepEqual(remove.components.map(c => c.component).sort(), [k48.name, k57.name].sort());
});

test('running kernel unknown: the newest installed image is assessed, never every installed one', () => {
	const s = scenario(null);
	applyExposure(s.payload);
	assert.deepEqual(active(s.matches).filter(x => x.includes('linux')), ['CVE-2026-0001 linux-image-6.12.63+deb13-amd64']);
});

test('CVEs the distribution rates without security impact are not counted; KEV always is; no-dsa and "not yet assigned" stay', () => {
	const s = scenario('6.12.63+deb13-amd64');
	const r = applyExposure(s.payload);
	assert.deepEqual(active(s.matches).filter(x => !x.includes('linux')), ['CVE-2005-2541 tar', 'CVE-2026-0003 vim', 'CVE-2026-0004 vim', 'CVE-2026-0005 libc-bin', 'CVE-2026-0005 libc6']);
	assert.equal(r.dismissed.cves, 1);
	assert.equal(r.dismissed.findings, 2);
	assert.equal(s.matches[4].suppressionStatus, 'distribution-dismissed');
	assert.match(r.notes.find(n => n.type === 'distribution-dismissed').message, /1 CVE\(s\) the distribution rates without security impact .* are not counted \(2 occurrence\(s\)\); --include-minor shows them/);
	// Nothing with a fix available, nothing known exploited, nothing not dismissed is lost.
	for (const x of s.matches.filter(x => x.suppressed)) {
		assert.ok(x.suppressionStatus === 'kernel-not-running' || (!x.cve.fixVersion && !x.cve.kev && dismissal(x.cve)), JSON.stringify(x.cve));
	}
	const minor = scenario('6.12.63+deb13-amd64');
	applyExposure(minor.payload, { includeMinor: true });
	assert.ok(minor.matches.filter(x => /CVE-2019-1010022/.test(x.cve.id)).every(x => !x.suppressed));
	assert.equal(dismissal({ distributionStatus: { source: 'Red Hat', state: 'Will not fix' } }).rating, 'will not fix');
	assert.equal(dismissal({ distributionUrgency: { source: 'Ubuntu', value: 'negligible' } }).rating, 'negligible');
	assert.equal(dismissal({ distributionStatus: { source: 'Red Hat', state: 'Affected' } }), null);
});

test('counted per (vulnerability, source package): two binary packages of glibc are one finding; every occurrence stays in the JSON', () => {
	const s = scenario('6.12.63+deb13-amd64');
	applyExposure(s.payload);
	const doc = buildFindings(s.payload);
	// CVE-2026-0001 linux, CVE-2005-2541 tar, CVE-2026-0003 vim, CVE-2026-0004 vim, CVE-2026-0005 glibc (two binaries).
	assert.equal(doc.summary.cve.total, 5);
	assert.equal(doc.summary.cve.occurrences, 6);
	assert.equal(doc.cve.length, 11, 'every finding stays in the JSON, the set-aside ones flagged');
	assert.equal(doc.cve.filter(f => f.suppressionStatus === 'distribution-dismissed').length, 2);
});

test('watch: a dismissed CVE and an older kernel never alert; KEV does; binary packages of one source are one alert', () => {
	const before = scenario('6.12.63+deb13-amd64'); applyExposure(before.payload);
	const doc = buildFindings(before.payload);
	const r = compareChecks({ previous: null, current: doc, level: 'low', baseline: true });
	const ids = Object.values(r.alerted).map(f => f.id).sort();
	assert.ok(!ids.includes('CVE-2019-1010022'), 'dismissed');
	assert.ok(!ids.includes('CVE-2026-0002'), 'an older kernel that does not run');
	assert.ok(ids.includes('CVE-2005-2541'), 'KEV, whatever the distribution says');
	assert.equal(ids.filter(id => id === 'CVE-2026-0005').length, 1, 'libc6 and libc-bin: one alert');
});

test('the packages of an older kernel release (kbuild, headers, modules) are set aside with it; linux-libc-dev and linux-perf stay', () => {
	const kb115 = pkg('linux-kbuild-6.12.115+deb13.1', '6.12.115-2', 'linux'), kb122 = pkg('linux-kbuild-6.12.122+deb13', '6.12.122-1', 'linux');
	const k122 = pkg('linux-image-6.12.122+deb13-amd64', '6.12.122-1', 'linux'), k115 = pkg('linux-image-6.12.115+deb13.1-amd64', '6.12.115-2', 'linux');
	const libcdev = pkg('linux-libc-dev', '6.12.122-1', 'linux'), perf = pkg('linux-perf', '6.12.115-2', 'linux');
	const comps = [k122, k115, kb115, kb122, libcdev, perf];
	const list = [m(kb115, 'CVE-2026-0010', { fixVersion: '6.12.120-1' }), m(kb122, 'CVE-2026-0011'), m(k122, 'CVE-2026-0011'), m(libcdev, 'CVE-2026-0012', { fixVersion: '6.12.130-1' }), m(perf, 'CVE-2026-0013', { fixVersion: '6.12.120-1' })];
	const artifacts = [{ id: T, kind: 'rootfs', distribution: { id: 'debian', versionId: '13' }, metadata: { runningKernel: { release: '6.12.122+deb13-amd64', source: 'proc/version' } }, components: comps, coverage: [] }];
	const r = applyExposure({ cveMatches: list, artifacts });
	assert.deepEqual(active(list), ['CVE-2026-0011 linux-image-6.12.122+deb13-amd64', 'CVE-2026-0011 linux-kbuild-6.12.122+deb13', 'CVE-2026-0012 linux-libc-dev', 'CVE-2026-0013 linux-perf']);
	assert.equal(list[0].suppressionStatus, 'kernel-not-running');
	assert.deepEqual(r.kernel.images.map(i => i.name).sort(), [k115.name, kb115.name].sort(), 'both go into "Remove the older kernels"');
	// Running kernel unknown: the same rule, relative to the newest installed image.
	const again = list.map(x => ({ ...x, suppressed: false, suppressionStatus: undefined }));
	applyExposure({ cveMatches: again, artifacts: [{ ...artifacts[0], metadata: {} }] });
	assert.equal(again[0].suppressionStatus, 'kernel-not-running');
	assert.ok(!again[1].suppressed && !again[3].suppressed);
});

test('a package from another archive: an open distribution record does not decide its version; upstream ranges do; KEV stays', () => {
	const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-exposure-'));
	try {
		const nvd = require('../lib/providers/nvd/enrich');
		const range = (end, start = '3.0.0') => ({ id: 'x', configurations: [{ operator: 'OR', nodes: [{ operator: 'OR', cpeMatch: [{ vulnerable: true, criteria: 'cpe:2.3:a:freerdp:freerdp:*:*:*:*:*:*:*:*', versionStartIncluding: start, versionEndExcluding: end }] }] }] });
		nvd.writeCache('CVE-2026-1001', { ...range('3.32.0'), id: 'CVE-2026-1001' }, Date.now(), dir);
		nvd.writeCache('CVE-2026-1002', { ...range('3.40.0'), id: 'CVE-2026-1002' }, Date.now(), dir);
		const bpo = { ...pkg('freerdp3-x11', '3.34.1+dfsg-2~bpo13+1', 'freerdp3'), sourceVersion: '3.34.1+dfsg-2~bpo13+1' };
		const nvidia = { ...pkg('libcuda1', '620.70.06-1', 'nvidia-graphics-drivers') };
		const seen = { kind: 'source-observation', evidence: { status: 'possible', details: { repositories: { trixie: '550.163.01-2' } } } };
		const release = pkg('libfreerdp3-3', '3.15.0+dfsg-2.1+deb13u3', 'freerdp3-release');
		const list = [m(bpo, 'CVE-2026-1001'), m(bpo, 'CVE-2026-1002'), m(bpo, 'CVE-2026-1003'), m(bpo, 'CVE-2026-1004', { kev: true }),
			m(nvidia, 'CVE-2026-2001', { applicabilityEvidence: [seen] }), m(nvidia, 'CVE-2026-2002'), m(release, 'CVE-2026-3001')];
		const artifacts = [{ id: T, kind: 'rootfs', distribution: { id: 'debian', versionId: '13' }, metadata: {}, components: [bpo, nvidia, release], coverage: [] }];
		const r = applyExposure({ cveMatches: list, artifacts }, { cacheDir: dir });
		assert.deepEqual(list.map(x => x.suppressionStatus || 'counted'), ['other-origin-not-affected', 'counted', 'other-origin-undecided', 'counted',
			'other-origin-undecided', 'other-origin-undecided', 'counted'], '3.34.1 is past "before 3.32.0", inside "before 3.40.0"; nothing decides 1003; KEV stays; the release package keeps its verdict');
		assert.equal(r.otherOrigin.findings, 4);
		const note = r.notes.find(n => n.type === 'other-origin');
		assert.deepEqual(note.items, ['freerdp3', 'nvidia-graphics-drivers']);
		assert.match(note.message, /2 package\(s\) from another origin \(backports, third-party repositories\): the distribution's records do not decide their versions; upstream ranges checked where available/);
		assert.equal(note.kind, 'limit', 'never a failure of VigieVuln: the completeness statement is not affected');
	} finally { require('../lib/cache/db').closeCacheDbs?.(); fs.rmSync(dir, { recursive: true, force: true }); }
});

test('a vendor package its own feed assessed (nginx.org) keeps the vendor verdict', () => {
	const nginx = { ...pkg('nginx', '1.24.0-1~bullseye', 'nginx'), packageOrigin: { status: 'third-party', classifier: 'nginx-vendor-advisories' } };
	const list = [{ dep: nginx, source: 'nginx-vendor-advisories+nvd', cve: { id: 'CVE-2026-4001', severity: 'HIGH', vendorEvidence: { upstreamVersion: '1.24.0' } } }];
	applyExposure({ cveMatches: list, artifacts: [{ id: T, kind: 'rootfs', distribution: { id: 'debian', versionId: '11' }, metadata: {}, components: [nginx], coverage: [] }] });
	assert.equal(list[0].suppressed, undefined);
});
