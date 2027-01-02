'use strict';
// watch and diff under the freshness policy: a finding is resolved unit by unit, only when its package
// is checked this time and each source that detected it checked it against data at least as recent as
// the check that established the finding; never from a unit that was not checked.
const test = require('node:test');
const assert = require('node:assert/strict');
const { compareChecks } = require('../lib/watch/compare');
const { diffFindings } = require('../lib/findings/diff');

const DAY = 864e5, T0 = Date.UTC(2026, 11, 20, 8);
const iso = at => new Date(at).toISOString();
const finding = (id, coord, extra = {}) => ({ id, severity: 'HIGH', cvss: 7.5, kev: false, fixVersion: null, references: [], aliases: [], source: 'osv', ...extra,
	dep: { ecosystem: 'npm', coord, version: '1.0.0', scope: 'runtime', isDev: false, provenance: 'lockfile', purl: `pkg:npm/${coord}@1.0.0` } });
const unit = (name, state, checks, extra = {}) => ({ id: `${name}@1.0.0`, kind: 'npm', purl: `pkg:npm/${name}@1.0.0`, state, checks: Object.fromEntries(Object.entries(checks).map(([s, at]) => [s, iso(at)])),
	...(state === 'verified' ? { by: 'osv', at: iso(Math.max(...Object.values(checks))) } : { cause: 'source-unreachable' }), ...extra });
const doc = (cve, units, extra = {}) => ({ schema: 'fad-findings/1', cve, warnings: [], coverage: [], summary: { complete: true, scanReliable: true },
	verification: { schema: 'vigievuln-verification/1', state: units.every(u => u.state !== 'unverified') ? 'complete' : 'partial', units, unverified: [], ...extra } });
const resolved = (before, after) => diffFindings(before, after).cve.removed.map(f => f.id).sort();
const notComparable = (before, after) => diffFindings(before, after).cve.unassessed.map(f => f.id).sort();

test('a removal is resolved where its package was checked, even when another package of the report was not', () => {
	const before = doc([finding('CVE-A', 'a'), finding('CVE-B', 'b')], [unit('a', 'verified', { osv: T0 }), unit('b', 'verified', { osv: T0 })]);
	const after = doc([], [unit('a', 'verified', { osv: T0 + DAY }), unit('b', 'unverified', {})]);
	assert.deepEqual(resolved(before, after), ['CVE-A']);
	assert.deepEqual(notComparable(before, after), ['CVE-B'], 'never resolved from a unit that was not checked');
	// The watch reads the same rule: one partial check no longer freezes every resolution.
	const alerted = compareChecks({ current: before, baseline: true, level: 'high' }).alerted;
	const r = compareChecks({ previous: before, current: after, alerted, level: 'high', complete: false });
	assert.deepEqual(r.events.map(e => `${e.type}:${e.id}`), ['resolved:CVE-A']);
	assert.ok(r.alerted[Object.keys(alerted).find(k => alerted[k].id === 'CVE-B')], 'CVE-B is still followed');
});

test('a check older than the one that established the finding resolves nothing (an older cache, a restored backup)', () => {
	const before = doc([finding('CVE-A', 'a')], [unit('a', 'verified', { osv: T0 })]);
	const older = doc([], [unit('a', 'verified', { osv: T0 - 3 * DAY })]);
	assert.deepEqual(resolved(before, older), []);
	assert.deepEqual(notComparable(before, older), ['CVE-A']);
	const same = doc([], [unit('a', 'verified', { osv: T0 })]);
	assert.deepEqual(resolved(before, same), ['CVE-A'], 'the same data, now without the finding (a record withdrawn, a range revised)');
});

test('a finding a complementary source detected is resolved only when that source checked the package again', () => {
	const before = doc([finding('CVE-L', 'a', { source: 'cveproject' })], [unit('a', 'verified', { osv: T0, cveproject: T0 })]);
	// The CVE list did not answer this time: the package is checked (by OSV), but not by the source that found it.
	const silent = doc([], [unit('a', 'verified', { osv: T0 + DAY })]);
	assert.deepEqual(notComparable(before, silent), ['CVE-L']);
	const again = doc([], [unit('a', 'verified', { osv: T0 + DAY, cveproject: T0 + DAY })]);
	assert.deepEqual(resolved(before, again), ['CVE-L']);
});

test('a package gone from an inventory read whole is a removal; a target VigieVuln could not read settles nothing', () => {
	const before = doc([finding('CVE-A', 'a')], [unit('a', 'verified', { osv: T0 })]);
	assert.deepEqual(resolved(before, doc([], [])), ['CVE-A']);
	const unreadable = doc([], [], { state: 'partial', unverified: [{ unit: 'check', cause: 'unreadable', artifactTargetId: null, count: 1 }] });
	assert.deepEqual(notComparable(before, unreadable), ['CVE-A']);
});

test('a new finding on a package the baseline did not check is not "new" for --fail-on-new', () => {
	const base = doc([], [unit('a', 'unverified', {})]);
	const now = doc([finding('CVE-A', 'a')], [unit('a', 'verified', { osv: T0 })]);
	const d = diffFindings(base, now);
	assert.deepEqual(d.cve.added.map(f => f.id), []);
	assert.deepEqual(d.cve.unassessedAdded.map(f => f.id), ['CVE-A']);
});

// Watch, review r4 (blocker 3): the paths that announced "resolved" for a package not checked.
const { followedBase } = require('../lib/watch/compare');
const versioned = (id, coord, version, extra = {}) => ({ ...finding(id, coord, extra), dep: { ...finding(id, coord).dep, version, purl: `pkg:npm/${coord}@${version}` } });
const versionUnit = (name, version, state, checks) => ({ ...unit(name, state, checks), id: `${name}@${version}`, purl: `pkg:npm/${name}@${version}` });
const hostArtifact = id => ({ id, kind: 'rootfs', metadata: { acquisition: { kind: 'rootfs-directory', source: '/' } },
	coverage: [{ capability: 'inventory', collector: 'dpkg', execution: 'completed' }, { capability: 'advisories', collector: 'system-osv', execution: 'completed' }] });
const systemFinding = (id, binary, source, target, version = '1') => ({ ...finding(id, binary), sourcePackage: { name: source },
	dep: { ecosystem: 'system', manager: 'dpkg', packageType: 'deb', coord: binary, version, sourceName: source, artifactTargetId: target, purl: `pkg:deb/debian/${binary}@${version}` } });
const systemUnit = (binary, target, state, checks, version = '1') => ({ ...unit(binary, state, checks), id: `${binary}@${version}`, kind: 'system', artifactTargetId: target, purl: `pkg:deb/debian/${binary}@${version}` });
const watchCheck = (previous, current, alerted) => compareChecks({ previous: followedBase(previous, current, alerted), current, alerted, level: 'high', complete: current.verification.state === 'complete' });
const types = r => r.events.map(e => `${e.type}:${e.id}`);

test('watch: a host or image finding whose unit was not checked this time stays followed (the verification ids follow the target roles)', () => {
	// Artifact ids derive from content: a host collected again has a new id; its units must still be found.
	const before = doc([systemFinding('CVE-H', 'libssl3', 'openssl', 'h1')], [systemUnit('libssl3', 'h1', 'verified', { osv: T0 })]);
	before.artifacts = [hostArtifact('h1')];
	const alerted = compareChecks({ current: before, baseline: true, level: 'high' }).alerted;
	for (const [label, current] of [
		['not checked', Object.assign(doc([], [systemUnit('libssl3', 'h2', 'unverified', {})]), { artifacts: [hostArtifact('h2')] })],
		['older data', Object.assign(doc([], [systemUnit('libssl3', 'h2', 'verified', { osv: T0 - 5 * DAY })]), { artifacts: [hostArtifact('h2')] })],
		['target unreadable', Object.assign(doc([], [systemUnit('libssl3', 'h2', 'verified', { osv: T0 + DAY })], { unverified: [{ unit: 'check', cause: 'unreadable', artifactTargetId: 'h2', count: 1 }] }), { artifacts: [hostArtifact('h2')] })]]) {
		const r = watchCheck(before, current, alerted);
		assert.deepEqual(types(r), [], label);
		assert.equal(Object.keys(r.alerted).length, 1, `${label}: still followed`);
		assert.deepEqual(notComparable(before, current), ['CVE-H'], `${label}: the plain diff agrees`);
	}
	// Checked this time, against newer data, without the finding: resolved.
	const fixed = Object.assign(doc([], [systemUnit('libssl3', 'h2', 'verified', { osv: T0 + DAY })]), { artifacts: [hostArtifact('h2')] });
	assert.deepEqual(types(watchCheck(before, fixed, alerted)), ['resolved:CVE-H']);
});

test('watch and diff: a package upgraded to a version not checked does not resolve the finding of its former version', () => {
	const before = doc([versioned('CVE-U', 'a', '1.0.0')], [versionUnit('a', '1.0.0', 'verified', { osv: T0 })]);
	const alerted = compareChecks({ current: before, baseline: true, level: 'high' }).alerted;
	const upgradedUnchecked = doc([], [versionUnit('a', '1.1.0', 'unverified', {})]);
	assert.deepEqual(notComparable(before, upgradedUnchecked), ['CVE-U']);
	const r = watchCheck(before, upgradedUnchecked, alerted);
	assert.deepEqual(types(r), [], 'not resolved, and so not "new" again when OSV answers for 1.1.0');
	const later = doc([versioned('CVE-U', 'a', '1.1.0')], [versionUnit('a', '1.1.0', 'verified', { osv: T0 + 2 * DAY })]);
	assert.deepEqual(types(watchCheck(before, later, r.alerted)), []);
	// The new version checked, without the finding: resolved; the package removed from a whole inventory: resolved.
	assert.deepEqual(resolved(before, doc([], [versionUnit('a', '1.1.0', 'verified', { osv: T0 + DAY })])), ['CVE-U']);
	assert.deepEqual(resolved(before, doc([], [versionUnit('b', '1.0.0', 'verified', { osv: T0 + DAY })])), ['CVE-U']);
});

test('watch: a comparison base rebuilt from the followed state (findings of the last check unreadable) resolves nothing not checked', () => {
	const npm = doc([versioned('CVE-R', 'a', '1.0.0')], [versionUnit('a', '1.0.0', 'verified', { osv: T0 })]);
	const npmAlerted = compareChecks({ current: npm, baseline: true, level: 'high' }).alerted;
	assert.deepEqual(types(watchCheck(null, doc([], [versionUnit('a', '1.0.0', 'unverified', {})]), npmAlerted)), []);
	assert.deepEqual(types(watchCheck(null, doc([], [versionUnit('a', '1.0.0', 'verified', { osv: T0 + DAY })]), npmAlerted)), ['resolved:CVE-R']);
	// A distribution package, followed by its source package: the rebuilt finding is found by its binary package.
	const host = Object.assign(doc([systemFinding('CVE-S', 'libssl3', 'openssl', 'h1')], [systemUnit('libssl3', 'h1', 'verified', { osv: T0 })]), { artifacts: [hostArtifact('h1')] });
	const alerted = compareChecks({ current: host, baseline: true, level: 'high' }).alerted;
	const unchecked = Object.assign(doc([], [systemUnit('libssl3', 'h2', 'unverified', {}, '2')]), { artifacts: [hostArtifact('h2')] });
	const r = watchCheck(null, unchecked, alerted);
	assert.deepEqual(types(r), []);
	assert.deepEqual(Object.keys(r.alerted), Object.keys(alerted));
	const checked = Object.assign(doc([], [systemUnit('libssl3', 'h2', 'verified', { osv: T0 + DAY }, '2')]), { artifacts: [hostArtifact('h2')] });
	assert.deepEqual(types(watchCheck(null, checked, alerted)), ['resolved:CVE-S']);
});

test('watch: a state that followed distribution packages by binary package is read by source package (no "resolved" then "new")', () => {
	const { migrateFollowedKeys } = require('../lib/watch/compare');
	const current = Object.assign(doc([systemFinding('CVE-M', 'libssl3', 'openssl', 'h2'), systemFinding('CVE-M', 'openssl', 'openssl', 'h2')],
		[systemUnit('libssl3', 'h2', 'verified', { osv: T0 + DAY }), systemUnit('openssl', 'h2', 'verified', { osv: T0 + DAY })]), { artifacts: [hostArtifact('h2')] });
	const role = 'host:/';
	const old = { [JSON.stringify([role, 'CVE-M', 'system', 'libssl3'])]: { id: 'CVE-M', package: 'libssl3', severity: 'HIGH', kev: false },
		[JSON.stringify([role, 'CVE-M', 'system', 'openssl'])]: { id: 'CVE-M', package: 'openssl', severity: 'HIGH', kev: true },
		[JSON.stringify([role, 'CVE-X', 'system', 'gone'])]: { id: 'CVE-X', package: 'gone', severity: 'HIGH' } };
	const { alerted, migrated } = migrateFollowedKeys(old, [null, current]);
	assert.equal(migrated, 2);
	assert.deepEqual(Object.keys(alerted).sort(), [JSON.stringify([role, 'CVE-M', 'system', 'src:openssl']), JSON.stringify([role, 'CVE-X', 'system', 'gone'])].sort());
	assert.equal(alerted[JSON.stringify([role, 'CVE-M', 'system', 'src:openssl'])].kev, true, 'the worst of the binary packages is kept');
	const r = compareChecks({ previous: current, current, alerted, level: 'high', complete: true });
	assert.deepEqual(types(r).filter(t => t.endsWith('CVE-M')), []);
});

test('watch: a KEV finding the distribution dismisses, in a check without KEV data, stays followed; KEV back is no new alert', () => {
	const kev = Object.assign(doc([systemFinding('CVE-K', 'libc6', 'glibc', 'h1', '1')].map(f => ({ ...f, kev: true, severity: 'LOW' })), [systemUnit('libc6', 'h1', 'verified', { osv: T0 })]), { artifacts: [hostArtifact('h1')] });
	const alerted = compareChecks({ current: kev, baseline: true, level: 'high' }).alerted;
	assert.equal(Object.keys(alerted).length, 1);
	// No KEV data this time (--no-kev, KEV unreachable without a saved copy): the CVE is dismissed by its rating.
	const dismissed = Object.assign(doc([systemFinding('CVE-K', 'libc6', 'glibc', 'h2', '1')].map(f => ({ ...f, severity: 'LOW', suppressed: true, suppressionStatus: 'distribution-dismissed' })),
		[systemUnit('libc6', 'h2', 'verified', { osv: T0 + DAY })], { notCheckable: [{ reason: 'excluded', unit: 'cve', aspect: 'exploitation', count: 1, items: ['CVE-K'] }] }), { artifacts: [hostArtifact('h2')] });
	const r = watchCheck(kev, dismissed, alerted);
	assert.deepEqual(types(r), []);
	assert.equal(Object.keys(r.alerted).length, 1, 'still followed, as known exploited');
	const back = Object.assign(doc([systemFinding('CVE-K', 'libc6', 'glibc', 'h3', '1')].map(f => ({ ...f, kev: true, severity: 'LOW' })), [systemUnit('libc6', 'h3', 'verified', { osv: T0 + 2 * DAY })]), { artifacts: [hostArtifact('h3')] });
	assert.deepEqual(types(watchCheck(dismissed, back, r.alerted)), [], 'KEV back: no "new" alert');
	// With KEV data, a dismissed CVE that is not exploited is no longer followed (unchanged rule).
	const read = { ...dismissed, verification: { ...dismissed.verification, notCheckable: [] } };
	assert.equal(Object.keys(watchCheck(kev, read, alerted).alerted).length, 0);
});

test('a package that left the lockfile but is still declared, or a project whose lockfile is gone, resolves nothing', t => {
	const fs = require('node:fs'), path = require('node:path'), dir = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'behind-'));
	t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
	const write = (name, data) => fs.writeFileSync(path.join(dir, name), JSON.stringify(data)), dependencies = { a: '^1.0.0', c: '2.0.0' };
	write('package.json', { name: 'x', version: '1.0.0', dependencies });
	write('package-lock.json', { name: 'x', version: '1.0.0', lockfileVersion: 3, packages: { '': { name: 'x', version: '1.0.0', dependencies }, 'node_modules/c': { version: '2.0.0' } } });
	const note = () => require('../lib/codecs/npm/collect').collectNpmDeps(dir).warnings.filter(w => w.type === 'no-lockfile').map(w => ({ ...w, manifestPath: path.basename(w.manifestPath) }));
	const at = f => { f.dep.manifestPaths = ['package-lock.json']; return f; };
	const units = [unit('a', 'verified', { osv: T0 }), unit('b', 'verified', { osv: T0 })], before = doc([at(finding('CVE-A', 'a')), at(finding('CVE-B', 'b'))], units);
	const after = warnings => ({ ...doc([], [unit('c', 'verified', { osv: T0 + DAY })]), warnings });
	const behind = note(); assert.deepEqual(behind.map(w => w.unresolved), [['a']]);
	assert.deepEqual(resolved(before, after([])), ['CVE-A', 'CVE-B'], 'gone from a lockfile up to date');
	assert.deepEqual(notComparable(before, after(behind)), ['CVE-A', 'CVE-B'], 'b may have come with a');
	assert.deepEqual(resolved({ ...before, warnings: [{ ...behind[0], unresolved: [] }] }, after(behind)), ['CVE-B'], 'the lockfile was already behind: only what it lacks now');
	const elsewhere = { ...after(behind), verification: { ...after([]).verification, units: [{ ...unit('a', 'verified', { osv: T0 + DAY }), id: 'a@2.0.0', purl: 'pkg:npm/a@2.0.0' }] } };
	assert.ok(notComparable(before, elsewhere).includes('CVE-A'), 'another project holds another version');
	const cargo = doc([{ ...finding('CVE-C', 'a'), dep: { ecosystem: 'cargo', coord: 'a', version: '1.0.0', manifestPaths: ['Cargo.lock'] } }], [{ ...unit('a', 'verified', { osv: T0 }), kind: 'cargo', purl: undefined }]);
	assert.deepEqual(resolved(cargo, after(behind.map(w => ({ ...w, ecosystem: 'npm' })))), ['CVE-C'], 'another ecosystem in the same folder');
	const member = { type: 'no-lockfile', ecosystem: 'npm', manifestPath: 'packages/web/package.json', unresolved: ['a'] };
	assert.deepEqual(notComparable(before, after([member])), ['CVE-A', 'CVE-B'], 'the lockfile of the workspace root is gone');
	assert.deepEqual(resolved({ ...before, warnings: [member] }, after([member])), ['CVE-A', 'CVE-B'], 'a project below that never had one');
	const other = doc([finding('CVE-A', 'a')], units); other.cve[0].dep.manifestPaths = ['api/package-lock.json'];
	assert.deepEqual(resolved(other, after(behind)), ['CVE-A'], 'another project');
	fs.rmSync(path.join(dir, 'package-lock.json'));
	assert.deepEqual(notComparable(before, after(note())), ['CVE-A', 'CVE-B']);
});
