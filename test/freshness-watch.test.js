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
