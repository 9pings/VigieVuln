'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { compareChecks, openFindings, carryForward } = require('../lib/watch/compare');

const finding = (id, coord, version, severity, extra = {}) => ({ id, severity, cvss: { CRITICAL: 9.8, HIGH: 7.5, MEDIUM: 5.0, LOW: 2.0 }[severity] ?? null,
	kev: false, fixVersion: null, references: [], aliases: [], ...extra,
	dep: { ecosystem: 'npm', coord, version, scope: 'runtime', isDev: false, provenance: 'lockfile', ...(extra.dep || {}) } });
const doc = (cve, extra = {}) => ({ schema: 'fad-findings/1', cve, summary: { scanReliable: true }, warnings: [], coverage: [], ...extra });
const run = (previous, current, alerted, options = {}) => compareChecks({ previous, current, alerted, level: 'high', complete: true, ...options });
const types = result => result.events.map(e => `${e.type}:${e.id}`).sort();

test('the first check is a silent baseline of the findings at or above the level', () => {
	const first = doc([finding('CVE-1', 'a', '1', 'CRITICAL'), finding('CVE-2', 'b', '1', 'MEDIUM'), finding('CVE-3', 'c', '1', 'LOW', { kev: true })]);
	const r = compareChecks({ previous: null, current: first, level: 'high', baseline: true });
	assert.deepEqual(r.events, []);
	assert.deepEqual(Object.values(r.alerted).map(f => f.id).sort(), ['CVE-1', 'CVE-3'], 'KEV is at every level');
});

test('new, worse, fix available; an upgrade that keeps the advisory open is not new', () => {
	const before = doc([finding('CVE-1', 'a', '1', 'HIGH'), finding('CVE-2', 'b', '1', 'MEDIUM'), finding('CVE-3', 'c', '1', 'HIGH'), finding('CVE-4', 'd', '1', 'HIGH')]);
	const base = compareChecks({ current: before, baseline: true, level: 'high' }).alerted;
	const after = doc([finding('CVE-1', 'a', '2', 'HIGH'), finding('CVE-2', 'b', '1', 'HIGH'), finding('CVE-3', 'c', '1', 'HIGH', { fixVersion: '1.1' }),
		finding('CVE-4', 'd', '1', 'HIGH', { kev: true }), finding('CVE-5', 'e', '1', 'CRITICAL'), finding('CVE-6', 'f', '1', 'LOW'),
		finding('CVE-7', 'g', '1', 'CRITICAL', { dep: { isDev: true, scope: 'dev' } }), finding('CVE-8', 'h', '1', 'CRITICAL', { suppressed: true })]);
	const r = run(before, after, base);
	assert.deepEqual(types(r), ['fix-available:CVE-3', 'new:CVE-5', 'worse:CVE-2', 'worse:CVE-4']);
	const fix = r.events.find(e => e.type === 'fix-available');
	assert.equal(fix.fixedIn, '1.1'); assert.equal(fix.previous.fixedIn, null);
	assert.equal(r.events.find(e => e.id === 'CVE-5').link, 'https://osv.dev/vulnerability/CVE-5', 'not a CVE number: the OSV page');
	// Checked again unchanged: nothing.
	assert.deepEqual(run(after, after, r.alerted).events, []);
});

test('resolved only when the check is complete and the diff counts it removed', () => {
	const before = doc([finding('CVE-1', 'a', '1', 'CRITICAL'), finding('CVE-2', 'b', '1', 'HIGH')]);
	const base = compareChecks({ current: before, baseline: true, level: 'high' }).alerted;
	const after = doc([finding('CVE-2', 'b', '1', 'HIGH')]);
	assert.deepEqual(types(run(before, after, base)), ['resolved:CVE-1']);
	const partial = run(before, after, base, { complete: false });
	assert.deepEqual(partial.events, []);
	assert.equal(Object.keys(partial.alerted).length, 2, 'kept until a complete check settles it');
	// The next base carries the finding the incomplete check did not show; a complete check settles it.
	const carried = carryForward(before, after, partial.alerted);
	assert.deepEqual(carried.cve.map(f => f.id), ['CVE-2', 'CVE-1']);
	assert.deepEqual(types(run(carried, after, partial.alerted)), ['resolved:CVE-1']);
	assert.equal(carryForward(before, before, base), before, 'nothing to carry: the check itself');
	// A source that failed for the package keeps it unassessed, even when the report says complete.
	const gap = doc([finding('CVE-2', 'b', '1', 'HIGH')], { warnings: [{ type: 'source-unavailable', message: 'OSV down' }] });
	assert.deepEqual(run(before, gap, base).events, []);
	// Still present under the level: not resolved, no longer followed.
	const lower = doc([finding('CVE-1', 'a', '1', 'MEDIUM'), finding('CVE-2', 'b', '1', 'HIGH')]);
	const r = run(before, lower, base);
	assert.deepEqual(r.events, []); assert.equal(Object.keys(r.alerted).length, 1);
});

test('kev level alerts only known exploited and malicious findings', () => {
	const before = doc([]);
	const after = doc([finding('CVE-1', 'a', '1', 'CRITICAL'), finding('CVE-2', 'b', '1', 'LOW', { kev: true }), finding('MAL-1', 'c', '1', 'UNKNOWN', { malicious: true })]);
	assert.deepEqual(types(run(before, after, {}, { level: 'kev' })), ['new:CVE-2', 'new:MAL-1']);
});

test('a host whose id changed with its packages is the same target', () => {
	// The checks that establish absence: the package database read and the advisory source consulted.
	const artifact = (id, coverage = [{ capability: 'inventory', collector: 'dpkg', execution: 'completed' }, { capability: 'advisories', collector: 'system-osv', execution: 'completed' }]) =>
		({ id, kind: 'rootfs', metadata: { acquisition: { kind: 'rootfs-directory', source: '/' } }, coverage });
	const sys = (id, version, fix) => finding('CVE-1', 'openssl', version, 'HIGH', { fixVersion: fix, dep: { ecosystem: 'system', artifactTargetId: id, packageType: 'deb', manager: 'dpkg', distribution: { id: 'debian', versionId: '12' } } });
	const before = doc([sys('rootfs-inventory:sha256:a', '3.0.1', null)], { artifacts: [artifact('rootfs-inventory:sha256:a')] });
	const after = doc([sys('rootfs-inventory:sha256:b', '3.0.2', '3.0.3')], { artifacts: [artifact('rootfs-inventory:sha256:b')] });
	const base = compareChecks({ current: before, baseline: true, level: 'high' }).alerted;
	const r = run(before, after, base);
	assert.deepEqual(types(r), ['fix-available:CVE-1']);
	assert.equal(r.events[0].ecosystem, 'deb'); assert.equal(r.events[0].distribution, 'debian 12'); assert.equal(r.events[0].target, 'host');
	const gone = doc([], { artifacts: [artifact('rootfs-inventory:sha256:c')] });
	assert.deepEqual(types(run(after, gone, r.alerted)), ['resolved:CVE-1']);
	// Not shown by an incomplete check: carried on the host's current id, resolved by the next complete check.
	const partial = run(after, gone, r.alerted, { complete: false });
	const carried = carryForward(after, gone, partial.alerted);
	assert.deepEqual(carried.cve.map(f => f.dep.artifactTargetId), ['rootfs-inventory:sha256:c']);
	assert.deepEqual(types(run(carried, doc([], { artifacts: [artifact('rootfs-inventory:sha256:d')] }), partial.alerted)), ['resolved:CVE-1']);
	// Without the advisory source having answered for the host, absence proves nothing.
	const unanswered = doc([], { artifacts: [artifact('rootfs-inventory:sha256:c', [{ capability: 'inventory', collector: 'dpkg', execution: 'completed' }])] });
	assert.deepEqual(run(after, unanswered, r.alerted).events, []);
	assert.equal(openFindings(after).open.size, 1);
});

test('images are told apart by registry, repository, tag and platform, never by their order', () => {
	const coverage = [{ capability: 'inventory', collector: 'dpkg', execution: 'completed' }, { capability: 'advisories', collector: 'system-osv', execution: 'completed' }];
	const image = (id, reference) => ({ id, kind: 'image', coverage, metadata: { tags: [reference], platform: { os: 'linux', architecture: 'amd64' }, acquisition: { kind: 'registry', reference } } });
	const hit = (id, target) => finding(id, 'openssl', '3.0.1', 'HIGH', { dep: { ecosystem: 'system', artifactTargetId: target, packageType: 'deb', manager: 'dpkg' } });
	const one = 'one.example/team/app:1', two = 'two.example/team/app:1';
	const before = doc([hit('CVE-1', 'image:a'), hit('CVE-2', 'image:b')], { artifacts: [image('image:a', one), image('image:b', two)] });
	// Collected again in the other order, with new content-derived ids.
	const after = doc([hit('CVE-2', 'image:c'), hit('CVE-1', 'image:d')], { artifacts: [image('image:c', two), image('image:d', one)] });
	const base = compareChecks({ current: before, baseline: true, level: 'high' }).alerted;
	assert.deepEqual(run(before, after, base).events, []);
	// The label shown keeps no registry.
	assert.deepEqual([...openFindings(after).open.values()].map(f => f.target).sort(), ['team/app:1', 'team/app:1']);
	// Gone from one registry's image only: that one is resolved.
	const fixed = doc([hit('CVE-2', 'image:e')], { artifacts: [image('image:e', two), image('image:f', one)] });
	assert.deepEqual(types(run(before, fixed, base)), ['resolved:CVE-1']);
});

test('V7: two targets sharing a role: a removed finding is resolved, an unchanged one stays quiet across id changes', () => {
	// Two partitions of one disk image: same kind, source and platform; their ids derive from their content.
	const part = (id, partition) => ({ id, kind: 'rootfs', metadata: { source: '/srv/vm.qcow2', platform: { os: 'linux', architecture: 'amd64' }, partition,
		acquisition: { kind: 'vm-disk', source: '/srv/vm.qcow2' } }, coverage: [{ capability: 'advisories', collector: 'osv-application', execution: 'completed' }] });
	const on = (target, id, coord) => finding(id, coord, '1', 'CRITICAL', { source: 'osv', dep: { ecosystem: 'npm', artifactTargetId: target } });
	const before = doc([on('p1-a', 'CVE-1', 'x'), on('p2-a', 'CVE-2', 'y')], { artifacts: [part('p1-a', 1), part('p2-a', 2)] });
	const base = compareChecks({ current: before, baseline: true, level: 'high' }).alerted;
	// The packages of partition 1 changed (new id), CVE-1 is gone; CVE-2 is still on partition 2.
	const after = doc([on('p2-a', 'CVE-2', 'y')], { artifacts: [part('p1-b', 1), part('p2-a', 2)] });
	const r = run(before, after, base);
	assert.deepEqual(types(r), ['resolved:CVE-1']);
	assert.deepEqual(Object.values(r.alerted).map(f => f.id), ['CVE-2']);
	// Partition 2's content changes too: still the same followed finding, nothing new.
	const later = doc([on('p2-b', 'CVE-2', 'y')], { artifacts: [part('p1-b', 1), part('p2-b', 2)] });
	assert.deepEqual(run(after, later, r.alerted).events, []);
	// Nothing tells them apart but their ids (role@id keys): the removal is still resolved (it was keyed role@role@id).
	const bare = (id) => ({ ...part(id, null), metadata: { ...part(id, null).metadata, partition: undefined } });
	const b1 = doc([on('t1', 'CVE-1', 'x'), on('t2', 'CVE-2', 'y')], { artifacts: [bare('t1'), bare('t2')] });
	const b2 = doc([on('t2', 'CVE-2', 'y')], { artifacts: [bare('t1'), bare('t2')] });
	assert.deepEqual(types(run(b1, b2, compareChecks({ current: b1, baseline: true, level: 'high' }).alerted)), ['resolved:CVE-1']);
});

test('F6: an incomplete check that lost KEV, a rating or a fix does not make them news at the next complete check', () => {
	const full = doc([finding('CVE-1', 'a', '1', 'CRITICAL', { kev: true, fixVersion: '1.1' })]);
	const base = compareChecks({ current: full, baseline: true, level: 'high' }).alerted;
	// KEV and the fix came from sources this check could not reach.
	const partial = doc([finding('CVE-1', 'a', '1', 'HIGH')]);
	const r1 = run(full, partial, base, { complete: false });
	assert.deepEqual(r1.events, []);
	const r2 = run(partial, full, r1.alerted);
	assert.deepEqual(r2.events, [], 'neither worse nor fix-available');
	// A complete check that establishes a lower rating records it.
	const lower = run(full, partial, base);
	assert.equal(Object.values(lower.alerted)[0].kev, false);
});

test('F6: an advisory whose main id changes (GHSA, then the CVE with the GHSA as alias) is neither new nor resolved', () => {
	const ghsa = doc([finding('GHSA-aaaa-bbbb-cccc', 'a', '1', 'HIGH', { aliases: [] })]);
	const base = compareChecks({ current: ghsa, baseline: true, level: 'high' }).alerted;
	const cve = doc([finding('CVE-2026-1234', 'a', '1', 'HIGH', { aliases: ['GHSA-aaaa-bbbb-cccc'] })]);
	const r = run(ghsa, cve, base);
	assert.deepEqual(r.events, []);
	assert.deepEqual(Object.values(r.alerted).map(f => f.id), ['CVE-2026-1234']);
	// Two distinct advisories open together stay two.
	const both = doc([finding('GHSA-aaaa-bbbb-cccc', 'a', '1', 'HIGH'), finding('CVE-2026-9999', 'a', '1', 'HIGH')]);
	assert.deepEqual(types(run(ghsa, both, base)), ['new:CVE-2026-9999']);
});

test('at level low, an unrated finding alerts (it is not taken for harmless); above, it waits for a rating', () => {
	const unrated = doc([finding('CVE-2026-7', 'u', '1', 'UNKNOWN')]);
	const base = doc([]);
	assert.deepEqual(types(compareChecks({ previous: base, current: unrated, alerted: {}, level: 'low', complete: true })), ['new:CVE-2026-7']);
	assert.deepEqual(compareChecks({ previous: base, current: unrated, alerted: {}, level: 'medium', complete: true }).events, []);
	const { buildDelta } = require('../lib/reports/delta');
	assert.deepEqual(buildDelta(base, unrated, { level: 'low' }).events.map(e => e.type), ['new']);
});

// Third review, finding 13: what was known is merged, and a renamed advisory matched, before the level test.
test('R13: an incomplete check that drops a finding under the level keeps it followed; the next complete check is silent', () => {
	const high = doc([finding('CVE-2026-50', 'a', '1', 'HIGH')]);
	const base = compareChecks({ current: high, baseline: true, level: 'high' }).alerted;
	// The source of the rating did not answer: the finding is unrated in this incomplete check.
	const unrated = doc([finding('CVE-2026-50', 'a', '1', 'UNKNOWN')]);
	const partial = run(high, unrated, base, { complete: false });
	assert.deepEqual(partial.events, []);
	assert.equal(Object.values(partial.alerted)[0]?.severity, 'HIGH', 'the known rating is kept');
	const again = run(unrated, high, partial.alerted);
	assert.deepEqual(again.events, [], 'not "worse": it was high all along');
});

test('R13: a renamed advisory that falls under the level is not resolved', () => {
	const ghsa = doc([finding('GHSA-aaaa-bbbb-cccc', 'a', '1', 'HIGH')]);
	const base = compareChecks({ current: ghsa, baseline: true, level: 'high' }).alerted;
	const cve = doc([finding('CVE-2026-1234', 'a', '1', 'MEDIUM', { aliases: ['GHSA-aaaa-bbbb-cccc'] })]);
	const r = run(ghsa, cve, base);
	assert.deepEqual(types(r), [], 'still reported under another id and a lower rating: not resolved');
	// An incomplete check: the renamed finding stays followed with what was known.
	const partial = run(ghsa, cve, base, { complete: false });
	assert.deepEqual(types(partial), []);
	assert.deepEqual(Object.values(partial.alerted).map(f => [f.id, f.severity]), [['CVE-2026-1234', 'HIGH']]);
});

test('R1: an undecidable comparison noted on a host blocks its advisory there, whatever the host id became', () => {
	const artifact = id => ({ id, kind: 'rootfs', metadata: { acquisition: { kind: 'rootfs-directory', source: '/' } },
		coverage: [{ capability: 'inventory', collector: 'dpkg', execution: 'completed' }, { capability: 'advisories', collector: 'system-osv', execution: 'completed' }] });
	const sys = (id, cve, pkg) => finding(cve, pkg, '1.0', 'HIGH', { source: 'osv', dep: { ecosystem: 'system', artifactTargetId: id, packageType: 'deb', manager: 'dpkg' } });
	const before = doc([sys('rootfs-inventory:sha256:a', 'CVE-1', 'openssl'), sys('rootfs-inventory:sha256:a', 'CVE-2', 'curl')], { artifacts: [artifact('rootfs-inventory:sha256:a')] });
	const base = compareChecks({ current: before, baseline: true, level: 'high' }).alerted;
	const note = { type: 'advisory-evidence', severity: 'info', affectsAssessment: true, artifactTargetId: 'rootfs-inventory:sha256:b', count: 1,
		items: [{ id: 'CVE-1 · openssl@1.0', advisory: 'CVE-1', package: 'openssl', version: '1.0', artifactTargetId: 'rootfs-inventory:sha256:b' }] };
	const after = doc([], { artifacts: [artifact('rootfs-inventory:sha256:b')], warnings: [note], provenance: { notices: [note] } });
	assert.deepEqual(types(run(before, after, base)), ['resolved:CVE-2'], 'CVE-1 cannot be decided on that host: not resolved');
});
