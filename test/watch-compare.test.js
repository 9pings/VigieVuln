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
