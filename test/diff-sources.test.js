'use strict';
// What may resolve a finding: a source that did not take part never does (excluded by the options,
// not consulted); a limit shared by both documents (a source's permanent coverage note, a missing
// lockfile) does not stop a resolution that a complete scan establishes.
const { test } = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const { diffFindings, summarizeDiff } = require('../lib/findings/diff');
const { compareChecks } = require('../lib/watch/compare');

const finding = (id, coord, source, extra = {}) => ({ id, severity: 'HIGH', source, dep: { ecosystem: 'npm', coord, version: '1.0.0', ...extra.dep }, ...extra });
const doc = (cve, provenance = {}, extra = {}) => ({ schema: 'fad-findings/1', cve, eol: [], obsolete: [], outdated: [], licenses: [], warnings: [], coverage: [], provenance, ...extra });
const configured = (flags = {}) => ({ configuration: { osv: true, nvd: true, cveProject: true, gcve: true, packagistAudit: true, rubyAdvisories: true, ...flags } });

test('V1: a finding of an excluded source is not resolved when the source is left out', () => {
	const old = finding('GHSA-aaaa-bbbb-cccc', 'left-pad', 'osv');
	const d = diffFindings(doc([old], configured()), doc([], configured({ osv: false })));
	assert.deepStrictEqual(d.cve.removed, []);
	assert.deepStrictEqual(d.cve.unassessed, [old]);
	// The same exclusion through the data-source table (status "disabled").
	const table = diffFindings(doc([old], configured()), doc([], { dataSources: [{ id: 'osv', status: 'disabled' }] }));
	assert.deepStrictEqual(table.cve.unassessed, [old]);
	// Another source's exclusion does not concern it: OSV ran and no longer reports it.
	assert.deepStrictEqual(diffFindings(doc([old], configured()), doc([], configured({ nvd: false }))).cve.removed, [old]);
});

test('V1: a finding the baseline could not see (source excluded then) is not new', () => {
	const current = finding('CVE-2024-1111', 'x', 'CVEProject+nvd');
	const d = diffFindings(doc([], configured({ cveProject: false })), doc([current], configured()));
	assert.deepStrictEqual(d.cve.added, []);
	assert.deepStrictEqual(d.cve.unassessedAdded, [current]);
	assert.strictEqual(summarizeDiff(d).cve.addedProduction, 0);
});

test('V1: a system finding whose collector was excluded with -d (limit, not consulted) is not resolved', () => {
	const artifact = coverage => ({ id: 'host-1', kind: 'host', metadata: { acquisition: { kind: 'rootfs', source: '/srv/root' } }, coverage });
	const old = { id: 'CVE-2024-2222', severity: 'HIGH', source: 'alpine-tracker', dep: { ecosystem: 'system', manager: 'apk', coord: 'musl', version: '1', artifactTargetId: 'host-1' } };
	const inventory = { capability: 'inventory', collector: 'apk', execution: 'completed' };
	const before = doc([old], {}, { artifacts: [artifact([inventory, { capability: 'advisories', source: 'alpine-tracker', execution: 'completed' }])] });
	const excluded = { capability: 'advisories', source: 'alpine-tracker', execution: 'not-applicable', result: 'not-consulted', expected: false, kind: 'limit', affectsCompleteness: false };
	const d = diffFindings(before, doc([], {}, { artifacts: [artifact([inventory, excluded])] }));
	assert.deepStrictEqual(d.cve.removed, []);
	assert.deepStrictEqual(d.cve.unassessed, [old]);
	const ran = diffFindings(before, doc([], {}, { artifacts: [artifact([inventory, { capability: 'advisories', source: 'alpine-tracker', execution: 'completed' }])] }));
	assert.deepStrictEqual(ran.cve.removed, [old]);
});

test('F2: limits shared by both documents do not stop a resolution; a new limit stops what it concerns', () => {
	const limits = [{ source: 'GCVE', message: 'Partial source coverage: 6 GNA source(s) not collected.' },
		{ source: 'CVEProject', message: 'this dataset does not certify an exhaustive catalogue.' }];
	const noLock = { type: 'no-lockfile', kind: 'limit', manifestPath: 'package.json', message: 'no lockfile — best-effort: 3 pinned, 0 range(s) skipped' };
	const osvOnly = finding('GHSA-1111-2222-3333', 'a', 'osv+nvd'), fromGcve = finding('CVE-2024-3333', 'b', 'gcve+nvd');
	const before = doc([osvOnly, fromGcve], { ...configured(), sourceLimitations: limits }, { warnings: [noLock] });
	const same = diffFindings(before, doc([], { ...configured(), sourceLimitations: limits }, { warnings: [noLock] }));
	assert.deepStrictEqual(same.cve.unassessed, []);
	assert.strictEqual(same.cve.removed.length, 2);
	// A changed GCVE note concerns what GCVE detected, not the OSV finding.
	const changed = diffFindings(before, doc([], { ...configured(), sourceLimitations: [{ ...limits[0], message: 'Partial source coverage: 9 GNA source(s) not collected.' }, limits[1]] }, { warnings: [noLock] }));
	assert.deepStrictEqual(changed.cve.removed, [osvOnly]);
	assert.deepStrictEqual(changed.cve.unassessed, [fromGcve]);
	// A limit the baseline did not have (versions now unresolved) can explain a disappearance.
	const newLimit = diffFindings(before, doc([], { ...configured(), sourceLimitations: limits }, { warnings: [{ ...noLock, message: 'no lockfile — best-effort: 1 pinned, 2 range(s) skipped' }] }));
	assert.strictEqual(newLimit.cve.unassessed.length, 2);
	// A failure always does.
	const failed = diffFindings(before, doc([], { ...configured(), sourceLimitations: limits }, { warnings: [noLock, { type: 'source-unavailable', kind: 'failure', source: 'osv', message: 'OSV unreachable' }] }));
	assert.strictEqual(failed.cve.unassessed.length, 2);
});

test('F2: a real complete online scan resolves the upgraded package (diff and watch)', () => {
	const dir = path.join(__dirname, 'fixtures', 'watch-real');
	const before = JSON.parse(fs.readFileSync(path.join(dir, 'before.findings.json'), 'utf8'));
	const after = JSON.parse(fs.readFileSync(path.join(dir, 'after.findings.json'), 'utf8'));
	assert.ok(before.provenance.sourceLimitations.length && after.summary.scanReliable, 'fixture: complete scan with source limitations');
	const d = diffFindings(before, after);
	assert.deepStrictEqual(d.cve.unassessed, []);
	assert.deepStrictEqual(d.cve.removed.map(f => f.dep.coord), ['lodash', 'lodash', 'lodash', 'lodash', 'lodash']);
	// The watch: the baseline follows lodash; the complete check after the upgrade resolves it.
	const first = compareChecks({ previous: null, current: before, level: 'high', complete: true, baseline: true });
	const second = compareChecks({ previous: before, current: after, alerted: first.alerted, level: 'high', complete: true });
	const resolved = second.events.filter(e => e.type === 'resolved').map(e => e.id).sort();
	assert.ok(resolved.includes('CVE-2020-8203') && resolved.includes('CVE-2021-23337'), JSON.stringify(resolved));
	// Still followed: only what 4.17.21 itself is affected by.
	const stillOpen = after.cve.filter(f => f.dep.coord === 'lodash' && ['HIGH', 'CRITICAL'].includes(f.severity)).map(f => f.id).sort();
	assert.deepStrictEqual(Object.values(second.alerted).filter(a => a.package === 'lodash').map(a => a.id).sort(), stillOpen);
});

test('V8: end of life reached on a second target is added, not unchanged', () => {
	const host = (id, source) => ({ id, kind: 'rootfs', metadata: { acquisition: { kind: 'rootfs-directory', source }, hostname: source }, coverage: [] });
	const eol = target => ({ product: 'Node.js', cycle: '18', eol: '2025-04-30', status: 'eol', dep: { ecosystem: 'runtime', coord: 'nodejs', version: '18.20.0', artifactTargetId: target } });
	const before = doc([], {}, { artifacts: [host('a1', 'A'), host('b1', 'B')], eol: [eol('a1')] });
	const after = doc([], {}, { artifacts: [host('a1', 'A'), host('b1', 'B')], eol: [eol('a1'), eol('b1')] });
	const d = diffFindings(before, after);
	assert.deepStrictEqual(d.eol.added.map(e => e.dep.artifactTargetId), ['b1']);
	assert.deepStrictEqual(d.eol.unchanged.map(e => e.dep.artifactTargetId), ['a1']);
	// A host whose id changed with its packages (paired by role) keeps its end of life unchanged.
	const moved = doc([], {}, { artifacts: [host('a2', 'A'), host('b1', 'B')], eol: [eol('a2')] });
	const m = diffFindings(before, moved);
	assert.deepStrictEqual([m.eol.added.length, m.eol.removed.length, m.eol.unchanged.length], [0, 0, 1]);
});
