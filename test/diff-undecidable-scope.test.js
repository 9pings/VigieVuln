'use strict';
// An undecidable advisory comparison (an `advisory-evidence` note, a coverage entry with `affectsAssessment`)
// leaves unknown only the findings it names: the same advisory (or an alias) on the same package (and target).
// A note about axios says nothing about an upgraded lodash.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { diffFindings } = require('../lib/findings/diff');
const { advisoryEvidenceDiagnostic } = require('../lib/scan/diagnostics');

const cve = (id, coord, version, extra = {}) => ({ id, severity: 'HIGH', aliases: [], ...extra,
	dep: { ecosystem: 'npm', coord, version, ...(extra.dep || {}) } });
const doc = (findings, extra = {}) => ({ schema: 'fad-findings/1', cve: findings, warnings: [], coverage: [], summary: { scanReliable: true }, ...extra });
// The note as 1.6 release candidates wrote it: "id · name@version" strings only.
const legacyNote = (...items) => ({ type: 'advisory-evidence', severity: 'info', affectsCompleteness: false, affectsAssessment: true, count: items.length,
	items: items.map(id => ({ id, detail: 'Available advisory data does not establish whether this version is affected.' })) });
const ids = list => list.map(f => `${f.id}@${f.dep.coord}@${f.dep.version}`).sort();

test('the note keeps structured fields beside its display string', () => {
	const note = advisoryEvidenceDiagnostic([{ id: 'GHSA-aaaa-bbbb-cccc', aliases: ['CVE-2026-1'], package: 'axios', version: '0.21.0', ecosystem: 'npm', reason: 'r' },
		{ id: 'CVE-2026-2', name: 'zod', version: '4.6.7', artifactTargetId: 'docker:sha256:1' }, { advisory: 'CVE-2026-3', name: 'pytest', version: '7.4.0' },
		{ id: 'CVE-2026-4', reason: 'GCVE source identity unavailable' }]);
	assert.deepEqual(note.items.map(i => i.id), ['GHSA-aaaa-bbbb-cccc · axios@0.21.0', 'CVE-2026-2 · zod@4.6.7', 'CVE-2026-3 · pytest@7.4.0', 'CVE-2026-4']);
	assert.deepEqual(note.items[0], { id: 'GHSA-aaaa-bbbb-cccc · axios@0.21.0', advisory: 'GHSA-aaaa-bbbb-cccc', aliases: ['CVE-2026-1'], package: 'axios', version: '0.21.0',
		ecosystem: 'npm', detail: 'r' });
	assert.equal(note.items[1].artifactTargetId, 'docker:sha256:1');
	assert.equal(note.items[2].advisory, 'CVE-2026-3');
	assert.deepEqual([note.items[3].advisory, note.items[3].package], ['CVE-2026-4', undefined]);
});

for (const [label, note] of [
	['a note written before (strings only)', legacyNote('CVE-2026-149493 · axios@0.21.0', 'CVE-2026-149495 · axios@0.21.0')],
	['a structured note', advisoryEvidenceDiagnostic([{ id: 'CVE-2026-149493', package: 'axios', version: '0.21.0' }, { id: 'CVE-2026-149495', package: 'axios', version: '0.21.0' }])],
]) {
	test(`${label} on axios does not stop the upgraded lodash from resolving`, () => {
		const axios = [cve('CVE-2021-3749', 'axios', '0.21.0'), cve('CVE-2026-149493', 'axios', '0.21.0')];
		const before = doc([...axios, cve('CVE-2020-8203', 'lodash', '4.17.15'), cve('CVE-2021-23337', 'lodash', '4.17.15')], { provenance: { notices: [note] } });
		const after = doc(axios, { provenance: { notices: [note] } });
		const d = diffFindings(before, after);
		assert.deepEqual(ids(d.cve.removed), ['CVE-2020-8203@lodash@4.17.15', 'CVE-2021-23337@lodash@4.17.15']);
		assert.deepEqual(d.cve.unassessed, []);
	});

	test(`${label}: the removal of a finding it names is not comparable, other findings of the package resolve`, () => {
		const before = doc([cve('CVE-2026-149493', 'axios', '0.21.0'), cve('CVE-2021-3749', 'axios', '0.21.0')], { provenance: { notices: [note] } });
		const after = doc([], { provenance: { notices: [note] } });
		const d = diffFindings(before, after);
		assert.deepEqual(ids(d.cve.unassessed), ['CVE-2026-149493@axios@0.21.0']);
		assert.deepEqual(ids(d.cve.removed), ['CVE-2021-3749@axios@0.21.0']);
	});
}

test('an alias of the advisory the note names is the same advisory', () => {
	const note = legacyNote('GHSA-jr5f-v2jv-69x6 · axios@0.21.0');
	const before = doc([cve('CVE-2025-27152', 'axios', '0.21.0', { aliases: ['GHSA-jr5f-v2jv-69x6'] })]);
	assert.deepEqual(ids(diffFindings(before, doc([], { warnings: [note] })).cve.unassessed), ['CVE-2025-27152@axios@0.21.0']);
	const structured = advisoryEvidenceDiagnostic([{ id: 'GHSA-zzzz-zzzz-zzzz', aliases: ['CVE-2025-27152'], package: 'axios', version: '0.21.0' }]);
	assert.deepEqual(ids(diffFindings(doc([cve('CVE-2025-27152', 'axios', '0.21.0')]), doc([], { warnings: [structured] })).cve.unassessed), ['CVE-2025-27152@axios@0.21.0']);
});

test('the version the note names: the package upgraded to it is not comparable, another version still installed resolves', () => {
	const note = legacyNote('CVE-2026-149493 · axios@1.0.0');
	// axios upgraded to 1.0.0, where the advisory cannot be decided: whether it is gone is unknown.
	const upgraded = diffFindings(doc([cve('CVE-2026-149493', 'axios', '0.21.0')]), doc([], { warnings: [note], freshness: { coordinates: [{ id: 'axios@1.0.0', ecosystem: 'npm' }] } }));
	assert.deepEqual(ids(upgraded.cve.unassessed), ['CVE-2026-149493@axios@0.21.0']);
	// axios 0.21.0 is still installed (another finding, or the checked table, shows it): the note about 1.0.0 does not concern it.
	const still = diffFindings(doc([cve('CVE-2026-149493', 'axios', '0.21.0'), cve('CVE-1', 'axios', '0.21.0')]),
		doc([cve('CVE-1', 'axios', '0.21.0')], { warnings: [note] }));
	assert.deepEqual(ids(still.cve.removed), ['CVE-2026-149493@axios@0.21.0']);
	assert.deepEqual(still.cve.unassessed, []);
});

test('package names compare as the sources write them: Maven coordinates, PyPI spelling, Go package URLs', () => {
	const cases = [
		['CVE-2024-47554 · commons-io:commons-io@2.7', cve('CVE-2024-47554', 'commons-io:commons-io', '2.7', { dep: { ecosystem: 'maven' } })],
		['CVE-2025-71176 · Py_Test@7.4.0', cve('CVE-2025-71176', 'py-test', '7.4.0', { dep: { ecosystem: 'pypi' } })],
		['GO-2024-0001 · pkg:golang/github.com/acme/lib/sub@v1.2.0', cve('GO-2024-0001', 'github.com/acme/lib', 'v1.2.0', { dep: { ecosystem: 'go', purl: 'pkg:golang/github.com/acme/lib/sub@v1.2.0' } })],
	];
	for (const [item, finding] of cases)
		assert.equal(diffFindings(doc([finding]), doc([], { warnings: [legacyNote(item)] })).cve.unassessed.length, 1, item);
});

test('a note item that names no package concerns its advisory on every package; a note without items, every finding', () => {
	const advisoryOnly = legacyNote('CVE-2026-4');
	const d = diffFindings(doc([cve('CVE-2026-4', 'a', '1'), cve('CVE-2026-5', 'a', '1')]), doc([], { warnings: [advisoryOnly] }));
	assert.deepEqual(ids(d.cve.unassessed), ['CVE-2026-4@a@1']);
	const bare = { type: 'advisory-evidence', severity: 'info', affectsAssessment: true, count: 3, message: 'm' };
	assert.equal(diffFindings(doc([cve('CVE-2026-5', 'a', '1')]), doc([], { warnings: [bare] })).cve.unassessed.length, 1);
});

test('a new finding is uncertain only when the baseline could not decide that advisory on that package', () => {
	const note = legacyNote('CVE-2026-149493 · axios@0.21.0');
	const d = diffFindings(doc([], { warnings: [note] }), doc([cve('CVE-2026-149493', 'axios', '0.21.0'), cve('CVE-2026-9', 'lodash', '4.17.21')]));
	assert.deepEqual(ids(d.cve.unassessedAdded), ['CVE-2026-149493@axios@0.21.0']);
	assert.deepEqual(ids(d.cve.added), ['CVE-2026-9@lodash@4.17.21']);
});

test('an undecidable comparison says nothing about end of life, deprecation or newer versions', () => {
	const eol = { product: 'nodejs', cycle: '14', status: 'eol', dep: { ecosystem: 'npm', coord: 'node', version: '14.0.0' } };
	const d = diffFindings(doc([], { eol: [eol] }), doc([], { eol: [], warnings: [legacyNote('CVE-2026-1 · axios@0.21.0')] }));
	assert.equal(d.eol.removed.length, 1);
	assert.equal(d.eol.unassessed.length, 0);
});

// Targets: a host or an image. A coverage entry blocks only the coordinates it concerns.
const target = 'docker:sha256:1';
const onTarget = (id, coord, version, extra = {}) => cve(id, coord, version, { ...extra, dep: { artifactTargetId: target, ...(extra.dep || {}) } });
const image = (coverage, extra = {}) => ({ artifacts: [{ id: target, kind: 'container-image', coverage, advisoryObservations: [] }], ...extra });
const completed = [{ collector: 'osv-application', capability: 'advisories', execution: 'completed', result: 'no-match' },
	{ collector: 'nvd', capability: 'advisories', execution: 'completed', result: 'no-match' }];

test('an undecidable product comparison of an image blocks that product and those advisories only', () => {
	const product = { collector: 'cve-record-image-product', capability: 'advisories', product: 'node', version: '22.24.0', execution: 'completed', result: 'indeterminate',
		unknown: 2, undecidableIds: ['CVE-2025-55130', 'CVE-2025-55131'], affectsAssessment: true, artifactTargetId: target };
	const node = extra => onTarget('CVE-2025-55130', 'node', '22.23.4', { source: 'CVEProject+nvd', dep: { ecosystem: 'binary', binaryEvidence: { product: 'node' }, ...extra } });
	const before = doc([onTarget('CVE-2026-137199', 'cross-spawn', '7.0.5', { source: 'nvd+osv' }), node(), onTarget('CVE-2025-1', 'node', '22.23.4', { source: 'CVEProject+nvd', dep: { ecosystem: 'binary' } })],
		image([...completed, { collector: 'native-cveproject', capability: 'advisories', execution: 'completed' }]));
	const after = doc([], image([...completed, { collector: 'native-cveproject', capability: 'advisories', execution: 'completed' }, product]));
	const d = diffFindings(before, after);
	assert.deepEqual(ids(d.cve.unassessed), ['CVE-2025-55130@node@22.23.4']);
	assert.deepEqual(ids(d.cve.removed), ['CVE-2025-1@node@22.23.4', 'CVE-2026-137199@cross-spawn@7.0.5']);
});

test('native comparisons of an image are scoped by the items of their note; without items the target stays blocked', () => {
	const native = { collector: 'native-comparisons', capability: 'sources', execution: 'completed', result: 'indeterminate', affectsCompleteness: false, affectsAssessment: true, count: 1, artifactTargetId: target };
	const note = { ...legacyNote('CVE-2026-31988 · yauzl@3.4.0'), artifactTargetId: target, capability: 'sources' };
	note.items[0].artifactTargetId = target;
	const before = doc([onTarget('CVE-2026-137199', 'cross-spawn', '7.0.5', { source: 'nvd+osv' }), onTarget('CVE-2026-31988', 'yauzl', '3.4.0', { source: 'osv' })], image(completed));
	const scoped = diffFindings(before, doc([], image([...completed, native], { warnings: [note] })));
	assert.deepEqual(ids(scoped.cve.unassessed), ['CVE-2026-31988@yauzl@3.4.0']);
	assert.deepEqual(ids(scoped.cve.removed), ['CVE-2026-137199@cross-spawn@7.0.5']);
	// The entry alone, with nothing saying what it concerns: every finding of that target.
	const unscoped = diffFindings(before, doc([], image([...completed, native])));
	assert.equal(unscoped.cve.unassessed.length, 2);
});

test('a note of one target does not concern another target', () => {
	const other = 'docker:sha256:2';
	const note = { ...legacyNote('CVE-2026-31988 · yauzl@3.4.0'), artifactTargetId: other };
	const before = doc([onTarget('CVE-2026-31988', 'yauzl', '3.4.0', { source: 'osv' })], image(completed));
	const after = doc([], { ...image(completed), warnings: [note] });
	after.artifacts.push({ id: other, kind: 'container-image', coverage: completed, advisoryObservations: [] });
	const d = diffFindings(before, after);
	assert.deepEqual(ids(d.cve.removed), ['CVE-2026-31988@yauzl@3.4.0']);
});

test('Freexian release evidence is read per advisory (its observations), not as a whole-target gap', () => {
	const freexian = { source: 'freexian-release-evidence', collector: 'freexian-release-evidence', capability: 'advisories', execution: 'completed', result: 'consulted',
		candidateCves: 3, checked: 3, resolved: 1, affectsCompleteness: false, affectsAssessment: true, artifactTargetId: target };
	const before = doc([onTarget('CVE-2026-1', 'curl', '7.0', { source: 'osv', dep: { ecosystem: 'system' } })], image([{ collector: 'system-osv', capability: 'advisories', execution: 'completed' }]));
	const after = doc([], image([{ collector: 'system-osv', capability: 'advisories', execution: 'completed' }, freexian]));
	assert.deepEqual(ids(diffFindings(before, after).cve.removed), ['CVE-2026-1@curl@7.0']);
});

// The reviewer's end-to-end case (third review, finding 1), on the documents of a real watch: lodash upgraded
// from 4.17.15 to 4.17.21 in a project whose axios 0.21.0 has six undecidable comparisons.
const fixture = name => JSON.parse(fs.readFileSync(path.join(__dirname, 'fixtures', 'watch-undecidable-note', name), 'utf8'));

test('real documents: the upgraded lodash resolves despite the undecidable axios comparisons', () => {
	const before = fixture('before.json'), after = fixture('after.json');
	assert.ok([...after.warnings, ...after.provenance.notices].some(n => n.type === 'advisory-evidence' && n.affectsAssessment), 'the document carries the note');
	const d = diffFindings(before, after);
	assert.deepEqual(ids(d.cve.removed), ['CVE-2020-28500@lodash@4.17.15', 'CVE-2020-8203@lodash@4.17.15', 'CVE-2021-23337@lodash@4.17.15']);
	assert.deepEqual(d.cve.unassessed, []);
});

test('real documents: a watch check resolves the lodash findings and alerts them as resolved', async t => {
	const store = require('../lib/watch/store'), { checkEntry } = require('../lib/watch/check');
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-watch-note-'));
	store.setRoot(path.join(dir, 'watch'));
	t.after(() => { store.setRoot(null); fs.rmSync(dir, { recursive: true, force: true }); });
	const settings = { name: 'q3', kind: 'project', source: dir, sourceType: 'directory', tags: [], watch: {}, level: 'low', mail: [], command: null,
		webhook: null, webhookFormat: 'json', hosted: false };
	store.writeSettings('project', 'q3', settings);
	const scan = d => async (s, { out }) => {
		fs.mkdirSync(out, { recursive: true });
		fs.writeFileSync(path.join(out, 'findings.json'), JSON.stringify(d));
		return { doc: d, inventory: null, collectedAt: new Date().toISOString(), incomplete: [], failure: null, log: path.join(out, 'check.log') };
	};
	const first = await checkEntry(settings, { notify: false, injected: { runScan: scan(fixture('before.json')) } });
	assert.equal(first.status, 'baseline');
	const second = await checkEntry(settings, { notify: false, injected: { runScan: scan(fixture('after.json')) } });
	assert.equal(second.complete, true);
	const resolved = second.events.filter(e => e.type === 'resolved').map(e => e.id).sort();
	assert.deepEqual(resolved, ['CVE-2020-28500', 'CVE-2020-8203', 'CVE-2021-23337']);
	const open = Object.values(store.readState('project', 'q3').alerted).map(f => f.id);
	for (const id of resolved) assert.ok(!open.includes(id), `${id} is no longer open`);
});
