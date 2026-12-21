'use strict';
// The report model (vigievuln-report-model/1), the severity scale and the template loader shared by every
// rendering of the new HTML report, the delta page, the status page and the alerts.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { buildFindings } = require('../lib/reports/json-export');
const { buildReportModel } = require('../lib/reports/model');
const { loadTemplate } = require('../lib/reports/templates');
const S = require('../lib/reports/html/app/severity.js');

test('the model keeps one lane per family and counts the production findings of the document', () => {
	const payload = require('./fixtures/report-payload/full')('en');
	payload.licenseResults = null; // presentation-only license entries in this fixture
	const doc = buildFindings(payload);
	const { core, details } = buildReportModel([doc]);
	assert.equal(core.schema, 'vigievuln-report-model/1');
	assert.ok(core.targets.length > 0);
	for (const t of core.targets) assert.ok(['source', 'system'].includes(t.lane));
	// Every production finding counted in a lane is an occurrence of the columnar table.
	const prod = core.F.st.filter(s => s === 0).length;
	assert.equal(core.lanes.source.findings + core.lanes.system.findings, prod);
	assert.equal(core.F.n, core.F.a.length);
	assert.ok(details.adv.length > 0 && details.adv.length <= core.F.n);
	assert.equal(details.scans.length, 1);
});

test('severity scale: gauge marks, the words of the maintainer, KEV radioactive, ASCII fallbacks', () => {
	assert.equal(S.text('CRITICAL', 'fr'), '█ Critique');
	assert.equal(S.text('HIGH', 'fr'), '▆ Majeure');
	assert.equal(S.text('MEDIUM', 'en'), '▄ Medium');
	assert.equal(S.text('LOW', 'en', { ascii: true }), '[#---] Low');
	assert.equal(S.text('UNKNOWN', 'fr', { ascii: true }), '[?] Non notée');
	assert.equal(S.text('kev', 'fr'), '\u2622\uFE0E KEV');
	assert.equal(S.text('kev', 'fr', { ascii: true }), '[KEV]');
	assert.equal(S.text('eol', 'en'), '\u231B EOL');
	assert.equal(S.text('mal', 'fr'), '\u2623\uFE0E Contaminé');
	assert.deepEqual(S.WORDS.en, ['Critical', 'High', 'Medium', 'Low', 'Unrated']);
	// Critical is the same black badge in both themes, with a red border and red ink.
	const light = S.SETS.final.pills('light')(S.SETS.final.colors.light)[0], dark = S.SETS.final.pills('dark')(S.SETS.final.colors.dark)[0];
	assert.equal(light.bg, dark.bg); assert.equal(light.ink, dark.ink);
	assert.equal(S.SETS.final.colors.dark[0], '#1d1d21');
});

test('templates: the default and the example load; the rejected example gives exactly its errors', () => {
	assert.equal(loadTemplate(null, {}, 'fr').ok, true);
	const example = loadTemplate(path.join(__dirname, '../lib/reports/templates/builtin/atelier-exemple'), { client: 'X' }, 'fr');
	assert.equal(example.ok, true, example.errors.join('\n'));
	const dir = path.join(__dirname, 'fixtures/report-templates/rejected-example');
	const rejected = loadTemplate(dir, {}, 'fr');
	assert.equal(rejected.ok, false);
	const expected = fs.readFileSync(path.join(dir, 'validation-output.txt'), 'utf8').split('\n');
	assert.deepEqual(rejected.errors.map(e => 'error    ' + e), expected.filter(l => l.startsWith('error')));
	assert.deepEqual(rejected.warnings.map(e => 'warning  ' + e), expected.filter(l => l.startsWith('warning')));
	assert.equal(rejected.errors.length, 11);
	// A refused template brings nothing: no brand, default tokens.
	assert.deepEqual(rejected.brand, {});
});

test('several documents: a target named like its document is not prefixed with the same name twice', () => {
	const doc = (name, owner = name) => ({ schema: 'fad-findings/1', generatedAt: '2026-12-01T00:00:00Z', project: { name }, artifacts: [{ id: 'a1', kind: 'image', metadata: { reference: owner } }],
		remediation: { owners: [{ id: 'o1', kind: 'image', name: owner, artifactTargetId: 'a1' }, { id: 'o2', kind: 'project', name: 'web', location: 'web' }] }, dependencies: [], summary: {} });
	const labels = ['nginx:1.24.0', 'host-a'];
	const { core } = buildReportModel([doc('nginx:1.24.0'), doc('host-a', 'debian:12')], { labels, prefixes: labels.map(l => l + ' · ') });
	assert.deepEqual(core.targets.map(t => t.name), ['nginx:1.24.0', 'nginx:1.24.0 · web', 'host-a · debian:12', 'host-a · web']);
	assert.equal(core.title, 'nginx:1.24.0, host-a');
});
