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

test('severity scale: the level of a whole target is the signal gauge, filled up to the level and named', () => {
	const filled = svg => (svg.match(/<path d="[^"]+"\/>/g) || []).length, faint = svg => (svg.match(/opacity="\.3"/g) || []).length;
	assert.deepEqual([0, 1, 2, 3, 4, null].map(l => [filled(S.gauge(l, 'x')), faint(S.gauge(l, 'x'))]), [[4, 0], [3, 1], [2, 2], [1, 3], [0, 4], [0, 4]]);
	const g = S.gauge('CRITICAL', 'Niveau : critique');
	assert.match(g, /^<svg class="gauge gc-0" viewBox="0 0 12 12" role="img" aria-label="Niveau : critique"><title>Niveau : critique<\/title>/);
	assert.match(S.gauge(1, 'a"<b>'), /aria-label="a&#34;&#60;b&#62;"><title>a&#34;&#60;b&#62;<\/title>/, 'the label is escaped');
	assert.doesNotMatch(g, /\u{1F4A3}/u, 'no emoji in a level');
});

test('severity scale: emoji signs, the words of the maintainer, ASCII fallbacks per language', () => {
	// The same Unicode characters everywhere, with the emoji variation selector where the character has a text form.
	assert.equal(S.text('CRITICAL', 'fr'), '\u{1F4A3} Critique');
	assert.equal(S.text('HIGH', 'fr'), '\u{1F6A8} Majeure');
	assert.equal(S.text('MEDIUM', 'en'), '\u26A0\uFE0F Medium');
	assert.equal(S.text('LOW', 'en'), '\u{1F514} Low');
	assert.equal(S.text('UNKNOWN', 'fr'), '\u2139\uFE0F Non notée');
	assert.equal(S.text('kev', 'fr'), '\u2620\uFE0F KEV');
	assert.equal(S.text('eol', 'en'), '\u{1FAA6} EOL');
	assert.equal(S.text('mal', 'fr'), '\u2623\uFE0F Contaminé');
	assert.deepEqual([0, 1, 2, 3, 4, 'kev', 'mal', 'eol'].map(l => S.mark(l)).join(' '), '💣 🚨 ⚠️ 🔔 ℹ️ ☠️ ☣️ 🪦');
	// ASCII: the forms of each language for the levels, the same for the signals.
	assert.deepEqual([0, 1, 2, 3, 4].map(l => S.mark(l, { ascii: true, lang: 'fr' })), ['[CRIT]', '[MAJ]', '[MOD]', '[MIN]', '[INFO]']);
	assert.deepEqual([0, 1, 2, 3, 4].map(l => S.mark(l, { ascii: true, lang: 'en' })), ['[CRIT]', '[HIGH]', '[MED]', '[LOW]', '[INFO]']);
	assert.equal(S.text('LOW', 'en', { ascii: true }), '[LOW] Low');
	assert.equal(S.text('UNKNOWN', 'fr', { ascii: true }), '[INFO] Non notée');
	assert.equal(S.text('HIGH', 'fr', { ascii: true }), '[MAJ] Majeure');
	assert.equal(S.text('kev', 'fr', { ascii: true }), '[KEV]');
	assert.equal(S.text('eol', 'fr', { ascii: true }), '[EOL]');
	assert.equal(S.text('mal', 'en', { ascii: true }), '[MAL] Malicious');
	// The signs the embedded font draws: exactly these eight characters.
	assert.deepEqual(S.SIGNS.map(c => c.codePointAt(0).toString(16)), ['1f4a3', '1f6a8', '26a0', '1f514', '2139', '2620', '2623', '1faa6']);
	assert.deepEqual(S.WORDS.en, ['Critical', 'High', 'Medium', 'Low', 'Unrated']);
	// Critical is the same black badge in both themes, with a red border and red ink.
	const light = S.SETS.final.pills('light')(S.SETS.final.colors.light)[0], dark = S.SETS.final.pills('dark')(S.SETS.final.colors.dark)[0];
	assert.equal(light.bg, dark.bg); assert.equal(light.ink, dark.ink);
	assert.equal(S.SETS.final.colors.dark[0], '#1d1d21');
	// Charts and bars: no outline of its own for critical; on a dark surface it is lifted so that it stays visible.
	assert.equal(S.SETS.final.barStroke, undefined);
	assert.equal(S.SETS.final.chartColors.light[0], '#1d1d21');
	assert.notEqual(S.SETS.final.chartColors.dark[0], '#1d1d21');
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

test('a collected host: its lockfile packages are named as packages, its projects and the host by their names', () => {
	// What `system collect /` writes: lockfile occurrences keyed by file (lib/cli-collect.js), a project found on the
	// host without a name of its own, the host name of the live system.
	const id = 'rootfs-inventory:sha256:abc', key = k => JSON.stringify(k);
	const npm = { ecosystem: 'npm', namespace: '', name: 'minimist', version: '1.2.5', scope: 'transitive', provenance: 'lockfile', artifactTargetId: id,
		manifestPath: 'srv/shop/yarn.lock', artifactPath: 'srv/shop/yarn.lock', coordKey: `artifact:${id}:${key(['lockfile', 'srv/shop/yarn.lock', 'npm', '', 'minimist', '1.2.5', false])}`, systemApplicationIds: [`${id}:project:srv/shop`] };
	const maven = { ...npm, ecosystem: 'maven', namespace: 'org.yaml', name: 'snakeyaml', version: '1.30', manifestPath: 'srv/api/pom.xml', artifactPath: 'srv/api/pom.xml',
		coordKey: `artifact:${id}:${key(['lockfile', 'srv/api/pom.xml', 'maven', 'org.yaml', 'snakeyaml', '1.30', false])}`, systemApplicationIds: [`${id}:project:srv/api`] };
	const app = dir => ({ id: `${id}:project:${dir}`, type: 'project', root: dir, scanContext: 'installation', evidence: [] });
	const artifact = { id, kind: 'rootfs', metadata: { source: '/', hostname: 'web01', systemApplications: { applications: [app('srv/shop'), app('srv/api')],
		inventory: [{ id: `${id}:project:srv/shop:project`, applicationId: `${id}:project:srv/shop`, kind: 'project', path: 'srv/shop', name: 'shop-web' }], relations: [] } } };
	const plan = require('../lib/findings/remediation-plan').buildRemediationPlan({ projectInfo: { artifacts: [artifact] }, artifacts: [artifact],
		cveMatches: [{ dep: npm, cve: { id: 'CVE-2021-44906', severity: 'CRITICAL', fixVersion: '1.2.6' } }, { dep: maven, cve: { id: 'CVE-2022-1471', severity: 'HIGH', fixVersion: '2.0' } }] });
	assert.deepEqual(plan.owners.map(o => o.name).sort(), ['api', 'shop-web', 'web01']);
	const outdated = [{ latest: '1.2.8', dep: { ecosystem: 'npm', coord: 'minimist', version: '1.2.5', artifactTargetId: id, systemApplicationIds: [`${id}:project:srv/shop`], manifestPaths: ['srv/shop/yarn.lock'] } }];
	const doc = { schema: 'fad-findings/1', generatedAt: '2026-12-24T00:00:00Z', project: { name: 'host.json' }, artifacts: [artifact], remediation: plan, outdated, dependencies: [], summary: {} };
	const { core } = buildReportModel([doc]);
	assert.deepEqual(core.actions.map(a => a.comp).sort(), ['minimist', 'org.yaml:snakeyaml']);
	assert.deepEqual(core.targets.map(t => t.name).sort(), ['api', 'shop-web', 'web01']);
	// Its maintenance (outdated, obsolete, end of life) is the project's, not the host's.
	assert.deepEqual(core.maintenance.filter(m => m.type === 'outdated').map(m => core.targets[m.t].name), ['shop-web']);
});
