'use strict';
// The report cuts no result: every finding keeps its texts and is reachable, whatever their number. Data go through the
// production entry point (generateHtmlReport of a scan payload), never through a list the test consolidated itself.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const zlib = require('node:zlib');
const { generateHtmlReport, renderHtml } = require('../lib/reports/html');
const { buildFindings } = require('../lib/reports/json-export');
const { makeDepRecord } = require('../lib/inventory/dep-record');
const { declaredRelation } = require('../lib/reports/model/attribution');
const R = require('../lib/reports/html/app/render');
const X = require('../lib/reports/html/app/dispatch');

const FILE = '/src/pom.xml';
const projectInfo = { name: 'demo', src: '/src', generatedAt: '2026-12-29T08:00:00Z' };
const maven = (name, extra = {}) => Object.assign(makeDepRecord({ ecosystem: 'maven', namespace: 'org.example', name, version: '1.0', manifestPath: FILE, scope: 'compile' }), extra);
const cveOf = (n, extra = {}) => ({ id: `CVE-2099-${10000 + n}`, severity: 'HIGH', score: 8, description: `Text of advisory ${n}.`, cwes: ['CWE-79'],
	references: [`https://example.test/advisory/${n}`], ...extra });
function read(html) {
	const block = id => { const m = new RegExp(`<script[^>]*id="${id}"([^>]*)>([^<]*)</script>`).exec(html);
		return JSON.parse(/gzip/.test(m[1]) ? zlib.gunzipSync(Buffer.from(m[2], 'base64')).toString() : m[2]); };
	const core = block('vv-model'), details = block('vv-details');
	const { context } = renderHtml([], { lang: 'en', model: { core, details } });
	context.details = details;
	return { core, details, context, page: url => String(R.page(context, R.parseRoute(url))) };
}

test('150 advisories of one component keep their texts and references, in the report, the print and the ticket', () => {
	const dep = maven('big', { versionRelations: { '1.0': 'direct' } });
	const payload = { projectInfo, resolvedDeps: new Map([[dep.coordKey, dep]]), cveMatches: Array.from({ length: 150 }, (_, n) => ({ dep, source: 'osv', cve: cveOf(n, { fixVersion: '2.0' }) })) };
	const { core, context, page } = read(generateHtmlReport(payload));
	assert.equal(core.lanes.source.findings, 150);
	for (let i = 0; i < core.F.n; i++) {
		const id = core.dict.adv[core.F.a[i]], panel = String(R.drawer(context, i)), n = Number(id.slice(9)) - 10000;
		assert.ok(panel.includes(`Text of advisory ${n}.`), id);
		assert.ok(panel.includes(`https://example.test/advisory/${n}"`), id);
		assert.ok(panel.includes(`https://www.vigievuln.fr/cve/${id}`), id);
	}
	const print = page('#/print'), action = core.actions.find(a => a.n), ticket = X.render(context, [action], 'ticket'), body = String(R.actionBody(context, action));
	const listed = print.slice(print.lastIndexOf('<div class="print-section"><h1>Vulnerabilities'));
	assert.equal(action.f.length, 150);
	for (let n = 0; n < 150; n++) for (const [where, text] of Object.entries({ print: listed, ticket, body })) assert.ok(text.includes(`CVE-2099-${10000 + n}`), `${where} ${n}`);
});

test('every Retire.js result keeps its texts, not only the first one', () => {
	const retire = Array.from({ length: 5 }, (_, n) => ({ source: 'retire', cve: cveOf(n), dep: { ecosystem: 'javascript', ecosystemType: 'retire', name: 'lib', artifactId: 'lib', version: '1.0', scope: 'vendored', vendoredFile: `/src/js/${n}.js`, manifestPaths: [`/src/js/${n}.js`] } }));
	const doc = buildFindings({ projectInfo, cveMatches: [], retireMatches: retire });
	assert.deepEqual(doc.vendored.map(f => [f.description, f.detail]), retire.map(m => [m.cve.description, undefined]));
	const { core, context } = read(generateHtmlReport({ projectInfo, cveMatches: [], retireMatches: retire }));
	assert.equal(core.F.n, 5);
	for (let i = 0; i < 5; i++) assert.match(String(R.drawer(context, i)), /Text of advisory \d\./);
});

test('the other packages of one source show the advisory written on the first', () => {
	const dep = name => ({ ecosystem: 'system', manager: 'dpkg', artifactTargetId: 'host', name, artifactId: name, coordKey: `host:dpkg:${name}`, version: '1.0-1', sourceName: 'ffmpeg', sourceVersion: '1.0-1', manifestPaths: ['/var/lib/dpkg/status'] });
	const payload = { projectInfo: { ...projectInfo, src: '(artifact inventory)', artifacts: [{ id: 'host', kind: 'host', name: 'host', metadata: {}, coverage: [], components: [] }] },
		cveMatches: ['libavcodec61', 'libavutil59'].map(name => ({ dep: dep(name), source: 'osv', cve: cveOf(1) })) };
	const doc = buildFindings(payload);
	assert.equal(doc.cve.filter(f => f.detail === 'compact').length, 1, 'the export writes the text once');
	const { core, context } = read(generateHtmlReport(payload));
	assert.equal(core.F.n, 2);
	for (let i = 0; i < 2; i++) assert.ok(String(R.drawer(context, i)).includes('Text of advisory 1.'));
});

test('long inventories are complete: maintenance, units not checked, components and chains of one action', () => {
	const many = (n, f) => Array.from({ length: n }, (_, i) => f(i));
	const dep = i => ({ ecosystem: 'npm', coord: `pkg-${i}-x`, version: '1.0.0', manifestPaths: ['package.json'] });
	const doc = { schema: 'fad-findings/1', project: { name: 'demo' }, generatedAt: projectInfo.generatedAt, cve: many(20, i => ({ id: `CVE-2099-${20000 + i}`, severity: 'LOW', dep: { ...dep(i), managerRelation: 'direct' } })),
		outdated: many(450, i => ({ latest: '2.0.0', dep: dep(i) })), warnings: [{ type: 'x', kind: 'note', message: 'Several items', items: many(30, i => `item-${i}-x`) }],
		remediation: { owners: [{ id: 'o', kind: 'project', name: 'package.json', location: 'package.json', changes: [{ id: 'c', kind: 'dependency', component: 'npm:root', installed: '1', target: '2', cveCount: 20,
			dependencyPaths: many(12, i => many(9, k => `chain-${i}-${k}-x`)), components: many(20, i => ({ component: `npm:pkg-${i}-x`, installed: '1.0.0', advisoryIds: [`CVE-2099-${20000 + i}`], worstSeverity: 'LOW' })) }] }] } };
	const { core, details, context } = renderHtml([doc], { lang: 'en' });
	context.details = details;
	const page = url => String(R.page(context, R.parseRoute(url))), body = String(R.actionBody(context, core.actions[0]));
	const maintenance = page('#/maintenance'), assessed = page('#/assessed');
	for (let i = 0; i < 450; i++) assert.ok(maintenance.includes(`pkg-${i}-x`), `outdated ${i}`);
	for (let i = 0; i < 30; i++) assert.ok(assessed.includes(`item-${i}-x`), `item ${i}`);
	for (let i = 0; i < 20; i++) assert.ok(body.includes(`pkg-${i}-x`), `component ${i}`);
	for (let i = 0; i < 12; i++) assert.ok(body.includes(`chain-${i}-8-x`), `chain ${i}`);
});

test('a dependency declared in a POM is direct; its CWE and relationship charts have data', () => {
	const recorded = maven('a', { versionRelations: { '1.0': 'direct' } }), managed = maven('b', { declaredDirect: true });
	const transitive = maven('c', { scope: 'transitive', declaredDirect: true }), pinned = maven('d', { managedOnly: true });
	assert.deepEqual([recorded, managed, transitive, pinned].map(declaredRelation), ['direct', 'direct', null, null]);
	const deps = [recorded, managed, transitive];
	const { core, context } = read(generateHtmlReport({ projectInfo, resolvedDeps: new Map(deps.map(d => [d.coordKey, d])), cveMatches: deps.map((dep, n) => ({ dep, source: 'osv', cve: cveOf(n) })) }));
	assert.deepEqual(core.lanes.source.relations, { direct: 2, transitive: 1 });
	const types = context.charts.typesFor(context, 'lane:source');
	assert.equal(types[0], 'cwe', 'the original order of the charts');
	assert.ok(context.charts.chart(context, 'lane:source', 'cwe').data.rows.some(row => row[0].includes('CWE-79')));
});

test('what the sources observed on an image is readable: identifier, package, version, reason', () => {
	const observation = { cveId: 'CVE-2099-7', status: 'unknown', source: 'tracker', sourceUrl: 'https://tracker.example/CVE-2099-7', reason: 'Below the threshold 3.8.14-2.', dep: { name: 'libgnutls30', version: '3.7.1-5', sourceName: 'gnutls28', sourceVersion: '3.7.1-5' } };
	const { details, context } = renderHtml([{ schema: 'fad-findings/1', project: { name: 'x' }, artifacts: [{ id: 'a', kind: 'oci', advisoryObservations: [observation] }],
		eol: [{ product: 'Debian', cycle: '11', eol: '2026-08-31', notes: 'The 11 branch ended at 11.11.', dep: { ecosystem: 'system', coord: 'debian', version: '11', artifactTargetId: 'a' } }] }], { lang: 'en' });
	context.details = details;
	const visible = String(R.page(context, R.parseRoute('#/annex/systems'))).replace(/<details class="rec">.*?<\/details>/gs, '');
	for (const text of ['href="https://tracker.example/CVE-2099-7"', 'CVE-2099-7</a>', 'gnutls28 · libgnutls30', '3.7.1-5', 'Below the threshold 3.8.14-2.']) assert.ok(visible.includes(text), text);
	assert.ok(String(R.page(context, R.parseRoute('#/annex/eol'))).includes('The 11 branch ended at 11.11.'));
});

test('a proof says what it does not establish', () => {
	const e = { scope: 'inherited-source-note', cutoff: '2026-08-31', commit: 'a'.repeat(40), originStatus: 'distribution-context' };
	const { details, context } = renderHtml([{ schema: 'fad-findings/1', project: { name: 'x' }, cve: [{ id: 'CVE-2099-9', severity: 'LOW', historicalEvidence: e, applicabilityEvidence: [{ kind: 'historical', evidence: e }], dep: { ecosystem: 'npm', coord: 'a', version: '1' } }] }], { lang: 'en' });
	context.details = details;
	const panel = String(R.drawer(context, 0));
	for (const text of ['is not an update recommendation for this release', 'after its cutoff', 'are not authenticated', '/-/tree/' + e.commit]) assert.ok(panel.includes(text), text);
});

test('the production charts of a scan leave out development, embedded and suppressed findings', () => {
	const prod = maven('p', { versionRelations: { '1.0': 'direct' } }), dev = maven('t', { isDev: true, scope: 'test' }), jar = maven('j', { provenance: 'embedded' }), off = maven('s');
	const cveMatches = [prod, dev, jar, off].map((dep, n) => ({ dep, source: 'osv', cve: cveOf(n), ...(dep === off ? { suppressed: true } : {}) }));
	// What `scan` passes: the whole list in cveMatches, and the development and embedded lists again.
	const { core, context } = read(generateHtmlReport({ projectInfo, cveMatches, devCveMatches: [cveMatches[1]], embeddedMatches: [cveMatches[2]], resolvedDeps: new Map([prod, dev, jar, off].map(d => [d.coordKey, d])) }));
	assert.equal(core.lanes.source.dev, 1);
	for (const type of ['cwe', 'priority']) assert.equal(context.charts.chart(context, 'lane:source', type).data.rows.reduce((n, r) => n + r.at(-1), 0), 1, type);
});

test('the main module of a Go binary is the component itself, the modules linked into it its dependencies', () => {
	const finding = (coord, kind) => ({ id: 'CVE-2099-1', severity: 'HIGH', dep: { ecosystem: 'go', coord, version: 'v1', provenance: 'binary-module', artifactPath: 'usr/bin/app', binaryEvidence: { original: { kind } } } });
	const { core } = renderHtml([{ schema: 'fad-findings/1', project: { name: 'x' }, cve: [finding('example.com/app', 'mod'), finding('example.com/lib', 'dep')] }]);
	assert.deepEqual(core.F.rel, ['self', 'dependency']);
});

test('an inventory row opens on its complete record, under it, and the tabs say what they hold', () => {
	const { core } = read(generateHtmlReport({ projectInfo, cveMatches: [], resolvedDeps: new Map() }));
	assert.ok(core);
	const annex = require('../lib/reports/html/app/annex'), R = require('../lib/reports/html/app/render'), DICT = require('../lib/reports/html/app/i18n');
	const target = { id: 't1', index: 0, scan: 0, inventory: { certificates: 2 } };
	const certificates = [{ path: 'a.pem', kind: 'certificate', subject: 'CN=late', notAfter: '2020-01-01T00:00:00Z', serialNumber: 'SER1', issues: [{ type: 'cert-expired', severity: 'high' }] }, { path: 'a.pem', kind: 'private-key', file: 'a.pem', serialNumber: 'SER2', issues: [] }];
	const c = R.makeContext({ targets: [target], scans: [{}], F: { n: 0 } }, 'en', DICT, { details: { scans: [{ certificates, fileOwners: { certificates: [0, 0] } }] } });
	const page = String(annex.filePage(c, target, 'certificates'));
	assert.equal(page.match(/<tr class="opens" data-act="row-toggle">/g).length, 2);
	assert.equal(page.match(/<tr class="opened" hidden>/g).length, 2);
	assert.match(page, /SER1[\s\S]*SER2/);
	assert.match(page.replace(/<[^>]+>/g, ' '), /1\s+certificate\s+1\s+private key\s+1\s+expired/);
});
