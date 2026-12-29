'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { renderHtml } = require('../lib/reports/html');
const R = require('../lib/reports/html/app/render');
const X = require('../lib/reports/html/app/dispatch');

const base = {
	schema: 'fad-findings/1', project: { name: 'Workspace' },
	generatedAt: '2026-12-24T12:00:00Z',
};
const app = (id, root) => ({ id, type: 'application', name: id, root });
const advisory = (coord, file, fields = {}, dep = {}) => ({
	id: 'CVE-2099-1001', severity: 'HIGH', ...fields,
	dep: { coord, manifestPaths: [file], ecosystem: 'npm', version: '1.0.0', scope: 'prod', ...dep },
});
const page = (r, url) => String(R.page(r.context, R.parseRoute(url)));

test('one project for unassigned files, no file becomes its own project', () => {
	const retire = (file, id) => advisory('example-js', file, { id }, { scope: 'vendored' });
	const vendored = [
		retire('web/js/a.js', 'JS-100'), retire('web/js/b.js', 'JS-100'),
		retire('tool/js/main.js', 'JS-100'), retire('web-old/js/a.js', 'JS-100'),
		retire('[external]/unknown.js', 'JS-200'),
	];
	const r = renderHtml([{
		...base, applications: [app('site', 'web')],
		cve: [
			advisory('module', 'web/app.jar!/lib/module.jar', {}, { provenance: 'embedded' }),
			advisory('native', 'outside/native', {}, { provenance: 'binary' }),
			advisory('dependency', 'tool/package-lock.json'),
		],
		vendored,
		vendoredJs: vendored.map(f => ({ component: f.dep.coord, version: f.dep.version, file: f.dep.manifestPaths[0], detection: 'filename' })),
		unmanaged: [{ path: 'outside/native' }],
		certificates: [{ path: 'web/ca.pem', subject: 'Site CA' }, { path: 'outside/ca.pem', subject: 'Shared CA' }],
		embedded: [{ archive: 'web/app.jar', artifactId: 'module', version: '1.0.0' }],
		remediation: { owners: vendored.map((f, index) => {
			const file = f.dep.manifestPaths[0];
			const exception = { id: 'exception-' + index, kind: 'exception', reason: 'direct-relation-unknown',
				components: [{ component: 'npm:example-js', installed: f.dep.version, location: file, advisoryIds: [f.id] }] };
			return { id: 'owner-' + index, kind: 'project', name: file, location: file, exceptions: [exception] };
		}) },
	}], { lang: 'en' });
	const { core } = r;
	const project = core.targets.find(t => t.location === 'tool/package-lock.json');
	const site = core.targets.find(t => t.name === 'site');
	const shared = core.targets.find(t => t.sharedFiles);
	assert.deepEqual(core.targets.map(t => t.name).sort(), ['Unassigned components', 'site', 'tool/package-lock.json']);
	assert.equal(site.fileFindings.javascript, 2);
	assert.equal(project.fileFindings.javascript, 1);
	assert.deepEqual(shared.fileFindings, { binaries: 1, javascript: 2 });
	assert.equal(core.lanes.source.retire, 5);
	assert.equal(core.lanes.source.findings, 3);
	assert.ok(core.actions.every(a => a.f.length === 1), 'each exception links to the occurrence at its path');
	assert.match(page(r, `#/t/${site.id}/javascript`), /2 files<\/span>.*1 distinct advisory<\/span>.*2 occurrences/s);
	assert.equal(site.libraries, 1);
	assert.match(page(r, `#/t/${site.id}/javascript`).replace(/<[^>]+>/g, ''), /1 non-versioned JS.*Maintenance\s+\(0 EOL, 0 obsolete, 0 outdated\)/s);
	assert.match(page(r, `#/t/${site.id}/archives`), /web\/app\.jar/);
	assert.match(page(r, `#/t/${shared.id}/certificates`), /Shared CA/);
	assert.doesNotMatch(page(r, `#/t/${shared.id}/certificates`), /Site CA/);
	assert.match(page(r, `#/t/${shared.id}/binaries`), /outside\/native/);
});

test('shared occurrences keep distinct relationships and exact action links', () => {
	const exposures = [
		{ applicationId: 'site-a', ownerComponentIds: ['a'], applicationRelation: 'direct' },
		{ applicationId: 'site-b', ownerComponentIds: ['b'], applicationRelation: 'indirect' },
	];
	const cve = [
		advisory('example', 'workspace/package-lock.json', { findingId: 'shared', applicationIds: ['site-a', 'site-b'], applicationExposures: exposures }),
		advisory('direct-lib', 'web/package-lock.json', { findingId: 'lib', applicationIds: ['site-a'], applicationRelation: 'direct', ownerComponentIds: ['a'] }, { managerRelation: 'direct' }),
		advisory('transitive-lib', 'web/package-lock.json', {}, { scope: 'transitive' }),
		advisory('unknown-lib', 'web/package-lock.json'),
	];
	const r = renderHtml([{
		...base, applications: [app('site-a', 'web'), app('site-b', 'api')], cve,
		applicationInventory: [
			{ id: 'a', applicationId: 'site-a', coord: 'example', kind: 'core', version: '1.0.0' },
			{ id: 'b', applicationId: 'site-b', coord: 'other', kind: 'core', version: '1.0.0' },
		],
		remediation: { owners: [{ id: 'owner', kind: 'application', applicationId: 'site-a', location: 'web', name: 'site-a',
			changes: [{ id: 'change', kind: 'core', component: 'example', cveCount: 1, components: [
				{ component: 'npm:example', installed: '1.0.0', advisoryIds: [cve[0].id], sourceFindingIds: ['shared'] },
				{ component: 'npm:direct-lib', installed: '1.0.0', advisoryIds: [cve[0].id], sourceFindingIds: ['lib'] },
			] }] }] },
	}]);
	const { core, context: c } = r;
	const [a, b] = core.targets;
	assert.deepEqual(a.relations, { self: 1, direct: 1, transitive: 1, unknown: 1 });
	assert.deepEqual(b.relations, { dependency: 1 });
	assert.equal(core.lanes.source.findings, 4, 'one physical occurrence shared between the two sites');
	assert.equal(core.lanes.source.relations.unknown, 2, 'the shared occurrence has no single relationship globally');
	assert.deepEqual(core.actions[0].relations, { self: 1, direct: 1 });
	const ticket = X.render(c, core.actions, 'ticket');
	assert.match(ticket, /example.*Component itself/);
	assert.match(ticket, /direct-lib.*Direct dependency/);
	assert.doesNotMatch(ticket, /transitive-lib|unknown-lib/);
	const chart = c.charts.chart(c, 't:' + a.id, 'site-direct');
	assert.ok(chart.data.rows.some(row => row[0].includes('example')));
	assert.ok(chart.data.rows.every(row => !row[0].includes('lib')));
});

test('a certificate-only scan and ambiguous roots use the same generic project', () => {
	const d = { ...base, certificates: [{ path: 'web/cert.pem', subject: 'Example CA' }] };
	for (const applications of [[], [app('one', 'web'), app('two', 'web')]]) {
		const r = renderHtml([{ ...d, applications }]);
		const shared = r.core.targets.filter(t => t.sharedFiles);
		assert.equal(shared.length, 1);
		assert.equal(shared[0].inventory.certificates, 1);
		assert.match(page(r, `#/t/${shared[0].id}/certificates`), /Example CA/);
	}
});
