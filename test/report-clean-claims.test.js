'use strict';
// The report never states a clean result its own data contradicts: a target with an action that addresses
// vulnerabilities carries those vulnerabilities; a system whose state is not "no known vulnerability" is not
// told clean; the number of exploited vulnerabilities of an action is their number, not a shown excerpt.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { renderHtml } = require('../lib/reports/html');
const R = require('../lib/reports/html/app/render.js');
const D = require('../lib/reports/html/app/dispatch.js');
const { textOf } = require('./helpers/report-parity');

const base = o => ({ schema: 'fad-findings/1', tool: { name: 'VigieVuln', version: '1.6.0-test' }, generatedAt: '2026-09-19T10:00:00.000Z', project: { name: 'site', src: '/srv/site' },
	summary: { scanReliable: true }, warnings: [], cve: [], eol: [], ...o });
const pageOf = (result, hash) => textOf(String(R.page(result.context, R.parseRoute(hash))));

test('F5: a finding of a project nested in a CMS instance is counted on the project that has the action', () => {
	const doc = base({
		cve: [{ id: 'CVE-2026-1111', severity: 'CRITICAL', cvss: 9.8, fixVersion: '1.2.0', applicationIds: ['app1'],
			dep: { ecosystem: 'composer', coord: 'acme/lib', version: '1.0.0', manifestPaths: ['web/modules/custom/foo/composer.lock'], scope: 'runtime', isDev: false } }],
		remediation: { owners: [
			{ id: 'o-app', kind: 'application', name: 'Drupal site', location: 'web', applicationId: 'app1', parentId: null, changes: [], exceptions: [] },
			{ id: 'o-proj', kind: 'project', name: 'foo', location: 'web/modules/custom/foo', parentId: 'o-app', exceptions: [], changes: [{ id: 'r1', kind: 'dependency', component: 'composer:acme/lib',
				installed: '1.0.0', target: '1.2.0', targetStatus: 'latest-known', cveCount: 1, worstSeverity: 'CRITICAL', cveIds: ['CVE-2026-1111'], advisoryIds: ['CVE-2026-1111'],
				components: [{ component: 'composer:acme/lib', installed: '1.0.0', relation: 'direct', advisoryIds: ['CVE-2026-1111'], cveCount: 1, worstSeverity: 'CRITICAL' }] }] }] },
	});
	const result = renderHtml([doc], { lang: 'en' });
	const { core } = result;
	for (const a of core.actions.filter(a => a.n > 0 && !a.exception)) {
		const t = core.targets[a.t];
		assert.ok(t.findings > 0, `${t.name}: an action addressing ${a.n} CVE on a target with ${t.findings} vulnerabilities`);
		assert.ok(a.f.length > 0, `${t.name}: the action names its findings`);
		assert.doesNotMatch(pageOf(result, `#/t/${t.id}/actions`), /No known vulnerability/);
	}
	assert.equal(core.lanes.source.findings, 1, 'the finding is counted once');
});

test('F5: a system at end of life or not identified, without findings, is never told clean', () => {
	for (const [state, expected] of [['end-of-life', /Release at end of life/], ['not-identified', /System not identified/], ['not-assessed', /No package checked: an absence of findings proves nothing/]]) {
		const artifact = { id: 'host:a', kind: 'rootfs', metadata: { source: '/', acquisition: { kind: 'rootfs-directory' } }, distribution: state === 'not-identified' ? null : { id: 'debian', versionId: '10', name: 'Debian 10' }, coverage: [] };
		const doc = base({ artifacts: [artifact], summary: { scanReliable: true, systems: [{ artifactTargetId: 'host:a', state, gestures: {}, lifecycle: null }] } });
		const result = renderHtml([doc], { lang: 'en' });
		const t = result.core.targets.find(x => x.artifact === 'host:a');
		const text = pageOf(result, `#/t/${t.id}/actions`);
		assert.doesNotMatch(text, /No known vulnerability/, state);
		assert.match(text, expected, state);
	}
});

test('F5: an action keeps the number of its exploited vulnerabilities, beyond the ones it lists', () => {
	const ids = Array.from({ length: 40 }, (_, i) => `CVE-2026-${2000 + i}`);
	const doc = base({
		cve: ids.map(id => ({ id, severity: 'HIGH', cvss: 8, kev: true, fixVersion: '2.0.0', dep: { ecosystem: 'npm', coord: 'lib', version: '1.0.0', manifestPaths: ['package-lock.json'], scope: 'runtime', isDev: false } })),
		remediation: { owners: [{ id: 'o-p', kind: 'project', name: 'site', location: '.', parentId: null, exceptions: [], changes: [{ id: 'r1', kind: 'dependency', component: 'npm:lib', installed: '1.0.0', target: '2.0.0',
			targetStatus: 'latest-known', cveCount: 40, worstSeverity: 'HIGH', cveIds: ids, advisoryIds: ids, exploitedCveIds: ids, kev: true,
			components: [{ component: 'npm:lib', installed: '1.0.0', relation: 'direct', advisoryIds: ids, cveCount: 40, worstSeverity: 'HIGH' }] }] }] },
	});
	const result = renderHtml([doc], { lang: 'en' });
	const a = result.core.actions.find(x => x.id === 'r1');
	assert.equal(a.xp.length, 40);
	result.context.details = result.details;
	assert.equal(D.workItem(result.context, a).vulnerabilities.exploited.length, 40, 'the JSON and CSV work item');
	assert.match(pageOf(result, '#/plan?all=1'), /40 exploited/);
});

test('a target whose packages no covering source checked is never told clean: target list, target page, family card, text summary', () => {
	const artifact = { id: 'img:a', kind: 'image', metadata: { source: 'almalinux:9', reference: 'almalinux:9' }, distribution: { id: 'almalinux', versionId: '9', name: 'AlmaLinux 9.9' }, coverage: [] };
	const notAssessed = [{ artifactTargetId: 'img:a', group: 'distribution', packages: 158, ecosystems: ['rpm almalinux 9'] }];
	const system = base({ artifacts: [artifact], freshness: { notAssessed }, summary: { scanReliable: true, systems: [{ artifactTargetId: 'img:a', state: 'not-assessed', notAssessed, gestures: {}, lifecycle: null }] } });
	const project = base({ freshness: { notAssessed: [{ artifactTargetId: null, group: 'application', packages: 3, ecosystems: ['npm'] }] },
		remediation: { owners: [{ id: 'o-p', kind: 'project', name: 'site', location: '.', parentId: null, changes: [], exceptions: [] }] } });
	// The same system as the verification of a current report says it (lib/freshness/verification.js): no unit checked.
	const verification = { schema: 'vigievuln-verification/1', state: 'partial', asOf: null, coordinates: { total: 158, verified: 0, unverified: 158, notCheckable: 0 }, nothingChecked: true,
		unverified: [{ unit: 'package', cause: 'not-saved', source: 'osv', scope: 'rpm almalinux 9', artifactTargetId: 'img:a', count: 158, items: [], targets: ['almalinux:9'] }],
		complementaryNotDone: [], notCheckable: [], sources: [], units: [],
		targets: [{ id: 'img:a', name: 'almalinux:9', state: 'none', asOf: null, total: 158, verified: 0, unverified: 158, notCheckable: 0 }] };
	const verified = base({ artifacts: [artifact], verification, summary: { scanReliable: false, complete: false, systems: [{ artifactTargetId: 'img:a', state: 'not-assessed', gestures: {}, lifecycle: null }] } });
	for (const [doc, lane, label] of [[system, 'system', /158 distribution packages \(rpm almalinux 9\)/], [verified, 'system', /158 distribution packages \(rpm almalinux 9\)/], [project, 'source', /3 application packages \(npm\)/]]) {
		for (const lang of ['en', 'fr']) {
			const result = renderHtml([doc], { lang });
			const t = result.core.targets.find(x => x.lane === lane);
			assert.ok(t.notAssessed, lane);
			assert.equal(result.core.lanes[lane].notAssessed, 1, lane + ': the family counts it');
			const clean = lang === 'fr' ? /Aucune vulnérabilité connue/ : /No known vulnerability/;
			for (const hash of ['#/', '#/targets', `#/t/${t.id}/actions`]) {
				const text = pageOf(result, hash);
				assert.doesNotMatch(text, clean, `${lane} ${lang} ${hash}`);
				assert.match(text, lang === 'fr' ? /Aucun paquet vérifié/ : /No package checked/, `${lane} ${lang} ${hash}`);
			}
			if (lang === 'en') assert.match(pageOf(result, '#/targets'), label);
			if (lang === 'en') assert.match(pageOf(result, '#/'), /No package checked: 1 target(?!s)/);
			result.context.details = result.details;
			const summary = D.summary(result.context, t);
			assert.doesNotMatch(summary, clean);
			assert.match(D.summary(result.context, null), lang === 'fr' ? /Aucun paquet vérifié/ : /No package checked/);
		}
	}
});
