'use strict';
// A report on a system says that VigieVuln is not an antivirus, whatever was found; a source report does not.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { buildFindings } = require('../lib/reports/json-export');
const { allMatches } = require('../lib/reports/model/extras');
const { buildReportModel } = require('../lib/reports/model');
const { pageContext } = require('../lib/reports/html');
const { SYSTEM_NOTICE } = require('../lib/reports/notices');
const R = require('../lib/reports/html/app/render.js');

const host = { id: 'host', kind: 'rootfs', distribution: { id: 'debian', versionId: '13', name: 'Debian 13' }, metadata: { source: '/mnt/root' }, components: [], coverage: [] };
const image = { id: 'img', kind: 'image', distribution: { id: 'alpine', versionId: '3.20' }, metadata: { reference: 'example:1' }, components: [], coverage: [] };
function pages(lang, artifacts) {
	const payload = require('./fixtures/report-payload/full')('en'); payload.licenseResults = null;
	const doc = artifacts ? { projectInfo: { name: 'target', artifacts }, cveMatches: [], resolvedDeps: new Map(), warnings: [] } : { ...payload, cveMatches: allMatches(payload) };
	const { core, details } = buildReportModel([buildFindings(doc)], { lang });
	const c = pageContext(core, details, { lang, brand: {}, reportFile: 'cve-report.html' });
	return { core, at: hash => String(R.out(R.page(c, R.parseRoute(hash)))) };
}

test('the page of a system or an image carries the notice, the page of a project does not', () => {
	for (const lang of ['en', 'fr']) for (const artifacts of [[host], [image], null]) {
		const { core, at } = pages(lang, artifacts);
		assert.ok(core.targets.length);
		for (const t of core.targets) assert.equal(at('#/t/' + t.id).includes(SYSTEM_NOTICE[lang]), !!artifacts, `${lang} ${t.kind} ${t.name}`);
	}
});

test('"What was assessed" says it for a system scan', () => {
	const { core, at } = pages('en', [host]);
	assert.equal(core.scans[0].kind, 'system');
	assert.ok(at('#/assessed').includes(SYSTEM_NOTICE.en));
	assert.ok(!pages('en').at('#/assessed').includes(SYSTEM_NOTICE.en));
});
