'use strict';
// The "About VigieVuln" page, the last entry of the report's menu: what VigieVuln is, its links (repository,
// website, VigieVuln database), licence, version and legal limits; a template may hide it (sections.hide).
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { buildFindings } = require('../lib/reports/json-export');
const { allMatches } = require('../lib/reports/model/extras');
const { buildReportModel } = require('../lib/reports/model');
const { renderHtml, pageContext } = require('../lib/reports/html');
const R = require('../lib/reports/html/app/render.js');

function doc() {
	const payload = require('./fixtures/report-payload/full')('en'); payload.licenseResults = null;
	return buildFindings({ ...payload, cveMatches: allMatches(payload) });
}
// The rendered page, without the app's own source.
const rendered = html => html.replace(/<script[\s\S]*?<\/script>/g, '');
function aboutPage(lang, brand = {}) {
	const { core, details } = buildReportModel([doc()], { lang });
	return String(R.out(R.page(pageContext(core, details, { lang, brand, reportFile: 'cve-report.html' }), R.parseRoute('#/about'))));
}

test('the menu ends with "About VigieVuln", after "About this report"', () => {
	for (const [lang, label] of [['en', 'About VigieVuln'], ['fr', 'À propos de VigieVuln']]) {
		const page = rendered(renderHtml([doc()], { lang }).html);
		const at = page.indexOf('href="#/about"'), appendix = page.indexOf('href="#/appendix"');
		assert.ok(at > 0 && appendix > 0 && at > appendix, lang);
		assert.ok(page.slice(at, at + 600).includes(label), lang);
	}
});

test('the About page: description, links opened apart, licence, version and legal limits with the disclaimer', () => {
	for (const [lang, title, legal, disclaimer] of [
		['en', 'Legal limits', /An automated aid to analysis, not an audit; provided as is, without warranty\./, /not a security audit/],
		['fr', 'Limites légales', /Une aide automatisée à l’analyse, pas un audit[\s\u202f\u00a0]; fournie en l’état, sans garantie\./, /non un audit de sécurité/]]) {
		const page = aboutPage(lang);
		assert.match(page, /VigieVuln/);
		for (const href of ['https://github.com/9pings/VigieVuln', 'https://9pings.github.io/VigieVuln/', 'https://www.vigievuln.fr/'])
			assert.ok(page.includes(`<a href="${href}" rel="noopener noreferrer" target="_blank">`), href);
		assert.match(page, /Apache 2\.0/);
		assert.match(page, new RegExp(`<h2>${title}</h2>`));
		assert.match(page, legal);
		assert.match(page, disclaimer);
	}
});

test('a template may hide the About page; any other unknown section is still refused', t => {
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-tpl-'));
	t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
	fs.writeFileSync(path.join(dir, 'template.json'), JSON.stringify({ schema: 'vigievuln-report-template/1', name: 'acme', sections: { hide: ['about'] } }));
	assert.ok(!rendered(renderHtml([doc()], { lang: 'en', template: dir }).html).includes('href="#/about"'));
	assert.doesNotMatch(aboutPage('en', { hide: ['about'] }), /Legal limits/);
	fs.writeFileSync(path.join(dir, 'template.json'), JSON.stringify({ schema: 'vigievuln-report-template/1', name: 'acme', sections: { hide: ['assessed'] } }));
	assert.throws(() => renderHtml([doc()], { lang: 'en', template: dir }), e => e.code === 'VV_TEMPLATE_INVALID');
});

test('the logo and the icon under the menu lead to the repository; a client\'s logo does not', t => {
	const page = options => rendered(renderHtml([doc()], { lang: 'en', ...options }).html);
	const logo = /<a class="brand" href="https:\/\/github\.com\/9pings\/VigieVuln" target="_blank" rel="noopener noreferrer"/, icon = /<a class="repo" href="https:\/\/github\.com\/9pings\/VigieVuln"[^>]* aria-label="[^"]+"><svg/;
	const own = page({});
	assert.match(own, logo);
	assert.match(own, icon);
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-tpl-'));
	t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
	const branded = extra => {
		fs.writeFileSync(path.join(dir, 'template.json'), JSON.stringify({ schema: 'vigievuln-report-template/1', name: 'acme', brand: { name: 'Acme' }, ...extra }));
		return page({ template: dir });
	};
	const client = branded({});
	assert.doesNotMatch(client, logo);
	assert.match(client, /<div class="brand">/);
	assert.match(client, icon);
	assert.doesNotMatch(branded({ sections: { hide: ['about'] } }), icon);
});
