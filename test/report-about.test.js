'use strict';
// The "About" section at the end of the report's menu: what VigieVuln is, its links (repository, website,
// VigieVuln database) and the limits of what the report says; a template may hide it (sections.hide).
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { buildFindings } = require('../lib/reports/json-export');
const { allMatches } = require('../lib/reports/model/extras');
const { renderHtml } = require('../lib/reports/html');

function doc() {
	const payload = require('./fixtures/report-payload/full')('en'); payload.licenseResults = null;
	return buildFindings({ ...payload, cveMatches: allMatches(payload) });
}
// The rendered page, without the app's own source (which holds the template of the section).
const aboutOf = html => (html.replace(/<script[\s\S]*?<\/script>/g, '').match(/<li class="about">[\s\S]*?<\/li>/) || [''])[0];

test('the menu ends with an About section: description, links opened apart, legal limits and the disclaimer', () => {
	const d = doc();
	for (const [lang, title, legal] of [['en', 'About', /An automated aid, not an audit; provided as is, without warranty\./], ['fr', 'À propos', /Aide automatisée, pas un audit[\s\u202f\u00a0]; fourni en l’état, sans garantie\./]]) {
		const about = aboutOf(renderHtml([d], { lang }).html);
		assert.ok(about, lang);
		assert.match(about, new RegExp(`<p class="group">${title}</p>`));
		assert.match(about, /VigieVuln/);
		for (const href of ['https://github.com/9pings/VigieVuln', 'https://9pings.github.io/VigieVuln/', 'https://www.vigievuln.fr/'])
			assert.match(about, new RegExp(`<a href="${href.replace(/[.\/]/g, '\\$&')}" rel="noopener noreferrer" target="_blank">`), href);
		assert.match(about, legal);
		assert.match(about, /<a href="#\/appendix">/);
	}
});

test('a template may hide the About section; any other unknown section is still refused', t => {
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-tpl-'));
	t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
	fs.writeFileSync(path.join(dir, 'template.json'), JSON.stringify({ schema: 'vigievuln-report-template/1', name: 'acme', sections: { hide: ['about'] } }));
	assert.equal(aboutOf(renderHtml([doc()], { lang: 'en', template: dir }).html), '');
	fs.writeFileSync(path.join(dir, 'template.json'), JSON.stringify({ schema: 'vigievuln-report-template/1', name: 'acme', sections: { hide: ['assessed'] } }));
	assert.throws(() => renderHtml([doc()], { lang: 'en', template: dir }), e => e.code === 'VV_TEMPLATE_INVALID');
});
