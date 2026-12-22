'use strict';
// Report template validation (lib/reports/templates, lib/reports/text): what the filled texts may carry,
// what an alert template must show, malformed manifests, and the fingerprint.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { loadTemplate } = require('../lib/reports/templates');
const { checkReportOptions } = require('../lib/reports/html/options');
const channels = require('../lib/reports/text');
const { buildAlert } = require('../lib/watch/alert');

function templateDir(t, manifest, alerts = {}) {
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-tpl-'));
	t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
	fs.writeFileSync(path.join(dir, 'template.json'), typeof manifest === 'string' ? manifest : JSON.stringify(manifest));
	if (Object.keys(alerts).length) fs.mkdirSync(path.join(dir, 'alerts'));
	for (const [name, text] of Object.entries(alerts)) fs.writeFileSync(path.join(dir, 'alerts', name), text);
	return dir;
}
const base = (o = {}) => ({ schema: 'vigievuln-report-template/1', name: 'acme', ...o });

test('V15: a variable value (default or --report-var) with control or direction-override characters is refused, at validation and at render', t => {
	const dir = templateDir(t, base({ variables: { client: { default: 'ACME\u202Egnp.exe' } }, texts: { en: { classification: 'For {{client}}' } } }));
	const r = loadTemplate(dir, {}, 'en');
	assert.equal(r.ok, false, 'templates validate exits 1');
	assert.ok(r.errors.some(e => /variables\.client: control or direction-override characters are refused/.test(e)), r.errors.join('\n'));
	const ok = templateDir(t, base({ variables: { client: {} }, texts: { en: { footer: 'Report for {{client}}' } } }));
	assert.equal(loadTemplate(ok, { client: 'ACME' }, 'en').ok, true);
	for (const hostile of ['ACME\u202E', 'A\u0007B', 'x\u2066y', 'A\u001bB']) {
		const res = loadTemplate(ok, { client: hostile }, 'en');
		assert.equal(res.ok, false, JSON.stringify(hostile));
		assert.ok(res.errors.some(e => /--report-var client: control or direction-override characters are refused/.test(e)), res.errors.join('\n'));
		assert.throws(() => checkReportOptions({ reportTemplate: ok, reportVar: ['client=' + hostile] }), e => e.code === 'VV_TEMPLATE_INVALID');
	}
});

test('V15: the length limits apply to the filled text', t => {
	const dir = templateDir(t, base({ variables: { client: {} }, texts: { en: { classification: 'C: {{client}}' } } }));
	assert.equal(loadTemplate(dir, { client: 'ACME' }, 'en').ok, true);
	const long = loadTemplate(dir, { client: 'x'.repeat(100) }, 'en');
	assert.equal(long.ok, false);
	assert.ok(long.errors.some(e => /texts\.en\.classification: 103 characters once filled, limit 60/.test(e)), long.errors.join('\n'));
});

const settings = { name: 'prod-1', kind: 'system', source: '/', tags: ['prod'], level: 'high' };
const event = (i, o = {}) => ({ type: 'new', key: 'k' + i, id: `CVE-2026-${1000 + i}`, aliases: [], package: 'openssl', version: '3.0.1', ecosystem: 'deb', distribution: 'debian 12', target: 'host',
	severity: 'HIGH', score: 7.5, kev: false, malicious: false, fixedIn: null, link: null, ...o });
const incompleteAlert = () => buildAlert({ settings, checkedAt: '2026-12-21T08:00:00.000Z', level: 'high', complete: false, incomplete: ['NVD unreachable'], events: [event(1)], report: '/r/cve-report.html' });
const groups = '{{#groups}}{{label}} ({{count}})\n{{/groups}}';

test('V15/F10: a mandatory section must show its content: empty, inverted or nested in another section is refused', t => {
	const bad = {
		empty: '{{#incomplete}}{{/incomplete}}' + groups,
		blank: '{{#incomplete}}  \n{{/incomplete}}' + groups,
		inverted: '{{^incomplete}}complete{{/incomplete}}' + groups,
		nested: '{{#never}}{{#incomplete}}Incomplete: {{reasons}}{{/incomplete}}{{/never}}' + groups,
		groupsEmpty: '{{#incomplete}}Incomplete{{/incomplete}}{{#groups}}{{/groups}}',
		groupsNoCount: '{{#incomplete}}Incomplete{{/incomplete}}{{#groups}}{{label}}{{#events}}{{package}}{{/events}}{{/groups}}',
	};
	for (const [name, text] of Object.entries(bad)) {
		const dir = templateDir(t, base(), { 'mail.body.en.txt': text });
		const { errors } = channels.validateAlertTemplates(dir);
		assert.ok(errors.some(e => /mail\.body\.en\.txt: must show/.test(e)), `${name}: ${errors.join('\n')}`);
		assert.equal(loadTemplate(dir, {}, 'en').ok, false, name);
	}
	const terminal = templateDir(t, base(), { 'terminal.en.txt': '{{#incomplete}}incomplete{{/incomplete}}' + groups + '{{#unassessed}}not comparable{{/unassessed}}' });
	assert.ok(channels.validateAlertTemplates(terminal).errors.some(e => /terminal\.en\.txt: must show \{\{#unassessed\}\}/.test(e)));
	// Arranged freely, as long as it is shown: accepted.
	const good = templateDir(t, base(), { 'mail.body.en.txt': 'ACME {{entry.name}}{{#incomplete}} INCOMPLETE{{/incomplete}}\n{{#groups}}{{label}}: {{#events}}{{id}} {{/events}}\n{{/groups}}' });
	assert.deepEqual(channels.validateAlertTemplates(good).errors, []);
	assert.deepEqual(channels.validateAlertTemplates(path.join(__dirname, '..', 'lib', 'reports', 'templates', 'builtin', 'atelier-exemple')).errors, []);
	assert.deepEqual(channels.validateAlertTemplates(channels.DEFAULT_DIR).errors, []);
});

test('F10: at render, a template whose output does not show the incomplete check falls back to the default text', t => {
	// Valid in form (a value inside the section), empty in fact: the brand has no footer.
	const dir = templateDir(t, base(), { 'mail.body.en.txt': 'ACME{{#incomplete}}{{brand.footer}}{{/incomplete}}\n' + groups, 'slack.en.txt': '{{#incomplete}}{{brand.footer}}{{/incomplete}}' + groups });
	assert.deepEqual(channels.validateAlertTemplates(dir).errors, []);
	const out = channels.renderAlert(incompleteAlert(), { lang: 'en', templateDir: dir });
	assert.match(out.text, /Partly checked: NVD unreachable; nothing is announced resolved for what was not checked\./);
	assert.doesNotMatch(out.text, /^ACME/, 'the default text, not the template that hid the state');
	assert.match(out.slack.text, /❗ Partly checked: NVD unreachable/);
	// A complete check keeps the template's own text.
	const complete = buildAlert({ settings, checkedAt: '2026-12-21T08:00:00.000Z', level: 'high', complete: true, events: [event(1)], report: '/r/cve-report.html' });
	assert.equal(channels.renderAlert(complete, { lang: 'en', templateDir: dir }).text, 'ACME\nNew (1)\n');
});

test('F16: malformed manifests are reported as errors, never a crash', t => {
	const manifests = ['null', '[]', '"text"', '5', '{"schema":"vigievuln-report-template/1","name":"acme","texts":null}',
		base({ texts: 'x' }), base({ texts: { fr: 'x' } }), base({ texts: { fr: null } }), base({ texts: { fr: { 'cover.lines': 'x' } } }), base({ texts: { fr: { 'cover.lines': [1, null] } } }),
		base({ sections: { hide: 'maintenance' } }), base({ sections: 'x' }), base({ sections: { hide: [null, 5] } }), base({ tokens: null }), base({ tokens: 'x' }),
		base({ tokens: { accent: 5 } }), base({ tokens: { accent: { light: 5 } } }), base({ tokens: { fonts: null } }), base({ tokens: { fonts: 'serif' } }),
		base({ variables: [] }), base({ variables: { a: null } }), base({ variables: 'x' }), base({ variables: { a: { default: { x: 1 } } } }),
		base({ brand: 'x' }), base({ brand: { logo: {} } }), base({ brand: { logo: ['a'] } }), base({ brand: { name: 5 } }), base({ brand: { nameAccent: 5, name: 'X' } }), base({ brand: { favicon: 5 } }),
		base({ name: 5 }), base({ description: { a: 1 } })];
	for (const m of manifests) {
		const dir = templateDir(t, m);
		let r;
		assert.doesNotThrow(() => { r = loadTemplate(dir, {}, 'en'); }, JSON.stringify(m));
		assert.ok(Array.isArray(r.errors) && typeof r.ok === 'boolean', JSON.stringify(m));
	}
	// Variables given on the command line for such a template are not a crash either.
	assert.doesNotThrow(() => loadTemplate(templateDir(t, base({ variables: { a: {} } })), { a: 5 }, 'en'));
});

test('F16: the fingerprint covers the alert texts and the favicon', t => {
	const one = templateDir(t, base(), { 'mail.body.en.txt': 'A {{#incomplete}}incomplete{{/incomplete}}' + groups });
	const two = templateDir(t, base(), { 'mail.body.en.txt': 'B {{#incomplete}}incomplete{{/incomplete}}' + groups });
	const fp = dir => loadTemplate(dir, {}, 'en').brand.templateHash;
	assert.ok(fp(one) && fp(two));
	assert.notEqual(fp(one), fp(two));
	const plain = templateDir(t, base());
	assert.notEqual(fp(plain), fp(one));
});

test('an SVG logo: unquoted references and character references are refused too (second barrier)', t => {
	const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
	const { loadTemplate, initTemplate } = require('../lib/reports/templates');
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-svg-logo-'));
	t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
	const tpl = path.join(dir, 'brand');
	initTemplate(tpl);
	const manifest = JSON.parse(fs.readFileSync(path.join(tpl, 'template.json'), 'utf8'));
	manifest.brand.logo = 'logo.svg';
	fs.writeFileSync(path.join(tpl, 'template.json'), JSON.stringify(manifest));
	const logo = body => { fs.writeFileSync(path.join(tpl, 'logo.svg'), `<svg xmlns="http://www.w3.org/2000/svg">${body}</svg>`); return loadTemplate(tpl); };
	assert.equal(logo('<rect width="1" height="1"/>').ok, true);
	assert.equal(logo('<a href="#x"><rect/></a>').ok, true, 'an internal reference');
	for (const body of ['<a href=http://evil.example/><rect/></a>', '<a href="javas&#99;ript:alert(1)"><rect/></a>', '<a href="&#x6a;avascript:x"><rect/></a>'])
		assert.equal(logo(body).ok, false, body);
});
