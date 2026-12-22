'use strict';
// Logic-free text templates of the alert channels (mail, Slack, ntfy, terminal): the engine, the
// escaping of each channel, the truncation, both languages, and the override by a report template.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const T = require('../lib/reports/text/engine');
const channels = require('../lib/reports/text');
const { buildAlert } = require('../lib/watch/alert');
const { buildDelta } = require('../lib/reports/delta');

test('engine: the subset only; raw output, partials, comments and broken sections are refused', () => {
	assert.equal(T.render('{{a.b}} {{#l}}[{{.}}]{{/l}}{{^e}}none{{/e}}', { a: { b: 'x' }, l: [1, 2], e: [] }, 'text'), 'x [1][2]none');
	for (const bad of ['{{{x}}}', '{{&x}}', '{{ { x } }}', '{{>partial}}', '{{!comment}}', '{{=<% %>=}}', '{{#a}}open', '{{#a}}{{/b}}', '{{/a}}', '{{a b}}', '}} stray', '{{x'])
		assert.throws(() => T.parse(bad), /not allowed|not closed|unexpected|malformed/, bad);
	assert.throws(() => T.parse('x'.repeat(17 * 1024)), /larger than/);
	// An object or a boolean is never printed; a missing name is empty; no prototype lookup.
	assert.equal(T.render('[{{o}}][{{b}}][{{missing}}][{{constructor}}][{{toString}}]', { o: { a: 1 }, b: true }, 'text'), '[][][][][]');
});

test('escaping belongs to the channel: one line, no injected header, no Slack mention, inert Markdown', () => {
	const hostile = '<b>x</b>\r\nBcc: evil\u202e`|*';
	assert.equal(T.render('{{v}}', { v: hostile }, 'header'), '<b>x</b> Bcc: evil`|*');
	assert.doesNotMatch(T.render('{{v}}', { v: hostile }, 'text'), /[\r\n\u202e]/);
	assert.equal(T.render('{{v}}', { v: '<!channel> & `x`' }, 'slack'), '&lt;!channel&gt; &amp; ʼxʼ');
	assert.equal(T.render('{{v}}', { v: '# a|b `c` *d*' }, 'markdown'), '\\# a\\|b \\`c\\` \\*d\\*');
	assert.equal(T.render('{{v}}', { v: '<img onerror="x">' }, 'html'), '&lt;img onerror=&quot;x&quot;&gt;');
	assert.equal(T.render('{{v}}', { v: 'x'.repeat(300) }, 'header').length, 180);
	// Header values: ASCII on the wire, RFC 2047 encoded-words of at most 75 characters, read back as written.
	const subject = '[VigieVuln] prod: 3 alerts (\u{1F4A3} 1 critical, \u2620\uFE0F 1 KEV, \u{1FAA6} 1 EOL) ' + 'é'.repeat(40);
	const header = T.headerValue(subject);
	assert.match(header, /^[\x20-\x7e]+$/);
	for (const word of header.split(' ')) assert.ok(word.length <= 75, word);
	assert.equal(T.decodeHeader(header), subject);
	assert.equal(T.headerValue('plain ascii'), 'plain ascii');
});

const settings = { name: 'prod-1', kind: 'system', source: '/', tags: ['prod'], level: 'high' };
const event = (i, o = {}) => ({ type: 'new', key: 'k' + i, id: `CVE-2026-${1000 + i}`, aliases: [], package: 'openssl', version: '3.0.1', ecosystem: 'deb', distribution: 'debian 12', target: 'host',
	severity: 'HIGH', score: 7.5, kev: false, malicious: false, fixedIn: null, link: null, ...o });
const alertOf = (events, o = {}) => buildAlert({ settings, checkedAt: '2026-12-21T08:00:00.000Z', level: 'high', complete: true, events, report: '/r/cve-report.html',
	collection: { collectedAt: '2026-12-18T07:14:00.000Z', packagesAt: null }, ...o });

test('every channel, in French and English, with the marks of the severity scale and no unresolved tag', () => {
	const alert = alertOf([event(1, { severity: 'CRITICAL', kev: true }), event(2, { type: 'worse', previous: { severity: 'MEDIUM' }, fixedIn: '3.0.2' }),
		event(3, { type: 'resolved', severity: 'LOW' }), { type: 'stale-inventory', message: 'the inventory is 40 days old' }]);
	for (const lang of ['en', 'fr']) {
		const out = channels.renderAlert(alert, { lang });
		const all = [out.subject, out.text, out.slack.text, out.ntfy.title, out.ntfy.body];
		for (const text of all) { assert.doesNotMatch(text, /\{\{|\}\}/); assert.ok(text.trim()); }
		assert.ok(out.subject.includes('\u{1F4A3} 1') && out.subject.includes('\u2620\uFE0F 1 KEV'), out.subject);
		assert.ok(out.text.includes(lang === 'fr' ? '\u{1F4A3} Critique' : '\u{1F4A3} Critical'));
		assert.ok(out.text.includes(lang === 'fr' ? '\u26A0\uFE0F Modérée' : '\u26A0\uFE0F Medium'), 'the severity before a worse event');
		assert.ok(out.slack.text.includes('\u{1F4A3} ') && !/:[a-z_]+:/.test(out.slack.text), 'Slack: the Unicode characters, not short codes');
		assert.ok(out.slack.text.includes('\u2757 '), 'a notice of the check: ❗, not the ⚠️ of a medium severity');
		// ntfy: its emoji tags, the worst severity first, then known exploitation.
		assert.deepEqual(out.ntfy.tags, ['bomb', 'skull_and_crossbones']);
		assert.ok(out.text.includes('the inventory is 40 days old'));
		assert.ok(out.text.includes(lang === 'fr' ? 'Inventaire collecté le 2026-12-18 07:14 UTC, il y a 3 jours' : 'Inventory collected 2026-12-18 07:14 UTC, 3 days ago'));
		assert.equal(out.ntfy.priority, 'high');
	}
	const ascii = channels.renderAlert(alert, { lang: 'en', ascii: true });
	assert.ok(ascii.text.includes('[CRIT] Critical') && ascii.text.includes('[KEV]'));
	assert.match(ascii.text, /^[\x00-\x7e\u00a0-\u00ff\u2013\u2014\u2019\u2192\u2026\u00b7]*$/, 'no sign left in the ASCII form');
	assert.ok(channels.renderAlert(alert, { lang: 'fr', ascii: true }).text.includes('[MOD] Modérée'));
	assert.match(ascii.subject, /^[\x20-\x7e]+$/);
	// An incomplete check says so in every channel, and never announces anything resolved from it.
	const incomplete = channels.renderAlert(alertOf([event(1)], { complete: false, incomplete: ['NVD unreachable'] }), { lang: 'en' });
	assert.match(incomplete.text, /Partly checked: NVD unreachable; nothing is announced resolved for what was not checked\./);
	assert.match(incomplete.slack.text, /❗ Partly checked: NVD unreachable/);
	assert.match(incomplete.ntfy.body, /Partly checked: NVD unreachable; nothing is announced resolved/);
	assert.match(incomplete.subject, /partly checked/);
	const fr = channels.renderAlert(alertOf([event(1)], { complete: false, incomplete: ['NVD injoignable'] }), { lang: 'fr' });
	assert.match(fr.text, /Vérifié en partie : NVD injoignable ; rien n’est annoncé résolu pour ce qui n’a pas été vérifié\./);
	assert.match(fr.ntfy.body, /Vérifié en partie : NVD injoignable/);
	// With the check's verification: its one statement, the not-checked line where the reasons were, the checked line after the events.
	const { buildVerification } = require('../lib/freshness/verification');
	const at = Date.parse('2026-12-21T08:00:00.000Z');
	const unit = (name, checks) => ({ id: `${name}@1.0`, kind: 'system', ecosystem: 'system', name, version: '1.0', checks });
	const verification = buildVerification({ units: [unit('a', { osv: at }), unit('b', {})], events: [{ source: 'osv', cause: 'source-unreachable' }], now: at });
	const stated = channels.renderAlert(alertOf([event(1)], { complete: false, verification }), { lang: 'en' });
	assert.match(stated.subject, /partly checked/);
	assert.match(stated.text, /\nNot checked: 1 of 2 packages \(system\) — OSV did not answer — nothing is announced resolved for them/);
	assert.match(stated.text, /\n\nChecked as of 2026-12-21: 1 of 2 packages\n/);
	assert.match(stated.slack.text, /❗ Not checked: 1 of 2 packages/);
	const done = buildVerification({ units: [unit('a', { osv: at })], now: at });
	const whole = channels.renderAlert(alertOf([event(1)], { complete: true, verification: done }), { lang: 'fr' });
	assert.match(whole.text, /\n\nComplet au 2026-12-21 · 1 paquet vérifié\n/);
	assert.doesNotMatch(whole.subject, /en partie/);
});

test('per-channel truncation: 20 events per group by mail, 6 on Slack, 3 on ntfy, then the count of the rest', () => {
	const alert = alertOf(Array.from({ length: 30 }, (_, i) => event(i)));
	const out = channels.renderAlert(alert, { lang: 'en' });
	const ids = text => (text.match(/CVE-2026-1\d{3}/g) || []).length;
	assert.equal(ids(out.text), 20); assert.match(out.text, /… and 10 more: see the report\./);
	assert.equal(ids(out.slack.text), 6); assert.match(out.slack.text, /… and 24 more/);
	assert.equal(ids(out.ntfy.body), 3); assert.match(out.ntfy.body, /… and 27 more/);
	const fr = channels.renderAlert(alert, { lang: 'fr' });
	assert.match(fr.text, /… et 10 de plus\u00a0: voir le rapport\./);
});

test('hostile values from advisories and scanned content stay values in every channel', () => {
	const alert = alertOf([event(1, { package: '<!channel>', version: '<b>x</b>\r\nBcc: evil', id: 'CVE-2026-9999`', severity: 'CRITICAL' })]);
	const out = channels.renderAlert(alert, { lang: 'en' });
	assert.ok(out.slack.text.includes('&lt;!channel&gt;'));
	assert.doesNotMatch(out.slack.text, /<!channel>/);
	assert.ok(out.text.includes('<b>x</b> Bcc: evil'), 'the value is on one line in the mail body');
	assert.doesNotMatch(out.text, /\nBcc:/);
	assert.doesNotMatch(out.subject, /[\r\n]/);
});

test('a report template overrides one channel file; a template that would hide the state of a check is refused', t => {
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-alert-tpl-'));
	t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
	fs.mkdirSync(path.join(dir, 'alerts'));
	fs.writeFileSync(path.join(dir, 'alerts', 'mail.body.en.txt'), 'ACME {{entry.name}}{{#incomplete}} INCOMPLETE{{/incomplete}}\n{{#groups}}{{label}}: {{count}}\n{{/groups}}');
	const alert = alertOf([event(1)]);
	const out = channels.renderAlert(alert, { lang: 'en', templateDir: dir, brand: { name: 'ACME' } });
	assert.equal(out.text, 'ACME prod-1\nNew: 1\n');
	assert.match(out.subject, /^\[ACME\] prod-1: 1 alert/, 'the other channels come from the default template');
	assert.deepEqual(channels.validateAlertTemplates(dir), { errors: [], warnings: [] });
	fs.writeFileSync(path.join(dir, 'alerts', 'slack.en.txt'), '{{#groups}}{{label}}{{/groups}}');
	fs.writeFileSync(path.join(dir, 'alerts', 'ntfy.body.txt'), '{{{headline}}}');
	fs.writeFileSync(path.join(dir, 'alerts', 'script.js'), 'alert(1)');
	const { errors } = channels.validateAlertTemplates(dir);
	assert.equal(errors.length, 4, errors.join('\n'));
	assert.ok(errors.some(e => /slack\.en\.txt: must show \{\{#incomplete\}\}/.test(e)));
	assert.ok(errors.some(e => /slack\.en\.txt: must show \{\{#groups\}\}.* with \{\{label\}\} and \{\{count\}\}/.test(e)), 'a label without its count or events');
	assert.ok(errors.some(e => /ntfy\.body\.txt: raw output/.test(e)));
	assert.ok(errors.some(e => /script\.js: not an alert template/.test(e)));
	assert.throws(() => channels.renderAlert(alert, { templateDir: dir }), /are refused/);
	// The default templates pass their own validator.
	assert.deepEqual(channels.validateAlertTemplates(channels.DEFAULT_DIR).errors, []);
});

test('terminal rendering of a delta (vigievuln diff), both languages', () => {
	const f = (id, coord, o = {}) => ({ id, severity: 'HIGH', cvss: 7.5, kev: false, fixVersion: null, aliases: [], references: [], dep: { ecosystem: 'npm', coord, version: '1', manifestPaths: ['package.json'] }, ...o });
	const doc = (cve, o = {}) => ({ schema: 'fad-findings/1', generatedAt: '2026-12-21T08:00:00.000Z', tool: { version: '1.6.0' }, project: { name: 'shop' }, summary: { scanReliable: true }, cve, warnings: [], ...o });
	const delta = buildDelta(doc([f('CVE-1', 'a'), f('CVE-3', 'c')]), doc([f('CVE-1', 'a', { severity: 'CRITICAL' }), f('CVE-2', 'b', { fixVersion: '2' })]));
	const en = channels.renderTerminal(delta, { lang: 'en', extra: { files: { baseline: 'a.json', current: 'b.json' }, production: { added: 1, bySeverity: '1 high' } } });
	assert.match(en, /^Differential audit  shop/);
	assert.match(en, /New {19}1\n  Worse {17}1\n  Fix now available {5}0\n  Resolved {14}1\n  Unchanged {13}0/);
	assert.match(en, /\u{1F4A3} Critical  CVE-1 .* \(before: \u{1F6A8} High\)/u);
	assert.match(en, /New production CVE findings: 1  \(1 high\)/);
	const fr = channels.renderTerminal(delta, { lang: 'fr' });
	assert.match(fr, /^Audit différentiel  shop/);
	assert.match(fr, /Aggravées {13}1/);
});

test('every alert template of the default template exists in French and English, with the same names', () => {
	const dir = path.join(channels.DEFAULT_DIR, 'alerts');
	const files = fs.readdirSync(dir);
	const stems = new Set(files.map(f => f.replace(/\.(fr|en)\.txt$/, '')));
	for (const stem of stems) {
		assert.ok(files.includes(`${stem}.fr.txt`) && files.includes(`${stem}.en.txt`), `${stem}: both languages`);
		const names = lang => [...T.names(T.parse(fs.readFileSync(path.join(dir, `${stem}.${lang}.txt`), 'utf8')))].sort();
		assert.deepEqual(names('en'), names('fr'), `${stem}: the same values and sections`);
	}
	assert.ok(stems.has('fleet.mail.body') && stems.has('fleet.slack') && stems.has('fleet.ntfy.body'));
	assert.deepEqual(channels.validateAlertTemplates(channels.DEFAULT_DIR).errors, []);
});

test('ntfy tags: the emoji short names of the worst severity and of each signal', () => {
	const tags = events => channels.ntfyTags({ events });
	assert.deepEqual(tags([event(1, { severity: 'LOW' }), event(2, { severity: 'MEDIUM', malicious: true })]), ['warning', 'biohazard']);
	assert.deepEqual(tags([event(1, { severity: 'HIGH', kev: true })]), ['rotating_light', 'skull_and_crossbones']);
	assert.deepEqual(tags([event(1, { severity: 'UNKNOWN' })]), ['information_source']);
	assert.deepEqual(tags([event(1, { severity: 'LOW' })]), ['bell']);
	assert.deepEqual(tags([{ type: 'eol', message: 'debian 10' }]), ['headstone']);
	assert.deepEqual(tags([{ type: 'check-failing', message: 'x' }]), ['exclamation'], 'a notice is not a medium severity');
	assert.deepEqual(tags([event(1, { type: 'resolved', severity: 'CRITICAL' })]), ['information_source'], 'a resolved finding is no alarm');
});

test('V14: a fleet alert text must show its hosts not checked completely, as the other texts their state', () => {
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-fleet-alerts-'));
	try {
		fs.mkdirSync(path.join(dir, 'alerts'));
		fs.writeFileSync(path.join(dir, 'alerts', 'fleet.slack.en.txt'), '{{#events}}{{id}}{{/events}}');
		const { errors } = channels.validateAlertTemplates(dir);
		assert.ok(errors.some(e => /fleet\.slack\.en\.txt: must show \{\{#incomplete\}\}/.test(e)), errors.join('\n'));
	} finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('a template file for every language (<channel>.txt) wins over the bundled language file; its own language file wins over it', t => {
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-alert-tpl-all-'));
	t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
	fs.mkdirSync(path.join(dir, 'alerts'));
	fs.writeFileSync(path.join(dir, 'alerts', 'mail.body.txt'), 'ALL {{entry.name}}{{#incomplete}} INCOMPLETE{{/incomplete}}\n{{#groups}}{{label}}: {{count}}\n{{/groups}}');
	const alert = alertOf([event(1)]);
	for (const lang of ['en', 'fr']) assert.match(channels.renderAlert(alert, { lang, templateDir: dir }).text, /^ALL prod-1/, lang);
	fs.writeFileSync(path.join(dir, 'alerts', 'mail.body.fr.txt'), 'FR {{entry.name}}{{#incomplete}} INCOMPLET{{/incomplete}}\n{{#groups}}{{label}} : {{count}}\n{{/groups}}');
	assert.match(channels.renderAlert(alert, { lang: 'fr', templateDir: dir }).text, /^FR prod-1/);
	assert.match(channels.renderAlert(alert, { lang: 'en', templateDir: dir }).text, /^ALL prod-1/);
	// The template's English only: the bundled French text stays the French one.
	fs.rmSync(path.join(dir, 'alerts'), { recursive: true }); fs.mkdirSync(path.join(dir, 'alerts'));
	fs.writeFileSync(path.join(dir, 'alerts', 'mail.body.en.txt'), 'EN {{entry.name}}{{#incomplete}} INCOMPLETE{{/incomplete}}\n{{#groups}}{{label}}: {{count}}\n{{/groups}}');
	assert.doesNotMatch(channels.renderAlert(alert, { lang: 'fr', templateDir: dir }).text, /^EN /);
});

test('R20: the subject and the ntfy title of an incomplete check say so, a template cannot leave it out', t => {
	const resolvedOnly = alertOf([event(1, { type: 'resolved' })], { complete: false, incomplete: ['NVD unreachable'] });
	const failing = alertOf([{ type: 'check-failing', key: 'check-failing', message: 'the last 3 checks were incomplete; the last one: NVD unreachable' }], { complete: false, incomplete: ['NVD unreachable'] });
	for (const alert of [resolvedOnly, failing]) {
		const en = channels.renderAlert(alert, { lang: 'en' }), fr = channels.renderAlert(alert, { lang: 'fr' });
		assert.match(en.subject, /partly checked/i, en.subject); assert.match(en.ntfy.title, /partly checked/i);
		assert.match(fr.subject, /vérifié en partie/i, fr.subject); assert.match(fr.ntfy.title, /vérifié en partie/i);
	}
	assert.doesNotMatch(channels.renderAlert(alertOf([event(1)]), { lang: 'en' }).subject, /partly checked|incomplete/i, 'a complete check: nothing added');
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-alert-subject-'));
	t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
	fs.mkdirSync(path.join(dir, 'alerts'));
	fs.writeFileSync(path.join(dir, 'alerts', 'mail.subject.txt'), 'ACME {{entry.name}}: {{alertsLine}}');
	assert.ok(channels.validateAlertTemplates(dir).errors.some(e => /mail\.subject\.txt: must show/.test(e)));
	fs.writeFileSync(path.join(dir, 'alerts', 'mail.subject.txt'), 'ACME {{entry.name}}: {{headline}}');
	assert.deepEqual(channels.validateAlertTemplates(dir).errors, []);
	assert.match(channels.renderAlert(resolvedOnly, { lang: 'en', templateDir: dir }).subject, /^ACME prod-1: partly checked/);
	fs.writeFileSync(path.join(dir, 'alerts', 'mail.subject.txt'), '{{#incomplete}}[INCOMPLETE] {{/incomplete}}ACME {{entry.name}}: {{alertsLine}}');
	assert.deepEqual(channels.validateAlertTemplates(dir).errors, []);
	assert.match(channels.renderAlert(resolvedOnly, { lang: 'en', templateDir: dir }).subject, /^\[INCOMPLETE\] ACME/);
});
