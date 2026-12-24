'use strict';
// The files the reports read at run time (lib/reports/assets.js): served from the copies Bun embeds in the
// standalone executable, never from the build machine's path; LF line endings whatever the checkout, so
// that the Content-Security-Policy hashes the bytes the page carries.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');

const REPORTS = path.join(__dirname, '..', 'lib', 'reports');
const assets = require('../lib/reports/assets');
const sha = text => "'sha256-" + crypto.createHash('sha256').update(text, 'utf8').digest('base64') + "'";
// Fresh report modules: the page assets are read once per process.
const fresh = () => { for (const key of Object.keys(require.cache)) if (key.startsWith(REPORTS + path.sep)) delete require.cache[key]; };

function sampleDoc() {
	const { buildFindings } = require('../lib/reports/json-export');
	const { allMatches } = require('../lib/reports/model/extras');
	const payload = require('./fixtures/report-payload/full')('en'); payload.licenseResults = null;
	return buildFindings({ ...payload, cveMatches: allMatches(payload) });
}
// Each inline script and style of a page: no CR, and its hash is in the page's policy.
function assertHashed(html, label) {
	const csp = /<meta http-equiv="Content-Security-Policy" content="([^"]+)">/.exec(html)[1];
	const blocks = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g), ...html.matchAll(/<style>([\s\S]*?)<\/style>/g)].map(m => m[1]);
	assert.ok(blocks.length >= 2, label);
	for (const text of blocks) {
		assert.doesNotMatch(text, /\r/, `${label}: an inline block keeps a CR, which the browser would not hash`);
		assert.ok(csp.includes(sha(text)), `${label}: the hash of an inline block is in the policy`);
	}
}

test('assets-files.mjs lists every asset file (regenerate with node lib/reports/assets.js --write)', () => {
	const written = fs.readFileSync(path.join(REPORTS, 'assets-files.mjs'), 'utf8');
	assert.equal(written, assets.assetsModule(assets.listAssetFiles()));
	for (const needed of ['html/app/render.js', 'html/app/style.css', 'status/kit.js', 'fleet/fleet.css', 'templates/builtin/default/template.json', 'templates/builtin/default/alerts/terminal.en.txt', 'templates/builtin/default/logo.jpg'])
		assert.ok(assets.listAssetFiles().includes(needed), needed);
});

test('CRLF assets (a checkout with core.autocrlf): the pages carry LF text and the policy hashes what they carry', t => {
	const original = fs.readFileSync;
	const crlf = p => typeof p === 'string' && /[\\/]lib[\\/]reports[\\/](html[\\/]app|status|fleet)[\\/][^\\/]+\.(js|css)$/.test(p);
	fs.readFileSync = function (p, ...rest) {
		const out = original.call(this, p, ...rest);
		if (!crlf(p)) return out;
		const text = (Buffer.isBuffer(out) ? out.toString('utf8') : out).replace(/\r?\n/g, '\r\n');
		return Buffer.isBuffer(out) ? Buffer.from(text, 'utf8') : text;
	};
	t.after(() => { fs.readFileSync = original; fresh(); });
	fresh();
	const { renderHtml } = require('../lib/reports/html');
	assertHashed(renderHtml([sampleDoc()], { lang: 'en' }).html, 'report');
	const { statusPage } = require('../lib/reports/status');
	assertHashed(statusPage({ schema: 'vigievuln-watch-status/1', generatedAt: '2026-12-20T08:00:00.000Z', entries: [] }, { lang: 'en' }).html, 'status page');
	const { fleetFromDocs, fleetPage } = require('../lib/reports/fleet');
	assertHashed(fleetPage(fleetFromDocs([null], { names: ['a'], now: Date.parse('2026-12-20') })).html, 'fleet page');
});

test('the standalone executable: lib/reports/ is served from the embedded copies, never from the build path', t => {
	// The embedded copies, in a directory of their own (CRLF, as a Windows build machine could have them).
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-embedded-'));
	const map = {};
	const MARKS = {
		'templates/builtin/default/template.json': t => JSON.stringify({ ...JSON.parse(t), description: 'embedded copy' }, null, 2),
		'templates/builtin/default/alerts/terminal.en.txt': t => t + 'embedded-mark\n',
		'html/app/app.js': t => t + '\nvoid "vv-embedded-mark";\n',
		'status/kit.css': t => t + '\n.vv-embedded-mark{color:red}\n',
	};
	assets.listAssetFiles().forEach((rel, i) => {
		const file = path.join(dir, i + path.extname(rel));
		let bytes = fs.readFileSync(path.join(REPORTS, rel));
		// Marks that only the embedded copies carry: what the pages show proves where it was read.
		if (MARKS[rel]) bytes = Buffer.from(MARKS[rel](bytes.toString('utf8')));
		fs.writeFileSync(file, assets.isText(rel) ? Buffer.from(bytes.toString('utf8').replace(/\r?\n/g, '\r\n')) : bytes);
		map[rel] = file;
	});
	t.after(() => { fresh(); fs.rmSync(dir, { recursive: true, force: true }); });
	fresh();
	const embedded = require('../lib/reports/assets');
	embedded.useEmbedded(map);

	const templates = require('../lib/reports/templates');
	const loaded = templates.loadTemplate(null, {}, 'en');
	assert.ok(loaded.ok, loaded.errors.join('; '));
	assert.ok(loaded.brand.logo.startsWith('data:image/jpeg;base64,'));
	assert.deepEqual(templates.listTemplates().filter(x => x.origin === 'bundled').map(x => [x.name, x.valid, x.description === 'embedded copy']), [['atelier-exemple', true, false], ['default', true, true]]);
	const { renderHtml } = require('../lib/reports/html');
	const report = renderHtml([sampleDoc()], { lang: 'fr' }).html;
	assertHashed(report, 'report');
	assert.match(report, /vv-embedded-mark/);
	const text = require('../lib/reports/text');
	assert.match(text.renderChannel('terminal', { schema: 'vigievuln-delta/1', entry: { name: 'p' }, current: { complete: true }, events: [], unassessed: [] }, { lang: 'en' }), /embedded-mark/);
	const { statusPage } = require('../lib/reports/status');
	const status = statusPage({ schema: 'vigievuln-watch-status/1', generatedAt: '2026-12-20T08:00:00.000Z', entries: [] }, { lang: 'en' }).html;
	assertHashed(status, 'status page');
	assert.match(status, /vv-embedded-mark/);
	const target = path.join(dir, 'brand');
	templates.initTemplate(target);
	assert.ok(fs.existsSync(path.join(target, 'alerts', 'mail.body.fr.txt')) && fs.existsSync(path.join(target, 'logo.jpg')));
	assert.ok(templates.loadTemplate(target, {}, 'en').ok);
	// A file the executable does not carry is missing, not looked up on the build machine.
	assert.throws(() => embedded.readFileSync(path.join(REPORTS, 'html', 'index.js')), { code: 'ENOENT' });
});
