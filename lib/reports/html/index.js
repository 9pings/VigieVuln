#!/usr/bin/env node
'use strict';
/**
 * PROTOTYPE — findings.json (one or several) → one self-contained HTML report.
 *
 *   node tools/build-report.js --out prototype/index.html --lang fr [--template templates/x]
 *        [--var client=ACME] [--title "…"] [--plain-details] data/a/findings.json data/b/findings.json
 *
 * The page carries: a token block (theme), the base stylesheet, the first screen already
 * rendered, the model as JSON, the advisory texts as a gzip block read on demand, and the
 * renderer. A Content-Security-Policy with hashes forbids any network access and any
 * script or style the build did not write.
 */
const fs = require('node:fs');
const path = require('node:path');
const zlib = require('node:zlib');
const crypto = require('node:crypto');
const { buildModel } = require('../model');
const { loadTemplate } = require('../templates');
const R = require('./app/render.js');
const DICT = require('./app/i18n.js');

const APP = path.join(__dirname, 'app');
const read = name => fs.readFileSync(path.join(APP, name), 'utf8');
const sha = text => "'sha256-" + crypto.createHash('sha256').update(text, 'utf8').digest('base64') + "'";
const jsonForScript = value => JSON.stringify(value).replace(/</g, '\\u003c').replace(/\u2028/g, '\\u2028').replace(/\u2029/g, '\\u2029');

function buildHtml(docs, options = {}) {
	const lang = options.lang || 'fr';
	const template = loadTemplate(options.template || null, options.vars || {}, lang);
	if (!template.ok) throw new Error('template refused:\n  ' + template.errors.join('\n  '));
	const { core, details } = options.model || buildModel(docs, options);
	if (options.fleet) core.fleet = options.fleet;
	const brand = template.brand;
	const config = { lang, brand, reportFile: options.reportFile || path.basename(options.out || 'cve-report.html'), reportUrl: options.reportUrl || null };

	const context = R.makeContext(core, lang, DICT, { brand: { ...brand, ...(brand.byLang?.[lang] || {}) }, texts: brand.texts?.[lang] || {}, theme: 'auto', charts: require('./app/charts.js'), chartMode: 'light' });
	context.reportTitle = brand.texts?.[lang]?.['report.title'] || core.title || context.t('home.title');
	const route = R.parseRoute('');

	const detailsJson = JSON.stringify(details);
	const detailsBlock = options.plainDetails ? jsonForScript(details) : zlib.gzipSync(detailsJson, { level: 9 }).toString('base64');
	const css = read('style.css');
	const script = [read('i18n.js'), read('severity.js'), read('render.js'), read('dispatch.js'), read('charts.js'), read('app.js')].join('\n');
	const csp = `default-src 'none'; script-src ${sha(script)}; style-src ${sha(template.css)} ${sha(css)}; img-src data:; font-src data:; base-uri 'none'; form-action 'none'`;

	const html = `<!DOCTYPE html>
<html lang="${lang}"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="${csp}">
<meta name="generator" content="VigieVuln ${R.esc(core.tool)} — report prototype">
<meta name="color-scheme" content="light dark">${brand.favicon ? `\n<link rel="icon" type="image/png" href="${brand.favicon}">` : ''}
<title>${R.esc(context.reportTitle)}</title>
<style>${template.css}</style>
<style>${css}</style>
</head><body>
<a class="skip" href="#vv-page">${R.esc(context.t('app.skip'))}</a>
<svg class="defs" aria-hidden="true"><defs><pattern id="vv-hatch" width="6" height="6" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><rect width="6" height="6"></rect><path d="M1 0v6"></path></pattern></defs></svg>
<div class="shell">
<aside class="side" id="vv-side">${R.sidebar(context, route)}</aside>
<div class="main">
<div class="top"><button type="button" class="btn small menu-btn" data-act="menu" aria-label="${R.esc(context.t('app.menu'))}">${R.icon('menu')}</button>
<div class="crumbs" id="vv-crumbs">${R.crumbs(context, route)}</div>
<form class="search" id="vv-searchform" role="search">${R.icon('search')}<input type="search" id="vv-search" placeholder="${R.esc(context.t('app.search'))}" aria-label="${R.esc(context.t('app.search'))}"><kbd aria-hidden="true">/</kbd></form></div>
<main class="page" id="vv-page" tabindex="-1">${R.page(context, route)}</main>
</div></div>
<aside class="drawer" id="vv-drawer" role="dialog" aria-labelledby="vv-drawer-title" hidden></aside>
<dialog class="modal" id="vv-dialog" aria-label="${R.esc(context.t('copy.title'))}"></dialog>
<input type="file" id="vv-import" accept="application/json" hidden>
<noscript><p class="banner">JavaScript is off: this first page is complete, the other views need it.</p></noscript>
<script type="application/json" id="vv-model">${jsonForScript(core)}</script>
<script type="application/json" id="vv-config">${jsonForScript(config)}</script>
<script type="text/plain" id="vv-details" data-encoding="${options.plainDetails ? 'json' : 'gzip-base64'}">${detailsBlock}</script>
<script>${script}</script>
</body></html>
`;
	const sizes = { html: Buffer.byteLength(html), model: Buffer.byteLength(jsonForScript(core)), detailsRaw: Buffer.byteLength(detailsJson), detailsEmbedded: Buffer.byteLength(detailsBlock),
		script: Buffer.byteLength(script), css: Buffer.byteLength(css) + Buffer.byteLength(template.css), findings: core.F.n, targets: core.targets.length, actions: core.actions.length };
	return { html, sizes, template, core, details };
}

if (require.main === module) {
	const args = process.argv.slice(2), options = { vars: {} }, files = [];
	for (let i = 0; i < args.length; i++) {
		const a = args[i];
		if (a === '--out') options.out = args[++i];
		else if (a === '--lang') options.lang = args[++i];
		else if (a === '--template') options.template = args[++i];
		else if (a === '--title') options.title = args[++i];
		else if (a === '--var') { const [k, v] = args[++i].split(/=(.*)/s); options.vars[k] = v; }
		else if (a === '--plain-details') options.plainDetails = true;
		else if (a === '--report-url') { const u = new URL(args[++i]); if (!['http:', 'https:'].includes(u.protocol) || u.username || u.hash) throw new Error('--report-url: an http(s) URL without credentials'); options.reportUrl = u.href; }
		else files.push(a);
	}
	const docs = files.map(f => JSON.parse(fs.readFileSync(f, 'utf8')));
	const { html, sizes, template } = buildHtml(docs, options);
	for (const w of template.warnings) console.error('template warning: ' + w);
	fs.mkdirSync(path.dirname(path.resolve(options.out)), { recursive: true });
	fs.writeFileSync(options.out, html);
	console.log(JSON.stringify({ out: options.out, ...sizes }));
}

module.exports = { buildHtml };
