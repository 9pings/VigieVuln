'use strict';
/**
 * lib/reports/html/index.js — the HTML report: one self-contained page.
 *
 *   payload ──► buildFindings() (fad-findings/1) ──► buildReportModel() ──► renderHtml()
 *
 * The page carries a token block (the template's theme), the base stylesheet, the first screen
 * already rendered (readable without script), the model as JSON, the details (advisory texts,
 * evidence, inventories) as a gzip block read on demand — written in clear under a size
 * threshold — and the renderer. A Content-Security-Policy with hashes forbids any network
 * access and any script or style the build did not write.
 *
 * The same view functions (app/render.js) run in Node for the first screen, the print view and
 * the tests, and in the browser for the navigation.
 */
const fs = require('node:fs');
const path = require('node:path');
const zlib = require('node:zlib');
const crypto = require('node:crypto');
const { buildReportModel } = require('../model');
const { loadTemplate, resolveTemplate } = require('../templates');
const R = require('./app/render.js');
const DICT = require('./app/i18n.js');

const APP = path.join(__dirname, 'app');
// Through lib/reports/assets.js: embedded in the standalone executable, LF line endings (the bytes hashed are the bytes written).
const assetFiles = require('../assets');
const read = name => assetFiles.readFileSync(path.join(APP, name), 'utf8');
const sha = text => "'sha256-" + crypto.createHash('sha256').update(text, 'utf8').digest('base64') + "'";
const jsonForScript = value => JSON.stringify(value).replace(/</g, '\\u003c').replace(/\u2028/g, '\\u2028').replace(/\u2029/g, '\\u2029');
// Under this size the details are written in clear: readable by any browser, even without DecompressionStream.
const PLAIN_DETAILS_BYTES = 96 * 1024;
const SCRIPT_FILES = ['i18n.js', 'typography.js', 'severity.js', 'render.js', 'evidence.js', 'annex.js', 'dispatch.js', 'charts.js', 'app.js'];
let assets = null;
function appAssets() {
	if (!assets) {
		// Comments and indentation removed (lib/reports/html/minify.js); a file that would not parse once minified is kept as written.
		const { safeMinifyJs, minifyCss } = require('./minify');
		const script = SCRIPT_FILES.filter(f => assetFiles.existsSync(path.join(APP, f))).map(f => safeMinifyJs(read(f))).join('\n');
		assets = { script, css: minifyCss(read('style.css')) };
	}
	return assets;
}

/** An http(s) base where the report will be published, without credentials or fragment; else null. */
function normalizeReportUrl(value) {
	if (value == null || value === '') return null;
	let u;
	try { u = new URL(String(value)); } catch { throw new Error('--report-url: not a URL'); }
	if (!['http:', 'https:'].includes(u.protocol) || u.username || u.password || u.hash) throw new Error('--report-url: an http(s) URL without credentials or fragment');
	return u.href;
}

function pageContext(core, details, { lang, brand, reportUrl, reportFile }) {
	const context = R.makeContext(core, lang, DICT, { brand: { ...brand, ...(brand.byLang?.[lang] || {}) }, texts: brand.texts?.[lang] || {}, theme: 'auto', details,
		charts: require('./app/charts.js'), chartMode: 'light', reportUrl: reportUrl || null, reportFile, annex: require('./app/annex.js'), evidence: require('./app/evidence.js') });
	context.reportTitle = R.reportTitle(context);
	return context;
}

/**
 * docs: fad-findings/1 documents (one or several: a portfolio). options: { lang, template, vars, reportUrl,
 * reportFile, title, plainDetails, extras[] (what a payload adds to its document) }.
 * → { html, sizes, template, core, details }
 */
function renderHtml(docs, options = {}) {
	const lang = ['fr', 'en'].includes(options.lang) ? options.lang : 'en';
	const template = options.loadedTemplate || loadTemplate(resolveTemplate(options.template || null), options.vars || {}, lang);
	if (!template.ok) {
		const error = new Error('report template refused:\n  ' + template.errors.join('\n  '));
		error.code = 'VV_TEMPLATE_INVALID'; error.errors = template.errors;
		throw error;
	}
	const reportUrl = normalizeReportUrl(options.reportUrl);
	const { core, details } = options.model || buildReportModel(docs, options);
	// The tool's own English sentences and codes in the data, in French for the French view (messages.js).
	if (!core.texts) core.texts = { fr: require('./messages').frenchTexts(core, details) };
	const brand = template.brand;
	const reportFile = options.reportFile || 'cve-report.html';
	const config = { lang, brand, reportFile, reportUrl };
	const context = pageContext(core, details, { lang, brand, reportUrl, reportFile });
	const route = R.parseRoute('');

	const detailsJson = JSON.stringify(details);
	const plain = options.plainDetails ?? Buffer.byteLength(detailsJson) <= PLAIN_DETAILS_BYTES;
	const detailsBlock = plain ? jsonForScript(details) : zlib.gzipSync(detailsJson, { level: 9 }).toString('base64');
	const { script, css } = appAssets();
	const csp = `default-src 'none'; script-src ${sha(script)}; style-src ${sha(template.css)} ${sha(css)}; img-src data:; font-src data:; base-uri 'none'; form-action 'none'`;
	const modelJson = jsonForScript(core);
	const t = context.t;
	const html = `<!DOCTYPE html>
<html lang="${lang}"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="${csp}">
<meta name="generator" content="VigieVuln ${R.esc(core.tool || '')}">
<meta name="color-scheme" content="light dark">${brand.favicon ? `\n<link rel="icon" type="image/png" href="${brand.favicon}">` : ''}
<title>${R.esc(context.reportTitle)}</title>
<style>${template.css}</style>
<style>${css}</style>
</head><body>
<a class="skip" href="#vv-page">${R.esc(t('app.skip'))}</a>
<svg class="defs" aria-hidden="true"><defs><pattern id="vv-hatch" width="6" height="6" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><rect width="6" height="6"></rect><path d="M1 0v6"></path></pattern></defs></svg>
<div class="shell">
<aside class="side" id="vv-side">${R.sidebar(context, route)}</aside>
<div class="main">
<div class="top"><button type="button" class="btn small menu-btn" data-act="menu" aria-label="${R.esc(t('app.menu'))}">${R.icon('menu')}</button>
<div class="crumbs" id="vv-crumbs">${R.crumbs(context, route)}</div>
<form class="search" id="vv-searchform" role="search">${R.icon('search')}<input type="search" id="vv-search" placeholder="${R.esc(t('app.search'))}" aria-label="${R.esc(t('app.search'))}"><kbd aria-hidden="true">/</kbd></form></div>
<main class="page" id="vv-page" tabindex="-1">${R.page(context, route)}</main>
</div></div>
<aside class="drawer" id="vv-drawer" role="dialog" aria-labelledby="vv-drawer-title" hidden></aside>
<dialog class="modal" id="vv-dialog" aria-label="${R.esc(t('copy.title'))}"></dialog>
<input type="file" id="vv-import" accept="application/json" hidden>
<noscript><p class="banner">${R.esc(t('app.noscript'))}</p></noscript>
<script type="application/json" id="vv-model">${modelJson}</script>
<script type="application/json" id="vv-config">${jsonForScript(config)}</script>
<script type="text/plain" id="vv-details" data-encoding="${plain ? 'json' : 'gzip-base64'}">${detailsBlock}</script>
<script>${script}</script>
</body></html>
`;
	const sizes = { html: Buffer.byteLength(html), model: Buffer.byteLength(modelJson), detailsRaw: Buffer.byteLength(detailsJson), detailsEmbedded: Buffer.byteLength(detailsBlock),
		script: Buffer.byteLength(script), css: Buffer.byteLength(css) + Buffer.byteLength(template.css),
		// Of the styles: the embedded sign font (its @font-face rule, data URL included), counted apart in the budgets.
		signFont: Buffer.byteLength((/@font-face\{[^}]*\}/.exec(template.css) || [''])[0]), findings: core.F.n, targets: core.targets.length, actions: core.actions.length };
	return { html, sizes, template, core, details, context };
}

/** The HTML report of one scan payload (what the old generateHtmlReport took). */
function generateHtmlReport(payload, options = {}) {
	const { buildFindings } = require('../json-export');
	const { allMatches, payloadExtras } = require('../model/extras');
	const doc = payload?.schema === 'fad-findings/1' ? payload : buildFindings({ ...payload, cveMatches: allMatches(payload) });
	const lang = options.lang || payload?.locale || 'en';
	return renderHtml([doc], { ...options, lang, extras: [payloadExtras(payload, doc)] }).html;
}

function writeHtmlReport(payload, file, options = {}) {
	const html = generateHtmlReport(payload, { reportFile: path.basename(file), ...options });
	fs.mkdirSync(path.dirname(path.resolve(file)), { recursive: true });
	fs.writeFileSync(file, html);
	return file;
}

module.exports = { renderHtml, generateHtmlReport, writeHtmlReport, normalizeReportUrl, pageContext, PLAIN_DETAILS_BYTES, SCRIPT_FILES };
