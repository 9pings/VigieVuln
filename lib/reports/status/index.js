'use strict';
/**
 * lib/reports/status/index.js — status.html, the page of a watching machine.
 *
 * The page is a function of status.json (vigievuln-watch-status/1, written by lib/watch/status.js):
 * served by `vigievuln watch serve`, it reads status.json beside it again every minute; opened from
 * disk, it shows the snapshot written into it. It carries its own script and styles, hashed in its
 * Content-Security-Policy, which forbids any request but the reading of files of its own origin.
 *
 * End of life: status.json does not carry it. enrichStatus() adds, per entry, what the findings of
 * its last check say (eol[] of fad-findings/1), without changing the file lib/watch/status.js writes.
 */
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { loadTemplate } = require('../templates');
const View = require('./view.js');

const HERE = __dirname;
const read = file => fs.readFileSync(file, 'utf8');
const sha = text => "'sha256-" + crypto.createHash('sha256').update(text, 'utf8').digest('base64') + "'";
const jsonForScript = value => JSON.stringify(value).replace(/</g, '\\u003c').replace(/\u2028/g, '\\u2028').replace(/\u2029/g, '\\u2029');

// The browser pieces, in load order: the severity scale, the texts, the kit, then the page's own.
const SCRIPTS = [path.join(HERE, '..', 'html', 'app', 'severity.js'), path.join(HERE, 'strings.js'), path.join(HERE, 'kit.js')];
const pageScript = files => [...SCRIPTS, ...files].map(read).join('\n');
const pageCss = files => [path.join(HERE, 'kit.css'), ...files].map(read).join('\n');

/**
 * A template: a loaded one (loadTemplate's result), a directory, a name (~/.vigie-vuln/templates/<name>,
 * then the templates VigieVuln ships), or nothing for the default. A refused template is an error.
 */
function resolveTemplate(template, { vars = {}, lang = 'en' } = {}) {
	if (template && typeof template === 'object' && 'css' in template) return template;
	let dir = null;
	if (typeof template === 'string' && template) {
		const candidates = [path.resolve(template)];
		if (/^[a-z0-9][a-z0-9-]{1,40}$/.test(template)) {
			candidates.push(path.join(require('../../cache/directory').getCacheDir(), 'templates', template));
			candidates.push(path.join(HERE, '..', 'templates', 'builtin', template));
		}
		dir = candidates.find(d => fs.existsSync(path.join(d, 'template.json')));
		if (!dir) throw new Error(`report template "${template}": no template.json found`);
	}
	const loaded = loadTemplate(dir, vars, lang);
	if (!loaded.ok) throw new Error(`report template refused:\n  ${loaded.errors.join('\n  ')}`);
	return loaded;
}
const brandOf = (template, lang) => ({ ...template.brand, ...(template.brand.byLang?.[lang] || {}), byLang: undefined, texts: undefined });

/** The whole page, one self-contained file. */
function page({ lang, title, template, css, script, csp, head = '', body }) {
	const brand = brandOf(template, lang);
	return `<!DOCTYPE html>
<html lang="${lang}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="${csp}">
<meta name="color-scheme" content="light dark"><meta name="robots" content="noindex"><meta name="referrer" content="no-referrer">${brand.favicon && /^data:image\/png;base64,[A-Za-z0-9+/=]+$/.test(brand.favicon) ? `\n<link rel="icon" type="image/png" href="${brand.favicon}">` : ''}
<title>${View.esc(title)}</title>
<style>${template.css}</style>
<style>${css}</style>${head}
</head><body>
${body}
<script>${script}</script>
</body></html>
`;
}

/**
 * status.html. options: lang ('en' | 'fr'), template (see resolveTemplate), vars, title (the machine's
 * name, default its host name), refreshSeconds (60), foldFrom (5: systems with the same tags fold into
 * one card from this many), fleetLinks (true: group cards link to fleet.html?group=…; or { tags key: href }), static (written to be served
 * with a status.json that may be missing), now (ms, for the first drawing).
 * → { html, csp, bytes }
 */
function statusPage(status, options = {}) {
	if (!View.valid(status)) throw new Error('not a vigievuln-watch-status/1 document');
	const lang = options.lang === 'fr' ? 'fr' : 'en';
	const template = resolveTemplate(options.template, { vars: options.vars, lang });
	const title = options.title || require('node:os').hostname();
	const script = pageScript([path.join(HERE, 'view.js'), path.join(HERE, 'runtime.js')]);
	const css = pageCss([path.join(HERE, 'status.css')]);
	// connect-src 'self': the page may read status.json beside it, and nothing else.
	const csp = `default-src 'none'; connect-src 'self'; script-src ${sha(script)}; style-src ${sha(template.css)} ${sha(css)}; img-src data:; base-uri 'none'; form-action 'none'`;
	const config = { lang, brand: brandOf(template, lang), source: 'status.json', title, refreshSeconds: options.refreshSeconds || 60, foldFrom: options.foldFrom || 5,
		fleetLinks: options.fleetLinks === true ? true : options.fleetLinks && typeof options.fleetLinks === 'object' ? options.fleetLinks : false, static: !!options.static, fleetIndex: typeof options.fleetIndex === 'string' ? options.fleetIndex : null };
	// The first drawing is in the file: readable without script, and what a reader of the file sees first.
	const first = View.render(status, { ...config, now: options.now ?? Date.now(), mode: options.static ? 'static' : 'live', failures: 0, every: config.refreshSeconds }).toString();
	const t = require('./kit.js').makeT(lang).t;
	const body = `<div class="solo status" id="vv-status" aria-live="polite">${first}</div>
<noscript><p class="banner note">${View.esc(t('page.noscript'))}</p></noscript>
<script type="application/json" id="vv-snapshot">${jsonForScript(status)}</script>
<script type="application/json" id="vv-config">${jsonForScript(config)}</script>`;
	const html = page({ lang, title: `${t('page.eyebrow')} — ${title}`, template, css, script, csp, body });
	return { html, csp, bytes: Buffer.byteLength(html) };
}

// ---------------------------------------------------------------- end of life per entry

/** An eol entry of fad-findings/1 → { product, cycle, date, state: 'eol' | 'soon' }. */
function eolFact(e, today) {
	const date = typeof e.eol === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(e.eol) ? e.eol : null;
	const state = e.status === 'unsupported' || (date && date > today) ? 'soon' : 'eol';
	return { product: String(e.product || ''), cycle: e.cycle || null, date, state };
}
function eolOfDoc(doc, today) {
	const seen = new Map();
	for (const e of doc?.eol || []) { if (!e || !e.product) continue; const f = eolFact(e, today); const k = f.product + '\u0000' + (f.cycle || ''); if (!seen.has(k)) seen.set(k, f); }
	return [...seen.values()].sort((a, b) => String(a.date).localeCompare(String(b.date)));
}

/**
 * status → a copy whose entries carry `eol` (what the findings of their last check say) when
 * `findingsOf(entry)` gives a fad-findings/1 document. Entries without one keep no eol field.
 */
function enrichStatus(status, { findingsOf, now = Date.now() } = {}) {
	const today = new Date(now).toISOString().slice(0, 10);
	return { ...status, entries: status.entries.map(e => {
		if (e.error || !findingsOf) return e;
		let doc = null;
		try { doc = findingsOf(e); } catch { doc = null; }
		return doc ? { ...e, eol: eolOfDoc(doc, today) } : e;
	}) };
}

module.exports = { statusPage, enrichStatus, eolOfDoc, resolveTemplate, page, pageScript, pageCss, sha, jsonForScript, brandOf };
