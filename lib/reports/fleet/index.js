'use strict';
/**
 * lib/reports/fleet/index.js — the fleet view of several systems that share tags.
 *
 *   fleetFromDocs(docs, options)        the factorised model (vigievuln-fleet-model/1, model.js)
 *   fleetPage(fleet, { lang, template, vars }) → { html, csp, bytes }: one self-contained page with
 *     five views (overview, by vulnerability, by host, drift, work dispatch); no request at display.
 *   fleetIndexPage(groups, options)     the list of the fleets a watching machine serves
 */
const path = require('node:path');
const { fleetFromDocs, deriveFleet, workOf } = require('./model.js');
const View = require('./view.js');
const S = require('../status');
const K = require('../status/kit.js');

const HERE = __dirname;

function fleetPage(fleet, options = {}) {
	const lang = options.lang === 'fr' ? 'fr' : 'en';
	const template = S.resolveTemplate(options.template, { vars: options.vars, lang });
	const brand = S.brandOf(template, lang);
	const script = S.pageScript([path.join(HERE, 'derive.js'), path.join(HERE, 'view.js'), path.join(HERE, 'runtime.js')]);
	const css = S.pageCss([path.join(HERE, 'fleet.css')]);
	const csp = `default-src 'none'; script-src ${S.sha(script)}; style-src ${S.sha(template.css)} ${S.sha(css)}; img-src data:; font-src data:; base-uri 'none'; form-action 'none'`;
	const t = K.makeT(lang).t;
	const first = View.render(fleet, { name: '', query: {} }, { lang, brand }).toString();
	const body = `<a class="skip" href="#vv-page">${K.esc(lang === 'fr' ? 'Aller au contenu' : 'Skip to content')}</a>
<div class="solo fleet" id="vv-fleet-page">${first}</div>
<dialog class="modal" id="vv-dialog" aria-label="${K.esc(t('fleet.ticket'))}"></dialog>
<script type="application/json" id="vv-fleet">${S.jsonForScript(fleet)}</script>
<script type="application/json" id="vv-config">${S.jsonForScript({ lang, brand })}</script>`;
	const html = S.page({ lang, title: `${t('fleet.page')} — ${fleet.title}`, template, css, script, csp, body });
	return { html, csp, bytes: Buffer.byteLength(html) };
}

/** The fleets served by a watching machine: [{ key, hosts }] → a small page of links to fleet.html?group=. */
function fleetIndexPage(groups, options = {}) {
	const lang = options.lang === 'fr' ? 'fr' : 'en';
	const template = S.resolveTemplate(options.template, { vars: options.vars, lang });
	const brand = S.brandOf(template, lang), t = K.makeT(lang).t;
	const css = S.pageCss([path.join(HERE, 'fleet.css')]);
	const csp = `default-src 'none'; style-src ${S.sha(template.css)} ${S.sha(css)}; img-src data:; font-src data:; base-uri 'none'; form-action 'none'`;
	const body = K.html`<div class="solo fleet"><header class="fleet-top">${K.logo(brand)}<div><p class="eyebrow"><span class="brand-name">${K.brandName(brand)}</span></p><h1>${t('fleet.index.title')}</h1><p class="lede">${t('fleet.index.lede')}</p></div></header>
		${groups.length ? K.html`<div class="card card-pad"><ul class="eollist">${groups.map(g => K.html`<li><a href="fleet.html?group=${encodeURIComponent(g.key)}"><b>${g.key}</b></a> · ${t('fleet.eol.hosts', { n: g.hosts })}</li>`)}</ul></div>` : K.html`<p class="muted">${t('fleet.index.none')}</p>`}
		<p class="colophon"><a href="status.html">status.html</a></p></div>`.toString();
	const html = S.page({ lang, title: t('fleet.index.title'), template, css, script: '', csp, body }).replace('<script></script>\n', '');
	return { html, csp, bytes: Buffer.byteLength(html) };
}

module.exports = { fleetFromDocs, deriveFleet, workOf, fleetPage, fleetIndexPage, handover: View.handover };
