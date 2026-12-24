/* lib/reports/status/kit.js — the pieces of the watch pages (status page, fleet view): escaping,
   icons, severity badges, bars, the translator. Pure: runs in Node (pages rendered at build time,
   tests) and in the browser (the pages' scripts). Every interpolated value is escaped unless it is
   itself the result of html`…`. Severity marks and words come from lib/reports/html/app/severity.js. */
(function (root, factory) {
	if (typeof module === 'object' && module.exports) module.exports = factory(require('../html/app/severity.js'), require('./strings.js'), require('../html/app/typography.js'));
	else root.VVKit = factory(root.VVSeverity, root.VVStrings, root.VVTypo);
})(typeof self !== 'undefined' ? self : this, function (SEVERITY, STRINGS, TYPO) {
	'use strict';
	const SET = SEVERITY.SETS[SEVERITY.active];
	const ESC = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
	const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ESC[c]);
	class Raw { constructor(s) { this.s = s; } toString() { return this.s; } }
	const out = v => v == null || v === false || v === true ? '' : v instanceof Raw ? v.s : Array.isArray(v) ? v.map(out).join('') : esc(v);
	function html(strings, ...values) {
		let s = strings[0];
		for (let i = 0; i < values.length; i++) s += out(values[i]) + strings[i + 1];
		return new Raw(s);
	}
	const ICONS = {
		check: 'M4 10.5 8 14.5 16 5.5', warn: 'M10 3 18 17H2zM10 8v4M10 14.5v.5', info: 'M10 3a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM10 9v5M10 6.5v.5',
		x: 'M5 5l10 10M15 5 5 15', project: 'M3 5h5l2 2h7v9H3z', image: 'M10 2 17 6v8l-7 4-7-4V6zM3 6l7 4 7-4M10 10v8', system: 'M3 4h14v9H3zM7 17h6M10 13v4',
		hosts: 'M3 4h14v4H3zM3 12h14v4H3zM6 6h.5M6 14h.5', copy: 'M7 7h9v10H7zM4 13V3h9', user: 'M10 10a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7zM3.5 17a6.5 6.5 0 0 1 13 0',
		list: 'M3 5h2M8 5h9M3 10h2M8 10h9M3 15h2M8 15h9', delta: 'M10 4 17 16H3z', plan: 'M4 4h12v13H4zM7 8h6M7 11h6M7 14h3', home: 'M3 8.5 10 3l7 5.5V17H12v-5H8v5H3z',
	};
	const icon = (name, size = 16) => new Raw(`<svg class="ico" width="${size}" height="${size}" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="${ICONS[name] || ICONS.info}"/></svg>`);
	// A sign of the scale: the Unicode character itself (a copied text keeps it), drawn by the sign fonts
	// (--font-sign) in a box of fixed width. The space after it stays in the copied text ("💣 Critique") and is
	// clipped on screen. Hidden from assistive technologies: the word beside it is the text alternative.
	const sign = (ch, cls) => new Raw(`<span class="g ${cls || ''}" aria-hidden="true">${ch} </span>`);
	const glyph = i => sign(SET.levels[i].char, 'gc-' + i);
	// The level of a whole target (an alert line of a project or a host): the gauge, named "Niveau : critique".
	const level = (c, i) => new Raw(SEVERITY.gauge(i, c.t('sev.level', { w: SEVERITY.word(i, c.lang).toLocaleLowerCase(c.lang) })));

	/** A translator over lib/reports/status/strings.js: t('key', { n, name… }); "a|b" is singular|plural. */
	function makeT(lang) {
		const dict = STRINGS[lang] || STRINGS.en, nf = new Intl.NumberFormat(lang === 'fr' ? 'fr-FR' : 'en-GB');
		const plural = (text, n) => { const p = String(text).split('|'); return p.length === 1 ? p[0] : (lang === 'fr' ? n < 2 : n === 1) ? p[0] : p[1]; };
		const t = (key, vars) => {
			let text = dict[key] ?? STRINGS.en[key] ?? key;
			text = TYPO.apply(lang, vars && 'n' in vars ? plural(text, vars.n) : text.split('|')[0]);
			return text.replace(/\{(\w+)\}/g, (_, k) => vars && vars[k] != null ? (typeof vars[k] === 'number' ? nf.format(vars[k]) : String(vars[k])) : '');
		};
		const date = iso => { if (!iso) return '—'; const d = new Date(iso); if (isNaN(d)) return String(iso); const s = new Intl.DateTimeFormat(lang === 'fr' ? 'fr-FR' : 'en-GB', { year: 'numeric', month: 'long', day: 'numeric', timeZone: 'UTC' }).format(d); return lang === 'fr' ? s.replace(/^1 /, '1er ') : s; };
		/** "12 s ago" / "il y a 12 s", from an ISO instant to `now` (ms). */
		const ago = (iso, now) => {
			const s = Math.max(0, (now - Date.parse(iso)) / 1000);
			const [n, unit] = s < 90 ? [Math.round(s), 's'] : s < 5400 ? [Math.round(s / 60), 'min'] : s < 129600 ? [Math.round(s / 3600), 'h'] : [Math.round(s / 86400), 'd'];
			return t('ago.' + unit, { n });
		};
		return { t, lang, colon: lang === 'fr' ? '\u00A0: ' : ': ', n: x => nf.format(x), plural, date, ago, day: iso => iso ? String(iso).slice(0, 10) : '—' };
	}

	const word = (c, i) => SEVERITY.word(i, c.lang);
	const plural = (c, i, n) => c.plural((SET.plurals[c.lang] || SET.plurals.en)[i], n);
	// A badge always carries its word: a level is never told by colour alone.
	const pill = (c, i) => html`<span class="pill s${i}">${sign(SET.levels[i].char)}${word(c, i)}</span>`;
	const countPill = (c, i, n) => n
		? html`<span class="pill s${i} n">${sign(SET.levels[i].char)}${c.n(n)} ${plural(c, i, n)}</span>`
		: html`<span class="pill zero n">${sign(SET.levels[i].char)}0 ${plural(c, i, 0)}</span>`;
	const sev = (c, i, score) => html`<span class="sev">${pill(c, i)}${score != null ? html`<span class="score">${Number(score).toFixed(1)}</span>` : ''}</span>`;
	const kevPill = (c, label) => html`<span class="pill kev">${sign(SET.kev.char)}${label || 'KEV'}</span>`;
	const kevCount = (c, n, label) => n ? html`<span class="pill kev n">${sign(SET.kev.char)}${c.n(n)} ${label || 'KEV'}</span>` : '';
	const eolName = e => e.product + (e.cycle && !String(e.product).includes(e.cycle) ? ' ' + e.cycle : '');
	// 'eol', 'soon' (an end-of-life date ahead) or 'unsupported' (active support ended, security fixes still published).
	const eolPill = (c, e) => { const state = e ? e.state : 'eol', cls = state === 'soon' ? 'soon' : state === 'unsupported' ? 'unsupported' : '';
		return html`<span class="pill eol ${cls}">${sign(SET.eol.char)}${c.t(state === 'unsupported' ? 'eol.unsupported' : state === 'soon' ? 'eol.soon' : 'eol.short')}</span>`; };
	const sevCounts = (c, counts) => html`<span class="sevcounts">${counts.map((n, i) => n ? countPill(c, i, n) : '')}</span>`;
	function sevBar(c, counts, height = 8) {
		const total = counts.reduce((a, b) => a + b, 0);
		if (!total) return html`<span class="bar" aria-hidden="true"><svg height="${height}"></svg></span>`;
		let x = 0; const rects = [], label = [];
		counts.forEach((n, i) => { if (!n) return; const w = n / total * 100; rects.push(`<rect class="s${i}" x="${x.toFixed(3)}%" width="${w.toFixed(3)}%" height="${height}"></rect>`); label.push(word(c, i) + ' ' + n); x += w; });
		return new Raw(`<span class="bar" role="img" aria-label="${esc(label.join(', '))}"><svg height="${height}">${rects.join('')}</svg></span>`);
	}
	const ratio = (c, n, of, cls, label) => html`<span class="ratio"><span class="num"><b>${c.n(n)}</b> / ${c.n(of)}</span>${new Raw(`<span class="bar" role="img" aria-label="${esc(label + ' ' + n + ' / ' + of)}"><svg height="8"><rect class="${esc(cls)}" x="0" width="${(of ? n / of * 100 : 0).toFixed(2)}%" height="8"></rect></svg></span>`)}</span>`;
	const brandName = brand => { const name = brand.name || 'VigieVuln', a = brand.nameAccent; return a && name.endsWith(a) ? html`${name.slice(0, -a.length)}<strong>${a}</strong>` : html`${name}`; };
	const logo = brand => brand.logo && /^data:image\/(?:png|jpeg|svg\+xml);base64,[A-Za-z0-9+/=]+$/.test(brand.logo) ? new Raw(`<img src="${brand.logo}" alt="" width="34" height="34">`) : '';
	const SEVI = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, UNKNOWN: 4 };
	return { SET, SEVERITY, esc, Raw, html, icon, glyph, level, sign, makeT, word, plural, pill, countPill, sev, kevPill, kevCount, eolName, eolPill, sevCounts, sevBar, ratio, brandName, logo, SEVI };
});
