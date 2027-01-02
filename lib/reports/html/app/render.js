/* lib/reports/html/app/render.js — pure render functions: (context, route) → HTML string.
   The same file runs in Node (static first screen, print version, golden-file tests) and in
   the browser (navigation). No DOM access here. Every interpolated value is escaped unless
   it is itself the result of html`…`. */
(function (root, factory) {
	if (typeof module === 'object' && module.exports) module.exports = factory(require('./severity.js'), require('./typography.js'));
	else root.VVRender = factory(root.VVSeverity, root.VVTypo);
})(typeof self !== 'undefined' ? self : this, function (SEVERITY, TYPO) {
	'use strict';
	const SET = SEVERITY.SETS[SEVERITY.active];

	// ---------- escaping
	const ESC = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
	const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ESC[c]);
	class Raw { constructor(s) { this.s = s; } toString() { return this.s; } }
	const out = v => v == null || v === false || v === true ? '' : v instanceof Raw ? v.s : Array.isArray(v) ? v.map(out).join('') : esc(v);
	function html(strings, ...values) {
		let s = strings[0];
		for (let i = 0; i < values.length; i++) s += out(values[i]) + strings[i + 1];
		return new Raw(s);
	}
	const join = (list, sep) => new Raw(list.map(out).join(out(sep)));
	// Only http(s) links leave the report, and they say so to assistive technology.
	const safeUrl = u => { try { const p = new URL(u); return ['http:', 'https:'].includes(p.protocol) && !p.username ? p.href : null; } catch { return null; } };
	const hostOf = u => { try { return new URL(u).hostname.replace(/^www\./, ''); } catch { return ''; } };

	// ---------- context
	// The owner the remediation plan could not establish: its name is a label of the report, not data.
	const UNRESOLVED = 'Unresolved ownership';
	function makeContext(model, lang, dict, extra = {}) {
		const strings = dict[lang] || dict.en;
		const fr = lang === 'fr';
		const nf = new Intl.NumberFormat(fr ? 'fr-FR' : 'en-GB');
		const plural = (text, n) => { const parts = String(text).split('|'); return parts.length === 1 ? parts[0] : (fr ? n < 2 : n === 1) ? parts[0] : parts[1]; };
		const setWords = {}; { const w = SET.words && (SET.words[lang] || SET.words.en), pl = SET.plurals && (SET.plurals[lang] || SET.plurals.en); if (w) w.forEach((x, i) => { setWords['sev.' + i] = x; }); if (pl) pl.forEach((x, i) => { setWords['sev.' + i + '.p'] = x; }); }
		// The wording takes the language's typography (typography.js) before its values are filled in: data is never touched.
		const t = (key, vars) => {
			let text = extra.texts?.[key] ?? setWords[key] ?? strings[key] ?? dict.en[key] ?? key;
			if (vars && 'n' in vars) text = plural(text, vars.n);
			else text = text.split('|')[0];
			return TYPO.apply(lang, text).replace(/\{(\w+)\}/g, (_, k) => vars && vars[k] != null ? (typeof vars[k] === 'number' ? nf.format(vars[k]) : String(vars[k])) : '');
		};
		// Long dates in running text ("1er décembre 2021", "1 December 2021"); tables keep ISO days (day()).
		const date = iso => {
			if (!iso) return '—';
			const d = new Date(String(iso).length === 10 ? iso + 'T00:00:00Z' : iso);
			if (isNaN(d)) return String(iso);
			const text = new Intl.DateTimeFormat(fr ? 'fr-FR' : 'en-GB', { year: 'numeric', month: 'long', day: 'numeric', timeZone: 'UTC' }).format(d);
			return fr ? text.replace(/^1 /, '1er ') : text;
		};
		const day = iso => iso ? String(iso).slice(0, 10) : '—';
		// A decimal ("0,5" / "0.5") and a percentage ("12,0 %" / "12.0%"). CVSS scores keep their own notation (9.8).
		const dec = (x, digits = 1) => new Intl.NumberFormat(fr ? 'fr-FR' : 'en-GB', { minimumFractionDigits: digits, maximumFractionDigits: digits }).format(x);
		const pct = (x, digits = 0) => dec(x, digits) + (fr ? '\u00A0%' : '%');
		// The tool's own sentences recorded in English in the scan data, and its codes, in the reader's language
		// (translated when the page was built: html/messages.js). Anything else is shown as recorded.
		const tr = fr && model.texts?.fr || null;
		const msg = s => tr && typeof s === 'string' ? tr[s] ?? s : s;
		const code = s => tr && s != null ? tr['code:' + s] ?? s : s;
		// Target names that are a label of the report rather than data.
		const m = model.targets?.some(x => x.name === UNRESOLVED) ? { ...model, targets: model.targets.map(x => x.name === UNRESOLVED ? { ...x, name: t('target.unresolved') } : x) } : model;
		return { m, lang, t, tEn: key => dict.en[key], n: x => nf.format(x), plural, date, day, dec, pct, msg, code, colon: fr ? '\u00A0: ' : ': ', semi: fr ? '\u202F; ' : '; ',
			state: extra.state || { assign: {}, status: {} }, brand: extra.brand || {}, details: extra.details || null, ...extra };
	}

	// ---------- icons (inline, stroke)
	const ICONS = {
		home: 'M3 8.5 10 3l7 5.5V17H12v-5H8v5H3z', chart: 'M10 3a7 7 0 1 0 7 7h-7zM12.5 2.5a5.5 5.5 0 0 1 5 5h-5z', targets: 'M3 5h14M3 10h14M3 15h14', plan: 'M4 4h12v13H4zM7 8h6M7 11h6M7 14h3',
		list: 'M3 5h2M8 5h9M3 10h2M8 10h9M3 15h2M8 15h9', clock: 'M10 3a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM10 6v4l3 2',
		delta: 'M10 4 17 16H3z', check: 'M4 10.5 8 14.5 16 5.5', book: 'M4 3h10a2 2 0 0 1 2 2v12H6a2 2 0 0 1-2-2zM4 15a2 2 0 0 1 2-2h10',
		search: 'M9 3a6 6 0 1 0 0 12A6 6 0 0 0 9 3zM13.5 13.5 17 17', copy: 'M7 7h9v10H7zM4 13V3h9', link: 'M8 12l4-4M7 9 5.5 10.5a3 3 0 0 0 4 4L11 13M13 11l1.5-1.5a3 3 0 0 0-4-4L9 7',
		chevron: 'M7 4l6 6-6 6', menu: 'M3 5h14M3 10h14M3 15h14', ext: 'M11 4h5v5M16 4l-7 7M14 12v4H4V6h4', warn: 'M10 3 18 17H2zM10 8v4M10 14.5v.5',
		info: 'M10 3a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM10 9v5M10 6.5v.5', x: 'M5 5l10 10M15 5 5 15', printer: 'M6 7V3h8v4M5 14H3V8h14v6h-2M6 12h8v5H6z',
		project: 'M3 5h5l2 2h7v9H3z', application: 'M3 4h14v12H3zM3 8h14', image: 'M10 2 17 6v8l-7 4-7-4V6zM3 6l7 4 7-4M10 10v8', system: 'M3 4h14v9H3zM7 17h6M10 13v4',
		unresolved: 'M10 3a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM8 8a2 2 0 1 1 3 1.7c-.6.4-1 .8-1 1.5M10 14v.5', user: 'M10 10a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7zM3.5 17a6.5 6.5 0 0 1 13 0', hosts: 'M3 4h14v4H3zM3 12h14v4H3zM6 6h.5M6 14h.5',
	};
	const icon = (name, size = 16) => new Raw(`<svg class="ico" width="${size}" height="${size}" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="${ICONS[name] || ICONS.info}"/></svg>`);

	// ---------- severity: symbol + word + badge + colour (tools/app/severity.js holds the set)
	// A sign of the scale: the Unicode character itself (a copied text keeps it), drawn by the sign fonts
	// (--font-sign) in a box of fixed width. The space after it stays in the copied text ("💣 Critique") and is
	// clipped on screen. Hidden from assistive technologies: the word beside it is the text alternative.
	const sign = (ch, cls) => new Raw(`<span class="g ${cls || ''}" aria-hidden="true">${ch} </span>`);
	// A coloured mark alone (menus, legends beside a word).
	const glyph = i => sign(SET.levels[i].char, 'gc-' + i);
	// The level of a whole target (menu, alerts): the gauge, named by its label ("Niveau : critique"). The emoji stay
	// on counts and single vulnerabilities. `i` null: no vulnerability, or nothing assessed (`na`).
	const level = (c, i, na) => new Raw(SEVERITY.gauge(i, i == null ? c.t(na ? 'sev.level.na' : 'sev.level.none') : c.t('sev.level', { w: sevWord(c, i).toLocaleLowerCase(c.lang) })));
	// A set may name its levels itself (set D: majeure, modérée, mineure).
	const sevWord = (c, i) => (SET.words && (SET.words[c.lang] || SET.words.en) || [])[i] || c.t('sev.' + i);
	const sevPlural = (c, i, n) => c.plural((SET.plurals && (SET.plurals[c.lang] || SET.plurals.en) || [])[i] || c.t('sev.' + i + '.p', { n }), n);
	// The rating of the source rides along as a tooltip (CRITICAL, HIGH…), as the sources write it.
	const SOURCE_RATING = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'];
	const pill = (c, i) => html`<span class="pill s${i}" title="${SOURCE_RATING[i]}">${sign(SET.levels[i].char)}${sevWord(c, i)}</span>`;
	const kevPill = (c, label) => html`<span class="pill kev">${sign(SET.kev.char)}${label || 'KEV'}</span>`;
	const malPill = c => html`<span class="pill mal">${sign(SET.mal.char)}${(SET.mal.label && c && (SET.mal.label[c.lang] || SET.mal.label.en)) || 'MAL'}</span>`;
	const sev = (c, i, score) => html`<span class="sev">${pill(c, i)}${score != null ? html`<span class="score">${Number(score).toFixed(1)}</span>` : ''}</span>`;
	// Counts: critical and high as filled badges, the rest as calm figures. `labels` adds the words.
	const sevCounts = (c, counts, opts = {}) => html`<span class="sevcounts ${opts.labels ? 'labelled' : ''}">${counts.map((n, i) => {
		if (!(n || opts.zeros) || (i === 4 && !n)) return '';
		// With one sign for every level, the word is the only thing that tells them apart: it is always written.
		const word = sevPlural(c, i, n), labels = opts.labels || SET.sameGlyph || (SET.wordAlways && !opts.compact);
		if (i < 2 || SET.allPills) return html`<span class="pill s${i} n ${n ? '' : 'zero'}">${sign(SET.levels[i].char)}${c.n(n)}${labels ? html` ${word}` : html`<span class="sr"> ${word}</span>`}</span>`;
		return html`<span class="calm ${n ? '' : 'zero'}">${glyph(i)}<b>${c.n(n)}</b>${labels ? html` ${word}` : html`<span class="sr"> ${word}</span>`}</span>`;
	})}</span>`;
	// "Alpine Linux v3.19" already names its branch; "Spring Framework" does not.
	const eolName = e => e.product + (e.cycle && !String(e.product).includes(e.cycle) ? ' ' + e.cycle : '');
	// The state of an entry (lib/reports/model): 'eol', 'soon' (an end-of-life date ahead), or 'unsupported' (active
	// support ended, security fixes still published), which is never worded as an end of life.
	const eolWhen = (c, e, short) => e.state === 'unsupported' ? c.t(e.support ? 'eol.unsupported.since' : 'eol.unsupported', { d: e.support })
		: c.t((e.state === 'eol' ? 'eol.since' : 'eol.on') + (short ? '.short' : ''), { d: e.date || '?' });
	const eolPill = (c, e, long) => { const s = e ? e.state : 'eol';
		return html`<span class="pill eol ${s === 'eol' ? '' : s}">${sign(SET.eol.char)}${long && e ? html`${eolName(e)} · ${eolWhen(c, e)}` : c.t(s === 'eol' ? 'eol.short' : 'eol.' + s)}</span>`; };
	// The badge of a target: its end of life first, else its being out of active support.
	const targetEolPill = (c, t) => { const e = t.eol[0] || t.support[0]; return e ? eolPill(c, e) : ''; };
	// A badge always says what it counts: "☠️ 2 exploitées" when the caller gives no word of its own.
	const kevCount = (c, n, label) => n ? html`<span class="pill kev n">${sign(SET.kev.char)}${c.n(n)} ${label || c.plural(c.t('home.xp.short', { n }), n)}</span>` : '';
	const worst = counts => { const i = counts.findIndex(n => n > 0); return i < 0 ? null : i; };

	// Segmented bar: percentages for widths, pixels for gaps, so it stays crisp at any width.
	function bar(c, parts, height = 8) {
		const total = parts.reduce((n, p) => n + p.n, 0);
		if (!total) return html`<span class="bar" aria-hidden="true"><svg height="${height}"></svg></span>`;
		let x = 0; const rects = [], label = [];
		for (const p of parts) {
			if (!p.n) continue;
			const w = p.n / total * 100;
			rects.push(`<rect class="${p.cls}" x="${x.toFixed(3)}%" width="${w.toFixed(3)}%" height="${height}" data-tip="${esc(p.label + c.colon + c.n(p.n) + ' (' + c.pct(w) + ')')}"></rect>`);
			if (x > 0) rects.push(`<rect class="gap" x="${x.toFixed(3)}%" width="2" height="${height}" transform="translate(-1 0)"></rect>`);
			label.push(p.label + ' ' + c.n(p.n));
			x += w;
		}
		return new Raw(`<span class="bar" role="img" aria-label="${esc(label.join(', '))}"><svg height="${height}">${rects.join('')}</svg></span>`);
	}
	function meter(c, value, max, label, cls = 'one') {
		const w = max ? Math.max(1.5, value / max * 100) : 0;
		return new Raw(`<span class="bar" role="img" aria-label="${esc(label + ' ' + c.n(value))}"><svg height="8"><rect class="${cls}" x="0" width="${w.toFixed(2)}%" height="8" data-tip="${esc(label + c.colon + c.n(value))}"></rect></svg></span>`);
	}
	const sevBar = (c, counts, height) => bar(c, counts.map((n, i) => ({ n, cls: 's' + i, label: c.t('sev.' + i) })), height);

	// ---------- model helpers
	const F = c => c.m.F;
	const D = c => c.m.dict;
	const advId = (c, i) => D(c).adv[F(c).a[i]];
	const compOf = (c, i) => D(c).comp[F(c).c[i]] ?? '?';
	const verOf = (c, i) => F(c).v[i] < 0 ? null : D(c).ver[F(c).v[i]];
	const fixOf = (c, i) => F(c).fx[i] < 0 ? null : D(c).fix[F(c).fx[i]];
	const targetHref = t => '#/t/' + t.id;
	const findingHref = (c, i) => '#/f/' + F(c).k[i];
	const urgency = (a, b) => (b.xp > 0) - (a.xp > 0) || (worst(a.sev) ?? 9) - (worst(b.sev) ?? 9) || b.sev[0] - a.sev[0] || b.sev[1] - a.sev[1] || b.findings - a.findings || a.index - b.index;
	// A direct action: it fixes vulnerabilities, or it leaves an end-of-life branch.
	const isMain = a => !a.exception && (a.n > 0 || a.kind === 'migration');
	// Exploited first, then critical, then leaving an end-of-life branch, then the rest by severity.
	const urgencyRank = a => a.kind === 'migration' ? (!a.eol || a.eol.state === 'eol' ? 0.5 : 2.5) : a.sev;
	const actionUrgency = (a, b) => (b.xp.length > 0) - (a.xp.length > 0) || urgencyRank(a) - urgencyRank(b) || b.n - a.n || a.index - b.index;
	const scanOf = (c, t) => c.m.scans[t.scan];

	function actionTitle(c, a) {
		const t = c.m.targets[a.t];
		if (a.exception) return a.comp;
		if (a.kind === 'migration') return c.t(a.eol.system ? 'act.migrate.system' : 'act.migrate', { c: a.comp.replace(/\s+v?[\d.]+$/, '') });
		if (a.kind === 'image' && t.meta?.update?.ended) return c.t('act.image.ended', { p: t.meta.update.ended.product + ' ' + t.meta.update.ended.cycle });
		if (a.kind === 'image' && t.meta?.update?.newest && a.to?.endsWith(':' + t.meta.update.newest.tag)) return c.t('act.image.newest');
		if (a.kind === 'image') return c.t(t.meta?.update?.status === 'current' ? 'act.image.branch' : 'act.image.rebuild');
		if (['system-packages', 'windows-update', 'android-update', 'reboot', 'remove-old-kernels'].includes(a.kind)) return c.t('act.' + a.kind);
		if (a.kind === 'android-app-update') return c.t('act.android-app-update', { c: a.comp });
		if (a.kind === 'core') return c.t('act.core', { c: a.comp });
		return c.t('act.update', { c: a.comp });
	}
	// The remediation model names a whole-target change in English ("Windows cumulative update"): the report says it in its language.
	const COMP_KEYS = { 'windows-update': 'comp.windows-update', 'android-update': 'comp.android-update', 'system-packages': 'comp.system-packages', reboot: 'comp.reboot' };
	// In English the model's own label is kept as written (it is what findings.json says).
	const compLabel = (c, a) => c.lang === 'en' ? a.comp : a.kind === 'image' ? actionTitle(c, a) : COMP_KEYS[a.kind] ? c.t(COMP_KEYS[a.kind]) : a.comp;
	// "12 packages" (system-packages) is a count the model wrote in English.
	const fromLabel = (c, a) => { const m = a.kind === 'system-packages' && /^(\d+) packages$/.exec(String(a.from || '')); return m ? c.t('comp.packages', { n: Number(m[1]) }) : a.from; };
	const squash = s => String(s || '').replace(/\s+/g, ' ').trim();
	function versionMove(c, a) {
		const next = a.exception && (a.later || []).find(x => x.successor)?.successor;
		if (next) { const h = next.find(x => x.fixed && !x.known) || next.find(x => x.fixed) || next[next.length - 1]; return html`<span class="ver-move">${a.from || '?'}<span class="arrow" aria-hidden="true">→</span><span class="sr"> → </span>${h.name} ${h.version}</span>`; }
		if (a.exception || a.toStatus === 'own-module') return a.from ? html`<span class="ver-move">${a.from}</span>` : '';
		// Removing the older kernels moves to no version: the maintenance item lists them.
		if ((!a.from && !a.to) || a.kind === 'remove-old-kernels') return '';
		return html`<span class="ver-move">${fromLabel(c, a) || '?'}<span class="arrow" aria-hidden="true">→</span><span class="sr"> → </span>${a.to || html`<span class="muted">${c.t('act.to.tbd')}</span>`}</span>`;
	}
	function versionJump(c, a) {
		const parse = v => { const m = String(v || '').replace(/^v/, '').match(/^(\d+)(?:\.(\d+))?/); return m ? [Number(m[1]), Number(m[2] || 0)] : null; };
		const from = parse(a.from), to = parse(a.to);
		// The updates of an installed application are not a migration.
		if (!from || !to || a.kind === 'image' || a.kind === 'android-app-update') return null;
		if (to[0] > from[0]) return c.t('jump.major', { n: to[0] - from[0] });
		if (to[0] === from[0] && to[1] > from[1]) return c.t('jump.minor', { n: to[1] - from[1] });
		if (to[0] === from[0] && to[1] === from[1]) return c.t('jump.patch');
		return null;
	}
	const kindLabel = (c, t) => c.t('kind.' + t.kind);
	const RELATIONS = ['self', 'direct', 'transitive', 'dependency', 'unknown', 'na'];
	const FILE_KINDS = ['javascript', 'archives', 'binaries', 'certificates'];
	// The file that declares a project, when its name is not that path.
	const pathOf = t => t.kind === 'project' && t.location && !String(t.name).includes(t.location) ? html` · <span class="mono">${t.location}</span>` : '';
	const targetName = (c, t) => t.sharedFiles ? c.t('files.shared') : t.name;
	const relationCounts = (c, counts) => RELATIONS.filter(key => counts?.[key]).map(key => c.n(counts[key]) + ' · ' + relationLabel(c, key)).join(' / ');
	const relationLabel = (c, value) => c.t('finding.' + (RELATIONS.includes(value) ? value : 'unknown'));

	// Without findings, a system whose state says an absence proves nothing (end of life, not identified, not assessed)
	// is not told clean; nor a project whose packages no source covering them checked (t.notAssessed, lib/scan/freshness.js).
	const unproven = d => d && ['end-of-life', 'not-identified', 'not-assessed'].includes(d.state);
	const noneText = (c, t) => unproven(t.decision) ? c.t('g.state.' + t.decision.state) : t.notAssessed ? c.t('g.state.not-assessed') : t.sharedFiles ? c.t('files.shared.lede') : c.t('t.sum.none');
	// "158 distribution packages (AlmaLinux:9)", for each package group of a target never checked.
	const notAssessedText = (c, t) => (t.notAssessed || []).map(x => `${c.t('t.na.' + x.group, { n: x.packages })}${x.ecosystems.length ? ` (${x.ecosystems.join(', ')})` : ''}`).join(', ');
	function targetSummary(c, t) {
		const parts = [];
		if (!t.findings && !t.fileFindings?.javascript && !t.dev) parts.push(html`${noneText(c, t)}`);
		else if (t.findings) {
			const sevText = [0, 1].filter(i => t.sev[i]).map(i => c.n(t.sev[i]) + ' ' + sevPlural(c, i, t.sev[i])).join(', ');
			parts.push(html`<b>${c.t('t.sum.count', { n: t.findings })}</b>${sevText ? ' (' + sevText + ')' : ''}, ${t.xp ? html`<b>${c.t('t.sum.xp', { n: t.xp })}</b>` : c.t('t.sum.noxp')}.`);
			const bits = [];
			if (t.actions) bits.push(c.t('t.sum.actions', { n: t.actions }));
			if (t.nofix) bits.push(c.t('t.sum.nofix', { n: t.nofix }));
			if (bits.length) parts.push(html` ${bits.join(' ; ').replace(/^./, x => x.toUpperCase())}.`);
		}
		if (t.dev) parts.push(html` ${c.t('home.dev', { n: t.dev })}`);
		if (t.fileFindings?.javascript) parts.push(html` <a href="${targetHref(t)}/javascript">${c.t('files.retire', { n: t.fileFindings.javascript })}</a>`);
		if (t.eol.length) parts.push(html` ${c.t('t.sum.eol', { p: [...new Set(t.eol.map(eolName))].join(', ') }).replace(/^./, x => x.toUpperCase())}.`);
		if (t.support.length) parts.push(html` ${c.t('t.sum.unsupported', { p: [...new Set(t.support.map(eolName))].join(', ') }).replace(/^./, x => x.toUpperCase())}.`);
		if (t.notAssessed) parts.push(html` ${c.t('t.notassessed.title', { p: notAssessedText(c, t) })}`);
		if (targetPartial(c, t) && t.checked?.state !== 'none') parts.push(html` ${c.t('t.sum.incomplete')}`);
		return new Raw(parts.map(out).join(''));
	}
	// The verification of a scan in the reader's language (lib/freshness/statement.js, computed in both).
	const vText = (c, scan) => scan?.verification ? scan.verification.text[c.lang] || scan.verification.text.en : null;
	// A target's own state: partly checked only when units of this target were not checked (never the scan's for all).
	const targetPartial = (c, t) => t.checked ? t.checked.state !== 'complete' : !scanOf(c, t).complete;
	function targetState(c, t) {
		return html`${targetPartial(c, t) && t.checked?.state !== 'none' ? html`<span class="chip fail">${icon('warn', 13)}${c.t('t.incomplete')}${t.checked?.unverified ? ` · ${c.n(t.checked.unverified)}` : ''}</span>` : ''}
			${t.notAssessed ? html`<span class="chip eol-chip">${c.t('t.notassessed')}</span>` : ''}
			${t.limits ? html`<span class="chip info">${c.t('t.limits', { n: t.limits })}</span>` : ''}
`;
	}

	// ---------- the decision view of a system: what closes its vulnerabilities (lib/findings/system-summary.js)
	const GESTURE_ORDER = ['package-update', 'reboot', 'no-fix', 'not-running'];
	const stateChip = (c, d) => html`<span class="chip ${d.state === 'end-of-life' ? 'eol-chip' : d.state === 'not-assessed' ? 'eol-chip' : d.state === 'incomplete' ? 'fail' : d.state === 'vulnerable' ? 'info' : 'ok'}">${c.t('g.state.' + d.state)}</span>`;
	// Nothing found on this system is a distribution package (Android, Windows): its state is a chip of the heading, the action list says what closes its findings.
	const noPackageView = (d, t) => !!t?.findings && d.pairs === 0 && !GESTURE_ORDER.some(g => d.gestures[g]);
	function decisionBlock(c, d, compact, t) {
		if (!d || noPackageView(d, t)) return '';
		// On the synthesis the lane facts already give what an update closes and what has no fix: only the other gestures.
		const items = GESTURE_ORDER.filter(g => d.gestures[g] && !(compact && ['package-update', 'no-fix'].includes(g))).map(g => html`<span class="gesture g-${g}">${c.t('g.' + g)}${c.colon}<b class="num">${c.n(d.gestures[g])}</b>${g === 'reboot' ? html` <span class="muted">(${c.t('g.reboot.required')})</span>` : ''}</span>`);
		if (compact) return items.length ? html`<div class="lane-facts gestures">${items}</div>` : '';
		return html`<section class="card card-pad decision"><h3>${c.t('g.title')}</h3><p class="muted">${c.t(d.derived ? 'g.lede.derived' : 'g.lede')}</p>
			${d.state ? html`<p>${stateChip(c, d)}</p>` : ''}
			<div class="gestures mt">${items.length ? items : unproven(d) ? '' : html`<span class="muted">${c.t('home.none')}</span>`}</div>
			${d.pairs != null ? html`<p class="muted mt">${c.t('g.pairs', { n: d.pairs, s: d.sourcePackages ?? '?' })}</p>` : ''}
			${d.kernel ? html`<p class="muted">${c.t('g.kernel.' + (d.kernel.state || 'unknown'), { r: d.kernel.release || '?' })}${d.kernel.reboot && d.kernel.reboot.length ? html` · ${c.t('g.kernel.reboot', { r: d.kernel.reboot.join(', ') })}` : ''}</p>` : ''}</section>`;
	}

	// ---------- shell
	const brandName = brand => { const name = brand.name || 'VigieVuln', a = brand.nameAccent; return a && name.endsWith(a) ? html`${name.slice(0, -a.length)}<strong>${a}</strong>` : html`${name}`; };
	// VigieVuln's own mark leads to its repository; the mark of a client's template leads nowhere.
	const REPO_URL = 'https://github.com/9pings/VigieVuln';
	const GITHUB_MARK = new Raw('<svg width="18" height="18" viewBox="0 0 16 16" fill="currentColor" aria-hidden="true"><path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27.68 0 1.36.09 2 .27 1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.01 8.01 0 0 0 16 8c0-4.42-3.58-8-8-8z"/></svg>');
	const brandLink = (brand, cls, title, body) => (brand.name || 'VigieVuln') === 'VigieVuln'
		? html`<a class="${cls}" href="${REPO_URL}" target="_blank" rel="noopener noreferrer" title="${title}">${body}</a>` : html`<div class="${cls}">${body}</div>`;
	function sidebar(c, route) {
		const m = c.m, cur = name => route.name === name ? new Raw(' aria-current="page"') : '';
		const incomplete = m.scans.some(s => !s.complete);
		const item = (name, href, ico, label, count, flag, extra = '') => html`<li><a href="${href}"${cur(name)}>${icon(ico)}<span class="lbl">${label}</span>${flag ? html`<span class="flag">${flag}</span>` : ''}${count != null ? html`<span class="cnt">${c.n(count)}</span>` : ''}${extra ? html` ${extra}` : ''}</a></li>`;
		const lane = name => {
			const all = m.targets.filter(t => t.lane === name), list = foldSame(all.sort(urgency));
			if (!list.length) return '';
			return html`<li><p class="group">${c.t('lane.' + name)} · ${c.n(list.length)}</p><ul class="sub">
				${list.slice(0, 7).map(t => html`<li><a href="${t.same ? '#/targets?lane=' + name : targetHref(t)}"${route.name === 'target' && route.id === t.id ? new Raw(' aria-current="page"') : ''} title="${sameName(c, t)}">${t.findings || (!t.dev && !t.fileFindings?.javascript && !t.sharedFiles) ? level(c, worst(t.sev), t.notAssessed) : ''}<span class="lbl">${sameName(c, t)}${t.version ? ' ' + t.version : ''}</span><span class="cnt">${c.n(t.findings)}</span></a></li>`)}
				${list.length > 7 || all.length > list.length ? html`<li class="more"><a href="#/targets?lane=${name}"><span class="lbl">${c.t('nav.all', { n: all.length })}</span></a></li>` : ''}
			</ul></li>`;
		};
		// The vulnerabilities the synthesis counts (one per CVE and source package of a system), not their occurrences.
		const active = m.lanes.source.findings + m.lanes.system.findings;
		// The same action of the platforms of one image counts once, as "À faire en premier" lists it.
		const plan = mergedActions(c, m.actions.filter(isMain)).length;
		const brand = c.brand;
		return html`${brandLink(brand, 'brand', c.t('app.repo'), html`${brand.logo ? new Raw(`<img src="${esc(brand.logo)}" alt="">`) : html`<span class="mark" aria-hidden="true">V</span>`}
				<div><div class="brand-name">${brandName(brand)}</div><div class="brand-sub">${c.t('home.eyebrow')}</div></div>`)}
			<div class="report-id"><b>${c.reportTitle}</b><span>${c.date(m.generatedAt)}</span></div>
			<nav class="nav" aria-label="${c.t('app.menu')}"><ul>
				<li><p class="group">${c.t('nav.read')}</p></li>
				${item('home', '#/', 'home', c.t('nav.home'))}
				${item('targets', '#/targets', 'targets', c.t('nav.targets'), m.targets.length)}
				${item('charts', '#/charts', 'chart', c.t('chart.section'))}
				${m.fleet ? item('fleet', '#/fleet', 'hosts', c.t('nav.fleet'), m.fleet.hosts.length) : ''}
				${lane('source')}${lane('system')}
				<li><p class="group">${c.t('nav.act')}</p></li>
				${item('plan', '#/plan', 'plan', c.t('nav.plan'), plan)}
				${item('findings', '#/findings', 'list', c.t('nav.findings'), active)}
				${c.brand.hide?.includes('maintenance') ? '' : item('maintenance', '#/maintenance', 'clock', c.t('nav.maintenance'), null, null, maintenanceCounts(c, mergedMaintenance(c, m.maintenance)))}
				${m.scans.some(s => s.diff || s.delta) && !c.brand.hide?.includes('changes') ? item('changes', '#/changes', 'delta', c.t('nav.changes')) : ''}
				<li><p class="group">${c.t('nav.check')}</p></li>
				${item('assessed', '#/assessed', 'check', c.t('nav.assessed'), null, incomplete ? c.t('nav.incomplete') : null)}
				${item('annex', '#/annex', 'list', c.t('nav.annex'))}
				${item('appendix', '#/appendix', 'book', c.t('nav.appendix'))}
				${c.brand.hide?.includes('about') ? '' : item('about', '#/about', 'info', c.t('nav.about'))}
			</ul></nav>
			<div class="side-foot">
				<div class="seg" role="group" aria-label="${c.t('app.lang')}">
					${['fr', 'en'].map(l => html`<button type="button" data-act="lang" data-v="${l}" aria-pressed="${String(c.lang === l)}">${l.toUpperCase()}</button>`)}
				</div>
				<div class="seg" role="group" aria-label="${c.t('app.theme')}">
					${['auto', 'light', 'dark'].map(v => html`<button type="button" data-act="theme" data-v="${v}" aria-pressed="${String((c.theme || 'auto') === v)}">${c.t('app.theme.' + v)}</button>`)}
				</div>
				<a class="btn small ghost" href="#/print">${icon('printer', 14)}${c.t('app.print')}</a>
				<div class="ver"><span>${c.t('app.generated', { v: m.tool })}${c.brand.footer ? html` · ${c.brand.footer}` : ''}</span>${c.brand.hide?.includes('about') ? '' : html`<a class="repo" href="${REPO_URL}" target="_blank" rel="noopener noreferrer" title="${c.t('app.repo')}" aria-label="${c.t('app.repo')}">${GITHUB_MARK}</a>`}</div>
			</div>`;
	}

	// The template's title, else the model's (the scan names), else what the page gathers.
	function reportTitle(c) {
		return c.texts?.['report.title'] || c.m.title || (c.m.scans.length > 1 ? c.t('home.portfolio', { n: c.m.scans.length }) : c.t('home.title'));
	}
	function crumbs(c, route) {
		const home = html`<a href="#/">${c.reportTitle}</a>`;
		// A report titled like its overview page is not named twice ("Synthèse / Synthèse").
		if (route.name === 'home' && c.reportTitle === c.t('nav.home')) return html`<b>${c.reportTitle}</b>`;
		const names = { annex: 'nav.annex', charts: 'chart.section', targets: 'nav.targets', plan: 'nav.plan', findings: 'nav.findings', finding: 'nav.findings', maintenance: 'nav.maintenance', changes: 'nav.changes', assessed: 'nav.assessed', appendix: 'nav.appendix', about: 'nav.about', print: 'app.print' };
		if (route.name === 'home') return html`${home} / <b>${c.t('nav.home')}</b>`;
		if (route.name === 'target') {
			const t = c.m.targets.find(x => x.id === route.id);
			return html`${home} / <a href="#/targets">${c.t('nav.targets')}</a> / <b>${t ? targetName(c, t) : '?'}</b>`;
		}
		if (route.name === 'fleet') return html`${home} / <b>${c.t('nav.fleet')}</b>`;
		return html`${home} / <b>${c.t(names[route.name] || 'nav.home')}</b>`;
	}

	// One banner at most, only when a scan is partly checked: what was not checked, where, why; the rest stands.
	function banners(c) {
		const failed = c.m.scans.filter(s => !s.complete);
		const n = failed.reduce((k, s) => k + s.failures.length, 0);
		const first = failed.find(s => s.verification), text = first ? vText(c, first) : null;
		return html`${c.m.synthetic ? html`<div class="banner synth" role="note">${icon('info')}<div><b>${c.t('banner.synth')}</b>${c.m.synthetic}</div></div>` : ''}
			${failed.length ? html`<div class="banner fail" role="alert">${icon('warn')}<div>${text ? html`<b>${text.label}</b> ${text.banner}${failed.length > 1 ? ` (+${failed.length - 1})` : ''}`
				: html`<b>${c.t('banner.incomplete.title', { n })}</b>${c.t('banner.incomplete.body', { names: failed.map(s => s.name).join(', ') })}`} <a href="#/assessed">${c.t('banner.incomplete.link')}</a></div></div>` : ''}`;
	}

	// ---------- home
	const eolFacts = (c, e) => html`${eolWhen(c, e)}${e.n ? html` · ${c.t('eol.components', { n: e.n })}` : ''}`;
	const actionWhy = (c, a) => a.kind === 'migration' ? html`${eolPill(c, a.eol)} ${eolFacts(c, a.eol)}`
		: a.n ? html`${pill(c, a.sev)} ${a.xp.length ? kevCount(c, a.xp.length, c.plural(c.t('home.xp.short', { n: a.xp.length }), a.xp.length)) : ''} ${a.exception ? c.t('f.count', { n: a.n }) : c.t('plan.fixes', { n: a.n })}` : '';
	function todoList(c, list) {
		if (!list.length) return html`<p class="muted">${c.t('home.noaction')}</p>`;
		return html`<ol class="todo">${list.map(a => {
			const t = c.m.targets[a.t];
			return html`<li>
				<div><div class="what"><a href="#/plan/${a.id}">${actionTitle(c, a)}</a> ${versionMove(c, a)}</div>
					<div class="why">${actionWhy(c, a)} · ${actionOwner(c, a)}</div></div>
				<div class="acts"><button type="button" class="btn small" data-act="handover" data-fmt="ticket" ${handoverIds(a)}>${c.t('plan.ticket')}</button><button type="button" class="btn small" data-act="handover" data-fmt="prompt" ${handoverIds(a)}>${c.t('plan.prompt')}</button></div>
			</li>`;
		})}</ol>`;
	}
	// Copy a chart as an image; the caret opens the preview, with the other charts of the same scope and the downloads.
	const chartButton = (c, scope) => html`<span class="seg copychart"><button type="button" data-act="chart-copy" data-scope="${scope}" title="${c.t('chart.copy.long')}">${icon('copy', 14)} ${c.t('chart.copy')}</button><button type="button" data-act="chart-open" data-scope="${scope}" aria-label="${c.t('chart.open')}" title="${c.t('chart.open')}">${icon('chevron', 13)}</button></span>`;
	function laneCard(c, name) {
		const lane = c.m.lanes[name];
		if (!lane.targets) return '';
		const top = mergedActions(c, c.m.actions.filter(a => isMain(a) && c.m.targets[a.t].lane === name).sort(actionUrgency)).slice(0, 3);
		const pct = lane.findings ? Math.round(lane.fix / lane.findings * 100) : 0;
		return html`<section class="card card-pad lane" aria-labelledby="lane-${name}">
			<div class="card-tools">${chartButton(c, 'lane:' + name)}</div>
			<h2 id="lane-${name}">${icon(name === 'source' ? 'project' : 'image', 18)}${c.t('lane.' + name)}</h2>
			<p class="sub">${c.t('lane.' + name + '.sub', { n: lane.targets })}</p>
			<div class="hero"><span class="big num">${c.n(lane.findings)}</span><span class="what">${c.plural(c.t('home.vulns', { n: lane.findings }), lane.findings)}</span></div>
			${sevBar(c, lane.sev, 14)}
			<div class="legend">${sevCounts(c, lane.sev, { zeros: true, labels: true })}</div>
			<div class="facts">
				<div class="fact ${lane.xp ? 'kev' : ''}"><div class="v num">${sign(SET.kev.char)}${c.n(lane.xp)}</div><div class="k">${c.plural(c.t('home.exploited', { n: lane.xp }), lane.xp)}</div></div>
				<div class="fact"><div class="v num">${c.n(lane.fix)} <span class="muted">· ${pct} %</span></div><div class="k">${c.t('home.withfix')}</div></div>
				<div class="fact"><div class="v num">${c.n(lane.nofix)}</div><div class="k">${c.t('home.nofix')}</div></div>
			</div>
			${lane.dev ? html`<p class="muted mt">${c.t('home.dev', { n: lane.dev })}</p>` : ''}
			${laneNotAssessed(c, name)}
			${lane.eol.length ? html`<div class="first eolblock"><h3>${eolPill(c, null)} <span>${c.t('eol.block', { n: lane.eol.length })}</span></h3><ul class="eollist">${lane.eol.slice(0, 4).map(e => html`<li><div><b>${eolName(e)}</b> — ${eolWhen(c, { ...e, date: c.date(e.date) })}</div>
				<div class="why">${e.supported || e.latest ? html`${c.t('eol.moveto', { v: e.supported || e.latest })} · ` : ''}${e.targets.slice(0, 3).map((ti, k) => html`${k ? ', ' : ''}<a href="${targetHref(c.m.targets[ti])}">${c.m.targets[ti].name}</a>`)}${e.targets.length > 3 ? html` ${c.t('chart.more', { n: e.targets.length - 3 })}` : ''}</div></li>`)}</ul>${lane.eol.length > 4 ? html`<p class="muted"><a href="#/maintenance">${c.t('chart.more', { n: lane.eol.length - 4 })}</a></p>` : ''}</div>` : ''}
			<div class="first"><h3>${c.t('home.first')}</h3>${todoList(c, top)}</div>
		</section>`;
	}
	// The targets of a family whose packages no source covering them checked: named, never counted as clean.
	function laneNotAssessed(c, name) {
		const list = c.m.targets.filter(t => t.lane === name && t.notAssessed && !t.findings);
		if (!list.length) return '';
		return html`<p class="mt"><b>${c.t('lane.notassessed', { n: list.length })}</b>${c.colon}${list.slice(0, 3).map((t, k) => html`${k ? ', ' : ''}<a href="${targetHref(t)}">${t.name}</a>`)}${list.length > 3 ? ' …' : ''}</p>`;
	}
	function targetRow(c, t) {
		return html`<li class="trow">
			<div class="name"><span class="kind" title="${kindLabel(c, t)}">${icon(t.kind, 17)}</span><div><a href="${targetHref(t)}">${targetName(c, t)}${t.version ? ' ' + t.version : ''}</a> ${targetEolPill(c, t)}<div class="where">${kindLabel(c, t)}${pathOf(t)}${!String(t.name).startsWith(scanOf(c, t).name) ? html` · ${scanOf(c, t).name}` : ''}${t.meta?.distribution ? html` · ${t.meta.distribution}` : ''}</div></div></div>
			<div class="sum">${targetSummary(c, t)}</div>
			<div class="viz">${sevBar(c, t.sev, 8)}${t.findings ? sevCounts(c, t.sev) : ''}</div>
			<div class="state">${t.same ? html`<span class="tag" title="${t.same.map(i => c.m.targets[i].meta?.platform).filter(Boolean).join(', ')}">${c.t('t.same', { n: t.same.length })}</span>` : ''}${targetState(c, t)}</div>
		</li>`;
	}
	function targetList(c, list, limit) {
		const shown = limit ? list.slice(0, limit) : list;
		return html`<div class="card">${['source', 'system'].map(name => {
			const rows = shown.filter(t => t.lane === name);
			if (!rows.length) return '';
			return html`<div class="lane-title"><span>${c.t('lane.' + name)}</span><span>${c.n(list.filter(t => t.lane === name).length)}</span></div><ul class="tlist">${rows.map(t => targetRow(c, t))}</ul>`;
		})}</div>`;
	}
	// ---------- home: the whole picture in one screen and one scroll
	function laneDecision(c) {
		const list = c.m.targets.filter(t => t.lane === 'system' && t.decision);
		if (!list.length) return null;
		const gestures = Object.fromEntries(GESTURE_ORDER.map(g => [g, list.reduce((n, t) => n + (t.decision.gestures[g] || 0), 0)]));
		return { gestures };
	}
	function laneCompact(c, name) {
		const lane = c.m.lanes[name];
		if (!lane.targets) return '';
		const pct = lane.findings ? Math.round(lane.fix / lane.findings * 100) : 0;
		return html`<section class="card lane compact" aria-labelledby="lane-${name}">
			<div class="lane-top"><h2 id="lane-${name}">${icon(name === 'source' ? 'project' : 'image', 17)}${c.t('lane.' + name)}</h2><span class="sub">${laneSub(c, name, lane)}</span><span class="card-tools">${chartButton(c, 'lane:' + name)}</span></div>
			<div class="lane-main"><span class="big num">${c.n(lane.findings)}</span><span class="what">${c.plural(c.t('home.vulns', { n: lane.findings }), lane.findings)}${laneScope(c, lane) ? html`<span class="muted"> · ${laneScope(c, lane)}</span>` : ''}</span>${lane.xp ? kevCount(c, lane.xp, c.plural(c.t('home.exploited', { n: lane.xp }), lane.xp)) : ''}</div>
			${sevBar(c, lane.sev, 12)}
			<div class="legend">${sevCounts(c, lane.sev, { zeros: true, labels: true })}</div>
			${name === 'system' ? decisionBlock(c, laneDecision(c), true) : ''}
			${laneNotAssessed(c, name)}
			${lane.relations ? html`<p class="muted">${relationCounts(c, lane.relations)}</p>` : ''}
			${lane.retire ? html`<p><a href="#/findings?kind=javascript&amp;scope=all">${c.t('files.retire', { n: lane.retire })}</a></p>` : ''}
			<div class="lane-facts"><span><b>${c.n(lane.fix)}</b> ${c.t('home.withfix')} (${c.pct(pct)})</span><span><b>${c.n(lane.nofix)}</b> ${c.t('home.nofix')}</span>${lane.dev ? html`<span class="muted">${c.t('home.dev', { n: lane.dev })}</span>` : ''}</div>
			${setAsideLine(c, lane.setAside)}
			${lane.eol.length ? html`<div class="lane-eol">${eolPill(c, null)} <a href="#/plan?lane=${name}">${c.t('eol.block', { n: lane.eol.length })}</a>${c.colon}${lane.eol.slice(0, 3).map((e, k) => html`${k ? ' · ' : ''}<b>${eolName(e)}</b> <span class="muted">${eolWhen(c, { ...e, date: e.date ? c.date(e.date) : e.date }, true)}${e.supported || e.latest ? ' → ' + (e.supported || e.latest) : ''}</span>`)}${lane.eol.length > 3 ? html` · ${c.t('chart.more', { n: lane.eol.length - 3 })}` : ''}</div>` : ''}
		</section>`;
	}
	// One action of several targets that differ only by platform (the images of one multi-platform tag): one line that
	// names them. Same kind, change, versions and count; the first action of the group stands for it.
	function mergedActions(c, list) {
		const groups = new Map();
		for (const a of list) {
			const t = c.m.targets[a.t];
			const key = JSON.stringify([a.kind, String(actionTitle(c, a)), a.comp, a.from, a.to, a.n, a.xp.length, t.meta?.platform ? t.name.replace(' · ' + t.meta.platform, '') : t.index]);
			if (!groups.has(key)) groups.set(key, { ...a, group: [] });
			groups.get(key).group.push(a);
		}
		return [...groups.values()];
	}
	// Whose action it is: its target, or the platforms of the group ("nginx:1.24.0 · 8 plateformes").
	function actionOwner(c, a) {
		const t = c.m.targets[a.t];
		if (!a.group || a.group.length < 2) return t.name;
		const platforms = a.group.map(x => c.m.targets[x.t].meta?.platform).filter(Boolean);
		const base = t.meta?.platform ? t.name.replace(' · ' + t.meta.platform, '') : t.name;
		return `${base} · ${platforms.length > 3 ? c.t('home.platforms', { n: platforms.length }) : platforms.join(', ')}`;
	}
	// What a family gathers: "8 images et systèmes" becomes "1 image ou système · 8 plateformes" when the targets are
	// the platforms of one image reference (counted once, lib/findings/platforms.js).
	function laneSub(c, name, lane) {
		const units = lane.units ?? lane.targets, platforms = (lane.platformGroups || []).reduce((n, g) => n + g.n, 0);
		return c.t('lane.' + name + '.sub', { n: units }) + (platforms ? ' · ' + c.t('home.platforms', { n: platforms }) : '');
	}
	// Beside the headline when the family is one multi-platform image: what its count covers.
	function laneScope(c, lane) {
		const g = lane.platformGroups || [];
		return g.length === 1 && (lane.units ?? lane.targets) === 1 ? c.t('home.oneimage', { name: g[0].name, n: g[0].n }) : '';
	}
	// A list of targets with the identical platforms of one image folded into their first one.
	const foldSame = list => list.filter(t => !t.same || t.same[0] === t.index);
	const sameName = (c, t) => t.same ? `${t.group.name} · ${c.t('home.platforms', { n: t.same.length })}` : targetName(c, t);
	// Several targets by name, the platforms of one image as one ("nginx:1.24.0 · 8 plateformes").
	function targetsLabel(c, indexes, max = 3) {
		const list = indexes.map(i => c.m.targets[i]), bases = new Set(list.map(t => t.meta?.platform ? String(t.name).replace(' · ' + t.meta.platform, '') : null));
		if (list.length > 1 && bases.size === 1 && !bases.has(null)) return `${[...bases][0]} · ${list.length > max ? c.t('home.platforms', { n: list.length }) : list.map(t => t.meta.platform).join(', ')}`;
		return list.slice(0, max).map(t => t.name).join(', ') + (list.length > max ? ' …' : '');
	}
	const handoverIds = a => a.group && a.group.length > 1 ? new Raw(`data-ids="${esc(a.group.map(x => x.id).join(','))}"`) : new Raw(`data-id="${esc(a.id)}"`);
	function todoCompact(c, name) {
		const lane = c.m.lanes[name];
		const list = mergedActions(c, c.m.actions.filter(a => isMain(a) && c.m.targets[a.t].lane === name).sort(actionUrgency)).slice(0, 3);
		if (!lane.targets) return '';
		return html`<div class="todo-col"><h3>${c.t('home.first')} · ${c.t('lane.' + name)}</h3>${list.length ? html`<ol class="todo tight">${list.map(a => html`<li>
			<div class="what"><a href="#/plan/${a.id}">${actionTitle(c, a)}</a> ${versionMove(c, a)}<span class="why">${actionWhyShort(c, a)} <span class="muted">${actionOwner(c, a)}</span></span></div>
			<div class="acts"><button type="button" class="btn small" data-act="handover" data-fmt="ticket" ${handoverIds(a)}>${c.t('plan.ticket')}</button><button type="button" class="btn small" data-act="handover" data-fmt="prompt" ${handoverIds(a)}>${c.t('plan.prompt')}</button></div></li>`)}</ol>`
			: lane.findings && !lane.fix ? html`<p>${c.t('home.noupdate')}</p>` : html`<p class="muted">${c.t('home.noaction')}</p>`}${list.length ? '' : maintenancePointer(c, name)}</div>`;
	}
	// The maintenance a family has when it has no direct action: the older kernels to remove, in one line.
	function maintenancePointer(c, name) {
		const kernels = c.m.maintenance.filter(x => x.type === 'kernels' && c.m.targets[x.t].lane === name);
		if (!kernels.length) return '';
		const images = kernels.reduce((n, x) => n + (x.images || 0), 0);
		return html`<p class="muted">${c.t('nav.maintenance')}${c.colon}<a href="#/maintenance">${c.t('m.kernels.short', { n: images })}</a></p>`;
	}
	// What the exposure rules set aside, in one line with its counts and where it is detailed (lib/findings/exposure.js).
	function setAsideLine(c, x) {
		if (!x) return '';
		const dist = x.distributions.length === 1 ? x.distributions[0] : null;
		const parts = [
			x.kernelImages ? html`<a href="#/maintenance">${c.t('aside.kernels', { n: x.kernelImages })}</a>` : '',
			x.otherOrigin ? html`<a href="#/assessed">${c.t('aside.origin', { n: x.otherOrigin })}</a>` : '',
			x.dismissed ? html`<a href="#/assessed">${dist ? c.t('aside.dismissed', { n: x.dismissed, d: dist }) : c.t('aside.dismissed.any', { n: x.dismissed })}</a>` : '',
		].filter(Boolean);
		return parts.length ? html`<div class="lane-facts aside"><span class="muted">${c.t('aside.title')}${c.colon}${join(parts, ' · ')}</span></div>` : '';
	}
	const actionWhyShort = (c, a) => a.kind === 'migration' ? eolPill(c, a.eol) : html`${pill(c, a.sev)}${a.xp.length ? html` ${kevCount(c, a.xp.length)}` : ''} <span class="muted">${c.t('plan.n', { n: a.n })}</span>`;
	// Charts on one line, one tab per family: radio buttons and labels, so that it works without script.
	function chartStrip(c) {
		if (!c.charts) return '';
		const lanes = ['source', 'system'].filter(n => c.m.lanes[n].targets && c.m.lanes[n].findings);
		if (!lanes.length) return '';
		const total = lanes.reduce((n, l) => n + c.charts.typesFor(c, 'lane:' + l).length, 0);
		return html`<section class="section chartstrip" aria-labelledby="h-charts">${lanes.map((l, i) => html`<input type="radio" class="sr strip-radio" name="vv-strip" id="vv-strip-${l}"${i === 0 ? new Raw(' checked') : ''}>`)}
			<div class="section-head"><h2 id="h-charts">${c.t('chart.section')}</h2><div class="strip-tabs" role="presentation">${lanes.map(l => html`<label for="vv-strip-${l}" class="strip-tab t-${l}">${c.t('lane.' + l)}</label>`)}</div><a class="right" href="#/charts">${c.t('chart.all', { n: total })} →</a></div>
			${lanes.map(l => html`<div class="strip-panel p-${l}">${c.charts.section(c, 'lane:' + l, { layout: 'mini' })}</div>`)}</section>`;
	}
	function targetRowCompact(c, t, folded) {
		return html`<li class="trow tight">
			<div class="name"><span class="kind" title="${kindLabel(c, t)}">${icon(t.kind, 15)}</span><div><a href="${folded && t.same ? '#/targets' : targetHref(t)}">${folded ? sameName(c, t) : t.name}</a> ${targetEolPill(c, t)}<span class="where"> ${kindLabel(c, t)}${!String(t.name).startsWith(scanOf(c, t).name) ? html` · ${scanOf(c, t).name}` : ''}${t.meta?.distribution ? html` · ${t.meta.distribution}` : ''}</span></div></div>
			<div class="viz">${sevBar(c, t.sev, 8)}</div>
			<div class="counts"><b class="num">${c.n(t.findings)}</b> ${sevCounts(c, t.sev, { compact: true })}${t.xp ? html` ${kevCount(c, t.xp)}` : ''}</div>
			<div class="state">${t.same ? html`<span class="tag" title="${t.same.map(i => c.m.targets[i].meta?.platform).filter(Boolean).join(', ')}">${c.t('t.same', { n: t.same.length })}</span>` : ''}${t.actions ? html`<span class="tag">${c.t('t.sum.actions', { n: t.actions })}</span>` : ''}${targetState(c, t)}</div>
		</li>`;
	}
	function home(c) {
		const m = c.m, sorted = foldSame([...m.targets].sort(urgency)), limit = sorted.length > 12 ? 8 : 0, shown = limit ? sorted.slice(0, limit) : sorted;
		const diffs = m.scans.filter(s => s.diff), d = diffs[0] && diffPart(diffs[0].diff, 'cve');
		return html`${banners(c)}
			<header class="page-head tight"><div>
				<p class="eyebrow">${c.brand.eyebrow || c.t('home.eyebrow')}</p>
				<h1>${c.reportTitle}</h1>
				<p class="lede">${c.t('home.lede', { targets: c.t('home.targets', { n: m.targets.length }), scans: c.t('home.scans', { n: m.scans.length }), date: c.date(m.generatedAt) })}</p>
			</div>
			<div class="head-tools">${m.scans.every(s => s.complete) ? html`<span class="chip ok">${icon('check', 13)}${m.scans.length === 1 && vText(c, m.scans[0]) ? vText(c, m.scans[0]).label : c.t('status.complete')}</span>` : html`<span class="chip fail">${icon('warn', 13)}${m.scans.length === 1 && vText(c, m.scans[0]) ? vText(c, m.scans[0]).label : c.t('status.incomplete')}</span>`}
				<button type="button" class="btn small" data-act="summary-copy" data-scope="global">${icon('copy', 14)}${c.t('summary.copy')}</button></div></header>
			<div class="lanes tight">${laneCompact(c, 'source')}${laneCompact(c, 'system')}</div>
			<section class="card todo-both">${todoCompact(c, 'source')}${todoCompact(c, 'system')}</section>
			${chartStrip(c)}
			<section class="section" aria-labelledby="h-list"><div class="section-head"><h2 id="h-list">${c.t('home.list')}</h2><span class="hint">${c.t('home.list.hint')}</span>
				${d ? html`<a class="right changes-line" href="#/changes">${c.t('nav.changes')} (${diffs[0].name})${c.colon}${[['c.n.new', d.added], ['c.n.resolved', d.removed], ['c.n.unchanged', d.unchanged], ['c.n.unassessed', unassessedOf(d)]].filter(([, n]) => count(n) != null).map(([k, n]) => c.t(k, { n })).join(' · ')} →</a>` : ''}</div>
				<div class="card">${['source', 'system'].map(name => { const rows = shown.filter(t => t.lane === name); return rows.length ? html`<div class="lane-title"><span>${c.t('lane.' + name)}</span><span>${c.n(sorted.filter(t => t.lane === name).length)}</span></div><ul class="tlist">${rows.map(t => targetRowCompact(c, t, true))}</ul>` : ''; })}</div>
				${limit ? html`<p class="mt"><a class="btn" href="#/targets">${c.t('home.more', { n: sorted.length })} →</a></p>` : ''}</section>
			${colophon(c)}`;
	}
	function chartsPage(c) {
		return html`<header class="page-head"><div><h1>${c.t('chart.section')}</h1><p class="lede">${c.t('chart.page.lede')}</p></div></header>
			${c.charts ? ['source', 'system'].map(name => (c.m.lanes[name].targets && c.m.lanes[name].findings) || (c.charts.embeddedRows(c, name) || []).length ? html`<section class="section" id="charts-${name}"><div class="section-head"><h2>${c.t('lane.' + name)}</h2><span class="hint">${c.t('chart.section.hint')}</span></div>${c.charts.section(c, 'lane:' + name)}</section>` : '') : ''}`;
	}
	function colophon(c) {
		return html`<footer class="colophon">${c.t('app.generated', { v: c.m.tool })} · ${c.date(c.m.generatedAt)}${c.brand.footer ? html` · ${c.brand.footer}` : ''} · <a href="#/assessed">${c.t('nav.assessed')}</a> · <a href="#/appendix">${c.t('x.disclaimer')}</a></footer>`;
	}

	function targetsPage(c, route) {
		const lane = route.query.lane;
		const list = [...c.m.targets].filter(t => !lane || t.lane === lane).sort(urgency);
		return html`<header class="page-head"><div><h1>${c.t('nav.targets')}</h1><p class="lede">${c.t('home.list.hint')}</p></div></header>
			<div class="filters"><a class="toggle" href="#/targets" aria-pressed="${String(!lane)}">${c.t('f.scope.all')} <span class="n">${c.n(c.m.targets.length)}</span></a>
				${['source', 'system'].map(l => c.m.lanes[l].targets ? html`<a class="toggle" href="#/targets?lane=${l}" aria-pressed="${String(lane === l)}">${c.t('lane.' + l)} <span class="n">${c.n(c.m.lanes[l].targets)}</span></a>` : '')}</div>
			${targetList(c, list)}`;
	}

	// ---------- the applications of an Android system: where they come from, and the lists their files were compared with
	const APP_ORIGINS = ['factory', 'factory-updated', 'google-play', 'store', 'alternative', 'adb', 'file', 'application', 'contradictory', 'not-stated'];
	function appOrigin(c, x) {
		const kind = x.update || x.origin;
		const how = kind === 'contradictory' ? html`${c.t('ap.o.contradictory', { by: x.by, who: x.initiator })}. <span class="muted">${c.t('ap.o.contradictory.why')}</span>` : c.t(kind === 'file' && x.by ? 'ap.o.file.by' : 'ap.o.' + kind, { by: x.by });
		const [before, after] = c.t('ap.o.updated', { how: '\u0000' }).split('\u0000');
		return x.update ? html`${before}${how}${after}` : how;
	}
	function googleBlock(c, g) {
		if (!g) return '';
		const list = (key, names) => names.length ? html`<p class="muted">${c.t(key)} <span class="mono">${names.join(', ')}</span></p>` : '';
		return html`<h4>${c.t('ap.google')}</h4>${g.recognised ? html`<p>${c.t('ap.google.ok', { n: g.recognised.length })} <span class="muted">(<a href="${g.url}" rel="noopener noreferrer" target="_blank">${c.t('ap.google.' + g.status, { n: c.n(g.entries), d: c.day(g.fetchedAt) })}</a>)</span></p>
			${list('ap.google.partly', g.partly)}${list('ap.google.absent', g.absent)}${g.absent.length || g.partly.length ? html`<p class="muted">${c.t('ap.google.why')}</p>` : ''}` : html`<p class="muted">${c.t('ap.google.' + g.status)}</p>`}`;
	}
	function applicationsBlock(c, a) {
		if (!a) return '';
		const k = a.known, hits = [...k.exact].sort((x, y) => (x.kind === 'watchware') - (y.kind === 'watchware')), pair = (key, value) => html`<div><span class="muted">${c.t('ap.e.' + key)}${c.colon}</span><span class="mono">${value || c.t('ap.e.none')}</span></div>`;
		const ref = x => x.reference ? html` · <a href="${x.reference}" rel="noopener noreferrer" target="_blank">${c.t('ap.ref')}</a>` : '';
		const name = x => html`<b class="mono">${x.package}</b>${x.versionName ? html` <span class="mono muted">${x.versionName}</span>` : ''}`;
		const read = k.lists.some(l => l.files), rows = a.outside;
		return html`<section class="card card-pad applications" id="applications"><h3>${c.t('ap.title')} <span class="muted num">${c.n(a.total)}</span></h3>
			<p>${APP_ORIGINS.filter(o => a.counts[o]).map((o, i) => html`${i ? ' · ' : ''}${c.t('ap.n.' + o, { n: c.n(a.counts[o]) })}`)}</p>
			${k.exact.length ? html`<h4>${c.t('ap.known.title')}</h4><ul class="notice-list">${hits.map(x => html`<li${x.kind === 'watchware' ? '' : new Raw(' class="bad"')}>${icon(x.kind === 'watchware' ? 'info' : 'warn', 14)}${name(x)} — ${x.name}, ${c.t('ap.kind.' + x.kind)}. ${c.t('ap.hit', { list: x.listName, d: x.listedAt ? c.day(x.listedAt) : '—' })}${ref(x)}<div class="mono muted">${x.files.map(f => html`<div>${f.path} · ${f.sha256}</div>`)}</div></li>`)}</ul>` : ''}
			${rows.length ? html`<details${rows.length <= 20 ? new Raw(' open') : ''}><summary><b>${c.t('ap.outside', { n: rows.length })}</b></summary><p class="muted">${c.t(a.stated ? 'ap.why' : 'ap.unstated')}</p>
				<table class="t"><thead><tr><th>${c.t('ap.c.app')}</th><th>${c.t('ap.c.origin')}</th>${a.stated ? html`<th>${c.t('ap.c.evidence')}</th>` : ''}</tr></thead><tbody>${rows.map(x => html`<tr><td>${name(x)}</td><td>${appOrigin(c, x)}${x.googleRelease ? html`<div>${c.t('ap.google.row')}</div>` : ''}</td>${a.stated ? html`<td>${pair('installer', x.installer)}${pair('initiator', x.initiator)}${x.originator ? pair('originator', x.originator) : ''}</td>` : ''}</tr>`)}</tbody></table></details>` : html`<p class="muted">${c.t('ap.outside.none')}</p>`}
			${a.updateNotStated ? html`<p class="muted">${c.t('ap.noupdate', { n: a.updateNotStated })}</p>` : ''}
			${a.initiatorNotStated ? html`<p class="muted">${c.t('ap.nohost', { n: a.initiatorNotStated })}</p>` : ''}
			${googleBlock(c, a.google)}
			${k.names.length ? html`<h4>${c.t('ap.names')}</h4><p class="muted">${c.t('ap.names.why')}</p><ul class="notice-list">${k.names.map(x => html`<li>${icon('info', 14)}${name(x)} — ${x.listed.map((l, i) => html`${i ? c.semi : ''}${l.name}, ${c.t('ap.kind.' + l.kind)} (${l.listName})${ref(l)}`)}</li>`)}</ul>` : ''}
			<p>${!read ? c.t('ap.known.not') : k.exact.length ? '' : c.t('ap.known.none', { n: k.compared })}${k.withoutHash ? html` ${c.t('ap.known.nohash', { n: k.withoutHash })}` : ''}</p>
			<p class="muted">${c.t('ap.lists')}${c.colon}${k.lists.map((l, i) => html`${i ? c.semi : ''}<a href="${l.url}" rel="noopener noreferrer" target="_blank">${l.name}</a> (${c.t('ap.list.' + l.status, { n: c.n(l.files), d: l.fetchedAt ? c.day(l.fetchedAt) : '—' })})`)}</p></section>`;
	}

	// ---------- target page
	function targetPage(c, route) {
		const t = c.m.targets.find(x => x.id === route.id);
		if (!t) return html`<h1>?</h1>`;
		const scan = scanOf(c, t), tab = route.tab || 'actions';
		const maint = c.m.maintenance.filter(x => x.t === t.index);
		const acts = c.m.actions.filter(a => a.t === t.index);
		const max = Math.max(1, ...t.top.map(x => x.n));
		const tabLink = (name, label, count, extra = '') => html`<a href="${targetHref(t)}${name === 'actions' ? '' : '/' + name}"${tab === name ? new Raw(' aria-current="page"') : ''}>${label}${count != null ? html`<span class="cnt">${c.n(count)}</span>` : ''}${extra ? html` ${extra}` : ''}</a>`;
		const meta = t.meta || {}, apps = meta.androidApplications;
		return html`${targetPartial(c, t) ? html`<div class="banner fail" role="alert">${icon('warn')}<div>${vText(c, scan) ? html`<b>${vText(c, scan).label}</b> ${vText(c, scan).banner}`
			: html`<b>${c.t('t.sum.incomplete')}</b>${scan.failures.slice(0, 2).map(f => html`<div>${c.msg(f.message)}</div>`)}`} <a href="${targetHref(t)}/assessed">${c.t('banner.incomplete.link')}</a></div></div>` : ''}
			<header class="page-head"><div>
				<p class="eyebrow">${kindLabel(c, t)} · ${c.t('lane.' + t.lane)}</p>
				<h1>${targetName(c, t)}${t.version ? html` <span class="mono">${t.version}</span>` : ''}</h1>
				<div class="meta">${t.location && t.location !== t.name ? html`<span class="chip mono">${t.location}</span>` : ''}
					${meta.distribution ? html`<span class="chip">${meta.distribution}</span>` : ''}${meta.platform ? html`<span class="chip">${meta.platform}</span>` : ''}
					${meta.digest ? html`<span class="chip mono" title="${meta.digest}">${meta.digest.slice(0, 19)}…</span>` : ''}
					${meta.components != null ? html`<span class="chip">${c.t('t.meta.components', { n: meta.components })}</span>` : ''}
					${meta.inventoryAt ? html`<span class="chip">${c.t('t.meta.inventory', { d: c.day(meta.inventoryAt) })}</span>` : ''}
					${t.ecos.map(([e, n]) => html`<span class="chip">${e} <span class="muted num">${c.n(n)}</span></span>`)}
					${t.decision?.state && noPackageView(t.decision, t) ? stateChip(c, t.decision) : ''}${targetState(c, t)}</div>
				${t.eol.length + t.support.length ? html`<div class="meta">${[...t.eol, ...t.support].map(e => eolPill(c, e, true))}</div>` : ''}
			</div><div class="head-tools"><button type="button" class="btn small" data-act="summary-copy" data-scope="t:${t.id}">${icon('copy', 14)}${c.t('summary.copy')}</button>${chartButton(c, 't:' + t.id)}</div></header>
			<div class="tgrid">
				<section class="card card-pad"><p>${targetSummary(c, t)}</p>${t.relations ? html`<p class="muted">${relationCounts(c, t.relations)}</p>` : ''}
					<div class="hero"><span class="big num">${c.n(t.findings)}</span><span class="what">${c.plural(c.t('home.vulns', { n: t.findings }), t.findings)}</span></div>
					${sevBar(c, t.sev, 14)}<div class="legend">${sevCounts(c, t.sev, { zeros: true, labels: true })}</div>
					<div class="facts">
						<div class="fact ${t.xp ? 'kev' : ''}"><div class="v num">${sign(SET.kev.char)}${c.n(t.xp)}</div><div class="k">${c.plural(c.t('home.exploited', { n: t.xp }), t.xp)}</div></div>
						<div class="fact"><div class="v num">${c.n(t.fix)}</div><div class="k">${c.t('home.withfix')}</div></div>
						<div class="fact"><div class="v num">${c.n(t.nofix)}</div><div class="k">${c.t('home.nofix')}</div></div>
					</div></section>
				<section class="card card-pad"><h3>${c.t('t.top')}</h3><p class="muted">${c.t('t.top.hint')}</p>
					<div class="rank mt">${t.top.map(x => html`<span class="lab" title="${x.c} ${x.v || ''}">${x.c} <span class="mono">${x.v || ''}</span></span>${meter(c, x.n, max, x.c)}<span class="num">${c.n(x.n)}</span>`)}</div>
					${!t.top.length && !t.dev && !t.fileFindings?.javascript ? html`<p class="muted">${noneText(c, t)}</p>` : ''}</section>
			</div>
			${apps && apps.known.exact.some(x => x.kind !== 'watchware') ? html`${applicationsBlock(c, apps)}${decisionBlock(c, t.decision, false, t)}` : html`${decisionBlock(c, t.decision, false, t)}${applicationsBlock(c, apps)}`}
			${c.m.systemNotice && (t.kind === 'system' || t.kind === 'image') ? html`<p class="muted mt">${c.m.systemNotice[c.lang]}</p>` : ''}
			<nav class="tabs" aria-label="${targetName(c, t)}">${tabLink('actions', c.t('t.tab.actions'), acts.filter(isMain).length)}${tabLink('findings', c.t('t.tab.findings'), t.findings + t.dev)}${FILE_KINDS.filter(k => t.inventory?.[k] || t.fileFindings?.[k]).map(k => tabLink(k, k === 'javascript' ? c.plural(c.t('files.js.n', { n: t.libraries || 0 }), t.libraries || 0) : c.t('files.' + k)))}${t.findings && c.charts ? tabLink('charts', c.t('t.tab.charts'), c.charts.typesFor(c, 't:' + t.id).length) : ''}${tabLink('maintenance', c.t('t.tab.maintenance'), null, maintenanceCounts(c, maint))}${tabLink('assessed', c.t('t.tab.assessed'))}</nav>
			${tab === 'charts' && c.charts ? c.charts.section(c, 't:' + t.id) : ''}
			${tab === 'actions' ? planGroup(c, t, acts, { bare: true }) : ''}
			${tab === 'findings' ? findingsShell(c, { t: t.index, embedded: true, group: t.application ? 'relation' : '' }) : ''}
			${FILE_KINDS.includes(tab) && c.annex ? c.annex.filePage(c, t, tab) : ''}
			${tab === 'maintenance' ? maintenanceTable(c, maint, false) : ''}
			${tab === 'assessed' ? scanBlock(c, scan, t) : ''}`;
	}

	// ---------- plan
	function actionItem(c, a, open) {
		const t = c.m.targets[a.t], status = c.state.status[a.id] || 'todo';
		const title = a.exception ? html`${a.comp} ${versionMove(c, a)}` : html`${actionTitle(c, a)} ${versionMove(c, a)}`;
		return html`<details class="item ${status === 'done' ? 'done' : ''}" id="a-${a.id}" data-action="${a.id}"${open ? new Raw(' open') : ''}>
			<summary>
				${!isMain(a) ? html`<span></span>` : html`<input type="checkbox" data-act="select" data-id="${a.id}" aria-label="${actionTitle(c, a)}"${c.selected?.has(a.id) ? new Raw(' checked') : ''}>`}
				<span class="caret">${icon('chevron', 14)}</span>
				<div><div class="line1">${title} ${!a.exception && (a.to || a.toStatus === 'own-module') && a.kind !== 'remove-old-kernels' ? html`<span class="tag" title="${c.t('to.' + a.toStatus + '.long')}">${c.t('to.' + a.toStatus)}</span>` : ''}</div>
					<div class="line2">${actionWhy(c, a)}${a.latest && !a.exception ? html` · ${c.t('to.latest.also', { v: a.latest })}` : ''}${a.loc && a.loc !== t.name && a.loc !== t.location ? html` · <span class="mono">${a.loc}</span>` : ''}</div>${branchFacts(c, a)}</div>
				<div class="acts">${!isMain(a) ? '' : html`<button type="button" class="btn small" data-act="handover" data-fmt="ticket" data-id="${a.id}">${c.t('plan.ticket')}</button><button type="button" class="btn small" data-act="handover" data-fmt="prompt" data-id="${a.id}">${c.t('plan.prompt')}</button>`}</div>
			</summary>
			<div class="body" data-lazy="${open ? '' : a.id}">${open ? actionBody(c, a) : ''}</div>
		</details>`;
	}
	// A long list keeps the page readable: its first entries, then all the others one click away.
	const folded = (c, list, n, draw) => c.printing || list.length <= n + 1 ? draw(list) : html`${draw(list.slice(0, n))}<details class="rest"><summary>${c.t('plan.more', { n: list.length - n })}</summary>${draw(list.slice(n))}</details>`;
	// What is known of a vulnerability this version has no fix for: where it is fixed, else how far it goes.
	const hopState = (c, h) => h.fixed == null ? c.t('suc.unknown') : !h.fixed ? c.t('suc.open') : !h.known ? c.t('suc.none') : c.t('suc.fixed', { n: h.known });
	const successorText = (c, chain, q = v => v) => chain.map((h, i) => `${c.t(i ? 'suc.then' : 'suc.is', { v: q(h.name) + ' ' + q(h.version) })} (${hopState(c, h)})`).join(', ');
	const laterText = (c, x) => x.successor ? successorText(c, x.successor) : x.version || x.where ? c.t('ex.from', { v: [x.where, x.version].filter(Boolean).join(' ') })
		: [x.through?.length ? c.t('ex.through', { v: x.through.join(' / ') }) : '', x.latest ? c.t(x.open ? 'ex.latest.open' : 'ex.latest', { v: x.latest }) : ''].filter(Boolean).join(c.semi);
	// The versions an image can move to, written by lib/artifacts/remediation-report.js branchSentences.
	function branchFacts(c, a) {
		const list = a.kind === 'image' && c.m.targets[a.t].meta?.update?.sentences?.[c.lang];
		return list?.length ? list.map(x => html`<div class="line2">${x}</div>`) : '';
	}
	function actionBody(c, a) {
		if (a.kind === 'migration') {
			const e = a.eol, status = c.state.status[a.id] || 'todo';
			return html`<dl class="kv"><dt>${c.t('eol.dt.state')}</dt><dd>${eolName(e)} — ${eolWhen(c, e)}</dd>
				<dt>${c.t('eol.dt.installed')}</dt><dd class="mono">${e.comp || ''} ${e.v || ''}</dd>
				<dt>${c.t('eol.dt.target')}</dt><dd>${e.supported ? html`${c.t('eol.supported', { v: e.supported })}` : ''}${e.latest ? html` · ${c.t('eol.latest', { v: e.latest })}` : ''}</dd>
				${e.cycleLatest ? html`<dt>${c.t('eol.dt.branch')}</dt><dd>${c.t('eol.cyclelatest', { v: e.cycleLatest })}${e.branch && e.branch.fixed ? html` · ${c.t('eol.branchfix', { n: e.branch.cves, v: e.branch.fixed })}` : ''}</dd>` : ''}
				${e.ext ? html`<dt>${c.t('eol.dt.ext')}</dt><dd>${e.ext === true || e.ext === 'true' ? c.t('eol.ext.yes') : c.t('eol.ext.until', { d: e.ext })}</dd>` : ''}</dl>
				${a.comps.length ? html`<h4>${c.t('plan.covers')}</h4><div class="idlist">${a.comps.map(x => html`<a href="#/findings?q=${x.c}">${x.c} ${x.v || ''}</a>`)}</div>` : ''}
				<h4>${c.t('plan.status')}</h4><div class="seg" role="group" aria-label="${c.t('plan.status')}">${['todo', 'doing', 'done'].map(s => html`<button type="button" data-act="status" data-id="${a.id}" data-v="${s}" aria-pressed="${String(status === s)}">${c.t('plan.status.' + s)}</button>`)}</div>`;
		}
		const jump = versionJump(c, a), status = c.state.status[a.id] || 'todo';
		const whole = ['image', 'system-packages', 'windows-update', 'android-update', 'reboot', 'remove-old-kernels'].includes(a.kind);
		return html`${whole && a.comp ? html`<p class="muted">${c.t('plan.change')}${c.colon}<span class="mono">${compLabel(c, a)}</span>${a.from && a.kind !== 'remove-old-kernels' ? html` · ${fromLabel(c, a)}` : ''}</p>` : ''}${a.exception ? html`<p>${c.t('ex.todo.' + a.exception)}</p>${a.later?.length ? folded(c, a.later, 12, list => html`<ul class="notice-list">${list.map(x => html`<li><span class="mono">${x.id}</span> ${laterText(c, x)}</li>`)}</ul>`) : ''}` : a.kind === 'remove-old-kernels' ? '' : html`<p>${c.t('to.' + (a.to || a.toStatus === 'own-module' ? a.toStatus : 'unknown') + '.long').replace(/^./, x => x.toUpperCase()) + '.'}${jump ? ' ' + jump : ''}${a.successor ? ' ' + successorText(c, a.successor).replace(/^./, x => x.toUpperCase()) + '.' : ''}</p>`}
			${a.comps.length ? html`<h4>${c.t('plan.covers')}</h4>${folded(c, a.comps, 14, list => html`<table class="t"><tbody>${list.map(x => html`<tr><td><span class="mono">${x.c}</span> <span class="mono muted">${x.v || ''}</span></td><td>${x.rel ? c.t('rel.' + x.rel) : ''}</td><td class="r">${glyph(x.sev)} ${c.t('plan.n', { n: x.n })}</td><td class="r muted">${x.of ? html`${c.n(x.fix)}/${c.n(x.of)} ${c.t('home.withfix')}` : ''}</td></tr>`)}</tbody></table>`)}` : ''}
			${a.chains.length && a.chains.some(p => p.length > 1) ? html`<h4>${c.t('plan.chains')}</h4>${folded(c, a.chains, 6, list => list.map(p => html`<div class="chain">${join(p, new Raw('<span class="sep">›</span>'))}</div>`))}` : ''}
			${a.f.length ? html`<h4>${c.t('plan.ids')}</h4>${a.relations && Object.keys(a.relations).some(r => r !== 'na' && a.relations[r]) ? html`<p>${relationCounts(c, a.relations)}</p>` : ''}${folded(c, a.f, 40, list => html`<div class="idlist">${list.map(i => html`<a href="${findingHref(c, i)}" class="${F(c).xp[i] & 3 ? 'x' : ''}" title="${c.t('sev.' + F(c).sev[i])}">${advId(c, i)} · ${compOf(c, i)}${F(c).rel[i] === 'na' ? '' : ` · ${relationLabel(c, F(c).rel[i])}`}</a>`)}</div>`)}` : ''}
			${a.exception ? '' : html`<h4>${c.t('plan.status')}</h4><div class="seg" role="group" aria-label="${c.t('plan.status')}">${['todo', 'doing', 'done'].map(s => html`<button type="button" data-act="status" data-id="${a.id}" data-v="${s}" aria-pressed="${String(status === s)}">${c.t('plan.status.' + s)}</button>`)}</div>`}`;
	}
	function planGroup(c, t, acts, opts = {}) {
		const filter = opts.filter || (() => true);
		const main = acts.filter(isMain).filter(filter).sort(actionUrgency);
		const exceptions = acts.filter(a => a.exception).sort(actionUrgency);
		const maint = acts.filter(a => !a.exception && !a.n && a.kind !== 'migration');
		if (!main.length && opts.hideEmpty) return '';
		const assignee = c.state.assign['t:' + t.id] || '';
		return html`<section class="card pkg" data-target="${t.id}">
			<div class="pkg-head">${main.length ? html`<input type="checkbox" data-act="select-target" data-target="${t.id}" aria-label="${c.t('plan.selectall')}${c.colon}${t.name}"${main.every(a => c.selected?.has(a.id)) ? new Raw(' checked') : ''}>` : ''}<span class="kind">${icon(t.kind, 17)}</span>
				<div class="ttl"><h3>${opts.bare ? html`${c.t('nav.plan')}` : html`<a href="${targetHref(t)}">${targetName(c, t)}</a>`}</h3><div class="where">${kindLabel(c, t)}${opts.bare ? '' : pathOf(t)} · ${c.t('t.sum.actions', { n: main.length })}${t.xp ? html` · ${kevCount(c, t.xp, c.plural(c.t('home.xp.short', { n: t.xp }), t.xp))}` : ''}</div></div>
				<label class="assign">${icon('user', 14)}<span class="sr">${c.t('plan.assignee')}</span><input type="text" list="vv-assignees" data-act="assign" data-key="t:${t.id}" value="${assignee}" placeholder="${c.t('plan.assignee.ph')}"></label>
				${main.length ? html`<span class="whole"><span class="whole-label">${c.t('plan.whole.' + (t.lane === 'system' ? 'system' : 'source'))}</span><button type="button" class="btn small primary" data-act="handover" data-fmt="prompt" data-target="${t.id}">${c.t('plan.prompt')}</button><button type="button" class="btn small" data-act="handover" data-fmt="ticket" data-target="${t.id}">${c.t('plan.ticket')}</button><button type="button" class="btn small" data-act="handover" data-fmt="json" data-target="${t.id}">JSON</button></span>` : ''}
			</div>
			${main.length ? main.map(a => actionItem(c, a, opts.print || opts.openId === a.id)) : html`<p class="card-pad muted">${c.t('home.noaction')}</p>`}
			${[...new Set(exceptions.map(a => a.exception))].map(reason => { const list = exceptions.filter(a => a.exception === reason); return html`<details class="sub-block"${opts.print || list.some(a => a.id === opts.openId) ? new Raw(' open') : ''}><summary>${c.t('ex.' + reason)}${c.colon}${c.t('t.meta.components', { n: list.length })}</summary><p class="card-pad muted">${c.t('ex.todo.' + reason)}</p>${list.map(a => actionItem(c, a, opts.print || opts.openId === a.id))}</details>`; })}
			${maint.length ? html`<details class="sub-block"${opts.print ? new Raw(' open') : ''}><summary>${c.t('plan.maint', { n: maint.length })}</summary>${maint.map(a => actionItem(c, a, false))}</details>` : ''}
		</section>`;
	}
	function planPage(c, route) {
		const q = route.query, m = c.m;
		const filter = a => (!q.xp || a.xp.length > 0) && (!q.to || !!a.to) && (!q.hide || (c.state.status[a.id] || 'todo') !== 'done');
		const byTarget = new Map();
		for (const a of m.actions) { if (!byTarget.has(a.t)) byTarget.set(a.t, []); byTarget.get(a.t).push(a); }
		let groups = [...byTarget].map(([ti, acts]) => ({ t: m.targets[ti], acts })).sort((a, b) => urgency(a.t, b.t));
		if (q.lane) groups = groups.filter(g => g.t.lane === q.lane);
		const openTarget = route.id ? m.actions.find(a => a.id === route.id)?.t : null;
		const limit = q.all ? Infinity : 25;
		let blocks;
		if (q.group === 'assignee') {
			const by = new Map();
			for (const g of groups) { const who = c.state.assign['t:' + g.t.id] || ''; if (!by.has(who)) by.set(who, []); by.get(who).push(g); }
			blocks = [...by].sort((a, b) => (a[0] === '') - (b[0] === '') || a[0].localeCompare(b[0])).map(([who, list]) => html`<h2 class="section-head">${icon('user')} ${who || c.t('plan.unassigned')} <span class="hint">${c.t('home.targets', { n: list.length })}</span></h2>${list.map(g => planGroup(c, g.t, g.acts, { filter, hideEmpty: true, openId: route.id }))}`);
		} else {
			blocks = groups.slice(0, limit).map(g => planGroup(c, g.t, g.acts, { filter, hideEmpty: !!(q.xp || q.to || q.hide), openId: route.id }));
			if (openTarget != null && !groups.slice(0, limit).some(g => g.t.index === openTarget)) blocks.unshift(planGroup(c, m.targets[openTarget], byTarget.get(openTarget), { filter, openId: route.id }));
			if (groups.length > limit) blocks.push(html`<p><a class="btn" href="#/plan?all=1">${c.t('home.more', { n: groups.length })}</a></p>`);
		}
		const toggle = (key, label) => { const next = { ...q }; if (next[key]) delete next[key]; else next[key] = '1'; return html`<a class="toggle" role="button" href="#/plan${qs(next)}" aria-pressed="${String(!!q[key])}">${label}</a>`; };
		const assignees = [...new Set(Object.values(c.state.assign).filter(Boolean))];
		return html`<header class="page-head"><div><h1>${c.t('plan.title')}</h1><p class="lede">${c.t('plan.lede')}</p></div></header>
			<div class="toolbar">
				<button type="button" class="btn small" data-act="select-all">${icon('check', 14)}${c.t('plan.selectall')}</button>
				<label>${c.t('plan.group')} <select data-act="route-param" data-key="group"><option value="">${c.t('plan.group.target')}</option><option value="assignee"${q.group === 'assignee' ? new Raw(' selected') : ''}>${c.t('plan.group.assignee')}</option></select></label>
				${['source', 'system'].map(l => m.lanes[l].targets ? html`<a class="toggle" href="#/plan${qs({ ...q, lane: q.lane === l ? undefined : l })}" aria-pressed="${String(q.lane === l)}">${c.t('lane.' + l)}</a>` : '')}
				${toggle('xp', c.t('plan.only.xp'))}${toggle('to', c.t('plan.only.target'))}${toggle('hide', c.t('plan.hide.done'))}
				<span class="grow"></span>
				<button type="button" class="btn small" data-act="assign-export">${c.t('plan.io.export')}</button><button type="button" class="btn small" data-act="assign-import">${c.t('plan.io.import')}</button>
			</div>
			<datalist id="vv-assignees">${assignees.map(a => html`<option value="${a}"></option>`)}</datalist>
			<div class="selbar" id="vv-selbar" hidden><span id="vv-selcount"></span><span class="grow"></span>
				<button type="button" class="btn small" data-act="handover" data-fmt="prompt" data-selection="1">${c.t('fmt.prompt')}</button><button type="button" class="btn small" data-act="handover" data-fmt="ticket" data-selection="1">${c.t('fmt.ticket')}</button>
				<button type="button" class="btn small" data-act="handover" data-fmt="json" data-selection="1">JSON</button><button type="button" class="btn small" data-act="handover" data-fmt="csv" data-selection="1">CSV</button>
				<button type="button" class="btn small" data-act="select-clear">${c.t('plan.clear')}</button></div>
			${blocks.length ? blocks : html`<p class="muted">${c.t('plan.empty')}</p>`}
			<p class="muted">${c.t('plan.local')}</p>`;
	}
	const qs = q => { const s = Object.entries(q).filter(([, v]) => v != null && v !== '').map(([k, v]) => encodeURIComponent(k) + '=' + encodeURIComponent(v)).join('&'); return s ? '?' + s : ''; };

	// ---------- findings (the shell; rows are drawn by the virtual list)
	function findingsShell(c, base = {}) {
		const m = c.m;
		return html`${base.embedded ? '' : html`<header class="page-head"><div><h1>${c.t('f.title')}</h1><p class="lede">${c.t('f.lede')}</p></div></header>`}
			<div class="filters" id="vv-filters" data-base-target="${base.t ?? ''}" data-group="${base.group || ''}" data-kind="${base.kind || ''}">
				<input type="search" class="btn" data-f="q" placeholder="${c.t('f.search')}" aria-label="${c.t('f.search')}">
				${[0, 1, 2, 3, 4].map(i => html`<button type="button" class="toggle" data-f="sev" data-v="${i}" aria-pressed="false">${glyph(i)}${sevWord(c, i)} <span class="n" data-count="sev${i}"></span></button>`)}
				<button type="button" class="toggle" data-f="xp" aria-pressed="false">${c.t('f.xp')} <span class="n" data-count="xp"></span></button>
				<button type="button" class="toggle" data-f="fix" data-v="1" aria-pressed="false">${c.t('f.fix')}</button>
				<button type="button" class="toggle" data-f="fix" data-v="0" aria-pressed="false">${c.t('f.nofix')}</button>
			</div>
			<div class="toolbar">
				<label>${c.t('f.scope')} <select data-f="scope"><option value="0">${c.t('f.scope.0')}</option><option value="1">${c.t('f.scope.1')}</option><option value="2">${c.t('f.scope.2')}</option><option value="all">${c.t('f.scope.all')}</option></select></label>
				<label>${c.t('f.relation')} <select data-f="rel"><option value="">${c.t('f.scope.all')}</option>${RELATIONS.map(r => html`<option value="${r}">${relationLabel(c, r)}</option>`)}</select></label>
				${base.kind ? '' : html`<label>${c.t('f.kind')} <select data-f="kind"><option value="">${c.t('f.declared')}</option>${FILE_KINDS.slice(0, 3).map(k => html`<option value="${k}">${c.t('files.' + k)}</option>`)}<option value="all">${c.t('f.scope.all')}</option></select></label>`}
				${base.t != null ? '' : html`<label>${c.t('f.target')} <select data-f="t"><option value="">${c.t('f.target.all')}</option>${['source', 'system'].map(l => m.lanes[l].targets ? html`<optgroup label="${c.t('lane.' + l)}">${m.targets.filter(t => t.lane === l).map(t => html`<option value="${t.id}">${t.name}</option>`)}</optgroup>` : '')}</select></label>`}
				<label>${c.t('f.eco')} <select data-f="eco"><option value="">${c.t('f.eco.all')}</option>${m.dict.eco.map(e => html`<option value="${e}">${e}</option>`)}</select></label>
				<label>${c.t('f.group')} <select data-f="group"><option value="">${c.t('f.group.none')}</option><option value="relation">${c.t('f.relation')}</option><option value="component">${c.t('f.group.component')}</option>${base.t != null ? '' : html`<option value="target">${c.t('f.group.target')}</option>`}<option value="advisory">${c.t('f.group.advisory')}</option>${m.dict.sp && m.dict.sp.length ? html`<option value="source">${c.t('f.group.source')}</option>` : ''}</select></label>
				<span class="grow"></span>
				<button type="button" class="btn small ghost" data-act="f-reset">${c.t('f.reset')}</button>
			</div>
			<div class="count-line"><span id="vv-fcount" role="status" aria-live="polite"></span><span class="right">${c.reportUrl ? html`<button type="button" class="btn small" data-act="copylink" data-href="">${icon('link', 14)}${c.t('f.copylink')}</button>` : ''}<button type="button" class="btn small" data-act="f-export" data-fmt="csv">${c.t('f.csv')}</button><button type="button" class="btn small" data-act="f-export" data-fmt="json">${c.t('f.json')}</button></span></div>
			<div class="vt" id="vv-vt" tabindex="-1"><table class="t" aria-label="${c.t('f.title')}"><colgroup><col width="150"><col width="160"><col><col width="${base.t != null ? '1' : '190'}"><col width="130"><col width="64"><col width="112"><col width="96"></colgroup>
				<thead><tr>${[['sev', 'f.col.sev'], ['id', 'f.col.id'], ['comp', 'f.col.comp'], ['target', 'f.col.target'], ['fix', 'f.col.fix'], ['epss', 'f.col.epss'], ['xp', 'f.col.xp'], ['pub', 'f.col.pub']].map(([k, label]) => html`<th scope="col" data-sort="${k}" class="${k === 'epss' ? 'r' : ''}"><button type="button" data-act="f-sort" data-v="${k}">${c.t(label)}</button></th>`)}</tr></thead>
				<tbody id="vv-rows"></tbody></table></div>`;
	}
	function findingRow(c, i, rowIndex, showTarget) {
		const f = F(c), x = f.xp[i], fix = fixOf(c, i), t = c.m.targets[f.t[i]];
		return html`<tr class="row state-${f.st[i]}" data-i="${i}" tabindex="-1" aria-rowindex="${rowIndex + 2}">
			<td>${sev(c, f.sev[i], f.cvss[i])}</td><td class="id">${advId(c, i)}${f.st[i] === 1 ? html` <span class="chip dev" title="${c.t('f.dev.long')}">${c.t('f.dev')}</span>` : ''}${f.dc && f.dc[i] >= 0 && (f.sev[i] < 2 || (x & 1)) ? html`<span class="dctx" title="${c.t('d.distctx')}">${D(c).dc[f.dc[i]]}</span>` : ''}</td>
			<td title="${compOf(c, i)} ${verOf(c, i) || ''}">${compOf(c, i)} <span class="cv mono">${verOf(c, i) || ''}</span> <small class="muted">${relationLabel(c, f.rel[i])}</small></td>
			<td title="${t.name}${t.location && !t.name.includes(t.location) ? ' · ' + t.location : ''}">${showTarget ? t.name : ''}</td>
			<td class="mono" title="${fix || ''}">${fix || html`<span class="muted">${c.t('f.nofix.cell')}</span>`}</td>
			<td class="r">${f.epss[i] != null ? c.pct(f.epss[i] / 10, f.epss[i] < 100 ? 1 : 0) : ''}</td>
			<td>${x & 4 ? malPill(c) : x & 1 ? kevPill(c) : x & 2 ? kevPill(c, 'EUVD') : ''}</td>
			<td class="num muted">${f.pub[i] || ''}</td></tr>`;
	}
	function groupRow(c, g, rowIndex) {
		return html`<tr class="grp" data-g="${g.key}" tabindex="-1" aria-expanded="${String(g.open)}" aria-rowindex="${rowIndex + 2}"><td colspan="8">${icon('chevron', 13)} ${g.label} <span class="muted">· ${c.t('f.grp.count', { n: g.n })}</span> ${sevCounts(c, g.sev)} ${kevCount(c, g.xp)}</td></tr>`;
	}

	// Beside the first fixed version: the last release of the installed branch, the last of all, or the later branches that fix it.
	function fixFacts(c, i) {
		const occ = c.details?.occ?.[F(c).do[i]];
		if (!occ) return '';
		const state = x => c.t(x.fixed === true ? 'd.fix.ok' : x.fixed === false ? 'd.fix.open' : 'd.fix.unknown'), rows = [];
		if (occ.branchRelease && occ.branchRelease.version !== occ.latestRelease?.version) rows.push(html`${c.t('d.fix.branch', { v: occ.branchRelease.version })} (${state(occ.branchRelease)})`);
		if (occ.latestRelease) rows.push(html`${c.t('d.fix.latest', { v: occ.latestRelease.version })} (${state(occ.latestRelease)})`);
		if (occ.affectedThrough?.length) rows.push(html`${c.t('ex.through', { v: occ.affectedThrough.join(' / ') })}`);
		for (const fix of [occ.laterBranchFix, occ.renamedPackageFix]) for (const x of fix?.fixes || []) rows.push(html`${c.t('ex.from', { v: [x.branch || x.stream, x.version].filter(Boolean).join(' ') })}`);
		if (occ.successor?.length) rows.push(successorText(c, occ.successor));
		return rows.length ? html`<ul class="notice-list">${rows.map(r => html`<li>${r}</li>`)}</ul>` : '';
	}
	function drawer(c, i) {
		const f = F(c), loaded = !!(c.details && c.details.adv), adv = loaded ? c.details.adv[f.da[i]] || {} : null, x = f.xp[i], t = c.m.targets[f.t[i]], fix = fixOf(c, i);
		const acts = c.m.actions.filter(a => a.f.includes(i));
		const id = advId(c, i);
		const records = /^CVE-\d{4}-\d{4,}$/.test(id) ? ['https://www.vigievuln.fr/cve/' + id, 'https://www.cve.org/CVERecord?id=' + id] : /^GHSA-[\w-]+$/.test(id) ? ['https://github.com/advisories/' + id] : [];
		return html`<div class="drawer-head"><h2 id="vv-drawer-title">${id}</h2>${c.reportUrl ? html`<button type="button" class="btn small" data-act="copylink" data-href="${findingHref(c, i)}">${icon('link', 14)}${c.t('plan.link')}</button>` : ''}<button type="button" class="btn small ghost" data-act="drawer-close" aria-label="${c.t('d.close')}">${icon('x', 14)}</button></div>
			<div class="meta">${sev(c, f.sev[i], f.cvss[i])}${x & 1 ? kevPill(c, c.t('d.kev')) : ''}${x & 2 ? kevPill(c, c.t('d.euvd')) : ''}${x & 4 ? html`<span class="pill mal">${sign(SET.mal.char)}${c.t('d.malicious')}</span>` : ''}${f.st[i] ? html`<span class="chip info">${f.st[i] === 2 && f.ss && f.ss[i] >= 0 && D(c).ss[f.ss[i]] !== 'rule' ? c.t('d.ss.' + D(c).ss[f.ss[i]]) : c.t('d.state.' + f.st[i])}</span>` : ''}${records.map(url => html` <a href="${url}" rel="noopener noreferrer" target="_blank">${hostOf(url)}</a>`)}</div>
			<h3>${c.t('d.where')}</h3><dl class="kv">
				<dt>${c.t('d.component')}</dt><dd><span class="mono">${compOf(c, i)} ${verOf(c, i) || ''}</span> <span class="tag">${D(c).eco[f.e[i]]}</span></dd>
				<dt>${c.t('d.target')}</dt><dd><a href="${targetHref(t)}">${t.name}</a></dd>
				${f.loc[i] >= 0 ? html`<dt>${c.t('d.location')}</dt><dd class="mono">${D(c).loc[f.loc[i]]}</dd>` : ''}
				<dt>${c.t('d.relation')}</dt><dd>${relationLabel(c, f.rel[i])}</dd>
				${f.manager[i] && f.manager[i] !== f.rel[i] ? html`<dt>${c.t('f.manager')}</dt><dd>${relationLabel(c, f.manager[i])}</dd>` : ''}
				${f.sp && f.sp[i] >= 0 ? html`<dt>${c.t('d.sourcepkg')}</dt><dd class="mono">${D(c).sp[f.sp[i]]}</dd>` : ''}${f.g && f.g[i] >= 0 ? html`<dt>${c.t('g.title')}</dt><dd><span class="gesture g-${D(c).gestures[f.g[i]]}">${c.t('g.one.' + D(c).gestures[f.g[i]])}</span></dd>` : ''}${f.dc && f.dc[i] >= 0 ? html`<dt>${c.t('d.distctx')}</dt><dd>${D(c).dc[f.dc[i]]}</dd>` : ''}${f.kr && f.kr[i] >= 0 ? html`<dt>${c.t('d.kernel')}</dt><dd>${c.t('d.kernel.role.' + D(c).kr[f.kr[i]])}</dd>` : ''}
				${f.pub[i] ? html`<dt>${c.t('d.published')}</dt><dd><time datetime="${adv && adv.published || f.pub[i]}">${f.pub[i]}</time></dd>` : ''}${adv && adv.modified ? html`<dt>${c.t('d.modified')}</dt><dd><time datetime="${adv.modified}">${String(adv.modified).slice(0, 10)}</time></dd>` : ''}</dl>
			<h3>${c.t('d.fix')}</h3><p>${fix ? c.t('d.fix.yes', { v: fix }) : c.t('d.fix.no')}</p>${fixFacts(c, i)}
			${acts.map(a => html`<p>${c.t('d.action')}${c.colon}<a href="#/plan/${a.id}">${a.exception ? c.t('ex.' + a.exception) : html`${actionTitle(c, a)} ${versionMove(c, a)}`}</a></p>`)}
			${!loaded ? html`<p class="muted" data-wait="details">${c.t('d.loading')}</p>` : c.evidence ? c.evidence.detail(c, i) : ''}`;
	}

	// ---------- what was assessed
	// The older kernels, as set aside: what they are and how many occurrences, the packages and the command being on the
	// Maintenance page (the note of the scan lists them all).
	function setAsideNotice(c, x, scan) {
		if (x.type !== 'kernel-not-running' || !Number.isFinite(x.findings)) return x;
		const kernels = scan.setAside.filter(y => y.type === 'kernel-not-running');
		const images = x.images ?? (kernels.length === 1 ? scan.exposure?.kernelImages : null);
		if (images == null) return x;
		const packages = Math.max(0, (x.count ?? images) - images);
		return { ...x, message: new Raw(String(html`${c.t('m.kernels.images', { n: images })}${packages ? c.t('m.kernels.packages', { n: packages }) : ''}${c.colon}${c.t('aside.kernel.uncounted', { n: x.findings })} <a href="#/maintenance">${c.t('aside.kernel.remove')}</a>`)) };
	}
	// The targets a notice concerns: one, a few by name, or how many.
	const noticeWho = (c, x) => {
		const list = x.targets && x.targets.length > 1 ? x.targets : x.target != null ? [x.target] : [];
		if (!list.length) return c.t('a.scope.all');
		return list.length > 3 ? c.t('a.scope.targets', { n: list.length }) : list.map(i => c.m.targets[i].name).join(', ');
	};
	function noticeList(c, list, cls, scan) {
		return html`<ul class="notice-list ${cls}">${list.map(x => html`<li>${icon(cls === 'fail' ? 'warn' : 'info', 14)}${c.msg(x.message)}${x.items && x.items.length ? html` <span class="mono muted">${x.items.length > 8 ? html`${x.items.slice(0, 8).join(', ')}<details><summary>${c.t('plan.more', { n: x.items.length - 8 })}</summary>${x.items.slice(8).join(', ')}</details>` : x.items.join(', ')}</span>` : ''}<span class="who">${noticeWho(c, x)}${x.source ? ' · ' + x.source : ''}</span></li>`)}</ul>`;
	}
	// What was checked, by which source, when; what was not, and why (lib/freshness/verification.js).
	function verificationBlock(c, scan) {
		const v = scan.verification, text = vText(c, v && scan), label = s => s.label?.[c.lang] || s.label?.en || s.id;
		const unit = g => g.unit === 'cve' ? c.t('v.' + (g.aspect || 'exploitation')) : g.scope || '';
		return html`<h3 class="mt">${c.t('v.title')} <span class="muted">· ${c.t('v.strategy', { p: v.preset || '—' })}</span></h3>
			${text.lines.map(l => html`<p class="${l.level === 'warn' ? 'warn' : l.level === 'note' ? 'muted' : ''}">${l.text}</p>`)}
			${v.sources.length ? html`<details><summary>${c.t('v.bysource')}</summary><table class="t"><thead><tr><th>${c.t('a.source')}</th><th>${c.t('v.role')}</th><th>${c.t('v.units')}</th><th>${c.t('v.asof')}</th></tr></thead><tbody>
				${v.sources.map(s => html`<tr><td>${label(s)}</td><td>${c.t('v.role.' + s.role)}${s.notAnswered ? html` <span class="muted">· ${c.t('v.cause.' + s.notAnswered)}</span>` : ''}</td><td class="num">${c.n(s.units)}</td><td class="num">${s.asOf ? c.day(s.asOf) : '—'}</td></tr>`)}</tbody></table></details>` : ''}
			${v.unverified.length ? html`<details><summary>${c.t('v.unverified', { n: c.n(v.unverified.reduce((k, g) => k + g.count, 0)) })}</summary><ul class="notice-list">${v.unverified.map(g => html`<li>${icon('warn', 14)}<b>${unit(g)}</b>${g.targets.length ? ` (${g.targets.join(', ')})` : ''} — ${g.why?.[c.lang] || g.why?.en || g.cause}: <span class="mono muted">${g.items.join(', ')}</span></li>`)}</ul></details>` : ''}
			${v.notCheckable.length ? html`<details><summary>${c.t('v.notcheckable', { n: c.n(v.notCheckable.reduce((k, g) => k + g.count, 0)) })}</summary><ul class="notice-list">${v.notCheckable.map(g => html`<li>${icon('info', 14)}<b>${g.label?.[c.lang] || g.label?.en || g.reason}</b>: <span class="mono muted">${g.items.join(', ')}</span></li>`)}</ul></details>` : ''}`;
	}
	function scanBlock(c, scan, onlyTarget) {
		const pick = list => onlyTarget ? list.filter(x => x.target == null || x.target === onlyTarget.index || (x.targets || []).includes(onlyTarget.index)) : list;
		const failures = pick(scan.failures), limits = pick(scan.limits), notes = pick(scan.notes), setAside = pick(scan.setAside || []);
		const targets = scan.targets.map(i => c.m.targets[i]).filter(t => !onlyTarget || t === onlyTarget);
		return html`<section class="card scan-block">
			<div class="scan-head"><span class="kind">${icon(scan.kind === 'system' ? 'image' : 'project', 17)}</span><h2>${scan.name}</h2>
				${scan.complete ? html`<span class="chip ok">${icon('check', 13)}${vText(c, scan)?.label || c.t('a.complete')}</span>` : html`<span class="chip fail">${icon('warn', 13)}${vText(c, scan)?.label || c.t('a.incomplete')}</span>`}
				<span class="chip info">${c.t('a.mode.' + (scan.mode === 'offline' ? 'offline' : 'online'))}</span><span class="chip info">${c.day(scan.generatedAt)}</span></div>
			${scan.kind === 'system' && c.m.systemNotice ? html`<div class="cols one"><p>${c.m.systemNotice[c.lang]}</p></div>` : ''}
			<div class="cols">
				<div><h3>${c.t('a.inventory')}</h3>
					<p>${scan.dependencies != null ? c.t(scan.kind === 'system' ? 'a.components' : 'a.deps', { n: scan.dependencies }) : ''}</p>
					<ul class="notice-list">${targets.map(t => html`<li>${icon(t.kind, 14)}<a href="${targetHref(t)}">${t.name}</a>${t.meta?.inventory?.length ? html`<span class="who">${t.meta.inventory.map(x => x.collector + ' ' + c.n(x.count)).join(' · ')}</span>` : html`<span class="who">${t.ecos.map(([e, n]) => e).join(' · ') || kindLabel(c, t)}</span>`}</li>`)}</ul>
					${scan.excluded.length ? html`<h3 class="mt">${c.t('a.excluded')}</h3><p class="mono muted">${scan.excluded.join(', ')}</p>` : ''}</div>
				<div><h3>${c.t('a.sources')}</h3><table class="t"><thead><tr><th>${c.t('a.source')}</th><th>${c.t('a.status')}</th><th>${c.t('a.asof')}</th></tr></thead><tbody>
					${scan.sources.map(s => html`<tr><td>${s.label}</td><td title="${c.msg(s.detail) || ''}">${c.code(s.status)}</td><td class="num">${s.asOf ? c.day(s.asOf) : '—'}</td></tr>`)}</tbody></table>
					${scan.verification ? verificationBlock(c, scan) : scan.freshness ? html`<h3 class="mt">${c.t('a.checked')}</h3><p>${c.t('a.checked.line', { n: c.n(scan.freshness.checked), d: scan.freshness.oldestCheckAt ? c.day(scan.freshness.oldestCheckAt) : '—' })}${scan.freshness.unchecked ? ' ' + c.t('a.checked.never', { n: c.n(scan.freshness.unchecked) }) : ''}${scan.freshness.partial ? ' ' + c.t('a.checked.partial', { n: c.n(scan.freshness.partial) }) : ''}</p>
					${scan.freshness.perSource.length ? html`<table class="t"><thead><tr><th>${c.t('a.source')}</th><th>${c.t('a.checked.count')}</th><th>${c.t('a.checked.oldest')}</th></tr></thead><tbody>${scan.freshness.perSource.map(s => html`<tr><td>${s.source}</td><td class="num">${c.n(s.checked)}</td><td class="num">${s.oldestCheckAt ? c.day(s.oldestCheckAt) : '—'}</td></tr>`)}</tbody></table>` : ''}` : ''}</div>
			</div>
			<div class="cols">
				<div><h3>${c.t('a.failures')}</h3>${failures.length ? noticeList(c, failures, 'fail', scan) : html`<p class="muted">${c.t('a.nofailure')}</p>`}</div>
				<div><h3>${c.t('a.limits')}</h3>${limits.length ? html`<p class="muted">${c.t('a.limits.why')}</p>${noticeList(c, limits, '', scan)}` : html`<p class="muted">—</p>`}
					${notes.length ? html`<h3 class="mt">${c.t('a.notes')}</h3>${noticeList(c, notes, '', scan)}` : ''}</div>
			</div>
			${setAside.length ? html`<div class="cols one"><div><h3 id="set-aside">${c.t('a.setaside')}</h3><p class="muted">${c.t('a.setaside.why')}</p>${noticeList(c, setAside.map(x => setAsideNotice(c, x, scan)), '', scan)}</div></div>` : ''}</section>`;
	}
	function assessedPage(c) {
		return html`<header class="page-head"><div><h1>${c.t('a.title')}</h1><p class="lede">${c.t('a.lede')}</p></div></header>
			${[...c.m.scans].sort((a, b) => a.complete - b.complete).map(s => scanBlock(c, s))}`;
	}

	// ---------- maintenance, changes, appendix
	// The older kernels of a system: what they are, why they do not count, every package and the command that removes them.
	function kernelRow(c, x, withTarget) {
		const images = x.images ?? x.n, packages = Math.max(0, x.n - images);
		return html`<tr><td><span class="chip info">${c.t('m.type.kernels')}</span></td><td colspan="4"><b>${c.t('m.kernels.images', { n: images })}${packages ? c.t('m.kernels.packages', { n: packages }) : ''}</b>
			<div class="muted">${c.t(x.running ? 'm.kernels.why' : 'm.kernels.why.any', { r: x.running })}</div>
			<details><summary>${c.t('m.kernels.list', { n: x.n })}</summary><p class="mono muted">${x.packages.join(', ')}</p></details>
			${x.command ? html`<div class="mt"><span class="muted">${c.t('m.kernels.command')}</span><code class="mono cmd">${x.command}</code></div>` : ''}</td>${withTarget ? html`<td>${maintenanceTarget(c, x)}</td>` : ''}</tr>`;
	}
	// The platforms of one image share their maintenance: one row that names them, not one per platform.
	const baseName = t => t.meta?.platform ? String(t.name).replace(' · ' + t.meta.platform, '') : null;
	function mergedMaintenance(c, list) {
		const rows = new Map();
		for (const x of list) {
			const t = c.m.targets[x.t], base = baseName(t);
			const { t: _t, action: _a, ...fact } = x;
			const key = base ? JSON.stringify([base, fact]) : 'one:' + rows.size;
			if (!rows.has(key)) rows.set(key, { ...x, group: [] });
			rows.get(key).group.push(x.t);
		}
		return [...rows.values()];
	}
	// "(4 EOL, 0 obsolete, 298 outdated)": these three always, the other kinds when there are any.
	const MAINTENANCE_TYPES = ['eol', 'obsolete', 'outdated', 'unsupported', 'kernels'];
	function maintenanceCounts(c, list) {
		const n = type => list.filter(x => x.type === type).length;
		return html`<span class="mcounts">(${MAINTENANCE_TYPES.filter((type, i) => i < 3 || n(type)).map((type, i) => html`${i ? ', ' : ''}<span class="${type === 'eol' && n(type) ? 'eol' : ''}">${c.plural(c.t('m.n.' + type, { n: n(type) }), n(type))}</span>`)})</span>`;
	}
	const maintenanceTarget = (c, x) => x.group && x.group.length > 1 ? html`<a href="#/targets">${baseName(c.m.targets[x.t])} · ${c.t('home.platforms', { n: x.group.length })}</a>` : html`<a href="${targetHref(c.m.targets[x.t])}">${c.m.targets[x.t].name}</a>`;
	// What brings a package nobody declares: the direct dependency to act on first, then the way down to it.
	const broughtBy = (c, x) => x.via?.length ? html`<div class="by"><span class="muted">${c.t('m.by')}</span>${folded(c, x.via, 3, list => list.map(p => html`<div class="chain">${join([...p.map(short => String(short).replace(/^npm:/, '')), String(x.comp || '').replace(/^npm:/, '')], new Raw('<span class="sep">›</span>'))}</div>`))}</div>` : '';
	function maintenanceTable(c, list, withTarget = true) {
		if (!list.length) return html`<p class="muted">—</p>`;
		if (withTarget) list = mergedMaintenance(c, list);
		const order = { kernels: -1, eol: 0, unsupported: 1, obsolete: 2, outdated: 3 };
		const rows = [...list].sort((a, b) => order[a.type] - order[b.type]);
		return html`<div class="card"><table class="t"><thead><tr><th>${c.t('m.col.type')}</th><th>${c.t('m.col.what')}</th><th>${c.t('m.col.version')}</th><th>${c.t('m.col.next')}</th><th>${c.t('m.col.date')}</th>${withTarget ? html`<th>${c.t('m.col.target')}</th>` : ''}</tr></thead><tbody>
			${rows.map(x => x.type === 'kernels' ? kernelRow(c, x, withTarget) : html`<tr><td>${x.type === 'eol' ? eolPill(c) : html`<span class="chip info">${c.t('m.type.' + x.type)}</span>`}</td><td>${x.product ? html`<b>${x.product}</b> ${x.cycle || ''} ` : ''}<span class="mono">${x.comp || ''}</span>${x.dev ? html` <span class="chip dev">${c.t('f.dev')}</span>` : ''}${x.note ? html`<div class="muted">${x.note}</div>` : ''}${broughtBy(c, x)}</td><td class="mono">${x.v || ''}</td><td class="mono">${x.latest || ''}</td><td class="num date">${x.date || ''}</td>${withTarget ? html`<td class="tgt">${maintenanceTarget(c, x)}</td>` : ''}</tr>`)}</tbody></table></div>`;
	}
	function maintenancePage(c) {
		return html`<header class="page-head"><div><h1>${c.t('m.title')}</h1><p class="lede">${c.t('m.lede')}</p><p>${maintenanceCounts(c, mergedMaintenance(c, c.m.maintenance))}</p></div></header>${maintenanceTable(c, c.m.maintenance)}`;
	}
	// A difference written by another version or tool may carry only part of summarizeDiff's shape: what it
	// gives is shown, a count it does not give is "—", never a zero.
	const diffPart = (diff, k) => diff && typeof diff[k] === 'object' ? diff[k] : null;
	const count = v => Number.isFinite(v) ? v : null;
	const unassessedOf = d => { const a = count(d.unassessed), b = count(d.unassessedAdded); return a == null && b == null ? null : (a || 0) + (b || 0); };
	const countCell = (c, n) => count(n) == null ? '—' : c.n(n);
	function changeTiles(c, scan) {
		const d = diffPart(scan.diff, 'cve');
		if (!d) return '';
		const tile = (k, n, alert) => html`<div class="fact ${alert && count(n) ? 'alert' : ''}"><div class="v num">${countCell(c, n)}</div><div class="k">${c.t(k)}</div></div>`;
		return html`<div class="card card-pad"><div class="facts" data-cols="4">${tile('c.new', d.added, true)}${tile('c.resolved', d.removed)}${tile('c.unchanged', d.unchanged)}${tile('c.unassessed', unassessedOf(d))}</div>
			${unassessedOf(d) ? html`<p class="muted">${c.t('c.unassessed.why')}</p>` : ''}</div>`;
	}
	function otherChanges(c, scan) {
		const rows = ['eol', 'obsolete', 'outdated', 'licenses'].map(k => [k, diffPart(scan.diff, k)]).filter(([, x]) => x);
		if (!rows.length) return '';
		// Not comparable: gone or new where one of the two audits could not have reported it (lib/findings/diff.js).
		return html`<div class="card mt"><table class="t"><thead><tr><th></th><th class="r">${c.t('c.new')}</th><th class="r">${c.t('c.resolved')}</th><th class="r">${c.t('c.unchanged')}</th><th class="r">${c.t('c.unassessed')}</th></tr></thead><tbody>
			${rows.map(([k, x]) => html`<tr><td>${c.t('c.other.' + k)}</td><td class="r">${countCell(c, x.added)}</td><td class="r">${countCell(c, x.removed)}</td><td class="r">${countCell(c, x.unchanged)}</td><td class="r">${countCell(c, unassessedOf(x))}</td></tr>`)}</tbody></table></div>`;
	}
	function changesPage(c) {
		const scans = c.m.scans.filter(s => s.diff || s.delta);
		return html`<header class="page-head"><div><h1>${c.t('c.title')}</h1><p class="lede">${c.t('c.lede')}</p></div></header>
			${scans.length ? scans.map(s => s.delta ? html`<section class="section"><div class="section-head"><h2>${s.name}</h2></div>${new Raw(s.delta[c.lang] || s.delta.en)}${s.diff ? html`<p class="muted mt"><a href="#/annex/changes">${c.t('ax.s.changes')} →</a></p>` : ''}</section>` : html`<section class="section"><div class="section-head"><h2>${s.name}</h2></div>${changeTiles(c, s)}${otherChanges(c, s)}</section>`) : html`<p class="muted">${c.t('c.none')}</p>`}`;
	}
	// What VigieVuln is, where it lives and the limits of what it says (maintainer, 2026-12-24): the last page of the menu.
	const ABOUT_LINKS = [['about.code', REPO_URL], ['about.site', 'https://9pings.github.io/VigieVuln/'], ['about.db', 'https://www.vigievuln.fr/']];
	const disclaimerText = c => { const d = c.m.disclaimer; return !d || squash(d) === squash(c.t('x.disclaimer.body')) || squash(d) === squash(c.tEn('x.disclaimer.body')) ? c.t('x.disclaimer.body') : d; };
	function aboutPage(c) {
		return html`<header class="page-head"><div><h1>${c.t('nav.about')}</h1><p class="lede">${c.t('about.body')}</p></div></header>
			<section class="card card-pad"><h2>${c.t('about.links')}</h2><dl class="kv mt">${ABOUT_LINKS.map(([label, href]) => html`<dt>${c.t(label)}</dt><dd><a href="${href}" rel="noopener noreferrer" target="_blank">${href.replace(/^https:\/\//, '').replace(/\/$/, '')}</a></dd>`)}<dt>${c.t('about.licence')}</dt><dd>Apache 2.0</dd><dt>${c.t('about.version')}</dt><dd>${c.m.tool}</dd></dl></section>
			<section class="card card-pad section"><h2>${c.t('about.legal.title')}</h2><p class="lede">${c.t('about.legal')}</p><p class="lede">${disclaimerText(c)}</p>${c.brand.disclaimerExtra ? html`<p class="lede">${c.brand.disclaimerExtra}</p>` : ''}</section>`;
	}
	function appendixPage(c) {
		const m = c.m;
		return html`<header class="page-head"><div><h1>${c.t('x.title')}</h1></div></header>
			<section class="card card-pad"><h2>${c.t('x.legend')}</h2><p class="lede">${c.t('x.legend.body')}</p><div class="meta">${kevPill(c, c.t('d.kev'))}${[0, 1, 2, 3, 4].map(i => pill(c, i))}${malPill(c)}${eolPill(c)}</div><p class="lede mt">${c.t('x.legend.text')} <span class="mono">${['kev', 0, 1, 2, 3, 4, 'mal', 'eol'].map(l => SEVERITY.text(l, c.lang)).join('  ·  ')}</span></div></section>
			<section class="card card-pad section"><h2>${c.t('x.context')}</h2><dl class="kv mt"><dt>VigieVuln</dt><dd>${m.tool}</dd><dt>${c.t('a.asof')}</dt><dd>${c.date(m.generatedAt)}</dd><dt>${c.t('home.scans', { n: m.scans.length })}</dt><dd>${m.scans.map(s => s.name).join(', ')}</dd><dt>${c.t('x.template')}</dt><dd>${c.brand.templateName && c.brand.templateName !== 'default' ? c.t('x.template.custom', { name: c.brand.templateName, hash: c.brand.templateHash }) : c.t('x.template.default')}</dd></dl></section>
			<section class="card card-pad section"><h2>${c.t('x.keys')}</h2><p class="lede">${c.t('x.keys.body')}</p></section>
			<section class="card card-pad section"><h2>${c.t('x.disclaimer')}</h2><p class="lede">${disclaimerText(c)}</p>${c.brand.disclaimerExtra ? html`<p class="lede">${c.brand.disclaimerExtra}</p>` : ''}</section>`;
	}

	// ---------- print: the whole report, statically
	function cover(c) {
		const b = c.brand;
		return html`<section class="cover">${b.logo ? new Raw(`<img src="${esc(b.logo)}" alt="${esc(b.name || '')}">`) : ''}
			<p class="eyebrow">${b.eyebrow || c.t('home.eyebrow')}</p><h1>${c.reportTitle}</h1>
			${b.coverSubtitle ? html`<p class="lede">${b.coverSubtitle}</p>` : ''}
			<p class="who">${c.date(c.m.generatedAt)}${b.coverLines ? b.coverLines.map(l => html`<br>${l}`) : ''}</p>
			<div class="classif"><span>${b.classification || ''}</span><span>${b.name || 'VigieVuln'}</span></div></section>`;
	}
	function printPage(screen) {
		// Everything is written out: no list is folded, whatever its length.
		const c = { ...screen, printing: true };
		const m = c.m, D = m.dict;
		if (!c.details) return html`<p class="muted" data-wait="details">${c.t('ax.loading')}</p>`;
		const top = keep => { const idx = []; for (let i = 0; i < m.F.n; i++) if (keep(m.F.st[i], i)) idx.push(i); return idx.sort((a, b) => (m.F.p[b] ?? -1) - (m.F.p[a] ?? -1) || m.F.sev[a] - m.F.sev[b]); };
		const byTarget = new Map();
		for (const a of m.actions) { if (!byTarget.has(a.t)) byTarget.set(a.t, []); byTarget.get(a.t).push(a); }
		const reason = i => m.F.st[i] === 3 ? c.t('print.cpe') : c.msg(c.details.occ?.[m.F.do[i]]?.suppressedReason) || D.ss?.[m.F.ss?.[i]] || c.t('e.yes');
		// One table per scope: production by family, then development, the JavaScript files, and what is not counted with its reason.
		const table = (title, list, aside) => !list.length ? '' : html`<h2 class="section-head">${title} <span class="hint">${c.t('f.count', { n: list.length })}</span></h2><div class="card"><table class="t occ${aside ? ' aside' : ''}"><thead><tr><th>${c.t('f.col.sev')}</th><th>${c.t('f.col.id')}</th><th>${c.t('f.col.comp')}</th><th>${c.t('f.col.target')}</th><th>${c.t('f.col.fix')}</th><th>${c.t(aside ? 'print.reason' : 'f.col.xp')}</th></tr></thead><tbody>
			${list.map(i => { const t = m.targets[m.F.t[i]], file = D.loc[m.F.loc[i]]; return html`<tr><td>${sev(c, m.F.sev[i], m.F.cvss[i])}</td><td class="mono">${advId(c, i)}${m.F.xp[i] & 4 ? html` ${malPill(c)}` : ''}</td><td>${compOf(c, i)} <span class="mono muted">${verOf(c, i) || ''}</span>${file && file !== t.name ? html`<div class="mono muted">${file}</div>` : ''}</td><td>${t.name}</td><td class="mono">${fixOf(c, i) || '—'}</td><td>${aside ? reason(i) : m.F.xp[i] & 1 ? 'KEV' : m.F.xp[i] & 2 ? 'EUVD' : ''}</td></tr>`; })}</tbody></table></div>`;
		const omitted = c.annex ? c.annex.available(c).filter(s => !['unmanaged', 'changes'].includes(s)) : [];
		return new Raw(String(html`${cover(c)}
			<p class="no-print"><button type="button" class="btn primary" data-act="print">${icon('printer', 14)}${c.t('app.print')}</button></p>
			${home(c)}
			<div class="print-section"><h1>${c.t('plan.title')}</h1>${[...byTarget].map(([ti, acts]) => ({ t: m.targets[ti], acts })).sort((a, b) => urgency(a.t, b.t)).map(g => planGroup(c, g.t, g.acts, { print: true }))}</div>
			<div class="print-section"><h1>${c.t('print.findings')}</h1><p class="lede">${c.t('print.findings.hint')}</p>
				${['source', 'system'].map(lane => table(c.t('lane.' + lane), top((st, i) => st === 0 && m.targets[m.F.t[i]].lane === lane)))}
				${table(c.t('f.scope.1'), top(st => st === 1))}
				${table(c.t('print.js'), top(st => st === 4))}
				${table(c.t('f.scope.2'), top(st => st === 2 || st === 3), true)}</div>
			${m.maintenance.length ? html`<div class="print-section">${maintenancePage(c)}</div>` : ''}
			${m.annex?.unmanaged && c.annex && !c.details.unavailable ? html`<div class="print-section"><h1>${c.t('print.files')}</h1>${c.annex.files(c)}</div>` : ''}
			${m.scans.some(s => s.diff || s.delta) ? html`<div class="print-section">${changesPage(c)}</div>` : ''}
			<div class="print-section">${assessedPage(c)}</div>
			<div class="print-section">${appendixPage(c)}
				${omitted.length ? html`<section class="card card-pad section"><h2>${c.t('print.omitted')}</h2><p class="lede">${omitted.map(s => c.t('ax.s.' + s) + (m.annex?.[s] ? ' (' + c.n(m.annex[s]) + ')' : '')).join(' · ')}</p></section>` : ''}</div>`).replace(/<details(?![^>]*\sopen[\s>])/g, '<details open'));
	}

	function page(c, route) {
		switch (route.name) {
			case 'home': return home(c);
			case 'targets': return targetsPage(c, route);
			case 'charts': return chartsPage(c);
			case 'target': return targetPage(c, route);
			case 'plan': return planPage(c, route);
			case 'findings': case 'finding': return findingsShell(c);
			case 'maintenance': return maintenancePage(c);
			case 'changes': return changesPage(c);
			case 'assessed': return assessedPage(c);
			case 'appendix': return appendixPage(c);
			case 'about': return c.brand.hide?.includes('about') ? home(c) : aboutPage(c);
			case 'annex': return c.annex ? c.annex.page(c, route) : '';
			case 'print': return printPage(c);
			default: return home(c);
		}
	}

	function parseRoute(hash) {
		const [path, query = ''] = String(hash || '').replace(/^#\/?/, '').split('?');
		const parts = path.split('/').filter(Boolean).map(decodeURIComponent);
		const q = {};
		for (const pair of query.split('&')) { if (!pair) continue; const [k, v = ''] = pair.split('='); q[decodeURIComponent(k)] = decodeURIComponent(v); }
		const name = parts[0] || 'home';
		if (name === 't') return { name: 'target', id: parts[1], tab: parts[2] || 'actions', query: q };
		if (name === 'f') return { name: 'finding', key: parts[1], query: q };
		if (name === 'plan') return { name: 'plan', id: parts[1] || null, query: q };
		return { name, query: q, parts };
	}

	return { brandLink, compLabel, fromLabel, html, esc, Raw, out, join, icon, glyph, level, sign, pill, sevWord, sevPlural, kevPill, malPill, kevCount, eolPill, eolWhen, eolName, isMain, sev, sevCounts, sevBar, bar, meter, brandName, SET, makeContext, reportTitle, sidebar, crumbs, page, parseRoute, findingRow, groupRow, drawer, actionBody,
		actionTitle, versionJump, targetSummary, notAssessedText, urgency, actionUrgency, mergedActions, actionOwner, targetsLabel, laneSub, laneScope, qs, worst, advId, compOf, verOf, fixOf, safeUrl, cover, home, scanBlock, kindLabel, targetName, successorText, relationLabel, relationCounts, findingsShell, findingHref };
});
