/* lib/reports/html/app/charts.js — charts to copy. Each chart is a standalone SVG: title, legend, date, brand and report
   state travel with the image, so it stands alone in a slide, a mail or a ticket. Literal colours
   (no CSS variable), light background, system fonts: the same string is shown in the page,
   downloaded as SVG, and drawn on a canvas to give the PNG put on the clipboard.

   Every chart of the current report (lib/reports/charts.js) has its counterpart here, computed by
   the same rule, drawn as bars with the new severity system instead of rings:
     projects   cwe · indirect · modules | scope · priority
     sites      site-direct · site-indirect · site-instances · priority
     images     fixstate · origin · targets | severity · priority
     Windows    updates · programs       Android   bulletins      (declared; need their data)
   plus the three added by the redesign: severity (with facts), components, fixes.
   Pure: (context, scope, type) → { svg, width, height, title, file }. Runs in Node too. */
(function (root, factory) {
	if (typeof module === 'object' && module.exports) module.exports = factory(require('./render.js'), require('./severity.js'));
	else root.VVCharts = factory(root.VVRender, root.VVSeverity);
})(typeof self !== 'undefined' ? self : this, function (R, S) {
	'use strict';
	const SET = S.SETS[S.active], COL = (SET.chartColors || SET.colors).light, KEV = SET.kevColors.light;
	const INK = '#152d41', INK2 = '#435c72', LINE = '#cfdee9', SOFT = '#edf4f9', EOL = '#6d2fb5';
	// The sign font first: limited to the signs of the scale by its unicode-range (the page's @font-face; a copied
	// chart carries the rule, app.js), the system emoji fonts after it.
	const FONT = "'VigieVuln Signs', Inter, system-ui, -apple-system, Segoe UI, Roboto, Helvetica, Arial, sans-serif";
	const W = 920, PAD = 36;
	const e = R.esc;
	const text = (x, y, s, o = {}) => `<text x="${x}" y="${y}" font-size="${o.size || 14}" font-weight="${o.weight || 400}" fill="${o.fill || INK}"${o.anchor ? ` text-anchor="${o.anchor}"` : ''}${o.mono ? ' font-family="ui-monospace, Menlo, Consolas, monospace"' : ''}>${e(s)}</text>`;
	// A sign of the scale (emoji) on a baseline; its colour only shows where no colour emoji font is found.
	const sign = (ch, x, y, size, color) => `<text x="${x}" y="${y}" font-size="${size}" font-family="${S.SIGN_FONTS}" fill="${color}">${e(ch)}</text>`;
	const clip = (s, n) => { s = String(s ?? ''); return s.length > n ? s.slice(0, n - 1) + '…' : s; };
	const sum = a => a.reduce((x, y) => x + y, 0);
	const readable = coord => { const seg = String(coord || '').split('/').pop(); return (seg.includes(':') ? seg.slice(seg.indexOf(':') + 1) : seg) || String(coord); };
	const sevWord = (c, i) => R.sevWord(c, i);

	// ---------- what a scope is: a family (with its projects, its sites) or one target
	function parts(c, scope) {
		const m = c.m;
		if (scope.startsWith('lane:')) {
			const name = scope.slice(5), lane = m.lanes[name], targets = m.targets.filter(t => t.lane === name).sort(R.urgency);
			return { kind: 'lane', lane: name, sev: lane.sev, findings: lane.findings, xp: lane.xp, fix: lane.fix, nofix: lane.nofix, eol: lane.eol.length,
				subtitle: `${c.reportTitle} · ${c.t('lane.' + name)} · ${R.laneSub(c, name, lane)}`, complete: m.scans.every(s => s.complete), slug: 'global-' + name, targets,
				projects: targets.filter(t => t.kind !== 'application'), sites: targets.filter(t => t.kind === 'application') };
		}
		const t = m.targets.find(x => x.id === scope.slice(2));
		return { kind: 'target', t, lane: t.lane, sev: t.sev, findings: t.findings, xp: t.xp, fix: t.fix, nofix: t.nofix, eol: t.eol.length, complete: m.scans[t.scan].complete,
			slug: 'target-' + t.name.replace(/[^A-Za-z0-9.-]+/g, '-').slice(0, 40), subtitle: `${c.t('kind.' + t.kind)} ${t.name} · ${c.t('lane.' + t.lane)}`, targets: [t],
			projects: t.kind !== 'application' ? [t] : [], sites: t.kind === 'application' ? [t] : [] };
	}
	// production findings of a list of targets, each counted as its target counts it: one per CVE and source package of a
	// system (F.pf, lib/reports/model), so that a chart and the figures beside it use one unit.
	function each(c, targets, fn) { const set = new Set(targets.map(t => t.index)), F = c.m.F; for (let i = 0; i < F.n; i++) if (F.st[i] === 0 && (!F.pf || F.pf[i]) && set.has(F.t[i])) fn(i, F); }
	const seg = () => [0, 0, 0, 0, 0];
	// A row per target; the platforms of one image, one row counted once (lib/findings/platforms.js).
	function targetRows(c, p) {
		const g = p.kind === 'lane' ? c.m.lanes[p.lane].platformGroups || [] : [], seen = new Set();
		return p.targets.flatMap(t => { const x = t.group && g.find(y => y.key === t.group.key); return !x ? [{ label: t.name, sev: t.sev }] : seen.has(x) ? [] : (seen.add(x), [{ label: x.name, sev: x.sev }]); });
	}
	const cap = (rows, c, n = 7) => { rows.sort((a, b) => sum(b.sev) - sum(a.sev) || String(a.label).localeCompare(String(b.label))); if (rows.length <= n) return rows; const rest = rows.slice(n), more = seg(); for (const r of rest) r.sev.forEach((v, i) => { more[i] += v; }); return [...rows.slice(0, n), { label: c.t('chart.more', { n: rest.length }), sev: more, muted: true }]; };

	// ---------- the aggregations, one per chart of the current report
	function cweRows(c, targets) {
		const by = new Map(), names = c.m.cweNames || {}, lang = c.lang === 'fr' ? 1 : 0;
		each(c, targets, (i, F) => { if (F.rel[i] !== 'direct') return; for (const k of c.m.advCwe[F.a[i]] || []) { const id = c.m.dict.cwe[k]; if (!by.has(id)) by.set(id, seg()); by.get(id)[F.sev[i]]++; } });
		return cap([...by].map(([id, sev]) => ({ label: id, sub: (names[id] || [])[lang] || (names[id] || [])[0] || '', sev })), c);
	}
	function indirectRows(c, targets) {
		const set = new Set(targets.map(t => t.index)), F = c.m.F, attributed = new Set(), rows = [];
		for (const a of c.m.actions) {
			if (a.exception || !set.has(a.t) || ['image', 'migration', 'system-packages'].includes(a.kind)) continue;
			const sev = seg(); for (const i of a.f) if (['transitive', 'dependency'].includes(F.rel[i]) && F.st[i] === 0 && !attributed.has(i)) { sev[F.sev[i]]++; attributed.add(i); }
			if (sum(sev)) rows.push({ label: readable(a.comp), sub: targets.length > 1 ? c.m.targets[a.t].name : '', sev });
		}
		let unattributed = 0; each(c, targets, (i, F2) => { if (['transitive', 'dependency'].includes(F2.rel[i]) && !attributed.has(i)) unattributed++; });
		return { rows: cap(rows, c), unattributed };
	}
	const moduleRows = (c, targets) => cap(targets.map(t => { const sev = seg(); each(c, [t], (i, F) => { if (F.rel[i] === (c.m.targets[F.t[i]].application ? 'self' : 'direct') && F.sev[i] < 2) sev[F.sev[i]]++; }); return { label: t.name, sev }; }).filter(r => sum(r.sev)), c);
	function scopeRows(c, targets) {
		const by = new Map(), occurrences = new Map();
		each(c, targets, (i, F) => {
			const key = F.fi[i], prev = occurrences.get(key), relation = F.rel[i];
			occurrences.set(key, { relation: prev && prev.relation !== relation ? 'unknown' : relation, severity: F.sev[i] });
		});
		for (const { relation, severity } of occurrences.values()) {
			if (!by.has(relation)) by.set(relation, seg());
			by.get(relation)[severity]++;
		}
		return [...by].map(([relation, sev], k) => ({ label: R.relationLabel(c, relation), sev, k }));
	}
	function priorityRows(c, targets) {
		const n = [0, 0, 0, 0, 0, 0]; each(c, targets, (i, F) => { n[F.b[i]]++; });
		const colors = [KEV.bg, COL[0], COL[1], COL[2], COL[3], COL[4]];
		return n.map((v, k) => ({ label: c.t('chart.band.' + k), value: v, color: colors[k], kev: k === 0 })).filter(r => r.value);
	}
	function fixStateRows(c, targets) { const by = [seg(), seg(), seg(), seg()]; each(c, targets, (i, F) => { by[F.fs[i]][F.sev[i]]++; }); return by.map((sev, k) => ({ label: c.t('chart.fs.' + k), sev, k })).filter(r => sum(r.sev)); }
	function originRows(c, targets) { const by = [seg(), seg(), seg()]; each(c, targets, (i, F) => { by[F.ok[i]][F.sev[i]]++; }); return by.map((sev, k) => ({ label: c.t('chart.ok.' + k), sev, k })).filter(r => sum(r.sev)); }
	function siteDirectRows(c, targets, own = true) { const by = new Map(); each(c, targets, (i, F) => { if (own ? F.rel[i] !== 'self' : !['direct', 'transitive', 'dependency'].includes(F.rel[i])) return; const k = c.m.dict.comp[F.c[i]] + (F.v[i] >= 0 ? ' ' + c.m.dict.ver[F.v[i]] : ''); if (!by.has(k)) by.set(k, seg()); by.get(k)[F.sev[i]]++; }); return cap([...by].map(([label, sev]) => ({ label, sev })), c); }

	// ---------- drawing: the two-ring donut of the current report, restyled
	// Inner disc: the categories (what is affected). Thin outer ring: each category split by severity (how
	// badly). Total in the centre, legend beside. Category colours are a calm navy ramp, so that the only
	// strong colours of a chart are the severities; each category also carries its number, on the slice and
	// in the legend, and the data comes as a table too: colour is never the only cue.
	const PAL = {
		light: { bg: '#ffffff', ink: INK, ink2: INK2, line: LINE, soft: SOFT, cat: [['#152d41', '#fff'], ['#5b7f9e', '#fff'], ['#2f5d86', '#fff'], ['#a9c0d3', '#152d41'], ['#3f6f95', '#fff'], ['#c9d8e4', '#152d41'], ['#24506f', '#fff'], ['#7d9db8', '#152d41']], more: ['#dfe7ee', '#435c72'] },
		dark: { bg: '#0b1723', ink: '#f2f5fc', ink2: '#b2c3d4', line: '#1b3445', soft: '#102231', cat: [['#dbe7f2', '#0b1723'], ['#6f93b3', '#0b1723'], ['#a9c4dc', '#0b1723'], ['#3d6485', '#fff'], ['#8fb0cc', '#0b1723'], ['#2c4d6a', '#fff'], ['#c3d6e6', '#0b1723'], ['#557c9d', '#fff'] ], more: ['#1d3346', '#b2c3d4'] },
	};
	// The category colours of the current report (lib/reports/charts.js): they say *what* is affected, the outer
	// ring says *how badly*. Assigned by key order, so that a change in the ranking does not recolour a category.
	const CATEGORY_COLORS = ['#2563eb', '#0d9488', '#7c3aed', '#d97706', '#db2777', '#4d7c0f', '#0891b2', '#795548'], MORE_COLOR = '#9ca3af';
	const FIX_STATE_COLORS = ['#15803d', '#db2777', '#475569', '#9ca3af'], ORIGIN_COLORS = ['#4338ca', '#0d9488', '#7c3aed'];
	const lumOf = hex => { const v = [1, 3, 5].map(i => { const x = parseInt(hex.slice(i, i + 2), 16) / 255; return x <= 0.03928 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4; }); return 0.2126 * v[0] + 0.7152 * v[1] + 0.0722 * v[2]; };
	const inkFor = hex => lumOf(hex) > 0.42 ? '#152d41' : '#ffffff';
	const colorize = rows => { const keys = rows.filter(r => !r.muted && !r.color).map(r => String(r.label)).sort(); return rows.map(r => r.color ? r : { ...r, color: r.muted ? MORE_COLOR : CATEGORY_COLORS[keys.indexOf(String(r.label)) % CATEGORY_COLORS.length] }); };
	// Segments are plain fills separated by the background, critical included (no outline of its own): on a dark
	// surface its black is lifted to a charcoal (chartColors), so that it does not vanish.
	const sevColor = (mode, i) => (SET.chartColors || SET.colors)[mode][i];
	const pt = (cx, cy, r, a) => `${(cx + r * Math.cos(a)).toFixed(2)} ${(cy + r * Math.sin(a)).toFixed(2)}`;

	/** slices: [{ label, name?, value, sev? (5 counts), color?, ink?, glyph? }] → the donut and its legend, as SVG parts. */
	function donutParts(c, slices, o) {
		const P = PAL[o.mode], items = slices.filter(s => s.value > 0), total = sum(items.map(s => s.value));
		const ring = items.some(s => s.sev), R0 = o.R, mainR = ring ? R0 - Math.round(R0 * 0.17) : R0, innerRing = R0 - Math.round(R0 * 0.14), hole = R0 * 0.5, cx = o.cx, cy = o.cy;
		let out = '', a0 = -Math.PI / 2, k = 0;
		const colored = items.map(s => { const cat = s.color ? [s.color, s.ink || inkFor(s.color)] : s.muted ? [MORE_COLOR, '#152d41'] : P.cat[k++ % P.cat.length]; return { ...s, fill: cat[0], ink: cat[1] }; });
		colored.forEach((s, n) => {
			const a1 = a0 + s.value / total * 2 * Math.PI, mid = (a0 + a1) / 2;
			out += items.length === 1 ? `<circle cx="${cx}" cy="${cy}" r="${mainR}" fill="${s.fill}"/>`
				: `<path d="M${cx} ${cy} L${pt(cx, cy, mainR, a0)} A${mainR} ${mainR} 0 ${a1 - a0 > Math.PI ? 1 : 0} 1 ${pt(cx, cy, mainR, a1)} Z" fill="${s.fill}" stroke="${s.stroke || P.bg}" stroke-width="1.5"><title>${e(s.label + (s.name ? ' — ' + s.name : '') + ' : ' + s.value)}</title></path>`;
			if (a1 - a0 > 0.2 && !o.plain) out += `<text x="${(cx + (hole + mainR) / 2 * Math.cos(mid)).toFixed(1)}" y="${(cy + (hole + mainR) / 2 * Math.sin(mid) + o.num * 0.36).toFixed(1)}" text-anchor="middle" font-size="${o.num}" font-weight="750" fill="${s.ink}">${n + 1}</text>`;
			if (s.sev) { let a = a0; s.sev.forEach((count, i) => { if (!count) return; const next = a + (a1 - a0) * count / s.value;
				out += next - a >= 2 * Math.PI - 1e-9 ? `<circle cx="${cx}" cy="${cy}" r="${(R0 + innerRing) / 2}" fill="none" stroke="${sevColor(o.mode, i)}" stroke-width="${R0 - innerRing}"/>`
					: `<path d="M${pt(cx, cy, R0, a)} A${R0} ${R0} 0 ${next - a > Math.PI ? 1 : 0} 1 ${pt(cx, cy, R0, next)} L${pt(cx, cy, innerRing, next)} A${innerRing} ${innerRing} 0 ${next - a > Math.PI ? 1 : 0} 0 ${pt(cx, cy, innerRing, a)} Z" fill="${sevColor(o.mode, i)}" stroke="${P.bg}" stroke-width="0.8"><title>${e(s.label + ' — ' + sevWord(c, i) + ' : ' + count + '/' + s.value)}</title></path>`;
				a = next; }); }
			a0 = a1;
		});
		out += `<circle cx="${cx}" cy="${cy}" r="${hole.toFixed(1)}" fill="${P.bg}"/><text x="${cx}" y="${cy + o.center * 0.35}" text-anchor="middle" font-size="${o.center}" font-weight="800" fill="${P.ink}">${e(c.n(o.centerValue != null ? o.centerValue : total))}</text>`;
		return { svg: out, colored, ring, total };
	}
	function legendParts(c, d, o, note) {
		const P = PAL[o.mode], fs = o.font, lh = Math.round(fs * 1.75); let y = o.y, out = '';
		if (d.ring) {
			const totals = seg(); for (const s of d.colored) (s.sev || []).forEach((v, i) => { totals[i] += v; });
			let x = o.x; totals.forEach((v, i) => { if (!v) return; const label = o.mini ? c.n(v) : `${sevWord(c, i)} ${c.n(v)}`, need = fs * 1.45 + label.length * fs * 0.53; if (x > o.x && x + need > o.x + o.w) { x = o.x; y += lh - 2; } out += sign(SET.levels[i].char, x, y, fs, P.ink2) + `<text x="${x + fs * 1.45}" y="${y}" font-size="${fs}" fill="${P.ink2}">${e(label)}</text>`; x += fs * 1.45 + label.length * fs * 0.53 + fs * 0.7; });
			y += lh + 4;
		}
		const shown = o.max && d.colored.length > o.max ? d.colored.slice(0, o.max - 1) : d.colored;
		shown.forEach((s, n) => {
			const sw = Math.round(fs * 1.25), room = Math.floor((o.w - sw - 60 - (o.plain && s.glyph ? fs * 1.5 : 0)) / (fs * 0.54)), label = clip(s.label, Math.min(room, 44)), name = s.name ? clip(s.name, Math.max(0, room - label.length - 3)) : '';
			// A plain chart (a slice per severity or band): the swatch, then the sign, then the word.
			const lx = o.x + sw + 8 + (o.plain && s.glyph ? fs * 1.5 : 0);
			out += `<rect x="${o.x}" y="${y - sw + 3}" width="${sw}" height="${sw}" rx="3" fill="${s.fill}"${s.stroke ? ` stroke="${s.stroke}" stroke-width="1.3"` : ''}/>` + (o.plain ? (s.glyph ? sign(s.glyph, o.x + sw + 6, y, fs, P.ink2) : '') : `<text x="${o.x + sw / 2}" y="${y - 0.5}" text-anchor="middle" font-size="${fs * 0.72}" font-weight="750" fill="${s.ink}">${n + 1}</text>`)
				+ `<text x="${lx}" y="${y}" font-size="${fs}" fill="${P.ink}"><tspan font-weight="650">${e(label)}</tspan>${name ? `<tspan fill="${P.ink2}"> · ${e(name)}</tspan>` : ''}</text><text x="${o.x + o.w}" y="${y}" text-anchor="end" font-size="${fs}" font-weight="750" fill="${P.ink}">${e(c.n(s.value))}</text>`;
			y += lh;
		});
		if (shown.length < d.colored.length) { out += `<text x="${o.x}" y="${y}" font-size="${fs * 0.92}" fill="${P.ink2}">${e(c.t('chart.more', { n: d.colored.length - shown.length }))}</text>`; y += lh; }
		if (note && !o.mini) { const limit = Math.floor(o.w / (fs * 0.5)); let line = ''; for (const word of String(note).split(/\s+/)) { if (line && (line + ' ' + word).length > limit) { out += `<text x="${o.x}" y="${y + 2}" font-size="${fs * 0.86}" font-style="italic" fill="${P.ink2}">${e(line)}</text>`; y += lh * 0.8; line = ''; } line += (line ? ' ' : '') + word; } if (line) { out += `<text x="${o.x}" y="${y + 2}" font-size="${fs * 0.86}" font-style="italic" fill="${P.ink2}">${e(line)}</text>`; y += lh * 0.8; } }
		return { svg: out, bottom: y };
	}
	// The text alternative of a chart: its title, then each slice ("1. stdlib (v1.21.6) : 2 — Critique 2"), or that it is empty.
	const description = (c, title, d) => d.colored.length ? `${title}. ${d.colored.map((s, n) => `${n + 1}. ${s.label}${s.name ? ' (' + s.name + ')' : ''}${c.colon}${c.n(s.value)}${s.sev ? ' — ' + s.sev.map((v, i) => v ? `${sevWord(c, i)} ${c.n(v)}` : null).filter(Boolean).join(', ') : ''}`).join(c.semi)}.` : `${title}. ${c.t('chart.empty')}`;

	/** One chart, in one of two layouts: `export` (920 px, brand, date, state: what is copied) or `card` (in the page). */
	function donut(c, p, title, sub, slices, extra = {}) {
		// What the drawing could not establish is said under it (c.chartNote: a family's chart drawn in the page).
		if (c.chartNote) extra = { ...extra, note: [extra.note, c.chartNote].filter(Boolean).join(' ') };
		const mode = c.chartMode === 'dark' && c.chartLayout !== 'export' ? 'dark' : 'light', P = PAL[mode], card = c.chartLayout === 'card';
		const data = { columns: [c.t('chart.col.category'), ...(slices.some(s => s.sev) ? [0, 1, 2, 3, 4].map(i => sevWord(c, i)) : []), c.t('chart.col.total')], rows: slices.filter(s => s.value > 0).map(s => [s.label + (s.name ? ' · ' + s.name : ''), ...(slices.some(x => x.sev) ? (s.sev || seg()) : []), s.value]) };
		if (c.chartLayout === 'mini') {
			// The home strip: a small donut, its legend beside, five lines at most.
			const P2 = PAL[c.chartMode === 'dark' ? 'dark' : 'light'], Wm = 400, R0 = 58, md = c.chartMode === 'dark' ? 'dark' : 'light';
			const d = donutParts(c, slices, { mode: md, R: R0, cx: 20 + R0, cy: 50 + R0, num: 9, center: 21, centerValue: extra.centerValue, plain: true });
			const lg = legendParts(c, d, { mode: md, x: 20 + 2 * R0 + 18, y: 62, w: Wm - (20 + 2 * R0 + 18) - 16, font: 10.5, plain: extra.plain, mini: true, max: 6 }, ''), H = Math.round(Math.max(50 + 2 * R0 + 14, lg.bottom + 4));
			return { width: Wm, height: H, data, svg: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${Wm} ${H}" font-family="${FONT}" role="img" aria-label="${e(description(c, title, d))}"><rect width="${Wm}" height="${H}" rx="10" fill="${P2.bg}"/>
<text x="20" y="24" font-size="13.5" font-weight="750" fill="${P2.ink}">${e(clip(title, 48))}</text><text x="20" y="40" font-size="10.5" fill="${P2.ink2}">${e(clip(sub || p.subtitle, 70))}</text>${d.svg}${lg.svg}</svg>` };
		}
		if (card) {
			const Wc = 460, R0 = 96, d = donutParts(c, slices, { mode, R: R0, cx: Wc / 2, cy: 62 + R0, num: 11, center: 30, centerValue: extra.centerValue, plain: extra.plain });
			const lg = legendParts(c, d, { mode, x: 18, y: 62 + 2 * R0 + 34, w: Wc - 36, font: 11.5, plain: extra.plain }, extra.note), H = Math.round(lg.bottom + 10);
			return { width: Wc, height: H, data, svg: `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${Wc} ${H}" font-family="${FONT}" role="img" aria-label="${e(description(c, title, d))}"><rect width="${Wc}" height="${H}" rx="10" fill="${P.bg}"/>
<text x="18" y="28" font-size="14.5" font-weight="750" fill="${P.ink}">${e(clip(title, 54))}</text><text x="18" y="46" font-size="11" fill="${P.ink2}">${e(clip(sub || p.subtitle, 78))}</text>${d.svg}${lg.svg}</svg>` };
		}
		const b = c.brand || {}, name = b.name || 'VigieVuln', accent = b.nameAccent && name.endsWith(b.nameAccent) ? b.nameAccent : '', nameX = b.logo ? PAD + 52 : PAD;
		const R0 = 132, d = donutParts(c, slices, { mode, R: R0, cx: PAD + R0 + 4, cy: 150 + R0, num: 14, center: 42, centerValue: extra.centerValue, plain: extra.plain });
		const lg = legendParts(c, d, { mode, x: PAD + 2 * R0 + 44, y: 174, w: W - PAD - (PAD + 2 * R0 + 44), font: 14, plain: extra.plain }, extra.note);
		const facts = extra.facts ? extra.facts(PAD + 2 * R0 + 44, Math.max(lg.bottom + 12, 300)) : { svg: '', bottom: 0 };
		const H = Math.round(Math.max(150 + 2 * R0 + 24, lg.bottom + 16, facts.bottom + 16) + 34);
		return { width: W, height: H, data, svg: `<svg xmlns="http://www.w3.org/2000/svg" width="${W}" height="${H}" viewBox="0 0 ${W} ${H}" font-family="${FONT}" role="img" aria-label="${e(description(c, title + ' — ' + p.subtitle, d))}">
<rect width="${W}" height="${H}" rx="14" fill="#ffffff"/><rect x=".5" y=".5" width="${W - 1}" height="${H - 1}" rx="14" fill="none" stroke="${LINE}"/>
${b.logo ? `<image href="${e(b.logo)}" x="${PAD}" y="20" width="44" height="39" preserveAspectRatio="xMidYMid meet"/>` : ''}
<text x="${nameX}" y="47" font-size="21" font-weight="800" fill="${INK}" letter-spacing="-.6">${e(accent ? name.slice(0, -accent.length) : name)}${accent ? `<tspan fill="${e(b.wordmark || INK)}">${e(accent)}</tspan>` : ''}</text>
${text(W - PAD, 45, c.date(c.m.generatedAt), { anchor: 'end', fill: INK2, size: 13 })}
<line x1="${PAD}" x2="${W - PAD}" y1="72" y2="72" stroke="${LINE}"/>
${text(PAD, 104, title, { size: 20, weight: 750 })}
${text(PAD, 126, clip(sub ? sub + ' · ' + p.subtitle : p.subtitle, 118), { size: 13, fill: INK2 })}
${d.svg}${lg.svg}${facts.svg}
${text(PAD, H - 16, `VigieVuln ${c.m.tool}${p.complete ? '' : ' · ' + c.t('chart.incomplete')}${b.footer ? ' · ' + b.footer : ''}`, { size: 11.5, fill: p.complete ? INK2 : '#b42318' })}
</svg>` };
	}
	const fromRows = (rows, palette) => colorize(rows.map((r, i) => ({ ...(r.sev ? { label: r.label, name: r.sub, value: sum(r.sev), sev: r.sev, muted: r.muted } : { label: r.label, value: r.value, ink: r.ink, glyph: r.glyph }), color: r.color || (palette ? palette[r.k ?? i] : undefined) })));
	const mode = c => c.chartMode === 'dark' && c.chartLayout !== 'export' ? 'dark' : 'light';
	// Fix priority and findings by severity are single rings: the slice is the severity itself.
	function prioritySlices(c, targets) { const m = mode(c), n = [0, 0, 0, 0, 0, 0]; each(c, targets, (i, F) => { n[F.b[i]]++; }); const k = SET.kevColors[m];
		return n.map((v, b) => b === 0 ? { label: c.t('chart.band.0'), value: v, color: '#7c0008', ink: '#ffb52e', stroke: '#ffb52e', glyph: SET.kev.char } : { label: b < 5 ? c.t('chart.band.' + b) : sevWord(c, b - 1), value: v, color: sevColor(m, b - 1), ink: inkFor(sevColor(m, b - 1)), glyph: SET.levels[b - 1].char }); }
	const severitySlices = (c, sev) => { const m = mode(c); return sev.map((v, i) => ({ label: sevWord(c, i), value: v, color: sevColor(m, i), ink: inkFor(sevColor(m, i)), glyph: SET.levels[i].char })); };
	function severity(c, p) {
		const pct = p.findings ? Math.round(p.fix / p.findings * 100) : 0;
		const facts = (x, y) => ({ bottom: y + 34 + (p.eol ? 42 : 0), svg: (p.xp ? `<rect x="${x}" y="${y}" width="260" height="34" rx="17" fill="${KEV.bg}"/>` + sign(SET.kev.char, x + 12, y + 23, 15, KEV.mark) + text(x + 38, y + 22, `${c.n(p.xp)} ${c.plural(c.t('home.exploited', { n: p.xp }), p.xp)}`, { size: 13.5, weight: 750, fill: KEV.ink }) : '')
			+ text(x + (p.xp ? 276 : 0), y + 22, `${c.n(p.fix)} ${c.t('home.withfix')} (${c.pct(pct)})`, { size: 13, fill: INK2 })
			+ (p.eol ? `<rect x="${x}" y="${y + 42}" width="190" height="34" rx="17" fill="${EOL}"/>` + sign(SET.eol.char, x + 12, y + 65, 15, '#ffffff') + text(x + 38, y + 64, `${c.n(p.eol)} ${c.t('eol.chart')}`, { size: 13.5, weight: 750, fill: '#ffffff' }) : '') });
		return donut(c, p, c.t('chart.t.severity'), '', severitySlices(c, p.sev), { plain: true, facts });
	}
	const fixes = (c, p) => donut(c, p, c.t('chart.t.fixes'), '', [{ label: c.t('home.withfix'), value: p.fix, color: '#16764b', ink: '#fff' }, { label: c.t('home.nofix'), value: p.nofix, color: mode(c) === 'dark' ? '#3d6485' : '#a9c0d3', ink: '#152d41' }], { plain: true });
	function uniqueMajor(c, targets) { const set = new Set(); each(c, targets, (i, F) => { if (F.rel[i] === (c.m.targets[F.t[i]].application ? 'self' : 'direct') && F.sev[i] < 2) set.add(F.a[i] + ':' + F.c[i] + ':' + F.v[i]); }); return set.size; }

	// ---------- the registry: which charts a scope has, in the order of the current report
	const DRAW = {
		severity, fixes,
		targets: (c, p) => donut(c, p, c.t(p.lane === 'system' ? 'chart.t.targets.system' : 'chart.t.targets'), '', fromRows(cap(targetRows(c, p).filter(r => sum(r.sev)), c))),
		components: (c, p) => donut(c, p, c.t('chart.t.components'), '', fromRows(p.t.top.map(x => ({ label: x.c, sub: x.v || '', sev: x.sev })))),
		cwe: (c, p) => donut(c, p, c.t('chart.t.cwe'), c.t('chart.s.direct'), fromRows(cweRows(c, p.projects))),
		indirect: (c, p) => { const r = indirectRows(c, p.projects); return donut(c, p, c.t('chart.t.indirect'), c.t('chart.s.prod'), fromRows(r.rows), { note: r.unattributed ? c.t('chart.n.unattributed', { n: r.unattributed }) : '' }); },
		modules: (c, p) => donut(c, p, c.t('chart.t.modules'), c.t('chart.s.modules'), fromRows(moduleRows(c, p.projects)), { note: c.t('chart.n.modules'), centerValue: uniqueMajor(c, p.projects) }),
		scope: (c, p) => donut(c, p, c.t('chart.t.scope'), c.t('chart.s.prod'), fromRows(scopeRows(c, p.targets))),
		priority: (c, p) => donut(c, p, c.t('chart.t.priority'), c.t(p.lane === 'system' ? 'chart.s.system' : 'chart.s.prodall'), prioritySlices(c, p.kind === 'lane' && p.lane === 'source' ? p.projects : p.targets), { plain: true }),
		'site-direct': (c, p) => donut(c, p, c.t('chart.t.sitedirect'), c.t('chart.s.sitedirect'), fromRows(siteDirectRows(c, p.sites))),
		'site-indirect': (c, p) => { return donut(c, p, c.t('chart.t.siteindirect'), c.t('chart.s.prod'), fromRows(siteDirectRows(c, p.sites, false))); },
		'site-instances': (c, p) => donut(c, p, c.t('chart.t.instances'), c.t('chart.s.prodall'), fromRows(moduleRows(c, p.sites)), { note: c.t('chart.n.instances'), centerValue: uniqueMajor(c, p.sites) }),
		'site-priority': (c, p) => donut(c, p, c.t('chart.t.priority'), c.t('chart.s.sites'), prioritySlices(c, p.sites), { plain: true }),
		fixstate: (c, p) => donut(c, p, c.t('chart.t.fixstate'), c.t('chart.s.system'), fromRows(fixStateRows(c, p.targets), FIX_STATE_COLORS), { note: c.t('chart.n.fixstate') }),
		origin: (c, p) => donut(c, p, c.t('chart.t.origin'), c.t('chart.s.system'), fromRows(originRows(c, p.targets), ORIGIN_COLORS)),
	};
	// ---------- the rows of the previous report, computed in Node by lib/reports/charts.js (model/charts-data.js)
	// Family of each row: projects and sites are source code; images, hosts, Windows and Android are systems.
	const ROW_LANE = { '': 'source', 'site-': 'source', 'image-': 'system', 'host-': 'system', 'windows-': 'system', 'android-': 'system' };
	const SEV_KEYS = { critical: 0, high: 1, medium: 2, low: 3, unknown: 4 };
	function embeddedRows(c, lane) {
		const all = c.m.charts && (c.m.charts[c.lang] || c.m.charts.en);
		if (!all || !Array.isArray(all)) return null;
		return all.filter(r => ROW_LANE[r.prefix] === lane);
	}
	// The relationships are drawn from the model: the original chart showed one that is not established as direct.
	function embeddedChart(c, lane, type) {
		if (type === 'scope') return null;
		for (const r of embeddedRows(c, lane) || []) for (const ch of r.charts) if (r.prefix + ch.id === type) return { row: r, chart: ch };
		return null;
	}
	// A slice of the previous report: categories keep its colours (assigned by key order); a slice that is a
	// severity or a priority band takes the colour and mark of the severity scale.
	function embeddedSlices(c, ch) {
		const m = mode(c), k = SET.kevColors[m];
		return ch.slices.map(s => {
			const band = s.key === 'exploited' ? 'kev' : Object.hasOwn(SEV_KEYS, s.key) && !s.sev ? SEV_KEYS[s.key] : null;
			if (band === 'kev') return { label: s.label, value: s.value, color: '#7c0008', ink: '#ffb52e', stroke: '#ffb52e', glyph: SET.kev.char };
			if (band != null) return { label: s.label, value: s.value, color: sevColor(m, band), ink: inkFor(sevColor(m, band)), glyph: SET.levels[band].char };
			return { label: s.label, name: s.name || '', value: s.value, sev: s.sev || undefined, color: s.more ? MORE_COLOR : s.color || undefined, muted: s.more };
		});
	}
	const plainChart = ch => ch.slices.every(s => !s.sev);

	/** The charts of a scope that have data, in the order of the current report's rows. */
	function typesFor(c, scope) {
		const p = parts(c, scope), has = list => list.some(t => t.findings > 0);
		if (p.kind === 'lane') {
			const rows = embeddedRows(c, p.lane);
			if (rows) {
				// The original charts in their order, then what the page adds.
				const own = rows.flatMap(r => r.charts.map(ch => r.prefix + ch.id));
				return [...new Set([...own, ...(p.lane === 'source' && has(p.targets) ? ['scope'] : []), 'severity', ...(p.lane === 'source' || p.targets.length > 1 ? ['targets'] : [])])];
			}
		}
		if (p.kind === 'lane' && p.lane === 'source') return [...(has(p.projects) ? ['cwe', 'indirect', p.projects.length > 1 ? 'modules' : 'scope', 'priority'] : []), ...(has(p.sites) ? ['site-direct', 'site-indirect', ...(p.sites.length > 1 ? ['site-instances'] : []), 'site-priority'] : []), 'severity', 'targets'];
		if (p.kind === 'lane') return ['fixstate', 'origin', p.targets.length > 1 ? 'targets' : 'severity', 'priority', ...(p.targets.length > 1 ? ['severity'] : [])];
		if (p.t.kind === 'application') return ['site-direct', 'site-indirect', 'scope', 'priority', 'severity', 'fixes'];
		if (p.lane === 'system') return ['fixstate', 'origin', 'severity', 'priority', 'components'];
		return ['cwe', 'indirect', 'scope', 'priority', 'severity', 'components', 'fixes'];
	}
	function chart(c, scope, type, layout) {
		const p = parts(c, scope), types = typesFor(c, scope);
		if (!types.includes(type)) type = types[0];
		const hit = p.kind === 'lane' ? embeddedChart(c, p.lane, type) : null;
		if (hit) {
			const cc = { ...c, chartLayout: layout || 'export' };
			const out = donut(cc, p, hit.chart.title, hit.chart.subtitle, embeddedSlices(cc, hit.chart), { plain: plainChart(hit.chart), note: hit.chart.note, centerValue: hit.chart.centerValue ?? undefined });
			return { ...out, type, types, title: hit.chart.title, row: hit.row.heading, file: `vigievuln-${type}-${p.slug}` };
		}
		// A family's chart without the rows the model computed by the scan's rules (charts-data.js) is the page's
		// own approximation: its caption says so.
		const approx = p.kind === 'lane' && !embeddedRows(c, p.lane) && !['severity', 'targets'].includes(type);
		const out = DRAW[type]({ ...c, chartLayout: layout || 'export', chartNote: approx ? c.t('chart.n.approx') : '' }, p);
		const title = { severity: 'chart.t.severity', fixes: 'chart.t.fixes', targets: p.lane === 'system' ? 'chart.t.targets.system' : 'chart.t.targets', components: 'chart.t.components', cwe: 'chart.t.cwe', indirect: 'chart.t.indirect', modules: 'chart.t.modules', scope: 'chart.t.scope', priority: 'chart.t.priority',
			'site-direct': 'chart.t.sitedirect', 'site-indirect': 'chart.t.siteindirect', 'site-instances': 'chart.t.instances', 'site-priority': 'chart.t.priority', fixstate: 'chart.t.fixstate', origin: 'chart.t.origin' }[type];
		return { ...out, type, types, title: c.t(title), file: `vigievuln-${type}-${p.slug}` };
	}
	/** The charts of a scope, as cards in the page: the drawing, its copy and download actions, its data as a table. */
	/** The two or three charts that give the big picture of a family, for the home strip. */
	function keyTypes(c, scope) { const all = typesFor(c, scope); return (scope === 'lane:source' ? ['cwe', 'components', 'modules', 'scope', 'site-direct', 'priority', 'site-priority'] : ['image-fix', 'host-fix', 'fixstate', 'image-origin', 'host-origin', 'origin', 'windows-updates', 'android-bulletins', 'image-priority', 'host-priority', 'priority']).filter(t => all.includes(t)).slice(0, 3); }
	function section(c, scope, opts = {}) {
		const { html, icon, Raw } = R, layout = opts.layout || 'card';
		if (layout === 'mini') return html`${(opts.types || keyTypes(c, scope)).map(type => { const x = chart(c, scope, type, 'mini'); return html`<figure class="card minichart"><div class="chartsvg">${new Raw(x.svg)}</div><button type="button" class="btn small ghost minicopy" data-act="chart-copy" data-scope="${scope}" data-type="${type}" title="${c.t('chart.copy.long')}" aria-label="${c.t('chart.copy.long')}${c.colon}${x.title}">${icon('copy', 14)}</button></figure>`; })}`;
		let lastRow = null;
		// Rows of the previous report without a chart keep their sentence ("No production finding for the sites.").
		const empty = scope.startsWith('lane:') ? (embeddedRows(c, scope.slice(5)) || []).filter(r => !r.charts.length && !c.m.lanes[scope.slice(5)].findings) : [];
		return html`${empty.map(r => html`<h3 class="chartrow">${r.heading}</h3><p class="muted">${r.none}</p>`)}<div class="chartgrid">${typesFor(c, scope).map(type => { const x = chart(c, scope, type, 'card');
			const head = x.row && x.row !== lastRow ? html`<h3 class="chartrow">${x.row}</h3>` : ''; lastRow = x.row || lastRow;
			return html`${head}<figure class="card chartcard"><div class="chartsvg">${new Raw(x.svg)}</div>
				<figcaption class="chartacts"><button type="button" class="btn small" data-act="chart-copy" data-scope="${scope}" data-type="${type}" title="${c.t('chart.copy.long')}">${icon('copy', 14)}${c.t('chart.copy')}</button><button type="button" class="btn small ghost" data-act="chart-dl" data-kind="svg" data-scope="${scope}" data-type="${type}">${c.t('chart.svg')}</button><button type="button" class="btn small ghost" data-act="chart-dl" data-kind="png" data-scope="${scope}" data-type="${type}">${c.t('chart.pngdl')}</button>
				<details class="chartdata"><summary>${c.t('chart.data')}</summary><table class="t"><thead><tr>${x.data.columns.map((h, i) => html`<th class="${i ? 'r' : ''}">${h}</th>`)}</tr></thead><tbody>${x.data.rows.map(r => html`<tr>${r.map((v, i) => html`<td class="${i ? 'r' : ''}">${typeof v === 'number' ? c.n(v) : v}</td>`)}</tr>`)}</tbody></table></details></figcaption></figure>`; })}</div>`;
	}
	// Charts of the current report that need data this model does not carry yet.
	const PLANNED = [['updates', 'CVEs per missing cumulative update', 'Windows'], ['programs', 'Installed programs with findings', 'Windows'], ['bulletins', 'CVEs per missing security bulletin', 'Android']];
	/** The title of a chart type of a scope, without drawing it (the tabs of the chart dialog). */
	function titleOf(c, scope, type) {
		const p = parts(c, scope);
		const hit = p.kind === 'lane' ? embeddedChart(c, p.lane, type) : null;
		if (hit) return hit.chart.title;
		const key = { severity: 'chart.t.severity', fixes: 'chart.t.fixes', targets: p.lane === 'system' ? 'chart.t.targets.system' : 'chart.t.targets', components: 'chart.t.components', cwe: 'chart.t.cwe', indirect: 'chart.t.indirect', modules: 'chart.t.modules', scope: 'chart.t.scope', priority: 'chart.t.priority',
			'site-direct': 'chart.t.sitedirect', 'site-indirect': 'chart.t.siteindirect', 'site-instances': 'chart.t.instances', 'site-priority': 'chart.t.priority', fixstate: 'chart.t.fixstate', origin: 'chart.t.origin' }[type];
		return key ? c.t(key) : type;
	}
	return { chart, typesFor, keyTypes, section, embeddedRows, titleOf, PLANNED };
});
