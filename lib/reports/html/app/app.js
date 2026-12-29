/* lib/reports/html/app/app.js — browser runtime of the report: hash router, event delegation,
   virtual list, hand-over dialog, local assignments. No framework, no network, no eval. */
(function () {
	'use strict';
	const R = window.VVRender, X = window.VVDispatch, DICT = window.VVI18n, CH = window.VVCharts, EV = window.VVEvidence, AX = window.VVAnnex;
	const $ = (sel, root = document) => root.querySelector(sel);
	const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];
	const t0 = performance.now();

	const model = JSON.parse($('#vv-model').textContent);
	const config = JSON.parse($('#vv-config').textContent);
	const storeKey = 'vv-report:' + model.id;
	const store = (() => { try { return JSON.parse(localStorage.getItem(storeKey) || '{}'); } catch { return {}; } })();
	const state = { assign: store.assign || {}, status: store.status || {} };
	const prefs = (() => { try { return JSON.parse(localStorage.getItem('vv-report:prefs') || '{}'); } catch { return {}; } })();
	const save = () => { try { localStorage.setItem(storeKey, JSON.stringify(state)); localStorage.setItem('vv-report:prefs', JSON.stringify(prefs)); } catch { /* private mode: keep in memory */ } };
	const selected = new Set();
	let details = null, detailsPromise = null, ctx = null, route = null, vt = null;

	function context() {
		const lang = prefs.lang || config.lang || 'fr';
		const brand = config.brand || {};
		const texts = brand.texts?.[lang] || {};
		ctx = R.makeContext(model, lang, DICT, { state, brand: { ...brand, ...(brand.byLang?.[lang] || {}) }, texts, details, selected, theme: prefs.theme || 'auto', reportFile: config.reportFile, reportUrl: config.reportUrl || null,
			charts: CH, evidence: EV, annex: AX, chartMode: (prefs.theme || 'auto') === 'dark' || ((prefs.theme || 'auto') === 'auto' && matchMedia('(prefers-color-scheme: dark)').matches) ? 'dark' : 'light' });
		ctx.reportTitle = R.reportTitle(ctx);
		document.documentElement.lang = lang;
		return ctx;
	}
	function applyTheme() {
		const theme = prefs.theme || 'auto';
		if (theme === 'auto') document.documentElement.removeAttribute('data-theme'); else document.documentElement.setAttribute('data-theme', theme);
	}

	// ---------- details: compressed block, read when first needed
	function loadDetails() {
		if (details) return Promise.resolve(details);
		if (detailsPromise) return detailsPromise;
		const node = $('#vv-details');
		const text = node ? node.textContent.trim() : '';
		const none = { adv: [], occ: [], scans: [], unavailable: true };
		if (!text) { details = none; return Promise.resolve(details); }
		if (node.dataset.encoding !== 'gzip-base64') { details = JSON.parse(text); if (ctx) ctx.details = details; return Promise.resolve(details); }
		// A browser without DecompressionStream reads the report without the details; the exports carry them.
		if (typeof DecompressionStream !== 'function') { details = none; if (ctx) ctx.details = details; return Promise.resolve(details); }
		const started = performance.now();
		const bin = atob(text), bytes = new Uint8Array(bin.length);
		for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
		detailsPromise = new Response(new Blob([bytes]).stream().pipeThrough(new DecompressionStream('gzip'))).text().then(json => {
			details = JSON.parse(json); ctx.details = details;
			window.__vvPerf.details = Math.round(performance.now() - started);
			return details;
		});
		return detailsPromise;
	}

	// ---------- rendering
	function render(focus) {
		const started = performance.now();
		route = R.parseRoute(location.hash);
		context();
		$('#vv-side').innerHTML = R.sidebar(ctx, route);
		$('#vv-crumbs').innerHTML = R.crumbs(ctx, route);
		$('#vv-search').placeholder = ctx.t('app.search');
		const page = $('#vv-page');
		page.innerHTML = R.page(ctx, route);
		document.title = (route.name === 'home' ? '' : $('h1', page)?.textContent + ' — ') + ctx.reportTitle;
		closeDrawer(true);
		if ($('#vv-dialog').open) $('#vv-dialog').close();
		vt = null;
		if ($('#vv-vt')) initFindings();
		if (route.name === 'finding') openFindingByKey(route.key);
		// Annex pages read the details block: draw again once it is decoded.
		if (!details && $('[data-wait="details"]', page)) { const at = location.hash; loadDetails().then(() => { if (location.hash === at) render(false); }); }
		if (route.name === 'plan' && route.id) { const el = document.getElementById('a-' + route.id); if (el) { el.scrollIntoView({ block: 'center' }); } }
		else if (focus) { window.scrollTo(0, 0); page.focus({ preventScroll: true }); }
		updateSelection();
		$('.shell').classList.remove('nav-open');
		window.__vvPerf.lastRender = Math.round((performance.now() - started) * 10) / 10;
		window.__vvPerf.route = route.name;
	}

	// ---------- findings: filter, sort, group, draw the visible window only
	const ROW = 38;
	function initFindings() {
		const F = model.F, box = $('#vv-vt'), filters = $('#vv-filters');
		const baseTarget = filters.dataset.baseTarget === '' ? null : Number(filters.dataset.baseTarget);
		const q = route.query, baseKind = filters.dataset.kind, defaultScope = baseKind ? 'all' : '0';
		vt = { box, body: $('#vv-rows'), baseTarget, rows: [], active: -1, open: new Set(), defaultGroup: filters.dataset.group, baseKind, defaultScope,
			f: { q: q.q || '', sev: new Set((q.sev || '').split(',').filter(Boolean).map(Number)), xp: q.xp === '1', fix: q.fix ?? '', scope: q.scope || defaultScope, t: q.t || '', eco: q.eco || '',
				rel: q.rel || '', kind: baseKind || q.kind || '', group: q.group === 'none' ? '' : q.group ?? filters.dataset.group, sort: q.sort || 'prio', dir: q.dir === 'asc' ? 1 : -1 } };
		// reflect the state in the controls
		$('[data-f="q"]', filters).value = vt.f.q;
		for (const el of $$('select[data-f]')) el.value = vt.f[el.dataset.f] ?? '';
		const self = vt;
		box.addEventListener('scroll', () => { if (vt === self && !self.raf) self.raf = requestAnimationFrame(() => { self.raf = 0; if (vt === self) draw(); }); }, { passive: true });
		applyFilters();
	}
	function applyFilters(keepScroll) {
		const started = performance.now();
		const F = model.F, D = model.dict, f = vt.f;
		const needle = f.q.trim().toLowerCase();
		const tIndex = vt.baseTarget ?? (f.t ? model.targets.findIndex(t => t.id === f.t) : -1);
		const eco = f.eco ? D.eco.indexOf(f.eco) : -1;
		const advHit = needle ? D.adv.map(a => a.toLowerCase().includes(needle)) : null;
		const compHit = needle ? D.comp.map(a => a.toLowerCase().includes(needle)) : null;
		const locHit = needle ? D.loc.map(a => a.toLowerCase().includes(needle)) : null;
		const base = [], counts = { sev: [0, 0, 0, 0, 0], xp: 0 }, aside = {};
		let inScope = 0;
		for (let i = 0; i < F.n; i++) {
			if (tIndex >= 0 && F.t[i] !== tIndex) continue;
			const kind = F.kind[i], state = F.st[i], target = model.targets[F.t[i]];
			if (f.kind !== 'all' && (f.kind ? kind !== f.kind : state === 4)) continue;
			// Why the rows of the target(s) not counted are set aside (exposure rules, the user's rules), for the count line.
			if (F.st[i] === 2 && F.ss) { const k = String(D.ss[F.ss[i]] || 'rule').replace(/^(other-origin).*/, '$1'); aside[k] = (aside[k] || 0) + 1; }
			if (f.scope !== 'all' && (f.scope === '2' ? state !== 2 && state !== 3 : state !== Number(f.scope))) continue;
			inScope++;
			if (eco >= 0 && F.e[i] !== eco) continue;
			if (f.rel && F.rel[i] !== f.rel) continue;
			if (needle && !(advHit[F.a[i]] || compHit[F.c[i]] || locHit[F.loc[i]] || target.name.toLowerCase().includes(needle) || target.location?.toLowerCase().includes(needle))) continue;
			base.push(i); counts.sev[F.sev[i]]++; if (F.xp[i] & 3) counts.xp++;
		}
		let list = base.filter(i => (!f.sev.size || f.sev.has(F.sev[i])) && (!f.xp || (F.xp[i] & 3)) && (f.fix === '' || (f.fix === '1') === (F.fx[i] >= 0)));
		const dir = f.dir, cmpNum = (a, b) => (a ?? -1) - (b ?? -1), S = (arr, dict) => (a, b) => String(dict[arr[a]] ?? '').localeCompare(String(dict[arr[b]] ?? ''));
		const sorters = {
			prio: (a, b) => cmpNum(F.p[a], F.p[b]) || F.sev[b] - F.sev[a] || cmpNum(F.cvss[a], F.cvss[b]),
			sev: (a, b) => F.sev[b] - F.sev[a] || cmpNum(F.cvss[a], F.cvss[b]),
			id: S(F.a, D.adv), comp: S(F.c, D.comp), target: (a, b) => model.targets[F.t[a]].name.localeCompare(model.targets[F.t[b]].name),
			fix: (a, b) => (F.fx[a] >= 0) - (F.fx[b] >= 0), epss: (a, b) => cmpNum(F.epss[a], F.epss[b]), xp: (a, b) => (F.xp[a] & 3 ? 1 : 0) - (F.xp[b] & 3 ? 1 : 0),
			pub: (a, b) => String(F.pub[a] || '').localeCompare(String(F.pub[b] || '')),
		};
		const sorter = sorters[f.sort] || sorters.prio;
		list.sort((a, b) => dir * sorter(a, b) || a - b);
		vt.list = list;
		// grouping
		const groupKeys = { relation: i => F.rel[i], component: i => F.c[i] + '@' + F.v[i] + ':' + F.rel[i], target: i => 't' + F.t[i],
			advisory: i => 'a' + F.a[i], source: i => F.sp[i] >= 0 ? 's' + F.sp[i] : 'c' + F.c[i] };
		if (Object.hasOwn(groupKeys, f.group)) {
			const groups = new Map();
			const keyOf = groupKeys[f.group];
			const labelOf = { relation: i => R.relationLabel(ctx, F.rel[i]), component: i => D.comp[F.c[i]] + (F.v[i] >= 0 ? ' ' + D.ver[F.v[i]] : '') + ' · ' + R.relationLabel(ctx, F.rel[i]),
				target: i => R.targetName(ctx, model.targets[F.t[i]]), advisory: i => D.adv[F.a[i]], source: i => F.sp[i] >= 0 ? D.sp[F.sp[i]] + ' (' + ctx.t('f.group.source.short') + ')' : D.comp[F.c[i]] }[f.group];
			for (const i of list) {
				const key = keyOf(i);
				let g = groups.get(key);
				if (!g) { g = { key, label: labelOf(i), n: 0, sev: [0, 0, 0, 0, 0], xp: 0, items: [] }; groups.set(key, g); }
				g.n++; g.sev[F.sev[i]]++; if (F.xp[i] & 3) g.xp++; g.items.push(i);
			}
			const ordered = [...groups.values()].sort((a, b) => (b.xp > 0) - (a.xp > 0) || (R.worst(a.sev) ?? 9) - (R.worst(b.sev) ?? 9) || b.n - a.n);
			vt.groups = new Map(ordered.map(g => [g.key, g]));
			vt.rows = [];
			for (const g of ordered) { g.open = vt.open.has(g.key); vt.rows.push({ g }); if (g.open) for (const i of g.items) vt.rows.push({ i }); }
		} else vt.rows = list.map(i => ({ i }));
		// controls state
		for (const el of $$('[data-f="sev"]')) el.setAttribute('aria-pressed', String(f.sev.has(Number(el.dataset.v))));
		$('[data-f="xp"]').setAttribute('aria-pressed', String(f.xp));
		for (const el of $$('[data-f="fix"]')) el.setAttribute('aria-pressed', String(f.fix === el.dataset.v));
		for (let s = 0; s < 5; s++) $(`[data-count="sev${s}"]`).textContent = ctx.n(counts.sev[s]);
		$('[data-count="xp"]').textContent = ctx.n(counts.xp);
		// The rows shown, of the rows of the scope; on the production rows unfiltered, what they count (one vulnerability
		// per CVE and source package, as the synthesis) and the rows not counted, by reason, instead of a bare total.
		let countText = ctx.t('f.count', { n: list.length }) + (list.length !== inScope ? ' ' + ctx.t('f.of', { n: inScope }) : '');
		if (f.scope === '0' && list.length === inScope && !needle && eco < 0 && !f.kind && !f.rel) {
			const counted = tIndex >= 0 ? model.targets[tIndex].findings : model.lanes.source.findings + model.lanes.system.findings;
			if (counted !== list.length) countText += ' · ' + ctx.t('f.counted', { n: counted }) + (tIndex < 0 && R.laneScope(ctx, model.lanes.system) ? ` (${R.laneScope(ctx, model.lanes.system)})` : '');
			const parts = ['kernel-not-running', 'other-origin', 'distribution-dismissed', 'rule'].filter(k => aside[k]).map(k => ctx.t('f.aside.' + k, { n: aside[k] }));
			if (parts.length) countText += ' · ' + ctx.t('f.aside') + ctx.colon + parts.join(', ');
		}
		$('#vv-fcount').textContent = countText;
		for (const th of $$('th[data-sort]')) { if (th.dataset.sort === f.sort) th.setAttribute('aria-sort', dir > 0 ? 'ascending' : 'descending'); else th.removeAttribute('aria-sort'); }
		$('table', vt.box).setAttribute('aria-rowcount', String(vt.rows.length + 1));
		if (!keepScroll) vt.box.scrollTop = 0;
		writeFilterUrl();
		draw(true);
		window.__vvPerf.filter = Math.round((performance.now() - started) * 10) / 10;
	}
	function writeFilterUrl() {
		const f = vt.f, q = {};
		if (f.q) q.q = f.q; if (f.sev.size) q.sev = [...f.sev].join(','); if (f.xp) q.xp = '1'; if (f.fix !== '') q.fix = f.fix;
		if (f.scope !== vt.defaultScope) q.scope = f.scope; if (f.t) q.t = f.t; if (f.eco) q.eco = f.eco;
		if (f.group !== vt.defaultGroup) q.group = f.group || 'none';
		if (f.rel) q.rel = f.rel; if (f.kind && !vt.baseKind) q.kind = f.kind;
		if (f.sort !== 'prio') q.sort = f.sort; if (f.dir === 1) q.dir = 'asc';
		const basePath = route.name === 'target' ? '#/t/' + route.id + '/' + route.tab : '#/findings';
		const url = basePath + R.qs(q);
		if (route.name !== 'finding') history.replaceState(null, '', url);
		vt.url = url;
	}
	function draw(force) {
		const n = vt.rows.length, box = vt.box;
		const first = Math.max(0, Math.floor(box.scrollTop / ROW) - 10), last = Math.min(n, first + Math.ceil(box.clientHeight / ROW) + 24);
		if (!force && vt.first === first && vt.last === last) return;
		vt.first = first; vt.last = last;
		if (!n) { vt.body.innerHTML = `<tr><td colspan="8" class="muted">${R.esc(ctx.t('f.none'))}</td></tr>`; return; }
		const showTarget = vt.baseTarget == null;
		let s = '<tr class="pad" aria-hidden="true"><td colspan="8"></td></tr>';
		for (let r = first; r < last; r++) s += vt.rows[r].g ? R.groupRow(ctx, vt.rows[r].g, r) : R.findingRow(ctx, vt.rows[r].i, r, showTarget);
		s += '<tr class="pad" aria-hidden="true"><td colspan="8"></td></tr>';
		vt.body.innerHTML = s;
		vt.body.firstElementChild.style.height = first * ROW + 'px';
		vt.body.lastElementChild.style.height = (n - last) * ROW + 'px';
		if (vt.active >= first && vt.active < last) {
			const el = vt.body.children[vt.active - first + 1];
			el.setAttribute('aria-selected', 'true'); el.tabIndex = 0;
			if (vt.focusActive) { el.focus({ preventScroll: true }); vt.focusActive = false; }
		} else if (vt.body.children[1]) vt.body.children[1].tabIndex = 0;
	}
	function moveActive(delta) {
		if (!vt || !vt.rows.length) return;
		vt.active = Math.max(0, Math.min(vt.rows.length - 1, (vt.active < 0 ? -1 : vt.active) + delta));
		const top = vt.active * ROW, box = vt.box, head = 34;
		if (top < box.scrollTop) box.scrollTop = top; else if (top + ROW > box.scrollTop + box.clientHeight - head) box.scrollTop = top + ROW - box.clientHeight + head;
		vt.focusActive = true; draw(true);
	}
	function activateRow(index) {
		const row = vt.rows[index];
		if (!row) return;
		vt.active = index;
		if (row.g) { if (vt.open.has(row.g.key)) vt.open.delete(row.g.key); else vt.open.add(row.g.key); vt.focusActive = true; applyFilters(true); }
		else openDrawer(row.i);
	}

	// ---------- drawer
	let drawerReturn = null;
	function openDrawer(i) {
		const el = $('#vv-drawer');
		drawerReturn = document.activeElement;
		el.innerHTML = R.drawer(ctx, i); el.hidden = false; el.dataset.i = i;
		$('[data-act="drawer-close"]', el).focus();
		if (!details) loadDetails().then(() => { if (!el.hidden && Number(el.dataset.i) === i) { el.innerHTML = R.drawer(ctx, i); } });
		draw(true);
	}
	function closeDrawer(silent) {
		const el = $('#vv-drawer');
		if (el.hidden) return;
		el.hidden = true; el.innerHTML = '';
		if (!silent && drawerReturn && document.contains(drawerReturn)) drawerReturn.focus();
		else if (!silent && vt && vt.active >= 0) { vt.focusActive = true; draw(true); }
		if (!silent && route.name === 'finding') history.replaceState(null, '', vt?.url || '#/findings');
	}
	function openFindingByKey(key) {
		const i = model.F.k.indexOf(key);
		if (i < 0) return;
		if (model.F.st[i] !== 0) {
			vt.f.scope = 'all';
			if (model.F.st[i] === 4) vt.f.kind = 'javascript';
			for (const name of ['scope', 'kind']) $(`[data-f="${name}"]`).value = vt.f[name];
			applyFilters();
		}
		const index = vt.rows.findIndex(r => r.i === i);
		if (index >= 0) { vt.active = index; vt.box.scrollTop = Math.max(0, index * ROW - 120); }
		openDrawer(i);
	}

	// ---------- hand-over dialog
	function handover(actions, format, scope) {
		if (!actions.length) return;
		const dialog = $('#vv-dialog');
		const show = fmt => {
			const text = X.render(ctx, actions, fmt);
			dialog.dataset.fmt = fmt; dialog.dataset.count = actions.length;
			$('pre', dialog).textContent = text;
			for (const b of $$('[data-fmt-tab]', dialog)) b.setAttribute('aria-pressed', String(b.dataset.fmtTab === fmt));
		};
		dialog.innerHTML = R.html`<div class="modal-head"><h2>${ctx.t('copy.title')} · ${scope ? ctx.t('plan.whole.source') + ctx.colon + scope : actions.length === 1 ? R.actionTitle(ctx, actions[0]) : ctx.t('plan.selected', { n: actions.length })}</h2><button type="button" class="btn small ghost" data-act="dialog-close" aria-label="${ctx.t('d.close')}">${R.icon('x', 14)}</button></div>
			<div class="modal-tabs">${['prompt', 'ticket', 'json', 'csv'].map(f => R.html`<button type="button" class="toggle" data-fmt-tab="${f}" aria-pressed="false">${ctx.t('fmt.' + f)}</button>`)}</div>
			<pre tabindex="0"></pre>
			<div class="modal-foot"><span class="note">${ctx.t('copy.note')}</span><button type="button" class="btn" data-act="dialog-download">${ctx.t('copy.download')}</button><button type="button" class="btn primary" data-act="dialog-copy">${R.icon('copy', 14)}${ctx.t('copy.copy')}</button></div>`.toString();
		dialog._actions = actions; dialog._show = show;
		show(format);
		if (!dialog.open) dialog.showModal();
		$('[data-act="dialog-copy"]', dialog).focus();
	}
	async function copyText(text, done) {
		try { await navigator.clipboard.writeText(text); toast(done || ctx.t('copy.done')); }
		catch {
			const area = document.createElement('textarea'); area.value = text; area.className = 'sr'; document.body.appendChild(area); area.select();
			let ok = false; try { ok = document.execCommand('copy'); } catch { /* no clipboard */ }
			area.remove(); toast(ok ? done || ctx.t('copy.done') : ctx.t('copy.fail'));
		}
	}
	function download(name, text, type) {
		const a = document.createElement('a');
		a.href = URL.createObjectURL(new Blob([text], { type })); a.download = name;
		document.body.appendChild(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 2000);
	}
	function downloadBlob(name, blob) { const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = name; document.body.appendChild(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 2000); }

	// ---------- charts to copy: the standalone SVG, drawn on a canvas for the PNG
	let dialogChart = null;
	// A chart leaves the page with the sign font's rule (the @font-face of the page, data URL included), so that a
	// copied or downloaded chart draws the signs of the scale as the page does, offline.
	let signFace = null;
	function standaloneSvg(svg) {
		if (signFace == null) {
			signFace = '';
			for (const sheet of document.styleSheets) { try { for (const rule of sheet.cssRules) if (rule.type === 5 && /VigieVuln Signs/.test(rule.style.getPropertyValue('font-family'))) signFace = rule.cssText; } catch { /* a sheet that cannot be read */ } }
		}
		// The element is spelled in parts: no style tag appears in the page's script text.
		const tag = 'style';
		return signFace ? svg.replace(/^(<svg[^>]*>)/, (m) => `${m}<${tag}>${signFace}</${tag}>`) : svg;
	}
	function chartPng(chart, scale = 2) {
		return new Promise((resolve, reject) => {
			const img = new Image();
			img.onload = () => {
				const canvas = document.createElement('canvas'); canvas.width = chart.width * scale; canvas.height = chart.height * scale;
				canvas.getContext('2d').drawImage(img, 0, 0, canvas.width, canvas.height);
				canvas.toBlob(blob => blob ? resolve(blob) : reject(new Error('no image')), 'image/png');
			};
			img.onerror = () => reject(new Error('svg'));
			img.src = 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(standaloneSvg(chart.svg));
		});
	}
	async function copyChart(scope, type, openOnFailure) {
		const chart = { ...CH.chart(ctx, scope, type), scope };
		try {
			if (!navigator.clipboard || typeof ClipboardItem !== 'function') throw new Error('unsupported');
			// The promise form keeps the user gesture alive while the image is drawn.
			await navigator.clipboard.write([new ClipboardItem({ 'image/png': chartPng(chart) })]);
			toast(ctx.t('chart.copied'));
		} catch {
			if (openOnFailure || !$('#vv-dialog').open) openChart(scope, type, ctx.t('chart.nocopy')); else { $('#vv-chart-note').textContent = ctx.t('chart.nocopy'); }
		}
	}
	function openChart(scope, type, note) {
		const dialog = $('#vv-dialog'), chart = { ...CH.chart(ctx, scope, type || (dialogChart && dialogChart.scope === scope ? dialogChart.type : null)), scope };
		dialogChart = chart;
		dialog.innerHTML = R.html`<div class="modal-head"><h2>${ctx.t('chart.title')} · ${chart.title}</h2><button type="button" class="btn small ghost" data-act="dialog-close" aria-label="${ctx.t('d.close')}">${R.icon('x', 14)}</button></div>
			<div class="modal-tabs">${chart.types.map(t => R.html`<button type="button" class="toggle" data-chart-tab="${t}" aria-pressed="${String(t === chart.type)}">${CH.titleOf(ctx, scope, t)}</button>`)}</div>
			<div class="chartbox">${new R.Raw(chart.svg)}</div>
			<div class="modal-foot"><span class="note" id="vv-chart-note">${note || ctx.t('chart.note')}</span><button type="button" class="btn" data-act="chart-dl-svg">${ctx.t('chart.dl.svg')}</button><button type="button" class="btn" data-act="chart-dl-png">${ctx.t('chart.dl.png')}</button><button type="button" class="btn primary" data-act="chart-png">${R.icon('copy', 14)}${ctx.t('chart.png')}</button></div>`.toString();
		if (!dialog.open) dialog.showModal();
	}
	window.__vvChart = async (scope, type) => { const chart = CH.chart(ctx, scope, type); const blob = await chartPng(chart); const buf = new Uint8Array(await blob.arrayBuffer()); let bin = ''; for (let i = 0; i < buf.length; i++) bin += String.fromCharCode(buf[i]); return { png: btoa(bin), svg: chart.svg, width: chart.width, height: chart.height, file: chart.file }; };

	function toast(text) {
		$$('.toast').forEach(x => x.remove());
		const el = document.createElement('div'); el.className = 'toast'; el.setAttribute('role', 'status'); el.textContent = text;
		document.body.appendChild(el); setTimeout(() => el.remove(), 1800);
	}
	function updateSelection() {
		const barEl = $('#vv-selbar');
		if (!barEl) return;
		barEl.hidden = selected.size === 0;
		$('#vv-selcount').textContent = ctx.t('plan.selected', { n: selected.size });
	}
	const actionById = id => model.actions.find(a => a.id === id);
	// Links are offered only when the report says where it is published.
	const absoluteLink = href => (config.reportUrl || location.href.split('#')[0]) + href;

	// ---------- events
	document.addEventListener('click', e => {
		const el = e.target.closest('[data-act], [data-f], [data-fmt-tab], [data-chart-tab], tr.row, tr.grp');
		if (!el) return;
		if (el.dataset.act === 'row-toggle') {
			// A link of the row, or text being selected, keeps its own meaning.
			if (e.target.closest('a') || String(getSelection())) return;
			const open = el.nextElementSibling.hidden; el.nextElementSibling.hidden = !open;
			el.classList.toggle('open', open); $('button', el).setAttribute('aria-expanded', String(open)); return;
		}
		if (el.matches('tr.row, tr.grp')) { activateRow([...vt.body.children].indexOf(el) - 1 + vt.first); return; }
		if (el.dataset.fmtTab) { $('#vv-dialog')._show(el.dataset.fmtTab); return; }
		if (el.dataset.chartTab) { openChart(dialogChart.scope, el.dataset.chartTab); return; }
		if (el.dataset.f && el.tagName === 'BUTTON') {
			const f = vt.f, k = el.dataset.f, v = el.dataset.v;
			if (k === 'sev') { const n = Number(v); if (f.sev.has(n)) f.sev.delete(n); else f.sev.add(n); }
			else if (k === 'xp') f.xp = !f.xp;
			else if (k === 'fix') f.fix = f.fix === v ? '' : v;
			applyFilters(); return;
		}
		const act = el.dataset.act;
		if (!act) return;
		if (act === 'select') { if (el.checked) selected.add(el.dataset.id); else selected.delete(el.dataset.id); updateSelection(); return; }
		if (act === 'select-target') {
			const t = model.targets.find(x => x.id === el.dataset.target);
			for (const a of model.actions) if (a.t === t.index && R.isMain(a)) { if (el.checked) selected.add(a.id); else selected.delete(a.id); }
			for (const box of $$('[data-act="select"]', el.closest('.pkg'))) box.checked = el.checked;
			updateSelection(); return;
		}
		if (el.tagName !== 'INPUT' && el.tagName !== 'SELECT') e.preventDefault();
		switch (act) {
			case 'lang': prefs.lang = el.dataset.v; save(); render(); break;
			case 'theme': prefs.theme = el.dataset.v; save(); applyTheme(); render(); break;
			case 'menu': $('.shell').classList.toggle('nav-open'); break;
			case 'print': window.print(); break;
			case 'handover': {
				let list, scope = null;
				if (el.dataset.selection) list = [...selected].map(actionById).filter(Boolean);
				else if (el.dataset.target) { const t = model.targets.find(x => x.id === el.dataset.target); list = model.actions.filter(a => a.t === t.index && R.isMain(a)).sort(R.actionUrgency); scope = ctx.m.targets[t.index].name; }
				else if (el.dataset.ids) list = el.dataset.ids.split(',').map(actionById).filter(Boolean);
				else list = [actionById(el.dataset.id)].filter(Boolean);
				handover(list, el.dataset.fmt || 'ticket', scope); break;
			}
			case 'dialog-close': $('#vv-dialog').close(); break;
			case 'dialog-copy': copyText($('#vv-dialog pre').textContent); break;
			case 'dialog-download': { const d = $('#vv-dialog'), ext = { ticket: 'md', prompt: 'md', json: 'json', csv: 'csv' }[d.dataset.fmt]; download(`vigievuln-${d.dataset.fmt}-${model.id}.${ext}`, $('pre', d).textContent, 'text/plain'); break; }
			case 'copylink': copyText(absoluteLink(el.dataset.href || vt?.url || location.hash)); break;
			case 'drawer-close': closeDrawer(); break;
			case 'status': {
				state.status[el.dataset.id] = el.dataset.v; save();
				const item = el.closest('.item'); item.classList.toggle('done', el.dataset.v === 'done');
				for (const b of $$('[data-act="status"]', item)) b.setAttribute('aria-pressed', String(b.dataset.v === el.dataset.v));
				break;
			}
			case 'select-clear': selected.clear(); $$('[data-act="select"], [data-act="select-target"]').forEach(x => { x.checked = false; }); updateSelection(); break;
			case 'select-all': {
				// Everything the current filters show, on every page of the plan, not only the lots drawn.
				const q = route.query, shown = a => R.isMain(a) && (!q.xp || a.xp.length > 0) && (!q.to || !!a.to) && (!q.lane || model.targets[a.t].lane === q.lane) && (!q.hide || (state.status[a.id] || 'todo') !== 'done');
				for (const a of model.actions) if (shown(a)) selected.add(a.id);
				$$('[data-act="select"], [data-act="select-target"]').forEach(x => { x.checked = true; }); updateSelection(); break;
			}
			case 'summary-copy': { const scope = el.dataset.scope; copyText(X.summary(ctx, scope === 'global' ? null : model.targets.find(t => t.id === scope.slice(2))), ctx.t('summary.copied')); break; }
			case 'chart-copy': copyChart(el.dataset.scope, el.dataset.type || CH.typesFor(ctx, el.dataset.scope)[0], true); break;
			case 'chart-dl': { const x = CH.chart(ctx, el.dataset.scope, el.dataset.type); if (el.dataset.kind === 'svg') download(x.file + '.svg', standaloneSvg(x.svg), 'image/svg+xml'); else chartPng(x).then(blob => downloadBlob(x.file + '.png', blob)); break; }
			case 'chart-open': openChart(el.dataset.scope, null); break;
			case 'chart-png': copyChart(dialogChart.scope, dialogChart.type, false); break;
			case 'chart-dl-svg': download(dialogChart.file + '.svg', standaloneSvg(dialogChart.svg), 'image/svg+xml'); break;
			case 'chart-dl-png': chartPng(dialogChart).then(blob => downloadBlob(dialogChart.file + '.png', blob)); break;
			case 'assign-export': download(`vigievuln-assignments-${model.id}.json`, JSON.stringify({ schema: 'vigievuln-assignments/1', report: model.id, assign: state.assign, status: state.status }, null, 2), 'application/json'); break;
			case 'assign-import': $('#vv-import').click(); break;
			case 'f-reset': vt.f = { ...vt.f, q: '', sev: new Set(), xp: false, fix: '', scope: vt.defaultScope, t: '', eco: '', rel: '', kind: vt.baseKind, group: vt.defaultGroup, sort: 'prio', dir: -1 }; $('[data-f="q"]').value = ''; for (const s of $$('select[data-f]')) s.value = vt.f[s.dataset.f] ?? ''; applyFilters(); break;
			case 'f-sort': { const k = el.dataset.v; if (vt.f.sort === k) vt.f.dir = -vt.f.dir; else { vt.f.sort = k; vt.f.dir = ['id', 'comp', 'target'].includes(k) ? 1 : -1; } applyFilters(); break; }
			case 'f-export': exportFindings(el.dataset.fmt); break;
		}
	});
	document.addEventListener('change', e => {
		const el = e.target;
		if (el.matches('select[data-f]')) {
			vt.f[el.dataset.f] = el.value;
			if (el.dataset.f === 'kind' && el.value === 'javascript') $('[data-f="scope"]').value = vt.f.scope = 'all';
			vt.open.clear();
			applyFilters();
		}
		else if (el.matches('[data-act="route-param"]')) { const q = { ...route.query }; if (el.value) q[el.dataset.key] = el.value; else delete q[el.dataset.key]; location.hash = '#/' + route.name + R.qs(q); }
		else if (el.matches('[data-act="assign"]')) { const v = el.value.trim(); if (v) state.assign[el.dataset.key] = v; else delete state.assign[el.dataset.key]; save(); if (route.query.group === 'assignee') render(); }
		else if (el.id === 'vv-import' && el.files[0]) {
			el.files[0].text().then(text => { const doc = JSON.parse(text); if (doc.schema !== 'vigievuln-assignments/1') throw new Error('schema'); Object.assign(state.assign, doc.assign || {}); Object.assign(state.status, doc.status || {}); save(); render(); }).catch(() => toast('?'));
			el.value = '';
		}
	});
	let searchTimer = 0;
	document.addEventListener('input', e => {
		if (e.target.matches('[data-row-filter]')) {
			const q = e.target.value.trim().toLowerCase();
			for (const row of $$('tr.opens', e.target.closest('.ax-table'))) { const rec = row.nextElementSibling, hit = !q || row.textContent.toLowerCase().includes(q) || rec.textContent.toLowerCase().includes(q); row.hidden = !hit; rec.hidden = !hit || !row.classList.contains('open'); }
			for (const row of $$('tbody > tr:not(.opens):not(.opened)', e.target.closest('.ax-table'))) if (!row.closest('.opened')) row.hidden = !!q && !row.textContent.toLowerCase().includes(q);
			return;
		}
		if (e.target.matches('[data-f="q"]')) { clearTimeout(searchTimer); searchTimer = setTimeout(() => { vt.f.q = e.target.value; applyFilters(); }, 120); }
	});
	document.addEventListener('toggle', e => {
		const body = e.target.matches?.('details.item') && e.target.open ? $('.body[data-lazy]', e.target) : null;
		if (body && body.dataset.lazy) { body.innerHTML = R.actionBody(ctx, actionById(body.dataset.lazy)); body.dataset.lazy = ''; }
	}, true);
	$('#vv-searchform').addEventListener('submit', e => { e.preventDefault(); const v = $('#vv-search').value.trim(); location.hash = '#/findings' + R.qs({ q: v, scope: 'all', kind: 'all' }); });

	let gPending = 0;
	document.addEventListener('keydown', e => {
		const typing = e.target.matches('input, select, textarea');
		if (e.key === 'Escape') { if (!$('#vv-drawer').hidden) { closeDrawer(); e.preventDefault(); } else if (typing) e.target.blur(); return; }
		if (vt && e.target.closest('#vv-vt')) {
			if (e.key === 'ArrowDown' || e.key === 'j') { moveActive(1); e.preventDefault(); return; }
			if (e.key === 'ArrowUp' || e.key === 'k') { moveActive(-1); e.preventDefault(); return; }
			if (e.key === 'PageDown') { moveActive(12); e.preventDefault(); return; }
			if (e.key === 'PageUp') { moveActive(-12); e.preventDefault(); return; }
			if (e.key === 'Enter' || e.key === ' ') { if (vt.active >= 0) activateRow(vt.active); e.preventDefault(); return; }
		}
		if (typing || e.ctrlKey || e.metaKey || e.altKey) return;
		if (e.key === '/') { $('#vv-search').focus(); e.preventDefault(); return; }
		if (gPending && Date.now() - gPending < 1200) {
			const go = { s: '#/', c: '#/targets', p: '#/plan', v: '#/findings', e: '#/assessed' }[e.key];
			gPending = 0; if (go) { location.hash = go; e.preventDefault(); }
		} else if (e.key === 'g') gPending = Date.now();
	});

	// tooltip for chart marks
	const tip = document.createElement('div'); tip.className = 'tip'; tip.hidden = true; document.body.appendChild(tip);
	document.addEventListener('mouseover', e => {
		const el = e.target.closest?.('[data-tip]');
		if (!el) { tip.hidden = true; return; }
		tip.textContent = el.dataset.tip; tip.hidden = false;
		const r = el.getBoundingClientRect();
		tip.style.left = Math.min(window.innerWidth - tip.offsetWidth - 8, Math.max(8, r.left + r.width / 2 - tip.offsetWidth / 2)) + 'px';
		tip.style.top = Math.max(8, r.top - tip.offsetHeight - 8) + 'px';
	});

	// What each occurrence is in the counts: an export of every scope says which rows are set aside, and why.
	const STATES = ['production', 'development', 'set-aside', 'not-applicable', 'embedded-javascript'];
	async function exportFindings(fmt) {
		await loadDetails();
		const F = model.F, D = model.dict, SEV = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'];
		const rows = vt.list.map(i => ({ id: D.adv[F.a[i]], severity: SEV[F.sev[i]], cvss: F.cvss[i], epss: F.epss[i] == null ? null : F.epss[i] / 1000, exploited: !!(F.xp[i] & 3),
			component: D.comp[F.c[i]], version: F.v[i] < 0 ? null : D.ver[F.v[i]], ecosystem: D.eco[F.e[i]], target: model.targets[F.t[i]].name,
			relation: F.rel[i], managerRelation: F.manager[i], provenance: F.kind[i] || null, path: D.loc[F.loc[i]] || null, fixedIn: F.fx[i] < 0 ? null : D.fix[F.fx[i]],
			published: F.pub[i], link: (config.reportFile || '') + '#/f/' + F.k[i],
			state: STATES[F.st[i]], excluded: F.st[i] === 2 || F.st[i] === 3, exclusion: F.st[i] === 2 ? (F.ss?.[i] >= 0 ? D.ss[F.ss[i]] : 'rule') : F.st[i] === 3 ? 'cpe' : null, exclusionReason: details.occ[F.do[i]]?.suppressedReason || null }));
		if (fmt === 'json') return download(`vigievuln-findings-${model.id}.json`, JSON.stringify({ schema: 'vigievuln-findings-selection/1', filter: vt.url, findings: rows }, null, 2), 'application/json');
		const head = Object.keys(rows[0] || { id: '' });
		download(`vigievuln-findings-${model.id}.csv`, [head, ...rows.map(r => head.map(k => r[k]))].map(r => r.map(X.csvCell).join(',')).join('\r\n') + '\r\n', 'text/csv');
	}

	window.addEventListener('hashchange', () => render(true));
	// Charts in the page follow the theme; the copied image is always the light, branded one.
	matchMedia('(prefers-color-scheme: dark)').addEventListener('change', () => render(false));
	window.__vvPerf = { boot: 0 };
	window.__vvViolations = [];
	document.addEventListener('securitypolicyviolation', e => window.__vvViolations.push(e.violatedDirective + ' ' + e.blockedURI));
	applyTheme();
	render(false);
	window.__vvPerf.boot = Math.round((performance.now() - t0) * 10) / 10;
	window.__vvApi = { loadDetails, model };
	window.__vvCtx = () => ctx;
	if (window.requestIdleCallback) requestIdleCallback(() => loadDetails(), { timeout: 4000 });
})();
