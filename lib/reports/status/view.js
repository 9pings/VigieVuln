/* lib/reports/status/view.js — the status page of a watching machine, as a pure function of
   status.json (vigievuln-watch-status/1, lib/watch/status.js) and of the moment it is drawn.

   One card per entry, the most urgent first. Each card reads top to bottom in one fixed order, its
   rows aligned with the other cards' (CSS subgrid, ten rows): title, state, open findings at the
   followed level, exploited, fixes, end of life, check, inventory, last alert, note. Systems that share the
   same tags are folded into one group card from `foldFrom` entries: a group counts systems by their
   worst open severity, never the sum of their findings (one vulnerability, many hosts).

   Runs in Node (the first page is rendered into the file, and in tests) and in the browser (each
   reading of status.json draws again). */
(function (root, factory) {
	if (typeof module === 'object' && module.exports) module.exports = factory(require('./kit.js'));
	else root.VVStatusView = factory(root.VVKit);
})(typeof self !== 'undefined' ? self : this, function (K) {
	'use strict';
	const { html, icon, Raw, esc } = K;
	const SCHEMA = 'vigievuln-watch-status/1';
	const valid = d => !!d && d.schema === SCHEMA && Array.isArray(d.entries);
	const resultOf = e => e.error ? 'error' : e.lastCheck ? e.lastCheck.result : 'none';
	const counts = o => o && o.bySeverity ? [o.bySeverity.CRITICAL || 0, o.bySeverity.HIGH || 0, o.bySeverity.MEDIUM || 0, o.bySeverity.LOW || 0, o.bySeverity.UNKNOWN || 0] : [0, 0, 0, 0, 0];
	const weight = r => ({ error: 0, failed: 0, incomplete: 1, alerts: 2, 'not-assessed': 2.5, none: 3, ok: 4 })[r] ?? 3;
	const pressure = o => o ? (o.kev || 0) * 1e6 + (o.bySeverity?.CRITICAL || 0) * 1e3 + (o.bySeverity?.HIGH || 0) : 0;
	const groupKey = e => (e.tags || []).join('/');

	/** Entries → display units: single entries and folded groups, most urgent first. */
	function units(entries, { foldFrom = 5 } = {}) {
		const groups = new Map(), out = [], folded = new Set();
		for (const e of entries) if (e.kind === 'system' && e.tags && e.tags.length) { const k = groupKey(e); if (!groups.has(k)) groups.set(k, []); groups.get(k).push(e); }
		for (const [key, list] of groups) if (list.length >= foldFrom) {
			out.push({ key, entries: list, weight: Math.min(...list.map(e => weight(resultOf(e)))), pressure: list.reduce((n, e) => n + pressure(e.open), 0) });
			list.forEach(e => folded.add(e));
		}
		for (const e of entries) if (!folded.has(e)) out.push({ entry: e, weight: weight(resultOf(e)), pressure: pressure(e.open) });
		const name = u => u.key || u.entry.name;
		return out.sort((a, b) => a.weight - b.weight || b.pressure - a.pressure || String(name(a)).localeCompare(String(name(b))));
	}

	/** Systems of a group by their worst open severity (index 0 critical … 4 unrated), and the facts counted in systems. */
	function groupFacts(list) {
		const bySystem = [0, 0, 0, 0, 0]; let kev = 0, fix = 0;
		for (const e of list) {
			const i = counts(e.open).findIndex(n => n > 0);
			if (i >= 0) bySystem[i]++;
			if (e.open && e.open.kev) kev++;
			if (e.open && e.open.fixAvailable) fix++;
		}
		return { bySystem, kev, fix };
	}

	/** The last alerts: one line per entry alert, one line per group and check time (never one per host). */
	function feed(list) {
		const items = [];
		for (const u of list) {
			if (u.entry) { for (const a of u.entry.lastAlerts || []) items.push({ at: a.checkedAt, who: u.entry.name, n: a.alerts, resolved: a.resolved || 0, max: a.maxSeverity, types: a.types || [] }); continue; }
			const byTime = new Map();
			for (const e of u.entries) for (const a of e.lastAlerts || []) {
				const k = String(a.checkedAt).slice(0, 16), x = byTime.get(k) || { at: a.checkedAt, who: u.key, hosts: 0, n: 0, resolved: 0, max: a.maxSeverity, types: new Set() };
				x.hosts++; x.n += a.alerts || 0; x.resolved += a.resolved || 0; (a.types || []).forEach(t => x.types.add(t));
				if ((K.SEVI[a.maxSeverity] ?? 9) < (K.SEVI[x.max] ?? 9)) x.max = a.maxSeverity;
				byTime.set(k, x);
			}
			for (const x of byTime.values()) items.push({ ...x, types: [...x.types] });
		}
		return items.filter(x => x.at).sort((a, b) => String(b.at).localeCompare(String(a.at)));
	}

	// A report path is a file of the watching machine: a link only when the page itself is read from disk.
	const fileUrl = p => /^[A-Za-z]:[\\/]/.test(p) ? 'file:///' + encodeURI(p.replace(/\\/g, '/')) : 'file://' + encodeURI(p);

	function render(data, ctx) {
		const c = K.makeT(ctx.lang || 'en'), t = c.t, now = ctx.now, ago = iso => iso ? c.ago(iso, now) : '—';
		const none = html`<span class="e-none">—</span>`;
		const row = (label, value, cls) => html`<div class="e-row ${cls || ''}"><span class="e-k">${label}</span><span class="e-v">${value}</span></div>`;
		const RESULT = { ok: 'check', alerts: 'warn', 'not-assessed': 'warn', incomplete: 'warn', failed: 'x', none: 'info', error: 'x' };
		// "ok" says that nothing is new since the last check, never that nothing is open.
		const openTotal = o => counts(o).reduce((a, b) => a + b, 0);
		const stateWord = (r, open) => r === 'ok' && openTotal(open) ? html`<span class="state open">${icon('info', 14)}${t('result.ok.open')}</span>` : html`<span class="state ${r === 'error' || r === 'none' ? 'failed' : r}">${icon(RESULT[r] || 'info', 14)}${t('result.' + r)}</span>`;
		const openCounts = k => html`<span class="e-counts">${[0, 1, 2, 3].map(i => html`<span class="e-count">${K.countPill(c, i, k[i])}</span>`)}</span>`;
		// The worst state of the list for the badge (end of life, then soon, then out of active support); each entry says its own.
		const worstEol = list => list.some(x => x.state === 'eol' || !x.state) ? 'eol' : list.some(x => x.state === 'soon') ? 'soon' : 'unsupported';
		const eolValue = list => list && list.length ? html`${K.eolPill(c, { state: worstEol(list) })} <span class="e-small">${list.map(x => `${K.eolName(x)}${x.state === 'unsupported' ? ' · ' + t('eol.unsupported.item') : x.date ? ' · ' + x.date : ''}`).join(' ; ')}</span>` : none;
		const report = e => {
			const p = e.lastCheck && e.lastCheck.report;
			if (!p || ctx.wall) return '';
			return ctx.mode === 'disk' ? html`<a href="${fileUrl(p)}">${t('card.report')}</a>` : html`<span class="e-small">${t('card.reportAt')} <span class="mono">${p}</span></span>`;
		};
		const types = list => list.map(x => t('type.' + x)).join(', ');
		const statementOf = e => { const v = e.lastCheck && e.lastCheck.verification; return v && (v.statements && v.statements[c.lang] || v.statement) || ''; };
		// "2 alerts · new, worse"; findings that went away are no alert: said with their number.
		const alertText = (n, resolved, list) => { const others = (list || []).filter(x => x !== 'resolved');
			return [n || !resolved ? [t('card.alerts', { n: n || 0 }), types(others)].filter(Boolean).join(' · ') : '', resolved ? t('card.resolved', { n: resolved }) : (list || []).includes('resolved') ? t('type.resolved') : ''].filter(Boolean).join(' · '); };
		// fleetLinks: true (served: fleet.html?group=…) or { key: href } (pages written side by side).
		const fleetHref = key => ctx.fleetLinks === true ? 'fleet.html?group=' + encodeURIComponent(key) : ctx.fleetLinks && Object.hasOwn(ctx.fleetLinks, key) ? ctx.fleetLinks[key] : null;

		function card(e) {
			const r = resultOf(e), o = e.open, last = (e.lastAlerts || [])[0];
			return html`<article class="card entry r-${r === 'error' || r === 'none' ? 'failed' : r === 'ok' && openTotal(o) ? 'open' : r}">
				<header class="e-title"><span class="kind">${icon(e.kind === 'system' ? 'system' : 'project', 18)}</span><div><h2>${e.name}</h2><div class="sub">${t('kind.' + e.kind)}${e.source && e.source !== e.name ? ' · ' + e.source : ''}${e.tags && e.tags.length ? ' · ' + e.tags.join(' · ') : ''}</div></div></header>
				<div class="e-row e-statebar">${stateWord(r, e.open)}<span class="e-when">${e.lastCheck ? html`${t('card.checked')} <b>${ago(e.lastCheck.at)}</b>` : ''}${e.failedChecksInARow > 1 ? html` · ${t('card.failedInARow', { n: e.failedChecksInARow })}` : ''}</span></div>
				${row(html`${t('row.open')}<small>${t('level.' + e.level)}</small>`, e.error ? none : o ? openCounts(counts(o)) : html`<span class="muted">${t('card.noResult')}</span>`)}
				${row(t('row.kev'), o && o.kev ? K.kevCount(c, o.kev, 'KEV') : none)}
				${row(t('row.fixes'), o && o.fixAvailable ? html`${t('card.fixes', { n: o.fixAvailable })}` : none)}
				${row(t('row.eol'), eolValue(e.eol))}
				${row(t('row.checked'), statementOf(e) ? html`<span class="e-small">${statementOf(e)}</span>` : none)}
				${row(t('row.inventory'), e.collection ? html`<span class="${e.collection.tooOld ? 'old' : ''}"><b>${ago(e.collection.collectedAt)}</b>${e.collection.tooOld ? ' · ' + t('card.tooOld', { n: e.collection.maxAgeDays }) : ''}</span>` : html`<span class="muted">${t(e.kind === 'project' ? 'card.reread' : 'card.noInventory')}</span>`)}
				${row(t('row.alert'), last ? html`${alertText(last.alerts, last.resolved, last.types)} · ${ago(last.checkedAt)}${e.pendingNotifications ? html` · ${t('card.pending', { n: e.pendingNotifications })}` : ''}` : e.pendingNotifications ? t('card.pending', { n: e.pendingNotifications }) : none)}
				<div class="e-row e-note">${e.error || (e.lastCheck && e.lastCheck.reason) ? html`<span class="msg">${e.error || e.lastCheck.reason}</span>` : ''}${report(e)}</div>
			</article>`;
		}
		function groupCard(g) {
			const by = r => g.entries.filter(e => resultOf(e) === r), f = groupFacts(g.entries);
			const bad = by('failed').concat(by('error'), by('incomplete')), old = g.entries.filter(e => e.collection && e.collection.tooOld), alerts = by('alerts'), unassessed = by('not-assessed');
			const worst = bad.length ? 'failed' : alerts.length || old.length ? 'alerts' : unassessed.length ? 'not-assessed' : 'ok';
			const oldest = g.entries.map(e => e.collection && e.collection.collectedAt).filter(Boolean).sort()[0];
			const eol = new Map(); for (const e of g.entries) for (const x of e.eol || []) eol.set(K.eolName(x), x);
			const eolSystems = g.entries.filter(e => (e.eol || []).length).length;
			const lastAt = g.entries.flatMap(e => (e.lastAlerts || []).map(a => a.checkedAt)).filter(Boolean).sort().pop();
			const alerted = g.entries.filter(e => (e.lastAlerts || []).some(a => a.checkedAt === lastAt)).length;
			const oldestCheck = g.entries.map(e => e.lastCheck && e.lastCheck.at).filter(Boolean).sort()[0];
			return html`<article class="card entry group r-${worst}">
				<header class="e-title"><span class="kind">${icon('hosts', 18)}</span><div><h2>${g.key}</h2><div class="sub">${t('group.sub', { n: g.entries.length })}</div></div></header>
				<div class="e-row e-statebar"><span class="e-states">${bad.length ? html`<span class="state failed">${icon('x', 14)}${t('group.failed', { n: bad.length })}</span>` : ''}${alerts.length ? html`<span class="state alerts">${icon('warn', 14)}${t('group.alerts', { n: alerts.length })}</span>` : ''}${unassessed.length ? html`<span class="state not-assessed">${icon('warn', 14)}${t('group.notAssessed', { n: unassessed.length })}</span>` : ''}${by('ok').length ? html`<span class="state ok">${icon('check', 14)}${t('group.ok', { n: by('ok').length })}</span>` : ''}</span></div>
				${row(html`${t('group.systems')}<small>${t('group.byWorst')}</small>`, openCounts(f.bySystem))}
				${row(t('row.kev'), f.kev ? html`${K.kevCount(c, f.kev, 'KEV')} <span class="e-small">${t('group.kev', { n: f.kev })}</span>` : none)}
				${row(t('row.fixes'), f.fix ? t('group.fix', { n: f.fix }) : none)}
				${row(t('row.eol'), eol.size ? html`${eolValue([...eol.values()])} <span class="e-small">· ${t('group.eol', { n: eolSystems })}</span>` : none)}
				${row(t('row.checked'), oldestCheck ? html`${t('group.oldestCheck')} <b>${ago(oldestCheck)}</b>` : none)}
				${row(t('row.inventory'), html`<span class="${old.length ? 'old' : ''}">${t('group.oldest')} <b>${oldest ? ago(oldest) : '—'}</b>${old.length ? ' · ' + t('group.tooOld', { n: old.length }) + c.colon + old.map(e => e.name).join(', ') : ''}</span>`)}
				${row(t('row.alert'), lastAt ? html`${t('group.alerted', { n: alerted })} · ${ago(lastAt)}` : none)}
				<div class="e-row e-note">${bad.slice(0, 3).map(e => html`<span class="msg"><span class="mono">${e.name}</span> — ${e.error || (e.lastCheck && e.lastCheck.reason) || t('result.' + resultOf(e))}</span>`)}${bad.length > 3 ? html`<span class="msg">${t('group.more', { n: bad.length - 3 })}</span>` : ''}${fleetHref(g.key) && !ctx.wall ? html`<a href="${fleetHref(g.key)}">${t('group.fleet')}</a>` : ''}</div>
			</article>`;
		}

		const list = units(data.entries, { foldFrom: ctx.foldFrom || 5 });
		const n = r => data.entries.filter(e => resultOf(e) === r).length;
		const failed = n('failed') + n('error');
		const brand = ctx.brand || {}, sched = data.schedule || {};
		const notice = ctx.mode === 'disk' ? ['note', t('notice.disk'), t('notice.disk.body', { date: c.date(data.generatedAt), every: ctx.every })]
			: ctx.failures ? ['fail', t('notice.failed', { n: ctx.failures }), t('notice.failed.body', { ago: ago(data.generatedAt) })]
			: ctx.mode === 'static' ? ['note', t('notice.static'), t('notice.static.body', { date: c.date(data.generatedAt) })] : null;
		const items = feed(list).slice(0, ctx.wall ? 8 : 14);
		// What status.json says: the machine's name (unless the page was given one), the next scheduled check.
		const title = ctx.title || (data.machine && data.machine.title) || ctx.fallbackTitle || t('page.title');
		const next = ['project', 'system'].map(k => sched[k] && sched[k].next).filter(Boolean).sort()[0];
		const at = iso => { const d = new Date(iso); return isNaN(d) ? String(iso) : new Intl.DateTimeFormat(c.lang === 'fr' ? 'fr-FR' : 'en-GB', { dateStyle: 'medium', timeStyle: 'short' }).format(d); };
		const every = k => sched[k] && sched[k].enabled ? ' · ' + (sched[k].every ? t('page.schedule.' + k, { every: sched[k].every }) : t('page.schedule.' + k + '.on')) : '';
		return html`<header class="status-top">${K.logo(brand) || html`<span class="kind">${icon('check', 18)}</span>`}
				<div><p class="eyebrow"><span class="brand-name">${K.brandName(brand)}</span> · ${t('page.eyebrow')}</p><h1>${title}</h1></div>
				<div class="overall">${failed ? html`<span class="chip fail">${icon('x', 13)}${t('overall.failed', { n: failed })}</span>` : ''}${n('incomplete') ? html`<span class="chip fail">${icon('warn', 13)}${t('overall.incomplete', { n: n('incomplete') })}</span>` : ''}${n('alerts') ? html`<span class="chip strong">${icon('warn', 13)}${t('overall.alerts', { n: n('alerts') })}</span>` : ''}${n('not-assessed') ? html`<span class="chip strong">${icon('warn', 13)}${t('overall.notAssessed', { n: n('not-assessed') })}</span>` : ''}<span class="chip ok">${icon('check', 13)}${t('overall.ok', { n: n('ok') })}</span><span class="chip info">${t('overall.entries', { n: data.entries.length })}</span></div>
				<div class="when"><div>${t('page.written')} <b id="vv-age">${ago(data.generatedAt)}</b></div>${next ? html`<div>${t('page.nextCheck')} <b>${at(next)}</b></div>` : ''}<div id="vv-next">${ctx.mode === 'disk' || ctx.mode === 'static' ? t('page.noRefresh') : ''}</div></div></header>
			${notice ? html`<div class="banner ${notice[0]}" role="${notice[0] === 'fail' ? 'alert' : 'note'}">${icon(notice[0] === 'fail' ? 'warn' : 'info')}<div><b>${notice[1]}</b>${notice[2]}</div></div>` : ''}
			${data.entries.length ? '' : html`<div class="banner note" role="note">${icon('info')}<div><b>${t('page.empty')}</b>${t('page.empty.body')}</div></div>`}
			<div class="status-grid"><div class="cards">${list.map(u => u.entries ? groupCard(u) : card(u.entry))}</div>
				<aside class="card feed"><h2>${t('feed.title')}</h2>${items.length ? html`<ol>${items.map(a => html`<li>${(a.types || []).includes('check-failing') ? icon('x', 14) : K.level(c, K.SEVI[a.max] ?? 4)}<div class="what"><b>${a.who}</b>${a.hosts ? html` · ${t('feed.hosts', { n: a.hosts })}` : ''}<div>${alertText(a.n, a.resolved, a.types)}</div><div class="t">${ago(a.at)}</div></div></li>`)}</ol>` : html`<p class="card-pad muted">${t('feed.none')}</p>`}</aside></div>
			<footer class="colophon no-wall">${data.schema} · ${t('page.readOnly')}${every('project')}${every('system')}${brand.footer ? html` · ${brand.footer}` : ''}${ctx.fleetIndex ? html` · <a href="${ctx.fleetIndex}">${t('fleet.index.title')}</a>` : ''} · <a href="#wall">${t('page.wall')}</a> · <a href="#">${t('page.normal')}</a></footer>`;
	}

	return { SCHEMA, valid, resultOf, counts, units, groupFacts, feed, render, Raw, esc };
});
