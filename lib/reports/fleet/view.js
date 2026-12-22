/* lib/reports/fleet/view.js — the five views of a fleet of hosts: overview, by vulnerability, by host,
   drift against the peers, work dispatch per group; and the ticket and agent prompt of a group.
   Pure functions of the factorised model (lib/reports/fleet/model.js) and of a route: they run in
   Node (the overview is rendered into the file; tests) and in the browser (navigation). */
(function (root, factory) {
	if (typeof module === 'object' && module.exports) module.exports = factory(require('../status/kit.js'), require('./derive.js'));
	else root.VVFleetView = factory(root.VVKit, root.VVFleetDerive);
})(typeof self !== 'undefined' ? self : this, function (K, D) {
	'use strict';
	const { html, icon, glyph, Raw, esc } = K;
	const NAV = [['', 'home', 'fleet.nav.home'], ['vulns', 'list', 'fleet.nav.vulns'], ['hosts', 'hosts', 'fleet.nav.hosts'], ['drift', 'delta', 'fleet.nav.drift'], ['dispatch', 'plan', 'fleet.nav.dispatch']];
	const qs = q => { const s = Object.entries(q).filter(([, v]) => v != null && v !== '').map(([k, v]) => encodeURIComponent(k) + '=' + encodeURIComponent(v)).join('&'); return s ? '?' + s : ''; };
	function parseRoute(hash) {
		const [p, query = ''] = String(hash || '').replace(/^#\/?/, '').split('?');
		const q = {};
		for (const pair of query.split('&')) { if (!pair) continue; const [k, v = ''] = pair.split('='); try { q[decodeURIComponent(k)] = decodeURIComponent(v); } catch { /* ignored */ } }
		const name = NAV.some(n => n[0] === p) ? p : '';
		return { name, query: q };
	}

	function context(fleet, ctx) {
		const c = K.makeT(ctx.lang || 'en'), d = D.deriveFleet(fleet);
		const eolOf = key => { const x = fleet.distros[key]; return x && x.eol ? { product: x.label, cycle: '', date: x.eol === 'unknown' ? null : x.eol, state: x.eolState || 'eol' } : null; };
		const label = key => key && fleet.distros[key] ? fleet.distros[key].label : c.t('fleet.unknownDistro');
		return { c, t: c.t, d, eolOf, label, assign: ctx.assign || {} };
	}
	const distroCell = (x, key) => html`${x.label(key)}${x.eolOf(key) ? html` ${K.eolPill(x.c, x.eolOf(key))}` : ''}`;
	const age = (x, h) => h.ageDays == null ? '—' : h.ageDays < 1 ? x.c.t('ago.h', { n: Math.max(1, Math.round(h.ageDays * 24)) }) : x.c.t('ago.d', { n: Math.round(h.ageDays) });
	const hostList = (x, list, extra) => html`<span class="hostchips">${list.map(i => html`<a class="tag" href="#/hosts${qs({ q: x.d.H[i].name })}"><b>${x.d.H[i].name}</b>${extra ? html` ${extra(i)}` : ''}</a>`)}</span>`;
	const byTag = (x, list) => { const m = new Map(); for (const i of list) { const k = x.d.groupKey(x.d.H[i]); m.set(k, (m.get(k) || 0) + 1); } return [...m].sort((a, b) => b[1] - a[1]); };
	const versionOf = (p, h) => { const k = p.members.indexOf(h), r = k < 0 ? -1 : p.rung[k]; return r >= 0 ? p.ladder[r] : '—'; };

	function overview(fleet, x) {
		const { c, t, d } = x, H = d.H;
		const exposed = H.filter(h => d.V.some(v => v.kev && v.fix >= 0 && v.hosts.includes(h.i))).length, lag = H.filter(h => h.lag).length;
		const stale = H.filter(h => h.stale).length, bad = H.filter(h => h.check !== 'complete');
		const first = d.drift.filter(p => p.gain.length).slice(0, 5);
		const eols = Object.keys(fleet.distros).filter(x.eolOf), excluded = H.reduce((n, h) => n + (h.excluded || 0), 0);
		return html`${bad.length ? html`<div class="banner fail" role="alert">${icon('warn')}<div><b>${t('fleet.incomplete', { n: bad.length })}</b>${t('fleet.incomplete.body')}${bad.map(h => html`<div><span class="mono">${h.name}</span> — ${h.failure || t('fleet.check.' + h.check)}</div>`)}</div></div>` : ''}
			<div class="tiles">
				<div class="fact kev"><div class="v num">${K.sign(K.SET.kev.char)}${c.n(exposed)}</div><div class="k">${t('fleet.tile.kev', { n: exposed })}</div></div>
				<div class="fact"><div class="v num">${c.n(lag)}</div><div class="k">${t('fleet.tile.lag', { n: lag })}</div></div>
				<div class="fact ${stale ? 'alert' : ''}"><div class="v num">${c.n(stale)}</div><div class="k">${t('fleet.tile.stale', { n: stale })}</div></div>
				<div class="fact ${bad.length ? 'alert' : ''}"><div class="v num">${c.n(bad.length)}</div><div class="k">${t('fleet.tile.failed', { n: bad.length })}</div></div>
			</div>
			${excluded ? html`<p class="muted">${t('fleet.excluded', { n: excluded })}</p>` : ''}
			${eols.length ? html`<section class="section"><div class="section-head"><h2>${t('fleet.eol.title')}</h2><span class="hint">${t('fleet.eol.hint')}</span></div>
				<div class="card card-pad"><ul class="eollist">${eols.map(key => { const info = fleet.distros[key], e = x.eolOf(key), gs = d.groups.filter(g => g.hosts.some(i => H[i].distro === key));
					return html`<li><div>${K.eolPill(c, e)} <b>${info.label}</b> — ${e.date ? t(e.state === 'soon' ? 'fleet.eol.on' : 'fleet.eol.since', { date: c.date(e.date) }) : ''} · <b>${t('fleet.eol.hosts', { n: info.hosts.length })}</b></div><div class="why">${info.moveTo ? t('fleet.eol.moveTo', { to: info.moveTo }) + ' · ' : ''}${gs.map(g => `${g.key} ${g.hosts.filter(i => H[i].distro === key).length}`).join(' · ')}</div></li>`; })}</ul></div></section>` : ''}
			<section class="section"><div class="section-head"><h2>${t('fleet.first.title')}</h2><span class="hint">${t('fleet.first.hint')}</span><a class="right" href="#/drift">${t('fleet.first.all')}</a></div>
				<div class="card card-pad">${first.length ? html`<ol class="todo">${first.map(p => { const worst = Math.min(...p.gain.map(v => v.sev)), kev = p.gain.filter(v => v.kev);
					return html`<li><div><div class="what">${t('fleet.first.what', { name: p.name, n: p.lagging.length })} <span class="mono">→ ${p.ladder[p.ref]}</span></div>
					<div class="why">${K.pill(c, worst)} ${kev.length ? K.kevPill(c, kev.map(v => v.id).join(', ')) : ''} ${c.n(p.gain.length)} CVE · ${x.label(p.distro)} · ${p.lagging.map(i => H[i].name).join(', ')}</div></div></li>`; })}</ol>` : html`<p class="muted">${t('fleet.first.none')}</p>`}</div></section>
			<section class="section"><div class="section-head"><h2>${t('fleet.groups.title')}</h2><span class="hint">${t('fleet.groups.hint')}</span></div>
				<div class="card tablewrap"><table class="t"><thead><tr><th>${t('fleet.col.group')}</th><th>${t('fleet.col.distro')}</th><th class="r">${t('fleet.col.hostsN')}</th><th>${t('fleet.col.distinct')}</th><th>${t('fleet.col.exposed')}</th><th>${t('fleet.col.atLevel')}</th><th>${t('fleet.col.inventory')}</th></tr></thead><tbody>
				${d.groups.map(g => { const set = new Set(g.hosts), counts = [0, 0, 0, 0, 0]; for (const v of d.V) if (v.hosts.some(h => set.has(h))) counts[v.sev]++;
					const kevHosts = g.hosts.filter(h => H[h].kev).length, level = g.hosts.filter(h => !H[h].lag).length, old = g.hosts.filter(h => H[h].stale).length, failed = g.hosts.filter(h => H[h].check !== 'complete').length;
					return html`<tr><td><a href="#/hosts${qs({ tag: g.key })}"><b>${g.key}</b></a></td><td>${g.distros.length ? g.distros.map(k => distroCell(x, k)) : x.label(null)}</td><td class="r">${c.n(g.hosts.length)}</td><td>${K.sevBar(c, counts, 8)}<div>${K.sevCounts(c, counts)}</div></td>
						<td>${K.ratio(c, kevHosts, g.hosts.length, 's1', t('fleet.col.exposed'))}</td><td>${K.ratio(c, level, g.hosts.length, 'ok', t('fleet.col.atLevel'))}</td>
						<td>${old || failed ? html`${old ? html`<span class="chip fail">${old} ${t('fleet.stale')}</span>` : ''} ${failed ? html`<span class="chip fail">${failed} ${t('fleet.check.failed')}</span>` : ''}` : html`<span class="chip ok">${icon('check', 13)}${t('fleet.ok')}</span>`}</td></tr>`; })}</tbody></table></div></section>`;
	}
	function vulnsPage(fleet, x, q) {
		const { c, t, d } = x;
		let list = d.V.filter(v => v.hosts.length);
		if (q.kev) list = list.filter(v => v.kev);
		if (q.fix) list = list.filter(v => v.fix >= 0);
		if (q.sev) list = list.filter(v => String(v.sev) === q.sev);
		if (q.q) list = list.filter(v => (v.id + ' ' + d.P[v.pkg].name).toLowerCase().includes(String(q.q).toLowerCase()));
		list = [...list].sort((a, b) => (b.kev - a.kev) || a.sev - b.sev || (b.fix >= 0) - (a.fix >= 0) || b.hosts.length - a.hosts.length || a.id.localeCompare(b.id));
		const shown = list.slice(0, q.all ? 20000 : 100);
		const toggle = (k, label) => { const n = { ...q }; if (n[k]) delete n[k]; else n[k] = '1'; return html`<a class="toggle" href="#/vulns${qs(n)}" aria-pressed="${String(!!q[k])}">${label}</a>`; };
		const byGroupHosts = (list, extra) => html`${d.groups.map(g => { const part = list.filter(h => g.hosts.includes(h)); return part.length ? html`<div class="mt"><span class="muted">${g.key} · ${part.length}/${g.hosts.length}</span> ${hostList(x, part, extra)}</div>` : ''; })}`;
		return html`<header class="page-head"><h2>${t('fleet.vulns.title')}</h2><p class="lede">${t('fleet.vulns.lede')}</p></header>
			<div class="filters">${toggle('kev', t('fleet.filter.kev'))}${toggle('fix', t('fleet.filter.fix'))}${[0, 1, 2, 3].map(i => { const n = { ...q, sev: q.sev === String(i) ? undefined : String(i) }; return html`<a class="toggle" href="#/vulns${qs(n)}" aria-pressed="${String(q.sev === String(i))}">${glyph(i)}${K.word(c, i)}</a>`; })}<span class="muted">${t('fleet.vulns.count', { n: list.length })}</span></div>
			<div class="card tablewrap"><table class="t"><thead><tr><th>${t('fleet.col.sev')}</th><th>${t('fleet.col.id')}</th><th>${t('fleet.col.package')}</th><th>${t('fleet.col.fixed')}</th><th>${t('fleet.col.affected')}</th><th>${t('fleet.col.group')}</th></tr></thead><tbody>
			${shown.map(v => { const p = d.P[v.pkg]; return html`<tr><td class="nowrap">${K.sev(c, v.sev, v.cvss)} ${v.kev ? K.kevPill(c) : ''}</td>
				<td class="mono"><details><summary>${v.id}</summary>${byGroupHosts(v.hosts, i => html`<span class="muted">${versionOf(p, i)}</span>`)}</details></td>
				<td>${p.name}<div class="muted">${x.label(p.distro)}</div></td><td class="mono">${v.fix >= 0 ? p.ladder[v.fix] : html`<span class="muted">${t('fleet.vulns.noFix')}</span>`}</td>
				<td>${K.ratio(c, v.hosts.length, v.of, v.fix >= 0 ? 's' + v.sev : 'rest', t('fleet.col.affected'))}</td><td>${byTag(x, v.hosts).map(([g, n]) => html`<span class="tag">${n} ${g}</span> `)}</td></tr>`; })}</tbody></table></div>
			${list.length > shown.length ? html`<p class="mt"><a class="btn" href="#/vulns${qs({ ...q, all: 1 })}">${t('fleet.vulns.more', { n: list.length - shown.length })}</a></p>` : ''}`;
	}
	function hostsPage(fleet, x, q) {
		const { c, t, d } = x;
		let list = [...d.H];
		if (q.tag) list = list.filter(h => d.groupKey(h) === q.tag || h.tags.includes(q.tag));
		if (q.q) list = list.filter(h => h.name.includes(q.q));
		const order = h => (h.check === 'failed' ? 0 : h.check === 'incomplete' ? 1 : h.stale ? 2 : 3);
		list.sort((a, b) => order(a) - order(b) || b.kev - a.kev || b.lag - a.lag || b.sev[0] - a.sev[0] || a.name.localeCompare(b.name));
		return html`<header class="page-head"><h2>${t('fleet.hosts.title')}</h2><p class="lede">${t('fleet.hosts.lede')}</p></header>
			<div class="filters"><a class="toggle" href="#/hosts" aria-pressed="${String(!q.tag)}">${t('fleet.filter.all')} <span class="n">${d.H.length}</span></a>${d.groups.map(g => html`<a class="toggle" href="#/hosts${qs({ tag: g.key })}" aria-pressed="${String(q.tag === g.key)}">${g.key} <span class="n">${g.hosts.length}</span></a>`)}</div>
			<div class="card tablewrap"><table class="t"><thead><tr><th>${t('fleet.col.host')}</th><th>${t('fleet.col.tags')}</th><th>${t('fleet.col.distro')}</th><th>${t('fleet.col.check')}</th><th>${t('fleet.col.inventory')}</th><th>${t('fleet.col.vulns')}</th><th class="r">${t('fleet.col.kev')}</th><th class="r">${t('fleet.col.lag')}</th></tr></thead><tbody>
			${list.map(h => html`<tr><td class="mono"><b>${h.name}</b></td><td>${h.tags.map(g => html`<span class="tag">${g}</span> `)}</td><td>${distroCell(x, h.distro)}</td>
				<td>${h.check === 'complete' ? html`<span class="state-dot">${icon('check', 14)}${t('fleet.check.complete')}</span>${h.notAssessed ? html` <span class="chip">${icon('warn', 13)}${t('fleet.notAssessed')}</span>` : ''}` : html`<span class="chip fail">${icon('warn', 13)}${t('fleet.check.' + h.check)}</span>${h.failure ? html`<div class="muted">${h.failure}</div>` : ''}`}</td>
				<td class="${h.stale ? 'old' : ''}">${age(x, h)}${h.stale ? ' — ' + t('fleet.stale') : ''}</td><td>${h.readable ? K.sevCounts(c, h.sev) : html`<span class="muted">${t('fleet.noData')}</span>`}</td><td class="r">${h.kev ? K.kevCount(c, h.kev) : '0'}</td><td class="r">${h.lag ? html`<a href="#/drift${qs({ host: h.name })}">${h.lag}</a>` : '0'}</td></tr>`)}</tbody></table></div>`;
	}
	function driftPage(fleet, x, q) {
		const { c, t, d } = x;
		let list = d.drift;
		if (q.q) list = list.filter(p => p.name === q.q);
		if (q.host) { const i = d.H.findIndex(h => h.name === q.host); list = list.filter(p => p.lagging.includes(i)); }
		const sections = Object.entries(fleet.distros).map(([key, info]) => { const rows = list.filter(p => p.distro === key); return rows.length ? html`<section class="section"><div class="section-head"><h3>${info.label}</h3><span class="hint">${t('fleet.drift.hint', { hosts: info.hosts.length, n: rows.length })}</span></div>
			<div class="card tablewrap"><table class="t"><thead><tr><th>${t('fleet.col.package')}</th><th>${t('fleet.col.peers')}</th><th>${t('fleet.col.level')}</th><th>${t('fleet.col.lagging')}</th><th>${t('fleet.col.gain')}</th></tr></thead><tbody>
			${rows.map(p => { const worst = p.gain.length ? Math.min(...p.gain.map(v => v.sev)) : 4, kev = p.gain.filter(v => v.kev); return html`<tr><td><b>${p.name}</b></td><td class="mono">${p.ladder[p.ref]}</td><td>${K.ratio(c, p.known - p.lagging.length, p.known, 'ok', t('fleet.col.level'))}</td>
				<td>${hostList(x, p.lagging, i => html`<span class="muted">${versionOf(p, i)}</span>`)}</td><td class="nowrap">${p.gain.length ? html`${K.pill(c, worst)} ${c.n(p.gain.length)} CVE ${kev.length ? K.kevPill(c) : ''}` : html`<span class="muted">${t('fleet.drift.noGain')}</span>`}</td></tr>`; })}</tbody></table></div></section>` : ''; });
		return html`<header class="page-head"><h2>${t('fleet.drift.title')}</h2><p class="lede">${t('fleet.drift.lede')}</p></header>
			${q.q || q.host ? html`<div class="filters"><a class="toggle" href="#/drift" aria-pressed="true">${q.q || q.host} ×</a></div>` : ''}
			${list.length ? sections : html`<p class="muted">${t('fleet.drift.none')}</p>`}`;
	}
	function dispatchPage(fleet, x) {
		const { c, t, d } = x;
		const blocks = d.groups.map(g => ({ g, items: D.workOf(fleet, d, g) })).filter(b => b.items.length);
		return html`<header class="page-head"><h2>${t('fleet.dispatch.title')}</h2><p class="lede">${t('fleet.dispatch.lede')}</p></header>
			${blocks.length ? blocks.map(({ g, items }) => { const hosts = new Set(items.flatMap(i => i.hosts)), cves = new Set(items.flatMap(i => i.gain.map(v => v.id))), kev = new Set(items.flatMap(i => i.gain.filter(v => v.kev).map(v => v.id)));
				return html`<section class="card pkg"><div class="pkg-head"><span class="kind">${icon('hosts', 17)}</span><div class="ttl"><h3>${g.key}</h3><div class="where">${t('fleet.dispatch.where', { distro: g.distros.map(x.label).join(', '), hosts: t('fleet.n.hostsOf', { n: hosts.size, of: g.hosts.length }), packages: t('fleet.n.packages', { n: items.length }), cves: t('fleet.n.cves', { n: cves.size }) })} ${kev.size ? K.kevCount(c, kev.size) : ''}</div></div>
					<label class="assign no-print">${icon('user', 14)}<span class="sr">${t('fleet.dispatch.assign')}</span><input type="text" data-assign="${g.key}" value="${x.assign[g.key] || ''}" placeholder="${t('fleet.dispatch.placeholder')}"></label>
					<button type="button" class="btn small" data-handover="ticket" data-group="${g.key}">${t('fleet.ticket')}</button><button type="button" class="btn small" data-handover="prompt" data-group="${g.key}">${t('fleet.prompt')}</button></div>
					<div class="tablewrap"><table class="t"><thead><tr><th>${t('fleet.col.package')}</th><th>${t('fleet.col.installed')}</th><th>${t('fleet.col.peers')}</th><th>${t('fleet.col.host')}</th><th>${t('fleet.col.gain')}</th></tr></thead><tbody>
					${items.map(i => { const worst = i.gain.length ? Math.min(...i.gain.map(v => v.sev)) : 4; return html`<tr><td><b>${i.p.name}</b></td><td class="mono">${i.from.join(', ')}</td><td class="mono">${i.to}</td><td>${hostList(x, i.hosts)}</td><td class="nowrap">${i.gain.length ? html`${K.pill(c, worst)} ${i.gain.length} ${i.gain.some(v => v.kev) ? K.kevPill(c) : ''}` : '—'}</td></tr>`; })}</tbody></table></div></section>`; })
				: html`<p class="muted">${t('fleet.dispatch.none')}</p>`}
			<p class="muted mt">${t('fleet.dispatch.local')}</p>`;
	}

	/** Ticket (Markdown) or agent prompt (short: goal, facts the agent cannot know, how to verify) of a group. */
	function handover(fleet, groupKey, kind, ctx = {}) {
		const x = context(fleet, ctx), { t, d } = x, g = d.groups.find(gr => gr.key === groupKey);
		if (!g) return '';
		const items = D.workOf(fleet, d, g);
		const fence = s => '`' + String(s).replace(/[`\r\n]/g, "'") + '`';
		const cell = s => String(s).replace(/[|\r\n]/g, ' ');
		const hosts = [...new Set(items.flatMap(i => i.hosts))].map(i => d.H[i].name).sort();
		const cves = new Set(items.flatMap(i => i.gain.map(v => v.id))), kev = [...new Set(items.flatMap(i => i.gain.filter(v => v.kev).map(v => v.id)))];
		const rows = items.map(i => `| ${fence(i.p.name)} | ${i.from.map(fence).join(', ')} | ${fence(i.to)} | ${cell(i.hosts.map(h => d.H[h].name).join(', '))} | ${i.gain.length}${i.gain.some(v => v.kev) ? ' (KEV)' : ''} |`);
		const table = [`| ${t('fleet.col.package')} | ${t('fleet.col.installed')} | ${t('fleet.col.peers')} | ${t('fleet.col.host')} | CVE |`, '| --- | --- | --- | --- | --- |', ...rows];
		const distro = g.distros.map(x.label).join(', '), date = x.c.day(fleet.generatedAt), tags = g.tags.join(' ');
		const eol = g.distros.map(k => ({ k, e: x.eolOf(k) })).filter(z => z.e && z.e.state === 'eol' && z.e.date);
		if (kind === 'prompt') return [t('fleet.prompt.goal', { group: fence(g.key), distro }), '',
			t('fleet.prompt.facts', { tool: fleet.tool || '', date, hosts: t('fleet.eol.hosts', { n: hosts.length }), cves: t('fleet.n.cves', { n: cves.size }) }) + (kev.length ? ' ' + t('fleet.prompt.kev', { ids: kev.join(', ') }) : ''), ...table, '',
			...eol.map(z => t('fleet.prompt.eol', { distro: x.label(z.k), date: z.e.date })), ...(eol.length ? [''] : []),
			t('fleet.prompt.verify', { tags }), t('fleet.prompt.report')].join('\n');
		return [`## ${t('fleet.ticket.title', { group: g.key, packages: t('fleet.n.packages', { n: items.length }), hosts: t('fleet.eol.hosts', { n: hosts.length }) })}`, '',
			`- **${t('fleet.ticket.group')}**${x.c.colon}${fence(g.key)} (${distro})`, `- **${t('fleet.ticket.owner')}**${x.c.colon}${cell(x.assign[g.key] || t('fleet.ticket.unassigned'))}`,
			`- **${t('fleet.ticket.fixes')}**${x.c.colon}${t('fleet.n.cves', { n: cves.size })}${kev.length ? ` — ${t('fleet.ticket.kev')}${x.c.colon}${kev.join(', ')}` : ''}`, `- **${t('fleet.ticket.hosts')}**${x.c.colon}${hosts.join(', ')}`, '', ...table, '',
			`### ${t('fleet.ticket.verify')}`, '', t('fleet.ticket.verify.body', { tags }), '', `_${t('fleet.ticket.source', { tool: fleet.tool || '', date })}_`].join('\n');
	}

	/** The page: header, the views' tabs, the view of the route. */
	function render(fleet, route, ctx = {}) {
		const x = context(fleet, ctx), { t, c } = x, brand = ctx.brand || {};
		const name = route.name || '';
		const view = { '': () => overview(fleet, x), vulns: () => vulnsPage(fleet, x, route.query || {}), hosts: () => hostsPage(fleet, x, route.query || {}), drift: () => driftPage(fleet, x, route.query || {}), dispatch: () => dispatchPage(fleet, x) }[name] || (() => overview(fleet, x));
		return html`<header class="fleet-top">${K.logo(brand) || html`<span class="kind">${icon('hosts', 18)}</span>`}
				<div><p class="eyebrow"><span class="brand-name">${K.brandName(brand)}</span> · ${t('fleet.eyebrow')} · ${c.date(fleet.generatedAt)}</p><h1>${fleet.title}</h1>
				<p class="lede">${t('fleet.lede', { hosts: fleet.hosts.length, distros: Object.keys(fleet.distros).length, days: fleet.staleAfterDays })}</p></div></header>
			<nav class="tabs no-print" aria-label="${t('fleet.nav')}">${NAV.map(([k, ico, key]) => html`<a href="#/${k}"${name === k ? new Raw(' aria-current="page"') : ''}>${icon(ico, 15)}${t(key)}${k === 'hosts' ? html` <span class="n">${fleet.hosts.length}</span>` : k === 'drift' ? html` <span class="n">${x.d.drift.length}</span>` : ''}</a>`)}</nav>
			<main id="vv-page" tabindex="-1">${view()}</main>
			<footer class="colophon">vigievuln-fleet-model/1 · VigieVuln ${fleet.tool || ''}${brand.footer ? html` · ${brand.footer}` : ''}</footer>`;
	}

	return { render, handover, parseRoute, qs, NAV, esc };
});
