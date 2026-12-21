/* lib/reports/fleet/runtime.js — the fleet page's script: hash navigation between the five views,
   the hand-over dialog (ticket or agent prompt of a group, shown before copying; nothing is sent), and
   the owners of the groups, kept in this browser only (localStorage, memory when it is refused). */
(function () {
	'use strict';
	const V = window.VVFleetView, K = window.VVKit;
	const $ = s => document.querySelector(s);
	const fleet = JSON.parse($('#vv-fleet').textContent), config = JSON.parse($('#vv-config').textContent);
	const t = K.makeT(config.lang).t, key = 'vv-fleet:' + fleet.id;
	let assign = {};
	try { assign = JSON.parse(localStorage.getItem(key) || '{}').assign || {}; } catch { /* memory only */ }
	const save = () => { try { localStorage.setItem(key, JSON.stringify({ assign })); } catch { /* memory only */ } };
	function draw() {
		$('#vv-fleet-page').innerHTML = V.render(fleet, V.parseRoute(location.hash), { lang: config.lang, brand: config.brand, assign }).toString();
	}
	document.addEventListener('change', e => {
		const k = e.target.dataset && e.target.dataset.assign;
		if (k == null) return;
		const v = e.target.value.trim().slice(0, 80);
		if (v) assign[k] = v; else delete assign[k];
		save();
	});
	document.addEventListener('click', e => {
		const b = e.target.closest('[data-handover], [data-act]');
		if (!b) return;
		const dialog = $('#vv-dialog');
		if (b.dataset.act === 'close') { dialog.close(); return; }
		if (b.dataset.act === 'copy') {
			const text = $('#vv-dialog pre').textContent;
			(navigator.clipboard ? navigator.clipboard.writeText(text) : Promise.reject(new Error('no clipboard'))).then(() => { b.textContent = t('fleet.copied'); }, () => { const r = document.createRange(); r.selectNodeContents($('#vv-dialog pre')); const s = getSelection(); s.removeAllRanges(); s.addRange(r); });
			return;
		}
		const group = b.dataset.group, text = V.handover(fleet, group, b.dataset.handover, { lang: config.lang, assign });
		const esc = V.esc;
		dialog.innerHTML = `<div class="modal-head"><h2>${esc(t('fleet.handover.title', { group }))}</h2><button type="button" class="btn small ghost" data-act="close" aria-label="${esc(t('fleet.close'))}">×</button></div><pre tabindex="0">${esc(text)}</pre>
			<div class="modal-foot"><span class="note">${esc(t('fleet.handover.note'))}</span><button type="button" class="btn primary" data-act="copy">${esc(t('fleet.copy'))}</button></div>`;
		dialog.showModal();
	});
	window.addEventListener('hashchange', () => { draw(); const p = $('#vv-page'); if (p) p.focus(); window.scrollTo(0, 0); });
	draw();
})();
