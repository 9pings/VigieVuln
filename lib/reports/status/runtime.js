/* lib/reports/status/runtime.js — the status page's script: read status.json beside the page, draw,
   repeat. Read-only: no form, no setting, no credential; the page's policy only lets it read files of
   its own origin. Opened from disk, where nothing beside it can be read, it shows the snapshot written
   into the file and says so. A failed reading keeps the last dated state on screen, under a banner:
   a wall screen must not stay green on dead data. */
(function () {
	'use strict';
	const V = window.VVStatusView, K = window.VVKit;
	const root = document.getElementById('vv-status');
	const config = JSON.parse(document.getElementById('vv-config').textContent);
	const c = K.makeT(config.lang);
	const fromDisk = location.protocol === 'file:';
	const asked = Number(new URLSearchParams(location.search).get('refresh'));
	const every = Math.max(15, Math.min(3600, asked || config.refreshSeconds || 60));
	let data = JSON.parse(document.getElementById('vv-snapshot').textContent);
	let mode = fromDisk ? 'disk' : config.static ? 'static' : 'live', failures = 0, nextAt = 0, reads = 0;
	// From disk nothing refreshes: ages are those of the snapshot.
	const now = () => mode === 'disk' ? Date.parse(data.generatedAt) : Date.now();
	function draw() {
		const wall = location.hash === '#wall';
		document.documentElement.classList.toggle('wall-on', wall);
		root.className = 'solo status' + (wall ? ' wall' : '');
		root.innerHTML = V.render(data, { lang: config.lang, now: now(), mode: mode === 'static' && reads ? 'live' : mode, failures: mode === 'static' && !reads ? 0 : failures, every, brand: config.brand, title: config.title, fallbackTitle: config.fallbackTitle, foldFrom: config.foldFrom, fleetLinks: config.fleetLinks, fleetIndex: config.fleetIndex, wall }).toString();
	}
	function tick() {
		const next = document.getElementById('vv-next');
		if (next && (mode === 'live' || (mode === 'static' && reads))) next.textContent = c.t('page.next', { n: Math.max(0, Math.round((nextAt - Date.now()) / 1000)) });
		const age = document.getElementById('vv-age');
		if (age) age.textContent = c.ago(data.generatedAt, now());
	}
	async function refresh() {
		try {
			const response = await fetch(config.source + '?t=' + Date.now(), { cache: 'no-store', credentials: 'same-origin', redirect: 'error' });
			if (!response.ok) throw new Error('HTTP ' + response.status);
			const next = await response.json();
			if (!V.valid(next)) throw new Error('schema');
			data = next; failures = 0; reads++;
		} catch { failures++; }
		nextAt = Date.now() + every * 1000;
		draw(); tick();
		setTimeout(refresh, every * 1000);
	}
	window.addEventListener('hashchange', () => { draw(); tick(); });
	draw(); setInterval(tick, 1000);
	if (!fromDisk) { nextAt = Date.now(); refresh(); }
})();
