/* lib/reports/fleet/derive.js — the facts every fleet view reads, derived from the factorised model
   (lib/reports/fleet/model.js). Pure: runs in Node (tests, the page rendered into the file) and in
   the browser (the fleet page's script). */
(function (root, factory) {
	if (typeof module === 'object' && module.exports) module.exports = factory();
	else root.VVFleetDerive = factory();
})(typeof self !== 'undefined' ? self : this, function () {
	'use strict';
	/** The hosts (indexes) a vulnerability affects: stored, else below the fixing rung. */
	function affectedHosts(fleet, v) {
		if (v.on) return v.on;
		const p = fleet.packages[v.pkg], members = fleet.distros[p.distro].hosts;
		return members.filter((h, k) => p.rung[k] >= 0 && p.rung[k] < v.fix);
	}

	/**
	 * Facts every view reads: per host its severities, exploited, fixable, packages behind its peers,
	 * inventory age; per package the peers' reference (the rung most hosts of the distribution have
	 * reached, the highest on a tie), who lags behind it, and the advisories catching up fixes.
	 */
	function deriveFleet(fleet) {
		const now = Date.parse(fleet.now || fleet.generatedAt);
		const H = fleet.hosts.map((h, i) => ({ ...h, i, sev: [0, 0, 0, 0, 0], kev: 0, fixable: 0, lag: 0,
			ageDays: h.collectedAt ? (now - Date.parse(h.collectedAt)) / 86400e3 : null }));
		// Each host keeps its own limit (the maxAgeDays of its watch entry), else the fleet's.
		for (const h of H) h.stale = h.ageDays != null && h.ageDays > (h.maxAgeDays || fleet.staleAfterDays);
		const V = fleet.vulns.map(v => ({ ...v, hosts: affectedHosts(fleet, v), of: fleet.distros[fleet.packages[v.pkg].distro].hosts.length }));
		for (const v of V) for (const i of v.hosts) { H[i].sev[v.sev]++; if (v.kev) H[i].kev++; if (v.fix >= 0) H[i].fixable++; }
		const P = fleet.packages.map((p, index) => {
			const known = p.rung.filter(r => r >= 0), counts = new Map();
			for (const r of known) counts.set(r, (counts.get(r) || 0) + 1);
			const ref = known.length ? [...counts].sort((a, b) => b[1] - a[1] || b[0] - a[0])[0][0] : -1;
			const members = fleet.distros[p.distro].hosts;
			const lagging = members.filter((h, k) => p.rung[k] >= 0 && p.rung[k] < ref);
			const gain = V.filter(v => v.pkg === index && v.fix >= 0 && v.fix <= ref);
			return { ...p, index, ref, members, lagging, gain, known: known.length };
		});
		for (const p of P) for (const h of p.lagging) H[h].lag++;
		const groupKey = h => h.tags.join('/') || '—';
		const groups = [...new Set(H.map(groupKey))].map(key => ({ key, tags: key === '—' ? [] : key.split('/'), hosts: H.filter(h => groupKey(h) === key).map(h => h.i) }));
		for (const g of groups) g.distros = [...new Set(g.hosts.map(i => H[i].distro).filter(Boolean))];
		const worstGain = p => Math.min(4, ...p.gain.map(v => v.sev));
		const drift = P.filter(p => p.lagging.length).sort((a, b) => (b.gain.some(v => v.kev) - a.gain.some(v => v.kev)) || worstGain(a) - worstGain(b) || b.lagging.length - a.lagging.length || a.name.localeCompare(b.name));
		return { H, V, P, groups, drift, groupKey };
	}

	/** Per group: the package updates that bring its hosts behind level with their peers. */
	function workOf(fleet, d, group) {
		const items = [];
		for (const p of d.drift) {
			const hosts = p.lagging.filter(h => group.hosts.includes(h));
			if (!hosts.length) continue;
			items.push({ p, hosts, from: [...new Set(hosts.map(h => p.ladder[p.rung[p.members.indexOf(h)]]))], to: p.ladder[p.ref], gain: p.gain });
		}
		return items;
	}

	return { deriveFleet, affectedHosts, workOf };
});
