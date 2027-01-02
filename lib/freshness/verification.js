'use strict';
/**
 * The verification of one scan: which units were checked, by which source and when, which were not,
 * where and why (findings.json `verification`, schema vigievuln-verification/1).
 *
 * The rule (CLAUDE.md, docs/USAGE.md "Freshness and completeness"): every (source, unit) to check
 * carries the date of its last successful check. A unit is checked when any of its required sources
 * (lib/freshness/requirements.js) has a check that counts under the run's policy
 * (lib/freshness/policy.js). The report is complete when every unit to check is checked, and it then
 * gives one date, the oldest counting check; otherwise it is partial and says how many units were not
 * checked, where and why. A unit no source can check (unknown version, private, no source for its kind,
 * a source excluded by option) is "not checkable": it never makes a report partial. Age never removes a
 * result: it only decides whether a check counts.
 *
 * Pure: the scan passes what it recorded; nothing here reads the cache or the network.
 */
const P = require('./policy');
const R = require('./requirements');

const iso = at => Number.isFinite(at) && at > 1 ? new Date(at).toISOString() : null;
const day = at => iso(at)?.slice(0, 10) || null;
// When several causes explain a source's silence, the one the user can act on first.
const CAUSE_RANK = ['time-budget', 'source-refused', 'source-unreachable', 'not-saved'];
const rank = cause => { const i = CAUSE_RANK.indexOf(cause); return i < 0 ? CAUSE_RANK.length : i; };

/**
 * → the verification block.
 *   units      [{id, kind, ecosystem, scope, name, version, artifactTargetId?, checks: {source: at|null}, exempt?}]
 *   scopes     [{source, at|null, units?}]: checks of a whole data set (KEV, EPSS, the CVE list…)
 *   events     [{source, cause, artifactTargetId?, detail?}]: a source that did not answer, and why
 *   failures   [{cause: 'unreadable'|'error'|'time-budget', artifactTargetId?, detail, items?}]: what VigieVuln could not read or do
 *   cves       {ids: [...], kev: 'checked'|'excluded'|null, rating: {unverified: [ids], cause}}
 *   targetName id → name of a target (null id: the scanned project)
 *   runStart   when the scan began: a check obtained since then counts whatever the limit (a limit of 0
 *              included, `--freshness strict --refresh-after 0`); null: every check is judged by its age
 */
function buildVerification({ policy = P.current(), units = [], scopes = [], events = [], failures = [], targetChecks = null, cves = null, targetName = () => null,
	archive = null, inventory = null, offline = false, now = Date.now(), runStart = null } = {}) {
	// A check obtained during the run always counts (lib/freshness/policy.js); the others are judged by their age.
	const decide = (source, at) => Number.isFinite(runStart) && Number.isFinite(at) && at >= runStart && at <= now + 5 * 60e3
		? { ...P.decide(policy, source, at, now), counts: true, expired: false } : P.decide(policy, source, at, now);
	const evaluated = [], groups = new Map(), notCheckable = new Map(), perSource = new Map(), targets = new Map();
	const sourceRow = (id, role) => {
		if (!perSource.has(id)) perSource.set(id, { id, role, units: 0, oldest: null, newest: null, notAnswered: null });
		const row = perSource.get(id);
		if (role === 'required') row.role = 'required';
		return row;
	};
	const targetRow = id => {
		const key = id || null;
		if (!targets.has(key)) targets.set(key, { id: key, name: targetName(key) || null, total: 0, verified: 0, unverified: 0, notCheckable: 0, asOf: null });
		return targets.get(key);
	};
	const eventFor = (sources, target) => events.filter(e => (e.source === '*' || sources.includes(R.sourceOf(e.source))) && (!e.artifactTargetId || !target || e.artifactTargetId === target))
		.sort((a, b) => rank(a.cause) - rank(b.cause))[0] || null;
	const addGroup = (key, make, item) => {
		if (!groups.has(key)) groups.set(key, { ...make, count: 0, items: [], targets: [] });
		const g = groups.get(key);
		g.count++;
		if (item != null) g.items.push(item);
		return g;
	};
	let oldest = null, oldestSource = null;
	const countedBySource = new Map();
	const counted = (at, source) => {
		if (!Number.isFinite(at)) return;
		if (oldest == null || at < oldest) { oldest = at; oldestSource = source; }
		const r = countedBySource.get(source) || { min: at, max: at };
		countedBySource.set(source, { min: Math.min(r.min, at), max: Math.max(r.max, at) });
	};

	for (const u of units) {
		const target = u.artifactTargetId || null, t = targetRow(target);
		const checks = Object.fromEntries(Object.entries(u.checks || {}).map(([s, at]) => [s, Number.isFinite(at) && at > 1 ? at : null]));
		const out = { id: u.id, kind: u.kind, ...(u.ecosystem && u.ecosystem !== u.kind ? { ecosystem: u.ecosystem } : {}), ...(u.purl ? { purl: u.purl } : {}), ...(target ? { artifactTargetId: target } : {}), checks: Object.fromEntries(Object.entries(checks).map(([s, at]) => [s, iso(at)])) };
		const req = R.requirement(u.kind);
		const exempt = u.exempt || (!req ? 'no-source' : null);
		if (exempt) {
			const reason = R.notCheckableReason(exempt);
			const n = notCheckable.get(reason) || { reason, count: 0, items: [] };
			n.count++; n.items.push(u.id); notCheckable.set(reason, n);
			t.notCheckable++;
			evaluated.push({ ...out, state: 'not-checkable', reason });
			continue;
		}
		t.total++;
		for (const [s, at] of Object.entries(checks)) {
			const row = sourceRow(R.sourceOf(s), R.roleOf(u.kind, s));
			row.units++;
			if (at != null) { row.oldest = row.oldest == null ? at : Math.min(row.oldest, at); row.newest = row.newest == null ? at : Math.max(row.newest, at); }
		}
		// The unit's date: the newest of the required sources whose check counts. An undated check made
		// by a lane that does not date its answers counts, without a date.
		let best = null, by = null, expired = null;
		for (const [s, at] of Object.entries(checks)) {
			if (!R.satisfies(u.kind, s)) continue;
			if (at == null) { if (!by) by = R.sourceOf(s); continue; }
			const d = decide(R.sourceOf(s), at);
			if (d.counts) { if (best == null || at > best) { best = at; by = R.sourceOf(s); } }
			else if (d.expired && (!expired || at > expired.at)) expired = { at, source: R.sourceOf(s), explicit: d.explicit, limit: d.limit };
		}
		if (by) {
			t.verified++;
			if (best != null) { counted(best, by); t.asOf = t.asOf == null ? best : Math.min(t.asOf, best); }
			evaluated.push({ ...out, state: 'verified', by, ...(best != null ? { at: iso(best) } : {}) });
			continue;
		}
		t.unverified++;
		if (expired) { t.expired = (t.expired || 0) + 1; t.since = t.since == null ? expired.at : Math.min(t.since, expired.at); }
		const required = req.anyOf;
		let cause, source = required[0], since = null, limit = null, explicit = false;
		if (expired) { cause = 'expired'; source = expired.source; since = expired.at; limit = expired.limit; explicit = expired.explicit; }
		else {
			const e = eventFor(required, target);
			cause = e?.cause || (offline || !policy.network ? 'not-saved' : 'source-unreachable');
			if (e && e.source !== '*') source = R.sourceOf(e.source);
		}
		const g = addGroup(JSON.stringify([cause, source, u.scope || u.kind, target, explicit]),
			{ unit: 'package', cause, source, scope: u.scope || u.kind, artifactTargetId: target, ...(cause === 'expired' ? { limit: P.formatDuration(limit), explicit } : {}) }, u.id);
		if (since != null) g.since = g.since == null ? iso(since) : [g.since, iso(since)].sort()[0];
		evaluated.push({ ...out, state: 'unverified', cause, ...(since != null ? { lastCheckAt: iso(since) } : {}) });
	}

	// Exploitation of the CVEs found: KEV, one check of the whole catalogue (decision E: KEV named when it is the late one).
	const exploitation = { required: 0, verified: 0 };
	const cveIds = [...new Set(cves?.ids || [])].sort();
	if (cveIds.length) {
		const kev = scopes.find(s => R.sourceOf(s.source) === 'kev');
		if (cves.kev === 'excluded') {
			notCheckable.set('excluded-exploitation', { reason: 'excluded', unit: 'cve', aspect: 'exploitation', count: cveIds.length, items: cveIds });
		} else {
			exploitation.required = cveIds.length;
			const d = kev && Number.isFinite(kev.at) ? decide('kev', kev.at) : null;
			const row = sourceRow('kev', 'required'); row.units = cveIds.length;
			if (kev && Number.isFinite(kev.at)) { row.oldest = kev.at; row.newest = kev.at; }
			if (d?.counts || (kev && kev.at == null && kev.answered)) { exploitation.verified = cveIds.length; if (d?.counts) counted(kev.at, 'kev'); }
			else {
				const e = eventFor(['kev'], null);
				const cause = d?.expired ? 'expired' : e?.cause || (offline || !policy.network ? 'not-saved' : 'source-unreachable');
				groups.set('kev', { unit: 'cve', aspect: 'exploitation', cause, source: 'kev', scope: null, artifactTargetId: null, count: cveIds.length, items: cveIds, targets: [],
					...(d?.expired ? { since: iso(kev.at), limit: P.formatDuration(d.limit), explicit: d.explicit } : {}) });
				row.notAnswered = cause;
			}
		}
		// Rating: one origin suffices (NVD, EUVD, the CVE record's own metrics, the advisory's own rating).
		const unrated = [...new Set(cves.rating?.unverified || [])].sort();
		if (unrated.length) groups.set('rating', { unit: 'cve', aspect: 'rating', cause: cves.rating.cause || (offline ? 'not-saved' : 'source-unreachable'),
			source: 'nvd', scope: null, artifactTargetId: null, count: unrated.length, items: unrated, targets: [] });
	}
	// Complementary data sets checked as a whole (EPSS, the CVE list…): dated in the table, never in the headline.
	for (const s of scopes) {
		const id = R.sourceOf(s.source);
		if (id === 'kev') continue;
		const row = sourceRow(id, 'complementary');
		if (Number.isFinite(s.at)) { row.oldest = row.oldest == null ? s.at : Math.min(row.oldest, s.at); row.newest = row.newest == null ? s.at : Math.max(row.newest, s.at); }
		if (s.units) row.units = Math.max(row.units, s.units);
	}
	for (const e of events) { const row = perSource.get(R.sourceOf(e.source)); if (row && !row.notAnswered) row.notAnswered = e.cause; }

	// What VigieVuln itself could not read or do: partial where it happened.
	for (const f of failures) {
		const key = JSON.stringify(['failure', f.cause, f.artifactTargetId || null]);
		if (!groups.has(key)) groups.set(key, { unit: 'check', cause: f.cause || 'error', source: f.source || null, scope: null, artifactTargetId: f.artifactTargetId || null, count: 0, items: [], targets: [] });
		const g = groups.get(key);
		// The same check said twice (its coverage entry and its warning) counts once.
		const items = (f.items?.length ? f.items : [f.detail].filter(Boolean)).filter(i => !g.items.includes(i));
		if (!items.length && g.count) continue;
		g.count += f.items?.length ? items.length : f.count || 1;
		g.items.push(...items);
		if (f.artifactTargetId) targetRow(f.artifactTargetId).failed = true;
	}
	// A complementary source with `note: true` that has no counting data at all, and was asked: one note.
	const complementaryNotDone = [];
	const kinds = new Set(evaluated.filter(u => u.state !== 'not-checkable').map(u => u.kind));
	if (exploitation.required) kinds.add('exploitation');
	const noted = new Set();
	for (const kind of kinds) for (const c of R.requirement(kind)?.complementary || []) {
		if (!c.note || noted.has(c.source)) continue;
		const row = perSource.get(c.source);
		const failed = events.some(e => R.sourceOf(e.source) === c.source);
		const scope = scopes.find(s => R.sourceOf(s.source) === c.source);
		const counts = row && (row.newest != null && decide(c.source, row.newest).counts);
		if (!counts && (failed || (scope && !scope.answered && scope.at == null))) { noted.add(c.source); complementaryNotDone.push({ source: c.source, cause: events.find(e => R.sourceOf(e.source) === c.source)?.cause || 'not-saved' }); }
	}

	// The checks of a whole target (Android) date the report like those of its packages, and are judged by the same policy.
	for (const c of targetChecks?.dates || []) {
		const d = decide(c.source, c.at);
		if (d.counts) { counted(c.at, c.source); continue; }
		groups.set(['target-check', c.target, c.source].join('|'), { unit: 'check', cause: 'expired', source: c.source, scope: null, artifactTargetId: c.target || null, count: 1, items: [c.label],
			since: iso(c.at), limit: P.formatDuration(d.limit), explicit: d.explicit });
		if (c.target) targetRow(c.target).failed = true;
	}
	const list = [...groups.values()].map(g => ({ ...g, targets: g.artifactTargetId ? [targetName(g.artifactTargetId) || g.artifactTargetId] : [] }));
	const unverifiedUnits = evaluated.filter(u => u.state === 'unverified').length;
	const verifiedUnits = evaluated.filter(u => u.state === 'verified').length;
	const total = verifiedUnits + unverifiedUnits;
	const partial = list.length > 0;
	// A target whose every check is past the user's own limit was checked: its results are given, dated ('beyond-limit').
	for (const t of targets.values()) t.state = t.unverified || t.failed || list.some(g => g.artifactTargetId === t.id)
		? (t.verified || !t.total ? 'partial' : !t.failed && t.expired === t.unverified ? 'beyond-limit' : 'none') : 'complete';
	// The source that fixes the date is named only when it is the late one: all its counting checks are
	// of an earlier day than every other source's.
	const own = countedBySource.get(oldestSource), others = [...countedBySource].filter(([k]) => k !== oldestSource).map(([, r]) => r.min);
	const lateSource = own && others.length && day(own.max) < day(Math.min(...others)) ? oldestSource : null;
	return {
		schema: 'vigievuln-verification/1',
		state: partial ? 'partial' : 'complete',
		asOf: iso(oldest),
		// The source that fixes the date, named only when the other checks are more recent.
		asOfSource: lateSource,
		checkedAt: iso(now),
		policy: P.describe(policy),
		coordinates: { total, verified: verifiedUnits, unverified: unverifiedUnits, notCheckable: [...notCheckable.values()].filter(n => n.unit !== 'cve').reduce((s, n) => s + n.count, 0) },
		...(exploitation.required ? { exploitation } : {}),
		// Nothing at all could be checked: the report is written, the exit code is 2 (decision D).
		// A unit whose only checks are past the user's own limit was checked: its results are given (not "nothing").
		nothingChecked: total === 0 ? targetChecks?.asked > 0 && !targetChecks.done : verifiedUnits === 0 && !evaluated.some(u => u.state === 'unverified' && u.cause === 'expired'),
		sources: [...perSource.values()].sort((a, b) => (a.role === b.role ? 0 : a.role === 'required' ? -1 : 1) || a.id.localeCompare(b.id))
			.map(r => ({ id: r.id, role: r.role, units: r.units, asOf: iso(r.oldest), newest: iso(r.newest), ...(r.notAnswered ? { notAnswered: r.notAnswered } : {}) })),
		unverified: list,
		complementaryNotDone,
		notCheckable: [...notCheckable.values()],
		targets: [...targets.values()].map(t => ({ id: t.id, name: t.name, state: t.state, asOf: iso(t.asOf), total: t.total, verified: t.verified, unverified: t.unverified, notCheckable: t.notCheckable,
			...(t.state === 'beyond-limit' ? { since: iso(t.since) } : {}) })),
		units: evaluated,
		// The imported archive the data comes from: named only when no counting check is more recent than it.
		archive: archive?.createdAt && Number.isFinite(Date.parse(archive.createdAt)) && (oldest == null || Date.parse(archive.createdAt) >= oldest) ? { createdAt: archive.createdAt } : null,
		inventory: inventoryAge(inventory, policy, now),
	};
}

// The collection a system scan of an inventory rests on: its date, and whether it is older than the inventory
// family's max-age (30 d, or `--max-age inventory=<n>d`, whatever the strategy). A limit of what was assessed,
// said after the statement; never a cause of a partial report.
function inventoryAge(inventory, policy, now) {
	const at = Date.parse(inventory?.collectedAt || '');
	if (!Number.isFinite(at)) return null;
	const d = P.durations(policy, 'inventory'), limit = d.explicit ? d.maxAge : P.FAMILIES.inventory.maxAge;
	return { collectedAt: new Date(at).toISOString(), maxAge: P.formatDuration(limit), ...(Number.isFinite(limit) && now - at > limit ? { older: true } : {}) };
}

/** The verification without its proof layer: what an alert, a status page or a watch state carries. */
function summaryOf(v) {
	if (!v) return null;
	return { state: v.state, asOf: v.asOf, asOfSource: v.asOfSource || null, coordinates: v.coordinates, ...(v.exploitation ? { exploitation: v.exploitation } : {}),
		nothingChecked: !!v.nothingChecked,
		unverified: (v.unverified || []).map(({ items, ...g }) => g), complementaryNotDone: v.complementaryNotDone || [],
		notCheckable: (v.notCheckable || []).map(({ items, ...n }) => n), archive: v.archive || null, inventory: v.inventory || null };
}

/** Several verifications of one report (the project and its images) as one. */
function mergeVerifications(list) {
	const parts = list.filter(Boolean);
	if (parts.length <= 1) return parts[0] || null;
	throw new Error('mergeVerifications: build one verification from all units instead');
}

/** Is the report of this verification complete? A document without the block is read as it says (summary.complete). */
const isComplete = doc => doc?.verification ? doc.verification.state === 'complete' : doc?.summary?.complete ?? doc?.summary?.scanReliable !== false;

module.exports = { buildVerification, mergeVerifications, summaryOf, isComplete, CAUSE_RANK };
