'use strict';
/**
 * lib/reports/delta/index.js — one model of what changed between two audits: vigievuln-delta/1.
 *
 * {
 *   schema: "vigievuln-delta/1", id, generator: "vigievuln <version>",
 *   entry:    { name, kind: "project"|"system", source, tags? },
 *   baseline: { generatedAt, tool, complete, severity: [critical, high, medium, low, unrated] } | null,
 *   current:  { generatedAt, tool, complete, incomplete: ["<what failed>"…], severity: [...] | null },
 *   level:    "kev"|"critical"|"high"|"medium"|"low"   (the level followed; events below it are kept, the alert drops them)
 *   summary:  { new, worse, fixAvailable, resolved, unchanged, unassessed, kev, maxSeverity },
 *   events:   [ { type: "new"|"worse"|"fix-available"|"resolved"|"check-failing"|"stale-inventory", id, aliases, package,
 *                 version, ecosystem, distribution, target, severity, score, kev, malicious, fixedIn, link, previous?, message? }
 *              | { type: "eol"|"eol-soon", product, cycle, since, moveTo, package, version, target, message } ]   (watch checks)
 *   unassessed: [ { …event fields, side: "baseline"|"current" } ]   one of the two audits cannot tell: never new, never resolved
 *   endOfLife:  [ { type: "eol"|"eol-soon"|"eol-unchanged", product, cycle, since, moveTo, package, version, target } ],
 *   other:    { eol, obsolete, outdated, licenses: { added, removed, unchanged } },
 *   collection?: { collectedAt, packagesAt },  report: "<path>"|null
 * }
 *
 * The event fields are those of vigievuln-watch-alert/1; the alert is a projection of the delta
 * (alertFromDelta): the events at or above the level followed, and the state of the check. The
 * classification reuses lib/findings/diff.js (added, removed, unassessed) and the keys of
 * lib/watch/compare.js (worse, fix-available); an incomplete current audit never announces anything
 * resolved, an incomplete baseline never announces anything new. Pure.
 */
const crypto = require('node:crypto');
const { diffFindings, isProductionCve } = require('../../findings/diff');

const SEV = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'];
const rank = s => { const i = SEV.indexOf(String(s || 'UNKNOWN').toUpperCase()); return i < 0 ? 4 : i; };
const LEVELS = ['kev', 'critical', 'high', 'medium', 'low'];
// An event is at the level followed when its severity reaches it; known exploited and malicious are at every level.
// At `low`, every finding, the unrated ones included (as lib/watch/compare.js).
const atLevel = (e, level) => !!(e.kev || e.malicious) || level === 'low' || (level !== 'kev' && rank(e.severity) <= ({ critical: 0, high: 1, medium: 2, low: 3 })[level]);
// Events about the watch itself, not about a finding.
const NOTICES = ['resolved', 'check-failing', 'stale-inventory'];
// End-of-life events of a watch check (lib/watch/compare.js eolEvents): about a component's life, not a finding; at every level.
const EOL_TYPES = ['eol', 'eol-soon'];
const isFinding = e => !NOTICES.includes(e.type) && !EOL_TYPES.includes(e.type);
/**
 * How every channel counts an alert (subject, body, Slack, ntfy, terminal, summary of the JSON): an
 * alert is an event that calls for attention, at or above the level followed (new, worse, fix
 * available, end of life, a check failing, an inventory too old); what was resolved is counted apart.
 */
function alertCounts(events) {
	const resolved = (events || []).filter(e => e.type === 'resolved').length;
	return { alerts: (events || []).length - resolved, resolved };
}
const TYPE_ORDER = { 'check-failing': 0, 'stale-inventory': 1, eol: 2, 'eol-soon': 3, new: 4, worse: 5, 'fix-available': 6, resolved: 7 };
const DAY = 86400000;

function generator() { return `vigievuln ${require('../../../package.json').version}`; }

// The open findings of a document by severity, counted as the watch follows them: one per target, advisory and
// package (a distribution's source package), the platforms of one image once, at the worst severity seen.
function severityCounts(doc) {
	const c = [0, 0, 0, 0, 0];
	if (!doc) return c;
	const compare = require('../../watch/compare'), roles = compare.platformRoles(doc), worst = new Map();
	for (const f of compare.openFindings(doc).open.values()) {
		const key = compare.platformKey(f.key, roles), r = rank(f.severity);
		if (!worst.has(key) || r < worst.get(key)) worst.set(key, r);
	}
	for (const r of worst.values()) c[r]++;
	return c;
}

// Complete only when the document says so: a document that does not (another tool, a hand-made one) settles
// nothing (no resolved, no new), never a clean comparison from missing evidence.
function completeOf(doc) { return doc?.verification ? doc.verification.state === 'complete' : doc?.summary?.complete ?? doc?.summary?.scanReliable === true; }
function failuresOf(doc) {
	const reliability = require('../../scan/reliability');
	return [...new Set((doc?.warnings || []).filter(w => w.kind === 'failure' || reliability.isBlocking(w)).map(w => String(w.message || w.type || 'failure')))];
}

/** One delta of two findings documents (fad-findings/1). */
function buildDelta(baseline, current, { level = 'high', entry = null, eolSoonDays = 90, report = null, now = null } = {}) {
	if (!LEVELS.includes(level)) throw new Error('invalid alert level');
	const compare = require('../../watch/compare');
	const d = diffFindings(baseline || {}, current || {});
	const baselineComplete = !!baseline && completeOf(baseline), currentComplete = completeOf(current);
	const before = compare.openFindings(baseline || { cve: [] }), after = compare.openFindings(current || { cve: [] });
	const targets = { before: compare.targetKeys(baseline), after: compare.targetKeys(current) };
	const keyOf = (f, side) => compare.findingKey(f, targets[side]);
	// One event per key (target, advisory, package): two manifests of one package version are one change.
	const events = [], unassessed = [], seen = new Set();
	const push = (list, type, record, extra = {}) => {
		const id = type + '\u0000' + record.key;
		if (seen.has(id)) return;
		seen.add(id);
		const { key, ...fields } = record;
		list.push({ type, ...fields, ...extra, _key: key });
	};
	// A source finding is placed by its first manifest; an image or system finding by its target's label.
	const recordOf = (f, side) => { const r = (side === 'before' ? before : after).open.get(keyOf(f, side)); return r && !r.target && !f.dep?.artifactTargetId ? { ...r, target: (f.dep?.manifestPaths || [])[0] || null } : r; };
	for (const f of d.cve.added.filter(isProductionCve)) {
		const r = recordOf(f, 'after'); if (!r) continue;
		// The same target, advisory and package was open before (another version): a change of the key, not a new finding.
		if (before.open.has(r.key)) continue;
		// An incomplete baseline cannot tell whether a finding is new.
		if (!baselineComplete) push(unassessed, 'unassessed', r, { side: 'current' }); else push(events, 'new', r);
	}
	for (const f of (d.cve.unassessedAdded || []).filter(isProductionCve)) { const r = recordOf(f, 'after'); if (r && !before.open.has(r.key)) push(unassessed, 'unassessed', r, { side: 'current' }); }
	for (const f of d.cve.removed.filter(isProductionCve)) {
		const r = recordOf(f, 'before'); if (!r) continue;
		// The same key still open in the current audit (another version, another manifest): not resolved.
		if (after.open.has(r.key)) continue;
		// An incomplete current audit settles nothing.
		if (!currentComplete) push(unassessed, 'unassessed', r, { side: 'baseline' }); else push(events, 'resolved', r);
	}
	for (const f of (d.cve.unassessed || []).filter(isProductionCve)) { const r = recordOf(f, 'before'); if (r && !after.open.has(r.key)) push(unassessed, 'unassessed', r, { side: 'baseline' }); }
	let unchanged = 0;
	const unchangedKeys = new Set(), roles = compare.platformRoles(baseline, current);
	const firstOf = new Map();
	for (const f of current?.cve || []) { const k = keyOf(f, 'after'); if (!firstOf.has(k)) firstOf.set(k, f); }
	for (const [key, open] of after.open) {
		const known = before.open.get(key);
		if (!known) continue;
		const r = firstOf.has(key) ? recordOf(firstOf.get(key), 'after') : open;
		unchanged++; unchangedKeys.add(compare.platformKey(key, roles));
		const previous = { id: known.id, package: known.package, severity: known.severity, score: known.score, kev: known.kev, malicious: known.malicious, fixedIn: known.fixedIn };
		if (rank(r.severity) < rank(known.severity) || (r.kev && !known.kev) || (r.malicious && !known.malicious)) { push(events, 'worse', r, { previous }); unchanged--; unchangedKeys.delete(compare.platformKey(key, roles)); }
		else if (r.fixedIn && !known.fixedIn) { push(events, 'fix-available', r, { previous }); unchanged--; unchangedKeys.delete(compare.platformKey(key, roles)); }
	}
	// The platforms of one image are one image: one event naming them, one unchanged finding (lib/watch/compare.js).
	if (roles.size) {
		const strip = list => list.map(({ _key, ...e }) => e);
		events.splice(0, events.length, ...strip(compare.foldPlatforms(events, roles, e => e._key)));
		unassessed.splice(0, unassessed.length, ...strip(compare.foldPlatforms(unassessed, roles, e => e._key)));
		unchanged = unchangedKeys.size;
	} else for (const list of [events, unassessed]) for (const e of list) delete e._key;
	// End of life: what became end of life since the baseline, what will be within eolSoonDays, what already was.
	const day = String(current?.generatedAt || now || new Date().toISOString()).slice(0, 10);
	const soonLimit = new Date(Date.parse(day) + eolSoonDays * DAY).toISOString().slice(0, 10);
	const addedEol = new Set(d.eol.added);
	const endOfLife = [];
	// eolUpcoming: near dates of components not listed at end of life, as the watch warns about them.
	for (const e of [...current?.eol || [], ...current?.eolUpcoming || []]) {
		// As the watch alerts decide it (lib/watch/compare.js eolEvents): reached from a date passed or a declared end
		// of life, soon only from a real date within the window. Out of active support (security fixes still
		// published) is neither, unless its end-of-life date falls within the window.
		const date = typeof e.eol === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(e.eol) ? e.eol : null;
		const declared = e.eol === true || e.eol === 'true';
		const reached = e.status !== 'unsupported' && (date ? date <= day : declared);
		const soon = !reached && !!date && date > day && date <= soonLimit;
		if (!reached && !soon) continue;
		const type = soon ? 'eol-soon' : addedEol.has(e) && baselineComplete ? 'eol' : 'eol-unchanged';
		endOfLife.push({ type, product: e.product, cycle: e.cycle || null, since: date, moveTo: e.supportedCycle || e.latest || null,
			package: e.dep?.coord || null, version: e.dep?.version || null, target: e.dep?.artifactTargetId ? targets.after.get(e.dep.artifactTargetId)?.label || null : (e.dep?.manifestPaths || [])[0] || null });
	}
	const count = c => ({ added: c.added.length, removed: c.removed.length, unchanged: c.unchanged.length, unassessed: (c.unassessed || []).length + (c.unassessedAdded || []).length });
	return finish({
		entry: entry || { name: current?.project?.name || current?.project?.src || 'audit', kind: current?.artifacts?.length ? 'system' : 'project', source: current?.project?.src || null },
		baseline: baseline ? { generatedAt: baseline.generatedAt || null, tool: baseline.tool?.version || null, complete: baselineComplete, severity: severityCounts(baseline) } : null,
		current: { generatedAt: current?.generatedAt || null, tool: current?.tool?.version || null, complete: currentComplete, incomplete: currentComplete ? [] : failuresOf(current), severity: severityCounts(current) },
		level, events, unassessed, unchanged, endOfLife,
		other: { eol: count(d.eol), obsolete: count(d.obsolete), outdated: count(d.outdated), licenses: count(d.licenses) },
		report,
	});
}

function finish({ entry, baseline, current, level, events, unassessed, unchanged, endOfLife = [], other = null, report = null, collection, id }) {
	events.sort((a, b) => TYPE_ORDER[a.type] - TYPE_ORDER[b.type] || (Number(!!b.kev) - Number(!!a.kev)) || rank(a.severity) - rank(b.severity) || (b.score ?? 0) - (a.score ?? 0) || String(a.id).localeCompare(String(b.id)));
	const active = events.filter(e => isFinding(e) && e.severity);
	const count = type => events.filter(e => e.type === type).length;
	const delta = {
		schema: 'vigievuln-delta/1', id: null, generator: generator(), entry, baseline, current, level,
		summary: { new: count('new'), worse: count('worse'), fixAvailable: count('fix-available'), resolved: count('resolved'), unchanged: unchanged ?? null,
			unassessed: unassessed.length, kev: active.filter(e => e.kev).length, maxSeverity: SEV.find(s => active.some(e => e.severity === s)) || null },
		events, unassessed, endOfLife, other, ...(collection !== undefined ? { collection } : {}), report,
	};
	delta.id = id || crypto.createHash('sha256').update(JSON.stringify([entry?.kind, entry?.name, current?.generatedAt, events.map(e => [e.type, e.id, e.package, e.target, e.message])])).digest('hex').slice(0, 32);
	return delta;
}

/**
 * The delta of one watch check: lib/watch/compare.js already classified its events (with their keys).
 * Same arguments as lib/watch/alert.js buildAlert. The id is the alert id the watch always computed:
 * retries of one alert keep it.
 */
function deltaFromWatch({ settings, checkedAt, level, complete, incomplete = [], events, report = null, collection = null, verification = null }) {
	const id = crypto.createHash('sha256').update(JSON.stringify([settings.kind, settings.name, checkedAt, events.map(e => [e.type, e.key || e.message])])).digest('hex').slice(0, 32);
	const delta = finish({
		entry: { name: settings.name, kind: settings.kind, source: settings.source, tags: settings.tags || [] },
		baseline: null, current: { generatedAt: checkedAt, tool: null, complete: !!complete, incomplete: [...incomplete], severity: null, ...(verification ? { verification } : {}) },
		// The watch keeps its own order of events (compare.js): sorted copies are not made here.
		level, events: [], unassessed: [], unchanged: null, report, id,
		collection: { collectedAt: collection?.collectedAt || null, packagesAt: collection?.packagesAt || null },
	});
	delta.events = events.map(e => ({ ...e }));
	// The end of life the check announces, as a delta of two audits carries it.
	delta.endOfLife = events.filter(e => EOL_TYPES.includes(e.type)).map(e => ({ type: e.type, product: e.product, cycle: e.cycle ?? null, since: e.since ?? null,
		moveTo: e.moveTo ?? null, package: e.package ?? null, version: e.version ?? null, target: e.target ?? null }));
	const active = events.filter(isFinding);
	const count = type => events.filter(e => e.type === type).length;
	delta.summary = { new: count('new'), worse: count('worse'), fixAvailable: count('fix-available'), resolved: count('resolved'), unchanged: null, unassessed: 0,
		kev: active.filter(e => e.kev).length, maxSeverity: SEV.find(s => active.some(e => e.severity === s)) || null };
	return delta;
}

/**
 * vigievuln-watch-alert/1, a projection of the delta: the events at or above the level followed (a delta
 * from a watch check holds only those), the state of the check, the inventory dates. Byte-compatible with
 * the alert the watch wrote before the delta model existed: same keys, same order.
 */
function alertFromDelta(delta) {
	const fromWatch = delta.baseline === null && delta.current.severity === null;
	const events = fromWatch ? delta.events : delta.events.filter(e => (NOTICES.includes(e.type) && e.type !== 'resolved') || EOL_TYPES.includes(e.type) ? true : atLevel(e, delta.level));
	const active = events.filter(isFinding);
	const count = severity => active.filter(e => e.severity === severity).length;
	const alert = {
		schema: 'vigievuln-watch-alert/1', id: delta.id, generator: delta.generator,
		entry: { name: delta.entry.name, kind: delta.entry.kind, source: delta.entry.source, tags: delta.entry.tags || [] },
		checkedAt: delta.current.generatedAt, level: delta.level,
		check: { complete: !!delta.current.complete, incomplete: [...(delta.current.incomplete || [])], ...(delta.current.verification ? { verification: delta.current.verification } : {}) },
		collection: { collectedAt: delta.collection?.collectedAt || null, packagesAt: delta.collection?.packagesAt || null },
		summary: { alerts: alertCounts(events).alerts, maxSeverity: SEV.find(s => active.some(e => e.severity === s)) || null, critical: count('CRITICAL'), high: count('HIGH'), medium: count('MEDIUM'), low: count('LOW'),
			kev: active.filter(e => e.kev).length, resolved: alertCounts(events).resolved },
		// Each event names its entry: events of several entries can be grouped in one message later.
		events: events.map(({ key, ...event }) => ({ entry: delta.entry.name, ...event })),
		report: delta.report ?? null,
	};
	// A delta of two audits also says what became end of life; a watch check says it in its events
	// (types eol and eol-soon), its alert keeping the keys it always had.
	const eol = (delta.endOfLife || []).filter(e => e.type === 'eol' || e.type === 'eol-soon');
	if (eol.length && !fromWatch) alert.endOfLife = eol;
	return alert;
}

module.exports = { buildDelta, deltaFromWatch, alertFromDelta, alertCounts, atLevel, rank, SEV, LEVELS, NOTICES, EOL_TYPES };
