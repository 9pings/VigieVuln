'use strict';
/**
 * When was each package/version of the inventory last checked, and against which source?
 *
 * Offline the scan takes the saved data as it is: no source warns about the age of what it read.
 * Instead the scan states, once, the dates of the checks it relied on: for every coordinate
 * (source, package, version) the date of the data it was checked against (the saved entry's own
 * fetch date: the cache already records it, see createDiscoveryCoverage().consulted), how many
 * coordinates a source that should cover them never checked, and the oldest check. One warning, a
 * limit (CLAUDE.md): when something was never checked, or the oldest check is older than the
 * threshold (--max-advisory-age when given, else DEFAULT_MAX_CHECK_AGE_MS).
 *
 * Lanes that say saved data is missing, stale or older than --max-advisory-age offline tag their
 * warning with `savedData` (lib/cache/policy.js savedDataNote): fold() removes those warnings and
 * counts them in the one warning.
 */
const DAY = 86400000;
const DEFAULT_MAX_CHECK_AGE_MS = 7 * DAY;
const LISTED = 50;
const savedDataWarning = w => !!w && typeof w === 'object' && !!w.savedData && typeof w.savedData === 'object';
const iso = at => Number.isFinite(at) && at > 0 ? new Date(at).toISOString() : null;
const day = at => iso(at)?.slice(0, 10) || '?';

/** The threshold the oldest check is held to: --max-advisory-age when given, else 7 days. */
function threshold() {
	const {maxAgeMs} = require('../cache/policy').refreshPolicy();
	return maxAgeMs > 0 ? {ms: maxAgeMs, from: '--max-advisory-age'} : {ms: DEFAULT_MAX_CHECK_AGE_MS, from: 'default'};
}

/**
 * The freshness of a table of checked coordinates: rows {id, ecosystem, sources: {source: checkedAt|null}},
 * plus the coordinates a source that should cover them left unchecked (`unchecked`: no source at all;
 * `partial`: one of the sources it requires is missing).
 */
function summarize(rows = [], {unchecked = [], partial = []} = {}) {
	const perSource = {};
	let oldest = null, undated = 0, checked = 0;
	for (const row of rows) {
		const dates = Object.entries(row.sources || {});
		if (!dates.length) continue;
		checked++;
		for (const [source, at] of dates) {
			const s = perSource[source] ||= {checked: 0, undated: 0, oldestCheckAt: null, newestCheckAt: null};
			s.checked++;
			if (!(Number.isFinite(at) && at > 0)) { s.undated++; undated++; continue; }
			if (!s.oldestCheckAt || at < Date.parse(s.oldestCheckAt)) s.oldestCheckAt = iso(at);
			if (!s.newestCheckAt || at > Date.parse(s.newestCheckAt)) s.newestCheckAt = iso(at);
			if (oldest == null || at < oldest) oldest = at;
		}
	}
	return {checked, unchecked: unchecked.length, partial: partial.length, undatedChecks: undated, oldestCheckAt: iso(oldest), perSource,
		uncheckedItems: unchecked, partialItems: partial,
		coordinates: rows.map(row => ({id: row.id, ecosystem: row.ecosystem, ...(row.artifactTargetId ? {artifactTargetId: row.artifactTargetId} : {}),
			checks: Object.fromEntries(Object.entries(row.sources || {}).map(([source, at]) => [source, iso(at)]))}))};
}

/** Several summaries (one per target of a system scan) as one. */
function merge(list) {
	const parts = list.filter(Boolean);
	if (!parts.length) return null;
	const rows = parts.flatMap(p => p.coordinates.map(c => ({...c, sources: Object.fromEntries(Object.entries(c.checks).map(([s, at]) => [s, at ? Date.parse(at) : null]))})));
	return summarize(rows, {unchecked: parts.flatMap(p => p.uncheckedItems), partial: parts.flatMap(p => p.partialItems)});
}

/**
 * Remove the warnings that state saved data was missing, stale or too old (`savedData`), and add the
 * one freshness warning when something was never checked, a saved-data statement was folded, or the
 * oldest check is older than the threshold. Returns {warnings, freshness}: the warnings to report and
 * the freshness block of the report (findings.json `freshness`).
 */
function fold(warnings = [], summary = null, {offline = false, lang = 'en'} = {}) {
	const folded = warnings.filter(savedDataWarning), kept = warnings.filter(w => !savedDataWarning(w));
	const limit = threshold(), now = Date.now();
	const oldestAt = summary?.oldestCheckAt ? Date.parse(summary.oldestCheckAt) : null;
	const tooOld = oldestAt != null && now - oldestAt >= limit.ms;
	const notices = folded.map(w => ({source: w.savedData.source || w.source || null, state: w.savedData.state, fetchedAt: iso(w.savedData.fetchedAt),
		...(w.savedData.count ? {count: w.savedData.count} : {}), ...(w.artifactTargetId ? {artifactTargetId: w.artifactTargetId} : {}), message: w.message}));
	const freshness = {mode: offline ? 'offline' : 'online', threshold: {ms: limit.ms, from: limit.from}, ...(summary || {checked: 0, unchecked: 0, partial: 0, undatedChecks: 0, oldestCheckAt: null, perSource: {}, uncheckedItems: [], partialItems: [], coordinates: []}), savedData: notices};
	const unchecked = freshness.unchecked, partial = freshness.partial;
	if (!unchecked && !partial && !notices.length && !tooOld) return {warnings: kept, freshness};
	const fr = lang === 'fr', parts = [];
	if (summary) parts.push(fr ? `${freshness.checked} paquet(s)/version(s) vérifié(s)${oldestAt ? `, le plus ancien le ${day(oldestAt)}` : ''}` : `${freshness.checked} package/version(s) checked${oldestAt ? `, the oldest on ${day(oldestAt)}` : ''}`);
	if (unchecked) parts.push(fr ? `${unchecked} jamais vérifié(s) par une source qui devrait les couvrir` : `${unchecked} never checked by a source that should cover them`);
	if (partial) parts.push(fr ? `${partial} vérifié(s) par une partie seulement de leurs sources` : `${partial} checked by only part of their sources`);
	if (notices.length) parts.push(fr ? `données enregistrées absentes ou écartées pour ${[...new Set(notices.map(n => n.source).filter(Boolean))].join(', ') || 'une source'}` : `saved data missing or set aside for ${[...new Set(notices.map(n => n.source).filter(Boolean))].join(', ') || 'a source'}`);
	if (tooOld) parts.push(fr ? `plus ancienne vérification au-delà de ${Math.round(limit.ms / 3600000)} h (${limit.from === 'default' ? 'seuil par défaut' : limit.from})` : `oldest check older than ${Math.round(limit.ms / 3600000)}h (${limit.from === 'default' ? 'default threshold' : limit.from})`);
	const remedy = fr ? 'Pour rafraîchir : une analyse en ligne, ou `vigievuln cache prepare` sur une machine connectée puis `vigievuln cache import`.'
		: 'To refresh: an online scan, or `vigievuln cache prepare` on a connected machine then `vigievuln cache import`.';
	const items = [...freshness.uncheckedItems.map(i => ({...i, detail: i.detail || (fr ? 'jamais vérifié' : 'never checked')})),
		...freshness.partialItems, ...notices.map(n => ({id: n.source || 'source', detail: n.message}))];
	const warning = {type: 'source-stale', code: 'saved-data-freshness', kind: 'limit', capability: 'advisories', affectsCompleteness: false,
		count: unchecked + partial + notices.length, checked: freshness.checked, unchecked, partial, oldestCheckAt: freshness.oldestCheckAt,
		thresholdMs: limit.ms, items: items.slice(0, LISTED), ...(items.length > LISTED ? {moreItems: items.length - LISTED} : {}),
		message: `${fr ? (offline ? 'Données enregistrées' : 'Fraîcheur des vérifications') : (offline ? 'Saved data' : 'Check freshness')}: ${parts.join('; ')}. ${remedy}`};
	return {warnings: [...kept, warning], freshness};
}

module.exports = {DEFAULT_MAX_CHECK_AGE_MS, savedDataWarning, threshold, summarize, merge, fold};
