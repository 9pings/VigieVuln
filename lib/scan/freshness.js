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
 *
 * Checked means checked by a source that covers the coordinate's ecosystem (covers()). The general
 * lanes — the CVE list (cveproject), GCVE and the NVD product consultations — name products, not the
 * package/versions of an ecosystem: their consultation is kept in the table with its date, but it
 * makes no package "checked", except for C/C++ components, whose designated lanes they are. A
 * distribution package (dpkg, apk, rpm) is checked only by the distribution's OSV data (snapshot or
 * per-package consultation) or by its own tracker, errata or OVAL lanes; a language package only by
 * OSV, the reviewed records, Packagist, RubySec, the publishers' advisories…
 *
 * A target (an image, a system, the scanned project) one of whose package groups (its distribution
 * packages; its application packages) has packages never checked and none checked is "not assessed"
 * (`notAssessed`): its absence of findings is no clean result (lib/findings/system-summary.js state
 * 'not-assessed', the report, the terminal, the watch). It stays a limit, never a failure.
 */
const DAY = 86400000;
const DEFAULT_MAX_CHECK_AGE_MS = 7 * DAY;
const LISTED = 50;
const savedDataWarning = w => !!w && typeof w === 'object' && !!w.savedData && typeof w.savedData === 'object';
const iso = at => Number.isFinite(at) && at > 0 ? new Date(at).toISOString() : null;
const day = at => iso(at)?.slice(0, 10) || '?';
// General lanes: they cover a package/version only for C/C++ components (product name and version).
const GENERAL_SOURCES = new Set(['cveproject', 'gcve', 'nvd']);
/** Does a check by `source` make a coordinate of `ecosystem` checked? */
const covers = (source, ecosystem) => ecosystem === 'cpp' || !GENERAL_SOURCES.has(String(source || '').toLowerCase());
// The package group of a coordinate within its target: distribution packages, or application packages.
const groupOf = ecosystem => ecosystem === 'system' ? 'distribution' : 'application';

/** The threshold the oldest check is held to: --max-advisory-age when given, else 7 days. */
function threshold() {
	const {maxAgeMs} = require('../cache/policy').refreshPolicy();
	return maxAgeMs > 0 ? {ms: maxAgeMs, from: '--max-advisory-age'} : {ms: DEFAULT_MAX_CHECK_AGE_MS, from: 'default'};
}

/**
 * The freshness of a table of checked coordinates: rows {id, ecosystem, sources: {source: checkedAt|null}},
 * plus the coordinates no source covering their ecosystem checked (`unchecked`) and those one of whose
 * required sources is missing (`partial`). `checked` counts the rows a covering source checked; the
 * oldest check is the oldest of those checks; perSource keeps every source, general ones marked.
 */
function summarize(rows = [], {unchecked = [], partial = []} = {}) {
	const perSource = {};
	let oldest = null, undated = 0, checked = 0;
	// Per target and package group: how many coordinates a covering source checked, how many none did.
	const groups = new Map(), group = (target, ecosystem) => {
		const key = JSON.stringify([target || null, groupOf(ecosystem)]);
		if (!groups.has(key)) groups.set(key, {artifactTargetId: target || null, group: groupOf(ecosystem), checked: 0, never: 0, ecosystems: new Set()});
		return groups.get(key);
	};
	for (const row of rows) {
		const dates = Object.entries(row.sources || {});
		if (!dates.length) continue;
		const covering = dates.filter(([source]) => covers(source, row.ecosystem));
		if (covering.length) { checked++; group(row.artifactTargetId, row.ecosystem).checked++; }
		for (const [source, at] of dates) {
			const s = perSource[source] ||= {checked: 0, undated: 0, oldestCheckAt: null, newestCheckAt: null, ...(GENERAL_SOURCES.has(source) ? {general: true} : {})};
			s.checked++;
			const counted = covers(source, row.ecosystem);
			if (!(Number.isFinite(at) && at > 0)) { s.undated++; if (counted) undated++; continue; }
			if (!s.oldestCheckAt || at < Date.parse(s.oldestCheckAt)) s.oldestCheckAt = iso(at);
			if (!s.newestCheckAt || at > Date.parse(s.newestCheckAt)) s.newestCheckAt = iso(at);
			if (counted && (oldest == null || at < oldest)) oldest = at;
		}
	}
	for (const item of unchecked) { const g = group(item.artifactTargetId, item.ecosystem); g.never++; g.ecosystems.add(item.advisoryEcosystem || item.ecosystem); }
	const notAssessed = [...groups.values()].filter(g => g.never && !g.checked)
		.map(g => ({artifactTargetId: g.artifactTargetId, group: g.group, packages: g.never, ecosystems: [...g.ecosystems].sort()}));
	return {checked, unchecked: unchecked.length, partial: partial.length, undatedChecks: undated, oldestCheckAt: iso(oldest), perSource,
		notAssessed, uncheckedItems: unchecked, partialItems: partial,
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
function fold(warnings = [], summary = null, {offline = false, lang = 'en', targetName = null} = {}) {
	const folded = warnings.filter(savedDataWarning), kept = warnings.filter(w => !savedDataWarning(w));
	const limit = threshold(), now = Date.now();
	const oldestAt = summary?.oldestCheckAt ? Date.parse(summary.oldestCheckAt) : null;
	const tooOld = oldestAt != null && now - oldestAt >= limit.ms;
	const notices = folded.map(w => ({source: w.savedData.source || w.source || null, state: w.savedData.state, fetchedAt: iso(w.savedData.fetchedAt),
		...(w.savedData.count ? {count: w.savedData.count} : {}), ...(w.artifactTargetId ? {artifactTargetId: w.artifactTargetId} : {}), message: w.message}));
	const freshness = {mode: offline ? 'offline' : 'online', threshold: {ms: limit.ms, from: limit.from}, ...(summary || {checked: 0, unchecked: 0, partial: 0, undatedChecks: 0, oldestCheckAt: null, perSource: {}, notAssessed: [], uncheckedItems: [], partialItems: [], coordinates: []}), savedData: notices};
	freshness.notAssessed ||= [];
	// The targets not assessed, named (an image, a system, else the scanned project).
	const named = freshness.notAssessed.map(t => ({...t, name: t.artifactTargetId ? (typeof targetName === 'function' && targetName(t.artifactTargetId)) || t.artifactTargetId : null}));
	const unchecked = freshness.unchecked, partial = freshness.partial;
	if (!unchecked && !partial && !notices.length && !tooOld) return {warnings: kept, freshness};
	const fr = lang === 'fr', parts = [];
	const scope = t => fr ? `${t.packages} paquet(s) ${t.group === 'distribution' ? 'de la distribution' : 'applicatif(s)'} (${t.ecosystems.join(', ')})`
		: `${t.packages} ${t.group} package(s) (${t.ecosystems.join(', ')})`;
	if (named.length) parts.push(fr ? `non évalué : ${named.map(t => `${t.name || 'le projet'} — ${scope(t)} jamais vérifié(s) par une source qui couvre leur écosystème`).join(' ; ')} : aucune absence de vulnérabilité ne peut en être conclue`
		: `not assessed: ${named.map(t => `${t.name || 'the project'} — ${scope(t)} never checked by a source covering their ecosystem`).join('; ')}: no absence of vulnerabilities can be concluded`);
	if (summary) parts.push(fr ? `${freshness.checked} paquet(s)/version(s) vérifié(s)${oldestAt ? `, le plus ancien le ${day(oldestAt)}` : ''}` : `${freshness.checked} package/version(s) checked${oldestAt ? `, the oldest on ${day(oldestAt)}` : ''}`);
	if (unchecked) parts.push(fr ? `${unchecked} jamais vérifié(s) par une source qui couvre leur écosystème (la liste CVE, GCVE et NVD seules ne vérifient pas un paquet)` : `${unchecked} never checked by a source covering their ecosystem (the CVE list, GCVE or NVD alone do not check a package)`);
	if (partial) parts.push(fr ? `${partial} vérifié(s) par une partie seulement de leurs sources` : `${partial} checked by only part of their sources`);
	if (notices.length) parts.push(fr ? `données enregistrées absentes ou écartées pour ${[...new Set(notices.map(n => n.source).filter(Boolean))].join(', ') || 'une source'}` : `saved data missing or set aside for ${[...new Set(notices.map(n => n.source).filter(Boolean))].join(', ') || 'a source'}`);
	if (tooOld) parts.push(fr ? `plus ancienne vérification au-delà de ${Math.round(limit.ms / 3600000)} h (${limit.from === 'default' ? 'seuil par défaut' : limit.from})` : `oldest check older than ${Math.round(limit.ms / 3600000)}h (${limit.from === 'default' ? 'default threshold' : limit.from})`);
	const remedy = fr ? `Pour ${unchecked ? 'les vérifier' : 'rafraîchir'} : une analyse en ligne, ou \`vigievuln cache prepare\` sur une machine connectée puis \`vigievuln cache import\`.`
		: `To ${unchecked ? 'check them' : 'refresh'}: an online scan, or \`vigievuln cache prepare\` on a connected machine then \`vigievuln cache import\`.`;
	const items = [...freshness.uncheckedItems.map(i => ({...i, detail: i.detail || (fr ? 'jamais vérifié' : 'never checked')})),
		...freshness.partialItems, ...notices.map(n => ({id: n.source || 'source', detail: n.message}))];
	const warning = {type: 'source-stale', code: 'saved-data-freshness', kind: 'limit', capability: 'advisories', affectsCompleteness: false,
		count: unchecked + partial + notices.length, checked: freshness.checked, unchecked, partial, oldestCheckAt: freshness.oldestCheckAt,
		...(named.length ? {notAssessed: named} : {}),
		thresholdMs: limit.ms, items: items.slice(0, LISTED), ...(items.length > LISTED ? {moreItems: items.length - LISTED} : {}),
		message: `${fr ? (offline ? 'Données enregistrées' : 'Fraîcheur des vérifications') : (offline ? 'Saved data' : 'Check freshness')}: ${parts.join('; ')}. ${remedy}`};
	return {warnings: [...kept, warning], freshness};
}

/** The not-assessed entry of a target (null: the scanned project's own packages) in a findings document, else null. */
function notAssessedOf(doc, artifactTargetId = null) {
	const list = (doc?.freshness?.notAssessed || []).filter(t => (t.artifactTargetId || null) === (artifactTargetId || null));
	return list.length ? list : null;
}

module.exports = {DEFAULT_MAX_CHECK_AGE_MS, GENERAL_SOURCES, covers, savedDataWarning, threshold, summarize, merge, fold, notAssessedOf};
