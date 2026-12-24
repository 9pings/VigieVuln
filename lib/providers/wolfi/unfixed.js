'use strict';
// Vulnerabilities Wolfi and Chainguard OS have not fixed. Their security databases list fixes only; Chainguard
// publishes its triage in OSV (ecosystems "Wolfi" and "Chainguard" on OSV.dev, from advisories.cgr.dev), where a
// record without a fixed event carries the state of the advisory in `ecosystem_specific.components[].latest_event_status`.
// Read on 2026-12-24 in OSV.dev's Wolfi archive (402,570 records): fixed 576,166 entries, false_positive_determination
// 134,762 (written fixed "0": no version affected), fix_not_planned 26,506, pending_upstream_fix 10,690, detection 6,158,
// true_positive_determination 2,036. Reported here, as affected without a fix: pending_upstream_fix, fix_not_planned and
// true_positive_determination, Chainguard's own statements that the package is affected. "detection" is a scanner match
// Chainguard has not triaged yet: it is counted in a note, never reported. A vulnerability the security database already
// states for the package (a fix, or "0") is left to it.
//
// The archive is 340 MB compressed (2 GB expanded): the installed packages are asked one by one, as the targeted
// distribution lane asks OSV (lib/system-inventory/targeted.js consultPackages): saved answers, dated, replayed offline.
const { scope, verdict } = require('../../system-inventory/advisories');
const { severityFromOsv } = require('../osv/query');
const { consultPackages, queryKey } = require('../../system-inventory/targeted');
const { createCacheRepository } = require('../../cache/repository');

const SOURCE = 'chainguard-osv';
const STATES = Object.freeze({ pending_upstream_fix: 'Pending upstream fix', fix_not_planned: 'Fix not planned', true_positive_determination: 'Affected' });
const statusOf = a => (Array.isArray(a?.ecosystem_specific?.components) ? a.ecosystem_specific.components : [])
	.map(c => c?.latest_event_status).find(v => typeof v === 'string' && v) || null;
const cveOf = record => [...(Array.isArray(record.upstream) ? record.upstream : []), ...(Array.isArray(record.aliases) ? record.aliases : [])]
	.find(id => typeof id === 'string' && /^CVE-\d{4}-\d{4,}$/.test(id)) || record.id;
const ecosystemsOf = s => s.base === 'Chainguard' ? ['Chainguard', 'Wolfi'] : ['Wolfi'];
function withinMaxAge(at) { const policy = require('../../cache/policy'); return !policy.refreshPolicy().maxAgeMs || policy.usableAge(at); }

/** Supported: the distributions fed by a Wolfi-format security database. */
function supports(distribution) { return !!scope(distribution)?.secdb; }

async function assessChainguardUnfixed(inventory, opts = {}) {
	const s = scope(inventory.distribution, opts), matches = [], warnings = [];
	if (!s?.secdb) return { matches, coverage: [{ source: SOURCE, execution: 'not-applicable', result: 'not-applicable', reason: 'Not a Wolfi or Chainguard system.' }], warnings };
	const repo = opts.repository || createCacheRepository(opts.cacheDir), ns = 'chainguard-osv-query:' + s.ecosystem, ecosystems = ecosystemsOf(s);
	// What the security database states for each name: those vulnerabilities are its to decide.
	const secdbNs = 'system-osv:' + s.ecosystem, snapshot = repo.getSnapshot(secdbNs);
	const stated = name => {
		const entry = snapshot && repo.get(secdbNs, name);
		return entry && entry.fetchedAt === snapshot.fetchedAt ? entry.value.flatMap(r => [r.id, ...(r.aliases || [])]) : [];
	};
	const items = [], unique = new Map();
	for (const dep of inventory.packages || []) {
		if (dep.manager !== 'apk' || !dep.version || s.compare(dep.version, dep.version) !== 0) continue;
		const names = [...new Set([dep.sourceName, dep.name].filter(Boolean))];
		const queries = names.flatMap(name => ecosystems.map(ecosystem => { const query = { ecosystem, name, version: dep.version }; return { k: queryKey(query), query }; }));
		items.push({ dep, names, queries });
		for (const { k, query } of queries) if (!unique.has(k)) unique.set(k, query);
	}
	if (!items.length) return { matches, coverage: [{ source: SOURCE, execution: 'not-applicable', result: 'not-applicable', reason: 'No APK package with a comparable version.' }], warnings };
	const { error } = await consultPackages(unique, repo, ns, opts);
	let oldest = null, unsaved = 0, refused = 0, detected = new Set(), undetermined = [];
	for (const item of items) {
		let tooOld = false;
		const entries = item.queries.map(({ k, query }) => {
			const entry = repo.get(ns, k), saved = entry?.value?.complete && JSON.stringify(entry.value.query) === JSON.stringify(query);
			if (saved && !withinMaxAge(entry.fetchedAt)) tooOld = true;
			return saved && withinMaxAge(entry.fetchedAt) ? entry : null;
		});
		// Every answer at hand is read: a question left unanswered (not saved, a failed consultation) hides nothing
		// another answer holds (libcrypto3 asked under its own name and its origin openssl). The package is checked by
		// this source only when every question was answered; otherwise its unit lacks the check (lib/findings/diff.js
		// leaves a Chainguard finding unassessed there).
		const answered = entries.filter(Boolean);
		if (answered.length < entries.length) { unsaved++; if (tooOld) refused++; }
		if (!answered.length) continue;
		const at = Math.min(...answered.map(e => e.fetchedAt));
		oldest = Math.min(oldest ?? at, at);
		if (answered.length === entries.length) opts.onPackageConsulted?.(item.dep, SOURCE, at);
		const decided = new Set(item.names.flatMap(stated)), seen = new Set();
		for (const entry of answered) for (const record of entry.value.records) {
			if (record.withdrawn) continue;
			for (const a of record.affected || []) {
				if (!ecosystems.includes(a?.package?.ecosystem) || !item.names.includes(a.package.name)) continue;
				const id = cveOf(record), status = statusOf(a);
				if (decided.has(id) || decided.has(record.id) || seen.has(id)) continue;
				const fixed = (a.ranges || []).some(r => (r.events || []).some(e => e?.fixed !== undefined || e?.last_affected !== undefined));
				if (fixed) continue;
				const arch = (String(a.package.purl || '').match(/[?&]arch=([^&]+)/) || [])[1];
				if (arch && item.dep.architecture && arch !== item.dep.architecture) continue;
				if (status === 'detection') { if (verdict(item.dep.version, a, s.compare) === true) detected.add(`${id} ${item.dep.name}`); continue; }
				if (!Object.hasOwn(STATES, status)) continue;
				if (arch && !item.dep.architecture) { undetermined.push({ id, package: item.dep.name, version: item.dep.version, reason: 'Chainguard states it for one architecture; the installed architecture is not declared.' }); continue; }
				if (verdict(item.dep.version, a, s.compare) !== true) continue;
				seen.add(id);
				const severity = severityFromOsv(record);
				// The detecting source is Chainguard's (its check is recorded under it), not the ordinary OSV lane.
				matches.push({ dep: item.dep, source: SOURCE, advisoryId: record.id, cve: { id, summary: record.summary || '', description: record.details || record.summary || '',
					severity: severity.severity, score: severity.score, sourceAdvisoryId: record.id, distributionAdvisory: { source: s.base, release: s.ecosystem },
					distributionStatus: { source: 'Chainguard', release: s.ecosystem, state: STATES[status] },
					published: record.published || null, modified: record.modified || null,
					aliases: Array.isArray(record.aliases) ? record.aliases.filter(x => typeof x === 'string') : [],
					upstream: Array.isArray(record.upstream) ? record.upstream.filter(x => typeof x === 'string') : [], related: [],
					advisorySource: typeof a.database_specific?.source === 'string' ? a.database_specific.source : `https://osv.dev/vulnerability/${record.id}`,
					osvRefs: Array.isArray(record.references) ? record.references : [], fixVersion: null } });
			}
		}
	}
	if (error) warnings.push({ type: 'source-unavailable', source: SOURCE, message: `Chainguard OSV consultation failed: ${error}` });
	const savedData = opts.offline && unsaved && !error ? require('../../cache/policy').savedDataNote(true, SOURCE, refused ? 'too-old' : 'missing') : null;
	if (savedData) warnings.push({ type: 'source-unavailable', source: SOURCE, message: `Chainguard OSV: ${unsaved} package version(s) have no saved consultation${refused ? ` (${refused} older than --max-advisory-age, not used)` : ''}.`, ...savedData });
	if (detected.size) warnings.push({ type: 'dependency-coverage', severity: 'info', kind: 'limit', affectsCompleteness: false, source: SOURCE, reason: 'chainguard-detection-untriaged', count: detected.size,
		message: `Chainguard lists ${detected.size} vulnerability × package pair(s) as detected by its scanners but not yet triaged for these packages; they are not reported.` });
	if (undetermined.length) warnings.push({ ...require('../../scan/diagnostics').advisoryEvidenceDiagnostic(undetermined), source: SOURCE });
	const fullyAnswered = items.length - unsaved;
	return { matches, warnings, coverage: [{ source: SOURCE, ecosystem: s.ecosystem, execution: error ? (fullyAnswered ? 'partial' : 'failed') : unsaved ? 'partial' : 'completed',
		result: matches.length ? 'affected' : error || unsaved ? 'indeterminate' : 'no-match', scope: 'consulted-package-versions', consulted: items.length, unknown: unsaved,
		affectsCompleteness: false, ...(savedData || {}), ...(oldest != null ? { fetchedAt: oldest } : {}),
		reason: error ? `Chainguard OSV consultation failed: ${error}` : unsaved ? `${unsaved} package version(s) not consulted` : 'Chainguard OSV records of the installed package versions consulted.' }] };
}

module.exports = { SOURCE, STATES, supports, assessChainguardUnfixed };
