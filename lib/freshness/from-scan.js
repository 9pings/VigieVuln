'use strict';
/**
 * What a scan recorded, read as the inputs of its verification (lib/freshness/verification.js): the
 * units and their dated checks (the discovery table), the data sets checked as a whole
 * (lib/freshness/record.js), the sources that did not answer and why (their warnings and checks),
 * and what VigieVuln itself could not read or do.
 *
 * A source warning never decides completeness by itself: it only gives the cause of the units its
 * silence left unchecked. Only the units, the exploitation of the CVEs found (KEV), their rating, and
 * VigieVuln's own failures (an unreadable file, a lane that crashed, a required check of a CMS, of a
 * Windows build or an Android patch level that could not be made) make a report partial.
 */
const R = require('./requirements');
const reliability = require('../scan/reliability');

// Warnings that speak of a data source: a cause for the verification, never a failure of their own.
const SOURCE_TYPES = new Set(['source-unavailable', 'source-stale', 'osv-coverage', 'cache-freshness', 'cve-enrichment-summary', 'cve-record-source',
	'packagist-advisory-data-unknown', 'retire-failed']);
// The name a warning's message starts with → the source.
const LABELS = [[/^(?:cisa )?kev\b/i, 'kev'], [/^epss\b/i, 'epss'], [/^(?:enisa )?euvd\b/i, 'euvd'], [/^cert-?fr\b/i, 'certfr'], [/^gcve\b/i, 'gcve'],
	[/^(?:cveproject|cve list|cve index|cve database)\b/i, 'cveproject'], [/^nvd\b/i, 'nvd'], [/^osv\b/i, 'osv'], [/^rubysec|^ruby advisory/i, 'rubysec'],
	[/^packagist/i, 'packagist'], [/^github/i, 'github'], [/^retire/i, 'retire'], [/^vigievuln reviewed|^vigievuln advisories/i, 'vigievuln'],
	[/^endoflife|^eol\b/i, 'eol'], [/^msrc|^microsoft/i, 'msrc'], [/^android/i, 'android'], [/^wordfence/i, 'wordfence'], [/^wpvulnerability/i, 'wpvulnerability']];
function sourceOfWarning(w) {
	const named = w?.savedData?.source || w?.source || w?.collector;
	if (named) return R.sourceOf(named);
	const text = String(w?.message || '').trim();
	for (const [re, id] of LABELS) if (re.test(text)) return id;
	return null;
}
const REFUSED = /\b(?:401|403|429)\b|refus|denied|forbidden|quota|rate.?limit|api key|unauthori[sz]ed/i;
/** Why a source did not answer, from its warning; null when the warning says saved data was used. */
function causeOfWarning(w, offline) {
	if (w?.reason === 'time-budget' || /time budget/i.test(w?.message || '')) return 'time-budget';
	if (w?.savedData) return w.savedData.state === 'missing' ? 'not-saved' : w.savedData.state === 'too-old' ? 'expired' : null;
	const status = Number(w?.refreshFailure?.status);
	if ([401, 403, 429].includes(status) || REFUSED.test(w?.message || '')) return 'source-refused';
	return offline ? 'not-saved' : 'source-unreachable';
}

// Checks of a target that VigieVuln must make itself and that no unit records: their failure is a gap.
const REQUIRED_CHECKS = new Set(['windows-security-updates', 'android-security-updates', 'cve-record-image-product', 'retire', 'retire-image-js']);
const isCms = code => typeof code === 'string' && code.startsWith('CMS_');

/**
 * → {units, scopes, events, failures, cves} for buildVerification().
 *   warnings   the scan's warnings, before any folding (a saved-data statement is a cause)
 *   coverage   the checks of the scanned targets (artifacts) and applications
 *   matches    the findings (their CVE identifiers: exploitation and rating)
 *   records    the CVE-record summary (lib/findings/cve-record-coverage.js summarizeCveRecords): `unrated`, the CVEs no origin rated
 */
function fromScan({ units = [], scopes = [], warnings = [], coverage = [], matches = [], records = null, options = {}, offline = false } = {}) {
	const events = [], failures = [];
	for (const w of warnings) {
		if (!w || typeof w !== 'object') continue;
		const cms = isCms(w.code);
		const kind = reliability.warningKind(w);
		if (SOURCE_TYPES.has(w.type) && !cms) {
			// A note on saved data that was used, or an informational one, is no silence of the source.
			if (w.severity === 'info' && !w.savedData) continue;
			if (w.kind === 'limit' && !w.savedData) continue;
			const cause = causeOfWarning(w, offline);
			const source = sourceOfWarning(w);
			if (cause && source) events.push({ source, cause, ...(w.artifactTargetId ? { artifactTargetId: w.artifactTargetId } : {}), detail: w.message });
			continue;
		}
		if (w.type === 'scan-reliability' && /^package-advisory-/.test(w.code || '')) continue; // the units say it
		if (kind !== 'failure') continue;
		if (cms) { failures.push({ cause: offline ? 'not-saved' : 'source-unreachable', artifactTargetId: w.artifactTargetId || null, detail: w.message, source: w.sourceId || null }); continue; }
		const inventory = w.capability === 'inventory' || ['parse-error', 'dependency-coverage', 'go-coverage', 'unresolved-versions', 'missing-include', 'image-scan-failed'].includes(w.type);
		failures.push({ cause: inventory ? 'unreadable' : 'error', artifactTargetId: w.artifactTargetId || null, detail: w.message });
	}
	for (const c of coverage) {
		if (!c || reliability.checkKind(c) !== 'failure' || !['inventory', 'advisories', 'sources'].includes(c.capability)) continue;
		const collector = String(c.collector || c.sourceId || '');
		if (c.capability === 'inventory') { failures.push({ cause: 'unreadable', artifactTargetId: c.artifactTargetId || null, detail: `${collector}: ${c.reason || c.execution}` }); continue; }
		if (REQUIRED_CHECKS.has(collector) || isCms(c.diagnostic) || c.applicationId) {
			failures.push({ cause: c.savedData ? 'not-saved' : offline ? 'not-saved' : 'source-unreachable', source: R.sourceOf(c.sourceId || collector), artifactTargetId: c.artifactTargetId || null,
				detail: `${c.applicationId ? c.applicationId + ' ' : ''}${collector}: ${c.reason || c.execution}` });
			continue;
		}
		// Any other source check (a distribution tracker, NVD, EUVD…): the cause of the units it left unchecked.
		const source = R.sourceOf(collector);
		if (source) events.push({ source, cause: c.savedData?.state === 'missing' ? 'not-saved' : offline ? 'not-saved' : 'source-unreachable', ...(c.artifactTargetId ? { artifactTargetId: c.artifactTargetId } : {}), detail: c.reason || null });
	}
	const live = matches.filter(m => !m.suppressed && !m.cpeFiltered);
	const ids = [...new Set(live.flatMap(m => [m.cve?.id, ...(m.cve?.aliases || [])]).filter(id => /^CVE-\d{4}-\d{4,}$/i.test(id || '')).map(id => id.toUpperCase()))];
	// The CVE ids each finding is known by: one per finding is enough for the exploitation count.
	const own = [...new Set(live.map(m => String(m.cve?.id || '').toUpperCase()).filter(id => /^CVE-/.test(id)))];
	const unrated = records?.unrated || [];
	return {
		units, scopes, events, failures,
		cves: own.length || ids.length ? { ids: own.length ? own : ids, kev: options.kev === false ? 'excluded' : null,
			rating: { unverified: unrated, cause: offline ? 'not-saved' : 'source-unreachable' } } : null,
	};
}

module.exports = { fromScan, sourceOfWarning, causeOfWarning, SOURCE_TYPES };
