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
	'packagist-advisory-data-unknown']);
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
const REQUIRED_CHECKS = new Set(['windows-security-updates', 'android-security-updates', 'android-known-malicious', 'cve-record-image-product', 'cve-record-android-application', 'retire', 'image-retire']);
const TARGET_CHECKS = new Set(['android-security-updates', 'android-known-malicious', 'cve-record-android-application']);
const isCms = code => typeof code === 'string' && code.startsWith('CMS_');

const INVENTORY_TYPES = new Set(['parse-error', 'dependency-coverage', 'go-coverage', 'unresolved-versions', 'missing-include', 'image-scan-failed']);
/**
 * What a warning is for the verification:
 *   {role: 'event', source, cause}   a source that did not answer (or saved data missing): a cause, never a failure
 *   {role: 'failure', cause}         VigieVuln could not read or do something: a gap where it happened
 *   {role: 'units'}                  a statement the units now make (the former discovery warnings)
 *   {role: 'check'}                  the warning of a check: the check decides (checkRole)
 *   {role: null}                     a note on what was assessed, or no statement on coverage
 */
function warningRole(w, offline = false) {
	if (!w || typeof w !== 'object') return { role: null };
	const cms = isCms(w.code);
	if (w.check === true) return { role: 'check' };
	// An application's check is decided by its coverage entry (checkRole): its warnings say it again.
	if (w.applicationId && (w.type === 'scan-reliability' || isCms(w.code))) return { role: 'check' };
	if (w.type === 'scan-reliability' && /^package-advisory-/.test(w.code || '')) return { role: 'units' };
	if (w.code === 'saved-data-freshness') return { role: 'units' };
	if (SOURCE_TYPES.has(w.type) && !cms) {
		// A registry's metadata decides no vulnerability; a note on saved data that was used is no silence.
		if (w.capability === 'registry') return { role: null };
		if (w.severity === 'info' && !w.savedData) return { role: 'event', source: sourceOfWarning(w), cause: null };
		if (w.kind === 'limit' && !w.savedData) return { role: 'event', source: sourceOfWarning(w), cause: null };
		return { role: 'event', source: sourceOfWarning(w), cause: causeOfWarning(w, offline) };
	}
	const kind = reliability.warningKind(w);
	if (kind !== 'failure') return { role: null };
	// retire.js is the one source of vendored JavaScript, whose files are no units: its failure is a gap.
	if (w.type === 'retire-failed') return { role: 'failure', cause: offline ? 'not-saved' : 'source-unreachable', source: 'retire' };
	if (cms) return { role: 'failure', cause: offline ? 'not-saved' : 'source-unreachable', source: R.sourceOf(w.sourceId || w.source || w.providerId || '') || sourceOfWarning(w) || null };
	if (w.reason === 'time-budget') return { role: 'event', source: null, cause: 'time-budget' };
	return { role: 'failure', cause: w.capability === 'inventory' || INVENTORY_TYPES.has(w.type) ? 'unreadable' : 'error' };
}
/** What a check of a target is for the verification: a failure of a required check, a cause, or nothing. */
function checkRole(c, offline = false) {
	const collector = String(c?.collector || c?.sourceId || '');
	// A required check left undone for want of saved data: savedDataNote() marks it a limit, it is still a gap.
	const unsaved = !!c?.savedData && REQUIRED_CHECKS.has(collector) && !['completed', 'not-applicable'].includes(c.execution);
	if (!c || (!unsaved && reliability.checkKind(c) !== 'failure') || !['inventory', 'advisories', 'sources', 'recipes'].includes(c.capability)) return { role: null };
	if (c.capability === 'inventory') return { role: 'failure', cause: 'unreadable' };
	if (REQUIRED_CHECKS.has(collector) || isCms(c.diagnostic) || c.applicationId)
		return { role: 'failure', cause: c.savedData || offline ? 'not-saved' : 'source-unreachable', source: R.sourceOf(c.sourceId || collector) };
	// Any other source check (a distribution tracker, NVD, EUVD…): the cause of the units it left unchecked.
	return { role: 'event', source: R.sourceOf(collector), cause: c.savedData?.state === 'missing' || offline ? 'not-saved' : 'source-unreachable' };
}

/**
 * The warnings as the report keeps them once the verification decides completeness: a source's
 * silence is a note on what was assessed (kind 'limit'), never a failure; the statements the units
 * now make, and the saved-data notes, leave the list (the verification holds them); VigieVuln's own
 * failures stay failures, a required check's warning a failure, any other check's a note.
 */
function settleWarnings(warnings = [], { offline = false, coverage = [] } = {}) {
	const failed = coverage.filter(c => checkRole(c, offline).role === 'failure');
	const failedChecks = new Set(failed.map(c => c.collector || c.sourceId).filter(Boolean)), failedApps = new Set(failed.map(c => c.applicationId).filter(Boolean));
	const out = [];
	for (const w of warnings) {
		const r = warningRole(w, offline);
		if (r.role === 'units' || (w?.savedData && r.role === 'event')) continue;
		const checkFailed = r.role === 'check' && (failedChecks.has(w.collector) || (w.applicationId && failedApps.has(w.applicationId)));
		if (r.role === 'event' || (r.role === 'check' && !checkFailed)) {
			out.push({ ...w, kind: 'limit', affectsCompleteness: false, ...(w.reliabilityFailure ? { reliabilityFailure: false } : {}) });
			continue;
		}
		if (r.role === 'failure' || r.role === 'check') { out.push({ ...w, kind: 'failure' }); continue; }
		out.push(w);
	}
	return out;
}

/**
 * → {units, scopes, events, failures, cves} for buildVerification().
 *   warnings   the scan's warnings, before any folding (a saved-data statement is a cause)
 *   coverage   the checks of the scanned targets (artifacts) and applications
 *   matches    the findings (their CVE identifiers: exploitation and rating)
 *   records    the CVE-record summary (lib/findings/cve-record-coverage.js summarizeCveRecords): `unrated`, the CVEs no origin rated
 */
function fromScan({ units = [], scopes = [], warnings = [], coverage = [], matches = [], records = null, options = {}, offline = false } = {}) {
	const events = [], failures = [];
	const where = x => x.artifactTargetId ? { artifactTargetId: x.artifactTargetId } : {};
	for (const w of warnings) {
		const r = warningRole(w, offline);
		if (r.role === 'event' && r.cause && (r.source || r.cause === 'time-budget')) events.push({ source: r.source || '*', cause: r.cause, ...where(w), detail: w.message });
		else if (r.role === 'failure') failures.push({ cause: r.cause, source: r.source || null, artifactTargetId: w.artifactTargetId || null, detail: w.message });
	}
	for (const c of coverage) {
		const r = checkRole(c, offline);
		const collector = String(c?.collector || c?.sourceId || '');
		// The words of the check's own warning when it has one (an application's check: the failure and its cause).
		const said = c.applicationId ? warnings.find(w => w?.applicationId === c.applicationId && /Incomplete|failed|HTTP/i.test(w.message || '')) : null;
		if (r.role === 'failure') failures.push({ cause: r.cause, source: r.source || null, artifactTargetId: c.artifactTargetId || null,
			detail: said?.message || `${c.applicationId ? c.applicationId + ' ' : ''}${collector}: ${c.reason || c.execution}` });
		else if (r.role === 'event' && r.source) events.push({ source: r.source, cause: r.cause, ...where(c), detail: c.reason || null });
	}
	const live = matches.filter(m => !m.suppressed && !m.cpeFiltered);
	const ids = [...new Set(live.flatMap(m => [m.cve?.id, ...(m.cve?.aliases || [])]).filter(id => /^CVE-\d{4}-\d{4,}$/i.test(id || '')).map(id => id.toUpperCase()))];
	// The CVE ids each finding is known by: one per finding is enough for the exploitation count.
	const own = [...new Set(live.map(m => String(m.cve?.id || '').toUpperCase()).filter(id => /^CVE-/.test(id)))];
	const unrated = records?.unrated || [];
	// A warning may state a unit no source can check that no inventory record carries: an embedded
	// archive whose identity is unverified (lib/codecs/maven/jar-scan.js), never counted as checked.
	const stated = new Set(units.map(u => JSON.stringify([u.id, u.artifactTargetId || null])));
	const all = [...units];
	for (const w of warnings) {
		const u = w?.verificationUnit;
		if (!u || typeof u.id !== 'string' || !u.id || typeof u.exempt !== 'string') continue;
		const key = JSON.stringify([u.id, w.artifactTargetId || null]);
		if (stated.has(key)) continue;
		stated.add(key);
		all.push({ id: u.id, kind: u.kind || 'maven', ...(w.artifactTargetId ? { artifactTargetId: w.artifactTargetId } : {}), checks: {}, exempt: u.exempt });
	}
	// The checks of a whole Android target: what was done when there is no package to count.
	const asked = coverage.filter(c => TARGET_CHECKS.has(c?.collector) && c.expected !== false && c.execution !== 'not-applicable');
	return {
		units: all, scopes, events, failures, targetChecks: { asked: asked.length, done: asked.filter(c => ['completed', 'partial'].includes(c.execution)).length,
			dates: asked.filter(c => c.execution === 'completed' && c.fetchedAt > 0).map(c => ({ source: R.sourceOf(c.source || c.collector), at: c.fetchedAt, target: c.artifactTargetId || null, label: [c.name || c.collector, c.version].filter(Boolean).join(' ') })) },
		cves: own.length || ids.length ? { ids: own.length ? own : ids, kev: options.kev === false || (Array.isArray(options.enrich) && !options.enrich.includes('kev')) ? 'excluded' : null,
			rating: { unverified: unrated, cause: offline ? 'not-saved' : 'source-unreachable' } } : null,
	};
}

module.exports = { fromScan, settleWarnings, warningRole, checkRole, sourceOfWarning, causeOfWarning, SOURCE_TYPES };
