'use strict';
// The network part of one scan, shared by `scan` and `system scan`: the options that bound it
// (--timeout, --source-timeout, --reuse-cache, --max-advisory-age), the circuits and resume watch
// installed on the lookup route (lib/providers/source-circuit.js), and what the report says
// about them afterwards.
//
// Kinds (lib/scan/reliability.js). A time budget that stopped lookups is VigieVuln's own cap
// truncating the assessment: a failure, the report is marked incomplete and says what was not
// done. A source whose circuit opened after failures is reported by the lanes that needed it,
// as before; the circuit only stops them from asking again and adds the cause and remedy.
// Cached data reused past its lifetime is stated with its age: a limit under --reuse-cache (the
// user chose not to refresh, as offline), and a failure when a refresh was attempted and failed.
const {createSourceCircuits, createResumeWatch, parseDuration, parseSourceBudgets, formatDuration} = require('../providers/source-circuit');

/** Validate and normalise the options; throws a message naming the option. */
function networkOptions(options = {}) {
	if (options.reuseCache && options.forceUpdate) throw new Error('--reuse-cache and --force-update contradict each other: choose one.');
	const timeoutMs = options.timeout != null && options.timeout !== false ? parseDuration(options.timeout, '--timeout') : null;
	const sourceBudgets = options.sourceTimeout ? parseSourceBudgets(options.sourceTimeout) : {};
	let maxAgeMs = 0;
	if (options.maxAdvisoryAge != null && options.maxAdvisoryAge !== false) maxAgeMs = require('../advisories/freshness').parseMaxAge(options.maxAdvisoryAge);
	// The freshness policy of the run (lib/freshness/policy.js).
	const freshness = require('../freshness/policy').resolve({preset: options.offline ? 'offline' : options.reuseCache ? 'cached' : 'online',
		maxAge: options.maxAdvisoryAge != null && options.maxAdvisoryAge !== false ? options.maxAdvisoryAge : null});
	return {timeoutMs, sourceBudgets, noRefresh: options.reuseCache === true, maxAgeMs, freshness};
}

/** Install the run's circuits, budgets and refresh policy. → {circuits, resumeWatch, stop()} */
function startNetworkRun(settings, {notify = message => require('../ui').networkNotice(message), offline = false} = {}) {
	require('../cache/policy').setRefreshPolicy({noRefresh: settings.noRefresh, maxAgeMs: settings.maxAgeMs});
	require('../freshness/policy').install(settings.freshness || null);
	require('../freshness/record').begin();
	if (offline) return {circuits: null, resumeWatch: null, settings, stop() {}};
	const circuits = createSourceCircuits({deadlineMs: settings.timeoutMs, sourceBudgets: settings.sourceBudgets, notify});
	let announced = false;
	circuits.deadlineSignal().addEventListener('abort', () => {
		if (announced) return; announced = true;
		notify(`⚠ Time budget: ${circuits.deadlineSignal().reason.message}. No further lookup is made; the scan goes on with what it has and the report says what was not done.`);
	}, {once: true});
	const resumeWatch = createResumeWatch({notify: message => notify(`⚠ ${message}`)}).start();
	return {circuits, resumeWatch, settings, stop() { resumeWatch.stop(); circuits.close(); }};
}

/** Lookups a spent time budget stopped, as report warnings (kind failure). */
function budgetWarnings(circuits, settings = {}) {
	if (!circuits) return [];
	const stats = circuits.stats().filter(s => s.skipped);
	if (!stats.length) return [];
	const global = circuits.deadlineSignal().aborted;
	const bySource = stats.map(s => `${s.key} ${s.skipped}`).join(', ');
	const total = stats.reduce((n, s) => n + s.skipped, 0);
	const budget = global ? `The scan time budget (--timeout ${formatDuration(settings.timeoutMs)})` : 'A source time budget (--source-timeout)';
	return [{type: 'source-unavailable', capability: 'sources', kind: 'failure', reason: 'time-budget', severity: 'warning',
		message: `${budget} was spent: ${total} lookup(s) were not made (${bySource}). Saved data was used where there was some. Run the scan again to complete it: what was fetched is cached.`}];
}

/**
 * The age of cached data used past its lifetime, one line per source, for system scans. A
 * statement of what was assessed: whether a failed refresh leaves the assessment incomplete is
 * decided by the lane that needed the data, as before.
 */
function cachedDataWarnings(health) {
	return (health?.stale?.() || []).filter(s => Number.isFinite(s.at)).map(s => ({type: 'source-stale', capability: 'sources', source: s.id,
		kind: 'limit', severity: 'info', affectsCompleteness: false,
		message: `${s.id}: cached data from ${new Date(s.at).toISOString().slice(0, 10)} was used${s.blocking ? ' because the source could not refresh it' : ' (--reuse-cache)'}.`}));
}

module.exports = {networkOptions, startNetworkRun, budgetWarnings, cachedDataWarnings};
