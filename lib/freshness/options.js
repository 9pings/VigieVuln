'use strict';
/**
 * The command line and configuration of the freshness policy (lib/freshness/policy.js):
 *   --freshness online|cached|offline|strict    the strategy (--offline is --freshness offline)
 *   --refresh-after [family|source=]duration    when saved data is asked again
 *   --max-age [family|source=]duration          from when a saved check no longer counts (never removes data)
 *   configuration: "freshness": {"preset": "...", "refreshAfter": {...}, "maxAge": {...}}
 * and the options they replace, accepted for one minor version where 1.5 published them.
 */
const P = require('./policy');

// Options of 1.5.x and what they become (one notice each, once).
const ACTIVATE_ALIASES = Object.freeze({
	cveRefresh: ['-a cve-refresh', 'cveproject=0', 'refreshAfter'],
	cveOffline: ['-a cve-offline', 'cveproject=never', 'refreshAfter'],
	gcveOffline: ['-a gcve-offline', 'gcve=never', 'refreshAfter'],
	osvDbRefresh: ['-a osv-db-refresh', 'osv=0', 'refreshAfter'],
	retireRefresh: ['-a retire-refresh', 'retire=0', 'refreshAfter'],
});

/**
 * The strategy the options and the configuration choose: --freshness, else the configuration's
 * preset; --offline is offline, --reuse-cache cached. Throws on an empty or contradictory value.
 */
function chosenPreset(options = {}) {
	const config = options.freshnessConfig && typeof options.freshnessConfig === 'object' ? options.freshnessConfig : {};
	if (typeof options.freshness === 'string' && !options.freshness.trim())
		throw new Error(`--freshness is empty (an unset variable?): give ${Object.keys(P.PRESETS).join(', ')}, or leave the option out`);
	if (config.preset != null && (typeof config.preset !== 'string' || !config.preset.trim()))
		throw new Error(`configuration freshness.preset: give ${Object.keys(P.PRESETS).join(', ')}, or leave it out`);
	let preset = typeof options.freshness === 'string' ? options.freshness.trim() : config.preset || 'online';
	if (options.offline) {
		if (typeof options.freshness === 'string' && preset !== 'offline') throw new Error(`--offline contradicts --freshness ${options.freshness}: choose one.`);
		preset = 'offline';
	}
	if (options.reuseCache) preset = 'cached';
	return preset;
}
/**
 * A run whose strategy has no network is an --offline run, whatever chose it (--freshness offline, the
 * configuration's preset): sets options.offline before anything reads it. → options.
 */
function applyOfflineStrategy(options) {
	if (!options.offline && P.PRESETS[chosenPreset(options)]?.network === false) options.offline = true;
	return options;
}
// A duration of the configuration is written with its unit, as on the command line: a bare number is refused.
function configDurations(value, name) {
	if (value && typeof value === 'object') for (const [k, v] of Object.entries(value))
		if (typeof v !== 'string') throw new Error(`configuration freshness.${name}.${k}: ${JSON.stringify(v)} is not a duration: write it as a string with its unit ("90s", "30m", "6h", "7d"), "0" or "never"`);
	return value;
}

function joinOverride(list) { return list.filter(v => v != null && v !== false && v !== '').flatMap(v => Array.isArray(v) ? v : [v]); }

/**
 * → {policy, notices: [text]}. Throws a message naming the option on an invalid value.
 *   options.freshness        strategy (string)
 *   options.freshnessConfig  the configuration section
 *   options.refreshAfter, options.maxAge   strings (comma lists) or arrays (repeatable)
 */
function policyFromOptions(options = {}) {
	const notices = [], config = options.freshnessConfig && typeof options.freshnessConfig === 'object' ? options.freshnessConfig : {};
	const refresh = [], maxAge = [];
	if (config.refreshAfter != null) refresh.push(typeof config.refreshAfter === 'object' ? P.parseOverrides(configDurations(config.refreshAfter, 'refreshAfter'), 'configuration freshness.refreshAfter') : String(config.refreshAfter));
	if (config.maxAge != null) maxAge.push(typeof config.maxAge === 'object' ? P.parseOverrides(configDurations(config.maxAge, 'maxAge'), 'configuration freshness.maxAge') : String(config.maxAge));
	if (options.forceUpdate) { refresh.push('0'); notices.push('--force-update becomes --refresh-after 0'); }
	if (options.advisoryQueryTtl !== undefined && options.advisoryQueryTtl !== null) {
		const raw = String(options.advisoryQueryTtl).trim();
		if (!/^(?:0|[1-9]\d*)$/.test(raw) || Number(raw) > 8760) throw new Error('--advisory-query-ttl must be an integer from 0 to 8760 hours.');
		refresh.push(`advisories=${raw === '0' ? '0' : raw + 'h'}`);
		notices.push(`--advisory-query-ttl ${raw} becomes --refresh-after advisories=${raw === '0' ? '0' : raw + 'h'}`);
	}
	for (const [key, [old, value, kind]] of Object.entries(ACTIVATE_ALIASES)) if (options[key] === true) {
		(kind === 'refreshAfter' ? refresh : maxAge).push(value);
		notices.push(`${old} becomes --refresh-after ${value}`);
	}
	if (options.maxAdvisoryAge != null && options.maxAdvisoryAge !== false) {
		if (String(options.maxAdvisoryAge).trim() === '') throw new Error('--max-advisory-age is empty (an unset variable?): give a duration such as 72h or 30d, or leave the option out');
		maxAge.push(String(options.maxAdvisoryAge));
		notices.push(`--max-advisory-age becomes --max-age: saved data older than ${options.maxAdvisoryAge} is still read and dated; its checks no longer count`);
	}
	if (options.reuseStableAdvisories === false || options.stableAdvisoryAgeDays !== undefined)
		notices.push('--reuse-stable-advisories, --no-reuse-stable-advisories and --stable-advisory-age-days are ignored: a record unchanged for a year is reused by the freshness policy');
	// The command line comes last: it wins over the configuration and the former options, key by key.
	for (const v of joinOverride([options.refreshAfter])) { if (String(v).trim() === '') throw new Error('--refresh-after is empty (an unset variable?)'); refresh.push(v); }
	for (const v of joinOverride([options.maxAge])) { if (String(v).trim() === '') throw new Error('--max-age is empty (an unset variable?)'); maxAge.push(v); }
	const preset = chosenPreset(options);
	if (preset === 'offline' && options.forceUpdate) throw new Error('--force-update requires an online scan or cache preparation.');
	const parse = (list, option) => list.reduce((acc, v) => ({ ...acc, ...(typeof v === 'object' ? v : P.parseOverrides(v, option)) }), {});
	const policy = P.resolve({ preset, refreshAfter: parse(refresh, '--refresh-after'), maxAge: parse(maxAge, '--max-age'),
		failOnIncomplete: options.failOnIncomplete ? true : null });
	return { policy, notices };
}

/**
 * The switches the lanes of a source read, set from the policy: a source never asked again
 * (--refresh-after cveproject=never, the former -a cve-offline), or asked again at once (=0).
 */
function laneFlags(policy) {
	const ask = source => P.durations(policy, source).askAfter;
	return { cveOffline: ask('cveproject') === Infinity && policy.network, gcveOffline: ask('gcve') === Infinity && policy.network,
		cveRefresh: ask('cveproject') === 0, osvDbRefresh: ask('osv') === 0, retireRefresh: ask('retire') === 0, forceUpdate: P.refreshesEverything(policy) };
}

/** The lifetime the advisory lanes give their saved consultations under a policy: asked again past it. */
function laneTtl(policy, source = 'advisories') {
	const d = P.durations(policy, source), cap = 3650 * P.D;
	return Math.min(policy.network ? d.askAfter : d.freshFor, cap);
}

/** The strategies, for --help. */
const HELP = `Freshness (--freshness):
  strategy  network  asks a source again          a saved check counts until    partial report
  online    yes      past refresh-after           max-age                       written, exit 0
  cached    yes      only what is missing/expired max-age                       written, exit 0
  offline   no       never                        always (or --max-age)         written, exit 0
  strict    yes      past refresh-after           refresh-after                 written, exit 2
  durations (refresh-after / max-age): advisories 6h/7d · signals (KEV, EPSS) 24h/7d · lifecycle 7d/30d · registry 24h/30d
  --refresh-after [family|source=]90s|30m|6h|7d|0|never   --max-age [family|source=]duration (e.g. --max-age kev=72h)
  Age never removes data: past max-age the results stay, dated, and the report says the units were not checked.`;

module.exports = { policyFromOptions, chosenPreset, applyOfflineStrategy, laneTtl, laneFlags, HELP, ACTIVATE_ALIASES };
