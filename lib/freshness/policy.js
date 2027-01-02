'use strict';
/**
 * The one freshness policy of a run: how old a saved check may be before its source is asked again
 * (`refreshAfter`), and before it no longer counts for completeness (`maxAge`). Pure: no I/O; the
 * run's policy is installed once (install()) and read by every lane through lib/cache/policy.js.
 *
 * Data is never set aside for its age: a saved answer is always read, and its age only decides
 * whether the check it records counts (lib/freshness/verification.js). A check obtained during the
 * run always counts.
 *
 * Families group the sources by how fast their data moves; facts bound to one published version
 * (a POM, a checksum, a module path) never expire. Four strategies set the network use and the
 * durations; `--refresh-after` and `--max-age` override a family or one source.
 */
const S = 1e3, M = 60e3, H = 3600e3, D = 24 * H;
const UNITS = { s: S, m: M, h: H, d: D };

// completeness: an unchecked unit of this family makes the report partial (advisories: discovery and
// rating; signals: KEV for exploitation — EPSS is complementary, lib/freshness/requirements.js).
const FAMILIES = Object.freeze({
	advisories: Object.freeze({ refreshAfter: 6 * H, maxAge: 7 * D, completeness: true }),
	signals: Object.freeze({ refreshAfter: 24 * H, maxAge: 7 * D, completeness: true }),
	lifecycle: Object.freeze({ refreshAfter: 7 * D, maxAge: 30 * D, completeness: false }),
	registry: Object.freeze({ refreshAfter: 24 * H, maxAge: 30 * D, completeness: false }),
	inventory: Object.freeze({ refreshAfter: null, maxAge: 30 * D, completeness: false }),
	immutable: Object.freeze({ refreshAfter: Infinity, maxAge: Infinity, completeness: false }),
});

// Each source once. A source not listed is an advisory source.
const SOURCE_FAMILY = Object.freeze({
	osv: 'advisories', osvdb: 'advisories', nvd: 'advisories', cveproject: 'advisories', gcve: 'advisories', euvd: 'advisories',
	certfr: 'advisories', vigievuln: 'advisories', packagist: 'advisories', rubysec: 'advisories', github: 'advisories',
	retire: 'advisories', alpine: 'advisories', debian: 'advisories', freexian: 'advisories', redhat: 'advisories',
	azurelinux: 'advisories', wolfi: 'advisories', chainguard: 'advisories', msrc: 'advisories', android: 'advisories', nginx: 'advisories',
	'mit-kerberos': 'advisories', wordfence: 'advisories', wpvulnerability: 'advisories', drupal: 'advisories',
	prestashop: 'advisories', typo3: 'advisories', spip: 'advisories', conancenter: 'advisories',
	kev: 'signals', epss: 'signals', 'app-indicators': 'signals', 'android-log': 'signals',
	eol: 'lifecycle',
	npm: 'registry', pypi: 'registry', maven: 'registry', nuget: 'registry', cargo: 'registry', go: 'registry', ruby: 'registry',
	composer: 'registry', 'package-releases': 'registry',
	hashid: 'immutable', wordpress: 'immutable',
});
// Other names of a source, as the lanes and the users write them.
const ALIASES = Object.freeze({ cve: 'cveproject', 'cve-list': 'cveproject', 'system-osv': 'osv', 'system-osv-targeted': 'osv' });
const sourceId = source => { const s = String(source || '').toLowerCase(); return ALIASES[s] || s; };
const familyOf = source => FAMILIES[source] ? source : SOURCE_FAMILY[sourceId(source)] || 'advisories';

// A strategy is nothing more than a value for four settings.
//   network  may sources be asked?
//   refresh  'family': ask what is older than refreshAfter · 'max-age': ask only what is missing or past maxAge
//   maxAge   'family' · 'refresh': nothing older than refreshAfter counts · 'none': saved data counts whatever its age
//   failOnPartial  a partial report exits 2
const PRESETS = Object.freeze({
	online: Object.freeze({ network: true, refresh: 'family', maxAge: 'family', failOnPartial: false }),
	cached: Object.freeze({ network: true, refresh: 'max-age', maxAge: 'family', failOnPartial: false }),
	offline: Object.freeze({ network: false, refresh: 'never', maxAge: 'none', failOnPartial: false }),
	strict: Object.freeze({ network: true, refresh: 'family', maxAge: 'refresh', failOnPartial: true }),
});

/** "90s", "30m", "6h", "7d", "0", "never" → milliseconds (Infinity for never). A number needs its unit. */
function parseDuration(text, option = 'duration') {
	const raw = String(text ?? '').trim().toLowerCase();
	if (raw === 'never') return Infinity;
	if (raw === '0') return 0;
	const m = /^(\d+(?:\.\d+)?)(s|m|h|d)$/.exec(raw);
	if (!m) throw new Error(`${option}: "${text}" is not a duration: write it with its unit (90s, 30m, 6h, 7d), 0 or never`);
	return Math.round(Number(m[1]) * UNITS[m[2]]);
}
function formatDuration(ms) {
	if (ms == null) return null;
	if (ms === Infinity) return 'never';
	if (ms === 0) return '0';
	if (ms >= 2 * D && ms % D === 0) return `${ms / D}d`;
	for (const [unit, size] of [['h', H], ['m', M]]) if (ms % size === 0) return `${ms / size}${unit}`;
	return `${Math.round(ms / S)}s`;
}
/** A key of an override: '*' (no key), a family or a source. */
function overrideKey(key, option) {
	const k = String(key).trim().toLowerCase();
	if (k === '*' || k === '') return '*';
	if (FAMILIES[k]) return k;
	const id = sourceId(k);
	if (SOURCE_FAMILY[id]) return id;
	throw new Error(`${option}: unknown family or source "${key}" (families: ${Object.keys(FAMILIES).filter(f => f !== 'immutable').join(', ')}; or a source such as osv, nvd, kev)`);
}
/** "6h" | "advisories=6h,nvd=24h" | ["6h", "kev=72h"] | {advisories: '6h'} → {'*'?: ms, key: ms}. */
function parseOverrides(value, option = '--max-age') {
	const out = {};
	if (value == null || value === false || value === '') return out;
	if (Array.isArray(value)) { for (const v of value) Object.assign(out, parseOverrides(v, option)); return out; }
	if (typeof value === 'object') {
		for (const [k, v] of Object.entries(value)) out[overrideKey(k, option)] = typeof v === 'number' ? v : parseDuration(v, option);
		return out;
	}
	for (const part of String(value).split(',').map(s => s.trim()).filter(Boolean)) {
		const i = part.indexOf('=');
		out[i < 0 ? '*' : overrideKey(part.slice(0, i), option)] = parseDuration(i < 0 ? part : part.slice(i + 1), option);
	}
	if (!Object.keys(out).length) throw new Error(`${option} is empty (an unset variable?)`);
	return out;
}

/** {preset, refreshAfter, maxAge, failOnIncomplete} → the policy of one run: plain data, written into the report. */
function resolve({ preset = 'online', refreshAfter = null, maxAge = null, failOnIncomplete = null } = {}) {
	const base = PRESETS[preset];
	if (!base) throw new Error(`--freshness: unknown strategy "${preset}": expected ${Object.keys(PRESETS).join(', ')}`);
	return { preset, ...base, failOnPartial: failOnIncomplete ?? base.failOnPartial,
		refreshAfter: parseOverrides(refreshAfter, '--refresh-after'), maxAgeOverrides: parseOverrides(maxAge, '--max-age') };
}

// No key applies to every family a lane refreshes (--refresh-after), or to the families that count (--max-age).
function pick(map, source, family, wildcard) {
	const id = sourceId(source);
	if (map[id] != null && id !== family) return map[id];
	if (map[family] != null) return map[family];
	return wildcard ? map['*'] : undefined;
}
/**
 * The durations that apply to a source under a policy.
 *   freshFor  below this age a saved check is current: not asked again by `online`
 *   askAfter  from this age the source is asked again (never without network)
 *   maxAge    from this age a check no longer counts; `explicit`: the user's own limit (--max-age, strict)
 */
function durations(policy, source) {
	const p = policy || DEFAULT;
	const family = familyOf(source), f = FAMILIES[family];
	if (family === 'immutable') return { family, freshFor: Infinity, askAfter: Infinity, maxAge: Infinity, explicit: false, completeness: false };
	const explicitRefresh = pick(p.refreshAfter || {}, source, family, family !== 'inventory');
	const explicitMax = pick(p.maxAgeOverrides || {}, source, family, f.completeness);
	const freshFor = explicitRefresh ?? f.refreshAfter ?? Infinity;
	let maxAge, explicit = false;
	if (explicitMax != null) { maxAge = explicitMax; explicit = true; }
	else if (p.maxAge === 'refresh' && f.completeness) { maxAge = freshFor; explicit = true; }
	else if (p.maxAge === 'none') maxAge = Infinity;
	else maxAge = f.maxAge;
	const askAfter = !p.network ? Infinity : explicitRefresh != null ? explicitRefresh
		: p.refresh === 'family' ? freshFor : p.refresh === 'max-age' ? (Number.isFinite(maxAge) ? maxAge : f.maxAge) : Infinity;
	// "never" asked again is never, whatever max-age says of the check (it may then stop counting).
	return { family, freshFor: Math.min(freshFor, maxAge), askAfter: explicitRefresh === Infinity ? Infinity : Math.min(askAfter, maxAge), maxAge, explicit, completeness: f.completeness };
}

const known = (at, now) => Number.isFinite(at) && at > 1 && at <= now + 5 * M;
/**
 * What the saved check of one (source, unit) is worth, made at `checkedAt`.
 *   ask      ask the source now (never without network)
 *   counts   the check counts for completeness if the source does not answer
 *   current  younger than refreshAfter
 *   expired  past maxAge: read, never counted; `explicit` when the limit is the user's
 */
function decide(policy, source, checkedAt, now = Date.now()) {
	const d = durations(policy, source), p = policy || DEFAULT;
	if (!known(checkedAt, now)) return { family: d.family, ask: !!p.network, counts: false, current: false, expired: false, age: null, explicit: d.explicit, limit: d.maxAge };
	const age = Math.max(0, now - checkedAt);
	if (age >= d.maxAge) return { family: d.family, ask: !!p.network, counts: false, current: false, expired: true, age, explicit: d.explicit, limit: d.maxAge };
	return { family: d.family, ask: !!p.network && age >= d.askAfter, counts: true, current: age < d.freshFor, expired: false, age, explicit: d.explicit, limit: d.maxAge };
}
/**
 * After an attempt: the date the check of the pair now has. `outcome.answered`: the source (or the
 * proxy for it) gave a usable answer, a 404 or "nothing known" included; `outcome.dataAt`: the date
 * of what it gave (a proxy states it); `outcome.stale`: the proxy could not refresh it.
 */
function settle(policy, source, checkedAt, outcome = {}, now = Date.now()) {
	if (!outcome.answered) return { checkedAt: known(checkedAt, now) ? checkedAt : null, ...decide(policy, source, checkedAt, now) };
	const at = known(outcome.dataAt, now) ? outcome.dataAt : now;
	return { checkedAt: at, ...decide(policy, source, outcome.stale ? at : now, now) };
}
/** --refresh-after 0 for every family: every source is asked again (the former --force-update). */
function refreshesEverything(policy) { const r = (policy || DEFAULT).refreshAfter || {}; return r['*'] === 0 || r.advisories === 0; }

/** The policy as the report states it: strategy, durations by family, whether a limit is the user's own. */
function describe(policy) {
	const p = policy || DEFAULT, refreshAfter = {}, maxAge = {};
	for (const family of ['advisories', 'signals', 'lifecycle', 'registry']) {
		const d = durations(p, family);
		refreshAfter[family] = formatDuration(p.network ? d.askAfter : Infinity);
		maxAge[family] = Number.isFinite(d.maxAge) ? formatDuration(d.maxAge) : null;
	}
	const sources = Object.keys({ ...p.refreshAfter, ...p.maxAgeOverrides }).filter(k => k !== '*' && !FAMILIES[k]);
	const bySource = Object.fromEntries(sources.map(s => { const d = durations(p, s); return [s, { refreshAfter: formatDuration(d.askAfter), maxAge: Number.isFinite(d.maxAge) ? formatDuration(d.maxAge) : null }]; }));
	return { preset: p.preset, network: !!p.network, refreshAfter, maxAge, ...(sources.length ? { sources: bySource } : {}),
		explicitMaxAge: Object.keys(p.maxAgeOverrides || {}).length > 0 || p.maxAge === 'refresh', failOnPartial: !!p.failOnPartial };
}

const DEFAULT = Object.freeze(resolve());
let installed = null;
/** The policy of the running scan (one per process: watch runs its scans in child processes). */
function install(policy) { installed = policy || null; return installed; }
function current() { return installed || DEFAULT; }
function isInstalled() { return !!installed; }

module.exports = { FAMILIES, SOURCE_FAMILY, PRESETS, H, D, sourceId, familyOf, parseDuration, formatDuration, parseOverrides, resolve, durations,
	decide, settle, refreshesEverything, describe, install, current, isInstalled, DEFAULT };
