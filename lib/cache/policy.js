'use strict';
/**
 * The questions the lanes ask about the age of their saved data, answered by the run's freshness
 * policy (lib/freshness/policy.js): may a saved answer be used without asking the source? Every
 * saved answer is usable whatever its age — the age only decides whether its check counts for
 * completeness, which the verification judges (lib/freshness/verification.js), never the lane.
 */
const freshness = require('../freshness/policy');

// The lifetime stored with a cached resource (lib/providers/index.js); the policy decides its reuse.
const DEFAULT_TTL_MS = 4 * 60 * 60 * 1000;
let forceUpdate = false;
const validStamp = (fetchedAt, now) => Number.isFinite(fetchedAt) && fetchedAt > 0 && now + 5 * 60e3 >= fetchedAt;
const run = () => freshness.current();

/** --refresh-after 0 (and its alias --force-update): every consulted source is asked again. */
function setForceUpdate(value) { forceUpdate = value === true; }
function shouldForceUpdate() { return forceUpdate || freshness.refreshesEverything(run()); }
/**
 * Earlier entry point of the run's settings, kept for the lanes and tests that install them directly:
 * `noRefresh` is the `cached` strategy, `maxAgeMs` an explicit --max-age for the families that count.
 * Neither ever removes saved data.
 */
function setRefreshPolicy({noRefresh = false, maxAgeMs = 0} = {}) {
	if (maxAgeMs != null && (!Number.isFinite(maxAgeMs) || maxAgeMs < 0)) throw new Error('invalid maximum cache age');
	if (!noRefresh && !maxAgeMs) { freshness.install(null); return refreshPolicy(); }
	freshness.install(freshness.resolve({preset: noRefresh ? 'cached' : 'online', ...(maxAgeMs ? {maxAge: {'*': maxAgeMs}} : {})}));
	return refreshPolicy();
}
/** `maxAgeMs` is always 0: no lane bounds the data it reads; `noRefresh` under the cached strategy. */
function refreshPolicy() { return {noRefresh: run().preset === 'cached', maxAgeMs: 0}; }
/** Younger than the source's refresh-after: current, not asked again. */
function withinTtl(fetchedAt, ttlMs = DEFAULT_TTL_MS, now = Date.now(), source = 'advisories') {
	return validStamp(fetchedAt, now) && now - fetchedAt < freshness.durations(run(), source).freshFor;
}
/** Saved data is usable whatever its age: a fallback when a refresh failed, or read offline. */
function usableAge(fetchedAt, now = Date.now()) { return validStamp(fetchedAt, now); }
/** Age never removes saved data (the verification decides whether its check counts). */
function withinMaxAge() { return true; }
/** Online, saved data past the run's max-age is asked again whatever the lane's own lifetime: its check
 * would no longer count. Never true without network, nor for an undated stamp (the lane judges those).
 * `explicitOnly`: only the user's own limit (--max-age, strict), for records kept past every lifetime. */
function pastMaxAge(fetchedAt, now = Date.now(), source = 'advisories', explicitOnly = false) {
	if (!run().network || !validStamp(fetchedAt, now)) return false;
	const d = freshness.decide(run(), source, fetchedAt, now);
	return d.expired && (!explicitOnly || d.explicit);
}
/** Kept for earlier messages; nothing is refused for its age any more. */
function tooOld(what, fetchedAt) {
	const date = Number.isFinite(fetchedAt) && fetchedAt > 0 ? new Date(fetchedAt).toISOString().slice(0, 10) : 'undated';
	return `${what} (${date})`;
}
/** Offline, a lane that has no saved data for what it must check says so (`savedData`): a cause the
 * verification reads ("not in the saved data"), never a warning of its own (lib/freshness/from-scan.js). */
function savedDataNote(offline, source, state, fetchedAt = null) {
	return offline ? {kind: 'limit', savedData: {source, state, fetchedAt: Number.isFinite(fetchedAt) && fetchedAt > 0 ? fetchedAt : null}} : {};
}
/** The cached strategy: saved data within max-age is used without asking the source. */
function reuseSaved(fetchedAt, now = Date.now(), source = 'advisories') {
	if (shouldForceUpdate() || !validStamp(fetchedAt, now)) return false;
	const d = freshness.decide(run(), source, fetchedAt, now);
	return run().preset === 'cached' && !d.ask;
}
/** May this cached answer be used without asking the source? Under the run's strategy and durations. */
function fresh(fetchedAt, ttlMs = DEFAULT_TTL_MS, now = Date.now(), source = 'advisories') {
	if (shouldForceUpdate()) return false;
	if (!validStamp(fetchedAt, now)) return false;
	if (!run().network) return withinTtl(fetchedAt, ttlMs, now, source);
	return !freshness.decide(run(), source, fetchedAt, now).ask;
}
/** As fresh(), for data whose lane declares its own lifetime: the policy's durations apply alike. */
function reusable(fetchedAt, ttlMs, now = Date.now(), source = 'advisories') { return fresh(fetchedAt, ttlMs, now, source); }
// Legacy registry caches carry one timestamp for the whole map. If some old
// entries were not refreshed, keep their oldest timestamp instead of making
// them appear newly consulted, and never replace them with transient errors.
function preserveEntries(cache, previous) {
	if (!previous?.entries) return cache;
	let retained = false;
	// Carrying the previous entries over uses none of them: a project archive keeps only
	// the keys the scan looked up (cache/json.js).
	const {allEntries} = require('./json'), current = allEntries(cache.entries);
	for (const [key, value] of Object.entries(allEntries(previous.entries))) {
		const next = current[key];
		if (!Object.hasOwn(current, key) || (next?.error && !next.absent)) {
			current[key] = value; retained = true;
		}
	}
	if (retained) cache.meta = {...cache.meta, fetchedAt: Math.min(Number(cache.meta?.fetchedAt) || 0, Number(previous.fetchedAt) || 0)};
	return cache;
}
module.exports = {DEFAULT_TTL_MS, setForceUpdate, shouldForceUpdate, setRefreshPolicy, refreshPolicy, withinTtl, usableAge, withinMaxAge, pastMaxAge, tooOld, savedDataNote, fresh, reusable, reuseSaved, preserveEntries};
