'use strict';

const DEFAULT_TTL_MS = 4 * 60 * 60 * 1000;
let forceUpdate = false;
// --reuse-cache: a cached answer is used whatever its age; only what is not cached is asked.
// --max-advisory-age: no cached answer older than this is used, as a fresh one or as a fallback.
let refresh = {noRefresh: false, maxAgeMs: 0};
function setForceUpdate(value) { forceUpdate = value === true; }
function shouldForceUpdate() { return forceUpdate; }
function setRefreshPolicy({noRefresh = false, maxAgeMs = 0} = {}) {
 if (maxAgeMs != null && (!Number.isFinite(maxAgeMs) || maxAgeMs < 0)) throw new Error('invalid maximum cache age');
 refresh = {noRefresh: noRefresh === true, maxAgeMs: maxAgeMs || 0};
 return refresh;
}
function refreshPolicy() { return {...refresh}; }
const validStamp = (fetchedAt, now) => Number.isFinite(fetchedAt) && fetchedAt > 0 && now >= fetchedAt;
/** Within the data's own lifetime (capped at four hours), as every source decides it. */
function withinTtl(fetchedAt, ttlMs = DEFAULT_TTL_MS, now = Date.now()) {
 return validStamp(fetchedAt, now) && now - fetchedAt < Math.min(ttlMs, DEFAULT_TTL_MS) && (!refresh.maxAgeMs || now - fetchedAt < refresh.maxAgeMs);
}
/** Young enough to be used at all: as a fallback when a refresh failed, or under --reuse-cache. */
function usableAge(fetchedAt, now = Date.now()) {
 return validStamp(fetchedAt, now) && (!refresh.maxAgeMs || now - fetchedAt < refresh.maxAgeMs);
}
/** --max-advisory-age: may data collected at `fetchedAt` be used at all? Any date when the option is unset;
 * with it, an undated stamp is of unknown age and is not. Saved data that fails it is no answer, offline
 * as online: the source is treated as if nothing were saved. */
function withinMaxAge(fetchedAt, now = Date.now()) {
 return !refresh.maxAgeMs || usableAge(fetchedAt, now);
}
/** What the report says of saved data withinMaxAge() refused: `${what} (date): older than --max-advisory-age, not used`. */
function tooOld(what, fetchedAt) {
 const date = Number.isFinite(fetchedAt) && fetchedAt > 0 ? new Date(fetchedAt).toISOString().slice(0, 10) : 'undated';
 return `${what} (${date}): older than --max-advisory-age, not used`;
}
/** Offline, the scan takes the saved data as it is: a statement that saved data is missing, stale or older than
 * --max-advisory-age is a limit, folded into the scan's one freshness warning (lib/scan/freshness.js). Online it
 * stays what the lane says (a failure when the source should have answered): nothing is added. */
function savedDataNote(offline, source, state, fetchedAt = null) {
 return offline ? {kind: 'limit', savedData: {source, state, fetchedAt: Number.isFinite(fetchedAt) && fetchedAt > 0 ? fetchedAt : null}} : {};
}
/** --reuse-cache: may saved data past its own lifetime be used without asking the source? (Within
 * --max-advisory-age; never under --force-update.) For lanes that judge their data's lifetime themselves. */
function reuseSaved(fetchedAt, now = Date.now()) {
 return !forceUpdate && refresh.noRefresh && usableAge(fetchedAt, now);
}
/** May this cached answer be used without asking the source? */
function fresh(fetchedAt, ttlMs = DEFAULT_TTL_MS, now = Date.now()) {
 if (forceUpdate) return false;
 return withinTtl(fetchedAt, ttlMs, now) || (refresh.noRefresh && usableAge(fetchedAt, now));
}
/** As fresh(), for data with its own lifetime that is not capped at four hours. */
function reusable(fetchedAt, ttlMs, now = Date.now()) {
 if (forceUpdate) return false;
 const own = validStamp(fetchedAt, now) && now - fetchedAt < ttlMs && (!refresh.maxAgeMs || now - fetchedAt < refresh.maxAgeMs);
 return own || (refresh.noRefresh && usableAge(fetchedAt, now));
}
// Legacy registry caches carry one timestamp for the whole map. If some old
// entries were not refreshed, keep their oldest timestamp instead of making
// them appear newly consulted, and never replace them with transient errors.
function preserveEntries(cache, previous) {
 if (!previous?.entries) return cache;
 let retained=false;
 // Carrying the previous entries over uses none of them: a project archive keeps only
 // the keys the scan looked up (cache/json.js).
 const {allEntries}=require('./json'),current=allEntries(cache.entries);
 for (const [key,value] of Object.entries(allEntries(previous.entries))) {
  const next=current[key];
  if (!Object.hasOwn(current,key) || (next?.error && !next.absent)) {
   current[key]=value;retained=true;
  }
 }
 if(retained) cache.meta={...cache.meta,fetchedAt:Math.min(Number(cache.meta?.fetchedAt)||0,Number(previous.fetchedAt)||0)};
 return cache;
}
module.exports = {DEFAULT_TTL_MS, setForceUpdate, shouldForceUpdate, setRefreshPolicy, refreshPolicy, withinTtl, usableAge, withinMaxAge, tooOld, savedDataNote, fresh, reusable, reuseSaved, preserveEntries};
