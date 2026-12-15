'use strict';

const {createCacheRepository} = require('./repository');
const {accessLog, note} = require('./access-log');

// A shared map ({entries: {key: value}}) holds the lookups of every scan of this machine
// under one cache entry. The keys this process reads or writes are noted, so a project
// archive keeps those and leaves the packages of other scans behind.
const watched = new WeakMap();
// The keys this process deleted from a map, with the value they had.
const deletions = new WeakMap();

function track(cacheDir, key, entries) {
  if (!entries || typeof entries !== 'object' || Array.isArray(entries) || watched.has(entries)) return entries;
  const used = accessLog(cacheDir).maps, deleted = new Map();
  const proxy = new Proxy(entries, {
    get(target, name, receiver) { if (typeof name === 'string') note(used, key, name); return Reflect.get(target, name, receiver); },
    set(target, name, item, receiver) { if (typeof name === 'string') { note(used, key, name); deleted.delete(name); } return Reflect.set(target, name, item, receiver); },
    deleteProperty(target, name) {
      if (typeof name === 'string' && Object.hasOwn(target, name)) deleted.set(name, JSON.stringify(target[name]));
      return Reflect.deleteProperty(target, name);
    },
  });
  watched.set(proxy, entries);
  deletions.set(entries, deleted);
  return proxy;
}

// The entries stay watched when the caller replaces them (a stale map is emptied, refilled
// by the scan, then completed with its previous entries).
function watch(cacheDir, key, value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return value;
  let entries = track(cacheDir, key, value.entries);
  Object.defineProperty(value, 'entries', {enumerable: true, configurable: true, get: () => entries, set: next => { entries = track(cacheDir, key, next); }});
  return value;
}

/** The plain entries of a loaded map, for a pass over all of them that uses none in particular. */
const allEntries = entries => watched.get(entries) || entries || {};

function load(cacheDir, key, fallback) {
  try { return watch(cacheDir, key, createCacheRepository(cacheDir).get('auxiliary', key)?.value ?? fallback); }
  catch { return fallback; }
}

const plainObject = value => !!value && typeof value === 'object' && !Array.isArray(value);
// Scans running at the same time share one map: each loaded it before the others saved theirs.
// Saving only this process's copy dropped what the others had saved meanwhile, among them the
// answers an offline replay needs (a package every registry answered 404 for, private: poetry's
// fixtures lost theirs to a concurrent PyPI scan). The map saved now keeps those: the keys this
// process holds are its own; a key it deleted stays deleted unless another scan saved another
// value since; the keys it does not hold are kept as saved.
function merge(value, stored, deleted) {
  if (!plainObject(value?.entries) || !plainObject(stored?.entries)) return value;
  const entries = {...value.entries};
  let kept = false;
  for (const [name, entry] of Object.entries(stored.entries)) {
    if (Object.hasOwn(entries, name)) continue;
    if (deleted?.has(name) && deleted.get(name) === JSON.stringify(entry)) continue;
    entries[name] = entry; kept = true;
  }
  if (!kept) return value;
  // A map has one date: the oldest of the entries it now holds.
  const ours = Number(value.meta?.fetchedAt), theirs = Number(stored.meta?.fetchedAt);
  const meta = plainObject(value.meta) && Number.isSafeInteger(ours) && ours > 0 && Number.isSafeInteger(theirs) && theirs > 0 && theirs < ours
    ? {...value.meta, fetchedAt: theirs} : value.meta;
  return {...value, entries, ...(meta !== undefined ? {meta} : {})};
}

/**
 * Saves a map of entries keyed by package or CVE ({entries, meta?}) that concurrent scans share,
 * keeping what they saved meanwhile (merge). fetchedAt: the entry date, from the merged map when
 * omitted. Throws on a write failure: the caller decides whether its cache is optional.
 */
function saveShared(repository, namespace, key, value, {deleted = null, fetchedAt} = {}) {
  const write = () => {
    const merged = merge(value, repository.get(namespace, key)?.value, deleted);
    const date = fetchedAt ?? (Number.isSafeInteger(merged?.meta?.fetchedAt) && merged.meta.fetchedAt > 0 ? merged.meta.fetchedAt : Date.now());
    repository.put(namespace, key, merged, {fetchedAt: date});
  };
  try { repository.db.transaction(write); }
  catch (error) {
    // The connection is already inside a transaction (an advisory import keeps one open across
    // awaits): the write joins it.
    if (!/within a transaction/i.test(error?.message || '')) throw error;
    write();
  }
}

function save(cacheDir, key, value) {
  try {
    const entries = value?.entries, plain = watched.get(entries);
    const repository = createCacheRepository(cacheDir);
    // A map this process loaded and completed keeps what other scans saved meanwhile.
    if (plain) return saveShared(repository, 'auxiliary', key, {...value, entries: plain}, {deleted: deletions.get(plain)});
    // A map built whole by the caller replaces the saved one; it holds only what it looked up.
    if (entries && typeof entries === 'object' && !Array.isArray(entries)) for (const name of Object.keys(entries)) note(accessLog(cacheDir).maps, key, name);
    repository.put('auxiliary', key, value, {
      fetchedAt: Number.isSafeInteger(value?.meta?.fetchedAt) && value.meta.fetchedAt > 0 ? value.meta.fetchedAt : Date.now(),
    });
  } catch { /* Optional cache. */ }
}

module.exports = {load, save, saveShared, allEntries};
