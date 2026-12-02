'use strict';

const {createCacheRepository} = require('./repository');
const {accessLog, note} = require('./access-log');

// A shared map ({entries: {key: value}}) holds the lookups of every scan of this machine
// under one cache entry. The keys this process reads or writes are noted, so a project
// archive keeps those and leaves the packages of other scans behind.
const watched = new WeakMap();

function track(cacheDir, key, entries) {
  if (!entries || typeof entries !== 'object' || Array.isArray(entries) || watched.has(entries)) return entries;
  const used = accessLog(cacheDir).maps;
  const proxy = new Proxy(entries, {
    get(target, name, receiver) { if (typeof name === 'string') note(used, key, name); return Reflect.get(target, name, receiver); },
    set(target, name, item, receiver) { if (typeof name === 'string') note(used, key, name); return Reflect.set(target, name, item, receiver); },
  });
  watched.set(proxy, entries);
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

function save(cacheDir, key, value) {
  try {
    const entries = value?.entries, plain = watched.get(entries);
    if (plain) value = {...value, entries: plain};
    // A map rebuilt by this process holds only what it looked up.
    else if (entries && typeof entries === 'object' && !Array.isArray(entries)) for (const name of Object.keys(entries)) note(accessLog(cacheDir).maps, key, name);
    createCacheRepository(cacheDir).put('auxiliary', key, value, {
      fetchedAt: Number.isSafeInteger(value?.meta?.fetchedAt) && value.meta.fetchedAt > 0 ? value.meta.fetchedAt : Date.now(),
    });
  } catch { /* Optional cache. */ }
}

module.exports = {load, save, allEntries};
