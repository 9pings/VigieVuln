'use strict';
/**
 * The date of the archive imported into a cache (`cache import`, the setup seed), kept in the cache's own
 * `cache_meta` table so that an offline scan can say what its data comes from: "Complete as of <date> · …
 * · archive of <date>" (lib/freshness/statement.js). Written by the import itself: never merged from the
 * incoming archive, never read from the cache a prepared archive is built from.
 */
const fs = require('node:fs');
const path = require('node:path');

const KEY = 'archive_import';
const SCHEMA = 'vigievuln-archive-import/1';

const valid = at => typeof at === 'string' && Number.isFinite(Date.parse(at));

function parse(text) {
	try {
		const value = JSON.parse(text);
		return value?.schema === SCHEMA && valid(value.createdAt) ? { createdAt: value.createdAt, importedAt: valid(value.importedAt) ? value.importedAt : null } : null;
	} catch { return null; }
}

/** → {createdAt, importedAt} of the last archive imported into this cache, or null. Never creates a cache. */
function read(cacheDir) {
	if (!cacheDir || !fs.existsSync(path.join(cacheDir, 'cache.sqlite'))) return null;
	try {
		const row = require('./db').getCacheDb(cacheDir).prepare('SELECT value FROM cache_meta WHERE key=?').get(KEY);
		return row ? parse(row.value) : null;
	} catch { return null; }
}

/**
 * After an import: the archive's creation date. Merged into a cache that holds a newer archive, the newer
 * date stays; a replacing import starts over (the incoming database's own record is not trusted).
 */
function record(cacheDir, createdAt, { replace = false, now = new Date() } = {}) {
	if (!valid(createdAt)) return null;
	const db = require('./db').openCacheDb({ cacheDir });
	try {
		const previous = replace ? null : parse(db.prepare('SELECT value FROM cache_meta WHERE key=?').get(KEY)?.value);
		const kept = previous && Date.parse(previous.createdAt) > Date.parse(createdAt) ? previous.createdAt : createdAt;
		const value = { schema: SCHEMA, createdAt: new Date(Date.parse(kept)).toISOString(), importedAt: now.toISOString() };
		db.prepare('INSERT INTO cache_meta(key,value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value').run(KEY, JSON.stringify(value));
		return value;
	} finally { db.close(); }
}

/**
 * The archive an offline scan's data may come from: the one imported into the active cache. → {createdAt} or
 * null. The verification names it only when no counting check is more recent (lib/freshness/verification.js).
 */
function forVerification({ offline, cacheDir } = {}) {
	if (!offline) return null;
	let dir = cacheDir;
	try { dir ||= require('./directory').getCacheDir(); } catch { return null; }
	const imported = read(dir);
	return imported ? { createdAt: imported.createdAt } : null;
}

module.exports = { read, record, forVerification, KEY };
