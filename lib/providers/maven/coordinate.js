'use strict';
/**
 * Does Maven Central publish this exact coordinate and version? One HEAD on its POM
 * (`<group path>/<artifact>/<version>/<artifact>-<version>.pom`), through the resource
 * route (cache, hosted proxy, circuits) like every lookup.
 *
 * The embedded-archive identity (lib/codecs/maven/jar-scan.js) asks it for the candidate
 * coordinates an archive's manifest and file name suggest when its content hash does not
 * name one coordinate: a candidate Central does not publish is no identity.
 *
 * The verdict, found or absent, is saved in the resource cache with its date, under a key of
 * its own: online it is reused while fresh, offline it is replayed whatever its age, and a
 * failed refresh falls back to it. A prepared air-gap archive carries the resource cache.
 * → { status: 'found'|'absent'|'failed'|'invalid', checkedAt?, saved?, refreshFailed?, error? }
 */
const path = require('node:path');

const IDENT = /^[A-Za-z0-9_][A-Za-z0-9._-]{0,199}$/;
const VERSION = /^[A-Za-z0-9_][A-Za-z0-9._+-]{0,99}$/;

function validCoordinate(coord) {
	const { groupId, artifactId, version } = coord || {};
	return IDENT.test(groupId || '') && IDENT.test(artifactId || '') && VERSION.test(version || '')
		&& ![groupId, artifactId, version].some(s => s.includes('..'));
}
function pomPath({ groupId, artifactId, version }) {
	return `${groupId.replace(/\./g, '/')}/${artifactId}/${version}/${artifactId}-${version}.pom`;
}
// The saved verdict: the request it answers, plus what it established.
const verdictKey = coord => `${require('..').providerKey('maven', 'artifact', { path: pomPath(coord), method: 'HEAD' })}:published/1`;

async function confirmCoordinate(coord, opts = {}) {
	if (!validCoordinate(coord)) return { status: 'invalid' };
	const policy = require('../../cache/policy');
	const { getResource } = require('..');
	let store;
	try {
		store = opts.resourceStore || require('../../cache/proxy-cache').createCacheStore(
			path.join(require('../../cache/directory').getCacheDir(), 'resource-cache'));
	} catch { store = null; }
	const key = verdictKey(coord), now = Date.now();
	let saved = null;
	try { saved = store?.get(key) || null; } catch { saved = null; }
	const savedVerdict = extra => {
		try {
			const body = JSON.parse(Buffer.from(store.readBody(saved)).toString('utf8'));
			if (typeof body?.published !== 'boolean') return null;
			return { status: body.published ? 'found' : 'absent', checkedAt: saved.fetchedAt, saved: true, ...extra };
		} catch { return null; }
	};
	if (saved && (opts.offline ? policy.usableAge(saved.fetchedAt, now) : policy.fresh(saved.fetchedAt, saved.ttlMs, now, 'maven'))) {
		const verdict = savedVerdict();
		if (verdict) return verdict;
	}
	if (opts.offline) return { status: 'failed', error: 'no saved Maven Central answer' };
	try {
		const response = await getResource('maven', 'artifact', { path: pomPath(coord), method: 'HEAD' }, {
			store: opts.resourceStore, fetcher: opts.fetcher, requestTimeoutMs: 15000, noStore: true,
			headers: { 'User-Agent': 'vigievuln-archive-identity' }, ...(saved ? { savedCopy: true } : {}),
		});
		try { await response.body?.cancel(); } catch { /* no body */ }
		let status;
		if (response.ok) status = 'found';
		else if (response.status === 404 || response.status === 410) status = 'absent';
		else throw Error(require('..').failureText(response));
		const stale = response.headers.get('x-fad-proxy') === 'stale' || response.headers.get('x-fad-proxy-reason') === 'refresh-failed';
		const stamped = Date.parse(response.headers.get('x-fad-proxy-fetched-at') || '');
		const checkedAt = Number.isFinite(stamped) ? stamped : now;
		if (!stale && store) {
			try { store.put(key, Buffer.from(JSON.stringify({ published: status === 'found' })), {
				fetchedAt: checkedAt, ttlMs: policy.DEFAULT_TTL_MS, contentType: 'application/json' }); }
			catch { /* The verdict remains usable without persistence. */ }
		}
		return { status, checkedAt, ...(stale ? { refreshFailed: true } : {}) };
	} catch (error) {
		// A saved verdict older than the refresh lifetime is the fallback of a failed refresh.
		const fallback = saved && policy.usableAge(saved.fetchedAt, now) ? savedVerdict({ refreshFailed: true }) : null;
		return fallback || { status: 'failed', error: error.message };
	}
}

module.exports = { confirmCoordinate, validCoordinate, pomPath };
