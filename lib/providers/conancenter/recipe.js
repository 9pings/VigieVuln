'use strict';

const crypto = require('node:crypto');
const yaml = require('js-yaml');
const { canonicalRepository, validTag } = require('../osv/repository-identity');
const MAX_BYTES = 256 * 1024;
const plain = v => v && typeof v === 'object' && !Array.isArray(v);

function parseRecipe(text) {
	if (typeof text !== 'string' || Buffer.byteLength(text) > MAX_BYTES) throw Error('oversized ConanCenter YAML');
	// No executable YAML types, merges or aliases are needed for source metadata.
	let depth = 0, nodes = 0;
	const data = yaml.load(text, { schema: yaml.JSON_SCHEMA, listener(event, state) {
		if (state.anchor != null) throw Error('ConanCenter YAML anchors are unsupported');
		if (event === 'open') { if (++depth > 32 || ++nodes > 30000) throw Error('ConanCenter YAML structure limit'); }
		else depth--;
	} });
	if (!plain(data) || !plain(data.sources) || Object.keys(data.sources).length > 2000
		|| data.patches !== undefined && !plain(data.patches)) throw Error('invalid ConanCenter source metadata');
	return data;
}

function sourceSelector(value) {
	if (typeof value !== 'string' || value.length > 2048 || /[\s\\%]/.test(value)
		|| value.split('/').some(s => s === '.' || s === '..')) return null;
	let url;
	try { url = new URL(value); } catch { return null; }
	if (url.protocol !== 'https:' || url.hostname !== 'github.com' || url.port || url.username || url.password || url.search || url.hash) return null;
	const match = /^\/([^/]+)\/([^/]+)\/(?:archive\/(?:refs\/tags\/)?(.+)\.(?:tar\.gz|tar\.bz2|tar\.xz|zip)|releases\/download\/([^/]+)\/[^/]+)$/.exec(url.pathname);
	if (!match) return null;
	const repository = canonicalRepository(`https://github.com/${match[1]}/${match[2]}`), selector = match[3] || match[4];
	if (!repository || !validTag(selector)) return null;
	// An archive SHA selector might be a tag object, not its peeled commit.
	return { repository, tag: selector, commit: null };
}

function versionEvidence(data, version) {
	if (!Object.hasOwn(data.sources, version)) return { reason: 'conancenter-version-entry-missing' };
	const source = data.sources[version], patches = data.patches?.[version];
	if (!plain(source) || typeof source.sha256 !== 'string' || !/^[a-fA-F0-9]{64}$/.test(source.sha256))
		return { reason: 'conancenter-source-checksum-missing' };
	const urls = typeof source.url === 'string' ? [source.url] : source.url;
	if (!Array.isArray(urls) || !urls.length || urls.length > 16 || urls.some(u => typeof u !== 'string' || u.length > 2048))
		return { reason: 'conancenter-source-urls-missing' };
	const evidence = { urls, sha256: source.sha256.toLowerCase(), patches: patches || [] };
	if (patches !== undefined && (!Array.isArray(patches) || patches.length > 100 || patches.some(p => !plain(p))))
		return { evidence, reason: 'conancenter-patch-metadata-invalid' };
	const selectors = [...new Map(urls.map(sourceSelector).filter(Boolean).map(s => [JSON.stringify(s), s])).values()];
	if (selectors.length > 1) return { evidence, reason: 'conancenter-conflicting-source-selectors' };
	const selector = selectors[0];
	if (!selector) return { evidence, reason: 'conancenter-upstream-repository-unmapped' };
	if (patches?.length) return { ...selector, evidence, reason: 'conancenter-patched-source-applicability-unknown' };
	// A differing release series can identify another language/subproduct. Do not
	// invent a translation between Conan and upstream release numbering.
	const tagVersion = selector.tag?.match(/(?:^|[^0-9])([0-9]+(?:[._][0-9]+)+[a-z]?)$/)?.[1]?.replaceAll('_', '.');
	if (selector.tag && tagVersion !== version) return { ...selector, evidence, reason: 'conancenter-upstream-version-alias-unverified' };
	return { ...selector, evidence, reason: null };
}

async function recipe(name, opts = {}) {
	const provider = require('..');
	const store = opts.resourceStore || require('../../cache/resource/sqlite-store').createCacheStore(
		require('node:path').join(opts.cacheDir || require('../../cache/directory').getCacheDir(), 'resource-cache'));
	// ConanCenter's 404 (no recipe under that name) is an answer: saved beside the recipes, so
	// that an offline replay states it as the online scan did instead of missing evidence.
	const notFoundKey = provider.providerKey('conancenter', 'recipe', { name }) + ':not-found';
	const notFound = { reason: 'conancenter-recipe-missing', status: 404 };
	let response;
	try {
		response = await provider.getResource('conancenter', 'recipe', { name }, {
			store, noStore: true, offline: !!opts.offline, fetcher: opts.fetcher, forceRefresh: opts.forceUpdate, requestTimeoutMs: 15000,
		});
	} catch (error) {
		if (opts.offline && store.get(notFoundKey)) return notFound;
		throw error;
	}
	// Offline, the later of a saved recipe and a saved 404 is the answer.
	if (opts.offline && response.ok) {
		const saved = store.get(notFoundKey);
		if (saved && saved.fetchedAt > require('../common').responseFetchedAt(response)) { await response.body?.cancel(); return notFound; }
	}
	if (!response.ok) {
		// A 404, or an absence the proxy remembers (HTTP 410, source_not_found): ConanCenter's answer.
		const absent = response.status === 404 || response.vigievulnFailure?.class === 'source-not-found';
		// Like a recipe, a relay's answer is saved only when the relay dates it.
		if (absent && !opts.offline && response.headers.get('x-fad-proxy') !== 'stale'
			&& (!provider.hasProxyRoute() || Number.isFinite(Date.parse(response.headers.get('x-fad-proxy-fetched-at') || ''))))
			store.put(notFoundKey, 'HTTP 404', { fetchedAt: require('../common').responseFetchedAt(response), ttlMs: require('./index').ttlMs, contentType: 'text/plain' });
		let reason = absent ? 'conancenter-recipe-missing' : 'conancenter-provider-unavailable';
		if (response.status === 400 && provider.hasProxyRoute()) {
			// Older relays reject unknown operations before contacting the source.
			try {
				const chunks = []; let bytes = 0;
				for await (const chunk of response.body) {
					if ((bytes += chunk.length) > 4096) break;
					chunks.push(Buffer.from(chunk));
				}
				if (bytes <= 4096 && JSON.parse(Buffer.concat(chunks).toString('utf8')).error === 'unknown resource conancenter/recipe')
					reason = 'conancenter-relay-operation-unsupported';
			} catch { /* An unreadable refusal remains a provider gap. */ }
		}
		return { reason, status: response.status };
	}
	const chunks = []; let bytes = 0;
	for await (const chunk of response.body) {
		bytes += chunk.length;
		if (bytes > MAX_BYTES) throw Error('oversized ConanCenter recipe');
		chunks.push(Buffer.from(chunk));
	}
	const body = Buffer.concat(chunks), text = new TextDecoder('utf-8', { fatal: true }).decode(body);
	const data = parseRecipe(text);
	const evidence = { source: 'conancenter', url: require('./index').build('recipe', { name }).url,
		fetchedAt: require('../common').responseFetchedAt(response), metadataSha256: crypto.createHash('sha256').update(body).digest('hex'),
		stale: response.headers.get('x-fad-proxy') === 'stale', recipeRevisionVerified: false };
	if (!opts.offline && provider.hasProxyRoute() && !Number.isFinite(Date.parse(response.headers.get('x-fad-proxy-fetched-at') || '')))
		return { data, evidence, reason: 'conancenter-relay-observation-date-missing' };
	// Cache only validated, dated evidence. Otherwise an undated relay answer
	// could acquire a local timestamp and look trustworthy on the next read.
	// This portable cache also retains validated hosted answers for offline use.
	if (!opts.offline && !evidence.stale) {
		store.put(provider.providerKey('conancenter', 'recipe', { name }), body,
			{ fetchedAt: evidence.fetchedAt, ttlMs: require('./index').ttlMs, contentType: 'text/plain' });
		store.purge?.(notFoundKey);
	}
	// Offline replay uses the dated recipe snapshot. A failed online refresh is
	// different: it must not silently authorize a new current assessment.
	return { data, evidence, reason: evidence.stale && !opts.offline ? 'conancenter-evidence-stale' : null };
}
module.exports = { recipe, parseRecipe, versionEvidence, sourceSelector, MAX_BYTES };
