'use strict';
const { compareSemver } = require('../../providers/osv/db');
const { isPublicSource } = require('./parse');
const pLimit = require('p-limit');
const TTL = 4 * 3600 * 1000;
function parseIndex(text, name) {
	const rows = String(text).trim().split(/\r?\n/).filter(Boolean).map(line => JSON.parse(line));
	if (!rows.length || rows.some(r => r.name?.toLowerCase() !== name.toLowerCase() || compareSemver(r.vers, r.vers) !== 0 || typeof r.yanked !== 'boolean'))
		throw new Error('invalid crates.io sparse index');
	const stable = rows.filter(r => !r.yanked && !r.vers.split('+')[0].includes('-')).sort((a, b) => compareSemver(b.vers, a.vers));
	return { latest: stable[0]?.vers || null, yanked: rows.filter(r => r.yanked).map(r => r.vers) };
}
async function checkCargoRegistryDeps(deps, opts = {}) {
	const { offline, allLibs = true, concurrency = 8, fetcher = globalThis.fetch, onWarning, onProgress } = opts;
	const result = { deprecated: [], outdated: [], licensed: [], private: [] };
	const targets = [...deps.values()].filter(d => d.ecosystem === 'cargo');
	if (!targets.length) return result;
	const root = opts.cacheDir || require('../../cache/directory').getCacheDir();
	const cache = require('../../cache/json').load(root, 'crates-io', { entries: {}, meta: {} });
	const limit = pLimit(concurrency); let done = 0;
	let missingOffline = 0;
	await Promise.all(targets.map(dep => limit(async () => {
		try {
			if (dep.cargoSource != null && !isPublicSource(dep.cargoSource)) { result.private.push({ dep, ecosystem: 'cargo', reason: 'non-public-source' }); return; }
			if (!dep.version) return;
			let entry = Object.hasOwn(cache.entries, dep.name) ? cache.entries[dep.name] : null;
			const fresh = entry && require('../../cache/policy').fresh(entry.fetchedAt, TTL);
			if (!offline && (!fresh || require('../../providers').hasHostedProxy())) {
				try {
					const response = await require('../../providers').getResource('cargo', 'crate-index', { name: dep.name }, { fetcher });
					if (!response.ok) throw new Error(`HTTP ${response.status}`);
					entry = { ...parseIndex(await response.text(), dep.name), fetchedAt: require('../../providers/common').responseFetchedAt(response, Date.now()) };
					cache.entries[dep.name] = entry;
					if (response.headers?.get('x-fad-proxy') === 'stale' && !response.headers?.get('x-fad-proxy-fetched-at')) entry.fetchedAt = 1;
					if (response.headers?.get('x-fad-proxy') === 'stale') onWarning?.({ type: 'registry-metadata', ecosystem: 'cargo', message: `crates.io returned stale metadata for ${dep.name}.` });
				} catch (e) { onWarning?.({ type: 'registry-metadata', ecosystem: 'cargo', message: `crates.io metadata unavailable for ${dep.name}: ${e.message}${entry ? '; using cached metadata' : ''}.` }); }
			} else if (offline && !entry) missingOffline++;
			if (!entry) return;
			for (const version of dep.versions?.length ? dep.versions : [dep.version]) {
				const item = { dep: { ...dep, version } };
				require('../../findings/attribution').attributeMatchOrigins([item]);
				if (entry.yanked.includes(version)) result.deprecated.push({ ...item, reason: 'This crate version is yanked on crates.io.', source: 'crates.io' });
				if (allLibs && entry.latest && compareSemver(entry.latest, version) > 0) result.outdated.push({ ...item, latest: entry.latest, releaseDate: null });
			}
		} finally { onProgress?.(++done, targets.length); }
	})));
	if (missingOffline) onWarning?.({ type: 'registry-metadata', ecosystem: 'cargo',
		message: `No cached crates.io metadata for ${missingOffline} crate(s); latest/yanked status is unknown offline.` });
	if (!offline) {
		const stamps = Object.values(require('../../cache/json').allEntries(cache.entries)).map(e => e.fetchedAt).filter(Number.isFinite);
		if (stamps.length) cache.meta.fetchedAt = Math.min(...stamps);
		require('../../cache/json').save(root, 'crates-io', cache);
	}
	return result;
}
module.exports = { checkCargoRegistryDeps, parseIndex };
