'use strict';

const crypto = require('node:crypto');
const { canonicalRepository, normalizeRepositoryQuery } = require('./repository-identity');
const { repositoryQuery } = require('../../codecs/cpp/identity');
// A record's content identity, whatever the key order of the response (advisories/store.js).
const hash = document => require('../../advisories/store').documentHash(document);
// Consultations saved before that hashed the document as received.
const legacyHash = document => crypto.createHash('sha256').update(JSON.stringify(document ?? null)).digest('hex');
const sameDocument = (document, fingerprint) => !!document && typeof fingerprint === 'string' && (hash(document) === fingerprint || legacyHash(document) === fingerprint);
const validId = id => typeof id === 'string' && /^[A-Za-z0-9][A-Za-z0-9._+-]{0,255}$/.test(id);

function queryTuple(kind, params) {
	const q = normalizeRepositoryQuery(kind, params);
	return { source: 'osv', ecosystem: 'GIT', name: q.repository,
		version: JSON.stringify([1, kind, q.commit || q.tag]) };
}

// A commit consultation is global in OSV. Require the declared repository in
// affected ranges before attributing any returned advisory to this component.
function scopedAffected(document, repository) {
	return (document.affected || []).flatMap(a => {
		const ranges = (a.ranges || []).filter(r => r?.type === 'GIT' && canonicalRepository(r.repo) === repository);
		if (!ranges.length) return [];
		const singleRepository = (a.ranges || []).every(r => r?.type === 'GIT' && canonicalRepository(r.repo) === repository);
		return [{ ...a, ranges, versions: singleRepository ? a.versions || [] : [] }];
	});
}

async function fetchConsultation(kind, params, store, opts) {
	const provider = require('..');
	const { observation } = require('./query');
	const seen = new Set(), ids = new Set(), observations = [];
	let token;
	for (let page = 0; ; page++) {
		if (page >= 100) throw Error('OSV repository pagination limit');
		const response = await provider.getResource('osv', kind, { ...params, ...(token ? { page_token: token } : {}) },
			{ fetcher: opts.fetcher, forceRefresh: true });
		if (!response.ok) throw Error(`OSV repository query HTTP ${response.status}`);
		observations.push(observation(response));
		const body = await response.json();
		if (!body || typeof body !== 'object' || Array.isArray(body) || body.error
			|| (body.vulns !== undefined && (!Array.isArray(body.vulns) || !body.vulns.every(v => validId(v?.id))))) throw Error('invalid OSV repository result');
		for (const v of body.vulns || []) ids.add(v.id);
		if (ids.size > 10000) throw Error('OSV repository advisory limit');
		if (body.next_page_token === undefined || body.next_page_token === '') break;
		token = body.next_page_token;
		if (typeof token !== 'string' || seen.has(token)) throw Error('invalid OSV repository pagination token');
		seen.add(token);
	}
	const records = [];
	for (const id of ids) {
		const response = await provider.getResource('osv', 'vuln', { id }, { fetcher: opts.fetcher, forceRefresh: true });
		if (!response.ok) throw Error(`OSV repository detail ${id} HTTP ${response.status}`);
		const document = await response.json();
		if (document?.id !== id || !Array.isArray(document.affected)) throw Error('invalid OSV repository detail');
		const observed = observation(response);
		observations.push(observed);
		records.push({ source: 'osv', document, fetchedAt: observed.fetchedAt,
			provenance: { ...observed, origin: provider.resourceOrigin(), transport: provider.hasProxyRoute() ? 'proxy' : 'direct' } });
	}
	const query = { ...queryTuple(kind, params), ids: [...ids], complete: true,
		fetchedAt: Math.min(...observations.map(o => o.fetchedAt)), provenance: {
			kind, policy: 1, repository: params.repository, selector: params.commit || params.tag,
			origin: provider.resourceOrigin(), transport: provider.hasProxyRoute() ? 'proxy' : 'direct',
			stale: observations.some(o => o.stale),
			...(observations.some(o => o.refreshFailure) ? { refreshFailure: observations.find(o => o.refreshFailure).refreshFailure } : {}),
			documentHashes: Object.fromEntries(records.map(r => [r.document.id, hash(r.document)])),
		} };
	// Atomic publication of the complete set and its documents. Failed pages or
	// details leave the previous consultation intact, including its original date.
	store.commit({ records, queries: [query] });
}

async function queryRepositoryDeps(deps, opts = {}) {
	if (!deps.length) return [];
	const store = opts.store || require('../../advisories/store').openAdvisoryStore({ cacheDir: opts.cacheDir || require('../../cache/directory').getCacheDir() });
	const { vulnToMatch, staleSeverity } = require('./query');
	const policy = require('../../cache/policy');
	const tooOld = query => !!query && (!policy.withinMaxAge(query.fetchedAt) || opts.maxAdvisoryAgeMs > 0 && Date.now() - query.fetchedAt > opts.maxAdvisoryAgeMs);
	const matches = [];
	const warn = (dep, type, message, extra = {}) => opts.onWarning?.({ type, ecosystem: 'cpp', component: dep.name, manifestPath: dep.manifestPaths?.[0], evidence: dep.packageMetadata?.cpp, message, ...extra });
	try {
		for (const dep of deps) {
			const identity = dep.packageMetadata?.cpp, input = repositoryQuery(dep);
			if (!input) {
				// Assessed by product name and version instead (lib/codecs/cpp/conancenter-products.js).
				if (require('../../codecs/cpp/conancenter').repositoryNotice(dep)?.supersededBy) continue;
				// The reason says whether the declaration lacks an identity (a limit) or VigieVuln could not read it.
				warn(dep, 'osv-coverage', `C/C++: ${dep.name} is not matchable; ${identity?.assessment?.reason || 'source identity unavailable'}.`,
					{ kind: require('../../scan/reliability').cppReasonKind(identity?.assessment?.reason) });
				continue;
			}
			const { kind, ...params } = input, tuple = queryTuple(kind, params);
			let query = store.getQuery(tuple, { ttlMs: opts.queryTtlMs ?? 4 * 3600000 });
			let failed = false;
			const changed = query?.ids.some(id => !sameDocument(store.getRecord('osv', id)?.document, query.provenance?.documentHashes?.[id]));
			// --max-advisory-age (the run's policy, or opts.maxAdvisoryAgeMs): online, an older consultation is asked again.
			// --reuse-cache: a complete saved consultation past its lifetime is used as it is.
			const reused = !!query && !query.fresh && query.complete && !query.provenance?.stale && !query.provenance?.refreshFailure && policy.reuseSaved(query.fetchedAt);
			if (!opts.offline && ((!query?.fresh && !reused) || tooOld(query) || !!query && policy.pastMaxAge(query.fetchedAt, Date.now(), 'osv') || changed || opts.forceUpdate || policy.shouldForceUpdate())) {
				try {
					await fetchConsultation(kind, params, store, opts);
					query = store.getQuery(tuple, { ttlMs: opts.queryTtlMs ?? 4 * 3600000 });
				} catch (error) {
					failed = true;
					warn(dep, 'source-unavailable', `OSV repository consultation failed for ${dep.name}: ${error.message}`);
				}
			}
			identity.assessment = { status: 'unknown', reason: 'exact-consultation-unavailable' };
			// Offline, nothing saved is a limit of the replay (policy.savedDataNote); online it is a failure.
			if (!query) { warn(dep, 'osv-coverage', `OSV: no complete saved repository consultation for ${dep.name}; not clean.`, policy.savedDataNote(opts.offline, 'osv', 'missing')); continue; }
			// A consultation older than --max-advisory-age is no answer, offline or after a failed refresh: as if none were saved.
			if (tooOld(query)) { warn(dep, 'osv-coverage', `OSV: ${policy.tooOld(`the saved repository consultation for ${dep.name}`, query.fetchedAt)}; not clean.`, policy.savedDataNote(opts.offline, 'osv', 'too-old', query.fetchedAt)); continue; }
			// Offline the saved consultation is taken as it is, whatever its age or freshness mark (its date is in the evidence).
			let usable = opts.offline || (!failed && !query.provenance?.stale && !query.provenance?.refreshFailure);
			if (!opts.offline && ((!query.fresh && !reused) || !usable)) {
				const severity = staleSeverity(query, opts.offline, opts.maxAdvisoryAgeMs);
				warn(dep, 'source-stale', `OSV: repository consultation for ${dep.name} was collected ${new Date(query.fetchedAt).toISOString()}.`, severity ? { severity } : {});
				usable = false;
			}
			let count = 0;
			// A consultation that could not be used is a failure; a record without a range for this repository is not.
			const consultationUsable = usable;
			let recordChanged = false;
			for (const id of query.ids) {
				const record = store.getRecord('osv', id), document = record?.document;
				if (document?.withdrawn) continue;
				// Git ancestry cannot be reconstructed from newer range boundaries.
				if (!sameDocument(document, query.provenance?.documentHashes?.[id])) {
					usable = false; recordChanged = true;
					warn(dep, 'osv-coverage', `OSV: ${id} changed after the repository consultation; applicability is unknown.`, { kind: 'failure', reason: 'osv-record-changed' });
					continue;
				}
				const affected = scopedAffected(document, params.repository);
				if (!affected.length) {
					usable = false;
					warn(dep, 'osv-coverage', `OSV: ${id} has no affected range for the declared repository of ${dep.name}.`, { kind: 'limit', reason: 'osv-repository-range-missing' });
					continue;
				}
				const match = vulnToMatch(dep, { ...document, affected });
				match.cve.applicabilityEvidence = [{ kind: 'declared-source', evidence: {
					observation: identity.observation, repository: params.repository, queryKind: kind,
					selector: params.commit || params.tag, fetchedAt: query.fetchedAt,
					advisoryId: document.id, modified: document.modified || null, aliases: document.aliases || [],
					affected, references: document.references || [], transport: query.provenance.transport,
					statement: 'Affected declared upstream source; build selection and runtime presence are not established.',
				} }];
				matches.push(match); count++;
			}
			identity.assessment = { status: count ? 'affected' : 'unknown',
				reason: count ? null : usable ? 'no-returned-advisory-not-proof-of-safety' : 'incomplete-consultation',
				consultationComplete: usable, fetchedAt: query.fetchedAt };
			// After a complete consultation this is what OSV holds; otherwise the stale or failed consultation is the failure.
			if (!count) warn(dep, 'osv-coverage', `OSV: no repository advisory was established for ${dep.name}; this is not proof of safety or remediation.`,
				consultationUsable && usable ? { kind: 'limit', reason: 'osv-repository-no-advisory' } : consultationUsable && !recordChanged ? { kind: 'limit', reason: 'osv-repository-range-missing' }
					: { kind: 'failure', reason: 'incomplete-consultation' });
			if (usable) opts.onConsulted?.(dep, 'osv', undefined, query.fetchedAt);
		}
		return matches;
	} finally { if (!opts.store) store.close(); }
}
module.exports = { queryRepositoryDeps, queryTuple, scopedAffected };
