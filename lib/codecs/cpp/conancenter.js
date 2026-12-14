'use strict';

const { recipe, versionEvidence } = require('../../providers/conancenter/recipe');
const { coverageWarning } = require('./identity');
const { conanProduct } = require('../../providers/conancenter/products');

// The repository-lane gap last reported for a component, so that the product lane
// (conancenter-products.js) can tell when it assessed that component another way.
const notices = new WeakMap();
const repositoryNotice = dep => notices.get(dep) || null;

function eligibility(identity) {
	const pkg = identity.package;
	if (pkg?.manager !== 'conan') return 'not-conan';
	if (pkg.qualified || pkg.user || pkg.channel) return 'conancenter-user-channel-provenance-unverified';
	if (!pkg.version) return 'non-exact-package-requirement';
	const remote = pkg.remote;
	if (remote !== null && remote !== undefined && remote !== 'conancenter'
		&& !(remote && typeof remote === 'object' && remote.name === 'conancenter'
			&& (remote.url === undefined || typeof remote.url === 'string'
				&& ['https://center.conan.io', 'https://center2.conan.io'].includes(remote.url.replace(/\/$/, '')))))
		return 'conancenter-remote-provenance-unverified';
	return null;
}

async function establishIdentities(deps, opts = {}) {
	const pending = new Map();
	const targets = [...deps.values()].filter(d => d.ecosystem === 'cpp' && d.packageMetadata?.cpp?.package?.manager === 'conan');
	let done = 0;
	for (const dep of targets) {
		const identity = dep.packageMetadata.cpp;
		let reason = eligibility(identity), mapped = null, result = null;
		if (!reason) {
			try {
				if (!pending.has(dep.name)) pending.set(dep.name, recipe(dep.name, opts));
				result = await pending.get(dep.name);
				mapped = result.data ? versionEvidence(result.data, dep.version) : null;
				reason = result.reason || mapped?.reason;
			} catch (error) {
				reason = opts.offline ? 'conancenter-cached-evidence-unavailable' : 'conancenter-evidence-unavailable';
				result = { error: error.message };
			}
		}
		// Keep the occurrence key tied to the Conan coordinate/revision, not the
		// availability of mutable registry metadata on this run.
		identity.repository = mapped?.repository || null;
		identity.tag = mapped?.tag || null;
		identity.commit = mapped?.commit || null;
		identity.modifications = mapped?.evidence?.patches?.length ? { patches: mapped.evidence.patches } : null;
		identity.conancenter = { ...result?.evidence, ...mapped?.evidence, ...(result?.error ? { error: result.error } : {}),
			...(result?.status ? { httpStatus: result.status } : {}), productIdentity: conanProduct(dep.name)?.cpe || 'no-established-cpe' };
		identity.assessment = { status: reason ? 'not-matchable' : 'not-assessed', reason: reason || null };
		Object.assign(dep.versionSource, { repository: identity.repository, tag: identity.tag, commit: identity.commit });
		notices.delete(dep);
		if (reason) {
			const warning = coverageWarning(dep);
			notices.set(dep, warning);
			opts.onWarning?.(warning);
		}
		else if (result?.evidence?.stale) opts.onWarning?.({ type: 'registry-metadata', ecosystem: 'cpp', severity: 'info',
			message: `ConanCenter: ${dep.name} uses source evidence cached on ${new Date(result.evidence.fetchedAt).toISOString()}; refresh online to check recipe changes.` });
		opts.onProgress?.(++done, targets.length);
	}
	return { outdated: [], deprecated: [], private: [], licensed: [] };
}
module.exports = { eligibility, establishIdentities, repositoryNotice };
