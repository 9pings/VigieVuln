'use strict';

const crypto = require('node:crypto');
const { makeDepRecord } = require('../../inventory/dep-record');
const { canonicalRepository, validCommit, validTag } = require('../../providers/osv/repository-identity');

// Identity belongs to the declared source, not a package-name/CPE guess. Keep it
// in packageMetadata so the existing JSON export preserves the complete evidence.
function makeSourceDependency(input) {
	const repository = canonicalRepository(input.repository);
	const commit = validCommit(input.commit) ? input.commit.toLowerCase() : null;
	const tag = validTag(input.tag) ? input.tag : null;
	const reason = input.reason || (!repository ? 'upstream-repository-unknown'
		: commit && tag ? 'conflicting-selectors' : !commit && !tag ? 'exact-selector-unavailable'
			: input.modifications ? 'modified-source-applicability-unknown' : null);
	const version = input.version || commit || tag || null;
	const dep = makeDepRecord({ ecosystem: 'cpp', name: input.name, version,
		manifestPath: input.manifestPath, scope: input.scope || 'compile',
		isDev: ['build', 'test'].includes(input.scope), provenance: 'declared' });
	const identity = { schema: 1, format: input.format, observation: input.observation || 'declared',
		repository, commit, tag, relation: input.relation || 'unknown', package: input.package || null, declaration: input.declaration || null,
		modifications: input.modifications || null, evidence: input.evidence || [],
		assessment: { status: reason ? 'not-matchable' : 'not-assessed', reason } };
	dep.packageMetadata = { cpp: identity };
	dep.versionSource = { via: input.format, observation: identity.observation, repository, commit, tag };
	dep.manager = input.manager || input.format;
	// Keep independent locations/contexts/recipe revisions distinct. Only identical
	// occurrences may combine evidence paths; a version is never chosen by ordering.
	const occurrence = JSON.stringify([input.location || input.manifestPath, input.name, dep.scope,
		repository, commit, tag, version, identity.package, identity.modifications]);
	dep.coordKey = `cpp:${crypto.createHash('sha256').update(occurrence).digest('hex')}`;
	dep.versionRelations = version ? { [version]: [input.relation || 'unknown'] } : {};
	return dep;
}

function repositoryQuery(dep) {
	const identity = dep.packageMetadata?.cpp;
	if (!identity || identity.assessment.status === 'not-matchable' || !identity.repository) return null;
	if (identity.commit) return { kind: 'repository-commit', repository: identity.repository, commit: identity.commit };
	if (identity.tag) return { kind: 'repository-tag', repository: identity.repository, tag: identity.tag };
	return null;
}

function coverageWarning(dep) {
	const identity = dep.packageMetadata.cpp;
	const reason = identity.assessment.reason;
	const sourceAdvice = 'Review the upstream source and patches; record an exact unmodified upstream repository and tag or commit for assessment.';
	const advice = reason === 'conancenter-relay-operation-unsupported'
		? 'Update the configured relay to support conancenter/recipe, then retry.'
		: ['conancenter-user-channel-provenance-unverified', 'conancenter-remote-provenance-unverified', 'non-exact-package-requirement'].includes(reason)
			? sourceAdvice : identity.package?.manager === 'conan'
				? 'Retry online to cache ConanCenter source evidence and OSV consultations, then replay offline. ' + sourceAdvice
				: 'Record an exact unmodified upstream repository and tag or commit, then retry with advisory sources available.';
	return { type: 'dependency-coverage', ecosystem: 'cpp', manifestPath: dep.manifestPaths[0],
		reason: identity.assessment.reason, component: dep.name, evidence: identity,
		message: `C/C++: ${dep.name} is inventoried but not matchable (${identity.assessment.reason}); no clean verdict is established. `
			+ advice };
}

// Generic occurrence-qualified identifiers do not claim a package registry or CPE.
function purl(dep) {
	if (!dep.coordKey?.startsWith('cpp:')) return null;
	return `pkg:generic/${encodeURIComponent(dep.name)}${dep.version ? `@${encodeURIComponent(dep.version)}` : ''}?occurrence=${dep.coordKey.slice(4)}`;
}

module.exports = { makeSourceDependency, repositoryQuery, coverageWarning, purl };
