'use strict';

const contexts = { requires: 'compile', build_requires: 'build', tool_requires: 'build', test_requires: 'test', python_requires: 'build' };

function reference(raw, extra = {}) {
	if (typeof raw !== 'string' || raw.length > 4096) throw Error('invalid Conan reference');
	// The recipe and binary revisions stay packaging evidence, never Git commits.
	const m = /^([^/\s@#:]+)\/([^@#:%]+)(?:@([^/\s#:%]*)\/([^\s#:%]*))?(?:#([^:%\s]+))?(?:%([0-9.]+))?(?::([^#%\s]+)(?:#([^%\s]+))?(?:%([0-9.]+))?)?$/.exec(raw);
	if (!m) return { name: raw, reason: 'unreadable-package-reference', declaration: raw, ...extra };
	const version = m[2].trim();
	const exact = /^[A-Za-z0-9][A-Za-z0-9._+-]*$/.test(version) && !/^(latest|head|master|main)$/i.test(version);
	return { name: m[1], version: exact ? version : null, declaration: raw,
		reason: exact ? 'conancenter-evidence-not-loaded' : 'non-exact-package-requirement',
		package: { manager: 'conan', name: m[1], version: exact ? version : null, requirement: version,
			user: m[3] || null, channel: m[4] || null, ...(m[3] !== undefined ? { qualified: true } : {}),
			...(extra.remote != null ? { remote: extra.remote } : {}), recipeRevision: m[5] || null, timestamp: m[6] || null,
			packageId: m[7] || null, packageRevision: m[8] || null, packageTimestamp: m[9] || null }, ...extra };
}
module.exports = { contexts, reference };
