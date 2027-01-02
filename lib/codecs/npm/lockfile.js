'use strict';
/**
 * lib/codecs/npm/lockfile.js — one contract for the lockfiles of npm, Yarn, pnpm and Bun, shared by the source
 * collector (./collect.js) and the system one (lib/cli-collect.js):
 *   readLockfile(file) → { lock, problem }
 *     lock     what was read, null when nothing could be
 *     problem  why versions of this lockfile may be missing: null for a lock read in full. Never a quote of the file.
 * A parser throws (lockError) when the file is no lockfile, or returns what it read with `parseError`. A lock that
 * holds nothing is right for a project that depends on nothing, and a problem beside a package.json that declares packages.
 */
const fs = require('fs');
const path = require('path');

const NOT_A_LOCK = 'not a lockfile', CONFLICT = 'merge conflict markers';
const isObject = value => !!value && typeof value === 'object' && !Array.isArray(value);
const LOCAL_SPEC = /^(?:workspace|file|link|portal):/;

/** `reason` is ours and can be shown anywhere; `detail` can quote the file. */
function lockError(file, reason, detail = null, format = path.basename(file)) {
	return Object.assign(new Error(`${format} parse failed (${file}): ${detail || reason}`), { reason });
}
const hasConflict = text => /^(?:<{7}|>{7})(?: |\r?$)/m.test(text);
/** The text of a lockfile, without byte order mark. Conflict markers are refused unless the format can be read around them. */
function readLockText(file, { conflicts = false } = {}) {
	const text = fs.readFileSync(file, 'utf8').replace(/^\uFEFF/, '');
	if (!conflicts && hasConflict(text)) throw lockError(file, CONFLICT);
	return text;
}
const entriesProblem = n => n ? `${n} unreadable entr${n > 1 ? 'ies' : 'y'}` : null;
const missingProblem = n => n ? `${n} declared package${n > 1 ? 's' : ''} without an entry` : null;

const PARSERS = {
	'package-lock.json': 'parsePackageLock', 'npm-shrinkwrap.json': 'parsePackageLock', 'yarn.lock': 'parseYarnLockV1',
	'pnpm-lock.yaml': 'parsePnpmLock', 'bun.lock': 'parseBunLock',
};

/** How many packages the package.json files a lock covers declare, and that it does not know. */
function declaredUnknown(file, known, skipDir) {
	const { loadRootManifests, pnpmPatterns, canBeMember } = require('./parse'), dir = path.dirname(file);
	const manifests = loadRootManifests(dir, skipDir, path.basename(file) === 'pnpm-lock.yaml' ? pnpmPatterns(dir) : []), missing = new Set();
	const members = new Set(manifests.map(m => m.pkg.name).filter(Boolean));
	for (const { pkg } of manifests) {
		if (require('./manifest-kind').isClibManifest(pkg)) continue;
		for (const [name, spec] of [pkg.devDependencies, pkg.dependencies].filter(isObject).flatMap(Object.entries)) {
			// A member nobody looked at has no entry either: ./collect.js says that the name is not assessed.
			if (manifests.skipped && canBeMember(spec)) continue;
			if (!LOCAL_SPEC.test(spec) && !members.has(name) && !Object.hasOwn(pkg.optionalDependencies || {}, name) && !known?.has(name)) missing.add(name);
		}
	}
	return missing.size;
}

/** `skipDir`: the directories of the project the caller leaves out, never read for the members of a workspace. */
function readLockfile(file, { maxBytes = Infinity, skipDir } = {}) {
	try {
		if (fs.statSync(file).size > maxBytes) return { lock: null, problem: `file exceeds ${maxBytes / 1048576} MiB` };
		const lock = require('./parse')[PARSERS[path.basename(file)]](file, { skipDir });
		const problem = lock.parseError || (lock.deps.length ? null : missingProblem(declaredUnknown(file, lock.names, skipDir)));
		return { lock, problem };
	} catch (error) {
		const reason = error.reason || (['EACCES', 'EPERM'].includes(error.code) ? 'permission denied' : error.code ? 'read error' : 'unexpected contents');
		return { lock: null, problem: reason, error };
	}
}

/** The sentence of the parse-error warning. */
const problemMessage = (name, { lock, problem }) => lock?.deps.length
	? `${name} could be read in part only (${problem}): versions it locks can be missing from this report`
	: `${name} could not be read (${problem}): the versions it locks are not in this report`;

module.exports = { LOCK_NAMES: Object.keys(PARSERS), readLockfile, problemMessage, readLockText, lockError, hasConflict, isObject, entriesProblem, missingProblem, NOT_A_LOCK, CONFLICT };
