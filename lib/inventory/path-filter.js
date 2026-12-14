/**
 * lib/inventory/path-filter.js — directory-walk pruning policy shared by every codec walker.
 *
 * Two layers:
 *   - default skips: each walker's own basename set (node_modules, vendor, target,
 *     .git, …). Bypassable with useDefaults=false (CLI --no-default-excludes).
 *   - user globs: --exclude-path / `excludePath` config, matched gitignore-style
 *     against the directory's path RELATIVE to the scan root (`srcRoot`). A bare
 *     `foo/bar` matches that directory and its whole subtree (`foo/bar/**`).
 *
 * makeDirFilter() returns a predicate over a child directory's ABSOLUTE path, so
 * it drops straight into parallel-walk's skipDir and the serial readdir walkers.
 *
 * @author: N.BRAUN
 * @email: pp9ping@gmail.com
 */
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { minimatch } = require("minimatch");

/**
 * Compile glob strings into (relPath) → bool matchers. Each glob prunes both the
 * matched directory itself and its whole subtree, so `packages/legacy/**` (or the
 * bare `packages/legacy`) stops the walk at `packages/legacy` — a manifest sitting
 * directly in it is never collected. Each matcher carries `.glob` (the original
 * trimmed pattern) so a caller can report WHICH glob matched (see makeDirFilter's
 * onSkip / collectExcludedDirs).
 */
function compileGlobs(globs) {
	return (globs || []).filter(Boolean).map(String).map(g => g.trim()).filter(Boolean).map(g => {
		// Paths match relative to srcRoot, so they're already root-anchored. Accept
		// `truc`, `/truc` and `./truc` as the same thing (strip a leading ./ or /).
		const base = g.replace(/^\.?\/+/, "").replace(/\/+$/, "");
		const patterns = base.endsWith("/**")
			? [base, base.slice(0, -3).replace(/\/+$/, "")] // dir + its subtree
			: [base, base + "/**"];
		const fn = rel => patterns.some(p => p && minimatch(rel, p, { dot: true }));
		fn.glob = g;
		return fn;
	});
}

/**
 * Superset of every walker's default-skip basename set (Maven core.js, detectCodecs,
 * npm parse.js, the composer/go/nuget/pypi/ruby/gradle/binary codecs, retire.js).
 * Used as the canonical "what the prune policy excludes" set for the report's
 * ignored-directories appendix (collectExcludedDirs). Individual walkers still use
 * their OWN narrower sets — this union is purely for reporting which dirs the scan
 * skipped. Keep in sync when a codec adds a SKIP entry.
 */
const DEFAULT_EXCLUDE_DIRS = new Set([
	// package stores / vendored trees
	"node_modules", "bower_components", "jspm_packages", "vendor", "packages", "site-packages",
	// build output
	"target", "dist", "build", "build-output", "out", "bin", "obj", "coverage", ".next", ".nuxt",
	// language caches / virtualenvs
	"__pycache__", ".venv", "venv", ".tox", ".mypy_cache", ".cache", ".m2", "tmp", "testdata",
	// VCS / IDE / tool metadata
	".git", ".svn", ".hg", ".idea", ".vscode", ".gradle", ".mvn",
]);

/**
 * Default excludes whose name denotes build output or scratch space. A lock file sitting
 * directly in such a directory is a manifest, not build output (a project keeps the
 * dependencies of its release tooling in `tools/build/composer.lock`): the walkers that
 * prune the directory still read that lock file, see lockFilesInPrunedDir. The other
 * default excludes are not here — package stores (node_modules, vendor, packages,
 * site-packages…), virtualenvs, caches and VCS/IDE metadata hold installed or tool
 * content, never the project's own lock.
 */
const LOCK_KEPT_EXCLUDE_DIRS = new Set(["build", "build-output", "dist", "out", "bin", "obj", "target", "coverage", "tmp"]);

/**
 * Build a skipDir(absChildDir) predicate.
 *   srcRoot       scan root the globs are relative to
 *   defaultSkip   Set of basenames the walker prunes by default (its own SKIP)
 *   excludePath   user glob strings
 *   useDefaults   when false, ignore defaultSkip entirely (--no-default-excludes)
 *   onSkip        optional (absChild, reason) callback fired when a dir is pruned;
 *                 reason is { type:"default", name } or { type:"exclude-path", glob }.
 *
 * The predicate carries `keepsLockFiles(absChildDir)`: true when it prunes that directory
 * for a default exclude of LOCK_KEPT_EXCLUDE_DIRS and no user glob excludes it. The
 * walker then still reads a lock file sitting directly in it (lockFilesInPrunedDir).
 */
function makeDirFilter({ srcRoot, defaultSkip = null, excludePath = [], useDefaults = true, onSkip = null } = {}) {
	const matchers = compileGlobs(excludePath);
	// The user glob that excludes this directory, if any.
	const userGlob = absChild => {
		if (!matchers.length || !srcRoot) return null;
		const rel = path.relative(srcRoot, absChild).split(path.sep).join("/");
		if (!rel || rel.startsWith("..")) return null;
		return matchers.find(m => m(rel)) || null;
	};
	function skipDir(absChild) {
		const name = path.basename(absChild);
		if (useDefaults && defaultSkip && defaultSkip.has(name)) {
			if (onSkip) onSkip(absChild, { type: "default", name });
			return true;
		}
		const hit = userGlob(absChild);
		if (hit) {
			if (onSkip) onSkip(absChild, { type: "exclude-path", glob: hit.glob });
			return true;
		}
		return false;
	}
	skipDir.keepsLockFiles = absChild => {
		const name = path.basename(absChild);
		if (!useDefaults || !defaultSkip || !defaultSkip.has(name) || !LOCK_KEPT_EXCLUDE_DIRS.has(name)) return false;
		return !userGlob(absChild);   // the user's exclusion wins: nothing in it is read
	};
	return skipDir;
}

/**
 * The names of the regular files sitting directly in a directory a walker has just pruned,
 * when the walker must still read its lock file: `skipDir` comes from makeDirFilter and
 * keeps the lock files of `absChild`, and at least one of `lockNames` is there. Null
 * otherwise. One directory listing, no descent: a lock deeper in the pruned directory
 * stays unread, and so does everything else in it.
 */
function lockFilesInPrunedDir(skipDir, absChild, lockNames) {
	if (typeof skipDir.keepsLockFiles !== "function" || !skipDir.keepsLockFiles(absChild)) return null;
	let entries;
	try { entries = fs.readdirSync(absChild, { withFileTypes: true }); } catch { return null; }
	const names = new Set(entries.filter(e => e.isFile()).map(e => e.name));
	return lockNames.some(n => names.has(n)) ? names : null;
}

/**
 * Among the lock files found in pruned directories (`kept`), those whose content is
 * byte-identical to a lock of the same name read elsewhere in the scan (`others`) or to
 * an earlier one of `kept`: build output often holds a copy of the project's lock, and a
 * copy must not be read twice. Identity is the SHA-256 of the file content; a file that
 * cannot be read is never called a copy. Returns the Set of paths not to read.
 */
function identicalLockCopies(kept, others) {
	const copies = new Set();
	if (!kept.length) return copies;
	const digests = new Map();
	const digest = fp => {
		if (!digests.has(fp)) {
			let value = null;
			try { value = crypto.createHash("sha256").update(fs.readFileSync(fp)).digest("hex"); } catch { /* unreadable: no identity */ }
			digests.set(fp, value);
		}
		return digests.get(fp);
	};
	const read = others.filter(Boolean);
	for (const fp of [...kept].sort()) {
		const mine = digest(fp);
		if (mine && read.some(o => path.basename(o) === path.basename(fp) && digest(o) === mine)) copies.add(fp);
		else read.push(fp);
	}
	return copies;
}

/**
 * Walk `srcRoot` once and return the ACTUAL directories the scan's prune policy
 * excludes — the report's ignored-directories appendix. Applies the same policy the
 * codec walkers do (DEFAULT_EXCLUDE_DIRS by basename + the user's --exclude-path
 * globs, both honoring --no-default-excludes), records each pruned dir relative to
 * the scan root with WHY it was pruned, and never descends into a pruned dir (so a
 * top-level `node_modules` is reported once, not its thousands of children).
 *
 * `lockFilesRead` are the paths of the lock files the codecs read. One that sits directly
 * in a directory pruned as build output (LOCK_KEPT_EXCLUDE_DIRS) was read although the
 * directory was not walked: the directory stays listed and its reason names that file.
 *
 * Returns [{ dir, type, reason }] sorted by path. `dir` is POSIX-relative to srcRoot.
 */
function collectExcludedDirs({ srcRoot, excludePath = [], defaultExcludes = true, lockFilesRead = [] } = {}) {
	if (!srcRoot) return [];
	let root;
	try { root = fs.realpathSync(path.resolve(srcRoot)); } catch { root = path.resolve(srcRoot); }
	// Names of the lock files read, by directory relative to the scan root.
	const locksIn = new Map();
	for (const fp of lockFilesRead || []) {
		const rel = path.relative(path.resolve(srcRoot), path.dirname(path.resolve(fp))).split(path.sep).join("/") || ".";
		if (!locksIn.has(rel)) locksIn.set(rel, new Set());
		locksIn.get(rel).add(path.basename(fp));
	}
	const found = [];
	const onSkip = (absChild, reason) => {
		const rel = path.relative(root, absChild).split(path.sep).join("/") || ".";
		const locks = reason.type === "default" && LOCK_KEPT_EXCLUDE_DIRS.has(reason.name) ? locksIn.get(rel) : null;
		found.push(reason.type === "default"
			? { dir: rel, type: "default", reason: `default-exclude (${reason.name})${locks ? `; lock file read: ${[...locks].sort().join(", ")}` : ""}` }
			: { dir: rel, type: "exclude-path", reason: `--exclude-path (${reason.glob})` });
	};
	const skipDir = makeDirFilter({ srcRoot: root, defaultSkip: DEFAULT_EXCLUDE_DIRS, excludePath, useDefaults: defaultExcludes !== false, onSkip });
	// Iterative DFS. We only ever descend into NON-pruned dirs, so the heavy trees
	// (node_modules, …) are cut at the top — the walk stays bounded by the real
	// source tree. A high guard backstops a pathological symlink-free deep tree.
	const stack = [root];
	let guard = 0;
	const GUARD_MAX = 2_000_000;
	while (stack.length && guard < GUARD_MAX) {
		const dir = stack.pop();
		let entries;
		try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { continue; }
		for (const e of entries) {
			if (!e.isDirectory()) continue;   // isDirectory() is false for symlinks → no loops
			guard++;
			const absChild = path.join(dir, e.name);
			if (skipDir(absChild)) continue;  // onSkip recorded it; do NOT descend
			stack.push(absChild);
		}
	}
	found.sort((a, b) => a.dir.localeCompare(b.dir));
	return found;
}

module.exports = { makeDirFilter, compileGlobs, collectExcludedDirs, lockFilesInPrunedDir, identicalLockCopies, DEFAULT_EXCLUDE_DIRS, LOCK_KEPT_EXCLUDE_DIRS };
