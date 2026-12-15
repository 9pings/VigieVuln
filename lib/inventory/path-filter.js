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
 * A third rule concerns only the walks that read manifests and lock files (the codecs,
 * their detection, manifestDirFilter): test fixtures, see testFixtureDir. It is a
 * default exclude, so --no-default-excludes lifts it too.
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
 * Test fixtures: the data a project's tests read — sample projects, lock files of other
 * versions, broken or minimal manifests (Magento's dev/tests/…/_files/…/composer.lock,
 * Drupal's tests/fixtures/, PrestaShop's tests/Unit/Resources/, Ghost's test/utils/fixtures/).
 * Nothing installs them for the project, so their manifests are not its dependencies.
 *
 * Decided from the path relative to the scan root, nothing else: a directory named like a
 * fixture directory (FIXTURE_DIR_NAMES) inside a test directory (TEST_DIR_NAMES), or one
 * whose name means test data wherever it is (FIXTURE_DIR_NAMES_ANYWHERE: the go tool
 * ignores every `testdata`, Jest keeps `__fixtures__` beside the code). Case is ignored
 * (`Tests/Fixtures`, `tests/Unit/Resources`). A test directory's own manifest
 * (`tests/package.json`, `tests/UI/package-lock.json`, `test/pom.xml`) is the test suite's
 * real tooling and stays read, and so do `examples/` and `Resources/` outside tests.
 * Scanning a fixture directory itself (as the scan root) reads it: only the directories
 * below the root are judged.
 */
const TEST_DIR_NAMES = new Set(["test", "tests", "__tests__", "spec", "specs"]);
const FIXTURE_DIR_NAMES = new Set(["fixture", "fixtures", "__fixtures__", "_files", "resources", "testdata"]);
const FIXTURE_DIR_NAMES_ANYWHERE = new Set(["__fixtures__", "testdata"]);

/**
 * Whether the directory at `rel` (POSIX path relative to the scan root) is a test fixture
 * directory: null, or { name, testDir } — its own name, and the test directory above it
 * (null for a name that is test data anywhere). Only the last segment is judged; a walker
 * that prunes this directory never meets the ones below it.
 */
function testFixtureDir(rel) {
	const parts = String(rel || "").split("/").filter(Boolean);
	if (!parts.length) return null;
	const name = parts[parts.length - 1];
	const lower = name.toLowerCase();
	if (FIXTURE_DIR_NAMES_ANYWHERE.has(lower)) return { name, testDir: null };
	if (!FIXTURE_DIR_NAMES.has(lower)) return null;
	const testDir = parts.slice(0, -1).find(p => TEST_DIR_NAMES.has(p.toLowerCase()));
	return testDir ? { name, testDir } : null;
}

/** The outermost test fixture directory on the relative path `rel`: { dir, name, testDir } or null. */
function testFixtureOnPath(rel) {
	const parts = String(rel || "").split("/").filter(Boolean);
	for (let i = 1; i <= parts.length; i++) {
		const dir = parts.slice(0, i).join("/");
		const hit = testFixtureDir(dir);
		if (hit) return { dir, ...hit };
	}
	return null;
}

/** How a report names the rule that left a fixture directory out: `fixtures in tests`, `testdata`. */
function testFixtureRule(hit) {
	return hit.testDir ? `${hit.name} in ${hit.testDir}` : hit.name;
}

/**
 * Build a skipDir(absChildDir) predicate.
 *   srcRoot       scan root the globs are relative to
 *   defaultSkip   Set of basenames the walker prunes by default (its own SKIP)
 *   excludePath   user glob strings
 *   useDefaults   when false, ignore defaultSkip entirely (--no-default-excludes)
 *   testFixtures  also prune test fixture directories (testFixtureDir) — for the walks that
 *                 read manifests and lock files. A default exclude: off with useDefaults=false.
 *   onSkip        optional (absChild, reason) callback fired when a dir is pruned;
 *                 reason is { type:"default", name }, { type:"exclude-path", glob } or
 *                 { type:"test-fixture", name, testDir }.
 *
 * The predicate carries `keepsLockFiles(absChildDir)`: true when it prunes that directory
 * for a default exclude of LOCK_KEPT_EXCLUDE_DIRS and no user glob excludes it. The
 * walker then still reads a lock file sitting directly in it (lockFilesInPrunedDir).
 */
function makeDirFilter({ srcRoot, defaultSkip = null, excludePath = [], useDefaults = true, onSkip = null, testFixtures = false } = {}) {
	const matchers = compileGlobs(excludePath);
	const relOf = absChild => {
		const rel = path.relative(srcRoot, absChild).split(path.sep).join("/");
		return !rel || rel.startsWith("..") ? null : rel;
	};
	// The user glob that excludes this directory, if any.
	const userGlob = absChild => {
		if (!matchers.length || !srcRoot) return null;
		const rel = relOf(absChild);
		return rel ? matchers.find(m => m(rel)) || null : null;
	};
	// The test fixture rule: the name is checked first, the relative path only for a fixture name.
	const fixture = absChild => {
		if (!testFixtures || !useDefaults || !srcRoot || !FIXTURE_DIR_NAMES.has(path.basename(absChild).toLowerCase())) return null;
		const rel = relOf(absChild);
		return rel ? testFixtureDir(rel) : null;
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
		const fx = fixture(absChild);
		if (fx) {
			if (onSkip) onSkip(absChild, { type: "test-fixture", name: fx.name, testDir: fx.testDir });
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
 * The directory filter of a walk that reads manifests and lock files: `defaultSkip` (the
 * walker's own set), the user's --exclude-path globs and the test fixture rule, with
 * --no-default-excludes (`opts.defaultExcludes === false`) lifting the defaults and the
 * fixture rule. `opts.srcRoot` anchors the globs and the fixture rule (else `dir`).
 */
function manifestDirFilter(dir, opts = {}, defaultSkip = null) {
	return makeDirFilter({ srcRoot: opts.srcRoot || dir, defaultSkip, excludePath: opts.excludePath,
		useDefaults: opts.defaultExcludes !== false, testFixtures: true });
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

// How many of a fixture directory's manifests its reason names; `manifests` has them all.
const FIXTURE_REASON_FILES = 5;
const FIXTURE_WALK_MAX = 200_000;

/** A (basename) → bool test for manifest names, `*.ext` patterns included; null without names. */
function manifestMatcher(names) {
	const exact = new Set(), exts = [];
	for (const n of names || []) {
		if (typeof n !== "string" || !n) continue;
		if (n.startsWith("*.")) exts.push(n.slice(1)); else exact.add(n);
	}
	if (!exact.size && !exts.length) return null;
	return name => exact.has(name) || exts.some(ext => name.endsWith(ext));
}

/**
 * The manifests a codec walk would have met under the test fixture directory `absDir`:
 * the default excludes and the user's globs still apply inside it (a fixture's own
 * node_modules or vendor tree was never going to be read). Paths relative to `root`, sorted.
 */
function manifestsUnder(root, absDir, isManifest, excludePath) {
	if (!isManifest) return [];
	const inner = makeDirFilter({ srcRoot: root, defaultSkip: DEFAULT_EXCLUDE_DIRS, excludePath });
	const out = [];
	const stack = [absDir];
	let visited = 0;
	while (stack.length && visited++ < FIXTURE_WALK_MAX) {
		const dir = stack.pop();
		let entries;
		try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { continue; }
		for (const e of entries) {
			const abs = path.join(dir, e.name);
			if (e.isDirectory()) { if (!inner(abs)) stack.push(abs); }
			else if (e.isFile() && isManifest(e.name)) out.push(path.relative(root, abs).split(path.sep).join("/"));
		}
	}
	return out.sort();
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
 * `manifestNames` are the manifest and lock file names of the codecs that ran (`pom.xml`,
 * `*.csproj`…). With them, a test fixture directory (testFixtureDir) whose manifests the
 * codecs left out is listed as type "test-fixture", with those files in `manifests`
 * (relative to srcRoot) and in its reason; one holding none of them is not listed, since
 * the rule left nothing out there (the other file scans still read it).
 *
 * Returns [{ dir, type, reason }] sorted by path. `dir` is POSIX-relative to srcRoot.
 */
function collectExcludedDirs({ srcRoot, excludePath = [], defaultExcludes = true, lockFilesRead = [], manifestNames = [] } = {}) {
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
	const isManifest = manifestMatcher(manifestNames);
	// Test fixture directories met: the walk still descends into them (only manifests were left out there).
	const fixtureDirs = new Set();
	const onSkip = (absChild, reason) => {
		const rel = path.relative(root, absChild).split(path.sep).join("/") || ".";
		if (reason.type === "test-fixture") {
			fixtureDirs.add(absChild);
			const manifests = manifestsUnder(root, absChild, isManifest, excludePath);
			if (!manifests.length) return;
			const shown = manifests.slice(0, FIXTURE_REASON_FILES).map(f => f.slice(rel.length + 1));
			const more = manifests.length - shown.length;
			found.push({ dir: rel, type: "test-fixture", manifests,
				reason: `test fixture (${testFixtureRule(reason)}); manifests not read: ${shown.join(", ")}${more ? ` and ${more} more` : ""}` });
			return;
		}
		const locks = reason.type === "default" && LOCK_KEPT_EXCLUDE_DIRS.has(reason.name) ? locksIn.get(rel) : null;
		found.push(reason.type === "default"
			? { dir: rel, type: "default", reason: `default-exclude (${reason.name})${locks ? `; lock file read: ${[...locks].sort().join(", ")}` : ""}` }
			: { dir: rel, type: "exclude-path", reason: `--exclude-path (${reason.glob})` });
	};
	const filter = testFixtures => makeDirFilter({ srcRoot: root, defaultSkip: DEFAULT_EXCLUDE_DIRS, excludePath,
		useDefaults: defaultExcludes !== false, testFixtures, onSkip });
	// Inside a test fixture directory the fixture rule is not applied again: its row already names every manifest below.
	const skipDir = filter(!!isManifest), skipInFixture = filter(false);
	// Iterative DFS. We only ever descend into NON-pruned dirs, so the heavy trees
	// (node_modules, …) are cut at the top — the walk stays bounded by the real
	// source tree. A high guard backstops a pathological symlink-free deep tree.
	const stack = [[root, false]];
	let guard = 0;
	const GUARD_MAX = 2_000_000;
	while (stack.length && guard < GUARD_MAX) {
		const [dir, inFixture] = stack.pop();
		let entries;
		try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { continue; }
		for (const e of entries) {
			if (!e.isDirectory()) continue;   // isDirectory() is false for symlinks → no loops
			guard++;
			const absChild = path.join(dir, e.name);
			if ((inFixture ? skipInFixture : skipDir)(absChild)) {
				// onSkip recorded it; do NOT descend, except into a test fixture directory.
				if (fixtureDirs.has(absChild)) stack.push([absChild, true]);
				continue;
			}
			stack.push([absChild, inFixture]);
		}
	}
	found.sort((a, b) => a.dir.localeCompare(b.dir));
	return found;
}

module.exports = {
	makeDirFilter, manifestDirFilter, compileGlobs, collectExcludedDirs, lockFilesInPrunedDir, identicalLockCopies,
	testFixtureDir, testFixtureOnPath, testFixtureRule,
	DEFAULT_EXCLUDE_DIRS, LOCK_KEPT_EXCLUDE_DIRS, TEST_DIR_NAMES, FIXTURE_DIR_NAMES, FIXTURE_DIR_NAMES_ANYWHERE,
};
