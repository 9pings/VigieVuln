/**
 * lib/codecs/pypi.codec.js — codec Python/PyPI.
 *
 * Vuln scanning is OSV (ecosystem "PyPI", wired in Plan A). This codec adds
 * collection (poetry.lock/Pipfile.lock/uv.lock/pdm.lock, requirements.txt
 * fallback), PyPI registry (yanked/inactive + outdated), and EOL.
 * Per-directory precedence: a lockfile wins; else requirements.txt best-effort.
 *
 * @author: N.BRAUN
 * @email: pp9ping@gmail.com
 */
const fs = require("fs");
const path = require("path");
const { makeDepRecord, coordKeyFor } = require("../inventory/dep-record");
const P = require("./pypi/parse");
const { lockFilesInPrunedDir, identicalLockCopies } = require("../inventory/path-filter");

const SKIP = new Set([".git", ".idea", ".vscode", "node_modules", "dist", "build", "out", "target", "__pycache__", ".venv", "venv", ".tox", ".mypy_cache", "site-packages"]);
const LOCKS = [
	["poetry.lock", P.parsePoetryLock],
	["Pipfile.lock", P.parsePipfileLock],
	["uv.lock", P.parseUvLock],
	["pdm.lock", P.parsePdmLock],
];
const LOCK_NAMES = LOCKS.map(l => l[0]);

// The whole requirements*.txt family, not just the literal "requirements.txt": projects
// using pip-compile/Dependabot keep their actual pins in requirements-pinned.txt (or
// similar) while requirements.txt holds only ranges. requirements-(dev|test|lint|docs|…)
// are dev/optional tooling.
const REQ_RE = /^requirements.*\.txt$/i;
const DEV_REQ_RE = /requirements[-_.](dev|test|tests|lint|docs?|typing|type|check|ci|mypy|style|format)\b/i;
const reqFilesIn = names => [...names].filter(n => REQ_RE.test(n)).sort();

function findPyDirs(dir, skipDir = (child, name) => SKIP.has(name)) {
	const groups = [];
	// Lock files sitting directly in a directory pruned as build output (tools/build/poetry.lock).
	const kept = [];
	// The lock collect() reads for a directory: the first of LOCKS that is there.
	const lockOf = g => { const lock = LOCKS.find(([n]) => g.names.has(n)); return lock ? path.join(g.dir, lock[0]) : null; };
	const stack = [dir];
	while (stack.length) {
		const cur = stack.pop();
		let entries; try { entries = fs.readdirSync(cur, { withFileTypes: true }); } catch { continue; }
		const names = new Set(entries.filter(e => e.isFile()).map(e => e.name));
		const qualifies = LOCKS.some(l => names.has(l[0])) || names.has("pyproject.toml") || reqFilesIn(names).length > 0;
		if (qualifies) groups.push({ dir: cur, names });
		for (const e of entries) {
			if (!e.isDirectory()) continue;
			const child = path.join(cur, e.name);
			if (!skipDir(child, e.name)) { stack.push(child); continue; }
			// Pruned: its lock file is still read (the lock parser opens the manifest beside it itself);
			// nothing else, no descent. Only the lock names enter the group.
			const lockDir = lockFilesInPrunedDir(skipDir, child, LOCK_NAMES);
			if (lockDir) kept.push({ dir: child, names: new Set(LOCK_NAMES.filter(n => lockDir.has(n))) });
		}
	}
	// A copy of a lock already read elsewhere is not read a second time.
	const copies = identicalLockCopies(kept.map(lockOf), groups.map(lockOf));
	groups.push(...kept.filter(g => !copies.has(lockOf(g))));
	return groups;
}

function pyDirFilter(dir, opts) {
	return require("../inventory/path-filter").makeDirFilter({ srcRoot: opts.srcRoot || dir, defaultSkip: SKIP, excludePath: opts.excludePath, useDefaults: opts.defaultExcludes !== false });
}

module.exports = {
	id: "pypi",
	label: "PyPI",
	osvEcosystem: "PyPI",
	manifestNames: ["poetry.lock", "Pipfile.lock", "uv.lock", "pdm.lock", "pyproject.toml", "requirements.txt"],
	lockNames: LOCK_NAMES,

	detect(dir) { return findPyDirs(dir).length > 0; },

	async collect(dir, opts = {}) {
		const { ignoreTest, deps2Exclude } = opts;
		const out = new Map();
		const warnings = [];
		const parsedManifests = [];
		const add = (d, manifestPath) => {
			if (ignoreTest && d.isDev) return;
			if (deps2Exclude && deps2Exclude.test(d.name)) return;
			const key = coordKeyFor("pypi", "", d.name);
			const rec = makeDepRecord({ ecosystem: "pypi", namespace: "", name: d.name, version: d.version, manifestPath, scope: d.scope, isDev: d.isDev });
			rec.versionRelations = Object.fromEntries(rec.versions.map(v => [v, d.managerRelations || ["unknown"]]));
			// Keep each manifest's evidence so an unknown occurrence cannot demote a declaration elsewhere.
			rec.occurrences = [{ version: d.version, manifestPath, managerRelations: d.managerRelations || ["unknown"] }];
			if (d.depth != null) rec.depth = d.depth;
			if (d.scope === "transitive") {
				if (d.via?.length) { rec.via = d.via; rec.viaPaths = d.viaPaths || [d.via]; }
				// Use the shared per-version transitive provenance consumed by attribution:
				// a different direct version must not donate its root to this version.
				rec.versionPaths = {};
				rec.maskedVersions = [{ version: d.version, module: manifestPath, via: rec.via,
					viaPaths: rec.viaPaths, depth: rec.depth, scope: d.isDev ? "test" : "compile" }];
			}
			const existing = out.get(key);
			if (!existing) { out.set(key, rec); return; }
			existing.occurrences.push(...rec.occurrences);
			// Same package across several requirements files: merge manifests, keep a concrete
			// version, and let prod win over dev (declared prod anywhere ⇒ prod).
			for (const p of rec.manifestPaths) if (!existing.manifestPaths.includes(p)) existing.manifestPaths.push(p);
			if (!existing.version && rec.version) { existing.version = rec.version; if (!existing.versions.includes(rec.version)) existing.versions.push(rec.version); }
			// Two files pinning DIFFERENT versions of the same package: every distinct
			// concrete version is scanned (same convention as Maven), not just the first.
			else if (rec.version && !existing.versions.includes(rec.version)) existing.versions.push(rec.version);
			for (const [v, relations] of Object.entries(rec.versionRelations)) {
				existing.versionRelations[v] = [...new Set([...(existing.versionRelations[v] || []), ...relations])].sort();
			}
			for (const [version, paths] of Object.entries(rec.versionPaths)) {
				const known = existing.versionPaths[version] || (existing.versionPaths[version] = []);
				for (const p of paths) if (!known.includes(p)) known.push(p);
			}
			if (rec.maskedVersions) {
				(existing.maskedVersions ||= []).push(...rec.maskedVersions);
				const origins = existing.maskedVersions.filter(o => o.version === rec.version);
				const ordered = origins.slice().sort((a, b) => Number(a.scope === "test") - Number(b.scope === "test"));
				const paths = [...new Map(ordered.flatMap(o => o.viaPaths || []).map(p => [p.join("→"), p])).values()];
				const max = require("./pypi/graph").MAX_PATHS;
				if (paths.length > max) warnings.push({ type: "dependency-coverage", reason: "dependency-relations", severity: "info", affectsCompleteness: false, manifestPath,
					message: `${d.name}@${d.version}: dependency chains limited to ${max} root paths across manifests.` });
				for (const origin of origins) {
					origin.viaPaths = paths.slice(0, max);
					origin.via = origin.viaPaths[0];
					origin.depth = origin.via?.length;
				}
			}
			const wasDev = existing.isDev;
			if (!rec.isDev) existing.isDev = false;
			const rank = { prod: 2, dev: 1, transitive: 0 };
			if (rank[rec.scope] > rank[existing.scope]) existing.scope = rec.scope;
			if (existing.scope !== "transitive") {
				delete existing.via; delete existing.viaPaths;
				existing.depth = 0;
			} else if (rec.via) {
				const paths = wasDev && !rec.isDev
					? [...rec.viaPaths, ...(existing.viaPaths || [])] : [...(existing.viaPaths || []), ...rec.viaPaths];
				existing.viaPaths = [...new Map(paths.map(p => [p.join("→"), p])).values()].slice(0, require("./pypi/graph").MAX_PATHS);
				existing.via = existing.viaPaths[0];
				existing.depth = existing.via.length;
			}
		};
		for (const g of findPyDirs(dir, pyDirFilter(dir, opts))) {
			const lock = LOCKS.find(([n]) => g.names.has(n));
			if (lock) {
				const fp = path.join(g.dir, lock[0]);
				parsedManifests.push(fp);
				try {
					const r = lock[1](fp, { relations: true });
					for (const d of r.deps) add(d, fp);
					parsedManifests.push(...(r.parsedManifests || []));
					for (const warning of r.warnings || []) warnings.push({ manifestPath: fp, ...warning });
				}
				catch (e) { warnings.push({ type: "parse-error", manifestPath: fp, message: `${lock[0]} parse failed: ${e.message}` }); }
				continue;   // lockfile is authoritative for this directory
			}
			// No lockfile → best-effort from pyproject.toml and EVERY requirements*.txt file.
			let skipped = 0;
			const sources = [];
			const before = out.size;
			if (g.names.has("pyproject.toml")) {
				const fp = path.join(g.dir, "pyproject.toml");
				parsedManifests.push(fp);
				try {
					const r = P.parsePyprojectToml(fp);
					for (const d of r.deps) add(d, fp);
					skipped += r.skipped;
					for (const warning of r.warnings || []) warnings.push({ ...warning, manifestPath: fp });
					if (r.deps.length || r.skipped) sources.push("pyproject.toml");
				} catch (e) { warnings.push({ type: "parse-error", manifestPath: fp, message: `pyproject.toml parse failed: ${e.message}` }); }
			}
			const relationGaps = new Map(), relationManifests = [];
			for (const rf of reqFilesIn(g.names)) {
				const fp = path.join(g.dir, rf);
				parsedManifests.push(fp);
				const devFile = DEV_REQ_RE.test(rf);
				try {
					const r = P.parseRequirementsTxt(fp, dir);
					for (const d of r.deps) add(devFile ? { ...d, isDev: true, scope: d.scope === "transitive" ? "transitive" : "dev" } : d, fp);
					skipped += r.skipped;
					for (const warning of r.warnings || []) {
						if (warning.code !== "unavailable-root-chain") { warnings.push({ ...warning, manifestPath: fp }); continue; }
						// Includes can repeat the same package in several parsed requirements files.
						relationManifests.push(fp);
						for (const item of warning.items) {
							if (!relationGaps.has(item.id)) relationGaps.set(item.id, { ...item, manifestPaths: [] });
							const paths = relationGaps.get(item.id).manifestPaths;
							if (!paths.includes(fp)) paths.push(fp);
						}
					}
					sources.push(rf);
					for (const miss of (r.missing || [])) warnings.push({ type: "missing-include", manifestPath: fp, message: `referenced requirements file not found: ${miss}` });
				} catch (e) { warnings.push({ type: "parse-error", manifestPath: fp, message: `${rf} parse failed: ${e.message}` }); }
			}
			if (relationGaps.size) warnings.push({ ...require("./pypi/graph").unavailableRelations([...relationGaps.values()]),
				manifestPath: relationManifests.length === 1 ? relationManifests[0] : g.dir, manifestPaths: relationManifests });
			if (sources.length) {
				const pinned = out.size - before;
				const shownSrc = sources.length > 4 ? `${sources.slice(0, 4).join(" + ")} + ${sources.length - 4} more` : sources.join(" + ");
				if (pinned + skipped > 0) warnings.push({ type: "no-lockfile", manifestPath: g.dir, message: `no lockfile (${shownSrc}) — best-effort: ${pinned} pinned, ${skipped} range(s) skipped` });
			}
		}
		return { deps: out, warnings, parsedManifests };
	},

	coordKey(d) { return coordKeyFor("pypi", "", d.name); },
	formatCoord(d) { return d.name; },
	osvPackageName(d) { return d.name; },

	async checkRegistry(deps, opts = {}) {
		const { checkPypiRegistryDeps } = require("./pypi/registry");
		return checkPypiRegistryDeps(deps, opts);
	},
	resolveEolProduct(d) { return require("../maintenance/outdated").findEolProduct(d); },
	recipe: require("./recipes").pypi,
	nativeScanners: [],
};
