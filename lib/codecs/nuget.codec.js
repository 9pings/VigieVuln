/**
 * lib/codecs/nuget.codec.js — codec C#/.NET (NuGet).
 *
 * Vuln scanning is OSV (ecosystem "NuGet", wired in Plan A). This codec adds
 * collection (packages.lock.json, else .csproj + Directory.Packages.props CPM,
 * else packages.config), NuGet registration registry (deprecation + outdated),
 * and EOL. NuGet ids are case-insensitive: the key is lowercased, dep.name keeps
 * the original casing for display / OSV.
 *
 * @author: N.BRAUN
 * @email: pp9ping@gmail.com
 */
const fs = require("fs");
const path = require("path");
const { makeDepRecord, coordKeyFor } = require("../inventory/dep-record");
const N = require("./nuget/parse");
const G = require("./nuget/graph");
const { mergeVersionEvidence } = require("./version-evidence");
const { lockFilesInPrunedDir, identicalLockCopies } = require("../inventory/path-filter");

const SKIP = new Set([".git", ".idea", ".vscode", "node_modules", "dist", "build", "out", "bin", "obj", "target", "packages"]);
// MSBuild project files share the same <PackageReference> schema — C#, F#, VB.
const PROJ_RE = /\.(csproj|fsproj|vbproj)$/i;

const LOCK_NAMES = ["packages.lock.json"];

function findNugetDirs(dir, skipDir = (child, name) => SKIP.has(name)) {
	const groups = [];
	// Lock files sitting directly in a directory pruned as build output (tools/build/packages.lock.json).
	const kept = [];
	const stack = [dir];
	while (stack.length) {
		const cur = stack.pop();
		let entries; try { entries = fs.readdirSync(cur, { withFileTypes: true }); } catch { continue; }
		const files = entries.filter(e => e.isFile()).map(e => e.name);
		const csprojs = files.filter(f => PROJ_RE.test(f));
		if (files.includes("packages.lock.json") || files.includes("packages.config") || csprojs.length) {
			groups.push({ dir: cur, files, csprojs });
		}
		for (const e of entries) {
			if (!e.isDirectory()) continue;
			const child = path.join(cur, e.name);
			if (!skipDir(child, e.name)) { stack.push(child); continue; }
			// Pruned: its lock file is still read; nothing else (no project file, no restore graph), no descent.
			if (lockFilesInPrunedDir(skipDir, child, LOCK_NAMES)) kept.push({ dir: child, files: LOCK_NAMES, csprojs: [], pruned: true });
		}
	}
	// A copy of a lock already read elsewhere is not read a second time.
	const lockOf = g => g.files.includes("packages.lock.json") ? path.join(g.dir, "packages.lock.json") : null;
	const copies = identicalLockCopies(kept.map(lockOf), groups.map(lockOf));
	groups.push(...kept.filter(g => !copies.has(lockOf(g))));
	return groups;
}

function dirFilter(dir, opts) {
	return require("../inventory/path-filter").makeDirFilter({ srcRoot: opts.srcRoot || dir, defaultSkip: SKIP, excludePath: opts.excludePath, useDefaults: opts.defaultExcludes !== false });
}

module.exports = {
	id: "nuget",
	label: "NuGet",
	osvEcosystem: "NuGet",
	manifestNames: ["packages.lock.json", "*.csproj", "*.fsproj", "*.vbproj", "packages.config"],
	lockNames: LOCK_NAMES,

	detect(dir) { return findNugetDirs(dir).length > 0; },

	async collect(dir, opts = {}) {
		const { deps2Exclude } = opts;
		const out = new Map();
		const warnings = [];
		const parsedManifests = [];
		let mergeTruncated = false;
		const excluded = require("../inventory/path-filter").makeDirFilter({ srcRoot: opts.srcRoot || dir, excludePath: opts.excludePath });
		const graphFiles = (g, rootNames = []) => {
			const graphs = [];
			if (g.pruned) return graphs;
			const files = ["project.assets.json", "obj/project.assets.json", ...g.files.filter(f => f.endsWith(".deps.json"))];
			for (const name of files) {
				const fp = path.join(g.dir, name);
				if (excluded(fp) || excluded(path.dirname(fp)) || !fs.existsSync(fp)) continue;
				if (!parsedManifests.includes(fp)) parsedManifests.push(fp);
				try {
					const json = JSON.parse(fs.readFileSync(fp, "utf8"));
					graphs.push(...G.resolvedGraphs(json, { rootNames, appName: name.endsWith(".deps.json") ? path.basename(name, ".deps.json") : null }));
				} catch (e) { warnings.push({ type: "dependency-coverage", reason: "nuget-graph-parse", severity: "info", affectsCompleteness: false, manifestPath: fp, message: `NuGet dependency graph could not be read: ${e.message}` }); }
			}
			return graphs;
		};
		const add = (d, manifestPath) => {
			if (deps2Exclude && deps2Exclude.test(d.name)) return;
			const key = coordKeyFor("nuget", "", d.name);
			const rec = makeDepRecord({ ecosystem: "nuget", namespace: "", name: d.name, version: d.version, manifestPath, scope: d.scope, isDev: d.isDev });
			const merged = mergeVersionEvidence(out.get(key), rec, d.managerRelations);
			// Keep chains attached to their resolved version as well as the shared
			// coordinate, so differing targets never manufacture a cross-version path.
			merged.versionViaPaths ||= {};
			merged.versionViaPaths[d.version] = G.mergePaths(merged.versionViaPaths[d.version], d.viaPaths, () => { mergeTruncated = true; });
			if (merged.scope === "transitive") {
				merged.viaPaths = G.mergePaths(merged.viaPaths, d.viaPaths, () => { mergeTruncated = true; });
				if (merged.viaPaths.length) { merged.via = merged.viaPaths[0]; merged.depth = merged.via.length; }
			} else { delete merged.via; delete merged.viaPaths; delete merged.depth; }
			out.set(key, merged);
		};
		// Directory.Packages.props applies to every project BELOW it (MSBuild walks
		// UP from the project dir; nearest file wins). Looking only in the project's
		// own directory missed root-level CPM — i.e. every modern centrally-managed
		// solution collected ZERO deps. Memoised per starting dir.
		const cpmMemo = new Map();
		const cpmFor = async (startDir) => {
			if (cpmMemo.has(startDir)) return cpmMemo.get(startDir);
			let found = { map: {}, path: null };
			let cur = startDir;
			while (true) {
				const fp = path.join(cur, "Directory.Packages.props");
				if (fs.existsSync(fp)) {
					try { found = { map: await N.parseDirectoryPackagesProps(fp), path: fp }; }
					catch { /* unparsable props → best-effort without CPM */ }
					break;
				}
				if (path.resolve(cur) === path.resolve(dir)) break;
				const parent = path.dirname(cur);
				if (parent === cur) break;
				cur = parent;
			}
			cpmMemo.set(startDir, found);
			return found;
		};
		for (const g of findNugetDirs(dir, dirFilter(dir, opts))) {
			if (g.files.includes("packages.lock.json")) {
				const fp = path.join(g.dir, "packages.lock.json");
				parsedManifests.push(fp);
				try {
					const { deps, warnings: notices } = await N.parsePackagesLockJson(fp, graphFiles(g));
					for (const warning of notices || []) warnings.push({ ...warning, manifestPath: fp });
					for (const d of deps) add(d, fp);
				}
				catch (e) { warnings.push({ type: "parse-error", manifestPath: fp, message: `packages.lock.json parse failed: ${e.message}` }); }
				continue;   // lockfile is authoritative for this directory
			}
			// No lockfile → best-effort from .csproj (+CPM) and packages.config + warning.
			const cpmRes = g.csprojs.length ? await cpmFor(g.dir) : { map: {}, path: null };
			const cpm = cpmRes.map;
			if (cpmRes.path && !parsedManifests.includes(cpmRes.path)) parsedManifests.push(cpmRes.path);
			let pinned = 0, skipped = 0;
			const occurrences = [], rootNames = [];
			for (const cs of g.csprojs) {
				const fp = path.join(g.dir, cs);
				parsedManifests.push(fp);
				try {
					const { deps, roots, skipped: sk, warnings: notices } = await N.parseCsproj(fp, cpm);
					for (const warning of notices || []) warnings.push({ ...warning, manifestPath: fp });
					rootNames.push(...roots);
					for (const d of deps) { occurrences.push({ dep: d, fp }); pinned++; }
					skipped += sk;
				} catch { /* ignore unparsable csproj */ }
			}
			if (g.files.includes("packages.config")) {
				const fp = path.join(g.dir, "packages.config");
				parsedManifests.push(fp);
				try { const { deps } = await N.parsePackagesConfig(fp); for (const d of deps) { occurrences.push({ dep: d, fp }); pinned++; } } catch { /* ignore */ }
			}
			const deps = occurrences.map(o => o.dep);
			const enriched = G.enrichDependencies(deps, graphFiles(g, g.csprojs.length === 1 ? rootNames : []));
			for (const warning of G.coverageNotice(deps)) warnings.push({ ...warning, manifestPath: g.dir });
			if (enriched.truncated) warnings.push({ type: "dependency-coverage", reason: "nuget-chain-limit", severity: "info", affectsCompleteness: false, manifestPath: g.dir, message: `NuGet: dependency chains are bounded to ${G.MAX_PATHS} paths per package and ${G.MAX_DEPTH} edges; additional chains were omitted.` });
			for (const { dep, fp } of occurrences) add(dep, fp);
			if (g.csprojs.length || g.files.includes("packages.config")) {
				if (pinned + skipped > 0) warnings.push({ type: "no-lockfile", manifestPath: g.dir, message: `no packages.lock.json — best-effort: ${pinned} pinned, ${skipped} floating/unresolved skipped (enable RestorePackagesWithLockFile)` });
			}
		}
		for (const dep of out.values()) {
			const signatures = dep.versions.map(v => JSON.stringify([dep.versionRelations[v], (dep.versionViaPaths[v] || []).map(p => JSON.stringify(p)).sort()]));
			if (new Set(signatures).size > 1) {
				// The shared finding pipeline does not select NuGet chains per version.
				// Retain the evidence, but do not assign another version's root to a finding.
				delete dep.via; delete dep.viaPaths; delete dep.depth;
				warnings.push({ type: "dependency-coverage", reason: "nuget-version-chains", severity: "info", affectsCompleteness: false, manifestPath: dep.manifestPaths[0], message: `NuGet: ${dep.name} has different relationships or chains across resolved versions; per-version evidence is retained, but a single report chain cannot represent them. Existing aggregate scope is retained.` });
			}
		}
		if (mergeTruncated) warnings.push({ type: "dependency-coverage", reason: "nuget-chain-limit", severity: "info", affectsCompleteness: false, manifestPath: dir, message: `NuGet: merged dependency chains exceed ${G.MAX_PATHS} paths per package; additional chains were omitted.` });
		return { deps: out, warnings, parsedManifests };
	},

	coordKey(d) { return coordKeyFor("nuget", "", d.name); },
	formatCoord(d) { return d.name; },
	osvPackageName(d) { return d.name; },

	async checkRegistry(deps, opts = {}) {
		const { checkNugetRegistryDeps } = require("./nuget/registry");
		return checkNugetRegistryDeps(deps, opts);
	},
	resolveEolProduct(d) { return require("../maintenance/outdated").findEolProduct(d); },
	recipe: require("./recipes").nuget,
	nativeScanners: [],
};
