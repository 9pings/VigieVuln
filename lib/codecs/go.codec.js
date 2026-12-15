/**
 * lib/codecs/go.codec.js — codec Go (modules).
 *
 * Reads go.mod (authoritative on Go ≥1.17 — lists the full pruned graph) and
 * falls back to go.sum. Vuln recall via OSV (ecosystem "Go"); outdated via the
 * Go module proxy. The full module path is the dep name (namespace = "").
 *
 * @author: N.BRAUN
 * @email: pp9ping@gmail.com
 */
const fs = require("fs");
const path = require("path");
const { makeDepRecord, coordKeyFor } = require("../inventory/dep-record");
const G = require("./go/parse");
const { addGoRelations, MAX_PATHS } = require("./go/relations");
const { mergeVersionEvidence } = require("./version-evidence");
const { lockFilesInPrunedDir, identicalLockCopies } = require("../inventory/path-filter");

const SKIP = new Set([".git", ".idea", ".vscode", "node_modules", "dist", "build", "out", "target", "vendor", "testdata"]);
const LOCK_NAMES = ["go.mod", "go.sum"];

function findGoDirs(dir, skipDir = (child, name) => SKIP.has(name)) {
	const groups = [];
	// go.mod and go.sum sitting directly in a directory pruned as build output (tools/build/go.mod).
	const kept = [];
	const stack = [dir];
	while (stack.length) {
		const cur = stack.pop();
		let entries; try { entries = fs.readdirSync(cur, { withFileTypes: true }); } catch { continue; }
		const names = new Set(entries.filter(e => e.isFile()).map(e => e.name));
		if (names.has("go.mod") || names.has("go.sum")) groups.push({ dir: cur, names });
		for (const e of entries) {
			if (!e.isDirectory()) continue;
			const child = path.join(cur, e.name);
			if (!skipDir(child, e.name)) { stack.push(child); continue; }
			// Pruned: its go.mod and go.sum are still read; nothing else, no descent (not its vendor tree either).
			const lockDir = lockFilesInPrunedDir(skipDir, child, LOCK_NAMES);
			if (lockDir) kept.push({ dir: child, names: new Set(LOCK_NAMES.filter(n => lockDir.has(n))), pruned: true });
		}
	}
	// A copy of a module already read elsewhere is not read a second time: go.mod, or go.sum when it stands alone.
	const lockOf = g => path.join(g.dir, g.names.has("go.mod") ? "go.mod" : "go.sum");
	const copies = identicalLockCopies(kept.map(lockOf), groups.map(lockOf));
	groups.push(...kept.filter(g => !copies.has(lockOf(g))));
	return groups;
}

function dirFilter(dir, opts) {
	return require("../inventory/path-filter").makeDirFilter({ srcRoot: opts.srcRoot || dir, defaultSkip: SKIP, excludePath: opts.excludePath, useDefaults: opts.defaultExcludes !== false });
}

module.exports = {
	id: "go",
	label: "Go",
	osvEcosystem: "Go",
	manifestNames: ["go.mod", "go.sum"],
	lockNames: LOCK_NAMES,

	detect(dir) { return findGoDirs(dir).length > 0; },

	async collect(dir, opts = {}) {
		const { deps2Exclude } = opts;
		const out = new Map();
		const warnings = [];
		const parsedManifests = [];
		const pathsByKey = new Map();
		const limitedKeys = new Set();
		const add = (d, manifestPath) => {
			if (deps2Exclude && deps2Exclude.test(d.name)) return;
			const key = coordKeyFor("go", "", d.name);
			const record = makeDepRecord({ ecosystem: "go", namespace: "", name: d.name, version: d.version, manifestPath, scope: d.scope, isDev: d.isDev });
			out.set(key, mergeVersionEvidence(out.get(key), record, d.managerRelations));
			const paths = pathsByKey.get(key) || [];
			for (const via of d.viaPaths || []) {
				if (paths.some(p => JSON.stringify(p) === JSON.stringify(via))) continue;
				if (paths.length < MAX_PATHS) paths.push(via);
				else limitedKeys.add(key);
			}
			pathsByKey.set(key, paths);
			return true;
		};
		for (const g of findGoDirs(dir, dirFilter(dir, opts))) {
			let modHadDeps = false;
			let modText = null;
			const entries = [];
			const selectedHere = new Set();
			// Honor the explicit workspace switch before looking for the nearest file.
			let workspacePath = null;
			if (process.env.GOWORK !== "off") {
				if (process.env.GOWORK) workspacePath = path.resolve(process.env.GOWORK);
				else for (let cur = g.dir; ; cur = path.dirname(cur)) {
					const fp = path.join(cur, "go.work");
					if (fs.existsSync(fp)) { workspacePath = fp; break; }
					if (path.dirname(cur) === cur) break;
				}
			}
			const workspace = !!workspacePath;
			let workspaceReplaces = [];
			if (workspace) {
				try {
					workspaceReplaces = G.parseGoModFile(workspacePath, { replacementsOnly: true });
					if (!parsedManifests.includes(workspacePath)) parsedManifests.push(workspacePath);
				} catch (error) {
					warnings.push({ type: "parse-error", manifestPath: workspacePath, message: `go.work could not be read: ${error.message}` });
				}
				// Replaces alone cannot establish MVS across all workspace modules.
				warnings.push({ type: "go-coverage", ecosystem: "go", reason: "workspace-graph-not-resolved", manifestPath: workspacePath,
					message: "Go workspace graph was not resolved: recognized go.work replacements are applied, but workspace module selection and transitive versions are not established by these files. The inventory lists what they declare and may include versions the build does not select." });
			}
			let goMinor = null;
			if (g.names.has("go.mod")) {
				const fp = path.join(g.dir, "go.mod");
				parsedManifests.push(fp);
				try {
					modText = fs.readFileSync(fp, "utf8");
					const r = G.parseGoMod(modText, { workspaceReplaces });
					const gm = /^1\.(\d+)/.exec(r.goVersion || "");
					goMinor = gm ? Number(gm[1]) : null;
					for (const d of r.dropped) {
						selectedHere.add(d.name);
						warnings.push({ type: "local-replace", manifestPath: fp, message: `${d.name}@${d.version} is replaced by local path ${d.path} — replacement version unknown, not scanned` });
					}
					if (r.deps.length) {
						for (const d of r.deps) {
							selectedHere.add(d.name);
							entries.push({ dep: workspace ? { ...d, managerRelations: ["unknown"] } : d, manifestPath: fp });
						}
						modHadDeps = true;
					}
					// else: go.mod with no require list (rare / very old) → fall through to go.sum.
				} catch (e) { warnings.push({ type: "parse-error", manifestPath: fp, message: `go.mod parse failed: ${e.message}` }); }
			}
			// go.mod lists the FULL pruned graph only from `go 1.17` on. For older
			// (or unversioned) modules it lists direct deps only, so merge the
			// go.sum graph for anything go.mod didn't select — skipping it silently
			// dropped every transitive dep of a pre-1.17 module.
			const needSum = !modHadDeps || goMinor == null || goMinor < 17;
			if (needSum && (goMinor == null || goMinor < 17 || g.names.has('go.sum'))) {
				warnings.push({ type: 'go-coverage', ecosystem: 'go', reason: 'module-graph-not-resolved',
					manifestPath: path.join(g.dir, g.names.has('go.mod') ? 'go.mod' : 'go.sum'),
					message: 'Go module graph was not resolved: this manifest does not establish the full pruned graph, and go.sum records checksums rather than selected build dependencies. The transitive inventory lists what these files record and may include historical versions.' });
			}
			if (needSum && g.names.has("go.sum")) {
				const fp = path.join(g.dir, "go.sum");
				parsedManifests.push(fp);
				try {
					const r = G.parseGoSumFile(fp);
					for (const d of r.deps) {
						if (selectedHere.has(d.name)) continue; // go.mod's selected version wins
						entries.push({ dep: d, manifestPath: fp });
					}
				}
				catch (e) { warnings.push({ type: "parse-error", manifestPath: fp, message: `go.sum parse failed: ${e.message}` }); }
			}
			const deps = entries.map(e => e.dep);
			const { limited } = addGoRelations(deps, { dir: g.dir, scanRoot: dir, modText, workspacePath, workspaceReplaces, vendor: !g.pruned });
			const retained = entries.filter(entry => add(entry.dep, entry.manifestPath)).map(entry => entry.dep);
			const missingChains = retained.filter(d => d.scope === "transitive" && !d.via).length;
			const unknownRelations = retained.filter(d => !d.managerRelations || d.managerRelations.includes("unknown")).length;
			if (missingChains || unknownRelations || limited) warnings.push({ type: "go-coverage", ecosystem: "go", reason: "dependency-chains-incomplete", severity: "info", affectsCompleteness: false,
				manifestPath: path.join(g.dir, g.names.has("go.mod") ? "go.mod" : "go.sum"),
				message: `Go dependency relationships are incomplete: ${missingChains} transitive entries have no proven chain from a direct requirement; ${unknownRelations} entries have uncertain directness and retain their existing scope. go.mod and go.sum do not record dependency edges; chains require matching local module manifests or vendored package imports. ${limited ? "Static graph limits were reached. " : ""}Only proven chains are reported; versions and inventory are unchanged.` });
		}
		for (const [key, record] of out) {
			const paths = pathsByKey.get(key);
			if (record.versions.length > 1 && record.scope !== "transitive" &&
				Object.values(record.versionRelations).some(relations => relations.includes("transitive") && !relations.includes("direct"))) {
				warnings.push({ type: "go-coverage", ecosystem: "go", reason: "dependency-scopes-multiple-versions", severity: "info", affectsCompleteness: false, manifestPath: record.manifestPaths[0],
					message: `Go dependency ${record.name} has direct and transitive occurrences at different versions; the shared scope retains direct precedence. Per-version relations are preserved, but consumers must use them to classify individual findings.` });
			}
			if (record.scope !== "transitive" || !paths?.length) continue;
			if (limitedKeys.has(key)) warnings.push({ type: "go-coverage", ecosystem: "go", reason: "dependency-chains-limited", severity: "info", affectsCompleteness: false, manifestPath: record.manifestPaths[0],
				message: `Go dependency ${record.name} has more than ${MAX_PATHS} proven chains across manifests; only the first ${MAX_PATHS} are retained.` });
			// Consumers read coordinate-wide via fields, even on a per-version match.
			// Withhold paths across versions rather than attach another version's root.
			if (record.versions.length > 1) {
				warnings.push({ type: "go-coverage", ecosystem: "go", reason: "dependency-chains-multiple-versions", severity: "info", affectsCompleteness: false, manifestPath: record.manifestPaths[0],
					message: `Go dependency ${record.name} has several inventoried versions; version-specific chains cannot be represented by the shared via fields and are omitted. Inventory and scopes are unchanged.` });
				continue;
			}
			paths.sort((a, b) => a.length - b.length);
			record.via = paths[0];
			record.viaPaths = paths;
			record.depth = record.via.length;
		}
		return { deps: out, warnings, parsedManifests };
	},

	coordKey(d) { return coordKeyFor("go", "", d.name); },
	formatCoord(d) { return d.version ? `${d.name}@${d.version}` : d.name; },
	osvPackageName(d) { return d.name; },

	async checkRegistry(deps, opts = {}) {
		const { checkGoRegistryDeps } = require("./go/registry");
		return checkGoRegistryDeps(deps, opts);
	},
	resolveEolProduct() { return null; },
	recipe: require("./recipes").go,
	nativeScanners: [],
};
