/**
 * lib/nuget/parse.js — parse .NET/NuGet manifests.
 *
 *   packages.lock.json     — JSON, { dependencies: { "<tfm>": { "<id>": { type, resolved } } } }
 *                            type "Direct" (prod) | "Transitive" | "CentralTransitive"
 *                            (transitive) | "Project" (first-party, skipped);
 *                            resolved = concrete version.
 *   *.csproj               — XML, <PackageReference Include Version>. Version may be an
 *                            attribute, a child element, or absent (Central Package Management).
 *   Directory.Packages.props — XML CPM, <PackageVersion Include Version> → name→version table.
 *   packages.config        — XML legacy, <package id version targetFramework />.
 *
 * NuGet ids are case-insensitive (lowercased for the key; original case kept for display).
 *
 * @author: N.BRAUN
 * @email: pp9ping@gmail.com
 */
const fs = require("fs");
const xml2js = require("xml2js");
const G = require("./graph");

// Concrete = starts with a digit and only [\w.+-] — rejects floating "1.*",
// range "[1.0,2.0)", and wildcard/comma/bracket specifiers.
function isConcrete(v) { const s = String(v || ""); return /^\d/.test(s) && /^[\w.+-]+$/.test(s); }

// "[1.2.3]" is NuGet's EXACT-version pin (a single-version range, common in
// csproj) — unwrap it to the inner concrete version instead of rejecting it.
function concreteVersion(v) {
	let s = String(v || "").trim();
	const exact = /^\[\s*([^,\[\]]+)\s*\]$/.exec(s);
	if (exact) s = exact[1].trim();
	return isConcrete(s) ? s : null;
}

async function parsePackagesLockJson(filePath, graphs = []) {
	const json = JSON.parse(fs.readFileSync(filePath, "utf8"));
	const deps = [];
	const warnings = [];
	const seen = new Map();   // "<id>@<version>" → the dep pushed for it
	let truncated = false;
	for (const [target, fw] of Object.entries(json.dependencies || {})) {
		const graph = G.lockGraph(fw);
		truncated ||= graph.truncated;
		const targetDeps = [];
		for (const [name, meta] of Object.entries(fw || {})) {
			// "Project" = a <ProjectReference> of the same solution: first-party code,
			// not a package. NuGet writes no `resolved` for it (PackagesLockFileBuilder
			// sets no ResolvedVersion), but a hand-edited or third-party-generated lock
			// that did carry one would send our own module name to the public registry.
			if (meta?.type === "Project") continue;
			const version = meta?.resolved || null;
			if (!version) continue;
			// Only "Direct" is a <PackageReference> of the project. "CentralTransitive"
			// is a TRANSITIVE whose version Central Package Management pins — the
			// project never references it, a direct dep pulls it in.
			const scope = meta.type === "Direct" ? "prod" : "transitive";
			// Unknown lock types are not proof of transitivity. Do not derive this from scope.
			const relation = meta.type === "Direct" ? "direct"
				: ["Transitive", "CentralTransitive"].includes(meta.type) ? "transitive" : "unknown";
			const paths = relation === "transitive" ? (graph.paths.get(name.toLowerCase()) || []).filter(p => p.length) : [];
			const dep = { name, version, scope, isDev: false, managerRelations: [relation], viaPaths: paths };
			targetDeps.push(dep);
		}
		const enriched = G.enrichDependencies(targetDeps, graphs, { target, locked: true });
		truncated ||= enriched.truncated;
		for (const notice of G.coverageNotice(targetDeps)) warnings.push({ ...notice, target, message: `${notice.message} Target: ${target}.` });
		for (const dep of targetDeps) {
			const key = G.identity(dep);
			const prev = seen.get(key);
			if (prev) {
				// Same id@version under several TFMs: direct in ANY of them is direct —
				// the first TFM listed must not decide it.
				if (dep.scope === "prod") prev.scope = "prod";
				for (const relation of dep.managerRelations) if (!prev.managerRelations.includes(relation)) prev.managerRelations.push(relation);
				prev.viaPaths = G.mergePaths(prev.viaPaths, dep.viaPaths, () => { truncated = true; });
				continue;
			}
			seen.set(key, dep);
			deps.push(dep);
		}
	}
	for (const dep of deps) {
		if (dep.scope === "transitive" && dep.viaPaths.length) {
			dep.via = dep.viaPaths[0];
			dep.depth = dep.via.length;
		} else { delete dep.via; delete dep.viaPaths; delete dep.depth; }
	}
	if (truncated) warnings.push({ type: "dependency-coverage", reason: "nuget-chain-limit", severity: "info", affectsCompleteness: false, message: `NuGet: dependency chains are bounded to ${G.MAX_PATHS} paths per package and ${G.MAX_DEPTH} edges; additional chains were omitted.` });
	return { manifestPath: filePath, manifestType: "packages.lock.json", deps, warnings };
}

async function parseDirectoryPackagesProps(filePath) {
	const xml = await xml2js.parseStringPromise(fs.readFileSync(filePath, "utf8"));
	const map = {};
	for (const ig of xml.Project?.ItemGroup || []) {
		for (const pv of ig.PackageVersion || []) {
			const id = pv.$?.Include; const v = pv.$?.Version;
			if (id && v) {
				const key = id.toLowerCase(), previous = map[key];
				// Conditions cannot be selected without evaluating MSBuild. Keep all
				// alternatives (including a single conditional pin) and label them.
				map[key] = previous !== undefined || pv.$?.Condition || ig.$?.Condition
					? [...new Set([...(previous === undefined ? [] : Array.isArray(previous) ? previous : [previous]), v])]
					: v;
			}
		}
	}
	return map;
}

async function parseCsproj(filePath, cpm = {}) {
	const warnings = [];
	const xml = await xml2js.parseStringPromise(fs.readFileSync(filePath, "utf8"));
	const deps = [], roots = [];
	let skipped = 0;
	for (const ig of xml.Project?.ItemGroup || []) {
		for (const pr of ig.PackageReference || []) {
			const name = pr.$?.Include; if (!name) continue;
			if (!pr.$?.Condition && !ig.$?.Condition) roots.push(name);
			// Version: VersionOverride (CPM per-project override) wins, then the
			// attribute, then a child element, then the Directory.Packages.props pin.
			const raw = pr.$?.VersionOverride
				|| (Array.isArray(pr.VersionOverride) ? pr.VersionOverride[0] : null)
				|| pr.$?.Version
				|| (Array.isArray(pr.Version) ? pr.Version[0] : null)
				|| cpm[name.toLowerCase()] || null;
			if (Array.isArray(raw)) warnings.push({ type: "dependency-coverage", reason: "conditional-versions", message: `${name}: all central package version alternatives are scanned; MSBuild conditions were not evaluated.` });
			for (const candidate of Array.isArray(raw) ? raw : [raw]) {
				const version = concreteVersion(candidate);
				if (version) deps.push({ name, version, scope: "prod", isDev: false, declaredDirect: true, managerRelations: ["unknown"] });
				else skipped++;
			}
		}
	}
	return { manifestPath: filePath, manifestType: "csproj", deps, roots, skipped, warnings };
}

async function parsePackagesConfig(filePath) {
	const xml = await xml2js.parseStringPromise(fs.readFileSync(filePath, "utf8"));
	const deps = [];
	for (const p of xml.packages?.package || []) {
		const name = p.$?.id; const version = concreteVersion(p.$?.version);
		if (name && version) deps.push({ name, version, scope: "prod", isDev: false, managerRelations: ["unknown"] });
	}
	return { manifestPath: filePath, manifestType: "packages.config", deps };
}

module.exports = { isConcrete, concreteVersion, parsePackagesLockJson, parseDirectoryPackagesProps, parseCsproj, parsePackagesConfig };
