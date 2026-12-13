const { coordKeyFor } = require("../../inventory/dep-record");

// Keep representative, cycle-free chains rather than enumerating every graph walk.
const MAX_PATHS = 32;
const MAX_DEPTH = 64;
const coord = name => coordKeyFor("nuget", "", name);
const identity = d => `${d.name.toLowerCase()}@${d.version}`;

function mergePaths(left = [], right = [], onLimit = () => {}) {
	const paths = [], seen = new Set();
	for (const p of [...left, ...right]) {
		const key = JSON.stringify(p);
		if (seen.has(key)) continue;
		seen.add(key);
		if (paths.length < MAX_PATHS) paths.push(p);
		else onLimit();
	}
	return paths;
}

// Nodes and edges belong to ONE target framework/runtime. Never join by package
// name across targets: the same package can resolve to different versions there.
function traceGraph(nodes, roots) {
	const paths = new Map(), queue = [];
	let truncated = false;
	for (const id of roots) if (nodes.has(id)) queue.push({ id, ancestors: [] });
	for (let i = 0; i < queue.length; i++) {
		const { id, ancestors } = queue[i];
		if (ancestors.includes(id)) continue;
		const node = nodes.get(id);
		const via = ancestors.map(a => coord(nodes.get(a).name));
		const known = paths.get(id) || [];
		if (known.some(p => JSON.stringify(p) === JSON.stringify(via))) continue;
		if (known.length >= MAX_PATHS || ancestors.length > MAX_DEPTH) { truncated = true; continue; }
		known.push(via);
		paths.set(id, known);
		for (const child of node.children) {
			if (nodes.has(child) && !ancestors.includes(child) && child !== id) queue.push({ id: child, ancestors: [...ancestors, id] });
		}
	}
	return { paths, truncated };
}

function lockGraph(fw) {
	const nodes = new Map(), roots = new Set();
	for (const [name, meta] of Object.entries(fw || {})) {
		if (!meta?.resolved || meta.type === "Project") continue;
		const id = name.toLowerCase();
		nodes.set(id, { name, version: meta.resolved, children: Object.keys(meta.dependencies || {}).map(n => n.toLowerCase()) });
		if (meta.type === "Direct") roots.add(id);
	}
	return { nodes, roots, ...traceGraph(nodes, roots) };
}

function coverageNotice(deps) {
	const missing = deps.filter(d => d.managerRelations?.includes("unknown") || (d.scope === "transitive" && !d.via?.length && !d.viaPaths?.some(p => p.length)));
	const count = new Set(missing.map(identity)).size;
	return count ? [{ type: "dependency-coverage", reason: "nuget-dependency-chains", severity: "info", affectsCompleteness: false,
		message: `NuGet: direct/transitive relationship or direct dependency chain unavailable for ${count} package/version(s). Relationship evidence may be missing; first-party Project references are not represented as updatable package roots. Existing classification is retained.` }] : [];
}

// NuGet uses both short TFMs and FrameworkName spellings in generated files.
function frameworkKey(target) {
	return target.split("/")[0].toLowerCase()
		.replace(/^\.netcoreapp,version=v(\d+)\.(\d+)$/, (_, major, minor) => Number(major) >= 5 ? `net${major}.${minor}` : `netcoreapp${major}.${minor}`)
		.replace(/^\.netstandard,version=v/, "netstandard")
		.replace(/^\.netframework,version=v([\d.]+)$/, (_, v) => `net${v.replaceAll(".", "")}`);
}

function resolvedGraphs(json, { appName, rootNames = [] } = {}) {
	const graphs = [];
	for (const [target, entries] of Object.entries(json.targets || {})) {
		const nodes = new Map(), byName = new Map();
		for (const [key, meta] of Object.entries(entries || {})) {
			const slash = key.lastIndexOf("/");
			if (slash < 1) continue;
			const name = key.slice(0, slash), version = key.slice(slash + 1);
			const type = meta.type || json.libraries?.[key]?.type;
			if (type !== "package") continue;
			const id = key.toLowerCase();
			nodes.set(id, { name, version, children: [], dependencies: meta.dependencies || {} });
			const ids = byName.get(name.toLowerCase()) || [];
			ids.push(id); byName.set(name.toLowerCase(), ids);
		}
		const resolve = (name, version) => {
			const ids = byName.get(name.toLowerCase()) || [];
			const exact = ids.find(id => nodes.get(id).version === version);
			return exact || (appName && version ? null : ids.length === 1 ? ids[0] : null);
		};
		for (const n of nodes.values()) for (const [name, version] of Object.entries(n.dependencies)) {
			const id = resolve(name, version);
			if (id) n.children.push(id);
		}
		const roots = new Set();
		const addRoots = names => { for (const name of names) { const id = resolve(name); if (id) roots.add(id); } };
		if (appName) {
			// The named application is evidence; an arbitrary zero-incoming node is not.
			const apps = Object.entries(entries).filter(([key, meta]) => key.slice(0, key.lastIndexOf("/")).toLowerCase() === appName.toLowerCase()
				&& (meta.type || json.libraries?.[key]?.type) === "project");
			if (apps.length === 1) for (const [name, version] of Object.entries(apps[0][1].dependencies || {})) {
				const id = resolve(name, version); if (id) roots.add(id);
			}
		} else {
			for (const [tfm, fw] of Object.entries(json.project?.frameworks || {})) {
				if (frameworkKey(tfm) === frameworkKey(target)) addRoots(Object.keys(fw.dependencies || {}));
			}
			for (const [tfm, group] of Object.entries(json.projectFileDependencyGroups || {})) {
				if (frameworkKey(tfm) === frameworkKey(target) && Array.isArray(group)) addRoots(group.map(s => s.split(/\s/)[0]));
			}
		}
		if (!roots.size) addRoots(rootNames);
		graphs.push({ target, nodes, roots });
	}
	return graphs;
}

// Enrich only the existing inventory. A stale graph must not lend a chain through
// another version, and a lock's explicit Direct/Transitive types remain authoritative.
function enrichDependencies(deps, graphs, { target, locked = false } = {}) {
	let truncated = false;
	const evidence = new Map();
	for (const graph of graphs) {
		if (target && frameworkKey(target) !== frameworkKey(graph.target)) continue;
		const nodes = new Map([...graph.nodes].filter(([, n]) => {
			const known = deps.filter(d => d.name.toLowerCase() === n.name.toLowerCase());
			return (!locked && !known.length) || known.some(d => d.version === n.version);
		}));
		const roots = new Set([...graph.roots].filter(id => {
			const n = nodes.get(id);
			if (!n) return false;
			const d = deps.find(d => identity(d) === identity(n));
			return !locked || d?.managerRelations?.includes("direct");
		}));
		// A lock can supply roots even when the generated file omitted declarations.
		if (locked) for (const [id, n] of nodes) if (deps.some(d => identity(d) === identity(n) && d.managerRelations?.includes("direct"))) roots.add(id);
		const result = traceGraph(nodes, roots);
		truncated ||= result.truncated;
		for (const [id, paths] of result.paths) {
			const key = identity(nodes.get(id));
			const e = evidence.get(key) || { direct: false, paths: [] };
			e.direct ||= roots.has(id);
			e.paths = mergePaths(e.paths, paths.filter(p => p.length), () => { truncated = true; });
			evidence.set(key, e);
		}
	}
	for (const dep of deps) {
		const e = evidence.get(identity(dep));
		if (!e) continue;
		if (!locked && !dep.managerRelations?.includes("direct") && (!dep.declaredDirect || e.direct)) {
			dep.managerRelations = [e.direct ? "direct" : "transitive"];
			if (!e.direct) dep.scope = "transitive";
		}
		if (dep.scope === "transitive" && (!locked || dep.managerRelations?.includes("transitive"))) {
			dep.viaPaths = mergePaths(dep.viaPaths, e.paths, () => { truncated = true; });
			if (dep.viaPaths.length) { dep.via = dep.viaPaths[0]; dep.depth = dep.via.length; }
		}
	}
	return { truncated };
}

module.exports = { MAX_PATHS, MAX_DEPTH, coord, identity, mergePaths, traceGraph, lockGraph, coverageNotice, resolvedGraphs, enrichDependencies };
