const fs = require("fs");
const path = require("path");
const TOML = require("smol-toml");

// Keep a bounded set of shortest root paths, rather than enumerating every walk
// through diamonds and cycles. npm likewise uses breadth-first root reachability.
const MAX_PATHS = 32;
const MAX_DEPTH = 100;
const normalize = name => String(name || "").toLowerCase().replace(/[-_.]+/g, "-");
const coverage = message => ({ type: "dependency-coverage", reason: "dependency-relations", severity: "info", affectsCompleteness: false, message });

function unavailableRelations(items) {
	return { ...coverage(`${items.length} package(s): direct/transitive relation or root chain unavailable; existing scopes retained.`),
		code: "unavailable-root-chain", items };
}

function classify(deps, children, roots, warnings, uncertainRoots = new Set()) {
	const direct = new Set(roots);
	const paths = deps.map(() => []);
	let limited = false;
	// Production roots first: via[0] is the change dispatched by the report.
	for (const root of [...direct].sort((a, b) => Number(deps[a].isDev) - Number(deps[b].isDev))) {
		const seen = new Set([root]);
		const queue = [{ id: root, via: [] }];
		for (let i = 0; i < queue.length; i++) {
			const { id, via } = queue[i];
			const next = [...via, `pypi:${deps[id].name}`];
			for (const child of children[id]) {
				if (seen.has(child)) continue;
				seen.add(child);
				if (next.length > MAX_DEPTH) { limited = true; continue; }
				if (!direct.has(child)) {
					if (!paths[child].some(p => p.join("→") === next.join("→"))) {
						if (paths[child].length < MAX_PATHS) paths[child].push(next);
						else limited = true;
					}
				}
				queue.push({ id: child, via: next });
			}
		}
	}
	const unknown = [];
	for (let id = 0; id < deps.length; id++) {
		const dep = deps[id];
		if (dep.graphOnly) continue;
		if (direct.has(id)) { dep.managerRelations = ["direct"]; dep.depth = 0; continue; }
		if (uncertainRoots.has(dep.name) || !paths[id].length) { dep.managerRelations = ["unknown"]; unknown.push({ id: `${dep.name}@${dep.version}` }); continue; }
		dep.managerRelations = ["transitive"];
		dep.scope = "transitive";
		dep.viaPaths = paths[id];
		dep.via = paths[id][0];
		dep.depth = dep.via.length;
	}
	if (unknown.length) warnings.push(unavailableRelations(unknown));
	if (limited) warnings.push(coverage(`Dependency chains limited to ${MAX_PATHS} root paths per package and ${MAX_DEPTH} edges; additional chains are not reported.`));
}

function resolver(deps, warnings, sources = []) {
	const byName = new Map();
	deps.forEach((d, id) => { if (!byName.has(d.name)) byName.set(d.name, []); byName.get(d.name).push(id); });
	const gaps = new Set();
	return ref => {
		const name = normalize(ref.name);
		let ids = byName.get(name) || [];
		const exact = ref.version || (/^==\s*[\w.+!-]+$/.test(ref.spec || "") ? ref.spec.replace(/^==\s*/, "") : null);
		if (exact) ids = ids.filter(id => deps[id].version === String(exact));
		if (ref.source) ids = ids.filter(id => Object.entries(ref.source).every(([key, value]) => sources[id]?.[key] === value));
		const sourceKeys = new Set(ids.map(id => JSON.stringify(Object.entries(sources[id] || {}).sort())));
		// An unqualified edge must not attach to an arbitrary locked version.
		if (new Set(ids.map(id => deps[id].version)).size > 1 || sourceKeys.size > 1 || !ids.length) {
			if (!gaps.has(name)) {
				gaps.add(name);
				warnings.push(coverage(`${name}: missing or ambiguous locked dependency target; no chain inferred for this edge.`));
			}
			return [];
		}
		return ids;
	};
}

function refs(value, splitPep508) {
	if (Array.isArray(value)) return value.flatMap(v => typeof v === "string" ? [splitPep508(v)] : (v?.name ? [v] : []));
	return Object.entries(value || {}).flatMap(([name, v]) => (Array.isArray(v) ? v : [v]).map(value => {
		const spec = typeof value === "string" ? value : value?.version;
		return { name, spec, ...(/^\d[\w.+!-]*$/.test(spec || "") ? { version: spec } : {}) };
	}));
}

function lockRelations(filePath, type, deps, packages, splitPep508, readManifest) {
	const warnings = [], parsedManifests = [];
	const isLocal = pkg => pkg.source && (pkg.source.virtual != null || pkg.source.editable != null);
	const nodes = deps.slice();
	const indexed = packages.filter(pkg => pkg.name && pkg.version && !isLocal(pkg));
	// uv can retain local directory packages without a version. They carry real
	// edges but remain excluded from the inventory, as before.
	const unversioned = packages.filter(pkg => pkg.name && !pkg.version && !isLocal(pkg));
	for (const pkg of unversioned) {
		indexed.push(pkg);
		nodes.push({ name: normalize(pkg.name), version: null, isDev: false, graphOnly: true });
	}
	const ids = new Map(indexed.map((pkg, id) => [pkg, id]));
	const resolve = resolver(nodes, warnings, indexed.map(pkg => pkg.source));
	const embedded = new Set();
	const localNames = new Set(packages.filter(isLocal).map(pkg => normalize(pkg.name)));
	const children = nodes.map(() => new Set());
	const roots = new Set(), uncertainRoots = new Set();
	const manifest = path.join(path.dirname(filePath), type === "Pipfile.lock" ? "Pipfile" : "pyproject.toml");
	let declarations = null;
	if (fs.existsSync(manifest)) {
		parsedManifests.push(manifest);
		try {
			if (type === "Pipfile.lock") {
				const data = TOML.parse(fs.readFileSync(manifest, "utf8"));
				if (data.packages || data["dev-packages"]) declarations = [...refs(data.packages, splitPep508), ...refs(data["dev-packages"], splitPep508)];
			} else {
				const result = readManifest(manifest, true);
				declarations = result.deps;
				// These declarations supply roots only; the lock still supplies the inventory.
				warnings.push(...result.warnings.map(w => ({ ...coverage(w.message), manifestPath: manifest })));
			}
		} catch (e) { warnings.push({ ...coverage(`${path.basename(manifest)} could not establish direct dependencies: ${e.message}`), manifestPath: manifest }); }
	}
	const addDeclarations = () => {
		for (const ref of declarations || []) {
			if (embedded.has(normalize(ref.name)) || localNames.has(normalize(ref.name))) continue;
			const ids = resolve(ref);
			if (!ids.length) uncertainRoots.add(normalize(ref.name));
			for (const id of ids) roots.add(id);
		}
	};
	if (type === "Pipfile.lock") {
		addDeclarations();
		// Pipenv records membership, but no parent edges. A manifest can identify
		// roots and non-roots; it cannot tell which root brings a non-root.
		deps.forEach((dep, id) => {
			dep.managerRelations = ["unknown"];
			if (roots.has(id)) { dep.managerRelations = ["direct"]; dep.depth = 0; }
			else if (declarations && !uncertainRoots.has(dep.name)) { dep.managerRelations = ["transitive"]; dep.scope = "transitive"; }
		});
		if (deps.some((dep, id) => !roots.has(id))) warnings.push(coverage("Pipfile.lock has no dependency graph; root chains unavailable" + (declarations ? "." : "; direct/transitive scopes retained without a readable Pipfile.")));
		return { warnings, parsedManifests };
	}
	for (const pkg of packages) {
		if (!pkg.name) continue;
		const local = isLocal(pkg);
		const edges = refs(pkg.dependencies, splitPep508);
		for (const value of Object.values(pkg["optional-dependencies"] || {})) edges.push(...refs(value, splitPep508));
		// uv embeds the root and workspace manifests, including extras and groups.
		if (local) {
			for (const value of Object.values(pkg["dev-dependencies"] || {})) edges.push(...refs(value, splitPep508));
			for (const ref of edges) {
				if (localNames.has(normalize(ref.name))) continue;
				embedded.add(normalize(ref.name));
				const ids = resolve(ref);
				if (!ids.length) uncertainRoots.add(normalize(ref.name));
				for (const id of ids) roots.add(id);
			}
			continue;
		}
		for (const ref of edges) if (!localNames.has(normalize(ref.name))) for (const id of resolve(ref)) children[ids.get(pkg)].add(id);
	}
	addDeclarations();
	classify(nodes, children, roots, warnings, uncertainRoots);
	// This describes versionless nodes excluded from inventory, not missing relation evidence.
	// Preserve its existing notice policy independently of the relation-only notices above.
	if (unversioned.length) warnings.push({ type: "dependency-coverage", reason: "dependency-relations", affectsCompleteness: false,
		message: `${unversioned.length} unversioned package(s) used only for dependency chains; inventory and scanned versions unchanged.` });
	return { warnings, parsedManifests };
}

function requirementRelations(deps, requirements, splitPep508, warnings) {
	const resolve = resolver(deps, warnings);
	const children = deps.map(() => new Set());
	const roots = new Set();
	for (const req of requirements) {
		if (!req.via?.length) continue;
		const targets = resolve(req);
		for (const raw of req.via) {
			// -c only constrains a version; it is not evidence of a direct dep.
			if (/^(?:-r\s|--requirement\s)|^pyproject\.toml(?:\s|$)/.test(raw)) {
				for (const id of targets) roots.add(id);
			} else if (/^[A-Za-z0-9][A-Za-z0-9._-]*(?:\[[^\]]+\])?$/.test(raw)) {
				for (const parent of resolve(splitPep508(raw))) for (const id of targets) children[parent].add(id);
			}
		}
	}
	classify(deps, children, roots, warnings);
}

module.exports = { lockRelations, requirementRelations, unavailableRelations, MAX_PATHS };
