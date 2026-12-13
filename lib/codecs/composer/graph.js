/**
 * Read only named require edges between packages in one lockfile. Composer has
 * already selected the versions; virtual provide/replace links and ambiguous
 * duplicate names cannot establish an installed edge without resolution.
 */
function lockChains(deps, rootDirect) {
	const paths = new Map();
	if (rootDirect === null) return paths;
	const byName = new Map();
	for (const dep of deps) {
		const name = dep.name.toLowerCase();
		const entries = byName.get(name) || [];
		entries.push(dep);
		byName.set(name, entries);
	}
	const unique = name => {
		const entries = byName.get(name);
		return entries?.length === 1 ? entries[0] : null;
	};
	// Like npm's graph walk, visit each node once per seed traversal rather
	// than enumerating every simple path. Keep one shortest chain per direct
	// root, bounded by the number of roots; cycles cannot grow the queue.
	const roots = deps.filter(d => rootDirect.has(d.name.toLowerCase()))
		.sort((a, b) => Number(a.isDev) - Number(b.isDev));
	for (const root of roots) {
		if (unique(root.name.toLowerCase()) !== root) continue;
		const seen = new Set([root]);
		const queue = [{ dep: root, via: [] }];
		for (let i = 0; i < queue.length; i++) {
			const { dep, via } = queue[i];
			const chain = [...via, `composer:${dep.name.toLowerCase()}`];
			for (const name of Object.keys(dep.require)) {
				if (!name.includes("/")) continue; // PHP, extensions and Composer APIs are not packages.
				const child = unique(name.toLowerCase());
				if (!child || seen.has(child)) continue;
				seen.add(child);
				if (!rootDirect.has(child.name.toLowerCase())) {
					const chains = paths.get(child) || [];
					chains.push(chain);
					paths.set(child, chains);
				}
				queue.push({ dep: child, via: chain });
			}
		}
	}
	return paths;
}

/** Preserve installation scopes; expose the shared relation only when proven. */
function applyChains(dep) {
	const occurrences = dep.occurrences;
	// A direct or unclassified occurrence prevents a coordinate-wide transitive
	// verdict. Per-occurrence paths still describe mixed versions/installations.
	if (!occurrences.every(o => o.managerRelation === "transitive" && o.viaPaths?.length)) return;
	const ordered = [...occurrences].sort((a, b) => Number(a.isDev) - Number(b.isDev));
	const paths = new Map();
	for (const occurrence of ordered) for (const chain of occurrence.viaPaths) {
		const key = chain.join("→");
		if (!paths.has(key)) paths.set(key, chain);
	}
	dep.scope = "transitive";
	dep.viaPaths = [...paths.values()];
	dep.via = dep.viaPaths[0];
	dep.depth = dep.via.length;
}

module.exports = { lockChains, applyChains };
