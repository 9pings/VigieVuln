// Read only lockfile evidence. Never execute a Gemfile or infer directness from scope.
function readGemfileGraph(text) {
	const roots = new Map(), nodes = new Map(), byName = new Map();
	let section = '', specs = false, parent = null, rootSections = 0, valid = true;
	for (const line of String(text).split(/\r?\n/)) {
		if (/^(<<<<<<<|=======|>>>>>>>|\|{7})/.test(line)) valid = false;
		if (/^\S/.test(line)) {
			section = line.trim(); specs = false; parent = null;
			if (section === 'DEPENDENCIES') rootSections++;
			continue;
		}
		if (!line.trim()) continue;
		if (section === 'DEPENDENCIES') {
			const m = /^ {2}([A-Za-z0-9._-]+)(?: \([^()]+\))?(!)?\s*$/.exec(line);
			if (!m || roots.has(m[1])) { valid = false; continue; }
			roots.set(m[1], !m[2]);
			continue;
		}
		if (!['GEM', 'GIT', 'PATH'].includes(section)) continue;
		if (line === '  specs:') { specs = true; continue; }
		if (!specs) continue;
		const m = /^ {4}([A-Za-z0-9._-]+) \(([^)]+)\)\s*$/.exec(line);
		if (m) {
			const version = m[2].split(/[ -]/)[0], key = `${m[1]}@${version}`;
			const safeVersion = /^\d[\dA-Za-z.]*(?:-(?:java|ruby|x86[^ ]*|arm[^ ]*|aarch[^ ]*|universal[^ ]*))?$/.test(m[2]);
			const node = nodes.get(key) || { name: m[1], version, registry: true, sources: new Set(), children: new Set() };
			node.registry &&= section === 'GEM' && safeVersion;
			node.sources.add(section);
			nodes.set(key, node); parent = node;
			if (!byName.has(m[1])) byName.set(m[1], new Set());
			byName.get(m[1]).add(key);
			continue;
		}
		const edge = /^ {6}([A-Za-z0-9._-]+)(?: \([^()]+\))?\s*$/.exec(line);
		if (edge && parent) parent.children.add(edge[1]);
		else { valid = false; parent = null; }
	}
	return { roots, nodes, byName, valid: valid && rootSections === 1 };
}

function gemfileRelations(text) {
	const { roots, nodes, byName, valid } = readGemfileGraph(text);
	const result = new Map();
	if (!valid) return result;
	// Several versions of one gem inside a lock need platform/constraint resolution.
	const unique = name => byName.get(name)?.size === 1 ? nodes.get([...byName.get(name)][0]) : null;
	const queue = [];
	for (const [name, registryRoot] of roots) {
		const node = unique(name);
		if (!registryRoot || !node?.registry) continue;
		result.set(`${node.name}@${node.version}`, 'direct'); queue.push(node);
	}
	const visited = new Set();
	for (let i = 0; i < queue.length; i++) {
		const node = queue[i], key = `${node.name}@${node.version}`;
		if (visited.has(key)) continue;
		visited.add(key);
		for (const name of node.children) {
			const child = unique(name);
			if (!child?.registry || roots.get(name) === false) continue;
			const childKey = `${child.name}@${child.version}`;
			if (!result.has(childKey)) result.set(childKey, 'transitive');
			if (!visited.has(childKey)) queue.push(child);
		}
	}
	return result;
}

const MAX_VIA_PATHS = 32;

// Like npm's graph walk, keep shortest simple paths rather than enumerating every
// route through diamonds or cycles. Retain one path per root, up to 32 per gem.
function applyGemfileRelations(deps, text) {
	const { roots, nodes, byName, valid } = readGemfileGraph(text);
	const unique = name => {
		const keys = byName.get(name);
		const node = keys?.size === 1 ? nodes.get([...keys][0]) : null;
		return node?.sources.size === 1 ? node : null;
	};
	const paths = new Map(), directs = new Set();
	let truncated = false;
	if (valid) for (const name of roots.keys()) {
		const root = unique(name);
		if (!root) continue;
		directs.add(`${root.name}@${root.version}`);
		const seen = new Set([root]), queue = [{ node: root, via: [] }];
		for (let i = 0; i < queue.length; i++) {
			const { node, via } = queue[i];
			const next = [...via, `ruby:${node.name}`];
			for (const childName of node.children) {
				const child = unique(childName);
				if (!child || seen.has(child)) continue;
				seen.add(child);
				queue.push({ node: child, via: next });
				if (roots.has(childName)) continue;
				const key = `${child.name}@${child.version}`;
				const known = paths.get(key) || [];
				known.push(next);
				known.sort((a, b) => a.length - b.length);
				if (known.length > MAX_VIA_PATHS) { known.length = MAX_VIA_PATHS; truncated = true; }
				paths.set(key, known);
			}
		}
	}
	let unknown = 0;
	for (const dep of deps) {
		const key = `${dep.name}@${dep.version}`;
		if (directs.has(key)) continue; // Preserve the existing direct/development scope.
		const viaPaths = paths.get(key);
		if (!viaPaths?.length) { unknown++; continue; }
		dep.scope = 'transitive';
		dep.via = viaPaths[0].slice();
		dep.viaPaths = viaPaths.map(p => p.slice());
		dep.depth = dep.via.length;
	}
	const warnings = [];
	if (unknown) warnings.push({ type: 'dependency-coverage', severity: 'info', affectsCompleteness: false, ecosystem: 'ruby', reason: 'bundler-relations-unknown', count: unknown,
		message: `Bundler direct/transitive relations are unknown for ${unknown} resolved gem(s): missing or invalid DEPENDENCIES/specs graph, ambiguous versions/sources, or no path from a declared root. Their existing scope is unchanged; it is not proof of directness.` });
	if (truncated) warnings.push({ type: 'dependency-coverage', severity: 'info', affectsCompleteness: false, ecosystem: 'ruby', reason: 'bundler-paths-truncated',
		message: `Bundler dependency chains are limited to ${MAX_VIA_PATHS} shortest root paths per gem; additional roots are omitted.` });
	return warnings;
}

/**
 * Development gems of a lock: reachable only from roots the Gemfile declares in development or
 * test groups. A gem reachable from any other root, from a root the Gemfile does not name
 * (gemspec), or from no root at all keeps isDev false: a production gem is never hidden.
 */
function applyBundlerGroups(deps, text, devRoots) {
	if (!devRoots?.size) return 0;
	const { roots, nodes, byName, valid } = readGemfileGraph(text);
	if (!valid) return 0;
	const reach = names => {
		const seen = new Set(), queue = [...names];
		for (let i = 0; i < queue.length; i++) {
			const keys = byName.get(queue[i]);
			if (!keys || seen.has(queue[i])) continue;
			seen.add(queue[i]);
			for (const key of keys) queue.push(...nodes.get(key).children);
		}
		return seen;
	};
	const production = reach([...roots.keys()].filter(name => !devRoots.has(name)));
	const development = reach([...roots.keys()].filter(name => devRoots.has(name)));
	let marked = 0;
	for (const dep of deps) if (development.has(dep.name) && !production.has(dep.name)) { dep.isDev = true; marked++; }
	return marked;
}

module.exports = { gemfileRelations, applyGemfileRelations, applyBundlerGroups, MAX_VIA_PATHS };
