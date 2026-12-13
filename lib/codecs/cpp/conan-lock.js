'use strict';
const { contexts, reference } = require('./conan-reference');

const plain = v => v && typeof v === 'object' && !Array.isArray(v);
function resolveRemote(remote, lock) {
	const selected = remote ?? lock.remote;
	if (lock.remotes === undefined) return selected ?? null;
	const unresolved = { unresolved: lock.remotes, selected: selected ?? null };
	const remotes = Array.isArray(lock.remotes) ? lock.remotes : plain(lock.remotes)
		? Object.entries(lock.remotes).map(([name, value]) => typeof value === 'string' ? { name, url: value }
			: plain(value) && (value.name === undefined || value.name === name) ? { ...value, name } : null) : [];
	if (remotes.some(r => !plain(r) || typeof r.name !== 'string')) return unresolved;
	// A table with several remotes does not identify which one supplied an entry.
	if (selected == null) return remotes.length === 1 ? remotes[0] : unresolved;
	const name = typeof selected === 'string' ? selected : selected.name;
	const matches = remotes.filter(r => r.name === name);
	if (matches.length !== 1) return unresolved;
	if (plain(selected) && selected.url !== undefined && selected.url !== matches[0].url) return unresolved;
	return matches[0];
}
function parseLock(text) {
	const lock = JSON.parse(text), deps = [];
	if (!plain(lock)) throw Error('invalid Conan lock');
	if (lock.version === '0.5') {
		if (lock.graph_lock || !Array.isArray(lock.requires)) throw Error('invalid Conan 2 lock shape');
		for (const [field, scope] of Object.entries(contexts)) {
			if (lock[field] === undefined) continue;
			if (!Array.isArray(lock[field])) throw Error(`invalid ${field} list`);
			if (deps.length + lock[field].length > 10000) throw Error('Conan declaration limit');
			for (const raw of lock[field]) deps.push(reference(plain(raw) ? raw.ref : raw, { scope, relation: 'unknown', format: 'conan-lock',
				remote: resolveRemote(plain(raw) ? raw.remote : undefined, lock),
				observation: 'locked', evidence: [{ schema: lock.version, field }] }));
		}
	} else if (lock.version === '0.4') {
		const nodes = lock.graph_lock?.nodes;
		if (!plain(nodes) || Object.keys(nodes).length > 10000) throw Error('invalid Conan 1 graph');
		const edges = value => {
			if (value === undefined) return [];
			if (!Array.isArray(value) || value.some(x => !['string', 'number'].includes(typeof x))) throw Error('invalid Conan graph edges');
			return value.map(String);
		};
		const root = nodes['0'];
		const build = new Set(root ? [...edges(root.build_requires), ...edges(root.python_requires)] : []);
		const direct = new Set(root ? [...edges(root.requires), ...build] : []);
		const reachable = new Set(), pending = [...direct];
		while (pending.length) {
			const id = pending.pop();
			if (reachable.has(id)) continue;
			reachable.add(id);
			const node = nodes[id];
			if (plain(node)) pending.push(...edges(node.requires), ...edges(node.build_requires));
		}
		for (const id of reachable) if (!Object.hasOwn(nodes, id)) deps.push({ name: `Conan node ${id}`,
			reason: 'partial-lock-node', format: 'conan-lock', observation: 'locked', relation: direct.has(id) ? 'direct' : 'unknown',
			evidence: [{ schema: lock.version, node: id, missing: true }] });
		for (const [id, node] of Object.entries(nodes)) {
			if (!plain(node)) throw Error('invalid Conan node');
			if (id === '0') continue;
			const missingEdges = [...edges(node.requires), ...edges(node.build_requires)].filter(id => !Object.hasOwn(nodes, id));
			const extra = { scope: node.context === 'build' || build.has(id) ? 'build' : 'compile', relation: direct.has(id) ? 'direct' : reachable.has(id) ? 'transitive' : 'unknown',
				format: 'conan-lock', observation: 'locked', remote: resolveRemote(node.remote, lock), evidence: [{ schema: lock.version, node: id, context: node.context || null,
					packageId: node.package_id || null, packageRevision: node.prev || null, requires: edges(node.requires),
					buildRequires: edges(node.build_requires), missingEdges, options: node.options || null }] };
			deps.push(node.ref ? reference(node.ref, extra) : { name: `Conan node ${id}`, reason: 'partial-lock-node', ...extra });
		}
	} else throw Error(`unsupported Conan lock schema ${String(lock.version).slice(0, 40)}`);
	return deps;
}
module.exports = { parseLock };
