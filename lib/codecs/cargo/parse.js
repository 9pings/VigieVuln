'use strict';
const { parse } = require('smol-toml');
function parseCargoToml(text) {
	const data = parse(text);
	const table = value => value && typeof value === 'object' && !Array.isArray(value);
	for (const key of ['package', 'workspace', 'target', 'patch', 'replace'])
		if (data[key] != null && !table(data[key])) throw new Error(`invalid Cargo ${key} table`);
	for (const key of ['members', 'exclude']) if (data.workspace?.[key] != null &&
		(!Array.isArray(data.workspace[key]) || data.workspace[key].some(s => typeof s !== 'string')))
		throw new Error(`invalid workspace.${key}`);
	if (data.package && typeof data.package.name !== 'string') throw new Error('missing Cargo package.name');
	if (data.package?.workspace != null && typeof data.package.workspace !== 'string') throw new Error('invalid Cargo package.workspace');
	const tables = [data, data.workspace, ...Object.values(data.target || {})].filter(Boolean);
	for (const object of tables) for (const key of ['dependencies', 'dev-dependencies', 'build-dependencies']) {
		if (object[key] == null) continue;
		if (!table(object[key])) throw new Error(`invalid Cargo ${key} table`);
		for (const [name, spec] of Object.entries(object[key])) {
			if (typeof spec === 'string') continue;
			if (!table(spec)) throw new Error(`invalid Cargo dependency ${name}`);
			for (const field of ['version', 'package', 'path', 'git', 'registry', 'rev', 'tag', 'branch'])
				if (spec[field] != null && typeof spec[field] !== 'string') throw new Error(`invalid ${name}.${field}`);
		}
	}
	return data;
}
const { compareSemver } = require('../../providers/osv/db');
const CRATES_IO = 'registry+https://github.com/rust-lang/crates.io-index';
function isPublicSource(source) {
	return [CRATES_IO, 'sparse+https://index.crates.io/', 'registry+https://index.crates.io/'].includes(source);
}
function packageId(p) { return `${p.name} ${p.version}${p.source ? ` (${p.source})` : ''}`; }
function parseCargoLock(text) {
	const data = parse(text), version = data.version ?? 1;
	if (![1, 2, 3, 4].includes(version)) throw new Error(`unsupported Cargo.lock version ${version}`);
	const packages = [...(data.root ? [data.root] : []), ...(data.package || [])];
	const nodes = new Map(), byName = new Map(), warnings = [];
	for (const p of packages) {
		if (typeof p.name !== 'string' || typeof p.version !== 'string' || compareSemver(p.version, p.version) !== 0 ||
			(p.source != null && typeof p.source !== 'string') || (p.dependencies != null && !Array.isArray(p.dependencies)))
			throw new Error('invalid Cargo.lock package');
		if (p.replace) warnings.push(`Cargo lock replacement for ${p.name} requires resolver verification.`);
		const node = { ...p, source: p.source || null, edges: [] };
		node.id = packageId(node);
		node.checksum = p.checksum || data.metadata?.[`checksum ${node.id}`] || null;
		node.commit = node.source?.startsWith('git+') ? node.source.split('#')[1] || null : null;
		if (nodes.has(node.id)) throw new Error(`duplicate lock package ${node.id}`);
		nodes.set(node.id, node);
		if (!byName.has(node.name)) byName.set(node.name, []);
		byName.get(node.name).push(node);
	}
	for (const node of nodes.values()) for (const edge of node.dependencies || []) {
		const m = typeof edge === 'string' && /^([^\s]+)(?: ([^\s]+))?(?: \((.+)\))?$/.exec(edge);
		const candidates = m ? (byName.get(m[1]) || []).filter(p => (!m[2] || p.version === m[2]) && (!m[3] || p.source === m[3])) : [];
		if (candidates.length === 1) node.edges.push(candidates[0].id);
		else warnings.push(`Cannot resolve Cargo.lock edge ${node.id} -> ${String(edge)} (${candidates.length} candidates).`);
	}
	return { version, nodes, warnings };
}

// Cargo bare requirements are caret ranges, including a complete x.y.z spelling.
// This only selects among already locked edges; it never resolves or downloads crates.
function satisfies(version, requirement) {
	if (!requirement) return true;
	let unknown = false;
	// Prereleases require a prerelease comparator on the same release tuple,
	// judged over the whole comparator set, not per comparator.
	const release = version.split(/[-+]/)[0];
	let prereleaseAdmitted = !version.split('+')[0].includes('-');
	for (const part of String(requirement).split(',')) {
		const m = /^\s*(>=|<=|>|<|=|\^|~)?\s*(\d+|\*)(?:\.(\d+|\*|x))?(?:\.(\d+|\*|x))?(-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?\s*$/.exec(part);
		if (!m) { unknown = true; continue; }
		const op = m[1] || '^', nums = m.slice(2, 5), count = nums.findIndex(x => x == null || /^(\*|x)$/.test(x));
		const n = count < 0 ? 3 : count;
		if (!n) continue;
		const low = nums.map((x, i) => i < n ? x : '0').join('.') + (m[5] || '');
		if (m[5] && release === low.split('-')[0]) prereleaseAdmitted = true;
		const c = compareSemver(version, low);
		if (c == null) return null;
		// A partial version stands for all its releases: >1 starts at 2.0.0, <=1 ends before 2.0.0.
		const order = n === 3 ? c : compareSemver(release.split('.').map((x, i) => i < n ? x : '0').join('.'), low);
		// Cargo: a comparator equal to a partial version matches no prerelease, except ^ which leaves it to the whole requirement.
		const caret = op === '^' && !nums.some(x => x === '*' || x === 'x');
		if (n < 3 && order === 0 && !caret && version.split('+')[0].includes('-')) return false;
		if (['>', '>=', '<', '<='].includes(op)) {
			if (!(op === '>' ? order > 0 : op === '>=' ? order >= 0 : op === '<' ? order < 0 : order <= 0)) return false;
			continue;
		}
		if (op === '=' && n === 3) { if (c !== 0) return false; continue; }
		const upper = nums.map((x, i) => BigInt(i < n ? x : '0'));
		let bump = n - 1;
		if (op === '~') bump = n === 1 ? 0 : 1;
		else if (caret) {
			const nonzero = upper.findIndex(x => x !== 0n);
			bump = nonzero < 0 ? n - 1 : Math.min(nonzero, n - 1);
		}
		upper[bump]++; for (let i = bump + 1; i < 3; i++) upper[i] = 0n;
		if (order < 0 || compareSemver(release, upper.join('.')) >= 0) return false;
	}
	// A comparator that could not be read may be the one that admits the prerelease.
	return unknown ? null : prereleaseAdmitted;
}
function exactRequirement(req) {
	const m = typeof req === 'string' && /^=\s*(\S+)$/.exec(req.trim());
	return m && compareSemver(m[1], m[1]) === 0 ? m[1] : null;
}
function declarations(data, workspace = {}, warn = () => {}) {
	const out = [];
	function tables(object, target = null) {
		for (const [table, scope] of [['dependencies', 'compile'], ['dev-dependencies', 'dev'], ['build-dependencies', 'build']]) {
			for (const [alias, value] of Object.entries(object?.[table] || {})) {
				let spec = typeof value === 'string' ? { version: value } : value;
				if (!spec || typeof spec !== 'object') { warn(`Invalid Cargo dependency ${alias}.`); continue; }
				const inherited = spec.workspace === true;
				if (inherited) {
					const base = Object.hasOwn(workspace.dependencies || {}, alias) ? workspace.dependencies[alias] : null;
					if (!base) { warn(`Missing workspace.dependencies.${alias}.`); continue; }
					spec = { ...(typeof base === 'string' ? { version: base } : base), optional: spec.optional, features: spec.features };
				}
				out.push({ ...spec, name: spec.package || alias, alias, requirement: spec.version || null, scope, target, inherited, optional: !!spec.optional });
			}
		}
	}
	tables(data);
	for (const [target, object] of Object.entries(data.target || {})) tables(object, target);
	return out;
}
module.exports = { parseCargoToml, parseCargoLock, declarations, satisfies, exactRequirement, isPublicSource, packageId, CRATES_IO };
