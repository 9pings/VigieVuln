// Static relationship evidence only: never resolve modules or extend the inventory.
const fs = require("fs");
const path = require("path");
const G = require("./parse");

const MAX_PATHS = 32;
const MAX_DEPTH = 64;
const MAX_FILES = 10000;

function replacement(entries, dep) {
	return entries.find(r => r.oldName === dep.name && r.oldVer === dep.version)
		|| entries.find(r => r.oldName === dep.name && !r.oldVer);
}

// Strings and comments are tokens, so an import-looking comment or string cannot
// become an edge. Only import declarations in the source header are considered.
function imports(text) {
	const tokens = String(text).match(/\/\/[^\n]*|\/\*[\s\S]*?\*\/|"(?:\\.|[^"\\])*"|`[^`]*`|'(?:\\.|[^'\\])*'|[A-Za-z_][\w]*|[^\s]/g) || [];
	const out = [];
	let declaration = false, block = false;
	for (const token of tokens) {
		if (token.startsWith("//") || token.startsWith("/*")) continue;
		if (!declaration) {
			if (["func", "var", "const", "type"].includes(token)) break;
			if (token === "import") declaration = true;
			continue;
		}
		if (token === "(") { block = true; continue; }
		if (token === ")") { declaration = block = false; continue; }
		if (token.startsWith('"') || token.startsWith("`")) {
			// Escaped import paths are left unknown instead of partially decoded.
			const name = token.slice(1, -1);
			if (!name.includes("\\")) out.push(name);
			if (!block) declaration = false;
		}
	}
	return out;
}

function workspaceUses(text) {
	const out = [];
	let block = false;
	for (const raw of String(text).split(/\r?\n/)) {
		const line = raw.split("//")[0].trim();
		if (line === "use (") { block = true; continue; }
		if (block && line === ")") { block = false; continue; }
		const value = block ? line : /^use\s+(.+)$/.exec(line)?.[1];
		if (!value) continue;
		if (/^"[^"\\]+"$/.test(value)) out.push(value.slice(1, -1));
		else if (/^[^\s"`]+$/.test(value)) out.push(value);
	}
	return out;
}

// `vendor: false` leaves the vendored packages unread (a module read from a pruned build directory).
function addGoRelations(deps, { dir, scanRoot, modText, workspacePath, workspaceReplaces = [], vendor: readVendor = true }) {
	let limited = false, files = 0;
	const root = fs.realpathSync(scanRoot);
	const inside = fp => {
		try {
			const real = fs.realpathSync(fp);
			return real === root || real.startsWith(root + path.sep) ? real : null;
		} catch { return null; }
	};
	const read = fp => {
		const real = inside(fp);
		if (!real) return null;
		try {
			if (++files > MAX_FILES || fs.statSync(real).size > 1024 * 1024) { limited = true; return null; }
			return fs.readFileSync(real, "utf8");
		} catch { return null; }
	};
	if (modText == null) return { limited };
	const raw = G.parseGoMod(modText, { ignoreReplacements: true });
	const replaces = G.parseGoMod(modText, { replacementsOnly: true });
	const locals = new Map();
	const memberReplaces = [];
	if (workspacePath) {
		const work = read(workspacePath);
		for (const use of workspaceUses(work || "")) {
			const local = path.resolve(path.dirname(workspacePath), use);
			const text = read(path.join(local, "go.mod"));
			if (text == null) continue;
			const name = G.parseGoMod(text).module;
			if (name) locals.set(name, locals.has(name) ? null : local);
			memberReplaces.push(G.parseGoMod(text, { replacementsOnly: true }).map(r =>
				r.newVer ? r : { ...r, newName: path.resolve(local, r.newName) }));
		}
	}
	// Workspace members are main modules: their replacements apply globally.
	// Withhold nodes whose target differs from the inventory's root/workspace
	// selection, including conflicts, without changing inventory or resolving MVS.
	const unresolvedReplacement = req => {
		if (replacement(workspaceReplaces, req)) return false;
		const selected = replacement(replaces, req);
		return memberReplaces.some(entries => {
			const r = replacement(entries, req);
			return r && (!selected || r.newVer !== selected.newVer ||
				r.newName !== (selected.newVer ? selected.newName : path.resolve(dir, selected.newName)));
		});
	};
	const nodes = new Map();
	for (const req of raw.deps) {
		if (req.managerRelations.includes("unknown") || unresolvedReplacement(req)) continue;
		const wr = replacement(workspaceReplaces, req);
		const r = wr || replacement(replaces, req);
		const name = r?.newVer ? r.newName : req.name;
		const version = r?.newVer || req.version;
		const dep = deps.find(d => d.name === name && d.version === version);
		const local = r && !r.newVer
			? path.resolve(wr ? path.dirname(workspacePath) : dir, r.newName)
			: !r && locals.get(req.name);
		// A dropped local replacement can still prove a root/parent, without
		// inventing a versioned inventory record for the local module itself.
		if (!dep && !local) continue;
		nodes.set(req.name, { name, version, req, dep, local, replaced: !!r, children: new Set() });
	}
	// Older manifests may inventory additional candidates from go.sum. They can
	// acquire a chain only through an exact local requirement or vendor version,
	// never through the checksum itself; their inventory evidence stays unknown.
	for (const dep of deps) {
		if (dep.managerRelations || nodes.has(dep.name) || [...nodes.values()].some(n => n.dep === dep) || unresolvedReplacement(dep)) continue;
		const req = { name: dep.name, version: dep.version, managerRelations: ["transitive"] };
		nodes.set(dep.name, { name: dep.name, version: dep.version, req, dep, children: new Set() });
	}
	for (const node of nodes.values()) {
		if (!node.local) continue;
		const text = read(path.join(node.local, "go.mod"));
		if (text == null) continue;
		const mod = G.parseGoMod(text, { ignoreReplacements: true });
		if (mod.module !== node.req.name) continue;
		for (const req of mod.deps) {
			const child = nodes.get(req.name);
			// Requirements are minimum versions. Without MVS, a different selected
			// version is not evidence for a chain to this inventory occurrence.
			if (child && !req.managerRelations.includes("unknown") &&
				(child.local || req.version === child.req.version)) node.children.add(req.name);
		}
	}

	// modules.txt maps exact packages to modules; "explicit" includes indirect
	// requirements too. Edges come from imports, never from that marker or order.
	const vendorDir = path.join(dir, "vendor");
	const vendor = readVendor ? read(path.join(vendorDir, "modules.txt")) : null;
	const owners = new Map();
	let current = null;
	for (const line of (vendor || "").split(/\r?\n/)) {
		if (line.startsWith("# ")) {
			const m = /^# (\S+) v(\S+)$/.exec(line);
			const node = m && nodes.get(m[1]);
			current = node && !node.replaced && !node.local && node.version === m[2] ? m[1] : null;
		} else if (current && (line === current || line.startsWith(current + "/")) && /^[\w./~+-]+$/.test(line) && !line.split("/").includes("..")) {
			owners.set(line, owners.has(line) ? null : current);
		}
	}
	for (const [pkg, owner] of owners) {
		if (!owner || limited) continue;
		const packageDir = inside(path.join(vendorDir, pkg));
		if (!packageDir) continue;
		let entries; try { entries = fs.readdirSync(packageDir, { withFileTypes: true }); } catch { continue; }
		for (const entry of entries) {
			if (!entry.isFile() || /^[._]/.test(entry.name) || !entry.name.endsWith(".go") || entry.name.endsWith("_test.go")) continue;
			const text = read(path.join(packageDir, entry.name));
			if (text == null) continue;
			// Generator programs excluded by the ignore constraint are not vendored
			// package dependencies. Do not turn their imports into module edges.
			if (/^\s*\/\/\s*(?:go:build|\+build)\s+[^\n]*\bignore\b/m.test(text)) continue;
			for (const name of imports(text)) {
				const child = owners.get(name);
				if (child && child !== owner) nodes.get(owner).children.add(child);
			}
		}
	}

	// Like npm's graph walk, visit each node once per root (shortest path,
	// cycle-safe). Cap alternate roots and depth instead of enumerating all paths.
	for (const [name, node] of nodes) {
		if (!node.req.managerRelations.includes("direct")) continue;
		const queue = [{ name, via: [] }], seen = new Set([name]);
		for (let i = 0; i < queue.length; i++) {
			const cur = queue[i], parent = nodes.get(cur.name);
			if (cur.via.length >= MAX_DEPTH) { if (parent.children.size) limited = true; continue; }
			const via = [...cur.via, `go:${parent.name}`];
			for (const childName of parent.children) {
				if (seen.has(childName)) continue;
				seen.add(childName);
				const child = nodes.get(childName);
				if (!child.req.managerRelations.includes("direct") && child.dep?.scope === "transitive") {
					const paths = child.dep.viaPaths ||= [];
					if (paths.length >= MAX_PATHS) { limited = true; continue; }
					paths.push(via);
					if (!child.dep.via || via.length < child.dep.via.length) {
						child.dep.via = via;
						child.dep.depth = via.length;
					}
				}
				queue.push({ name: childName, via });
			}
		}
	}
	return { limited };
}

module.exports = { addGoRelations, MAX_PATHS, MAX_DEPTH };
