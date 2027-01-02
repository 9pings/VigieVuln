/**
 * lib/npm/parse.js — parse package.json, package-lock.json (v1/v2/v3),
 * yarn.lock and pnpm-lock.yaml; bun.lock is in ./bun.js. Pure functions: no I/O scheduling, no console output.
 *
 * The shape returned by each parser is normalised to:
 *   {
 *     manifestPath,           // absolute path to the parsed file
 *     manifestType,           // "package.json" | "package-lock" | "yarn.lock"
 *     packageName,            // top-level project name (if known)
 *     packageVersion,         // top-level project version (if known)
 *     deps: [                 // every package present (direct + transitive)
 *       {
 *         name,               // "lodash" | "@scope/pkg" — the REAL package name, never an npm alias
 *         version,            // resolved (lockfile) or range (package.json)
 *         alias,              // the alias it is installed under, when it is one
 *         scope,              // "prod" | "dev" | "peer" | "optional" (direct) | "transitive"
 *         isDev,              // reachable ONLY through dev roots
 *         depth,              // 0 for direct; >0 for transitive in lockfile tree
 *         via,                // yarn/pnpm transitives: ["npm:<root>", …, "npm:<parent>"]
 *         from,               // transitives: parent chain as "a > b"
 *       },
 *     ],
 *     parseError,             // lockfiles: why some of its versions may be missing (./lockfile.js)
 *     names,                  // lockfiles: the names it knows, local packages included
 *     find(dir, name),        // what it holds for a name the package.json of that directory (".", "packages/a") declares, or null:
 *                             // { spec: the range it was resolved for, when the lock writes it; versions: [{ name, version }]; link: a folder }
 *   }
 *
 * The collector (lib/npm/collect.js) is responsible for merging across
 * files and applying exclusion rules.
 *
 * @author: N.BRAUN
 * @email: pp9ping@gmail.com
 */
const fs = require("fs");
const path = require("path");
const yaml = require("js-yaml");
const { readLockText, lockError, hasConflict, isObject, entriesProblem, missingProblem, NOT_A_LOCK, CONFLICT } = require("./lockfile");
const { chainFinder, lazyProperty } = require("./chains");
const { outsideRegistry } = require("../../findings/malware");

function isWorkspaceVersion(v) {
	// npm v9+ uses "*" / "" for workspace-local refs; yarn uses "workspace:*"
	if (!v) return true;
	return v === "*" || v === "" || String(v).startsWith("workspace:") || String(v).startsWith("file:") || String(v).startsWith("link:");
}

function pickName(pkgKey) {
	// npm v2/v3 lockfile keys look like "node_modules/foo" or "node_modules/foo/node_modules/bar"
	const parts = pkgKey.split("node_modules/");
	const last = parts[parts.length - 1];
	return last || null;
}

function depthFromKey(pkgKey) {
	// "node_modules/a/node_modules/b" → depth 2
	const n = (pkgKey.match(/node_modules\//g) || []).length;
	return Math.max(0, n - 1);
}

/**
 * "name@range" / "@scope/name@range" → { name, range }. The separator is the FIRST "@"
 * after a leading scope "@" — NOT the last one: an alias descriptor
 * ("lodash-legacy@npm:lodash@4.17.20") and a git URL ("x@git+ssh://git@host/…") both carry
 * further "@"s in the range, and splitting on the last one names a package that does
 * not exist ("lodash-legacy@npm:lodash").
 */
function splitDescriptor(d) {
	const s = String(d || "").trim().replace(/^"|"$/g, "");
	const at = s.indexOf("@", s.startsWith("@") ? 1 : 0);
	if (at <= 0) return null;
	return { name: s.slice(0, at), range: s.slice(at + 1) };
}

/**
 * npm alias spec "npm:<real>@<range>" → { name: real, range }, else null. The alias is
 * only the folder the package is installed under: the registry, OSV and the purl all
 * know the package by its REAL name, so recording the alias means every CVE of the real
 * package is silently never queried. "npm:^1.2.0" (Berry's default protocol, no alias)
 * yields null.
 */
function parseNpmAlias(spec) {
	const s = String(spec == null ? "" : spec).trim();
	if (!s.startsWith("npm:")) return null;
	const d = splitDescriptor(s.slice(4));
	return d && d.name ? d : null;
}

const GRAPH_SCOPE_RANK = { prod: 4, peer: 3, optional: 2, dev: 1, transitive: 0 };

/** Where the copies of one version come from, each once; `resolved` and `integrity` of the record are those of a registry copy when there is one. */
function setSources(target, sources) {
	const all = [...new Map(sources.map(s => [JSON.stringify([s.resolved, s.integrity]), { resolved: s.resolved || null, integrity: s.integrity || null }])).values()];
	Object.assign(target, all.find(s => s.resolved && !outsideRegistry(s)) || all.find(s => !s.resolved) || all[0]);
	if (all.length > 1) target.sources = all;
}
/**
 * Classify every node of a lockfile dependency graph from its package.json roots — the
 * yarn/pnpm counterpart of what the package-lock path reads off npm's own flags:
 *   - a direct dep (a root) keeps the scope it is declared with (prod/optional/peer/dev),
 *     depth 0;
 *   - anything else reachable is scope "transitive", depth = shortest distance from a
 *     root, `via` = the chain of coordKeys from that root down to its parent (the shape
 *     the Maven transitive resolver produces, so report/charts/attribution read it
 *     unchanged);
 *   - isDev ⇔ reachable ONLY through dev roots. A package reachable from a prod root AND
 *     a dev root ships with production, so it is prod — and its `via` is the production
 *     chain, the one an auditor has to act on;
 *   - an orphan (in the lock, reachable from no root) mirrors the package-lock path's
 *     not-a-root rule: "transitive", isDev from the lock's own dev flag when it has one
 *     (pnpm v5/v6), else false. Never a direct prod dep — nothing declares it.
 * Several nodes may share one name@version (pnpm peer variants, Berry patches, yarn
 * alias blocks): they are merged — strongest scope wins, dev only if every node is dev.
 *
 * @param nodes Map<id, { name, version, children: Set<id>, aliases: Set<string>, devFlag, resolved, integrity }>
 * @param roots [{ id, scope }]
 * @returns deps[] in the parse.js normalised shape
 */
function classifyLockGraph(nodes, roots) {
	const directScope = new Map();
	for (const r of roots) {
		if (!r || !nodes.has(r.id)) continue;
		const cur = directScope.get(r.id);
		if (!cur || GRAPH_SCOPE_RANK[r.scope] > GRAPH_SCOPE_RANK[cur]) directScope.set(r.id, r.scope);
	}
	// Breadth-first, so the first time a node is reached is through a shortest chain. Each node keeps its
	// parent only: a stored chain per node would take the square of a deep graph.
	const reach = seeds => {
		const seen = new Map();
		const queue = [];
		for (const id of seeds) { if (!seen.has(id)) { seen.set(id, { depth: 0, parent: null }); queue.push(id); } }
		for (let i = 0; i < queue.length; i++) {
			const id = queue[i];
			const depth = seen.get(id).depth + 1;
			for (const c of nodes.get(id).children) {
				if (seen.has(c) || !nodes.has(c)) continue;
				seen.set(c, { depth, parent: id });
				queue.push(c);
			}
		}
		return seen;
	};
	const chainTo = (seen, id) => {
		const via = [];
		for (let up = seen.get(id).parent; up !== null; up = seen.get(up).parent) via.push(`npm:${nodes.get(up).name}`);
		return via.reverse();
	};
	const seeds = dev => [...directScope].filter(([, s]) => (s === "dev") === dev).map(([id]) => id);
	const chains = chainFinder(nodes, new Map([...directScope].map(([id, scope]) => [id, scope === "dev"])));
	const prodReach = reach(seeds(false));
	const devReach = reach(seeds(true));

	const out = new Map(), occurrences = new Map();
	for (const [id, node] of nodes) {
		const p = prodReach.get(id), d = devReach.get(id), ds = directScope.get(id);
		let cls;
		if (ds) cls = { scope: ds, depth: 0, isDev: !p };
		else if (p || d) cls = { scope: "transitive", depth: (p || d).depth, isDev: !p };
		else cls = { scope: "transitive", depth: null, isDev: node.devFlag === true };
		const dep = {
			name: node.name,
			version: node.version,
			...cls,
		};
		const sources = node.sources || [node];
		setSources(dep, sources);
		const alias = [...(node.aliases || [])].find(a => a !== node.name);
		if (alias) dep.alias = alias;
		const k = `${node.name}@${node.version}`;
		const prev = out.get(k);
		const reached = cls.depth > 0 ? [p ? prodReach : devReach, id] : null;
		if (!prev) { out.set(k, dep); occurrences.set(dep, { ids: [id], reached }); continue; }
		occurrences.get(prev).ids.push(id);
		setSources(prev, [...(prev.sources || [prev]), ...sources]);
		// Same package+version reached as two nodes: keep the most significant reading.
		const better = (a, b) => {
			const ra = GRAPH_SCOPE_RANK[a.scope], rb = GRAPH_SCOPE_RANK[b.scope];
			if (ra !== rb) return ra > rb;
			if (a.isDev !== b.isDev) return !a.isDev;
			return (a.depth ?? Infinity) < (b.depth ?? Infinity);
		};
		const isDev = prev.isDev && dep.isDev;
		if (better(dep, prev)) { Object.assign(prev, { scope: dep.scope, depth: dep.depth }); occurrences.get(prev).reached = reached; }
		prev.isDev = isDev;
		if (!prev.alias && dep.alias) prev.alias = dep.alias;
	}
	for (const [dep, { ids, reached }] of occurrences) {
		lazyProperty(dep, "via", () => reached && chainTo(...reached));
		lazyProperty(dep, "from", () => reached && chainTo(...reached).map(v => v.slice("npm:".length)).join(" > "));
		// Not enumerable: a parser's own graph handle, not a field of the dependency.
		Object.defineProperty(dep, "chains", { value: () => chains(ids), enumerable: false });
	}
	return [...out.values()];
}

function readJsonSafe(p) {
	try { return fs.statSync(p).isFile() ? JSON.parse(fs.readFileSync(p, "utf8")) : null; }
	catch { return null; }
}

/**
 * Expand package.json `workspaces` globs ("packages/*", "!packages/legacy") to member
 * dirs, relative to `base`, POSIX-separated, never under a directory `skipDir` refuses (`skipped` says that one of these, a link or an unreadable directory can hold a member). A shallow bounded walk is enough: workspace
 * globs name source dirs, never anything under node_modules.
 */
function expandWorkspaces(base, patterns, skipDir = () => false) {
	const { minimatch } = require("minimatch");
	const inc = [], exc = [];
	for (const p of patterns || []) {
		if (typeof p !== "string" || p.length > 1024) continue;
		const s = p.trim().replace(/^\.\//, "").replace(/\/+$/, "");
		if (!s || s === "!") continue;
		if (s.startsWith("!")) exc.push(s.slice(1).replace(/^\.\//, ""));
		else inc.push(s);
	}
	if (!inc.length) return [];
	const found = [], out = r => exc.some(g => minimatch(r, g));
	/** Can a directory nobody looks into be a member, or hold one? */
	const canHold = r => (inc.some(g => minimatch(r, g)) && !out(r))
		|| (inc.some(g => minimatch(r, g, { partial: true }) && (!minimatch(r, g) || minimatch(`${r}/x`, g, { partial: true }))) && !(out(`${r}/x`) && out(`${r}/x/x`)));
	const walk = (rel, depth) => {
		if (depth > 6) return;
		let entries;
		try { entries = fs.readdirSync(path.join(base, rel), { withFileTypes: true }); }
		catch { if (!rel || canHold(rel)) found.skipped = true; return; }
		for (const e of entries) {
			if (!(e.isDirectory() || e.isSymbolicLink()) || e.name === "node_modules" || e.name.startsWith(".")) continue;
			const r = rel ? `${rel}/${e.name}` : e.name;
			if (e.isSymbolicLink() || skipDir(path.join(base, r))) { found.skipped ||= canHold(r); continue; }
			if (inc.some(g => minimatch(r, g)) && !exc.some(g => minimatch(r, g))) found.push(r);
			walk(r, depth + 1);
		}
	};
	walk("", 0);
	return found;
}

/**
 * The package.json files whose declarations are the ROOTS of a lockfile beside them: the
 * sibling package.json plus, for a workspaces monorepo, every member's (one yarn.lock
 * covers them all, and the members' deps are what it mostly holds).
 * → [{ dir: "." | "packages/web", pkg }]
 */
function loadRootManifests(lockDir, skipDir, globs = []) {
	const root = readJsonSafe(path.join(lockDir, "package.json"));
	if (!root || typeof root !== "object") return [];
	const out = [{ dir: ".", pkg: root }];
	const members = expandWorkspaces(lockDir, [...workspacePatterns(root), ...globs], skipDir);
	out.skipped = !!members.skipped;
	for (const rel of members) {
		const pkg = readJsonSafe(path.join(lockDir, rel, "package.json"));
		if (pkg && typeof pkg === "object") out.push({ dir: rel, pkg });
	}
	return out;
}

/** `workspaces`: a list, or an object that holds one (Yarn). Anything else declares none. */
const workspacePatterns = pkg => [pkg.workspaces, pkg.workspaces?.packages].find(Array.isArray) || [];

/** The patterns of the pnpm-workspace.yaml of a directory. */
function pnpmPatterns(dir) {
	const file = path.join(dir, "pnpm-workspace.yaml");
	try { return fs.lstatSync(file).isFile() ? [require("js-yaml").load(fs.readFileSync(file, "utf8"))?.packages || []].flat().filter(x => typeof x === "string") : []; }
	catch { return []; }
}
/** Can a declared version be the one of a workspace member? Not an alias, a Git host, an address nor a path. */
const canBeMember = spec => !/[:/]/.test(spec);

/** A package.json's declarations as graph roots: [{ name, range, scope }]. */
function manifestRoots(pkg) {
	const out = [];
	const add = (obj, scope) => {
		for (const [name, range] of Object.entries(obj || {})) {
			if (isWorkspaceVersion(range)) continue;
			out.push({ name, range: String(range), scope });
		}
	};
	add(pkg.dependencies, "prod");
	add(pkg.optionalDependencies, "optional");
	// A peer only counts when the lock actually installed it — the caller's descriptor
	// lookup simply finds nothing for one that was not.
	add(pkg.peerDependencies, "peer");
	add(pkg.devDependencies, "dev");
	return out;
}

/**
 * Descriptor → node id resolver shared by the yarn parsers. Exact descriptor first (what
 * the lockfile keys on); else, by real package name, the ONE node carrying it — a guess
 * between several versions would invent a classification, so an ambiguous name resolves
 * to nothing.
 */
function makeResolver(byDescriptor, nodes) {
	const byName = new Map();
	for (const [id, n] of nodes) {
		if (!byName.has(n.name)) byName.set(n.name, new Set());
		byName.get(n.name).add(id);
	}
	return (desc) => {
		const hit = byDescriptor.get(desc);
		if (hit) return hit;
		const sd = splitDescriptor(desc);
		if (!sd) return null;
		const al = parseNpmAlias(sd.range);
		const ids = byName.get(al ? al.name : sd.name);
		return ids && ids.size === 1 ? [...ids][0] : null;
	};
}

/* -------- package.json ---------- */
function parsePackageJson(filePath) {
	const raw = fs.readFileSync(filePath, "utf8");
	let json;
	try { json = JSON.parse(raw); }
	catch (e) { throw new Error(`package.json parse failed (${filePath}): ${e.message}`); }
	if (require('./manifest-kind').isClibManifest(json)) return {
		manifestPath:filePath, manifestType:'clib', packageName:json.repo, packageVersion:json.version || null,
		deps:[], declaredDependencies:{...json.dependencies,...json.development},
	};
	const deps = [], anyVersion = [];
	const push = (obj, scope) => {
		for (const [name, version] of Object.entries(isObject(obj) ? obj : {})) {
			if (version === "*" || version === "") anyVersion.push({ name, version, scope, isDev: scope === "dev" });
			if (isWorkspaceVersion(version)) continue;
			const isDev = scope === "dev";
			// "lodash-legacy": "npm:lodash@4.17.20" → lodash @ 4.17.20 (alias kept).
			const al = parseNpmAlias(version);
			if (al) deps.push({ name: al.name, alias: name, version: al.range, scope, isDev, depth: 0 });
			else deps.push({ name, version: String(version), scope, isDev, depth: 0 });
		}
	};
	push(json.dependencies, "prod");
	push(json.devDependencies, "dev");
	push(json.peerDependencies, "peer");
	push(json.optionalDependencies, "optional");
	return {
		manifestPath: filePath,
		manifestType: "package.json",
		packageName: json.name || null,
		packageVersion: json.version || null,
		workspaces: workspacePatterns(json),
		overrides: [json.overrides, json.resolutions, json.pnpm?.overrides].filter(isObject),
		deps,
		anyVersion, // "*": a package, or a member of the workspace
	};
}

/* -------- package-lock.json (v1, v2, v3) ---------- */
const PRODUCTION_SECTIONS = ["dependencies", "optionalDependencies", "peerDependencies"];

/**
 * The installed tree of a package-lock: one place per directory, so an ancestor is one step away whatever the
 * depth or the key. A place holds `dep` (a scanned package) or `link` (a symlink to a folder); the
 * others are folders: the project, a workspace member, a linked folder.
 */
class Place {
	constructor(parent) { this.parent = parent; this.below = null; this.entry = this.dep = null; this.link = false; }
	at(segments, create) {
		let place = this;
		for (const name of segments) {
			let next = place.below?.get(name);
			if (!next) { if (!create) return null; (place.below ||= new Map()).set(name, next = new Place(place)); }
			place = next;
		}
		return place;
	}
	/** What `name` designates for the code at this place, as Node.js looks it up. */
	resolve(name) {
		const segments = name.split("/");
		for (let place = this; place; place = place.parent) {
			const found = place.below?.get("node_modules")?.at(segments);
			if (found?.dep || found?.link) return found;
		}
		return null;
	}
}

/**
 * The packages a production install ships: what the project, its workspace members and the folders it links declare
 * outside devDependencies, and all these need. A peer does not make production of a package npm itself flags `dev`:
 * with legacy-peer-deps, npm follows no peer.
 */
function shippedPlaces(tree, root, folders, flat, manifest) {
	const shipped = new Set(), queue = [];
	const reach = (from, sections, entry) => {
		for (const section of sections) for (const name of Object.keys((entry || {})[section] || {})) {
			const to = from.resolve(name);
			if (!to || shipped.has(to) || (section === "peerDependencies" && entry !== root && to.entry.dev)) continue;
			shipped.add(to);
			queue.push(to);
		}
	};
	const developmentOnly = new Set();
	if (flat && !root.workspaces) for (const name of Object.keys(root.devDependencies || {})) {
		const to = tree.resolve(name);
		if (to?.link && !to.entry.devOptional) developmentOnly.add(String(to.entry.resolved));
	}
	reach(tree, PRODUCTION_SECTIONS, root);
	reach(tree, PRODUCTION_SECTIONS, manifest);
	for (const [key, place] of folders) if (!place.entry.dev && !developmentOnly.has(key)) reach(place, PRODUCTION_SECTIONS, place.entry);
	for (let i = 0; i < queue.length; i++) {
		const place = queue[i];
		if (place.link) { const target = folders.get(String(place.entry.resolved)); if (target) reach(target, PRODUCTION_SECTIONS, target.entry); }
		else reach(place, flat ? PRODUCTION_SECTIONS : ["requires"], place.entry);
	}
	return shipped;
}

function parsePackageLock(filePath) {
	const raw = readLockText(filePath);
	let json;
	try { json = JSON.parse(raw); }
	catch (e) { throw lockError(filePath, "invalid JSON", e.message, "package-lock"); }
	if (!isObject(json)) throw lockError(filePath, NOT_A_LOCK);
	for (const section of ["packages", "dependencies"]) if (json[section] !== undefined && !isObject(json[section])) throw lockError(filePath, `unexpected ${section} section`);
	const lockfileVersion = json.lockfileVersion || 1;
	// v2 holds both forms, v1 only `dependencies`, v3 only `packages`.
	const flat = !!json.packages && (lockfileVersion >= 2 || !json.dependencies);
	// An empty project: `packages` is written from v2 on, and v1 then keeps its header only.
	if (!flat && !json.dependencies && (lockfileVersion >= 2 || !["lockfileVersion", "requires", "name", "version"].some(k => Object.hasOwn(json, k)))) throw lockError(filePath, NOT_A_LOCK);
	const out = {
		manifestPath: filePath,
		manifestType: "package-lock",
		packageName: json.name || null,
		packageVersion: json.version || null,
		lockfileVersion,
		deps: [],
	};
	const beside = readJsonSafe(path.join(path.dirname(filePath), "package.json")), manifest = isObject(beside) ? beside : null;
	const tree = new Place(null), installs = [], folders = new Map(), names = new Set();
	let unreadable = 0;
	const root = flat && isObject(json.packages[""]) ? json.packages[""] : {};

	if (flat) {
		// v2/v3: flat `packages` map keyed by relative path.
		// The empty-string key is the root project; node_modules/foo → installed dep.
		// Any other key outside node_modules is a workspace member this lockfile covers.
		out.workspaceMembers = Object.keys(json.packages).filter(k => k && !k.split("/").includes("node_modules"));
		for (const [key, entry] of Object.entries(json.packages)) {
			if (!isObject(entry) || key.startsWith("/")) { unreadable++; continue; }
			if (key === "") continue;
			const place = tree.at(key.split("/"), true);
			place.entry = entry;
			if (!key.includes("node_modules/")) { folders.set(key, place); continue; } // workspace member, not a dep
			// The folder name is what package.json declares (and so what decides
			// "direct"), but an alias install ("string-width-cjs": "npm:string-width@…")
			// records the REAL package in `entry.name` — that is the package to scan.
			const installName = pickName(key);
			if (!installName) continue;
			names.add(installName);
			if (entry.link) { place.link = true; continue; } // symlink to workspace
			place.dep = { name: entry.name || installName };
			installs.push({ place, installName, depth: depthFromKey(key) });
		}
	} else {
		// v1: nested `dependencies` tree, in its own order.
		const stack = [{ entries: Object.entries(json.dependencies || {}), i: 0, place: tree, depth: 0, parent: null }];
		while (stack.length) {
			const level = stack.at(-1);
			if (level.i === level.entries.length) { stack.pop(); continue; }
			const [installName, entry] = level.entries[level.i++];
			if (!isObject(entry)) { unreadable++; continue; }
			names.add(installName);
			const place = level.place.at(["node_modules", ...installName.split("/")], true);
			place.entry = entry;
			// v1 spells an alias install in the version: "npm:string-width@4.2.3".
			const al = parseNpmAlias(entry.version);
			place.dep = { name: al ? al.name : installName };
			const install = { place, installName, depth: level.depth, parent: level.parent, version: al ? al.range : entry.version };
			installs.push(install);
			if (isObject(entry.dependencies)) stack.push({ entries: Object.entries(entry.dependencies), i: 0, place, depth: level.depth + 1, parent: install });
		}
	}

	const shipped = shippedPlaces(tree, root, folders, flat, manifest);
	const declares = (section, name) => Object.hasOwn(root[section] || {}, name);
	const flagged = installs.some(({ place }) => place.entry.dev || place.entry.devOptional);
	for (const install of installs) {
		const { place, installName, depth, parent } = install, { entry, dep } = place;
		let scope, isDev;
		if (flat) {
			// npm flattens transitives into the top-level node_modules/, so depth 0 alone doesn't
			// mean "direct": an entry is direct iff the root project declares it.
			scope = depth > 0 ? "transitive" : declares("dependencies", installName) ? "prod" : declares("optionalDependencies", installName) ? "optional"
				: declares("peerDependencies", installName) ? "peer" : declares("devDependencies", installName) ? "dev" : "transitive";
			// What production reaches ships, whoever else declares it. Otherwise npm's own flags decide (devOptional: a dev
			// path and an optional production one), and the declaration for a lock that carries none.
			isDev = !shipped.has(place) && !entry.devOptional && !!(entry.dev || (scope === "dev" && !flagged && tree.resolve(installName) === place));
			// A dev-only direct declaration with a production path is indirect in production, even when npm hoists it to the root.
			if (scope === "dev" && !isDev) scope = "transitive";
		} else {
			// Ships, or `dev` by its own flag or that of the package it is nested in.
			isDev = !shipped.has(place) && (!!entry.dev || !!parent?.place.dep.isDev);
			scope = depth > 0 ? "transitive" : entry.dev && isDev ? "dev" : entry.optional ? "optional" : "prod";
		}
		if (dep.name !== installName) dep.alias = installName;
		const version = (flat ? entry.version : install.version) || null;
		Object.assign(dep, { version, scope, isDev, depth,
			// v1 writes where a package that is not the registry's comes from in place of its version.
			resolved: entry.resolved || (!flat && /^[a-z+]+:/i.test(version || "") ? version : null), integrity: entry.integrity || null });
		if (!flat) lazyProperty(dep, "from", () => {
			const names = [];
			for (let up = parent; up; up = up.parent) names.push(up.place.dep.name);
			return names.length ? names.reverse().join(" > ") : null;
		});
		out.deps.push(dep);
	}
	let missing = 0;
	for (const name of new Set([...Object.keys(root.dependencies || {}), ...Object.keys(root.devDependencies || {})]))
		if (!declares("optionalDependencies", name) && !tree.resolve(name)) missing++;
	// The same for what a package needs: npm refuses such a lock. Not for an optional or bundled one, which npm itself writes
	// with holes, nor in v1, whose `requires` does not tell the optional packages.
	if (flat) for (const { place } of installs) {
		const { entry } = place;
		if (entry.optional || entry.devOptional || entry.inBundle || entry.hasShrinkwrap) continue;
		const bundled = entry.bundleDependencies;
		for (const name of Object.keys(entry.dependencies || {}))
			if (!Object.hasOwn(entry.optionalDependencies || {}, name) && !(Array.isArray(bundled) ? bundled.includes(name) : bundled) && !place.resolve(name)) missing++;
	}
	out.names = names;
	out.find = (dir, name) => {
		const folder = dir === "." ? tree : folders.get(dir) || tree, place = folder.resolve(name), entry = folder === tree ? root : folder.entry;
		const spec = ["dependencies", "devDependencies", "optionalDependencies"].map(section => entry[section]?.[name]).find(s => s !== undefined);
		if (!place) return spec === undefined ? null : { spec, versions: [] };
		const target = place.link ? folders.get(String(place.entry.resolved))?.entry : null;
		return { spec, link: place.link, versions: [place.link ? { name: target?.name || name, version: target?.version || null } : { name: place.dep.name, version: normaliseNpmVersion(place.dep.version) }] };
	};
	out.parseError = entriesProblem(unreadable) || missingProblem(missing);
	// Not enumerable: the graph, for what brings each package (./collect.js packageLockRelations).
	Object.defineProperty(out, "graph", { value: { tree, installs, flat, folders: [{ place: tree, entry: root }, ...folders.values().map(place => ({ place, entry: place.entry }))] } });
	return out;
}

/* -------- yarn.lock v1 ----------
   Format example:
     "lodash@^4.17.0", lodash@^4.17.21:
       version "4.17.21"
       resolved "https://registry.yarnpkg.com/..."
       integrity sha512-...
       dependencies:
         "another-pkg" "^1.0.0"
   Each block starts at column 0 with one or more comma-separated descriptors,
   ending with ":". Indented lines hold key-value pairs and dependency blocks.

   The lock alone says nothing about dev vs prod or direct vs transitive: that comes
   from walking the graph (each block's `dependencies:` / `optionalDependencies:`) down
   from the sibling package.json roots — see classifyLockGraph. An alias block
   ("lodash-legacy@npm:lodash@4.17.20") is recorded under the real package.
*/
function unquote(s) { return String(s).trim().replace(/^"|"$/g, ""); }

/** Node ids by the name a package is installed under. */
function installedNames(byDescriptor) {
	const out = new Map();
	for (const [desc, id] of byDescriptor) { const name = identFromDescriptor(desc); if (name) out.set(name, (out.get(name) || new Set()).add(id)); }
	return out;
}
const versionsOf = (nodes, ids) => [...ids || []].map(id => ({ name: nodes.get(id).name, version: nodes.get(id).version }));

function parseYarnLockV1(filePath, { skipDir } = {}) {
	let raw = readLockText(filePath, { conflicts: true });
	if (raw.includes("__metadata:")) {
		// Berry / yarn 2+ uses YAML — parse it with js-yaml.
		return parseYarnBerry(raw, filePath, { skipDir });
	}
	const out = {
		manifestPath: filePath,
		manifestType: "yarn.lock",
		lockfileVersion: 1,
		deps: [],
	};
	// Both sides of an unresolved merge are read: one of them is installed.
	const conflict = hasConflict(raw);
	if (conflict) raw = raw.replace(/^(?:<{7}|\|{7}|={7}|>{7}).*$/gm, "#");
	const lines = raw.split(/\r?\n/);
	let unreadable = 0;
	// node id = "<real name>@<version>": every descriptor resolving to the same version
	// (and an alias block of an already-locked version) is ONE installed package.
	const nodes = new Map();
	const byDescriptor = new Map();
	const edges = new Map();       // id → [descriptor] (resolved once every block is known)
	const kv = body => {
		const m = /^("[^"]*"|\S+)\s+(.*)$/.exec(body);
		return m ? [unquote(m[1]), unquote(m[2])] : null;
	};
	let i = 0;
	while (i < lines.length) {
		const line = lines[i];
		if (!line || /^#/.test(line) || line[0] === " " || line[0] === "\t") { i++; continue; }
		const header = line.replace(/:\s*$/, "");
		// A dependency declared with an empty range is written with its name alone ("oauth:").
		const descriptors = header.split(",").map(unquote).filter(Boolean).map(d => /^(?:@[\w.~-]+\/)?[\w.~-]+$/.test(d) ? `${d}@` : d);
		i++;
		// Read the indented body until the next non-indented line
		let version = null, resolved = null, integrity = null, block = null;
		const children = [];
		while (i < lines.length && (lines[i].startsWith(" ") || lines[i].startsWith("\t") || lines[i] === "")) {
			const l = lines[i++];
			const body = l.trim();
			if (!body) continue;
			const indent = l.length - l.trimStart().length;
			if (indent <= 2) {
				block = null;
				if (body === "dependencies:" || body === "optionalDependencies:") { block = "deps"; continue; }
				if (body.endsWith(":")) { block = "other"; continue; }
				const pair = kv(body);
				if (!pair) continue;
				if (pair[0] === "version") version = pair[1];
				else if (pair[0] === "resolved") resolved = pair[1];
				else if (pair[0] === "integrity") integrity = pair[1];
			} else if (block === "deps") {
				const pair = kv(body);
				if (pair) children.push(`${pair[0]}@${pair[1]}`);
			}
		}
		const parsed = descriptors.map(splitDescriptor).filter(Boolean);
		if (!version || !parsed.length || !/:\s*$/.test(line)) unreadable++;
		if (!version || !parsed.length) continue;   // malformed
		const realOf = sd => { const al = parseNpmAlias(sd.range); return al ? al.name : sd.name; };
		const name = realOf(parsed[0]);
		const id = `${name}@${version}`;
		let node = nodes.get(id);
		if (!node) {
			node = { name, version, children: new Set(), aliases: new Set(), devFlag: undefined, sources: [] };
			nodes.set(id, node);
			edges.set(id, []);
		}
		node.sources.push({ resolved, integrity });
		for (let k = 0; k < parsed.length; k++) {
			byDescriptor.set(descriptors[k], id);
			if (parsed[k].name !== name) node.aliases.add(parsed[k].name);
		}
		edges.get(id).push(...children);
	}
	if (!nodes.size && unreadable) throw lockError(filePath, conflict ? CONFLICT : NOT_A_LOCK);
	out.parseError = conflict ? CONFLICT : entriesProblem(unreadable);
	const resolve = makeResolver(byDescriptor, nodes);
	const aliasOf = desc => { const sd = splitDescriptor(desc); return sd && parseNpmAlias(sd.range) ? sd.name : null; };
	for (const [id, descs] of edges) {
		for (const desc of descs) {
			const c = resolve(desc);
			if (!c) continue;
			nodes.get(id).children.add(c);
			const al = aliasOf(desc);
			if (al) nodes.get(c).aliases.add(al);
		}
	}
	const roots = [], manifests = loadRootManifests(path.dirname(filePath), skipDir), installed = installedNames(byDescriptor);
	out.names = new Set(installed.keys());
	// A Yarn 1 lock does not write the members of the workspace: a name it lacks can be one of them, read or left unread.
	out.members = manifests.map(({ pkg }) => ({ name: pkg.name, version: pkg.version }));
	out.find = (dir, name, spec) => {
		const exact = byDescriptor.get(`${name}@${spec}`);
		if (exact) return { spec, versions: versionsOf(nodes, [exact]) };
		return installed.has(name) ? { versions: versionsOf(nodes, installed.get(name)) } : null;
	};
	for (const { pkg } of manifests) {
		for (const r of manifestRoots(pkg)) {
			const id = resolve(`${r.name}@${r.range}`);
			if (!id) continue;
			roots.push({ id, scope: r.scope });
			if (parseNpmAlias(r.range)) nodes.get(id).aliases.add(r.name);
		}
	}
	out.deps = classifyLockGraph(nodes, roots);
	return out;
}

/* -------- yarn.lock v2+ (Berry) ----------
   Berry lockfiles are YAML. Top-level keys are comma-separated descriptor lists
   ("lodash@npm:^4.17.0, lodash@npm:^4.17.21:") whose value carries `version`,
   `resolution` (the locator — and, for an alias "lodash-legacy@npm:lodash@4.17.20",
   the REAL package: "lodash@npm:4.17.20") and `dependencies` keyed by descriptor.
   The workspaces' own entries resolve to "@workspace:" — they are not packages but
   their `dependencies` are roots; dev vs prod is read from their package.json (the
   lock does not keep devDependencies apart).
*/
function identFromDescriptor(d) {
	const sd = splitDescriptor(d);
	return sd ? sd.name : null;
}

// Berry keys a bare semver range under the default protocol: "^1.0.0" → "npm:^1.0.0".
function berryRange(range) {
	return /^[a-z][a-z0-9+.-]*:/i.test(range) ? range : `npm:${range}`;
}

function parseYarnBerry(raw, filePath, { skipDir } = {}) {
	const out = { manifestPath: filePath, manifestType: "yarn.lock", lockfileVersion: "berry", deps: [] };
	let doc, unreadable = 0;
	try { doc = yaml.load(raw) || {}; }
	catch { out.parseError = hasConflict(raw) ? CONFLICT : "invalid YAML"; return out; }
	if (!isObject(doc) || !isObject(doc.__metadata)) { out.parseError = NOT_A_LOCK; return out; }
	const nodes = new Map();      // id = resolution (the locator)
	const byDescriptor = new Map();
	const edges = new Map();
	const workspaces = [];
	const childDescs = val => Object.entries({ ...(val.dependencies || {}), ...(val.optionalDependencies || {}) })
		.map(([n, r]) => `${n}@${r}`);
	for (const [key, val] of Object.entries(doc)) {
		if (key === "__metadata") continue;
		if (!isObject(val)) { unreadable++; continue; }
		const resolution = String(val.resolution || "");
		if (/@workspace:/.test(resolution)) {      // the local package itself
			workspaces.push({ dir: resolution.slice(resolution.indexOf("@workspace:") + "@workspace:".length) || ".", val });
			continue;
		}
		if (!val.version) { unreadable++; continue; }
		const version = String(val.version);
		const descriptors = String(key).split(",").map(unquote).filter(Boolean);
		const name = identFromDescriptor(resolution) || identFromDescriptor(descriptors[0]);
		if (!name) continue;
		const id = resolution || `${name}@${version}`;
		if (!nodes.has(id)) {
			nodes.set(id, { name, version, children: new Set(), aliases: new Set(), devFlag: undefined,
				// "a@https://host/a.git#commit=…": the address alone, as the other lockfiles write it.
				resolved: /^(?:https?|git|git\+\w+|ssh|file|link|portal):/i.test(resolution.slice(name.length + 1)) ? resolution.slice(name.length + 1) : resolution || null });
			edges.set(id, []);
		}
		for (const desc of descriptors) {
			byDescriptor.set(desc, id);
			const dn = identFromDescriptor(desc);
			if (dn && dn !== name) nodes.get(id).aliases.add(dn);
		}
		edges.get(id).push(...childDescs(val));
	}
	const resolve = makeResolver(byDescriptor, nodes);
	for (const [id, descs] of edges) {
		for (const desc of descs) {
			const c = resolve(desc);
			if (c) nodes.get(id).children.add(c);
		}
	}
	const roots = [];
	const addRoot = (name, range, scope) => {
		const id = resolve(`${name}@${berryRange(range)}`);
		if (id) roots.push({ id, scope });
	};
	const manifests = loadRootManifests(path.dirname(filePath), skipDir);
	for (const { pkg } of manifests) {
		for (const r of manifestRoots(pkg)) addRoot(r.name, r.range, r.scope);
	}
	// A workspace whose package.json we could not read still lists its deps in the lock:
	// take them as roots (prod — no evidence of dev) rather than orphan the whole member.
	const loaded = new Set(manifests.map(m => path.posix.normalize(m.dir)));
	for (const ws of workspaces) {
		if (loaded.has(path.posix.normalize(ws.dir))) continue;
		for (const [n, r] of Object.entries({ ...(ws.val.dependencies || {}), ...(ws.val.optionalDependencies || {}) })) {
			if (!isWorkspaceVersion(r)) addRoot(n, String(r), "prod");
		}
	}
	out.names = new Set([...byDescriptor.keys(), ...Object.keys(doc).flatMap(key => key.split(",")).map(unquote)].map(identFromDescriptor).filter(Boolean));
	const installed = installedNames(byDescriptor), declaredIn = new Map(workspaces.map(ws => [path.posix.normalize(ws.dir), ws.val.dependencies || {}]));
	out.find = (dir, name) => {
		const range = declaredIn.get(dir)?.[name], spec = range === undefined ? undefined : String(range).replace(/^npm:(?=[^@]*$)/, "");
		const id = spec === undefined ? null : byDescriptor.get(`${name}@${berryRange(String(range))}`);
		if (id || installed.has(name)) return { spec, versions: versionsOf(nodes, id ? [id] : installed.get(name)) };
		return out.names.has(name) ? { spec, link: true, versions: [] } : spec === undefined ? null : { spec, versions: [] };
	};
	const missing = new Set(workspaces.flatMap(ws => Object.keys(ws.val.dependencies || {})).filter(name => !out.names.has(name)));
	out.parseError = entriesProblem(unreadable) || missingProblem(missing.size);
	out.deps = classifyLockGraph(nodes, roots);
	return out;
}

/* -------- pnpm-lock.yaml ----------
   YAML. The full resolved set lives in `packages` (v5/v6) and `snapshots` (v9);
   `importers.*` (or, single-project v5/v6, the top-level dependencies/devDependencies/
   optionalDependencies) carry the per-workspace direct deps with dev classification.
   Package keys vary by lockfileVersion:
     v9:  "name@1.2.3"            / "@scope/name@1.2.3"          (+ "(peers)" in snapshots)
     v6:  "/name@1.2.3(peers)"    / "/@scope/name@1.2.3(peers)"
     v5:  "/name/1.2.3_peer@1.0.0" / "/@scope/name/1.2.3"
   A dependency reference is a version ("1.2.3", "1.2.3(react@18.0.0)") or, for an
   alias, the target package's key ("lodash@4.17.20" v9, "/lodash@4.17.20" v6/v5).
   dev vs prod and direct vs transitive come from walking `dependencies` /
   `optionalDependencies` down from the importers (classifyLockGraph); v5/v6's own `dev`
   flag only serves an entry no importer reaches.
*/
function pnpmNameVersion(key) {
	let k = String(key || "");
	if (k.startsWith("/")) k = k.slice(1);
	const paren = k.indexOf("(");           // strip peer-deps suffix (v6/v9)
	if (paren !== -1) k = k.slice(0, paren);
	// v5 slash-form first: its "_peer@1.0.0" suffix has an "@" that the @-form below
	// would mistake for the version separator ("foo/1.0.0_react" @ "18.0.0").
	const v5 = /^(.+)\/(\d+\.\d+\.\d+[^_/]*)(?:_.*)?$/.exec(k);
	if (v5 && v5[1].indexOf("@", v5[1].startsWith("@") ? 1 : 0) === -1) return { name: v5[1], version: v5[2] };
	const at = k.lastIndexOf("@");          // @-form (v6/v9)
	if (at > 0 && /^\d/.test(k.slice(at + 1))) return { name: k.slice(0, at), version: k.slice(at + 1) };
	const slash = k.lastIndexOf("/");       // slash-form (v5)
	if (slash > 0 && /^\d/.test(k.slice(slash + 1))) return { name: k.slice(0, slash), version: k.slice(slash + 1) };
	return null;
}

function parsePnpmLock(filePath) {
	const raw = readLockText(filePath);
	let documents;
	try { documents = yaml.loadAll(raw); }
	catch (e) { throw lockError(filePath, "invalid YAML", e.message, "pnpm-lock"); }
	// pnpm reads a file without content as no lockfile yet.
	const blank = documents.every(doc => doc == null), project = documents.at(-1) || {};
	if (!blank && (!isObject(project) || documents.some(doc => doc != null && !isObject(doc)) || !["lockfileVersion", "importers", "packages", "snapshots"].some(k => project[k] != null)))
		throw lockError(filePath, NOT_A_LOCK);
	for (const doc of documents) for (const section of ["importers", "packages", "snapshots"])
		if (doc?.[section] != null && !isObject(doc[section])) throw lockError(filePath, `unexpected ${section} section`);
	const graphs = documents.map((doc, index) => pnpmDocumentGraph(doc || {}, index < documents.length - 1));
	// Workspace members covered by this lockfile, as paths relative to it ("." is the root).
	return {
		manifestPath: filePath, manifestType: "pnpm-lock", lockfileVersion: project.lockfileVersion || null,
		deps: graphs.flatMap(g => g.deps), importers: Object.keys(project.importers || {}),
		names: graphs.at(-1)?.names,
		// "foo": "-" in the overrides takes a package out of every manifest.
		// Hooks (.pnpmfile.cjs) can rewrite any declaration, and "foo": "-" in the overrides takes a package out of every manifest.
		find: (dir, name) => graphs.at(-1)?.declared.get(dir)?.get(name) || (project.pnpmfileChecksum || Object.entries(isObject(project.overrides) ? project.overrides : {})
			.some(([key, to]) => to === "-" && !/[^ |@]>/.test(key) && key.replace(/(.)@.*$/, "$1") === name) ? { link: true, versions: [] } : null),
		overrides: [project.overrides].filter(isObject), rewritten: !!project.pnpmfileChecksum,
		parseError: entriesProblem(graphs.reduce((n, g) => n + g.unreadable, 0)) || missingProblem(graphs.reduce((n, g) => n + g.missing.size, 0)),
	};
}

// pnpm can prepend a standalone graph of config and package-manager dependencies.
// Its roots are build tools. Resolve edges within each document's own snapshots.
function pnpmDocumentGraph(doc, boot) {
	// v9 splits metadata (`packages`, peer-free keys) from the graph (`snapshots`,
	// peer-qualified keys); v5/v6 hold both in `packages`.
	const meta = (doc.packages && typeof doc.packages === "object") ? doc.packages : {};
	const graph = (doc.snapshots && typeof doc.snapshots === "object") ? doc.snapshots : meta;
	const nodes = new Map();
	const edges = new Map();
	const names = new Set(), missing = new Set(), declared = new Map();
	let unreadable = 0;
	for (const [key, rawEntry] of Object.entries(graph)) {
		if (rawEntry != null && !isObject(rawEntry)) { unreadable++; continue; }
		const entry = rawEntry || {};
		const m = meta[key] || meta[String(key).split("(")[0]] || entry;
		const nv = pnpmNameVersion(key);
		const name = m.name || entry.name || (nv && nv.name);
		const version = String(m.version || entry.version || (nv && nv.version) || "").split("(")[0];
		if (!name || !/^\d/.test(version)) continue;
		const devFlag = entry.dev !== undefined ? entry.dev : m.dev;
		nodes.set(key, { name, version, children: new Set(), aliases: new Set(), devFlag: devFlag === true ? true : (devFlag === false ? false : undefined), integrity: (m.resolution && m.resolution.integrity) || null });
		edges.set(key, Object.entries({ ...(entry.dependencies || {}), ...(entry.optionalDependencies || {}) }));
	}
	const resolve = (name, ref) => {
		if (ref == null) return null;
		const r = String(typeof ref === "object" ? ref.version : ref);
		if (!r || /^(link|file|workspace):/.test(r)) return null;
		for (const k of [r, `${name}@${r}`, `/${name}@${r}`, `/${name}/${r}`, `/${r}`]) if (nodes.has(k)) return k;
		return null;
	};
	// An edge or a root whose name is not the target's real name is an alias install.
	const link = (name, ref) => {
		const id = resolve(name, ref);
		if (id && nodes.get(id).name !== name) nodes.get(id).aliases.add(name);
		return id;
	};
	for (const [id, refs] of edges) {
		for (const [n, ref] of refs) {
			const c = link(n, ref);
			if (c) nodes.get(id).children.add(c);
			// pnpm itself refuses such a lock.
			else if (/^\d/.test(ref) && !Object.hasOwn(graph[id]?.optionalDependencies || {}, n) && !Object.hasOwn(graph, ref)) missing.add(`${n}@${ref}`);
		}
	}
	const roots = [];
	const importers = doc.importers || ((doc.dependencies || doc.devDependencies || doc.optionalDependencies) ? { ".": doc } : null);
	if (importers && typeof importers === "object") {
		for (const [dir, imp] of Object.entries(importers)) {
			if (!imp || typeof imp !== "object") continue;
			declared.set(dir, new Map());
			const sections = boot ? [["configDependencies","dev"],["packageManagerDependencies","dev"]] :
				[["dependencies","prod"],["optionalDependencies","optional"],["devDependencies","dev"]];
			for (const [section, scope] of sections) {
				for (const [n, ref] of Object.entries(imp[section] || {})) {
					const id = link(n, ref), version = String((isObject(ref) ? ref.version : ref) ?? "");
					names.add(n);
					const node = id && nodes.get(id), number = /^\d+\.\d+\.\d+[^_(/]*/.exec(version)?.[0];
					declared.get(dir).set(n, { spec: isObject(ref) ? ref.specifier : imp.specifiers?.[n], link: !node && !number, versions: node ? [{ name: node.name, version: node.version }] : number ? [{ name: n, version: number }] : [] });
					if (id) roots.push({ id, scope });
					// A reference that is no version (a folder, a Git commit, a runtime) has its own forms of key.
					else if (/^\d/.test(version) && scope !== "optional" && !Object.hasOwn(graph, version)) missing.add(`${n}@${version}`);
				}
			}
		}
	}
	return { deps: classifyLockGraph(nodes, roots), names, declared, missing, unreadable };
}

/* -------- discovery ---------- */
// Dirs that hold packaged / generated content — never our own source.
// Conservative list: only well-known build-output / package-cache dirs.
const DEFAULT_JS_SKIP_DIRS = new Set([
	"node_modules", "bower_components", "jspm_packages",
	".git", ".idea", ".vscode", ".gradle", ".mvn",
	"dist", "build", "out", "target", "coverage", ".next", ".nuxt",
]);

// The files of a manifest group, by field.
const JS_MANIFEST_FIELDS = {
	"package.json": "packageJson", "npm-shrinkwrap.json": "packageLock", "package-lock.json": "packageLock", "yarn.lock": "yarnLock",
	"pnpm-lock.yaml": "pnpmLock", "bun.lock": "bunLock", "bun.lockb": "bunBinaryLock",
};
const JS_LOCK_FIELDS = ["packageLock", "yarnLock", "pnpmLock", "bunLock"];
const addManifest = (group, name, file) => {
	if (!Object.hasOwn(JS_MANIFEST_FIELDS, name)) return;
	// npm reads npm-shrinkwrap.json and ignores the package-lock.json beside it.
	if (name === "package-lock.json" && group.packageLock) return;
	group[JS_MANIFEST_FIELDS[name]] = file;
};
/** What one directory holds for npm, Yarn, pnpm and Bun, from its listing (Dirent). */
function manifestGroup(dir, entries) {
	const group = { dir, packageJson: null, packageLock: null, yarnLock: null, pnpmLock: null, bunLock: null, bunBinaryLock: null };
	for (const e of entries) if (e.isFile()) addManifest(group, e.name, path.join(dir, e.name));
	return group;
}
const hasLock = group => JS_LOCK_FIELDS.some(field => group[field]);
const isJsProject = group => !!(group.packageJson || group.bunBinaryLock || hasLock(group));

function findJsManifests(rootDir, opts = {}) {
	const { skipDirs = DEFAULT_JS_SKIP_DIRS } = opts;
	const skipDir = opts.skipDir || ((child, name) => skipDirs.has(name));
	const found = [];
	const stack = [rootDir];
	while (stack.length) {
		const cur = stack.pop();
		let entries;
		try { entries = fs.readdirSync(cur, { withFileTypes: true }); }
		catch { continue; }
		// Group lockfile per directory so we can prefer lock > package.json
		const here = manifestGroup(cur, entries);
		for (const e of entries) {
			const p = path.join(cur, e.name);
			if (e.isDirectory() && !skipDir(p, e.name)) stack.push(p);
		}
		if (isJsProject(here)) found.push(here);
	}
	return found;
}

const KEPT_LOCK_CONCURRENCY = 48;

// Parallel equivalent of findJsManifests — concurrent readdir so the walk isn't
// serialized one round-trip at a time on a high-latency filesystem.
async function findJsManifestsAsync(rootDir, opts = {}) {
	const { skipDirs = DEFAULT_JS_SKIP_DIRS } = opts;
	const skipDir = opts.skipDir || ((child, name) => skipDirs.has(name));
	const { walkDirs } = require("../../inventory/parallel-walk");
	const { identicalLockCopies } = require("../../inventory/path-filter");
	const found = [];
	// Directories pruned as build output whose lock file is still read (tools/build/package-lock.json):
	// see makeDirFilter's keepsLockFiles. A caller's plain predicate keeps none.
	const pruned = [];
	await walkDirs(rootDir, {
		skipDir: (child, name) => {
			if (!skipDir(child, name)) return false;
			if (typeof skipDir.keepsLockFiles === "function" && skipDir.keepsLockFiles(child)) pruned.push(child);
			return true;
		},
		onDir: (cur, entries) => {
			const here = manifestGroup(cur, entries);
			if (isJsProject(here)) found.push(here);
		},
	});
	// One listing of each of those directories, no descent: a lock file sitting directly in it,
	// with package.json beside it; nothing without a lock.
	const kept = [];
	pruned.sort();
	for (let i = 0; i < pruned.length; i += KEPT_LOCK_CONCURRENCY) {
		await Promise.all(pruned.slice(i, i + KEPT_LOCK_CONCURRENCY).map(async dir => {
			let entries;
			try { entries = await fs.promises.readdir(dir, { withFileTypes: true }); } catch { return; }
			const here = manifestGroup(dir, entries);
			if (hasLock(here)) kept.push(here);
		}));
	}
	// A copy of a lock already read elsewhere is not read a second time.
	for (const field of JS_LOCK_FIELDS) {
		const copies = identicalLockCopies(kept.map(g => g[field]).filter(Boolean), found.map(g => g[field]));
		for (const g of kept) if (copies.has(g[field])) g[field] = null;
	}
	found.push(...kept.filter(hasLock));
	return found;
}

/**
 * npm lockfiles put a URL where a version belongs whenever the dependency was installed
 * from one — package-lock v1 records `"version": "https://registry.npmjs.org/x/-/x-0.12.5.tgz"`.
 * A registry tarball carries the real semver in its filename, so recover it and the package
 * becomes scannable. Anything else (git ref, github: shorthand, file:/link:, a nightly with
 * no version in its name) has NO concrete version: return null so the repo's existing rule
 * applies — only concrete versions are matched, an unresolved dep is reported as unresolved
 * rather than assumed vulnerable to every CVE its coordinate ever had.
 */
function normaliseNpmVersion(v) {
	const s = String(v == null ? "" : v).trim();
	if (!s) return null;
	if (!/^[a-z+]+:/i.test(s)) return s;                       // a plain version or range
	if (s.length > 4096) return null;                          // no URL: the search below takes the square of its length
	const m = /-(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?)\.tgz(?:[?#].*)?$/.exec(s);
	return m ? m[1] : null;
}

module.exports = {
	normaliseNpmVersion,
	parsePackageJson,
	parsePackageLock,
	parseYarnLockV1,
	parseYarnBerry,
	parsePnpmLock,
	parseBunLock: require("./bun").parseBunLock,
	classifyLockGraph,
	loadRootManifests,
	expandWorkspaces,
	splitDescriptor,
	manifestGroup,
	isJsProject,
	hasLock,
	findJsManifests,
	pnpmPatterns,
	canBeMember,
	findJsManifestsAsync,
	DEFAULT_JS_SKIP_DIRS,
};
