/**
 * lib/npm/collect.js — walk a JS project root, parse every manifest /
 * lockfile, and produce a Map<key, depRecord> matching the shape that
 * lib/cve-match.collectResolvedDeps produces for Maven.
 *
 *   key:        "npm:<name>"   (deliberately namespaced so it never
 *                                collides with Maven "g:a" keys)
 *   depRecord:  { groupId: "", artifactId: name, version, scope, pomPaths,
 *                 ecosystem: "npm", resolved, integrity, lockType,
 *                 manifestPaths: [absolute paths of files mentioning it],
 *                 versionRelations: { [version]: ["direct" | "transitive" | "unknown"] } }
 *
 * Conflict resolution between manifests for the same package:
 *   - lockfile entries WIN over package.json range specs (concrete version)
 *   - if two lockfiles disagree, keep the highest semver-comparable version
 *   - dev/optional/peer downgrade to prod if any manifest puts the dep in prod
 *
 * @author: N.BRAUN
 * @email: pp9ping@gmail.com
 */
const path = require("path");
const fs = require("fs");
const { parsePackageJson, hasLock: groupHasLock, findJsManifests, manifestGroup, isJsProject, expandWorkspaces, pnpmPatterns, canBeMember } = require("./parse");
const { readLockfile, problemMessage } = require("./lockfile");
const { satisfies } = require("./range");
const { makeDepRecord } = require("../../inventory/dep-record");
const { normaliseNpmVersion } = require("./parse");
const { chainFinder, lazyProperty, lazyChains, addVia, hasVia, dropVia } = require("./chains");

const SCOPE_RANK = { prod: 4, peer: 3, optional: 2, dev: 1, transitive: 0 };

function rankScope(s) { return SCOPE_RANK[s] || 0; }

function semverCompare(a, b) {
	// Use the same SemVer precedence as advisory matching: prereleases are below
	// their release, numeric identifiers compare numerically, builds do not rank.
	// Non-semver inputs are incomparable, never guessed as a newer release.
	const left = String(a ?? ""), right = String(b ?? "");
	if (left.length > 256 || right.length > 256) return null;
	return require("../../providers/osv/db").compareSemver(left, right);
}

function isResolvedVersion(v) {
	// Reject ranges/specifiers like "^1.0.0", "~2.0", ">=1.0.0", "*", "latest", "git+..."
	if (!v) return false;
	if (/^[\^~>=<*]/.test(v)) return false;
	if (/^(latest|next|workspace:|git\+|file:|link:|http)/i.test(v)) return false;
	// Bare semver-ish strings only (digits and at most one dash for prerelease tag)
	return /^\d+\.\d+(\.\d+)?([.\-+]\S+)?$/.test(v) || /^\d+$/.test(v);
}

/**
 * --ignore-test: what a production install would NOT ship. Declared-dev
 * scopes as before, plus a transitive reachable only through dev deps (isDev). A
 * declared devDependency that a prod dep ALSO pulls in (isDev === false) ships, so it
 * stays.
 */
function isDevOnly(scope, isDev) {
	if (isDev) return true;
	return scope === "dev" && isDev !== false;
}

/** Relations describe occurrences, independently of installation scope and isDev. */
function graphRelations(dep) {
	// Yarn/pnpm have already merged nodes of the same name+version. Only the
	// surviving graph evidence is available here; do not invent a second relation.
	if (dep.depth > 0 || dep.via?.length || dep.from) return ["transitive"];
	if (dep.depth === 0 && ["prod", "dev", "optional", "peer"].includes(dep.scope)) return ["direct"];
	// In particular, yarn/pnpm orphans have scope=transitive but no graph path.
	return ["unknown"];
}

/**
 * npm's depth is a physical install depth: a hoisted package is not necessarily
 * direct, and v1's scope does not encode relations at all. Use declarations and
 * installed dependency edges, without changing the parser's scan classification.
 * Each occurrence also gets `chains`: what brings it, from the direct dependencies (./chains.js).
 */
function packageLockRelations(parsed, manifest) {
	const { tree, installs, flat, folders } = parsed.graph;
	const nodes = new Map(installs.map(({ place, depth }) => [place, { name: place.dep.name, depth, relations: new Set(), children: new Set() }]));
	// The direct dependencies: development only when nothing declares them for production.
	const roots = new Map();
	const direct = (place, dev) => {
		if (!nodes.has(place)) return; // a linked folder is not scanned
		nodes.get(place).relations.add("direct");
		roots.set(place, dev && roots.get(place) !== false);
	};
	// Includes workspace declarations; linked workspace packages are not scanned.
	for (const folder of folders) for (const section of ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"])
		for (const name of Object.keys(folder.entry[section] || {})) direct(folder.place.resolve(name), section === "devDependencies");
	// v1 has no root declarations; a sibling package.json supplies that evidence.
	for (const dep of manifest?.deps || []) direct(tree.resolve(dep.alias || dep.name), !!dep.isDev);
	for (const [place, node] of nodes) {
		if (node.depth > 0) node.relations.add("transitive");
		const { entry } = place;
		for (const section of flat ? ["dependencies", "optionalDependencies", "peerDependencies"] : ["requires"]) for (const name of Object.keys(entry[section] || {})) {
			const child = place.resolve(name);
			if (!nodes.has(child)) continue;
			nodes.get(child).relations.add("transitive");
			node.children.add(child);
		}
	}
	const chains = chainFinder(nodes, roots);
	return new Map([...nodes].map(([place, node]) => [place.dep, { relations: [...node.relations], chains: () => chains([place]) }]));
}

/** Where one occurrence of a version comes from: the record is one per name, and a Git copy says nothing of a registry one. */
function addSource(record, versions, source) {
	record.versionSources ||= {};
	for (const v of versions.length ? versions : [""]) {
		if (!Object.hasOwn(record.versionSources, v)) record.versionSources[v] = [];
		const known = record.versionSources[v];
		if (!known.some(s => s.resolved === source.resolved && s.integrity === source.integrity)) known.push(source);
	}
}

function upsert(out, dep, manifestPath, lockType, relations, scope = dep.scope || "prod", findChains = dep.chains) {
	const key = `npm:${dep.name}`;
	const existing = out.get(key);
	// ecosystemType narrows "ecosystem" to the tool that produced the lockfile:
	//   "npm"  for package-lock.json
	//   "yarn" for yarn.lock
	// Used by the report to split sections per tool.
	const ecosystemType = (lockType || "").startsWith("package-lock") ? "npm"
		: (lockType || "").startsWith("yarn") ? "yarn"
		: "npm";
	const record = makeDepRecord({
		ecosystem: "npm",
		ecosystemType,
		namespace: "",
		name: dep.name,
		version: normaliseNpmVersion(dep.version),
		manifestPath,
		scope,
		isDev: !!dep.isDev,
	});
	// npm-specific extras (not part of the shared depRecord contract)
	record.lockType = lockType;
	record.depth = dep.depth ?? null;
	record.resolved = dep.resolved || null;
	record.integrity = dep.integrity || null;
	if ("from" in dep) lazyProperty(record, "from", () => dep.from || null);
	else record.from = null;
	// The record is keyed by the REAL package name; the alias(es) it is installed under
	// are kept for display only — they name nothing on the registry.
	if (dep.alias) record.aliases = [dep.alias];
	// A transitive's chain from its root direct dep, in the Maven resolver's shape
	// (["npm:<root>", …, "npm:<parent>"]): the report's "pulled in via", the charts'
	// per-root grouping and the action cell's "pulled in by" all read it.
	const via = record.scope === "transitive" && "via" in dep && dep.depth > 0 ? () => dep.via : null;
	// Per-version provenance for lib/findings/attribution.js: the record is coord-wide (one per
	// name across every lockfile), but a match carries ONE version, and two versions of
	// one name are routinely classified differently (ms@2.1.3 under a prod dep,
	// ms@1.0.0 only under jest). "dev" marks a dev-only occurrence; attribution reads a
	// version as dev only when EVERY occurrence of it is.
	// A dev declaration can also be reachable through a production optional
	// path (npm devOptional). Preserve that production evidence per version.
	const scopeToken = dep.isDev ? "dev" : (record.scope === 'dev' ? 'prod' : (record.scope || "prod"));
	record.versionScopes = {};
	for (const v of record.versions) record.versionScopes[v] = [scopeToken];
	// Union evidence per version before the coordinate-wide scope/depth merge.
	// Keep unknown occurrences too: another manifest's proof does not explain them.
	const relationTokens = relations?.length ? relations : ["unknown"];
	record.versionRelations = {};
	for (const v of record.versions) record.versionRelations[v] = relationTokens.slice();
	// What brings each version, per lockfile: two projects of one scan do not share their chains.
	const joinChains = into => {
		// Declared by this project, whatever else also uses it: direct here. Another lockfile says so for itself.
		into.versionManifestRelations ||= {};
		for (const v of record.versions) {
			if (!Object.hasOwn(into.versionManifestRelations, v)) into.versionManifestRelations[v] = {};
			const known = into.versionManifestRelations[v], relation = ["direct", "unknown", "transitive"].find(r => relationTokens.includes(r) || known[manifestPath] === r);
			known[manifestPath] = relation;
		}
		if (!findChains || relationTokens.includes("direct")) return;
		into.versionViaPaths ||= {};
		into.versionManifestChains ||= {};
		for (const v of record.versions) {
			lazyChains(into.versionViaPaths, v, findChains);
			if (!Object.hasOwn(into.versionManifestChains, v)) into.versionManifestChains[v] = {};
			lazyChains(into.versionManifestChains[v], manifestPath, findChains);
		}
	};
	const source = { resolved: record.resolved, integrity: record.integrity };
	for (const one of dep.sources || [source]) addSource(existing || record, record.versions, one);
	if (!existing) {
		if (via) addVia(record, via, true);
		joinChains(record);
		out.set(key, record);
		return;
	}
	joinChains(existing);
	// Merge. NB: pomPaths shares the manifestPaths array reference (makeDepRecord),
	// so we push once — pushing to both would duplicate the entry.
	if (!existing.manifestPaths.includes(manifestPath)) {
		existing.manifestPaths.push(manifestPath);
	}
	for (const v of record.versions) {
		const paths = Object.hasOwn(existing.versionPaths, v) ? existing.versionPaths[v] : (existing.versionPaths[v] = []);
		if (!paths.includes(manifestPath)) paths.push(manifestPath);
		if (!existing.versionScopes) existing.versionScopes = {};
		const scopes = Object.hasOwn(existing.versionScopes, v) ? existing.versionScopes[v] : (existing.versionScopes[v] = []);
		if (!scopes.includes(scopeToken)) scopes.push(scopeToken);
		const knownRelations = Object.hasOwn(existing.versionRelations, v) ? existing.versionRelations[v] : (existing.versionRelations[v] = []);
		for (const relation of relationTokens) if (!knownRelations.includes(relation)) knownRelations.push(relation);
	}
	for (const a of record.aliases || []) {
		if (!existing.aliases) existing.aliases = [];
		if (!existing.aliases.includes(a)) existing.aliases.push(a);
	}
	// Prefer the resolved (lockfile) version over a range from package.json
	const incoming = record.version;
	const have = existing.version;
	if (isResolvedVersion(incoming) && !isResolvedVersion(have)) {
		existing.version = incoming;
	} else if (isResolvedVersion(incoming) && isResolvedVersion(have)) {
		if (semverCompare(incoming, have) > 0) existing.version = incoming;
	} else if (!have && incoming) {
		existing.version = incoming;
	}
	// Every DISTINCT concrete version is scanned, not just the highest: a JS tree
	// routinely pins the same package at several versions (nested node_modules),
	// and a CVE may affect only a lower one. cve-match.js / osv.js iterate
	// dep.versions, so we union them here (makeDepRecord seeds `versions` with the
	// record's own concrete version).
	for (const v of record.versions || []) {
		if (!existing.versions.includes(v)) existing.versions.push(v);
	}
	// Stronger scope wins (prod > peer > optional > dev)
	if (rankScope(record.scope) > rankScope(existing.scope)) existing.scope = record.scope;
	// A dep is "dev" overall only if every occurrence is dev. Any prod use → not dev.
	const wasDev = existing.isDev;
	if (!record.isDev) existing.isDev = false;
	// The chain only means something while the coordinate is a transitive everywhere: a
	// direct occurrence anywhere makes it a direct dep, and a direct dep has no "via".
	if (existing.scope !== "transitive") dropVia(existing);
	else if (via) {
		// A production chain outranks a dev-only one: it is the one to act on.
		const first = !hasVia(existing) || (wasDev && !record.isDev);
		addVia(existing, via, first);
		if (first) existing.depth = record.depth;
	}
	// First non-null resolved/integrity wins; versionSources tells them apart
	if (!existing.resolved && record.resolved) existing.resolved = record.resolved;
	if (!existing.integrity && record.integrity) existing.integrity = record.integrity;
}

/**
 * Walk `rootDir`, parse every manifest, return { deps, warnings }.
 *
 * Returns:
 *   {
 *     deps:     Map<key, depRecord>,   // unchanged shape from before
 *     warnings: [                       // surfaced into console + report
 *       { type: "no-lockfile", manifestPath, message }, ...
 *     ],
 *   }
 *
 * Lockfile policy: we ONLY collect deps from a lockfile (package-lock.json or
 * yarn.lock). A package.json without a sibling lockfile is intentionally
 * skipped — its values are ranges ("^1.0.0") that can't be queried against
 * OSV and create false negatives. The caller is warned so they can either
 * run `npm install` / `yarn install` to generate a lock, or accept the gap.
 *
 * opts:
 *   ignoreTest    — skip dev / optional dependencies (mirrors Maven's --ignore-test)
 *   deps2Exclude  — RegExp tested against the npm name (covers private @scope/* packages)
 *   verbose
 */
const dirOf = g => path.dirname(g.packageJson || g.packageLock || g.yarnLock || g.pnpmLock || g.bunLock || g.bunBinaryLock);
/**
 * Directories whose lone package.json is a workspace member covered by a
 * lockfile in an ancestor directory: pnpm `importers`, Bun `workspaces`, npm v2+ member keys in
 * `packages`, or the `workspaces` globs of a Yarn root (yarn.lock records no
 * member paths). Their dependencies are already resolved by that lockfile.
 */
function workspaceMemberDirs(groups, readLock, parseManifest) {
	const covered = new Map(); // member directory → the group whose lockfile covers it
	const lone = groups.filter(g => g.packageJson && !groupHasLock(g)).map(dirOf);
	if (!lone.length) return covered;
	for (const g of groups) {
		if (!groupHasLock(g)) continue;
		const root = dirOf(g), explicit = new Set(), globs = [];
		// A lock read in part covers nobody: the exact pins of its members are still collected.
		const sound = file => { const read = file && readLock(file); return read && !read.problem ? read.lock : null; };
		for (const lock of [g.pnpmLock, g.bunLock, g.packageLock].map(sound))
			for (const p of lock?.importers || lock?.workspaceMembers || []) explicit.add(path.resolve(root, p));
		if (g.packageJson && sound(g.yarnLock)) globs.push(...workspaceGlobs(parseManifest(g.packageJson)));
		for (const dir of lone) if (explicit.has(dir) || inWorkspace(root, globs, dir)) covered.set(dir, g);
	}
	return covered;
}
const workspaceGlobs = manifest => (manifest?.workspaces || []).filter(x => typeof x === "string");
function inWorkspace(root, globs, dir) {
	if (!globs.length || !dir.startsWith(root + path.sep)) return false;
	const { minimatch } = require("minimatch");
	const rel = path.relative(root, dir).split(path.sep).join("/"), matches = x => x.length <= 1024 && minimatch(rel, x.replace(/^\.\//, "").replace(/\/+$/, ""));
	return globs.some(x => !x.startsWith("!") && matches(x)) && !globs.some(x => x.startsWith("!") && matches(x.slice(1)));
}

/** The one version a package.json specifier designates, or null: for npm "1", "2.0" and "1.2.x" are ranges, "=1.2.3" is not. */
function exactVersion(spec) {
	return /^\s*[v=]*\s*(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)\s*$/.exec(String(spec ?? "").slice(0, 256))?.[1] || null;
}
/** The exact versions among declarations, all that is known without a lockfile, and how many ranges are left. Never one of a name that can be a local package. */
function exactPins(all) {
	const declarations = all.filter(d => !d.unassessed);
	const pins = declarations.flatMap(d => { const version = exactVersion(d.version); return version ? [{ ...d, version }] : []; });
	return { pins, ranges: declarations.length - pins.length };
}

/** The project files of one directory and, when it is the root of a workspace, of its members: what the walk of a source scan finds. Nothing is read under a directory `skipDir` refuses. */
function projectGroups(dir, readLock, parseManifest, skipDir = () => false) {
	const real = fs.realpathSync(dir), groupAt = rel => {
		const at = path.resolve(dir, rel);
		for (let up = at; up !== dir && up !== path.dirname(up); up = path.dirname(up)) if (skipDir(up)) return null;
		// A member directory is read in the lockfile: never one outside the project, not even through a link.
		try { return path.relative(real, fs.realpathSync(at)) === path.relative(dir, at) && !path.relative(dir, at).startsWith("..") ? manifestGroup(at, fs.readdirSync(at, { withFileTypes: true })) : null; }
		catch { return null; }
	};
	const root = groupAt(".");
	if (!root || !isJsProject(root)) return [];
	const globs = workspaceGlobs(root.packageJson && parseManifest(root.packageJson));
	if (root.pnpmLock) globs.push(...pnpmPatterns(dir));
	const members = new Set(expandWorkspaces(dir, globs, skipDir).map(rel => path.normalize(rel)));
	for (const file of [root.packageLock, root.pnpmLock, root.bunLock]) { const lock = file && readLock(file).lock; for (const rel of lock?.importers || lock?.workspaceMembers || []) members.add(path.normalize(rel)); }
	members.delete(".");
	return [root, ...[...members].map(groupAt).filter(g => g && isJsProject(g))];
}

/** What a manifest asks for, its peers apart: "*" too, unless it names another package of the project itself. */
const declarations = (manifest, local) => [...manifest?.deps || [], ...(manifest?.anyVersion || []).filter(d => d.scope !== "peer" && (!local.has(d.name) || d.name === manifest.packageName))];
// Is a package named in the overrides or resolutions ("a", "a@1", "parent>a", "**/a", nested objects)? They decide its version, not the manifest.
function overridden(sections, name) {
	const named = new RegExp(`(?:^|[>/])${name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?:@|$)`);
	const within = (section, depth) => Object.entries(section).some(([key, value]) => named.test(key) || (depth < 20 && value && typeof value === "object" && within(value, depth + 1)));
	return sections.some(section => within(section, 0));
}

/** Can what a lockfile holds for a declaration not be what the manifest asks for? Only what is established: in doubt, no. */
function outOfDate(d, lock, dir, roots) {
	const name = d.alias || d.name, spec = d.alias ? `npm:${d.name}@${d.version}` : d.version, held = lock.find(dir, name, spec);
	if (!held) return true;
	if (held.link && !held.versions.some(v => v.version)) return false;
	// Written for the same range: whatever it holds is the package manager's own answer.
	if (!held.versions.length) return held.spec !== spec;
	const range = satisfies("0.0.0", d.version) !== null;
	if (!range || lock.rewritten || overridden(roots, name)) return false;
	const versions = held.versions.filter(v => v.version);
	if (!versions.length) return true; // an entry without its version
	return held.spec !== spec && !versions.some(v => v.name === d.name && satisfies(v.version, d.version) !== false);
}

/**
 * What the manifests declare and no lockfile holds, for the source and the system collection alike:
 *   alone     [{ group, declared }]  a package.json no readable lockfile covers: nothing it declares has a resolved version
 *   outdated  [{ group, lockfile, missing: [{ manifestPath, ...declaration }] }]  a readable lockfile behind its package.json files
 *             (a package it lacks, or holds in versions the manifest excludes): a state of the project, said once. Not when
 *             another lockfile beside it is up to date, nor for what the package manager does not write there (optional and
 *             peer packages, folders, members of the workspace, development dependencies of a linked folder).
 * Members of the workspace are in neither. A declaration is `unassessed` when it can be one, in a directory nobody looked
 * into (`skipDir`): its version is not that of a published package.
 */
function lockCoverage(groups, readLock, parseManifest, skipDir) {
	const covered = workspaceMemberDirs(groups, readLock, parseManifest), members = new Map(), alone = [], outdated = [];
	const manifestOf = g => { const manifest = g.packageJson && parseManifest(g.packageJson); return manifest?.manifestType === "package.json" ? manifest : null; };
	const globs = new Map(groups.map(g => [g, [...workspaceGlobs(g.packageJson && parseManifest(g.packageJson)), ...(g.pnpmLock || !groupHasLock(g) ? pnpmPatterns(dirOf(g)) : [])]])), workspaceRoots = groups.filter(g => globs.get(g).length), workspaces = new Map();
	/** The members of the workspace of a project (its root is none: a project can depend on the published package of its own name), from the directories themselves: { names: name → version, leftOut }. */
	const workspaceOf = group => {
		const root = workspaceRoots.find(g => g !== group && inWorkspace(dirOf(g), globs.get(g), dirOf(group))) || group, dir = dirOf(root);
		if (!workspaces.has(root)) {
			const found = expandWorkspaces(dir, globs.get(root), skipDir), names = new Map();
			let leftOut = !!found.skipped;
			for (const rel of found) {
				const file = path.join(dir, rel, "package.json"), stat = fs.lstatSync(file, { throwIfNoEntry: false }), manifest = stat?.isFile() && parseManifest(file);
				if (manifest?.packageName) names.set(manifest.packageName, manifest.packageVersion);
				else if (stat && !manifest) leftOut = true;
			}
			workspaces.set(root, { names, leftOut });
		}
		return workspaces.get(root);
	};
	const outsideWorkspace = (group, declared) => {
		if (!declared.length) return declared;
		const { names, leftOut } = workspaceOf(group);
		return declared.flatMap(d => d.alias || !canBeMember(d.version) ? [d] : !names.has(d.name) ? [leftOut ? { ...d, unassessed: true } : d]
			: !names.get(d.name) || satisfies(names.get(d.name), d.version) !== false ? [] : [d]);
	};
	const everyName = new Set(groups.map(g => manifestOf(g)?.packageName).filter(Boolean));
	for (const g of groups) { const root = covered.get(dirOf(g)); if (root) { if (!members.has(root)) members.set(root, []); members.get(root).push(g); } }
	for (const group of groups) {
		const files = [group.packageLock, group.yarnLock, group.pnpmLock, group.bunLock].filter(file => file && !readLock(file).problem), rootDir = dirOf(group), root = manifestOf(group);
		if (group.packageJson && !files.length && !covered.has(rootDir)) alone.push({ group, declared: outsideWorkspace(group, declarations(root, everyName)).map(d => ({ ...d, manifestPath: group.packageJson })) });
		const manifests = [group, ...(members.get(group) || [])].map(g => ({ file: g.packageJson, manifest: manifestOf(g) })).filter(m => m.manifest);
		const lacking = files.map(lockfile => {
			const { lock } = readLock(lockfile), local = new Map(), roots = [...root?.overrides || [], ...lock.overrides || []];
			for (const m of [...lock.members || [], ...manifests.map(({ manifest }) => ({ name: manifest.packageName, version: manifest.packageVersion }))]) if (m.name && m.name !== root?.packageName) local.set(m.name, m.version);
			const missing = [];
			for (const { file, manifest } of manifests) {
				const dir = path.relative(rootDir, path.dirname(file)).split(path.sep).join("/") || ".";
				const optional = new Set(manifest.deps.filter(d => d.scope === "optional").map(d => d.alias || d.name));
				// npm installs the development dependencies of its workspaces, not those of a folder declared with file:.
				const linked = lockfile === group.packageLock && dir !== "." && !inWorkspace(rootDir, workspaceGlobs(root), path.dirname(file));
				for (const d of [...manifest.deps, ...manifest.anyVersion]) {
					const name = d.alias || d.name;
					if (d.scope !== "prod" && (d.scope !== "dev" || linked) || optional.has(name) || /^(?:portal:|~?\.{0,2}\/|\.{1,2}$)/.test(d.version)) continue;
					// A member of the workspace, unless its version is not the one asked for.
					if (local.has(name) && (!local.get(name) || satisfies(local.get(name), d.version) !== false)) continue;
					if (outOfDate(d, lock, dir, roots)) missing.push({ ...d, manifestPath: file });
				}
			}
			return { lockfile, missing };
		});
		if (!lacking.length) continue;
		// What one lockfile holds is known, whatever the one beside it lacks.
		const [least, ...others] = lacking.sort((a, b) => a.missing.length - b.missing.length), key = d => JSON.stringify([d.manifestPath, d.name, d.alias]);
		const sets = others.map(l => new Set(l.missing.map(key))), missing = outsideWorkspace(group, least.missing.filter(d => sets.every(set => set.has(key(d)))));
		if (missing.length) outdated.push({ group, lockfile: least.lockfile, missing });
	}
	return { alone, outdated };
}
const INSTALL = { "package-lock.json": "npm install", "npm-shrinkwrap.json": "npm install", "yarn.lock": "yarn install", "pnpm-lock.yaml": "pnpm install", "bun.lock": "bun install" };
function outdatedMessage(lockfile, missing) {
	const names = [...new Set(missing.map(d => d.alias || d.name))], { pins, ranges } = exactPins(missing);
	return `${path.basename(lockfile)} is behind package.json: ${names.length} declared package(s) not in it, or in another version (${names.slice(0, 3).join(", ")}${names.length > 3 ? ", …" : ""}) — ` +
		`best-effort: ${pins.length} pinned dep(s) scanned, ${ranges} range(s) skipped (run "${INSTALL[path.basename(lockfile)]}" to update it)`;
}
/** Declared packages whose version nothing states: a comparison cannot call their findings resolved. */
const unresolvedNames = deps => [...new Set(deps.filter(d => !exactVersion(d.version)).map(d => d.name))];
/** The notes on declared packages: `behind`, when some are known to be missing, and the one on those that can be local. */
function notesOn(all, file, group, parseManifest, behind) {
	const known = all.filter(d => !d.unassessed), names = [...new Set(all.filter(d => d.unassessed).map(d => d.name))];
	return [...known.length ? [behind(known)] : [], ...names.length ? [{ type: "no-lockfile", ecosystem: "npm", manifestPath: file, packageName: (group.packageJson && parseManifest(group.packageJson)?.packageName) || null, unresolved: names,
		message: `${path.basename(file)}: ${names.length} declared package(s) not assessed (${names.slice(0, 3).join(", ")}${names.length > 3 ? ", …" : ""}): they can be members of the workspace, in a directory that was not read` }] : []];
}
/** The notes on a package.json no lockfile covers; none when it declares nothing a lockfile would resolve. */
const aloneWarnings = (group, declared, parseManifest, { bunBinary = false } = {}) => notesOn(declared, group.packageJson, group, parseManifest, known => {
	const { pins, ranges } = exactPins(known);
	return {
		type: "no-lockfile",
		ecosystem: "npm",
		manifestPath: group.packageJson,
		packageName: parseManifest(group.packageJson)?.packageName || null,
		unresolved: unresolvedNames(known),
		message: `package.json without ${groupHasLock(group) ? "a readable " : ""}lockfile — best-effort: ${pins.length} pinned dep(s) scanned, ${ranges} range(s) skipped (${bunBinary ? "its bun.lockb is not read" : 'run "npm install" or "yarn install" for full coverage'})`,
	};
});
const outdatedWarnings = ({ group, lockfile, missing }, parseManifest) => notesOn(missing, lockfile, group, parseManifest, known => ({ type: "no-lockfile", ecosystem: "npm", manifestPath: lockfile,
	packageName: (group.packageJson && parseManifest(group.packageJson)?.packageName) || null, unresolved: unresolvedNames(known), message: outdatedMessage(lockfile, known) }));
const CONVERT_BUN = 'bun.lockb is not read: run "bun install --save-text-lockfile --frozen-lockfile --lockfile-only" to get a bun.lock';

function collectNpmDeps(rootDir, opts = {}) {
	const { ignoreTest, deps2Exclude, verbose } = opts;
	const out = new Map();
	const warnings = [];
	// Caller may pass pre-discovered manifest groups (e.g. from the parallel
	// findJsManifestsAsync walk) to avoid a second, serial tree traversal.
	const manifestGroups = opts.manifestGroups || findJsManifests(rootDir);
	let parsedCount = 0;
	const parsedManifests = [];
	const parsedFiles = new Map();
	const once = (file, read) => { if (!parsedFiles.has(file)) parsedFiles.set(file, read(file)); return parsedFiles.get(file); };
	const readLock = file => once(file, readLockfile), parseManifest = file => once(file, f => safeParse(parsePackageJson, f, verbose));
	const { alone, outdated } = lockCoverage(manifestGroups, readLock, parseManifest), aloneBy = new Map(alone.map(a => [a.group, a.declared]));
	const wanted = (scope, d) => !(ignoreTest && isDevOnly(scope, d.isDev)) && !(deps2Exclude && deps2Exclude.test(d.name));
	// Bun 1.1 and earlier: a binary lock, without a bun.lock or another readable lockfile beside it.
	const bunBinary = manifestGroups.filter(g => g.bunBinaryLock && ![g.packageLock, g.yarnLock, g.pnpmLock, g.bunLock].some(file => file && !readLock(file).problem));
	const underBunBinary = file => bunBinary.some(g => g.packageJson === file || inWorkspace(g.dir, workspaceGlobs(g.packageJson && parseManifest(g.packageJson)), path.dirname(file)));

	for (const group of manifestGroups) {
		const pj = group.packageJson ? parseManifest(group.packageJson) : null;
		if (pj?.manifestType === 'clib') {
			warnings.push({type:'foreign-manifest',severity:'info',affectsCompleteness:false,manifestPath:group.packageJson,
				ecosystem:'clib',packageName:pj.packageName,
				message:`clib/C manifest ${pj.packageName} is outside npm assessment; its C dependencies are not queried as npm packages.`,
				items:Object.entries(pj.declaredDependencies).map(([id,version])=>({id,version}))});
			if (groupHasLock(group))
				warnings.push({type:'parse-error',manifestPath:group.packageJson,message:'clib/C package.json conflicts with npm/yarn/pnpm/bun lockfiles in the same directory.'});
			continue;
		}
		for (const f of [group.packageJson, group.packageLock, group.yarnLock, group.pnpmLock, group.bunLock]) if (f) parsedManifests.push(f);
		const reads = [group.packageLock, group.yarnLock, group.pnpmLock, group.bunLock].map(file => {
			if (!file) return null;
			const read = readLock(file);
			if (read.problem) {
				warnings.push({ type: "parse-error", manifestPath: file, message: problemMessage(path.basename(file), read) });
				if (verbose) console.warn(`⚠️  ${file}: ${read.error?.message || read.problem}`);
			}
			return read;
		});
		const hasLock = reads.some(read => read && !read.problem), [pl, yl, pn, bl] = reads.map(read => read?.lock);
		if (bunBinary.includes(group)) {
			parsedManifests.push(group.bunBinaryLock);
			warnings.push({ type: "no-lockfile", ecosystem: "npm", manifestPath: group.bunBinaryLock, packageName: pj?.packageName || null, message: CONVERT_BUN });
		}
		// A workspace member has no lockfile of its own: the workspace root's covers it.
		if (pj && !hasLock && !aloneBy.has(group)) continue;

		// package.json without lockfile → best-effort fallback (changed contract):
		// scan pinned exact versions ("1.2.3"), skip ranges ("^1.0.0"), and warn
		// that results are partial. Previously this manifest was skipped entirely.
		if (pj && !hasLock) {
			const declared = aloneBy.get(group).filter(d => wanted(d.scope, d)), { pins, ranges } = exactPins(declared), pinned = pins.length;
			for (const d of pins) upsert(out, { name: d.name, version: d.version, scope: d.scope, isDev: d.isDev }, group.packageJson, "package-json-nolock", ["direct"]);
			// A manifest declaring no dependency has nothing a lockfile would resolve.
			warnings.push(...aloneWarnings(group, declared, parseManifest, { bunBinary: underBunBinary(group.packageJson) }));
			if (verbose) console.warn(`⚠️  ${group.packageJson}: no lockfile — best-effort (${pinned} pinned, ${ranges} ranges skipped)`);
		}

		// Used only as a source of scope info — never emits deps on its own. Keyed by
		// the DECLARED name, which for an alias is the alias, not the real package.
		const directScopes = pj ? new Map() : null;
		if (pj) for (const d of pj.deps) {
			const name=d.alias || d.name, previous=directScopes.get(name);
			if (!previous || rankScope(d.scope)>rankScope(previous)) directScopes.set(name,d.scope);
		}

		if (pl) {
			parsedCount++;
			const relations = packageLockRelations(pl, pj);
			for (const d of pl.deps) {
				// In v1 npm dev/optional propagate; in v2/v3 the `dev` flag is reliable.
				// A transitive that merely shares its name with a direct dep (a nested
				// lodash@3 under a direct lodash@4) is not that direct dep.
				const explicit = d.scope === "transitive" ? undefined : directScopes?.get(d.alias || d.name);
				const scope = explicit || d.scope || "prod";
				if (!wanted(scope, d)) continue;
				const { relations: known, chains } = relations.get(d);
				upsert(out, d, group.packageLock, `package-lock-v${pl.lockfileVersion}`, known, scope, chains);
			}
		}
		// yarn / pnpm / bun: the parser already classified every entry by walking the graph
		// from the package.json roots (direct vs transitive, dev-only vs prod), so the
		// name-keyed package.json override above must NOT be re-applied — it would turn
		// a transitive into a direct dep just for sharing a declared name.
		for (const [lock, file, lockType] of [[yl, group.yarnLock, yl?.lockfileVersion === "berry" ? "yarn-berry" : "yarn-v1"], [pn, group.pnpmLock, "pnpm"], [bl, group.bunLock, "bun"]]) {
			if (!lock) continue;
			parsedCount++;
			for (const d of lock.deps) if (wanted(d.scope || "prod", d)) upsert(out, d, file, lockType, graphRelations(d));
		}
	}

	for (const { group, lockfile, missing } of outdated) {
		const known = missing.filter(d => wanted(d.scope, d));
		if (!known.length) continue;
		for (const d of exactPins(known).pins) upsert(out, { name: d.name, version: d.version, alias: d.alias, scope: d.scope, isDev: d.isDev }, d.manifestPath, "package-json-nolock", ["direct"]);
		warnings.push(...outdatedWarnings({ group, lockfile, missing: known }, parseManifest));
	}

	if (verbose) console.log(`📦 npm/yarn: parsed ${parsedCount} manifests, ${out.size} unique packages${warnings.length ? `, ${warnings.length} warnings` : ""}`);
	// Backward compat: the Map carries the warnings under a non-enumerable prop
	// so existing callers that iterate `for (const [k,v] of map)` still work.
	Object.defineProperty(out, "warnings", { value: warnings, enumerable: false });
	Object.defineProperty(out, "parsedManifests", { value: parsedManifests, enumerable: false });
	return out;
}

function safeParse(fn, file, verbose) {
	try { return fn(file); }
	catch (e) {
		if (verbose) console.warn(`⚠️  parse failed: ${file} — ${e.message}`);
		return null;
	}
}

/**
 * WebJars are client-side JS libraries shipped as Maven artifacts. Derive the
 * upstream npm coordinate from a WebJar dep so it can flow through the npm
 * pipeline (registry deprecation/outdated + endoflife EOL) instead of being
 * special-cased.
 *
 *   org.webjars.npm  — deterministic npm mirror. artifactId == npm name;
 *                      a scoped "@scope/name" is encoded as "scope__name".
 *   org.webjars      — hand-curated catalogue; artifactId is the JS lib name
 *                      (mostly aligned with npm, e.g. jquery/bootstrap).
 *   org.webjars.bower* — Bower mirrors; best-effort name match.
 *
 * Versions match the upstream package. Returns { name, version } or null for a
 * non-WebJar coordinate.
 */
function webjarToNpm(dep) {
	const g = dep.groupId || "";
	if (g !== "org.webjars" && !g.startsWith("org.webjars.")) return null;
	let name = dep.artifactId || "";
	if (!name) return null;
	// The Java locator is WebJars infrastructure, not a bundled JS library.
	if (g === "org.webjars" && /^webjars-locator(?:-|$)/.test(name)) return null;
	if (name.includes("__")) name = "@" + name.replace(/__/g, "/");
	return { name, version: dep.version || null };
}

function hasJsManifests(rootDir) {
	try {
		const stack = [rootDir];
		const skip = new Set([
			"node_modules", "bower_components", "jspm_packages",
			".git", ".idea", ".vscode", ".gradle", ".mvn",
			"dist", "build", "out", "target", "coverage", ".next", ".nuxt",
		]);
		while (stack.length) {
			const cur = stack.pop();
			let entries;
			try { entries = fs.readdirSync(cur, { withFileTypes: true }); }
			catch { continue; }
			for (const e of entries) {
				if (e.isFile() && (e.name === "package.json" || e.name === "package-lock.json" || e.name === "npm-shrinkwrap.json" || e.name === "yarn.lock" || e.name === "pnpm-lock.yaml" || e.name === "bun.lock" || e.name === "bun.lockb")) return true;
				if (e.isDirectory() && !skip.has(e.name)) stack.push(path.join(cur, e.name));
			}
		}
	} catch { /* ignore */ }
	return false;
}

module.exports = { CONVERT_BUN, exactPins, projectGroups, lockCoverage, aloneWarnings, outdatedWarnings, collectNpmDeps, hasJsManifests, semverCompare, webjarToNpm };
