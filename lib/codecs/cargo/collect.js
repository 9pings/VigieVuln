'use strict';
const fs = require('node:fs');
const path = require('node:path');
const { minimatch } = require('minimatch');
const { makeDepRecord } = require('../../inventory/dep-record');
const { mergeVersionEvidence } = require('../version-evidence');
const P = require('./parse');
const SKIP = new Set(['.git', '.idea', '.vscode', 'node_modules', 'target', 'dist', 'out', 'vendor']);
const LOCK_NAMES = ['Cargo.lock'];
const { lockFilesInPrunedDir, identicalLockCopies } = require('../../inventory/path-filter');
function findCargoFiles(dir, opts = {}) {
	const skip = require('../../inventory/path-filter').makeDirFilter({ srcRoot: opts.srcRoot || dir, defaultSkip: SKIP, excludePath: opts.excludePath, useDefaults: opts.defaultExcludes !== false });
	// Lock files sitting directly in a directory pruned as build output (tools/dist/Cargo.lock).
	const files = [], stack = [dir], kept = [];
	while (stack.length) {
		const cur = stack.pop();
		let entries; try { entries = fs.readdirSync(cur, { withFileTypes: true }); } catch { continue; }
		for (const e of entries) {
			const fp = path.join(cur, e.name);
			if (e.isDirectory() && !skip(fp, e.name)) stack.push(fp);
			// Pruned: its lock file is still read; nothing else but Cargo.toml beside it, no descent.
			else if (e.isDirectory()) {
				const lockDir = lockFilesInPrunedDir(skip, fp, LOCK_NAMES);
				if (lockDir) kept.push({ lock: path.join(fp, 'Cargo.lock'), manifest: lockDir.has('Cargo.toml') ? path.join(fp, 'Cargo.toml') : null });
			}
			else if (e.isFile() && ['Cargo.toml', 'Cargo.lock'].includes(e.name)) files.push(fp);
		}
	}
	// A copy of a lock already read elsewhere is not read a second time.
	const copies = identicalLockCopies(kept.map(k => k.lock), files.filter(f => path.basename(f) === 'Cargo.lock'));
	for (const k of kept) if (!copies.has(k.lock)) files.push(...[k.lock, k.manifest].filter(Boolean));
	return files.sort();
}
const unique = values => [...new Set(values)];
const sourceKey = node => P.isPublicSource(node.source) ? `cargo:${node.name}` : `cargo:${node.name}#${node.source || node.localSource || 'path'}`;
function mergePaths(a = [], b = []) { return [...new Map([...a, ...b].map(p => [JSON.stringify(p), p])).values()]; }

async function collect(dir, opts = {}) {
	dir = path.resolve(dir);
	const files = findCargoFiles(dir, opts), manifests = new Map(), deps = new Map(), warnings = [], parsedManifests = [];
	const warn = (fp, message, type = 'dependency-coverage') => warnings.push({ type, ecosystem: 'cargo', manifestPath: fp, message });
	for (const fp of files.filter(f => f.endsWith('.toml'))) {
		try { manifests.set(path.dirname(fp), { fp, data: P.parseCargoToml(fs.readFileSync(fp, 'utf8')) }); parsedManifests.push(fp); }
		catch (e) { warn(fp, `Cargo.toml parse failed: ${e.message}`, 'parse-error'); }
	}
	const groups = [], assigned = new Set();
	for (const [root, manifest] of [...manifests].filter(([, m]) => m.data.workspace).sort(([a], [b]) => b.length - a.length)) {
		const ws = manifest.data.workspace, members = new Map();
		const relative = d => path.relative(root, d).split(path.sep).join('/') || '.';
		const excluded = d => (ws.exclude || []).some(g => minimatch(relative(d), g));
		for (const [d, m] of manifests) {
			const rel = relative(d);
			if (assigned.has(d) || excluded(d)) continue;
			if (d === root || (ws.members || []).some(g => minimatch(rel, g)) ||
				(m.data.package?.workspace && path.resolve(d, m.data.package.workspace) === root)) members.set(d, m);
		}
		for (const pattern of ws.members || []) if (![...members.keys()].some(d => minimatch(relative(d), pattern)))
			warn(manifest.fp, `Workspace member ${pattern} is missing, excluded or outside the scanned tree.`);
		// In-tree path dependencies are implicit workspace members unless excluded.
		for (const [d, m] of members) for (const spec of P.declarations(m.data, ws, msg => warn(m.fp, msg))) {
			if (!spec.path) continue;
			const local = path.resolve(spec.inherited ? root : d, spec.path);
			if (!relative(local).startsWith('../') && manifests.has(local) && !assigned.has(local) && !excluded(local)) members.set(local, manifests.get(local));
		}
		for (const d of members.keys()) assigned.add(d);
		assigned.add(root);
		groups.push({ root, members, workspace: ws });
	}
	for (const [root, m] of manifests) if (!assigned.has(root)) groups.push({ root, members: new Map([[root, m]]), workspace: {} });
	const usedLocks = new Set(groups.map(g => path.join(g.root, 'Cargo.lock')));
	for (const fp of files.filter(f => f.endsWith('Cargo.lock'))) if (!usedLocks.has(fp) && !assigned.has(path.dirname(fp)))
		groups.push({ root: path.dirname(fp), members: new Map(), workspace: {} });

	function add(node, manifestPath, relation, scope, via = [], declaration = null, lockPath = null) {
		if (opts.deps2Exclude?.test(node.name)) return;
		const key = sourceKey(node);
		const record = makeDepRecord({ ecosystem: 'cargo', name: node.name, version: node.version, manifestPath,
			scope: relation === 'transitive' ? 'transitive' : scope, isDev: scope === 'dev',
			declaredName: declaration?.alias || null });
		record.coordKey = key;
		record.cargoSource = node.source || node.localSource || `path:${path.dirname(lockPath || manifestPath)}`;
		record.cargoCommit = node.commit || null;
		const existing = deps.get(key), merged = mergeVersionEvidence(existing, record, [relation]);
		merged.versionScopes ||= {}; merged.versionViaPaths ||= {}; merged.versionHashes ||= {}; merged.cargoDeclarations ||= []; merged.lockPaths ||= []; merged.cargoPackages ||= [];
		if (lockPath) {
			const evidence = { id: node.id, version: node.version, source: node.source, commit: node.commit, checksum: node.checksum, dependencies: node.edges, lockPath };
			if (!merged.cargoPackages.some(p => p.id === evidence.id && p.lockPath === lockPath)) merged.cargoPackages.push(evidence);
		}
		if (node.version) {
			merged.versionScopes[node.version] = unique([...(merged.versionScopes[node.version] || []), scope]);
			merged.versionViaPaths[node.version] = mergePaths(merged.versionViaPaths[node.version], via.length ? [via] : []);
			if (node.checksum) merged.versionHashes[node.version] = { sha256: node.checksum };
		}
		if (declaration) {
			const evidence = { manifestPath, version: node.version, name: declaration.alias, package: node.name, requirement: declaration.requirement,
				scope: declaration.scope, target: declaration.target, optional: declaration.optional };
			if (!merged.cargoDeclarations.some(d => JSON.stringify(d) === JSON.stringify(evidence))) merged.cargoDeclarations.push(evidence);
		}
		if (lockPath && !merged.lockPaths.includes(lockPath)) merged.lockPaths.push(lockPath);
		merged.viaPaths = mergePaths(merged.viaPaths, via.length ? [via] : []);
		merged.via = merged.viaPaths[0] || []; merged.depth = merged.via.length;
		deps.set(key, merged);
	}
	for (const { root, members, workspace } of groups) {
		const lockPath = path.join(root, 'Cargo.lock');
		const declarations = [...members].flatMap(([d, m]) => P.declarations(m.data, workspace, msg => warn(m.fp, msg)).map(spec => ({ ...spec, dir: d, fp: m.fp })));
		if ([...members.values()].some(m => m.data.patch || m.data.replace))
			warn(path.join(root, 'Cargo.toml'), 'Cargo patch/replace declarations require Cargo resolution; locked sources are retained, but declaration attribution may be incomplete.');
		if (declarations.some(d => d.optional || d.target)) warn(path.join(root, 'Cargo.toml'),
			'Cargo inventory includes optional and target-specific dependencies; feature and target activation is not evaluated.', 'cargo-conditions');
		if (!files.includes(lockPath)) {
			if (declarations.length) warn(path.join(root, 'Cargo.toml'), 'No Cargo.lock: exact =version pins are assessed best-effort; ranges remain unresolved and no transitive graph is resolved.', 'no-lockfile');
			for (const d of declarations) {
				const local = d.path && path.resolve(d.inherited ? root : d.dir, d.path);
				if (local && members.has(local)) continue;
				const source = d.git ? `git+${d.git}${d.rev ? `#${d.rev}` : ''}` : local ? `path:${local}` : d.registry && d.registry !== 'crates-io' ? `registry:${d.registry}` : P.CRATES_IO;
				add({ name: d.name, version: P.exactRequirement(d.requirement), source, commit: d.rev }, d.fp, 'direct', d.scope, [], d);
			}
			continue;
		}
		let lock;
		try { lock = P.parseCargoLock(fs.readFileSync(lockPath, 'utf8')); parsedManifests.push(lockPath); }
		catch (e) { warn(lockPath, `Cargo.lock parse failed: ${e.message}`, 'parse-error'); continue; }
		for (const msg of lock.warnings) warn(lockPath, msg);
		for (const n of lock.nodes.values()) if (!n.source) n.localSource = `path:${root}`;
		const own = new Set(), roots = [];
		for (const node of lock.nodes.values()) if (!node.source) {
			const match = [...members.values()].find(m => m.data.package?.name === node.name &&
				(typeof m.data.package.version !== 'string' || m.data.package.version === node.version));
			if (match || !members.size) { own.add(node.id); roots.push({ node, manifest: match }); }
		}
		if (!members.size) warn(lockPath, 'Cargo.lock has no readable workspace manifests; direct edges are retained, but dependency scopes and workspace membership are uncertain.');
		const reached = new Set(), matchedDeclarations = new Set();
		let visits = 0, truncated = false;
		for (const { node: rootNode, manifest } of roots) {
			const fp = manifest?.fp || lockPath;
			for (const id of rootNode.edges) {
				if (own.has(id)) continue;
				const child = lock.nodes.get(id);
				// Registry names require Cargo configuration to map them to lock source URLs.
				// Without that mapping, a non-public source does not establish a match.
				const specs = declarations.filter(d => d.fp === fp && d.name === child.name &&
					(d.path ? !child.source : d.git ? child.source?.startsWith(`git+${d.git}`) : d.registry && d.registry !== 'crates-io' ? false : P.isPublicSource(child.source)) &&
					P.satisfies(child.version, d.requirement) === true);
				if (!specs.length && manifest) warn(fp, `No matching declaration for locked direct dependency ${child.id}; scope is uncertain.`);
				for (const spec of specs.length ? specs : [null]) {
					if (spec) matchedDeclarations.add(spec);
					const scope = spec?.scope || 'unknown';
					const stack = [{ node: child, via: [], seen: new Set([rootNode.id]) }];
					while (stack.length) {
						if (++visits > 50000) { truncated = true; break; }
						const item = stack.pop(), n = item.node;
						if (item.seen.has(n.id) || own.has(n.id)) continue;
						reached.add(n.id);
						add(n, fp, item.via.length ? 'transitive' : 'direct', scope, item.via, item.via.length ? null : spec, lockPath);
						const seen = new Set([...item.seen, n.id]), via = [...item.via, sourceKey(n)];
						for (const edge of n.edges) stack.push({ node: lock.nodes.get(edge), via, seen });
					}
				}
			}
		}
		if (truncated) warn(lockPath, 'Cargo graph path limit reached; some dependency chains are incomplete.');
		for (const d of declarations) if (!matchedDeclarations.has(d)) {
			if (d.path && members.has(path.resolve(d.inherited ? root : d.dir, d.path))) continue;
			warn(d.fp, `Cargo declaration ${d.alias} (${d.name}) has no matching locked workspace edge; it may be inactive or the lock may be stale.`);
		}
		for (const n of lock.nodes.values()) if (!own.has(n.id) && !reached.has(n.id)) {
			add(n, lockPath, 'unknown', 'transitive', [], null, lockPath);
			warn(lockPath, `No workspace chain established for ${n.id}; retained with unknown directness.`);
		}
	}
	const privateDeps = [...deps.values()].filter(d => !P.isPublicSource(d.cargoSource));
	if (privateDeps.length) warnings.push({ type: 'dependency-coverage', ecosystem: 'cargo',
		message: `${privateDeps.length} Cargo git/path/other-registry component(s) are not crates.io packages and are not assessed against public crate advisories.`,
		items: privateDeps.map(d => ({ id: d.coordKey, manifestPaths: d.manifestPaths })) });
	return { deps, warnings, parsedManifests: unique(parsedManifests) };
}
module.exports = { collect, findCargoFiles, LOCK_NAMES };
