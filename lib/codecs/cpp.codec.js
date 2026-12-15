'use strict';
const fs = require('node:fs');
const path = require('node:path');
const { textFile } = require('./cpp/read');
const { makeSourceDependency, coverageWarning } = require('./cpp/identity');
const { parseText } = require('./cpp/conan-text');
const { parseLock } = require('./cpp/conan-lock');
const { parseWrap } = require('./cpp/meson');
const { collectModules } = require('./cpp/submodules');
const manifestNames = ['conanfile.txt', 'conan.lock', 'conanfile.py', '.gitmodules'];
const SKIP = new Set(['.git', '.svn', '.hg', '.idea', '.vscode', 'node_modules', 'target', 'dist', 'out', 'build', 'vendor', '.cache', '.venv']);
const LOCK_NAMES = ['conan.lock'];
const { lockFilesInPrunedDir, identicalLockCopies } = require('../inventory/path-filter');
const isWrap = file => path.basename(path.dirname(file)) === 'subprojects' && path.basename(file).endsWith('.wrap');
const isManifest = file => manifestNames.includes(path.basename(file)) || isWrap(file);

function findManifests(root, opts = {}, warnings = []) {
	const skip = require('../inventory/path-filter').makeDirFilter({ srcRoot: opts.srcRoot || root, defaultSkip: SKIP,
		excludePath: opts.excludePath, useDefaults: opts.defaultExcludes !== false });
	// Conan lockfiles sitting directly in a directory pruned as build output (tools/build/conan.lock).
	const files = [], stack = [{ dir: root, depth: 0 }], kept = [];
	let visited = 0;
	while (stack.length) {
		const { dir, depth } = stack.pop();
		if (++visited > 50000 || files.length > 10000) { warnings.push({ type: 'dependency-coverage', ecosystem: 'cpp', kind: 'failure', reason: 'cpp-discovery-limit', message: 'C/C++ discovery limit reached.' }); break; }
		let entries;
		try { entries = fs.readdirSync(dir, { withFileTypes: true }); }
		catch (error) { warnings.push({ type: 'parse-error', ecosystem: 'cpp', manifestPath: dir, message: `C/C++ directory unavailable: ${error.message}` }); continue; }
		for (const entry of entries) {
			if (files.length >= 10000) { warnings.push({ type: 'dependency-coverage', ecosystem: 'cpp', kind: 'failure', reason: 'cpp-discovery-limit', message: 'C/C++ declaration file limit reached.' }); return files.sort(); }
			const file = path.join(dir, entry.name);
			if (entry.isDirectory() && !skip(file, entry.name)) {
				if (depth < 64) stack.push({ dir: file, depth: depth + 1 });
				else warnings.push({ type: 'dependency-coverage', ecosystem: 'cpp', kind: 'failure', reason: 'cpp-discovery-limit', manifestPath: file, message: 'C/C++ discovery depth limit reached.' });
			}
			// Pruned: its lockfile is still read; nothing else (no conanfile, wrap or .gitmodules), no descent.
			else if (entry.isDirectory()) { if (lockFilesInPrunedDir(skip, file, LOCK_NAMES)) kept.push(path.join(file, 'conan.lock')); }
			else if (isManifest(file) && (entry.isFile() || entry.isSymbolicLink())) files.push(file);
		}
	}
	// A copy of a lockfile already read elsewhere is not read a second time.
	const copies = identicalLockCopies(kept, files.filter(f => path.basename(f) === 'conan.lock'));
	for (const file of kept) if (!copies.has(file) && files.length < 10000) files.push(file);
	return files.sort();
}
async function collect(root, opts = {}) {
	root = path.resolve(root);
	const warnings = [], deps = new Map(), parsedManifests = [];
	for (const file of findManifests(root, opts, warnings)) {
		const base = path.basename(file);
		let declarations;
		try {
			if (base === 'conanfile.py') {
				// Presence is evidence. Do not read, parse, import or execute Python.
				declarations = [{ name: 'Conan Python declaration', format: 'conan-python', reason: 'executable-declaration-not-read' }];
			} else {
				const text = textFile(file, root);
				declarations = base === 'conanfile.txt' ? parseText(text) : base === 'conan.lock' ? parseLock(text)
					: base === '.gitmodules' ? collectModules(text, path.dirname(file)) : [parseWrap(text, base.slice(0, -5))];
				parsedManifests.push(file);
			}
		} catch (error) {
			warnings.push({ type: 'parse-error', ecosystem: 'cpp', manifestPath: file, message: `C/C++ declaration could not be read: ${error.message}` });
			declarations = [{ name: base, format: base, reason: 'unreadable-declaration', evidence: [{ error: error.message }] }];
		}
		for (const declaration of declarations) {
			if (opts.ignoreTest && declaration.scope === 'test') continue;
			if (opts.deps2Exclude?.test(declaration.name)) continue;
			const dep = makeSourceDependency({ ...declaration, manifestPath: file,
				...(declaration.format?.startsWith('conan-') ? { location: path.dirname(file) } : {}),
				evidence: (declaration.evidence || [{}]).map(e => ({ ...e, manifestPath: file, observation: declaration.observation || 'declared' })) });
			const previous = deps.get(dep.coordKey);
			if (previous) {
				previous.packageMetadata.cpp.evidence.push(...dep.packageMetadata.cpp.evidence);
				if (!previous.manifestPaths.includes(file)) previous.manifestPaths.push(file);
				if (dep.version) previous.versionPaths[dep.version] = [...new Set([...(previous.versionPaths[dep.version] || []), file])];
				if (dep.version) previous.versionRelations[dep.version] = [...new Set([...previous.versionRelations[dep.version], ...dep.versionRelations[dep.version]])];
				continue;
			}
			deps.set(dep.coordKey, dep);
			if (dep.packageMetadata.cpp.assessment.status === 'not-matchable') {
				if (declaration.package) dep.packageMetadata.cpp.assessment.reason =
					require('./cpp/conancenter').eligibility(dep.packageMetadata.cpp) || dep.packageMetadata.cpp.assessment.reason;
				const warning = coverageWarning(dep);
				// Collection-only callers also need the diagnostic. Pending registry
				// evidence must not mark a later successful assessment incomplete.
				if (warning.reason === 'conancenter-evidence-not-loaded') {
					warning.severity = 'info';
					warning.message += ' Source evidence has not been loaded during local collection; registry assessment is still required.';
				}
				warnings.push(warning);
			}
		}
	}
	return { deps, warnings, parsedManifests };
}
module.exports = {
	id: 'cpp', label: 'C/C++: Conan lockfiles and text manifests, Meson wraps, git submodules', osvEcosystem: 'GIT',
	manifestNames, lockNames: LOCK_NAMES, detectFile: isWrap, detect: root => findManifests(root).length > 0, collect,
	coordKey: dep => dep.coordKey, formatCoord: dep => dep.version ? `${dep.name}@${dep.version}` : dep.name,
	// Coverage keys retain occurrence identity, including unknown/mutually patched copies.
	osvPackageName: dep => dep.coordKey,
	checkRegistry(deps, opts) { return require('./cpp/conancenter').establishIdentities(deps, opts); },
	resolveEolProduct() { return null; },
	// ConanCenter packages by NVD product and version (curated table, data/conancenter-cpe.json).
	nativeScanners: [{ id: 'conancenter-products', kind: 'product',
		scan: (deps, opts) => require('./cpp/conancenter-products').assessConanProducts(deps, opts) }],
	recipe: { label: 'C/C++', noFix: 'Review the upstream advisory and update the declared source or package recipe',
		pinSection: 'Review the declared C/C++ source', pinIntro: () => 'Verify build selection and patches before changing the declared source.',
		snippet: () => '# No fixed release is inferred from Git commit boundaries.', directSection: 'Record the reviewed source identity' },
};
