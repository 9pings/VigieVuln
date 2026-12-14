/**
 * lib/codecs/ruby.codec.js — codec Ruby (Bundler).
 *
 * Reads Gemfile.lock (authoritative resolved versions). A Gemfile without a
 * Gemfile.lock beside it is read as text, best-effort: exact pins only, with a
 * no-lockfile warning. Vuln recall via OSV (ecosystem "RubyGems"); outdated +
 * licenses via the RubyGems API.
 *
 * @author: N.BRAUN
 * @email: pp9ping@gmail.com
 */
const fs = require("fs");
const path = require("path");
const { makeDepRecord, coordKeyFor } = require("../inventory/dep-record");
const R = require("./ruby/parse");
const G = require("./ruby/gemfile");
const { mergeVersionEvidence } = require("./version-evidence");
const { MAX_VIA_PATHS } = require("./ruby/relations");
const { lockFilesInPrunedDir, identicalLockCopies } = require("../inventory/path-filter");

const SKIP = new Set([".git", ".idea", ".vscode", "node_modules", "dist", "build", "out", "target", "vendor", "tmp"]);

// One walk: every Gemfile.lock, and every Gemfile that has no Gemfile.lock beside it.
const LOCK_NAMES = ["Gemfile.lock"];

function findBundlerFiles(dir, skipDir = (child, name) => SKIP.has(name)) {
	const locks = [], lockless = [];
	// Lock files sitting directly in a directory pruned as build output or scratch space (tools/build/Gemfile.lock).
	const kept = [];
	const stack = [dir];
	while (stack.length) {
		const cur = stack.pop();
		let entries; try { entries = fs.readdirSync(cur, { withFileTypes: true }); } catch { continue; }
		let gemfile = false, lock = false;
		for (const e of entries) {
			if (e.isFile() && e.name === "Gemfile.lock") { locks.push(path.join(cur, e.name)); lock = true; }
			else if (e.isFile() && e.name === "Gemfile") gemfile = true;
			else if (e.isDirectory()) {
				const child = path.join(cur, e.name);
				if (!skipDir(child, e.name)) stack.push(child);
				// Pruned: its lock file is still read; nothing else, no descent.
				else if (lockFilesInPrunedDir(skipDir, child, LOCK_NAMES)) kept.push(path.join(child, "Gemfile.lock"));
			}
		}
		if (gemfile && !lock) lockless.push(path.join(cur, "Gemfile"));
	}
	// A copy of a lock already read elsewhere is not read a second time.
	const copies = identicalLockCopies(kept, locks);
	locks.push(...kept.filter(fp => !copies.has(fp)));
	return { locks, lockless: lockless.sort() };
}

function dirFilter(dir, opts) {
	return require("../inventory/path-filter").makeDirFilter({ srcRoot: opts.srcRoot || dir, defaultSkip: SKIP, excludePath: opts.excludePath, useDefaults: opts.defaultExcludes !== false });
}

module.exports = {
	id: "ruby",
	label: "Ruby",
	osvEcosystem: "RubyGems",
	manifestNames: ["Gemfile", "Gemfile.lock"],
	lockNames: LOCK_NAMES,

	detect(dir) { const { locks, lockless } = findBundlerFiles(dir); return locks.length + lockless.length > 0; },

	async collect(dir, opts = {}) {
		const { deps2Exclude } = opts;
		const out = new Map();
		const warnings = [];
		const parsedManifests = [];
		const { locks, lockless } = findBundlerFiles(dir, dirFilter(dir, opts));
		for (const fp of locks) {
			parsedManifests.push(fp);
			try {
				const { deps, warnings: notices } = R.parseGemfileLockFile(fp);
				warnings.push(...notices.map(w => ({ ...w, manifestPath: fp })));
				for (const d of deps) {
					if (deps2Exclude && deps2Exclude.test(d.name)) continue;
					const key = coordKeyFor("ruby", "", d.name);
					const record = makeDepRecord({ ecosystem: "ruby", namespace: "", name: d.name, version: d.version, manifestPath: fp, scope: d.scope, isDev: d.isDev });
					const existing = out.get(key);
					const paths = [...(existing?.viaPaths || []), ...(d.viaPaths || [])];
					const merged = mergeVersionEvidence(existing, record, d.managerRelations);
					if (merged.scope === "transitive") {
						const unique = [...new Map(paths.map(p => [JSON.stringify(p), p])).values()].sort((a, b) => a.length - b.length);
						merged.viaPaths = unique.slice(0, MAX_VIA_PATHS);
						merged.via = merged.viaPaths[0];
						merged.depth = merged.via?.length;
						if (unique.length > MAX_VIA_PATHS) warnings.push({ type: "dependency-coverage", severity: "info", affectsCompleteness: false, ecosystem: "ruby", reason: "bundler-paths-truncated", manifestPath: fp,
							message: `Bundler dependency chains for ${d.name} are limited to ${MAX_VIA_PATHS} shortest root paths across lockfiles; additional roots are omitted.` });
					} else {
						delete merged.via;
						delete merged.viaPaths;
						delete merged.depth;
					}
					out.set(key, merged);
				}
			} catch (e) { warnings.push({ type: "parse-error", manifestPath: fp, message: `Gemfile.lock parse failed: ${e.message}` }); }
		}
		// No lockfile → best-effort: exactly pinned gems only + warning. The Gemfile is Ruby
		// code and is read as text; development groups are not established (as with the lock).
		for (const fp of lockless) {
			parsedManifests.push(fp);
			let parsed;
			try { parsed = G.parseGemfileFile(fp); }
			catch (e) { warnings.push({ type: "parse-error", manifestPath: fp, message: `Gemfile read failed: ${e.message}` }); continue; }
			let pinned = 0, unresolved = parsed.unread;
			for (const d of parsed.gems) {
				if (deps2Exclude && deps2Exclude.test(d.name)) continue;
				if (!d.version) { unresolved++; continue; }
				const key = coordKeyFor("ruby", "", d.name);
				const record = makeDepRecord({ ecosystem: "ruby", namespace: "", name: d.name, version: d.version, manifestPath: fp });
				const merged = mergeVersionEvidence(out.get(key), record, ["direct"]);
				if (merged.scope !== "transitive") {
					delete merged.via;
					delete merged.viaPaths;
					delete merged.depth;
				}
				out.set(key, merged);
				pinned++;
			}
			// A Gemfile declaring no gem has nothing a lockfile would resolve.
			if (pinned + unresolved > 0) warnings.push({ type: "no-lockfile", manifestPath: fp, message: `Gemfile without Gemfile.lock — best-effort: ${pinned} pinned, ${unresolved} not resolvable (range, no version, other source or unread declaration) skipped (run "bundle lock")` });
		}
		return { deps: out, warnings, parsedManifests };
	},

	coordKey(d) { return coordKeyFor("ruby", "", d.name); },
	formatCoord(d) { return d.name; },
	osvPackageName(d) { return d.name; },

	async checkRegistry(deps, opts = {}) {
		const { checkRubyRegistryDeps } = require("./ruby/registry");
		return checkRubyRegistryDeps(deps, opts);
	},
	resolveEolProduct() { return null; },
	recipe: require("./recipes").ruby,
	nativeScanners: [],
};
