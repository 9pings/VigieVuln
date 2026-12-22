/**
 * lib/maintenance/runtime-versions.js — the Ruby, Node.js and Python versions a project
 * declares, assessed against endoflife.date.
 *
 * A runtime is not a dependency: nothing here touches `resolved` (no CVE, OSV, SBOM or purl
 * lookup). The findings are shaped like the other EOL results (`makeEolFinding`).
 *
 * What is read, in the directories the scan already found manifests in (and their parents up
 * to the scanned root):
 *   .ruby-version, .node-version, .nvmrc, .python-version   one version (version managers)
 *   .tool-versions                                           asdf / mise: `ruby 3.1.4`, `nodejs 18.19.0`, `python 3.9.18`
 *   runtime.txt                                              Heroku style `python-3.9.18`
 *   package.json  volta.node                                 an exact pin
 *   Gemfile.lock  RUBY VERSION                               `ruby 3.1.4p223`
 *   Pipfile.lock  _meta.requires.python_full_version / python_version
 *   package.json  engines.node                               a constraint (see below)
 *
 * Rules (no guess, ever):
 *   - An alias is not a version: `lts/*`, `lts/hydrogen`, `node`, `stable`, `latest`, `system`
 *     give no verdict. endoflife.date's nodejs data carries no codename, so a codename alias
 *     is not mapped to a major. Another interpreter (jruby, truffleruby, pypy, conda…) is not
 *     the runtime endoflife.date tracks: no verdict. Garbage is ignored.
 *   - `engines.node` states what the package ACCEPTS. As for the PHP platform
 *     (lib/codecs/composer/platform.js), the only verdict is "even the newest Node.js the
 *     constraint allows is end of life": an exact version, a bounded range (`^16`, `16.x`,
 *     `<19`, `16 - 18`) gives one; an open range (`>=18`) proves nothing.
 *   - In one directory, the version-manager files say which runtime runs; `Gemfile.lock`,
 *     `Pipfile.lock` and `engines` decide only when none of them names that runtime (they are
 *     kept as evidence when they place it in the same cycle). When
 *     several sources of one directory disagree, the NEWEST cycle is assessed, and a version
 *     endoflife.date does not list leaves the runtime of that directory without verdict.
 *   - One finding per (runtime, cycle): every declaring file is kept in `dep.manifestPaths`.
 *
 * @author: N.BRAUN
 * @email: pp9ping@gmail.com
 */
const fs = require("fs");
const path = require("path");
const { makeDepRecord } = require("../inventory/dep-record");
const { findCycleForVersion, lifecycleStatus, makeEolFinding, upcomingEnd } = require("./outdated");
const { phpCeiling, highestCycleUnder } = require("../codecs/composer/platform");

const PRODUCTS = {
	ruby: { product: "ruby", label: "Ruby" },
	nodejs: { product: "nodejs", label: "Node.js" },
	python: { product: "python", label: "Python" },
};
const VIA = "declared-runtime";

// Version-manager files and pins: they select the runtime that runs.
const PRIMARY = new Set([".ruby-version", ".node-version", ".nvmrc", ".tool-versions", ".python-version", "runtime.txt", "package.json volta.node"]);

const SMALL_FILE = 4096;               // a version file is one line
const MANIFEST_FILE = 16 * 1024 * 1024; // Gemfile.lock / package.json / Pipfile.lock

/** The text of a regular file (never a link), bounded; null otherwise. */
function readBounded(file, max) {
	try {
		const st = fs.lstatSync(file);
		if (!st.isFile() || st.size > max) return null;
		return fs.readFileSync(file, "utf8");
	} catch { return null; }
}

/**
 * One declared version → the version endoflife.date cycles are matched against, or null.
 *   ruby:   "ruby-3.1.4", "3.1.4p223", "2.0.0-p648", "3.4.0-preview1" → "3.1.4", "3.1.4", "2.0.0", "3.4.0"
 *   nodejs: "v18.19.0", "18", "18.19"
 *   python: "python-3.9.18", "3.12-dev", "3.13.0rc1", "3.13t", "3.9.18/envs/app"
 * Aliases, other interpreters and anything else → null.
 */
function normalizeRuntimeVersion(runtime, raw) {
	let s = String(raw ?? "").trim();
	if (!s) return null;
	if (runtime === "ruby") {
		s = s.replace(/^ruby-/i, "").replace(/-?p\d+$/, "").replace(/-(preview|rc|dev)\d*$/i, "");
		return /^\d+\.\d+(\.\d+)?$/.test(s) ? s : null;
	}
	if (runtime === "nodejs") {
		s = s.replace(/^v(?=\d)/i, "");
		return /^\d+(\.\d+){0,2}$/.test(s) ? s : null;
	}
	if (runtime === "python") {
		s = s.replace(/^python-?(?=\d)/i, "").replace(/\/envs\/.+$/, "")
			.replace(/-dev$/i, "").replace(/(a|b|rc)\d+$/i, "").replace(/t$/, "");
		return /^\d+\.\d+(\.\d+)?$/.test(s) ? s : null;
	}
	return null;
}

/** The meaningful lines of a version file: comments and blank lines dropped. */
function lines(text) {
	return String(text || "").split(/\r?\n/).map(l => l.replace(/#.*$/, "").trim()).filter(Boolean);
}

const TOOL_NAMES = { ruby: "ruby", nodejs: "nodejs", node: "nodejs", python: "python" };

/** Declarations of one directory. */
function readDir(dir) {
	const out = [];
	const add = (runtime, version, source, file, constraint = null) => out.push({ runtime, version, constraint, source, manifestPath: file });
	const one = (name, runtime) => {
		const file = path.join(dir, name);
		const text = readBounded(file, SMALL_FILE);
		if (text == null) return;
		// pyenv lists several versions one per line; the others hold one.
		for (const l of runtime === "python" ? lines(text) : lines(text).slice(0, 1)) {
			const v = normalizeRuntimeVersion(runtime, l.split(/\s+/)[0]);
			if (v) add(runtime, v, name, file);
		}
	};
	one(".ruby-version", "ruby");
	one(".node-version", "nodejs");
	one(".nvmrc", "nodejs");
	one(".python-version", "python");

	{
		const file = path.join(dir, ".tool-versions");
		const text = readBounded(file, SMALL_FILE * 16);
		for (const l of text == null ? [] : lines(text)) {
			const [tool, ...versions] = l.split(/\s+/);
			const runtime = TOOL_NAMES[tool];
			if (!runtime) continue;
			for (const raw of versions) {
				const v = normalizeRuntimeVersion(runtime, raw);
				if (v) add(runtime, v, ".tool-versions", file);
			}
		}
	}
	{
		const file = path.join(dir, "runtime.txt");
		const text = readBounded(file, SMALL_FILE);
		const first = text == null ? null : lines(text)[0];
		if (first && /^python-/i.test(first)) {
			const v = normalizeRuntimeVersion("python", first);
			if (v) add("python", v, "runtime.txt", file);
		}
	}
	{
		const file = path.join(dir, "Gemfile.lock");
		const text = readBounded(file, MANIFEST_FILE);
		const m = text == null ? null : /^RUBY VERSION\r?\n[ \t]+ruby[ \t]+(\S+)[ \t]*(\(.*\))?[ \t]*$/m.exec(text);
		// "ruby 2.6.8p146 (jruby 9.3.0.0)": the Ruby level of another interpreter, not MRI.
		if (m && !m[2]) {
			const v = normalizeRuntimeVersion("ruby", m[1]);
			if (v) add("ruby", v, "Gemfile.lock", file);
		}
	}
	{
		const file = path.join(dir, "Pipfile.lock");
		const text = readBounded(file, MANIFEST_FILE);
		let req = null;
		try { req = text == null ? null : JSON.parse(text)?._meta?.requires; } catch { req = null; }
		const raw = req && (typeof req.python_full_version === "string" ? req.python_full_version : req.python_version);
		const v = typeof raw === "string" ? normalizeRuntimeVersion("python", raw) : null;
		if (v) add("python", v, "Pipfile.lock", file);
	}
	{
		const file = path.join(dir, "package.json");
		const text = readBounded(file, MANIFEST_FILE);
		let pkg = null;
		try { pkg = text == null ? null : JSON.parse(text); } catch { pkg = null; }
		const volta = typeof pkg?.volta?.node === "string" ? normalizeRuntimeVersion("nodejs", pkg.volta.node) : null;
		if (volta) add("nodejs", volta, "package.json volta.node", file);
		const engine = typeof pkg?.engines?.node === "string" ? pkg.engines.node.trim() : "";
		if (engine) {
			const exact = normalizeRuntimeVersion("nodejs", engine.replace(/^=\s*/, ""));
			if (exact) add("nodejs", exact, "package.json engines.node", file);
			else add("nodejs", null, "package.json engines.node", file, engine);
		}
	}
	return out;
}

/**
 * The runtimes declared in `dirs`. `opts.root` (the scanned root) adds every parent of a
 * directory up to that root: version managers look upwards.
 * → [{ runtime: 'ruby'|'nodejs'|'python', version, constraint, source, manifestPath }]
 *   `version` is an exact version, or null when `constraint` (engines.node range) is set.
 */
function readDeclaredRuntimes(dirs, opts = {}) {
	const root = opts.root ? path.resolve(opts.root) : null;
	const all = new Set();
	for (const d of dirs || []) {
		if (!d) continue;
		let dir = path.resolve(d);
		all.add(dir);
		if (!root) continue;
		const rel = path.relative(root, dir);
		if (!rel || rel.startsWith("..") || path.isAbsolute(rel)) continue;
		while (dir !== root) {
			const parent = path.dirname(dir);
			if (parent === dir) break;
			dir = parent;
			all.add(dir);
		}
	}
	if (root) all.add(root);
	const out = [];
	for (const dir of [...all].sort()) {
		try { if (!fs.statSync(dir).isDirectory()) continue; } catch { continue; }
		out.push(...readDir(dir));
	}
	return out;
}

/** npm semver range → the Composer grammar phpCeiling reads (`16.x` → `16.*`, `<= 18` → `<=18`). */
function npmRangeForCeiling(range) {
	return String(range || "")
		.replace(/(<=|>=|<|>|=)\s+/g, "$1")
		.replace(/(\d)\.[xX*](?:\.[xX*])?(?=$|[\s,|])/g, "$1.*");
}

const parts = v => String(v).split(".").map(Number);
function cmpCycle(a, b) {
	const x = parts(a), y = parts(b);
	for (let i = 0; i < Math.max(x.length, y.length); i++) {
		const d = (x[i] || 0) - (y[i] || 0);
		if (d) return d;
	}
	return 0;
}

/** One declaration → its endoflife.date cycle, or null when the data does not establish one. */
function cycleOf(decl, cycles) {
	if (decl.version) return findCycleForVersion(cycles, decl.version);
	const ceiling = phpCeiling(npmRangeForCeiling(decl.constraint));
	return ceiling ? highestCycleUnder(ceiling, cycles) : null;
}

/**
 * Verdicts for declared runtimes.
 *   cyclesByProduct — { ruby: cycles[], nodejs: cycles[], python: cycles[] } (missing → no verdict)
 *   opts.eolSupport — also report "unsupported" (bug-fix support ended, security fixes continue)
 *   opts.now        — clock override for tests
 * → EOL findings shaped like checkEolDeps' (via "declared-runtime"); `dep` is a synthetic
 *   record (ecosystem "runtime", name = endoflife.date slug) that is never put into `resolved`.
 */
function evaluateRuntimeEol(declared, cyclesByProduct, opts = {}) {
	const { eolSupport = false, now = Date.now() } = opts;
	// Per directory and runtime: the version-manager files, else the other sources.
	const byDir = new Map();
	for (const d of declared || []) {
		if (!d || !PRODUCTS[d.runtime] || (!d.version && !d.constraint)) continue;
		const key = `${path.dirname(d.manifestPath || "")}\0${d.runtime}`;
		if (!byDir.has(key)) byDir.set(key, []);
		byDir.get(key).push(d);
	}
	const groups = new Map();   // runtime|cycle → { runtime, cycle, cycles, status, decls }
	for (const list of byDir.values()) {
		const runtime = list[0].runtime;
		const cycles = cyclesByProduct?.[runtime];
		if (!Array.isArray(cycles) || !cycles.length) continue;
		const primary = list.filter(d => PRIMARY.has(d.source));
		const chosen = primary.length ? primary : list;
		const mapped = chosen.map(d => ({ d, cycle: cycleOf(d, cycles) }));
		if (mapped.some(m => !m.cycle)) continue;   // a version the data does not place: no verdict
		const newest = mapped.reduce((a, b) => (cmpCycle(b.cycle.cycle, a.cycle.cycle) > 0 ? b : a)).cycle;
		let status = lifecycleStatus(newest, now);
		// Not reported, its end of life near: kept for the watch's advance warning (opts.upcoming).
		let upcoming = false;
		if (status === "ok" || (status === "unsupported" && !eolSupport)) {
			if (!Array.isArray(opts.upcoming) || !upcomingEnd(newest, now)) continue;
			upcoming = true; if (status === "ok") status = "supported";
		}
		const key = `${runtime}|${newest.cycle}`;
		if (!groups.has(key)) groups.set(key, { runtime, cycle: newest, cycles, status, upcoming, decls: [] });
		// The other sources of the directory that place the runtime in the same cycle are
		// evidence of the same fact (a Gemfile.lock RUBY VERSION agreeing with .ruby-version).
		const agreeing = chosen === list ? [] : list.filter(d => !PRIMARY.has(d.source) && cycleOf(d, cycles) === newest);
		groups.get(key).decls.push(...mapped.filter(m => m.cycle === newest).map(m => m.d), ...agreeing);
	}
	const findings = [];
	for (const g of groups.values()) {
		const product = PRODUCTS[g.runtime];
		const decls = g.decls.sort((a, b) => a.manifestPath.localeCompare(b.manifestPath) || a.source.localeCompare(b.source));
		const exact = decls.filter(d => d.version).map(d => d.version);
		// The version shown: the newest exact one declared, else the cycle a range allows at most.
		const version = exact.length ? exact.sort(cmpCycle).at(-1) : String(g.cycle.cycle);
		const dep = makeDepRecord({ ecosystem: "runtime", name: product.product, version, manifestPath: decls[0].manifestPath, scope: "runtime", provenance: VIA });
		const manifestPaths = [...new Set(decls.map(d => d.manifestPath))].sort();
		dep.manifestPaths = manifestPaths;
		dep.pomPaths = manifestPaths;
		const versionPaths = {};
		for (const d of decls) {
			const v = d.version || String(g.cycle.cycle);
			versionPaths[v] = [...new Set([...(versionPaths[v] || []), d.manifestPath])].sort();
		}
		dep.versionPaths = versionPaths;
		dep.versions = Object.keys(versionPaths).sort(cmpCycle);
		const sources = [...new Set(decls.map(d => d.source))].sort();
		const hit = makeEolFinding(dep, { ...product, via: VIA, viaKey: sources.join(", ") }, g.cycle, g.status, g.cycles, now);
		const said = decls.map(d => d.version
			? `${d.source} (${d.version})`
			: `${d.source} "${d.constraint}", which allows nothing newer than ${product.label} ${g.cycle.cycle}`);
		hit.notes = [`Declared in ${[...new Set(said)].join("; ")}.`, hit.notes].filter(Boolean).join(" ");
		(g.upcoming ? opts.upcoming : findings).push(hit);
	}
	return findings.sort((a, b) => a.productSlug.localeCompare(b.productSlug) || cmpCycle(a.cycle, b.cycle));
}

module.exports = { readDeclaredRuntimes, evaluateRuntimeEol, normalizeRuntimeVersion, npmRangeForCeiling, RUNTIME_PRODUCTS: PRODUCTS };
