// The Ruby, Node.js and Python versions a project declares (version files, Gemfile.lock,
// Pipfile.lock, package.json) and the Rails gems of a lockfile, against endoflife.date.
require("./helpers/isolated-cache")("runtime-versions");
const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const { readDeclaredRuntimes, evaluateRuntimeEol, normalizeRuntimeVersion, npmRangeForCeiling } = require("../lib/maintenance/runtime-versions");
const { checkEolDeps, findEolProduct } = require("../lib/maintenance/outdated");
const { makeDepRecord } = require("../lib/inventory/dep-record");

const NOW = Date.parse("2026-12-21T00:00:00Z");
// endoflife.date shapes, trimmed (values as published in 2026-12).
const RUBY = [
	{ cycle: "3.4", eol: "2028-03-31", latest: "3.4.13" },
	{ cycle: "3.3", eol: "2027-03-31", latest: "3.3.14" },
	{ cycle: "3.2", eol: "2026-04-01", latest: "3.2.11" },
	{ cycle: "3.1", eol: "2025-03-26", latest: "3.1.7" },
	{ cycle: "2.7", eol: "2023-03-31", latest: "2.7.8" },
	{ cycle: "1.9.3", eol: "2015-02-23", latest: "1.9.3p551" },
];
const NODE = [
	{ cycle: "24", eol: "2028-04-30", support: "2026-10-20", latest: "24.12.0", extendedSupport: false },
	{ cycle: "22", eol: "2027-04-30", support: "2025-10-21", latest: "22.21.1", extendedSupport: false },
	{ cycle: "20", eol: "2026-04-30", support: "2024-10-22", latest: "20.19.6", extendedSupport: true },
	{ cycle: "19", eol: "2023-06-01", support: "2023-04-01", latest: "19.9.0" },
	{ cycle: "18", eol: "2025-04-30", support: "2023-10-18", latest: "18.20.8", extendedSupport: true },
	{ cycle: "16", eol: "2023-09-11", support: "2022-10-18", latest: "16.20.2", extendedSupport: true },
];
const PYTHON = [
	{ cycle: "3.13", eol: "2029-10-31", support: "2026-10-01", latest: "3.13.18" },
	{ cycle: "3.12", eol: "2028-10-31", support: "2025-04-02", latest: "3.12.16" },
	{ cycle: "3.10", eol: "2026-10-01", support: "2023-04-05", latest: "3.10.22" },
	{ cycle: "3.9", eol: "2025-10-31", support: "2022-05-17", latest: "3.9.25" },
	{ cycle: "2.7", eol: "2020-01-01", support: "2020-01-01", latest: "2.7.18" },
];
const RAILS = [
	{ cycle: "8.1", eol: "2027-10-10", support: "2026-10-10", latest: "8.1.4.1" },
	{ cycle: "8.0", eol: "2027-01-31", support: "2026-05-07", latest: "8.0.5.2" },
	{ cycle: "7.1", eol: "2025-10-01", support: "2024-10-01", latest: "7.1.6" },
	{ cycle: "6.1", eol: "2024-10-01", support: "2022-12-09", latest: "6.1.7.10" },
];
const CYCLES = { ruby: RUBY, nodejs: NODE, python: PYTHON };

function tree(spec) {
	const root = fs.mkdtempSync(path.join(os.tmpdir(), "vv-runtime-"));
	for (const [rel, content] of Object.entries(spec)) {
		const fp = path.join(root, rel);
		fs.mkdirSync(path.dirname(fp), { recursive: true });
		fs.writeFileSync(fp, content);
	}
	return root;
}
const read = (spec, dirs = ["."]) => {
	const root = tree(spec);
	try {
		return readDeclaredRuntimes(dirs.map(d => path.join(root, d)), { root })
			.map(d => ({ ...d, manifestPath: path.relative(root, d.manifestPath) }));
	} finally { fs.rmSync(root, { recursive: true, force: true }); }
};
const decl = (runtime, version, source, manifestPath, constraint = null) => ({ runtime, version, constraint, source, manifestPath });

test("normalizeRuntimeVersion: prefixes, patch levels and pre-releases; aliases and other interpreters give nothing", () => {
	const n = normalizeRuntimeVersion;
	assert.equal(n("ruby", "ruby-3.1.4"), "3.1.4");
	assert.equal(n("ruby", "3.1.4p223"), "3.1.4");
	assert.equal(n("ruby", "2.0.0-p648"), "2.0.0");
	assert.equal(n("ruby", "3.4.0-preview1"), "3.4.0");
	assert.equal(n("ruby", "3.2"), "3.2");
	for (const bad of ["system", "jruby-9.4.5.0", "truffleruby-23.1.0", "3", "latest", "", "3.1.4; rm -rf /"]) assert.equal(n("ruby", bad), null, bad);
	assert.equal(n("nodejs", "v18.19.0"), "18.19.0");
	assert.equal(n("nodejs", "18"), "18");
	assert.equal(n("nodejs", "18.19"), "18.19");
	for (const bad of ["lts/*", "lts/hydrogen", "node", "stable", "iojs", "system", "latest", ">=18", "^16"]) assert.equal(n("nodejs", bad), null, bad);
	assert.equal(n("python", "python-3.9.18"), "3.9.18");
	assert.equal(n("python", "3.12-dev"), "3.12");
	assert.equal(n("python", "3.13.0rc1"), "3.13.0");
	assert.equal(n("python", "3.13t"), "3.13");
	assert.equal(n("python", "3.9.18/envs/app"), "3.9.18");
	for (const bad of ["pypy3.9-7.3.11", "miniconda3-latest", "system", "myenv", "3"]) assert.equal(n("python", bad), null, bad);
});

test("readDeclaredRuntimes: each file format", () => {
	const got = read({
		".ruby-version": "ruby-3.1.4\n",
		".node-version": "v18.19.0\n",
		".python-version": "3.9.18\n3.12.1\n",
		".tool-versions": "# asdf\nruby 3.2.2\nnodejs 20.10.0 18.19.0\npython system\nnode 22.1.0\ngolang 1.21.0\n",
		"runtime.txt": "python-3.10.13\n",
		"Gemfile.lock": "GEM\n  specs:\n    rake (13.0.6)\n\nRUBY VERSION\n   ruby 3.1.4p223\n\nBUNDLED WITH\n   2.4.10\n",
		"Pipfile.lock": JSON.stringify({ _meta: { requires: { python_version: "3.9", python_full_version: "3.9.18" } } }),
		"package.json": JSON.stringify({ engines: { node: "^16" }, volta: { node: "16.20.2" } }),
	});
	const s = got.map(d => `${d.runtime} ${d.version ?? `(${d.constraint})`} ${d.source}`).sort();
	assert.deepEqual(s, [
		"nodejs (^16) package.json engines.node",
		"nodejs 16.20.2 package.json volta.node",
		"nodejs 18.19.0 .node-version",
		"nodejs 18.19.0 .tool-versions",
		"nodejs 20.10.0 .tool-versions",
		"nodejs 22.1.0 .tool-versions",
		"python 3.10.13 runtime.txt",
		"python 3.12.1 .python-version",
		"python 3.9.18 .python-version",
		"python 3.9.18 Pipfile.lock",
		"ruby 3.1.4 .ruby-version",
		"ruby 3.1.4 Gemfile.lock",
		"ruby 3.2.2 .tool-versions",
	].sort());
	assert.ok(got.every(d => d.manifestPath === d.source.split(" ")[0]));
});

test("readDeclaredRuntimes: aliases, other interpreters and garbage are no declaration", () => {
	assert.deepEqual(read({ ".nvmrc": "lts/*\n" }), []);
	assert.deepEqual(read({ ".nvmrc": "lts/hydrogen\n" }), []);
	assert.deepEqual(read({ ".nvmrc": "node\n" }), []);
	assert.deepEqual(read({ ".ruby-version": "system\n" }), []);
	assert.deepEqual(read({ ".ruby-version": "jruby-9.4.5.0\n" }), []);
	assert.deepEqual(read({ ".python-version": "pypy3.9-7.3.11\n" }), []);
	assert.deepEqual(read({ ".node-version": "\u0000\u0001garbage" }), []);
	assert.deepEqual(read({ "runtime.txt": "ruby-3.1.4\n" }), [], "runtime.txt is Heroku's Python file");
	assert.deepEqual(read({ "Gemfile.lock": "RUBY VERSION\n   ruby 2.6.8p146 (jruby 9.3.0.0)\n" }), [], "JRuby's Ruby level is not MRI");
	assert.deepEqual(read({ "package.json": "{not json" }), []);
	assert.deepEqual(read({ "Pipfile.lock": JSON.stringify({ _meta: { requires: {} } }) }), []);
	// .nvmrc with a comment, as nvm accepts it
	assert.deepEqual(read({ ".nvmrc": "# pinned\nv16.20.2 # LTS\n" }).map(d => d.version), ["16.20.2"]);
});

test("readDeclaredRuntimes: parents of a manifest directory up to the root, nothing above it", () => {
	const root = tree({ ".nvmrc": "16\n", "services/api/package.json": "{}", "services/.ruby-version": "2.7.8\n" });
	try {
		const got = readDeclaredRuntimes([path.join(root, "services/api")], { root })
			.map(d => `${d.source}@${path.relative(root, path.dirname(d.manifestPath)) || "."}`).sort();
		assert.deepEqual(got, [".nvmrc@.", ".ruby-version@services"]);
	} finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test("readDeclaredRuntimes: a link is not followed", { skip: process.platform === "win32" }, () => {
	const root = tree({ "target": "16\n" });
	try {
		fs.symlinkSync(path.join(root, "target"), path.join(root, ".nvmrc"));
		assert.deepEqual(readDeclaredRuntimes([root], { root }), []);
	} finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test("npmRangeForCeiling: npm wildcards and spaced operators in the Composer grammar", () => {
	assert.equal(npmRangeForCeiling("16.x"), "16.*");
	assert.equal(npmRangeForCeiling("16.X.x"), "16.*");
	assert.equal(npmRangeForCeiling(">= 14 < 17"), ">=14 <17");
	assert.equal(npmRangeForCeiling("14.x || 16.x"), "14.* || 16.*");
});

test("evaluateRuntimeEol: an exact version file gives the finding with its migration target", () => {
	const r = evaluateRuntimeEol([decl("ruby", "2.7.8", ".ruby-version", "/app/.ruby-version")], CYCLES, { now: NOW });
	assert.equal(r.length, 1);
	const f = r[0];
	assert.equal(f.product, "Ruby");
	assert.equal(f.productSlug, "ruby");
	assert.equal(f.via, "declared-runtime");
	assert.equal(f.viaKey, ".ruby-version");
	assert.equal(f.cycle, "2.7");
	assert.equal(f.status, "eol");
	assert.equal(f.eol, "2023-03-31");
	assert.equal(f.latest, "3.4.13", "migration target: newest supported cycle's latest");
	assert.equal(f.supportedCycle, "3.4");
	assert.equal(f.cycleLatest, "2.7.8");
	assert.match(f.notes, /Declared in \.ruby-version \(2\.7\.8\)/);
	assert.equal(f.dep.ecosystem, "runtime");
	assert.equal(f.dep.name, "ruby");
	assert.equal(f.dep.version, "2.7.8");
	assert.equal(f.dep.scope, "runtime");
	assert.equal(f.dep.provenance, "declared-runtime");
	assert.deepEqual(f.dep.manifestPaths, ["/app/.ruby-version"]);
	assert.equal(f.dep.pomPaths, f.dep.manifestPaths);
});

test("evaluateRuntimeEol: supported, unknown and unsupported versions", () => {
	assert.deepEqual(evaluateRuntimeEol([decl("ruby", "3.4.1", ".ruby-version", "/a/.ruby-version")], CYCLES, { now: NOW }), []);
	assert.deepEqual(evaluateRuntimeEol([decl("nodejs", "0.12.18", ".nvmrc", "/a/.nvmrc")], CYCLES, { now: NOW }), [], "a version the data does not list");
	assert.deepEqual(evaluateRuntimeEol([decl("ruby", "2.7.8", ".ruby-version", "/a/.ruby-version")], {}, { now: NOW }), [], "no lifecycle data, no verdict");
	// Python 3.12: active support ended, security fixes continue → only with --eol-support
	const p = [decl("python", "3.12.1", ".python-version", "/a/.python-version")];
	assert.deepEqual(evaluateRuntimeEol(p, CYCLES, { now: NOW }), []);
	const u = evaluateRuntimeEol(p, CYCLES, { now: NOW, eolSupport: true });
	assert.equal(u.length, 1);
	assert.equal(u[0].status, "unsupported");
	assert.equal(u[0].latest, "3.12.16", "an unsupported cycle is patched in place");
});

test("evaluateRuntimeEol: engines.node exact, bounded and open ranges", () => {
	const ev = c => evaluateRuntimeEol([decl("nodejs", null, "package.json engines.node", "/a/package.json", c)], CYCLES, { now: NOW });
	assert.equal(ev("^16")[0]?.cycle, "16");
	assert.equal(ev("16.x")[0]?.cycle, "16");
	assert.equal(ev("<19")[0]?.cycle, "18", "the newest Node.js allowed is 18");
	assert.equal(ev("14 - 16")[0]?.cycle, "16");
	assert.equal(ev("^14 || ^16")[0]?.cycle, "16");
	assert.equal(ev("^16")[0].dep.version, "16", "a range shows the cycle, not a version");
	assert.match(ev("^16")[0].notes, /allows nothing newer than Node\.js 16/);
	for (const open of [">=16", ">=14 || ^16", "*", "x", "lts", "", "^24"]) assert.deepEqual(ev(open), [], open);
	// exact engines go through the version path
	const e = evaluateRuntimeEol([decl("nodejs", "16.20.2", "package.json engines.node", "/a/package.json")], CYCLES, { now: NOW });
	assert.equal(e[0].dep.version, "16.20.2");
});

test("evaluateRuntimeEol: version-manager files win over lock and engines in one directory; the newest one is assessed", () => {
	// .ruby-version 3.4 is what runs; a stale RUBY VERSION in Gemfile.lock is not a verdict
	assert.deepEqual(evaluateRuntimeEol([
		decl("ruby", "3.4.1", ".ruby-version", "/a/.ruby-version"),
		decl("ruby", "2.7.8", "Gemfile.lock", "/a/Gemfile.lock"),
	], CYCLES, { now: NOW }), []);
	// with no version file, Gemfile.lock decides
	assert.equal(evaluateRuntimeEol([decl("ruby", "2.7.8", "Gemfile.lock", "/a/Gemfile.lock")], CYCLES, { now: NOW })[0].viaKey, "Gemfile.lock");
	// .nvmrc 16 and .tool-versions 22: the newest is supported → nothing
	assert.deepEqual(evaluateRuntimeEol([
		decl("nodejs", "16", ".nvmrc", "/a/.nvmrc"), decl("nodejs", "22.1.0", ".tool-versions", "/a/.tool-versions"),
	], CYCLES, { now: NOW }), []);
	// one source the data does not place leaves the directory without verdict
	assert.deepEqual(evaluateRuntimeEol([
		decl("nodejs", "16", ".nvmrc", "/a/.nvmrc"), decl("nodejs", "27.0.0", ".tool-versions", "/a/.tool-versions"),
	], CYCLES, { now: NOW }), []);
});

test("evaluateRuntimeEol: one finding per runtime and cycle, every declaring file kept", () => {
	const r = evaluateRuntimeEol([
		decl("ruby", "2.7.8", ".ruby-version", "/m/a/.ruby-version"),
		decl("ruby", "2.7.6", ".ruby-version", "/m/b/.ruby-version"),
		decl("ruby", "3.1.4", ".ruby-version", "/m/c/.ruby-version"),
	], CYCLES, { now: NOW });
	assert.deepEqual(r.map(f => f.cycle), ["2.7", "3.1"]);
	const f = r[0];
	assert.deepEqual(f.dep.manifestPaths, ["/m/a/.ruby-version", "/m/b/.ruby-version"]);
	assert.equal(f.dep.version, "2.7.8");
	assert.deepEqual(f.dep.versions, ["2.7.6", "2.7.8"]);
	assert.deepEqual(f.dep.versionPaths, { "2.7.6": ["/m/b/.ruby-version"], "2.7.8": ["/m/a/.ruby-version"] });
});

test("findEolProduct: the Rails gems map to rails; other gems to nothing", () => {
	const gem = name => makeDepRecord({ ecosystem: "ruby", name, version: "6.1.7.6", manifestPath: "/a/Gemfile.lock" });
	for (const name of ["rails", "railties", "activerecord", "actionpack", "activesupport", "actioncable", "activestorage"])
		assert.equal(findEolProduct(gem(name))?.product, "rails", name);
	for (const name of ["rack", "sidekiq", "Rails", "constructor", "toString"]) assert.equal(findEolProduct(gem(name)), null, name);
	const npm = name => makeDepRecord({ ecosystem: "npm", name, version: "1.0.0", manifestPath: "/a/package-lock.json" });
	assert.equal(findEolProduct(npm("next")).product, "nextjs");
	assert.equal(findEolProduct(npm("nuxt")).product, "nuxt");
	assert.equal(findEolProduct(npm("express")).product, "express");
	assert.equal(findEolProduct(npm("electron")).product, "electron");
});

test("checkEolDeps: one Rails application gives one Rails row anchored on the rails gem", async () => {
	const resolved = new Map();
	for (const name of ["actionpack", "actionview", "activemodel", "activerecord", "activesupport", "rails", "railties"]) {
		const d = makeDepRecord({ ecosystem: "ruby", name, version: "6.1.7.6", manifestPath: "/a/Gemfile.lock", scope: name === "rails" ? "compile" : "transitive" });
		resolved.set(d.coordKey, d);
	}
	const r = await checkEolDeps(resolved, { cycles: { rails: RAILS }, now: NOW });
	assert.equal(r.length, 1);
	assert.equal(r[0].product, "Ruby on Rails");
	assert.equal(r[0].cycle, "6.1");
	assert.equal(r[0].anchor, ":rails");
	assert.equal(r[0].dep.name, "rails");
	assert.equal(r[0].components.length, 7);
	assert.equal(r[0].latest, "8.1.4.1");
	assert.equal(r[0].supportedCycle, "8.1");
	// a Rails app whose Gemfile names railties and activerecord directly still anchors on rails when present
	for (const d of resolved.values()) d.scope = "compile";
	assert.equal((await checkEolDeps(resolved, { cycles: { rails: RAILS }, now: NOW }))[0].anchor, ":rails");
});

test("project scan, offline: Ruby 2.7, Rails 6.1 and Node.js 16 from the fixture, with migration targets", async t => {
	const src = path.join(__dirname, "fixtures/runtime-versions/app");
	const home = fs.mkdtempSync(path.join(os.tmpdir(), "vv-runtime-cli-"));
	t.after(() => fs.rmSync(home, { recursive: true, force: true }));
	const cacheDir = path.join(home, ".vigie-vuln");
	// OSV answered "no advisory" for every package: the scan has an assessing source.
	const deps = new Map();
	for (const id of ["ruby", "npm"]) for (const [k, v] of (await require(`../lib/codecs/${id}.codec`).collect(src, { srcRoot: src })).deps) deps.set(k, v);
	await require("../lib/providers/osv/query").queryOsvForDeps(deps, { cacheDir, fetcher: async () => Response.json({ results: [...deps.values()].map(() => ({ vulns: [] })), vulns: [] }) });
	const at = Date.now();
	require("../lib/cache/json").save(cacheDir, "eol-cache.json", {
		meta: { fetchedAt: at }, entries: { ruby: RUBY, nodejs: NODE, rails: RAILS }, fetchedAt: { ruby: at, nodejs: at, rails: at },
	});
	require("../lib/cache/db").closeCacheDbs();
	const trap = path.join(home, "offline.cjs");
	fs.writeFileSync(trap, `require("node:os").homedir = () => ${JSON.stringify(home)};\nglobalThis.fetch = () => { throw Error("unexpected network in offline runtime scan"); };\n`);
	const out = path.join(home, "report");
	const scan = (...extra) => spawnSync(process.execPath, ["--require", trap, path.join(__dirname, "../vigievuln.js"), "scan", src, "--offline",
		"-d", "nvd,nvd-mirror,epss,kev,euvd,gcve,certfr,retire,packagist-audit,ruby-advisories,binaries,certs,hidden-text,jars,transitive,osv-db",
		"-r", "json", "-o", out, ...extra], { encoding: "utf8", env: { ...process.env, HOME: home, USERPROFILE: home, FORCE_COLOR: "0" }, timeout: 60000 });
	const run = scan();
	assert.ifError(run.error);
	assert.equal(run.status, 0, run.stdout + run.stderr);
	const json = JSON.parse(fs.readFileSync(path.join(out, fs.readdirSync(out).find(f => f.endsWith(".json"))), "utf8"));
	const eol = Object.fromEntries(json.eol.map(e => [e.productSlug, e]));
	assert.deepEqual(Object.keys(eol).sort(), ["nodejs", "rails", "ruby"]);
	assert.equal(eol.ruby.cycle, "2.7");
	assert.equal(eol.ruby.via, "declared-runtime");
	assert.equal(eol.ruby.viaKey, ".ruby-version, Gemfile.lock", "the lock and the version file agree: one row");
	assert.equal(eol.ruby.latest, "3.4.13");
	assert.equal(eol.ruby.supportedCycle, "3.4");
	assert.equal(eol.ruby.dep.ecosystem, "runtime");
	assert.equal(eol.ruby.dep.purl, null);
	assert.equal(eol.rails.cycle, "6.1");
	assert.equal(eol.rails.anchor, ":rails");
	assert.equal(eol.rails.latest, "8.1.4.1");
	assert.equal(eol.rails.supportedCycle, "8.1");
	assert.equal(eol.nodejs.cycle, "16");
	assert.equal(eol.nodejs.viaKey, ".nvmrc", "the version file wins over engines >=16");
	assert.equal(eol.nodejs.latest, "24.12.0");
	assert.equal(eol.nodejs.supportedCycle, "24");
	assert.equal(eol.nodejs.dep.version, "16");
	assert.ok(!json.deps?.some?.(d => d.ecosystem === "runtime"), "a runtime is never a dependency");
	assert.ok(!(run.stdout + run.stderr).includes("unexpected network"));
	// The remediation plan attaches the change to the project of the version file's directory
	// (absolute in the scan, relative to the scanned root in the export, like every manifest).
	assert.deepEqual(eol.ruby.dep.manifestPaths, [".ruby-version", "Gemfile.lock"]);
	assert.deepEqual(eol.nodejs.dep.manifestPaths, [".nvmrc"]);
	assert.deepEqual(eol.rails.dep.manifestPaths, ["Gemfile.lock"]);

	// --fail-on eol: the declared runtimes and Rails fail the gate
	const gated = scan("--fail-on", "eol");
	assert.equal(gated.status, 1, gated.stdout + gated.stderr);
	assert.match(gated.stdout + gated.stderr, /--fail-on eol: 3 end-of-life component\(s\): /);
	for (const name of ["Ruby 2.7", "Ruby on Rails 6.1", "Node.js 16"]) assert.ok((gated.stdout + gated.stderr).includes(name), name);
	// and needs the end-of-life check
	const usage = scan("--no-eol", "--fail-on", "eol");
	assert.equal(usage.status, 2, usage.stdout + usage.stderr);
});
