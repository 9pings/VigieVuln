// A lock file sitting directly in a directory pruned as build output or scratch space
// (tools/build/composer.lock, a Go module's go.mod and go.sum) is a manifest: it is read. Nothing else in that directory is,
// nor a lock deeper in it, nor one inside a package store, nor one the user excluded; a
// byte-identical copy of a lock read elsewhere is read once.
require("./helpers/isolated-cache")("lock-in-excluded-directory");
const { test } = require("node:test");
const assert = require("node:assert");
const fs = require("fs"); const os = require("os"); const path = require("path");
const { spawnSync } = require("node:child_process");

const FIXTURES = path.join(__dirname, "fixtures");
const fixture = rel => fs.readFileSync(path.join(FIXTURES, rel), "utf8");

function tmpTree(spec) {
	const root = fs.mkdtempSync(path.join(os.tmpdir(), "vv-lockdir-"));
	for (const [rel, content] of Object.entries(spec)) {
		const fp = path.join(root, rel);
		fs.mkdirSync(path.dirname(fp), { recursive: true });
		fs.writeFileSync(fp, content);
	}
	return root;
}

// One entry per ecosystem: a lock file declaring a single package `name`, the directory
// names of build output its walker prunes, a package store it prunes, and a manifest that
// is not a lock (read in an ordinary directory, never in a pruned one).
const ECOSYSTEMS = [
	{
		id: "composer", codec: require("../lib/codecs/composer.codec"), lock: "composer.lock",
		content: name => JSON.stringify({ packages: [{ name: `acme/${name}`, version: "1.0.0" }], "packages-dev": [] }),
		pruned: ["build", "dist", "out", "target"], stores: ["node_modules", "vendor"],
		other: ["composer.json", JSON.stringify({ name: "acme/alone", require: { "acme/alone-dep": "1.0.0" } })],
	},
	{
		id: "npm", codec: require("../lib/codecs/npm.codec"), lock: "package-lock.json",
		content: name => JSON.stringify({ name: "app", lockfileVersion: 3, packages: { "": { name: "app" }, [`node_modules/${name}`]: { version: "1.0.0" } } }),
		pruned: ["build", "dist", "out", "target", "coverage"], stores: ["node_modules", "bower_components"],
		other: ["package.json", JSON.stringify({ name: "alone", dependencies: { "alone-dep": "1.0.0" } })],
	},
	{
		id: "ruby", codec: require("../lib/codecs/ruby.codec"), lock: "Gemfile.lock",
		content: name => `GEM\n  remote: https://rubygems.org/\n  specs:\n    ${name} (1.0.0)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  ${name}\n`,
		pruned: ["build", "dist", "out", "target", "tmp"], stores: ["node_modules", "vendor"],
		other: null,
	},
	{
		id: "pypi", codec: require("../lib/codecs/pypi.codec"), lock: "poetry.lock",
		content: name => `[[package]]\nname = "${name}"\nversion = "1.0.0"\n`,
		pruned: ["build", "dist", "out", "target"], stores: ["node_modules", "site-packages"],
		other: ["requirements.txt", "alone-dep==1.0.0\n"],
	},
	{
		id: "cargo", codec: require("../lib/codecs/cargo.codec"), lock: "Cargo.lock",
		content: name => `version = 4\n\n[[package]]\nname = "${name}"\nversion = "1.0.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "${"a".repeat(64)}"\n`,
		pruned: ["dist", "out", "target"], stores: ["node_modules", "vendor"],
		other: ["Cargo.toml", `[package]\nname = "alone"\nversion = "0.1.0"\n\n[dependencies]\nalone-dep = "=1.0.0"\n`],
	},
	{
		id: "go", codec: require("../lib/codecs/go.codec"), lock: "go.mod",
		content: name => `module example.com/app\n\ngo 1.22\n\nrequire ${name} v1.0.0\n`,
		pruned: ["build", "dist", "out", "target"], stores: ["node_modules", "vendor"],
		other: null,
	},
	{
		id: "nuget", codec: require("../lib/codecs/nuget.codec"), lock: "packages.lock.json",
		content: name => JSON.stringify({ version: 1, dependencies: { "net8.0": { [name]: { type: "Direct", requested: "[1.0.0, )", resolved: "1.0.0" } } } }),
		pruned: ["build", "dist", "out", "bin", "obj", "target"], stores: ["node_modules", "packages"],
		other: ["app.csproj", `<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="alone-dep" Version="1.0.0" /></ItemGroup></Project>`],
	},
	{
		id: "gradle", codec: require("../lib/codecs/gradle.codec"), lock: "gradle.lockfile",
		content: name => `# Gradle lockfile\ncom.acme:${name}:1.0.0=compileClasspath,runtimeClasspath\nempty=\n`,
		pruned: ["build", "dist", "out", "target", "bin"], stores: ["node_modules", ".gradle"],
		other: ["build.gradle", "dependencies {\n  implementation 'com.acme:alone-dep:1.0.0'\n}\n"],
	},
	{
		id: "cpp", codec: require("../lib/codecs/cpp.codec"), lock: "conan.lock",
		content: name => JSON.stringify({ version: "0.5", requires: [`${name}/1.0.0`], build_requires: [], python_requires: [] }),
		pruned: ["build", "dist", "out", "target"], stores: ["node_modules", "vendor"],
		other: ["conanfile.txt", "[requires]\nalone-dep/1.0.0\n"],
	},
];

async function collect(eco, root, opts = {}) {
	const res = await eco.codec.collect(root, { srcRoot: root, ...opts });
	return {
		names: new Set([...res.deps.values()].map(d => d.name)),
		files: [...new Set(res.parsedManifests)].map(f => path.relative(root, f).split(path.sep).join("/")).sort(),
		deps: res.deps,
	};
}

for (const eco of ECOSYSTEMS) {
	const dir = eco.pruned[0];   // the build-output name used in the fixtures below

	test(`${eco.id}: a lock directly in a pruned build directory is read, nothing else there is`, async () => {
		const spec = {
			[eco.lock]: eco.content("root-pkg"),
			[`tools/${dir}/${eco.lock}`]: eco.content("tooling-pkg"),
			// deeper than one level in a pruned directory
			[`${dir}/deep/${eco.lock}`]: eco.content("deep-pkg"),
			[`tools/${dir}/sub/${eco.lock}`]: eco.content("sub-pkg"),
		};
		// inside a package store, also when a build directory sits in it
		for (const store of eco.stores) {
			spec[`${store}/x/${eco.lock}`] = eco.content(`${store}-pkg`);
			spec[`${store}/x/${dir}/${eco.lock}`] = eco.content(`${store}-build-pkg`);
		}
		// a pruned directory holding a manifest but no lock
		if (eco.other) spec[`alone/${dir}/${eco.other[0]}`] = eco.other[1];
		const root = tmpTree(spec);
		const got = await collect(eco, root);
		assert.ok(got.names.has("tooling-pkg"), "the lock of tools/<build dir> gives its components");
		assert.ok(got.names.has("root-pkg"));
		assert.deepStrictEqual(got.files, [eco.lock, `tools/${dir}/${eco.lock}`].sort());
		assert.deepStrictEqual([...got.names].sort(), ["root-pkg", "tooling-pkg"]);
		fs.rmSync(root, { recursive: true, force: true });
	});

	test(`${eco.id}: every build-output name its walker prunes keeps its lock file`, async () => {
		const spec = {};
		for (const name of eco.pruned) spec[`tools/${name}/${eco.lock}`] = eco.content(`${name}-pkg`);
		const root = tmpTree(spec);
		const got = await collect(eco, root);
		assert.deepStrictEqual([...got.names].sort(), eco.pruned.map(name => `${name}-pkg`).sort());
		assert.deepStrictEqual(got.files, eco.pruned.map(name => `tools/${name}/${eco.lock}`).sort());
		fs.rmSync(root, { recursive: true, force: true });
	});

	test(`${eco.id}: --exclude-path on the directory leaves its lock unread`, async () => {
		const root = tmpTree({
			[`tools/${dir}/${eco.lock}`]: eco.content("tooling-pkg"),
			[`other/${dir}/${eco.lock}`]: eco.content("other-pkg"),
		});
		const all = await collect(eco, root);
		assert.deepStrictEqual([...all.names].sort(), ["other-pkg", "tooling-pkg"]);
		for (const glob of [`tools/${dir}`, `tools/${dir}/**`, "tools", `**/tools/**`]) {
			const got = await collect(eco, root, { excludePath: [glob] });
			assert.deepStrictEqual([...got.names], ["other-pkg"], `excluded by ${glob}`);
			assert.deepStrictEqual(got.files, [`other/${dir}/${eco.lock}`]);
		}
		const none = await collect(eco, root, { excludePath: [`**/${dir}`] });
		assert.strictEqual(none.names.size, 0, "a glob matching the directory at any depth excludes both");
		fs.rmSync(root, { recursive: true, force: true });
	});

	test(`${eco.id}: an identical copy of a lock is read once`, async () => {
		const root = tmpTree({
			[eco.lock]: eco.content("root-pkg"),
			[`${dir}/${eco.lock}`]: eco.content("root-pkg"),              // copy of the root lock
			[`tools/${dir}/${eco.lock}`]: eco.content("tooling-pkg"),
			[`tools/${eco.pruned[1]}/${eco.lock}`]: eco.content("tooling-pkg"),   // copy of another kept lock
		});
		const got = await collect(eco, root);
		const keptOnce = [`tools/${dir}/${eco.lock}`, `tools/${eco.pruned[1]}/${eco.lock}`].sort()[0];
		assert.deepStrictEqual(got.files, [eco.lock, keptOnce].sort());
		assert.deepStrictEqual([...got.names].sort(), ["root-pkg", "tooling-pkg"]);
		const rootPkg = [...got.deps.values()].find(d => d.name === "root-pkg");
		assert.deepStrictEqual(rootPkg.manifestPaths.map(f => path.relative(root, f)), [eco.lock], "the copy is not a second manifest of the component");
		fs.rmSync(root, { recursive: true, force: true });
	});

	test(`${eco.id}: --no-default-excludes walks the directory as before`, async () => {
		const root = tmpTree({
			[eco.lock]: eco.content("root-pkg"),
			[`${dir}/${eco.lock}`]: eco.content("root-pkg"),
			[`${dir}/deep/${eco.lock}`]: eco.content("deep-pkg"),
		});
		const got = await collect(eco, root, { defaultExcludes: false });
		assert.deepStrictEqual(got.files, [eco.lock, `${dir}/${eco.lock}`, `${dir}/deep/${eco.lock}`].sort());
		assert.deepStrictEqual([...got.names].sort(), ["deep-pkg", "root-pkg"]);
		fs.rmSync(root, { recursive: true, force: true });
	});
}

test("composer: composer.json beside the kept lock is read with it", async () => {
	const eco = ECOSYSTEMS.find(e => e.id === "composer");
	const root = tmpTree({
		"tools/build/composer.json": fixture("php-app/composer.json"),
		"tools/build/composer.lock": fixture("php-app/composer.lock"),
	});
	const got = await collect(eco, root);
	assert.deepStrictEqual(got.files, ["tools/build/composer.json", "tools/build/composer.lock"]);
	const guzzle = [...got.deps.values()].find(d => d.name === "guzzle");
	assert.strictEqual(guzzle.occurrences[0].managerRelation, "direct", "directness comes from composer.json");
	fs.rmSync(root, { recursive: true, force: true });
});

test("npm: yarn.lock and pnpm-lock.yaml in a pruned build directory are read with package.json beside them", async () => {
	const eco = ECOSYSTEMS.find(e => e.id === "npm");
	const root = tmpTree({
		"tools/build/package.json": fixture("yarn-berry/package.json"),
		"tools/build/yarn.lock": fixture("yarn-berry/yarn.lock"),
		"tools/dist/package.json": fixture("pnpm-v9/package.json"),
		"tools/dist/pnpm-lock.yaml": fixture("pnpm-v9/pnpm-lock.yaml"),
		"tools/out/package.json": JSON.stringify({ name: "no-lock", dependencies: { "no-lock-dep": "1.0.0" } }),
	});
	const got = await collect(eco, root);
	assert.deepStrictEqual(got.files, ["tools/build/package.json", "tools/build/yarn.lock", "tools/dist/package.json", "tools/dist/pnpm-lock.yaml"]);
	const expected = async rel => (await collect(eco, path.join(FIXTURES, rel))).names;
	assert.deepStrictEqual([...got.names].sort(), [...new Set([...await expected("yarn-berry"), ...await expected("pnpm-v9")])].sort());
	assert.ok(got.names.size > 2);
	fs.rmSync(root, { recursive: true, force: true });
});

test("pypi: Pipfile.lock, uv.lock and pdm.lock in a pruned build directory are read", async () => {
	const eco = ECOSYSTEMS.find(e => e.id === "pypi");
	const root = tmpTree({
		"tools/build/Pipfile.lock": fixture("python-pipenv/Pipfile.lock"),
		"tools/dist/uv.lock": fixture("python-uv/uv.lock"),
		"tools/out/pdm.lock": eco.content("pdm-pkg"),
		// requirements files beside a kept lock are not read, as in an ordinary directory
		"tools/out/requirements.txt": "unread-pkg==1.0.0\n",
	});
	const got = await collect(eco, root);
	assert.deepStrictEqual(got.files, ["tools/build/Pipfile.lock", "tools/dist/uv.lock", "tools/out/pdm.lock"]);
	assert.ok(got.names.has("pdm-pkg"));
	assert.ok(!got.names.has("unread-pkg"));
	const expected = async rel => (await collect(eco, path.join(FIXTURES, rel))).names;
	for (const name of [...await expected("python-pipenv"), ...await expected("python-uv")]) assert.ok(got.names.has(name), name);
	fs.rmSync(root, { recursive: true, force: true });
});

test("cargo: Cargo.toml beside the kept lock is read with it", async () => {
	const eco = ECOSYSTEMS.find(e => e.id === "cargo");
	const root = tmpTree({
		"tools/dist/Cargo.toml": fixture("cargo-v4/Cargo.toml"),
		"tools/dist/Cargo.lock": fixture("cargo-v4/Cargo.lock"),
	});
	const got = await collect(eco, root);
	assert.deepStrictEqual(got.files, ["tools/dist/Cargo.lock", "tools/dist/Cargo.toml"]);
	const serde = [...got.deps.values()].find(d => d.name === "serde");
	assert.strictEqual(serde.isDev, true, "the scope comes from Cargo.toml");
	fs.rmSync(root, { recursive: true, force: true });
});

// Detection prunes dist, out, target and coverage for every codec: a project whose only
// file of an ecosystem is a lock in such a directory must still get that codec.
test("detection: a lock file alone in a pruned build directory still selects its codec", async () => {
	const { detectCodecs } = require("../lib/codecs");
	const ids = async (root, opts = {}) => (await detectCodecs(root, opts)).map(c => c.id).sort();
	const spec = {};
	for (const eco of ECOSYSTEMS) spec[`tools/${eco.id}/dist/${eco.lock}`] = eco.content("tooling-pkg");
	const root = tmpTree(spec);
	assert.deepStrictEqual(await ids(root), ECOSYSTEMS.map(e => e.id).sort());
	assert.deepStrictEqual(await ids(root, { excludePath: ["**/dist"] }), [], "the user's exclusion wins");
	fs.rmSync(root, { recursive: true, force: true });

	// Not a lock, deeper than one level, or inside a package store: still no codec.
	const other = {};
	for (const eco of ECOSYSTEMS) {
		other[`tools/${eco.id}/dist/deep/${eco.lock}`] = eco.content("deep-pkg");
		other[`node_modules/${eco.id}/dist/${eco.lock}`] = eco.content("store-pkg");
		if (eco.other) other[`tools/${eco.id}/dist/${eco.other[0]}`] = eco.other[1];
	}
	const quiet = tmpTree(other);
	assert.deepStrictEqual(await ids(quiet), []);
	fs.rmSync(quiet, { recursive: true, force: true });
});

test("ignored-directories list: a pruned directory whose lock file was read says so", () => {
	const { collectExcludedDirs } = require("../lib/inventory/path-filter");
	const root = tmpTree({
		"tools/build/composer.lock": "{}", "tools/build/yarn.lock": "", "tools/dist/composer.lock": "{}",
		"vendor/x/composer.lock": "{}", "src/a.php": "",
	});
	const lockFilesRead = ["composer.lock", "tools/build/composer.lock", "tools/build/yarn.lock", "vendor/composer.lock"].map(f => path.join(root, f));
	assert.deepStrictEqual(collectExcludedDirs({ srcRoot: root, lockFilesRead }), [
		{ dir: "tools/build", type: "default", reason: "default-exclude (build); lock file read: composer.lock, yarn.lock" },
		{ dir: "tools/dist", type: "default", reason: "default-exclude (dist)" },
		// a package store never has its lock read: nothing is said about it
		{ dir: "vendor", type: "default", reason: "default-exclude (vendor)" },
	]);
	assert.deepStrictEqual(collectExcludedDirs({ srcRoot: root }).map(e => e.reason),
		["default-exclude (build)", "default-exclude (dist)", "default-exclude (vendor)"]);
	fs.rmSync(root, { recursive: true, force: true });
});

test("CLI: the lock of tools/build is inventoried and the report says the directory's lock was read", t => {
	const root = fs.mkdtempSync(path.join(os.tmpdir(), "vv-lockdir-cli-"));
	t.after(() => fs.rmSync(root, { recursive: true, force: true }));
	const src = path.join(root, "project"), home = path.join(root, "home");
	const composer = ECOSYSTEMS.find(e => e.id === "composer");
	for (const [rel, name] of [["composer.lock", "root-pkg"], ["tools/build/composer.lock", "tooling-pkg"],
		["tools/build/sub/composer.lock", "sub-pkg"], ["vendor/x/composer.lock", "vendor-pkg"]]) {
		fs.mkdirSync(path.dirname(path.join(src, rel)), { recursive: true });
		fs.writeFileSync(path.join(src, rel), composer.content(name));
	}
	const hook = path.join(root, "hook.cjs");
	fs.writeFileSync(hook, `
require('node:os').homedir = () => process.env.LOCKDIR_TEST_HOME;
globalThis.fetch = async () => { throw Error('Unexpected network request'); };
`);
	// Cached consultations: the offline scan has an assessing advisory source for both packages.
	const store = require("../lib/advisories/store").openAdvisoryStore({ cacheDir: path.join(home, ".vigie-vuln") });
	store.commit({ queries: ["root-pkg", "tooling-pkg"].map(name => ({ source: "osv", ecosystem: "Packagist", name: `acme/${name}`,
		version: "1.0.0", ids: [], complete: true, fetchedAt: Date.now() })),
		coverages: [{ source: "cveproject", ecosystem: "*", complete: true, fetchedAt: Date.now() }] });
	store.close();
	const scan = (extra = []) => {
		const out = fs.mkdtempSync(path.join(root, "report-"));
		const proc = spawnSync(process.execPath, ["--require", hook, path.resolve(__dirname, "../vigievuln.js"),
			"scan", src, "--offline", "--cve-offline", "--no-osv-db", "--retries", "0",
			"-d", "nvd,euvd,eol,epss,kev,certfr,retire,gcve,nvd-mirror,binaries,certs,hidden-text,all-libs",
			"--report-json", "--report-html", "-o", out, ...extra],
			{ cwd: root, env: { ...process.env, LOCKDIR_TEST_HOME: home }, encoding: "utf8", timeout: 60000 });
		assert.ifError(proc.error);
		const json = path.join(out, "findings.json"), html = path.join(out, "cve-report.html");
		assert.ok(fs.existsSync(json), proc.stdout + proc.stderr);
		return { doc: JSON.parse(fs.readFileSync(json, "utf8")), html: fs.readFileSync(html, "utf8") };
	};
	const read = scan();
	assert.strictEqual(read.doc.summary.dependencies, 2);
	assert.deepStrictEqual(read.doc.excludedDirs, [
		{ dir: "tools/build", type: "default", reason: "default-exclude (build); lock file read: composer.lock" },
		{ dir: "vendor", type: "default", reason: "default-exclude (vendor)" },
	]);
	assert.match(read.html, /tooling-pkg/);
	assert.match(read.html, /default-exclude \(build\); lock file read: composer\.lock/);
	assert.doesNotMatch(read.html, /sub-pkg|vendor-pkg/);

	const excluded = scan(["--exclude-path", "tools/build"]);
	assert.strictEqual(excluded.doc.summary.dependencies, 1);
	assert.deepStrictEqual(excluded.doc.excludedDirs.map(e => e.reason), ["default-exclude (build)", "default-exclude (vendor)"]);
	assert.doesNotMatch(excluded.html, /tooling-pkg|lock file read/);
});

test("go: go.mod and go.sum of a pruned build directory are read as the codec reads them; its vendor tree is not", async () => {
	const eco = ECOSYSTEMS.find(e => e.id === "go");
	const copy = (from, to) => Object.fromEntries(fs.readdirSync(path.join(FIXTURES, from), { recursive: true })
		.filter(rel => fs.statSync(path.join(FIXTURES, from, rel)).isFile()).map(rel => [`${to}/${rel}`, fixture(`${from}/${rel}`)]));
	const old = `module example.com/old\n\ngo 1.16\n\nrequire direct-pkg v1.0.0\n`;
	const root = tmpTree({
		...copy("go-chains", "tools/build"),
		"tools/dist/go.mod": old, "tools/dist/go.sum": "sum-only-pkg v1.2.0 h1:x=\nsum-only-pkg v1.2.0/go.mod h1:y=\n",
		"tools/out/go.sum": "alone-pkg v2.0.0 h1:x=\n",
	});
	const got = await collect(eco, root);
	assert.deepStrictEqual(got.files, ["tools/build/go.mod", "tools/dist/go.mod", "tools/dist/go.sum", "tools/out/go.sum"]);
	for (const name of ["direct-pkg", "sum-only-pkg", "alone-pkg"]) assert.ok(got.names.has(name), name);
	// The module of go-chains has the same components as in an ordinary directory, without the chains that only its
	// vendored imports prove.
	const plain = await collect(eco, path.join(FIXTURES, "go-chains"));
	for (const name of plain.names) assert.ok(got.names.has(name), name);
	const viaVendor = [...plain.deps.values()].filter(d => d.via);
	assert.ok(viaVendor.length, "the fixture's vendored imports prove chains");
	for (const dep of viaVendor) assert.strictEqual(got.deps.get(dep.coordKey)?.via, undefined, dep.name);
	fs.rmSync(root, { recursive: true, force: true });
});

test("nuget: neither the project file nor the restore graph beside a kept lock is read", async () => {
	const eco = ECOSYSTEMS.find(e => e.id === "nuget");
	const root = tmpTree({
		"tools/build/packages.lock.json": eco.content("tooling-pkg"),
		"tools/build/app.csproj": eco.other[1],
		"tools/build/project.assets.json": "{ not read",
		"tools/build/obj/project.assets.json": "{ not read",
	});
	const got = await collect(eco, root);
	assert.deepStrictEqual(got.files, ["tools/build/packages.lock.json"]);
	assert.deepStrictEqual([...got.names], ["tooling-pkg"]);
	fs.rmSync(root, { recursive: true, force: true });
});

test("gradle: a kept lockfile is read without the build script beside it; directness stays unknown", async () => {
	const eco = ECOSYSTEMS.find(e => e.id === "gradle");
	const root = tmpTree({
		"tools/build/gradle.lockfile": fixture("gradle-groovy-lockfile/gradle.lockfile"),
		"tools/build/build.gradle": fixture("gradle-groovy-lockfile/build.gradle"),
	});
	const got = await collect(eco, root);
	assert.deepStrictEqual(got.files, ["tools/build/gradle.lockfile"]);
	const plain = await collect(eco, path.join(FIXTURES, "gradle-groovy-lockfile"));
	const locked = name => [...got.deps.values()].find(d => d.name === name);
	for (const dep of plain.deps.values()) {
		if (!dep.manifestPaths.some(f => f.endsWith("gradle.lockfile"))) continue;
		assert.deepStrictEqual(locked(dep.name)?.versions, dep.versions, dep.name);
		assert.deepStrictEqual(Object.values(locked(dep.name).versionRelations).flat(), ["unknown"], dep.name);
	}
	fs.rmSync(root, { recursive: true, force: true });
});
