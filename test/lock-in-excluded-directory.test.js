// A lock file sitting directly in a directory pruned as build output or scratch space
// (tools/build/composer.lock) is a manifest: it is read. Nothing else in that directory is,
// nor a lock deeper in it, nor one inside a package store, nor one the user excluded; a
// byte-identical copy of a lock read elsewhere is read once.
const { test } = require("node:test");
const assert = require("node:assert");
const fs = require("fs"); const os = require("os"); const path = require("path");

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
