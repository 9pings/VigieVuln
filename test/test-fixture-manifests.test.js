// Test fixtures are a test's sample projects (Magento's dev/tests/…/_files/…/composer.lock,
// Drupal's tests/fixtures/, PrestaShop's tests/Unit/Resources/): their manifests and lock
// files are not the project's dependencies. Every codec walk leaves them out, decided from
// the path relative to the scan root; the test suite's own manifests, examples and
// Resources outside tests stay read; --no-default-excludes, or scanning the fixture itself,
// reads them; the ignored-directories list names what was left out.
require("./helpers/isolated-cache")("test-fixture-manifests");
const { test } = require("node:test");
const assert = require("node:assert");
const fs = require("fs"); const os = require("os"); const path = require("path");
const { spawnSync } = require("node:child_process");
const { makeDirFilter, testFixtureDir, testFixtureOnPath, collectExcludedDirs } = require("../lib/inventory/path-filter");

function tmpTree(spec) {
	const root = fs.mkdtempSync(path.join(os.tmpdir(), "vv-fixtures-"));
	for (const [rel, content] of Object.entries(spec)) {
		const fp = path.join(root, rel);
		fs.mkdirSync(path.dirname(fp), { recursive: true });
		fs.writeFileSync(fp, content);
	}
	return root;
}

const pom = name => `<project><modelVersion>4.0.0</modelVersion><groupId>com.acme</groupId><artifactId>${name}-app</artifactId><version>1.0</version>` +
	`<dependencies><dependency><groupId>com.acme</groupId><artifactId>${name}</artifactId><version>1.0.0</version></dependency></dependencies></project>`;
const ECOSYSTEMS = [
	...require("./helpers/lock-ecosystems"),
	{ id: "maven", codec: require("../lib/codecs/maven.codec"), lock: "pom.xml", content: pom },
];

// Where a manifest is a test fixture, and where it is not.
const LEFT_OUT = {
	"tests/fixtures/app": "fixture-pkg",
	"dev/tests/integration/testsuite/Magento/Composer/_files/testFromClone": "files-pkg",
	"tests/Unit/Resources/composerLock": "resources-pkg",
	"src/Bundle/Tests/Fixtures/app": "upper-pkg",
	"spec/fixture": "spec-pkg",
	"ghost/test/utils/fixtures/themes/casper": "deep-pkg",
	"pkg/testdata": "testdata-pkg",
	"src/__fixtures__": "jest-pkg",
};
const KEPT = {
	".": "real-pkg",
	"tests": "suite-pkg",                       // the test suite's own tooling
	"tests/UI": "ui-pkg",
	"examples/demo": "example-pkg",             // an example is a project its reader runs
	"src/Bundle/Resources/assets": "bundle-pkg", // Resources outside tests
	"fixtures": "toplevel-pkg",                 // a fixtures directory outside tests
};
const spec = (eco, dirs) => Object.fromEntries(Object.entries(dirs).map(([dir, name]) => [path.posix.join(dir, eco.lock), eco.content(name)]));

async function collect(eco, root, opts = {}) {
	const res = await eco.codec.collect(root, { srcRoot: root, offline: true, scanJars: false, ...opts });
	return {
		names: [...new Set([...res.deps.values()].map(d => d.name))].sort(),
		files: [...new Set(res.parsedManifests)].map(f => path.relative(root, f).split(path.sep).join("/")).sort(),
		warnings: res.warnings || [],
	};
}

test("the rule: a fixture directory inside a test directory, or testdata / __fixtures__ anywhere", () => {
	for (const rel of ["tests/fixtures", "test/fixture", "dev/tests/integration/testsuite/A/_files", "tests/Unit/Resources",
		"src/test/resources", "src/Foo/Tests/Fixtures", "spec/fixtures", "specs/fixtures", "__tests__/__fixtures__", "a/test/b/c/fixtures",
		"testdata", "pkg/x/testdata", "src/__fixtures__", "tests/testdata"]) {
		assert.ok(testFixtureDir(rel), rel);
	}
	for (const rel of ["", "tests", "test", "tests/UI", "tests/e2e", "test/config-test", "fixtures", "src/fixtures", "_files",
		"src/Sylius/Bundle/AdminBundle/Resources", "src/main/resources", "examples", "example/demo", "documentation/examples",
		"tests/fixtures/app", "testing/fixtures", "contest/fixtures", "latest/fixtures"]) {
		assert.strictEqual(testFixtureDir(rel), null, rel);
	}
	assert.deepStrictEqual(testFixtureDir("dev/tests/a/_files"), { name: "_files", testDir: "tests" });
	assert.deepStrictEqual(testFixtureDir("pkg/testdata"), { name: "testdata", testDir: null });
	assert.deepStrictEqual(testFixtureOnPath("tests/fixtures/app/sub"), { dir: "tests/fixtures", name: "fixtures", testDir: "tests" });
	assert.strictEqual(testFixtureOnPath("tests/UI"), null);
});

test("makeDirFilter prunes test fixtures only when asked, and never without the default excludes", () => {
	const root = "/proj", abs = rel => path.join(root, rel);
	const seen = [];
	const skip = makeDirFilter({ srcRoot: root, testFixtures: true, onSkip: (a, reason) => seen.push(reason) });
	assert.strictEqual(skip(abs("tests/fixtures")), true);
	assert.strictEqual(skip(abs("tests/UI")), false);
	assert.deepStrictEqual(seen, [{ type: "test-fixture", name: "fixtures", testDir: "tests" }]);
	assert.strictEqual(makeDirFilter({ srcRoot: root })(abs("tests/fixtures")), false, "off unless asked");
	assert.strictEqual(makeDirFilter({ srcRoot: root, testFixtures: true, useDefaults: false })(abs("tests/fixtures")), false, "--no-default-excludes");
	// Judged below the scan root only: the root's own path does not count.
	assert.strictEqual(makeDirFilter({ srcRoot: abs("tests"), testFixtures: true })(abs("tests/fixtures")), false);
	// The user's glob names its own rule.
	const reasons = [];
	makeDirFilter({ srcRoot: root, testFixtures: true, excludePath: ["tests"], onSkip: (a, r) => reasons.push(r.type) })(abs("tests/fixtures"));
	assert.deepStrictEqual(reasons, ["exclude-path"]);
});

for (const eco of ECOSYSTEMS) {
	test(`${eco.id}: manifests in test fixtures are left out, the project's are read`, async () => {
		const root = tmpTree({ ...spec(eco, LEFT_OUT), ...spec(eco, KEPT) });
		try {
			const got = await collect(eco, root);
			assert.deepStrictEqual(got.names, Object.values(KEPT).sort());
			assert.deepStrictEqual(got.files, Object.keys(KEPT).map(d => path.posix.join(d, eco.lock)).sort());
			const fromFixtures = got.warnings.filter(w => w.manifestPath && testFixtureOnPath(path.relative(root, w.manifestPath).split(path.sep).join("/")));
			assert.deepStrictEqual(fromFixtures, []);

			const all = await collect(eco, root, { defaultExcludes: false });
			for (const name of [...Object.values(LEFT_OUT), ...Object.values(KEPT)]) assert.ok(all.names.includes(name), `--no-default-excludes reads ${name}`);

			// Scanning the fixture itself reads it.
			const own = path.join(root, "tests/fixtures/app");
			assert.deepStrictEqual((await collect(eco, own, { srcRoot: own })).names, ["fixture-pkg"]);
		} finally { fs.rmSync(root, { recursive: true, force: true }); }
	});
}

test("npm: package.json, yarn.lock and pnpm-lock.yaml of a fixture are all left out", async () => {
	const npm = ECOSYSTEMS.find(e => e.id === "npm");
	const root = tmpTree({
		"package-lock.json": npm.content("real-pkg"),
		"test/utils/fixtures/themes/casper/package.json": JSON.stringify({ name: "casper", dependencies: { "theme-dep": "1.0.0" } }),
		"test/fixtures/yarn/yarn.lock": `"yarn-dep@1.0.0":\n  version "1.0.0"\n`,
		"test/fixtures/pnpm/pnpm-lock.yaml": "lockfileVersion: '9.0'\npackages:\n  pnpm-dep@1.0.0: {}\n",
	});
	try {
		const got = await collect(npm, root);
		assert.deepStrictEqual(got.files, ["package-lock.json"]);
		assert.deepStrictEqual(got.names, ["real-pkg"]);
	} finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test("detection: a codec is not selected for the manifests of test fixtures alone", async () => {
	const { detectCodecs } = require("../lib/codecs");
	const ids = async (root, opts = {}) => (await detectCodecs(root, opts)).map(c => c.id).filter(id => id !== "binary").sort();
	const tree = {};
	for (const eco of ECOSYSTEMS) tree[`tests/fixtures/${eco.id}/${eco.lock}`] = eco.content("fixture-pkg");
	const root = tmpTree(tree);
	try {
		assert.deepStrictEqual(await ids(root), []);
		assert.deepStrictEqual(await ids(root, { defaultExcludes: false }), ECOSYSTEMS.map(e => e.id).sort());
	} finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test("ignored-directories list: a fixture directory is listed with the manifests left out, one without any is not", () => {
	const root = tmpTree({
		"composer.lock": "{}",
		"tests/fixtures/app/composer.lock": "{}",
		"tests/fixtures/app/composer.json": "{}",
		"tests/fixtures/app/vendor/x/composer.json": "{}",            // inside a package store: never read
		"tests/fixtures/data.json": "{}",
		"dev/tests/a/_files/only-data/file.txt": "",                   // no manifest: nothing left out
		"src/__fixtures__/web/package.json": "{}",
		"src/__fixtures__/svc/app.csproj": "<Project/>",
		"spec/fixtures/many/a/Gemfile.lock": "", "spec/fixtures/many/b/Gemfile.lock": "", "spec/fixtures/many/c/Gemfile.lock": "",
		"spec/fixtures/many/d/Gemfile.lock": "", "spec/fixtures/many/e/Gemfile.lock": "", "spec/fixtures/many/f/Gemfile.lock": "",
		"spec/fixtures/many/g/Gemfile.lock": "",
		"tests/e2e/package.json": "{}",                                // the suite's own: read, not listed
	});
	const manifestNames = ["composer.json", "composer.lock", "package.json", "Gemfile.lock", "*.csproj"];
	try {
		const listed = collectExcludedDirs({ srcRoot: root, manifestNames });
		// The other file scans walk a fixture: a package store inside it is still listed, as before.
		assert.deepStrictEqual(listed.map(e => [e.dir, e.type]), [
			["spec/fixtures", "test-fixture"], ["src/__fixtures__", "test-fixture"], ["tests/fixtures", "test-fixture"],
			["tests/fixtures/app/vendor", "default"]]);
		assert.deepStrictEqual(collectExcludedDirs({ srcRoot: root }), [{ dir: "tests/fixtures/app/vendor", type: "default", reason: "default-exclude (vendor)" }]);
		const byDir = Object.fromEntries(listed.map(e => [e.dir, e]));
		assert.deepStrictEqual(byDir["tests/fixtures"].manifests, ["tests/fixtures/app/composer.json", "tests/fixtures/app/composer.lock"]);
		assert.strictEqual(byDir["tests/fixtures"].reason, "test fixture (fixtures in tests); manifests not read: app/composer.json, app/composer.lock");
		assert.strictEqual(byDir["src/__fixtures__"].reason, "test fixture (__fixtures__); manifests not read: svc/app.csproj, web/package.json");
		assert.strictEqual(byDir["spec/fixtures"].manifests.length, 7);
		assert.match(byDir["spec/fixtures"].reason, /manifests not read: many\/a\/Gemfile\.lock, .*many\/e\/Gemfile\.lock and 2 more$/);
		// Without the codecs' manifest names, or under --no-default-excludes, no fixture row.
		assert.deepStrictEqual(collectExcludedDirs({ srcRoot: root }).filter(e => e.type === "test-fixture"), []);
		assert.deepStrictEqual(collectExcludedDirs({ srcRoot: root, manifestNames, defaultExcludes: false }).filter(e => e.type === "test-fixture"), []);
		// A directory the user excluded keeps the user's rule.
		// A fixture inside a fixture is named once, by the outer one.
		fs.mkdirSync(path.join(root, "tests/fixtures/app/test/fixtures"), { recursive: true });
		fs.writeFileSync(path.join(root, "tests/fixtures/app/test/fixtures/package.json"), "{}");
		assert.deepStrictEqual(collectExcludedDirs({ srcRoot: root, manifestNames }).find(e => e.dir === "tests/fixtures").manifests,
			["tests/fixtures/app/composer.json", "tests/fixtures/app/composer.lock", "tests/fixtures/app/test/fixtures/package.json"]);
		assert.ok(!collectExcludedDirs({ srcRoot: root, manifestNames }).some(e => e.dir === "tests/fixtures/app/test/fixtures"));
		assert.deepStrictEqual(collectExcludedDirs({ srcRoot: root, manifestNames, excludePath: ["tests"] }).map(e => e.dir + " " + e.type),
			["spec/fixtures test-fixture", "src/__fixtures__ test-fixture", "tests exclude-path"]);
	} finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test("cleaned tree: the manifests of test fixtures are not copied", async () => {
	const { copyEcosystemManifests } = require("../lib/inventory/manifest-copy");
	const src = tmpTree({ "package-lock.json": "{}", "tests/fixtures/app/package-lock.json": "{}", "tests/package.json": "{}" });
	const tgt = fs.mkdtempSync(path.join(os.tmpdir(), "vv-fixtures-tgt-"));
	try {
		const rel = r => r.files.map(f => f.split(path.sep).join("/")).sort();
		assert.deepStrictEqual(rel(await copyEcosystemManifests(src, tgt)), ["package-lock.json", "tests/package.json"]);
		assert.deepStrictEqual(rel(await copyEcosystemManifests(src, tgt, { defaultExcludes: false })),
			["package-lock.json", "tests/fixtures/app/package-lock.json", "tests/package.json"]);
	} finally { fs.rmSync(src, { recursive: true, force: true }); fs.rmSync(tgt, { recursive: true, force: true }); }
});

test("CLI: a fixture lock adds no component and no warning; the report names it as left out, not as incomplete", t => {
	const root = fs.mkdtempSync(path.join(os.tmpdir(), "vv-fixtures-cli-"));
	t.after(() => fs.rmSync(root, { recursive: true, force: true }));
	const src = path.join(root, "project"), home = path.join(root, "home");
	const composer = ECOSYSTEMS.find(e => e.id === "composer");
	for (const [rel, name] of [["composer.lock", "root-pkg"], ["tests/fixtures/app/composer.lock", "fixture-pkg"]]) {
		fs.mkdirSync(path.dirname(path.join(src, rel)), { recursive: true });
		fs.writeFileSync(path.join(src, rel), composer.content(name));
	}
	const hook = path.join(root, "hook.cjs");
	fs.writeFileSync(hook, `
require('node:os').homedir = () => process.env.FIXTURES_TEST_HOME;
globalThis.fetch = async () => { throw Error('Unexpected network request'); };
`);
	// Cached consultations: the offline scan has an assessing advisory source for both packages.
	const store = require("../lib/advisories/store").openAdvisoryStore({ cacheDir: path.join(home, ".vigie-vuln") });
	store.commit({ queries: ["root-pkg", "fixture-pkg"].map(name => ({ source: "osv", ecosystem: "Packagist", name: `acme/${name}`,
		version: "1.0.0", ids: [], complete: true, fetchedAt: Date.now() })),
		coverages: [{ source: "cveproject", ecosystem: "*", complete: true, fetchedAt: Date.now() }] });
	store.close();
	const scan = (extra = []) => {
		const out = fs.mkdtempSync(path.join(root, "report-"));
		const proc = spawnSync(process.execPath, ["--require", hook, path.resolve(__dirname, "../vigievuln.js"),
			"scan", src, "--offline", "--cve-offline", "--no-osv-db", "--retries", "0",
			"-d", "nvd,euvd,eol,epss,kev,certfr,retire,gcve,nvd-mirror,binaries,certs,hidden-text,all-libs,packagist-audit",
			"--report-json", "--report-html", "--report-html-legacy", "-o", out, ...extra],
			{ cwd: root, env: { ...process.env, FIXTURES_TEST_HOME: home }, encoding: "utf8", timeout: 60000 });
		assert.ifError(proc.error);
		const json = path.join(out, "findings.json"), html = path.join(out, "cve-report.html");
		assert.ok(fs.existsSync(json), proc.stdout + proc.stderr);
		return { doc: JSON.parse(fs.readFileSync(json, "utf8")), html: fs.readFileSync(html, "utf8") };
	};
	const read = scan();
	assert.strictEqual(read.doc.summary.dependencies, 1);
	assert.deepStrictEqual(read.doc.excludedDirs, [{ dir: "tests/fixtures", type: "test-fixture",
		manifests: ["tests/fixtures/app/composer.lock"], reason: "test fixture (fixtures in tests); manifests not read: app/composer.lock" }]);
	assert.strictEqual(read.doc.summary.scanReliable, true, "a left-out fixture is not incompleteness");
	assert.ok(!(read.doc.warnings || []).some(w => /fixtures/.test(JSON.stringify(w))), JSON.stringify(read.doc.warnings));
	assert.match(read.html, /test fixture \(fixtures in tests\); manifests not read: app\/composer\.lock/);
	assert.match(read.html, /<strong>1<\/strong> test fixture directories/);
	assert.doesNotMatch(read.html, /tests\/fixtures\/app\/composer\.lock/, "not among the descriptors read");

	const all = scan(["--no-default-excludes"]);
	assert.strictEqual(all.doc.summary.dependencies, 2);
	assert.deepStrictEqual(all.doc.excludedDirs, []);
	assert.match(all.html, /tests\/fixtures\/app\/composer\.lock/, "among the descriptors read");
});
