const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs"), os = require("node:os"), path = require("node:path");
const { execFileSync } = require("node:child_process");

// A package every registry answers 404 for is private: its advisory discovery does not wait for
// public sources. That answer must be saved like any other, or an offline replay of the same
// project asks OSV and Packagist about it and reports their missing answers as a failure.
const cases = [
	["pypi", "lib/codecs/pypi/registry", "checkPypiRegistryDeps"],
	["composer", "lib/codecs/composer/registry", "checkComposerRegistryDeps"],
	["nuget", "lib/codecs/nuget/registry", "checkNugetRegistryDeps"],
	["ruby", "lib/codecs/ruby/registry", "checkRubyRegistryDeps"],
	["go", "lib/codecs/go/registry", "checkGoRegistryDeps"],
];

for (const spec of cases) {
	test(`${spec[0]}: a package absent from every registry stays private in an offline replay`, t => {
		const root = fs.mkdtempSync(path.join(os.tmpdir(), "vv-registry-absent-"));
		t.after(() => fs.rmSync(root, { recursive: true, force: true }));
		// Each module captures homedir at load time; isolate it in a child.
		execFileSync(process.execPath, ["-e", `
const path = require("node:path"), assert = require("node:assert/strict");
require("node:os").homedir = () => process.argv[2];
const [eco, mod, method] = JSON.parse(process.argv[1]);
const check = require(path.resolve(mod))[method];
const dep = { ecosystem: eco, name: eco === "go" ? "example.com/internal/demo" : "internal-demo", artifactId: "internal-demo",
	version: "1.0.0", scope: "compile", namespace: eco === "composer" ? "acme" : "" };
const deps = new Map([["demo", dep]]);
let calls = 0;
globalThis.fetch = async () => { calls++; return new Response("not found", { status: 404 }); };
(async () => {
	const online = await check(deps, { offline: false });
	assert.ok(calls > 0);
	assert.deepEqual(online.private.map(p => p.dep.version), ["1.0.0"], "every registry answered 404: private");
	calls = 0;
	const offline = await check(deps, { offline: true });
	assert.equal(calls, 0);
	assert.deepEqual(offline.private.map(p => p.dep.version), ["1.0.0"], "the saved answer is replayed offline");
	// A transient failure is not an answer and is never saved as one.
	require("./lib/cache/repository").createCacheRepository(require("./lib/cache/directory").getCacheDir()).db.exec("DELETE FROM cache_entries WHERE namespace='auxiliary'");
	globalThis.fetch = async () => new Response("busy", { status: 503 });
	const failed = await check(deps, { offline: false, registries: [] });
	assert.deepEqual(failed.private, []);
	const replay = await check(deps, { offline: true });
	assert.deepEqual(replay.private, [], "an unanswered lookup does not become private offline");
})().catch(error => { console.error(error); process.exitCode = 1; });
`, JSON.stringify(spec), root], { cwd: path.resolve(__dirname, ".."), encoding: "utf8", env: { ...process.env, HOME: root, USERPROFILE: root } });
	});
}
