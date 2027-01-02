const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs"), os = require("node:os"), path = require("node:path");
const { execFileSync } = require("node:child_process");

const cases = [
	["npm", "lib/codecs/npm/registry", "checkNpmRegistryDeps", "npm-registry-cache.json", "demo@1.0.0"],
	["composer", "lib/codecs/composer/registry", "checkComposerRegistryDeps", "packagist-cache.json", "acme/demo@1.0.0"],
	["ruby", "lib/codecs/ruby/registry", "checkRubyRegistryDeps", "rubygems-cache.json", "demo@1.0.0"],
	["pypi", "lib/codecs/pypi/registry", "checkPypiRegistryDeps", "pypi-cache.json", "demo@1.0.0"],
	["nuget", "lib/codecs/nuget/registry", "checkNugetRegistryDeps", "nuget-cache.json", "demo@1.0.0"],
	["go", "lib/codecs/go/registry", "checkGoRegistryDeps", "go-proxy-cache.json", "demo@1.0.0"],
	["maven", "lib/maintenance/outdated", "checkOutdatedDeps", "version-cache.json", "org.example:demo"],
];

for (const spec of cases) {
	test(`${spec[0]}: offline and cache-only reads do not extend TTL; the next stale online run refetches`, t => {
		const root = fs.mkdtempSync(path.join(os.tmpdir(), "fad-registry-age-"));
		t.after(() => fs.rmSync(root, { recursive: true, force: true }));
		// Each module captures homedir at load time; isolate it in a child rather
		// than touching the operator's cache or racing other test files.
		const output = execFileSync(process.execPath, ["-e", `
const fs = require("node:fs"), path = require("node:path"), assert = require("node:assert/strict");
require("node:os").homedir = () => process.argv[2];
const [eco, mod, method, filename, key] = JSON.parse(process.argv[1]);
const check = require(path.resolve(mod))[method];
const dir = require("./lib/cache/directory").getCacheDir();
const cacheKey = {npm:'npm-registry',composer:'packagist',ruby:'rubygems',pypi:'pypi',nuget:'nuget',go:'go-proxy',maven:'version-cache.json'}[eco];
const cache = require('./lib/cache/json'), repository = require('./lib/cache/repository').createCacheRepository(dir);
const read = () => cache.load(dir,cacheKey,null);
const dep = { ecosystem: eco, name: "demo", artifactId: "demo", version: "1.0.0", scope: "compile",
	namespace: eco === "maven" ? "org.example" : eco === "composer" ? "acme" : "",
	groupId: eco === "maven" ? "org.example" : eco === "composer" ? "acme" : "" };
const deps = new Map([["demo", dep]]);
let calls = 0;
globalThis.fetch = async () => {
	calls++;
	return new Response(JSON.stringify({
		info: { version: "3.0.0" }, releases: {}, version: "3.0.0", Version: "v3.0.0",
		"dist-tags": { latest: "3.0.0" }, versions: { "3.0.0": {} },
		package: { versions: { "3.0.0": {} } },
		items: [{ items: [{ catalogEntry: { version: "3.0.0" } }] }],
		response: { docs: [{ v: "3.0.0" }] },
	}), { status: 200, headers: { "content-type": "application/json" } });
};
const seed = stamp => cache.save(dir,cacheKey,{ meta: { fetchedAt: stamp }, entries: { [key]: { latest: "2.0.0" } } });
(async () => {
	const stale = Date.now() - 72 * 3600e3;
	seed(stale);
	const before = read();
	await check(deps, { offline: true });
	assert.equal(calls, 0);
	assert.deepEqual(read(), before);
	await check(deps, { offline: false });
	assert.ok(calls > 0, "offline must not hide expiration from the next online scan");
	assert.equal(read().entries[key].latest, "3.0.0");
	const fresh = Date.now() - 3600e3;
	seed(fresh); calls = 0;
	await check(deps, { offline: false });
	assert.equal(calls, 0);
	assert.equal(read().meta.fetchedAt, fresh, "a cache-only online run must not renew untouched data either");
	repository.delete('auxiliary',cacheKey);
	await check(deps, { offline: true });
	assert.equal(calls, 0);
	assert.equal(read(), null, "cold offline scan must not create a fresh-looking empty cache");
})().catch(error => { console.error(error); process.exitCode = 1; });
`, JSON.stringify(spec), root], { cwd: path.resolve(__dirname, ".."), encoding: "utf8" });
		assert.ok(typeof output === "string");
	});
}

test('offline, the latest version saved is compared again: an entry says what the registry publishes, not an old decision', t => {
	const root = fs.mkdtempSync(path.join(os.tmpdir(), 'registry-newest-'));
	t.after(() => fs.rmSync(root, { recursive: true, force: true }));
	const output = execFileSync(process.execPath, ['-e', `
require("node:os").homedir = () => process.argv[1];
const cache = require("./lib/cache/json"), dir = require("./lib/cache/directory").getCacheDir(), out = {};
let calls = 0; globalThis.fetch = async () => { calls++; return Response.json({ info: { version: "2.0.0" }, releases: {} }); };
const { checkPypiRegistryDeps } = require("./lib/codecs/pypi/registry");
const deps = new Map([["demo", { ecosystem: "pypi", name: "demo", version: "2.0.0rc1" }]]);
const seed = entry => cache.save(dir, "pypi", { meta: { fetchedAt: Date.now() }, entries: { "demo@2.0.0rc1": entry } });
(async () => {
	seed({ newest: "2.0.0", latest: null }); out.saved = (await checkPypiRegistryDeps(deps, { offline: true })).outdated.map(o => o.latest);
	seed({ yanked: null, latest: null }); out.old = (await checkPypiRegistryDeps(deps, {})).outdated.map(o => o.latest); out.calls = calls;
	console.log(JSON.stringify(out));
})();`, root], { cwd: path.join(__dirname, '..'), encoding: 'utf8', env: { ...process.env, HOME: root, USERPROFILE: root } });
	assert.deepEqual(JSON.parse(output.trim().split('\n').at(-1)), { saved: ['2.0.0'], old: ['2.0.0'], calls: 1 });
});
