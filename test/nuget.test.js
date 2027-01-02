const test = require("node:test");
const assert = require("node:assert");
const path = require("path");
const { parsePackagesLockJson, parseCsproj, parsePackagesConfig, parseDirectoryPackagesProps } = require("../lib/codecs/nuget/parse");
const F = n => path.join(__dirname, "fixtures", n);

test("parsePackagesLockJson reads resolved versions + Direct/Transitive scope", async () => {
	const r = await parsePackagesLockJson(F("csharp-lock/packages.lock.json"));
	const m = Object.fromEntries(r.deps.map(d => [d.name, d]));
	assert.strictEqual(m["Newtonsoft.Json"].version, "13.0.1");
	assert.strictEqual(m["System.Buffers"].scope, "transitive");
});

test("parseDirectoryPackagesProps returns a name→version map (CPM)", async () => {
	const m = await parseDirectoryPackagesProps(F("csharp-csproj/Directory.Packages.props"));
	assert.strictEqual(m["managed"], "6.0.0");   // keyed lowercase
});

test("parseCsproj: pinned scanned, floating skipped, CPM resolved against props", async () => {
	const cpm = await parseDirectoryPackagesProps(F("csharp-csproj/Directory.Packages.props"));
	const r = await parseCsproj(F("csharp-csproj/app.csproj"), cpm);
	const m = Object.fromEntries(r.deps.map(d => [d.name, d.version]));
	assert.strictEqual(m["Newtonsoft.Json"], "13.0.1");
	assert.strictEqual(m["Managed"], "6.0.0");      // resolved via CPM
	assert.ok(!("Floating" in m));                   // "1.*" skipped
	assert.strictEqual(r.skipped, 1);
});

test("parsePackagesConfig reads legacy id/version", async () => {
	const r = await parsePackagesConfig(F("csharp-config/packages.config"));
	assert.strictEqual(r.deps.find(d => d.name === "EntityFramework").version, "6.4.4");
});

const { nugetRegistrationToFindings } = require("../lib/codecs/nuget/registry");
test("nugetRegistrationToFindings extracts latest stable + deprecation for version", () => {
	const reg = { items: [ { items: [
		{ catalogEntry: { version: "13.0.1", deprecation: { reasons: ["Legacy"], alternatePackage: { id: "NewPkg" } } } },
		{ catalogEntry: { version: "13.0.3" } },
		{ catalogEntry: { version: "14.0.0-preview" } },
	] } ] };
	const f = nugetRegistrationToFindings(reg, { version: "13.0.1" });
	assert.strictEqual(f.outdated.latest, "13.0.3");
	assert.deepStrictEqual(f.deprecated, { reason: "Legacy", replacement: "NewPkg" });
	const f2 = nugetRegistrationToFindings(reg, { version: "13.0.3" });
	assert.strictEqual(f2.deprecated, null);
	assert.strictEqual(f2.outdated, null);
});

const nuget = require("../lib/codecs/nuget.codec");
const { assertCodecShape } = require("../lib/codecs/codec.interface");
test("nuget codec: shape, detect, collect lockfile, case-insensitive key", async () => {
	assertCodecShape(nuget);
	assert.strictEqual(nuget.detect(F("csharp-lock")), true);
	const { deps } = await nuget.collect(F("csharp-lock"), {});
	const j = deps.get("nuget:newtonsoft.json");     // key lowercased
	assert.ok(j);
	assert.strictEqual(j.name, "Newtonsoft.Json");   // display keeps original case
	assert.strictEqual(nuget.osvPackageName(j), "Newtonsoft.Json");
});
test("nuget codec: csproj uses CPM + skips floating with warning", async () => {
	const { deps, warnings } = await nuget.collect(F("csharp-csproj"), {});
	assert.ok(deps.has("nuget:newtonsoft.json"));
	assert.ok(deps.has("nuget:managed"));            // resolved via Directory.Packages.props
	assert.ok(!deps.has("nuget:floating"));
	assert.ok(warnings.find(w => w.type === "no-lockfile"));
});
test("nuget codec: detects + collects .fsproj (F#), attr + child Version, skips floating", async () => {
	assert.strictEqual(nuget.detect(F("csharp-fsproj")), true);
	const { deps } = await nuget.collect(F("csharp-fsproj"), {});
	assert.strictEqual(deps.get("nuget:fsharp.core")?.version, "8.0.100");   // attribute Version
	assert.strictEqual(deps.get("nuget:serilog")?.version, "3.1.1");         // child <Version>
	assert.ok(!deps.has("nuget:floatingpkg"));                                // "2.*" skipped
});
test("nuget codec: detects + collects .vbproj (VB.NET)", async () => {
	assert.strictEqual(nuget.detect(F("csharp-vbproj")), true);
	const { deps } = await nuget.collect(F("csharp-vbproj"), {});
	assert.strictEqual(deps.get("nuget:dapper")?.version, "2.1.24");
});

/* ---- regressions from the 2026-07 reliability review ---- */

// Directory.Packages.props lives at the SOLUTION ROOT in real CPM setups; only
// looking in the csproj's own dir meant a whole centrally-managed solution
// collected zero deps.
test("nuget codec: CPM props at repo root applies to csproj in subdirs (walk-up)", async () => {
	const fs = require("fs");
	const os = require("os");
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), "fad-cpm-"));
	fs.mkdirSync(path.join(dir, "src", "App"), { recursive: true });
	fs.writeFileSync(path.join(dir, "Directory.Packages.props"),
		'<Project><ItemGroup><PackageVersion Include="Newtonsoft.Json" Version="13.0.1" /></ItemGroup></Project>');
	fs.writeFileSync(path.join(dir, "src", "App", "App.csproj"),
		'<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="Newtonsoft.Json" /></ItemGroup></Project>');
	const { deps } = await nuget.collect(dir);
	const d = deps.get("nuget:newtonsoft.json");
	assert.ok(d, "CPM-managed dep collected from root props");
	assert.strictEqual(d.version, "13.0.1");
	fs.rmSync(dir, { recursive: true, force: true });
});

test("parseCsproj: VersionOverride wins over the CPM pin", async () => {
	const fs = require("fs");
	const os = require("os");
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), "fad-vo-"));
	fs.writeFileSync(path.join(dir, "a.csproj"),
		'<Project><ItemGroup><PackageReference Include="Serilog" VersionOverride="2.10.0" /></ItemGroup></Project>');
	const { deps } = await parseCsproj(path.join(dir, "a.csproj"), { serilog: "3.1.1" });
	assert.strictEqual(deps[0].version, "2.10.0");
	fs.rmSync(dir, { recursive: true, force: true });
});

test("parseCsproj: exact-range pin [1.2.3] is a concrete version, not a skipped range", async () => {
	const fs = require("fs");
	const os = require("os");
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), "fad-exact-"));
	fs.writeFileSync(path.join(dir, "a.csproj"),
		'<Project><ItemGroup><PackageReference Include="Dapper" Version="[2.0.123]" /><PackageReference Include="Polly" Version="[7.0,8.0)" /></ItemGroup></Project>');
	const { deps, skipped } = await parseCsproj(path.join(dir, "a.csproj"));
	assert.strictEqual(deps.find(d => d.name === "Dapper").version, "2.0.123");
	assert.strictEqual(deps.find(d => d.name === "Polly"), undefined, "real range still skipped");
	assert.strictEqual(skipped, 1);
	fs.rmSync(dir, { recursive: true, force: true });
});

// Same id resolved to different versions across TFMs/projects: every distinct
// version must be scanned (out.set() used to keep only the last one).
test("nuget codec: distinct resolved versions across projects all land in versions[]", async () => {
	const fs = require("fs");
	const os = require("os");
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), "fad-multi-"));
	fs.mkdirSync(path.join(dir, "A"));
	fs.mkdirSync(path.join(dir, "B"));
	const lock = (v) => JSON.stringify({ version: 1, dependencies: { "net6.0": { "Newtonsoft.Json": { type: "Direct", resolved: v } } } });
	fs.writeFileSync(path.join(dir, "A", "packages.lock.json"), lock("12.0.1"));
	fs.writeFileSync(path.join(dir, "B", "packages.lock.json"), lock("13.0.3"));
	const { deps } = await nuget.collect(dir);
	const d = deps.get("nuget:newtonsoft.json");
	assert.deepStrictEqual([...d.versions].sort(), ["12.0.1", "13.0.3"]);
	fs.rmSync(dir, { recursive: true, force: true });
});

// Paged registration index (popular packages): pages carry @id + lower/upper
// instead of inline items — they must be fetched or findings come back empty.
test("fetchRegistration inlines the pages needed for latest + the dep's version", async () => {
	const { fetchRegistration } = require("../lib/codecs/nuget/registry");
	const pageOld = { "@id": "https://reg.example/nj/page/0.json", lower: "12.0.1", upper: "12.0.3" };
	const pageNew = { "@id": "https://reg.example/nj/page/1.json", lower: "13.0.1", upper: "13.0.3" };
	const responses = {
		"https://reg.example/nj/index.json": { items: [pageOld, pageNew] },
		"https://reg.example/nj/page/0.json": { items: [{ catalogEntry: { version: "12.0.1", deprecation: { reasons: ["Legacy"] } } }] },
		"https://reg.example/nj/page/1.json": { items: [{ catalogEntry: { version: "13.0.3" } }] },
	};
	const fetched = [];
	const fetcher = async (url) => { fetched.push(url); const body = responses[url]; return { ok: !!body, json: async () => body }; };
	const reg = await fetchRegistration("nj", { version: "12.0.1", registries: [{ name: "t", url: "https://reg.example/" }], fetcher });
	const { nugetRegistrationToFindings } = require("../lib/codecs/nuget/registry");
	const f = nugetRegistrationToFindings(reg, { version: "12.0.1" });
	assert.strictEqual(f.deprecated.reason, "Legacy", "deprecation found on the paged entry");
	assert.strictEqual(f.outdated.latest, "13.0.3", "latest found on the last page");
	assert.ok(fetched.includes("https://reg.example/nj/page/0.json"));
	assert.ok(fetched.includes("https://reg.example/nj/page/1.json"));
});

test("the newest listed stable release is searched back through the pages, and a page that does not answer is not \"no update\"", async () => {
	const { fetchRegistration, nugetRegistrationToFindings } = require("../lib/codecs/nuget/registry");
	const look = async (versions, version, { down = [], filler } = {}) => {
		const asked = [], all = filler || versions;
		const items = all.map(([v], i) => ({ "@id": `https://reg.example/demo/page/${i}.json`, lower: v, upper: v }));
		const fetcher = async url => {
			const at = items.findIndex(p => p["@id"] === String(url));
			if (at < 0) return Response.json({ items: structuredClone(items) });
			asked.push(all[at][0]);
			return down.includes(all[at][0]) ? new Response("", { status: 404 }) : Response.json({ items: [{ catalogEntry: { version: all[at][0], listed: all[at][1] !== false } }] });
		};
		const reg = await fetchRegistration("demo", { version, registries: [{ name: "t", url: "https://reg.example/" }], fetcher });
		const { outdated, newest, pagesUnread } = nugetRegistrationToFindings(reg, { version });
		return { latest: outdated?.latest || null, newest, unread: !!pagesUnread, asked };
	};
	const pages = [["1.0.0"], ["2.0.0"], ["3.0.0", false], ["4.0.0-beta"]];
	const found = await look(pages, "1.0.0");
	assert.deepEqual([found.latest, found.unread], ["2.0.0", false]);
	assert.deepEqual((await look([["1.0.0"], ["2.0.0"], ["3.0.0"]], "1.0.0")).asked.sort(), ["1.0.0", "3.0.0"], "no page more than needed");
	assert.deepEqual((await look([["0.1.0"], ["1.0.0"], ["3.0.0", false]], "1.0.0")).asked.sort(), ["1.0.0", "3.0.0"], "nothing later before the installed version");
	assert.deepEqual(await look([["1.0.0"], ["2.0.0"]], "1.0.0", { down: ["2.0.0"] }).then(r => [r.latest, r.newest, r.unread]), [null, null, true]);
	// The requests are bounded, and what was not read is known.
	const many = await look(null, "1.0.0", { filler: [["1.0.0"], ...Array.from({ length: 40 }, (_, i) => [`2.0.0-beta.${i + 1}`])] });
	assert.ok(many.asked.length <= 12); assert.deepEqual([many.newest, many.unread], [null, true]);
});

test("a registry answer without one of its pages is not saved as \"up to date\"", async t => {
	const { checkNugetRegistryDeps } = require("../lib/codecs/nuget/registry"), json = require("../lib/cache/json");
	let saved; t.mock.method(json, "load", () => ({ entries: {}, meta: {} })); t.mock.method(json, "save", (_dir, _name, data) => { saved = data; });
	const page = { "@id": "https://reg.example/p/1.json", lower: "1.0.0", upper: "2.0.0" };
	for (const [status, kept] of [[200, 1], [404, 0]]) {
		const fetcher = async url => String(url) === page["@id"] ? Response.json({ items: [{ catalogEntry: { version: "1.0.0" } }] }, { status }) : Response.json({ items: [{ ...page }] });
		await checkNugetRegistryDeps(new Map([["demo", { ecosystem: "nuget", name: "demo", version: "1.0.0" }]]), { registries: [{ name: "t", url: "https://reg.example/" }], fetcher });
		assert.equal(Object.keys(saved.entries).length, kept, String(status));
	}
});

test("an upgrade established without every page is not given as the latest release", async () => {
	const { checkNugetRegistryDeps } = require("../lib/codecs/nuget/registry"), { buildRemediationPlan } = require("../lib/findings/remediation-plan");
	const items = ["1.0.0", "2.0.0", "3.0.0"].map((v, i) => ({ lower: v, upper: v, "@id": `https://reg.example/latest/${i}.json` }));
	const check = async down => {
		const fetcher = async url => { const p = items.find(i => i["@id"] === String(url)); return !p ? Response.json({ items: structuredClone(items) }) : p.upper === down ? new Response("", { status: 404 }) : Response.json({ items: [{ catalogEntry: { version: p.lower } }] }); };
		const dep = { ecosystem: "nuget", name: "latestpkg", artifactId: "latestpkg", coordKey: "nuget:latestpkg", version: "1.0.0", scope: "prod", manifestPaths: ["/p/packages.lock.json"] };
		return (await checkNugetRegistryDeps(new Map([["a", dep]]), { registries: [{ name: "t", url: "https://reg.example/" }], fetcher })).outdated;
	};
	const partial = await check("3.0.0");
	assert.deepEqual(partial.map(o => [o.latest, o.atLeast]), [[null, "2.0.0"]]);
	assert.ok(!JSON.stringify(buildRemediationPlan({ outdatedResults: partial })).includes("2.0.0"));
	assert.deepEqual((await check(null)).map(o => [o.latest, o.atLeast]), [["3.0.0", undefined]]);
});
