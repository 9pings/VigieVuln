const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const os = require("os");
const path = require("path");
const nuget = require("../lib/codecs/nuget.codec");
const { parsePackagesLockJson } = require("../lib/codecs/nuget/parse");
const G = require("../lib/codecs/nuget/graph");

function fixture(t, files) {
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), "nuget-chains-"));
	t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
	for (const [name, data] of Object.entries(files)) {
		const fp = path.join(dir, name);
		fs.mkdirSync(path.dirname(fp), { recursive: true });
		fs.writeFileSync(fp, typeof data === "string" ? data : JSON.stringify(data));
	}
	return dir;
}
const pkg = (type, dependencies = {}, resolved = "1.0.0") => ({ type, resolved, dependencies });
const lock = fw => ({ version: 2, dependencies: { "net8.0": fw } });

test("NuGet lock chains include multiple roots, central pins, diamonds and cycles", async t => {
	const dir = fixture(t, { "packages.lock.json": lock({
		Root: pkg("Direct", { Middle: "1.0.0", Other: "1.0.0" }),
		Second: pkg("Direct", { leaf: "1.0.0" }),
		Middle: pkg("Transitive", { Leaf: "1.0.0" }),
		Other: pkg("Transitive", { Leaf: "1.0.0" }),
		Leaf: pkg("CentralTransitive", { Middle: "1.0.0" }),
		Local: { type: "Project", dependencies: { Leaf: "1.0.0" } },
	}) });
	const { deps, warnings } = await nuget.collect(dir);
	assert.equal(deps.size, 5);
	assert.equal(warnings.length, 0);
	assert.equal(deps.get("nuget:root").scope, "prod");
	assert.equal(deps.get("nuget:root").via, undefined);
	const leaf = deps.get("nuget:leaf");
	assert.equal(leaf.scope, "transitive");
	assert.deepEqual(leaf.via, ["nuget:second"]);
	assert.deepEqual(leaf.viaPaths, [["nuget:second"], ["nuget:root", "nuget:middle"], ["nuget:root", "nuget:other"]]);
	assert.equal(leaf.isDev, false);
	for (const d of deps.values()) for (const p of d.viaPaths || []) {
		assert.equal(new Set(p).size, p.length);
		assert.ok(!p.includes(d.coordKey));
	}
});

test("NuGet chains never cross target frameworks or resolved versions", async t => {
	const dir = fixture(t, { "packages.lock.json": { version: 1, dependencies: {
		"net8.0": { A: pkg("Direct", { Shared: "1.0.0" }), Shared: pkg("Transitive") },
		"net9.0": { B: pkg("Direct", { Shared: "2.0.0" }), Shared: pkg("Transitive", {}, "2.0.0") },
	} } });
	const parsed = await parsePackagesLockJson(path.join(dir, "packages.lock.json"));
	assert.deepEqual(parsed.deps.filter(d => d.name === "Shared").map(d => [d.version, d.via]),
		[["1.0.0", ["nuget:a"]], ["2.0.0", ["nuget:b"]]]);
	const { deps } = await nuget.collect(dir);
	const shared = deps.get("nuget:shared");
	assert.deepEqual(shared.versions, ["1.0.0", "2.0.0"]);
	assert.deepEqual(shared.versionViaPaths, { "1.0.0": [["nuget:a"]], "2.0.0": [["nuget:b"]] });
	assert.equal(shared.via, undefined, "the shared report record cannot select a chain for another version");
	assert.ok((await nuget.collect(dir)).warnings.some(w => w.reason === "nuget-version-chains"));
});

test("NuGet update advice dispatches each vulnerable version through its own recorded chain", async t => {
	const dir = fixture(t, { "packages.lock.json": { version: 1, dependencies: {
		"net8.0": { A: pkg("Direct", { Shared: "1.0.0" }), Shared: pkg("Transitive") },
		"net9.0": { B: pkg("Direct", { Shared: "2.0.0" }), Shared: pkg("Transitive", {}, "2.0.0") },
	} } });
	const { deps } = await nuget.collect(dir);
	const shared = deps.get("nuget:shared");
	assert.equal(shared.viaPaths, undefined);
	const cveMatches = shared.versions.map(version => ({ dep: { ...shared, version },
		cve: { id: "CVE-2099-1001", severity: "HIGH", fixVersion: "3.0.0" } }));
	require("../lib/findings/attribution").attributeMatchOrigins(cveMatches);
	const { buildRemediationPlan, findingKey } = require("../lib/findings/remediation-plan");
	const plan = buildRemediationPlan({ cveMatches, resolvedDeps: deps });
	t.diagnostic(JSON.stringify({ directChanges: plan.summary.directChanges, exceptions: plan.summary.exceptions, findings: plan.summary.findingIds.length }));
	assert.equal(plan.summary.exceptions, 0);
	assert.equal(plan.summary.directChanges, 2);
	assert.equal(plan.summary.findingIds.length, 2);
	const changes = plan.owners.flatMap(o => o.changes);
	for (const [i, root] of ["nuget:a", "nuget:b"].entries()) {
		const change = changes.find(c => c.component === root);
		assert.deepEqual(change.findingIds, [findingKey(cveMatches[i])]);
		assert.deepEqual(change.dependencyPaths, [[root]]);
		assert.equal(change.components[0].relation, "transitive");
		assert.equal(change.components[0].installed, shared.versions[i]);
	}
});

test("a direct occurrence wins over a transitive occurrence without retaining a misleading chain", async t => {
	const dir = fixture(t, {
		"a/packages.lock.json": lock({ Root: pkg("Direct", { Shared: "1.0.0" }), Shared: pkg("Transitive") }),
		"b/packages.lock.json": lock({ Shared: pkg("Direct") }),
	});
	const { deps } = await nuget.collect(dir);
	assert.equal(deps.get("nuget:shared").scope, "prod");
	assert.equal(deps.get("nuget:shared").via, undefined);
	assert.equal(deps.get("nuget:shared").viaPaths, undefined);
});

test("missing graph, unknown types and Project-only ancestry retain classification with coverage notices", async t => {
	const dir = fixture(t, { "packages.lock.json": lock({
		Root: { type: "Direct", resolved: "1.0.0" },
		Leaf: { type: "Transitive", resolved: "1.0.0" },
		Unknown: { type: "Future", resolved: "1.0.0" },
		Local: { type: "Project", dependencies: { Leaf: "1.0.0" } },
	}) });
	const { deps, warnings } = await nuget.collect(dir);
	assert.equal(deps.size, 3);
	assert.equal(deps.get("nuget:leaf").scope, "transitive");
	assert.equal(deps.get("nuget:leaf").via, undefined);
	assert.deepEqual(deps.get("nuget:unknown").versionRelations["1.0.0"], ["unknown"]);
	assert.ok(warnings.some(w => w.type === "dependency-coverage" && /2 package/.test(w.message)));
	assert.match(warnings.find(w => w.reason === "nuget-dependency-chains").message,
		/first-party Project references are not represented as updatable package roots/);
});

test("one framework's chain cannot hide another framework's missing evidence", async t => {
	const dir = fixture(t, { "packages.lock.json": { version: 1, dependencies: {
		"net8.0": { Root: pkg("Direct", { Leaf: "1.0.0" }), Leaf: pkg("Transitive") },
		"net9.0": { Leaf: pkg("Transitive") },
	} } });
	const { deps, warnings } = await nuget.collect(dir);
	assert.deepEqual(deps.get("nuget:leaf").via, ["nuget:root"]);
	assert.ok(warnings.some(w => w.target === "net9.0" && w.reason === "nuget-dependency-chains"));
});

test("NuGet bounds both the number and depth of dependency chains", async t => {
	const fw = { Leaf: pkg("Transitive") };
	for (let i = 0; i < G.MAX_PATHS + 2; i++) fw[`Root${i}`] = pkg("Direct", { Leaf: "1.0.0" });
	for (let i = 0; i < G.MAX_DEPTH + 3; i++) fw[`Deep${i}`] = pkg(i ? "Transitive" : "Direct", { [`Deep${i + 1}`]: "1.0.0" });
	const dir = fixture(t, { "packages.lock.json": lock(fw) });
	const { deps, warnings } = await nuget.collect(dir);
	assert.equal(deps.get("nuget:leaf").viaPaths.length, G.MAX_PATHS);
	assert.equal(deps.get(`nuget:deep${G.MAX_DEPTH + 1}`).via, undefined);
	assert.ok(warnings.some(w => w.reason === "nuget-chain-limit"));
});

const config = '<packages><package id="Root" version="1.0.0" /><package id="Leaf" version="1.0.0" /></packages>';
const assets = {
	version: 3,
	targets: { "net8.0": {
		"Root/1.0.0": { type: "package", dependencies: { Leaf: "1.0.0" } },
		"Leaf/1.0.0": { type: "package" },
		"NotInventoried/9.0.0": { type: "package" },
	} },
	project: { frameworks: { "net8.0": { dependencies: { Root: { target: "Package", version: "[1.0.0, )" } } } } },
};

test("assets enrich an existing inventory without adding packages or versions", async t => {
	const dir = fixture(t, { "packages.config": config, "obj/project.assets.json": assets });
	const { deps, warnings, parsedManifests } = await nuget.collect(dir);
	assert.deepEqual([...deps].map(([k, d]) => [k, d.versions]), [["nuget:root", ["1.0.0"]], ["nuget:leaf", ["1.0.0"]]]);
	assert.equal(deps.get("nuget:root").scope, "prod");
	assert.equal(deps.get("nuget:leaf").scope, "transitive");
	assert.deepEqual(deps.get("nuget:leaf").via, ["nuget:root"]);
	assert.ok(parsedManifests.includes(path.join(dir, "obj/project.assets.json")));
	assert.ok(!warnings.some(w => w.reason === "nuget-dependency-chains"));
	assert.ok(warnings.some(w => w.type === "no-lockfile"));
	const excluded = await nuget.collect(dir, { excludePath: ["obj"] });
	assert.equal(excluded.deps.get("nuget:leaf").scope, "prod");
	assert.ok(excluded.warnings.some(w => w.reason === "nuget-dependency-chains"));
});

test("assets fill absent lock edges only for the matching framework and versions", async t => {
	const dir = fixture(t, {
		"packages.lock.json": lock({ Root: { type: "Direct", resolved: "1.0.0" }, Leaf: pkg("Transitive") }),
		"obj/project.assets.json": assets,
	});
	assert.deepEqual((await nuget.collect(dir)).deps.get("nuget:leaf").via, ["nuget:root"]);
	const wrongFramework = structuredClone(assets);
	wrongFramework.targets = { "net9.0": assets.targets["net8.0"] };
	fs.writeFileSync(path.join(dir, "obj/project.assets.json"), JSON.stringify(wrongFramework));
	assert.equal((await nuget.collect(dir)).deps.get("nuget:leaf").via, undefined);
	const wrongVersion = structuredClone(assets);
	wrongVersion.targets["net8.0"]["Root/2.0.0"] = wrongVersion.targets["net8.0"]["Root/1.0.0"];
	delete wrongVersion.targets["net8.0"]["Root/1.0.0"];
	fs.writeFileSync(path.join(dir, "obj/project.assets.json"), JSON.stringify(wrongVersion));
	assert.equal((await nuget.collect(dir)).deps.get("nuget:leaf").via, undefined);
});

test("published deps graph uses the named application's roots, without inventorying projects", async t => {
	const runtime = ".NETCoreApp,Version=v8.0/linux-x64";
	const json = { runtimeTarget: { name: runtime }, targets: { [runtime]: {
		"App/1.0.0": { dependencies: { Root: "1.0.0" } },
		"Root/1.0.0": { dependencies: { Leaf: "1.0.0" } }, "Leaf/1.0.0": {},
	} }, libraries: { "App/1.0.0": { type: "project" }, "Root/1.0.0": { type: "package" }, "Leaf/1.0.0": { type: "package" } } };
	const dir = fixture(t, { "packages.config": config, "App.deps.json": json });
	const { deps } = await nuget.collect(dir);
	assert.equal(deps.size, 2);
	assert.deepEqual(deps.get("nuget:leaf").viaPaths, [["nuget:root"]]);
	fs.renameSync(path.join(dir, "App.deps.json"), path.join(dir, "Unrelated.deps.json"));
	const unknown = await nuget.collect(dir);
	assert.equal(unknown.deps.get("nuget:leaf").scope, "prod");
	assert.equal(unknown.deps.get("nuget:leaf").via, undefined);
	assert.ok(unknown.warnings.some(w => w.reason === "nuget-dependency-chains"));
});

test("graph enrichment preserves existing development scopes and flags", () => {
	const deps = [
		{ name: "Root", version: "1.0.0", scope: "dev", isDev: true, managerRelations: ["direct"] },
		{ name: "Leaf", version: "1.0.0", scope: "dev", isDev: true, managerRelations: ["unknown"] },
	];
	G.enrichDependencies(deps, G.resolvedGraphs(assets));
	assert.equal(deps[0].scope, "dev");
	assert.equal(deps[1].scope, "transitive");
	assert.ok(deps.every(d => d.isDev));
	assert.deepEqual(deps[1].via, ["nuget:root"]);
});

test("PrivateAssets does not invent a development-only classification", async t => {
	const dir = fixture(t, { "App.csproj": '<Project><ItemGroup><PackageReference Include="Root" Version="1.0.0" PrivateAssets="all" /></ItemGroup></Project>', "project.assets.json": assets });
	const { deps } = await nuget.collect(dir);
	assert.equal(deps.get("nuget:root").scope, "prod");
	assert.equal(deps.get("nuget:root").isDev, false);
	assert.equal(deps.size, 1);
});

test("assets without root metadata require a manifest; malformed graphs retain a coverage notice", async t => {
	const noRoots = { targets: assets.targets };
	const dir = fixture(t, { "packages.config": config, "project.assets.json": noRoots });
	assert.equal((await nuget.collect(dir)).deps.get("nuget:leaf").scope, "prod");
	fs.writeFileSync(path.join(dir, "App.csproj"), '<Project><ItemGroup><PackageReference Include="Root" /></ItemGroup></Project>');
	assert.deepEqual((await nuget.collect(dir)).deps.get("nuget:leaf").via, ["nuget:root"]);
	fs.writeFileSync(path.join(dir, "project.assets.json"), "not JSON");
	const { deps, warnings } = await nuget.collect(dir);
	assert.equal(deps.size, 2);
	assert.ok(warnings.some(w => w.reason === "nuget-graph-parse"));
	assert.ok(warnings.some(w => w.reason === "nuget-dependency-chains"));
});

test("duplicate generated target versions are resolved by exact edges, never an arbitrary name match", () => {
	const json = { targets: { "net8.0": {
		"App/1.0.0": { type: "project", dependencies: { Root: "1.0.0" } },
		"Root/1.0.0": { type: "package", dependencies: { Leaf: "2.0.0", Missing: "1.0.0" } },
		"Leaf/1.0.0": { type: "package" }, "Leaf/2.0.0": { type: "package" },
		"Missing/2.0.0": { type: "package" },
	} } };
	const deps = ["1.0.0", "2.0.0"].map(version => ({ name: "Leaf", version, scope: "prod", managerRelations: ["unknown"] }));
	deps.push({ name: "Missing", version: "2.0.0", scope: "prod", managerRelations: ["unknown"] });
	G.enrichDependencies(deps, G.resolvedGraphs(json, { appName: "App" }));
	assert.equal(deps[0].via, undefined);
	assert.deepEqual(deps[1].via, ["nuget:root"]);
	assert.equal(deps[2].via, undefined);
});

const F = name => path.join(__dirname, "fixtures", "nuget-chains", name);
const { newOsvIndex, addOsvRecord, matchOsvDbDeps } = require("../lib/providers/osv/db");

test("NuGet chain-only notices do not block inventory publication or mark reports unreliable", async t => {
	const { isBlocking, publication } = require("../lib/scan/reliability");
	const { buildFindings } = require("../lib/reports/json-export");
	const { generateHtmlReport, generateWordReport } = require("../lib/reports/cve-report");
	const wide = { Leaf: pkg("Transitive") };
	for (let i = 0; i <= G.MAX_PATHS; i++) wide[`Root${i}`] = pkg("Direct", { Leaf: "1.0.0" });
	const merged = {};
	for (let i = 0; i <= G.MAX_PATHS; i++) merged[`${i}/packages.lock.json`] = lock({
		[`Root${i}`]: pkg("Direct", { Leaf: "1.0.0" }), Leaf: pkg("Transitive"),
	});
	const manyAssets = { targets: { "net8.0": {} }, projectFileDependencyGroups: { "net8.0": [] } };
	for (const [name, meta] of Object.entries(wide)) {
		manyAssets.targets["net8.0"][`${name}/1.0.0`] = { type: "package", dependencies: meta.dependencies };
		if (meta.type === "Direct") manyAssets.projectFileDependencyGroups["net8.0"].push(`${name} >= 1.0.0`);
	}
	const cases = [
		[F("public-large"), "nuget-dependency-chains"],
		[fixture(t, { "packages.lock.json": lock(wide) }), "nuget-chain-limit"],
		[fixture(t, merged), "nuget-chain-limit"],
		[fixture(t, { "packages.config": config, "project.assets.json": manyAssets }), "nuget-chain-limit"],
		[fixture(t, { "packages.lock.json": lock({ Root: pkg("Direct") }), "project.assets.json": "not JSON" }), "nuget-graph-parse"],
		[fixture(t, { "packages.lock.json": { dependencies: {
			"net8.0": { A: pkg("Direct", { Leaf: "1.0.0" }), Leaf: pkg("Transitive") },
			"net9.0": { B: pkg("Direct", { Leaf: "2.0.0" }), Leaf: pkg("Transitive", {}, "2.0.0") },
		} } }), "nuget-version-chains"],
	];
	for (const [dir, reason] of cases) {
		await t.test(`${reason}: ${dir}`, async () => {
			const { deps, warnings } = await nuget.collect(dir, { offline: true });
			const notices = warnings.filter(w => w.reason?.startsWith("nuget-"));
			assert.ok(notices.some(w => w.reason === reason));
			assert.ok(notices.every(w => !isBlocking(w)), reason);
			const policy = publication(notices, { inventoryCount: deps.size, strict: ["inventory"] });
			assert.equal(policy.cancel, false);
			assert.equal(policy.incomplete, false);
			const input = { resolvedDeps: deps, warnings: notices, projectInfo: { name: "NuGet notice fixture" }, locale: "en" };
			const json = buildFindings(input);
			assert.equal(json.summary.scanReliable, true);
			assert.equal(json.summary.coverageWarnings, 0);
			assert.ok(json.provenance.notices.some(w => w.reason === reason));
			for (const report of [generateHtmlReport(input), generateWordReport(input)]) {
				assert.doesNotMatch(report, /class="fp-intro incomplete-banner"/);
				assert.match(report, reason === "nuget-graph-parse" ? /NuGet dependency graph could not be read/ : /NuGet:/);
			}
			// A project without packages.lock.json is assessed for its pinned versions: a limit, stated,
			// that never cancels, even under the strict gate.
			if (warnings.some(w => w.type === "no-lockfile")) {
				assert.equal(publication(warnings, { inventoryCount: deps.size, strict: ["inventory"] }).cancel, false);
			}
		});
	}
	const broken = fixture(t, { "packages.lock.json": "not JSON" });
	assert.ok((await nuget.collect(broken)).warnings.some(w => w.type === "parse-error" && isBlocking(w)));
});

test("NuGet missing-chain notices count distinct case-insensitive package/version pairs", async t => {
	const project = (name, version) => `<Project><ItemGroup><PackageReference Include="${name}" Version="${version}" /></ItemGroup></Project>`;
	const dir = fixture(t, {
		"A.csproj": project("Shared", "1.0.0"),
		"B.csproj": project("shared", "1.0.0"),
		"C.csproj": project("Shared", "2.0.0"),
	});
	const { deps, warnings } = await nuget.collect(dir);
	assert.equal(deps.size, 1);
	assert.deepEqual(deps.get("nuget:shared").versions, ["1.0.0", "2.0.0"]);
	assert.match(warnings.find(w => w.reason === "nuget-dependency-chains").message, /2 package\/version\(s\)/);
});

test("public small and large locks retain their exact package/version inventory and advisory matches", async () => {
	for (const [name, direct, transitive, rooted] of [["public-small", 3, 5, 5], ["public-large", 14, 145, 37]]) {
		const source = JSON.parse(fs.readFileSync(F(`${name}/packages.lock.json`), "utf8"));
		const expected = new Set();
		for (const fw of Object.values(source.dependencies)) for (const [id, meta] of Object.entries(fw)) {
			if (meta.type !== "Project" && meta.resolved) expected.add(`${id.toLowerCase()}@${meta.resolved}`);
		}
		const { deps, warnings } = await nuget.collect(F(name), { offline: true });
		assert.deepEqual(new Set([...deps.values()].flatMap(d => d.versions.map(v => `${d.name.toLowerCase()}@${v}`))), expected);
		assert.equal([...deps.values()].filter(d => d.scope === "prod").length, direct);
		assert.equal([...deps.values()].filter(d => d.scope === "transitive").length, transitive);
		assert.equal([...deps.values()].filter(d => d.via?.length).length, rooted);
		if (name === "public-large") assert.ok(warnings.some(w => /108 package/.test(w.message)));
		// Exact-version test advisories prove that every inventoried version still
		// matches. These are test probes, not vulnerability claims about the projects.
		const index = newOsvIndex("NuGet");
		for (const d of deps.values()) addOsvRecord(index, { id: `TEST-NUGET-${d.name}`, affected: [{ package: { ecosystem: "NuGet", name: d.name }, versions: d.versions }] });
		const findings = matchOsvDbDeps(deps, index);
		assert.equal(findings.length, expected.size);
		assert.deepEqual(new Set(findings.map(m => `${m.dep.name.toLowerCase()}@${m.dep.version}`)), expected);
	}
});

test("five public-lock transitive findings carry manually checked dependency chains", async () => {
	const examples = [
		["public-small", "MediaBrowser.Common", ["nuget:mediabrowser.server.core"]],
		["public-small", "System.Buffers", ["nuget:system.memory"]],
		["public-large", "Azure.Core", ["nuget:azure.messaging.eventgrid"]],
		["public-large", "LaunchDarkly.Cache", ["nuget:bitwarden.server.sdk.features", "nuget:launchdarkly.serversdk"]],
		["public-large", "Microsoft.IdentityModel.Tokens", ["nuget:aspnetcore.healthchecks.sqlserver", "nuget:microsoft.data.sqlclient", "nuget:microsoft.identitymodel.jsonwebtokens"]],
	];
	for (const [name, leaf, via] of examples) {
		const { deps } = await nuget.collect(F(name), { offline: true });
		const dep = deps.get(G.coord(leaf));
		const index = newOsvIndex("NuGet");
		addOsvRecord(index, { id: `TEST-NUGET-${leaf}`, affected: [{ package: { ecosystem: "NuGet", name: leaf }, versions: [dep.version] }] });
		const [finding] = matchOsvDbDeps(deps, index);
		assert.equal(finding.dep.scope, "transitive");
		assert.deepEqual(finding.dep.via, via);
		const source = JSON.parse(fs.readFileSync(F(`${name}/packages.lock.json`), "utf8"));
		const fw = Object.values(source.dependencies)[0];
		const byCoord = new Map(Object.entries(fw).map(([id, meta]) => [G.coord(id), meta]));
		assert.equal(byCoord.get(via[0]).type, "Direct");
		const chain = [...via, G.coord(leaf)];
		for (let i = 0; i < chain.length - 1; i++) assert.ok(Object.keys(byCoord.get(chain[i]).dependencies).some(id => G.coord(id) === chain[i + 1]));
	}
});

test("offline Fix Recos puts a vulnerable NuGet transitive under its direct root", async () => {
	const { generateHtmlReport, generateWordReport } = require("../lib/reports/cve-report");
	const { deps, warnings } = await nuget.collect(F("report"), { offline: true });
	const index = newOsvIndex("NuGet");
	const advisory = require("./fixtures/nuget-chains/GHSA-5crp-9r3c-p9vr.json");
	// The shared matcher cannot evaluate NuGet ECOSYSTEM ranges. Preserve that
	// unknown verdict; use an explicit affected-version fixture to exercise rendering.
	addOsvRecord(index, advisory);
	const unknown = [];
	assert.equal(matchOsvDbDeps(deps, index, { onUnknown: e => unknown.push(e) }).length, 0);
	assert.equal(unknown.length, 1);
	const exactIndex = newOsvIndex("NuGet");
	addOsvRecord(exactIndex, { ...advisory, affected: [{ package: { ecosystem: "NuGet", name: "Newtonsoft.Json" }, versions: ["12.0.1"] }] });
	const cveMatches = matchOsvDbDeps(deps, exactIndex);
	assert.equal(cveMatches.length, 1);
	assert.equal(cveMatches[0].dep.name, "Newtonsoft.Json");
	assert.equal(cveMatches[0].dep.scope, "transitive");
	assert.deepEqual(cveMatches[0].dep.via, ["nuget:microsoft.aspnet.webapi.client"]);
	const input = { cveMatches, devCveMatches: [], embeddedMatches: [], retireMatches: [], eolResults: [], obsoleteResults: [], outdatedResults: [], licenseResults: null, resolvedDeps: deps, projectInfo: { name: "NuGet chain fixture", provenance: { mode: "offline" } }, warnings, locale: "en" };
	const { remediationPlan, findingKey } = require("../lib/findings/remediation-plan");
	const plan = remediationPlan(input), changes = plan.owners.flatMap(o => o.changes);
	assert.deepEqual(changes.map(r => r.component), ["nuget:microsoft.aspnet.webapi.client"]);
	assert.deepEqual(changes[0].findingIds, cveMatches.map(findingKey));
	assert.deepEqual(changes[0].components.map(c => [c.component, c.installed, c.relation, c.findingIds]),
		[["nuget:newtonsoft.json", "12.0.1", "transitive", cveMatches.map(findingKey)]]);
	assert.ok(changes[0].dependencyPaths.some(p => p[0] === changes[0].component));
	for (const report of [generateHtmlReport(input), generateWordReport(input)]) {
		const start = report.indexOf('id="ch8"');
		assert.ok(start > 0);
		const end = report.indexOf('id="chscan"', start);
		const chapter = report.slice(start, end > start ? end : undefined);
		const { findOne, textContent } = require("domutils");
		const nodes = require("htmlparser2").parseDocument(chapter).children;
		const row = findOne(n => n.attribs?.["data-remediation-id"] === changes[0].id, nodes);
		assert.ok(row);
		assert.match(textContent(row), /nuget:microsoft\.aspnet\.webapi\.client/);
		assert.doesNotMatch(textContent(row), /nuget:newtonsoft\.json/);
		assert.equal(findOne(n => n.name === "a", row.children).attribs.href, `#${changes[0].id}-evidence`);
		const evidence = findOne(n => n.attribs?.id === `${changes[0].id}-evidence`, nodes);
		assert.ok(evidence);
		assert.match(textContent(evidence), /nuget:newtonsoft\.json/);
	}
});
