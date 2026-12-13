const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const os = require("os");
const path = require("path");
const composer = require("../lib/codecs/composer.codec");
const { parseComposerLock } = require("../lib/codecs/composer/parse");

const FIX = path.join(__dirname, "fixtures", "composer-chains");
const key = name => `composer:acme/${name}`;
const pkg = (name, children = [], extra = {}) => ({ name: `acme/${name}`, version: "1.0.0",
	require: Object.fromEntries(children.map(child => [`acme/${child}`, "*"])), ...extra });

function project(t, files) {
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), "composer-chains-"));
	t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
	for (const [name, body] of Object.entries(files)) {
		const file = path.join(dir, name);
		fs.mkdirSync(path.dirname(file), { recursive: true });
		fs.writeFileSync(file, JSON.stringify(body));
	}
	return dir;
}

test("Composer chains preserve inventory, development scope, and production-first root evidence", async () => {
	const { deps, warnings } = await composer.collect(FIX);
	assert.deepEqual(warnings, []);
	assert.equal(deps.size, 5);
	for (const parsed of parseComposerLock(path.join(FIX, "composer.lock")).deps) {
		const dep = deps.get(`composer:${parsed.name}`);
		assert.deepEqual(dep.versions, [parsed.version]);
		assert.equal(dep.isDev, parsed.isDev);
		assert.deepEqual(dep.versionScopes, { [parsed.version]: [parsed.isDev ? "dev" : dep.scope] });
		assert.equal(dep.occurrences[0].scope, parsed.scope);
	}
	const root = deps.get(key("site")), devRoot = deps.get(key("tests"));
	assert.equal(root.scope, "prod");
	assert.equal(devRoot.scope, "dev");
	assert.equal(root.via, undefined);
	assert.equal(devRoot.via, undefined);
	const leaf = deps.get("composer:twig/twig");
	assert.equal(leaf.scope, "transitive");
	assert.equal(leaf.isDev, false);
	assert.deepEqual(leaf.via, [key("site"), key("templates")]);
	assert.deepEqual(leaf.viaPaths, [[key("site"), key("templates")], [key("tests")]]);
	assert.equal(leaf.depth, 2);
	assert.equal(deps.get(key("assert")).scope, "transitive");
	assert.equal(deps.get(key("assert")).isDev, true);
	assert.deepEqual(deps.get(key("assert")).via, [key("tests")]);
	const filtered = await composer.collect(FIX, { ignoreTest: true, deps2Exclude: /\/templates$/ });
	assert.deepEqual([...filtered.deps.keys()], [key("site"), "composer:twig/twig"]);
	assert.deepEqual(filtered.deps.get("composer:twig/twig").via, leaf.via);
});

test("Composer chains terminate cycles and retain one shortest path per root through diamonds", async t => {
	const dir = project(t, {
		"composer.json": { require: { "ACME/Root": "*", "acme/other": "*" } },
		"composer.lock": { packages: [pkg("root", ["left", "right", "other"]), pkg("other", ["leaf"]),
			pkg("left", ["leaf"]), pkg("right", ["leaf"]), pkg("leaf", ["root", "left"])] },
	});
	const { deps, warnings } = await composer.collect(dir);
	assert.deepEqual(warnings, []);
	assert.deepEqual(deps.get(key("leaf")).viaPaths, [[key("root"), key("left")], [key("other")]]);
	assert.equal(deps.get(key("other")).scope, "prod");
	assert.equal(deps.get(key("other")).via, undefined);
	for (const dep of deps.values()) for (const chain of dep.viaPaths || []) {
		assert.equal(new Set([...chain, dep.coordKey]).size, chain.length + 1);
		assert.ok(dep.viaPaths.length <= 2);
	}
});

test("Composer chains do not enumerate exponentially many diamond paths", async t => {
	const packages = [pkg("root", ["a0", "b0"])];
	for (let i = 0; i < 30; i++) for (const side of ["a", "b"]) {
		packages.push(pkg(`${side}${i}`, i === 29 ? ["leaf"] : [`a${i + 1}`, `b${i + 1}`]));
	}
	packages.push(pkg("leaf"));
	const dir = project(t, { "composer.json": { require: { "acme/root": "*" } }, "composer.lock": { packages } });
	const { deps } = await composer.collect(dir);
	assert.equal(deps.get(key("leaf")).depth, 31);
	assert.equal(deps.get(key("leaf")).viaPaths.length, 1);
});

test("Composer chains remain local to each lock and retain duplicate versions and direct precedence", async t => {
	const dir = project(t, {
		"a/composer.json": { require: { "acme/one": "*" } },
		"a/composer.lock": { packages: [pkg("one", ["leaf"]), pkg("leaf")] },
		"b/composer.json": { "require-dev": { "acme/two": "*" } },
		"b/composer.lock": { "packages-dev": [pkg("two", ["leaf"]), pkg("leaf", [], { version: "2.0.0" })] },
	});
	const dep = (await composer.collect(dir)).deps.get(key("leaf"));
	assert.deepEqual(dep.versions, ["1.0.0", "2.0.0"]);
	assert.equal(dep.scope, "transitive");
	assert.equal(dep.isDev, false);
	assert.deepEqual(dep.viaPaths, [[key("one")], [key("two")]]);
	assert.deepEqual(dep.occurrences.map(o => [o.version, o.scope, o.via]),
		[["1.0.0", "prod", [key("one")]], ["2.0.0", "dev", [key("two")]]]);
	fs.writeFileSync(path.join(dir, "b/composer.json"), JSON.stringify({ "require-dev": { "acme/two": "*", "acme/leaf": "*" } }));
	const mixed = (await composer.collect(dir)).deps.get(key("leaf"));
	assert.equal(mixed.scope, "prod");
	assert.equal(mixed.via, undefined);
	assert.equal(mixed.viaPaths, undefined);
	assert.deepEqual(mixed.occurrences[0].via, [key("one")]);
	assert.deepEqual(mixed.versionRelations, { "1.0.0": ["transitive"], "2.0.0": ["direct"] });
});

test("Composer does not select a version for ambiguous duplicate names in one lock", async t => {
	const dir = project(t, {
		"composer.json": { require: { "acme/root": "*" } },
		"composer.lock": { packages: [pkg("root", ["leaf"]), pkg("leaf"), pkg("leaf", [], { version: "2.0.0" })] },
	});
	const { deps, warnings } = await composer.collect(dir);
	assert.deepEqual(deps.get(key("leaf")).versions, ["1.0.0", "2.0.0"]);
	assert.equal(deps.get(key("leaf")).scope, "prod");
	assert.equal(deps.get(key("leaf")).via, undefined);
	assert.deepEqual(deps.get(key("leaf")).versionScopes, { "1.0.0": ["prod"], "2.0.0": ["prod"] });
	assert.match(warnings[0].message, /2 package\(s\)/);
});

test("Composer attribution retains proven production transitive scopes and development evidence per version", async t => {
	const dir = project(t, {
		"a/composer.json": { require: { "acme/one": "*" } },
		"a/composer.lock": { packages: [pkg("one", ["leaf"]), pkg("leaf")] },
		"b/composer.json": { require: { "acme/two": "*" } },
		"b/composer.lock": { packages: [pkg("two", ["leaf"]), pkg("leaf", [], { version: "2.0.0" })] },
		"c/composer.json": { "require-dev": { "acme/three": "*" } },
		"c/composer.lock": { "packages-dev": [pkg("three", ["leaf"]), pkg("leaf", [], { version: "3.0.0" })] },
	});
	const dep = (await composer.collect(dir)).deps.get(key("leaf"));
	const matches = dep.versions.map(version => ({ dep: { ...dep, version } }));
	require("../lib/findings/attribution").attributeMatchOrigins(matches);
	assert.deepEqual(matches.map(m => [m.dep.version, m.dep.scope, m.dep.isDev]),
		[["1.0.0", "transitive", false], ["2.0.0", "transitive", false], ["3.0.0", "transitive", true]]);
	assert.deepEqual(matches.map(m => m.dep.manifestPaths),
		["a", "b", "c"].map(name => [path.join(dir, name, "composer.lock")]));
	assert.deepEqual(dep.occurrences.map(o => o.scope), ["prod", "prod", "dev"]);
});

test("Composer attribution selects the chains belonging to the matched version", async t => {
	const dir = project(t, {
		"a/composer.json": { require: { "acme/one": "*" } },
		"a/composer.lock": { packages: [pkg("one", ["leaf"]), pkg("leaf")] },
		"b/composer.json": { require: { "acme/two": "*" } },
		"b/composer.lock": { packages: [pkg("two", ["leaf"]), pkg("leaf", [], { version: "2.0.0" })] },
	});
	const dep = (await composer.collect(dir)).deps.get(key("leaf"));
	const matches = dep.versions.map(version => ({ dep: { ...dep, version } }));
	require("../lib/findings/attribution").attributeMatchOrigins(matches);
	assert.deepEqual(matches.map(m => [m.dep.via, m.dep.viaPaths]),
		[[[key("one")], [[key("one")]]], [[key("two")], [[key("two")]]]]);
});

test("Composer keeps legacy scopes and raises coverage for locks without graph or manifest evidence", async t => {
	for (const manifest of [true, false]) {
		const dir = project(t, {
			...(manifest ? { "composer.json": { require: { "acme/root": "*" } } } : {}),
			"composer.lock": { packages: [pkg("root", [], { require: undefined }), pkg("leaf", [], { require: undefined })],
				"packages-dev": [pkg("dev", [], { require: undefined })] },
		});
		const { deps, warnings } = await composer.collect(dir);
		assert.deepEqual([...deps.values()].map(d => d.scope), ["prod", "prod", "dev"]);
		assert.ok([...deps.values()].every(d => !d.via && !d.viaPaths));
		assert.equal(warnings.length, 1);
		assert.equal(warnings[0].type, "dependency-coverage");
		assert.equal(require("../lib/scan/reliability").isBlocking(warnings[0]), false);
		assert.match(warnings[0].message, /existing scopes are retained, not evidence of direct dependencies/);
	}
});

test("Composer does not infer virtual links, package require-dev edges or roots from another project", async t => {
	const dir = project(t, {
		"a/composer.json": { require: { "acme/root": "*" } },
		"a/composer.lock": { packages: [pkg("root", ["virtual"], { "require-dev": { "acme/leaf": "*" } }),
			pkg("leaf", [], { provide: { "acme/virtual": "*" } })] },
		"b/composer.json": { require: { "acme/leaf": "*" } },
		"b/composer.lock": { packages: [] },
	});
	const { deps, warnings } = await composer.collect(dir);
	assert.equal(deps.get(key("leaf")).via, undefined);
	assert.equal(deps.get(key("leaf")).scope, "prod");
	assert.equal(warnings.length, 1);
});

test("Composer unknown installations prevent a coordinate-wide transitive verdict without erasing known chains", async t => {
	const dir = project(t, {
		"a/composer.json": { "require-dev": { "acme/dev": "*" } },
		"a/composer.lock": { "packages-dev": [pkg("dev", ["leaf"]), pkg("leaf")] },
		"b/composer.json": { require: { "acme/prod": "*" } },
		"b/composer.lock": { packages: [pkg("prod", ["leaf"]), pkg("leaf")] },
	});
	const known = (await composer.collect(dir)).deps.get(key("leaf"));
	assert.equal(known.scope, "transitive");
	assert.deepEqual(known.viaPaths, [[key("prod")], [key("dev")]]);
	assert.deepEqual(known.via, [key("prod")]);
	fs.mkdirSync(path.join(dir, "c"));
	fs.writeFileSync(path.join(dir, "c/composer.lock"), JSON.stringify({ packages: [pkg("leaf")] }));
	const { deps, warnings } = await composer.collect(dir);
	const mixed = deps.get(key("leaf"));
	assert.equal(mixed.scope, "prod");
	assert.equal(mixed.via, undefined);
	assert.equal(mixed.occurrences.filter(o => o.viaPaths?.length).length, 2);
	assert.deepEqual(mixed.versionRelations, { "1.0.0": ["transitive", "unknown"] });
	assert.equal(warnings.length, 1);
});

for (const scenario of [
	{ name: "codec output", expand: false },
	{ name: "source pipeline", expand: true },
	{ name: "root registry update", expand: false, latest: "9.9.9" },
]) test(`Composer offline update advice: ${scenario.name}`, async t => {
	t.mock.method(globalThis, "fetch", () => { throw new Error("offline report must not fetch"); });
	const { collectPackagistMatches } = require("../lib/providers/packagist/audit");
	const { attributeMatchOrigins } = require("../lib/findings/attribution");
	const { generateHtmlReport } = require("../lib/reports/cve-report");
	const { deps, warnings } = await composer.collect(FIX);
	// Packagist security-advisories response captured on 2026-12-13.
	const advisories = require("./fixtures/composer-chains/advisories.json");
	let matches = collectPackagistMatches(deps, advisories);
	assert.equal(matches.length, 1);
	const legacy = new Map([...deps].map(([key, dep]) => [key, { ...dep,
		scope: dep.isDev ? "dev" : "prod", via: undefined, viaPaths: undefined }]));
	const identities = matches => matches.map(m => [m.dep.coordKey, m.dep.version, m.cve.id]);
	assert.deepEqual(identities(matches), identities(collectPackagistMatches(legacy, advisories)));
	attributeMatchOrigins(matches);
	if (scenario.expand) matches = require("../lib/applications/inventory").expandComposerFindings(matches, FIX, []);
	const payload = { cveMatches: matches, resolvedDeps: deps, warnings,
		eolResults: [], obsoleteResults: [],
		outdatedResults: scenario.latest ? [{ dep: deps.get(key("site")), latest: scenario.latest }] : [],
		projectInfo: { name: "Composer chains", src: FIX }, locale: "en" };
	const { remediationPlan, findingKey } = require("../lib/findings/remediation-plan");
	const plan = remediationPlan(payload), changes = plan.owners.flatMap(o => o.changes);
	assert.equal(matches[0].dep.scope, "transitive");
	assert.deepEqual(changes.map(r => r.component).sort(), [key("site"), key("tests")]);
	for (const change of changes) {
		assert.deepEqual(change.findingIds, matches.map(findingKey));
		assert.deepEqual(change.components.map(c => [c.component, c.relation, c.findingIds]),
			[["composer:twig/twig", "transitive", matches.map(findingKey)]]);
		const chain = change.component === key("site") ? [key("site"), key("templates")] : [key("tests")];
		assert.ok(change.dependencyPaths.some(p => JSON.stringify(p) === JSON.stringify(chain)));
	}
	const site = changes.find(r => r.component === key("site"));
	assert.equal(site.target, scenario.latest || null);
	assert.equal(site.targetStatus, scenario.latest ? "latest-known" : "unknown");
	assert.deepEqual(require("../lib/reports/json-export").buildFindings(payload).remediation, plan);
	const html = generateHtmlReport(payload);
	const start = html.indexOf('id="ch8"');
	assert.ok(start > 0);
	const chapter = html.slice(start, html.indexOf('<details class="report-section"', start));
	assert.match(chapter, /composer:acme\/site/);
	assert.match(chapter, /composer:twig\/twig/);
	if (scenario.latest) {
		const { findOne, textContent } = require("domutils");
		const rootRow = findOne(n => n.attribs?.["data-remediation-id"] === site.id,
			require("htmlparser2").parseDocument(chapter).children);
		assert.ok(rootRow);
		assert.ok(textContent(rootRow).includes(scenario.latest));
		assert.match(textContent(rootRow), /Latest known; fix unverified/);
		assert.doesNotMatch(textContent(rootRow), /no update available/);
	}
});

test("Composer attribution and expansion retain development transitives and select each physical root", async t => {
	const dir = project(t, {
		"a/composer.json": { "require-dev": { "acme/tests": "*" } },
		"a/composer.lock": { "packages-dev": [pkg("tests", ["leaf"]), pkg("leaf")] },
		"b/composer.json": { require: { "acme/site": "*" } },
		"b/composer.lock": { packages: [pkg("site", ["leaf"]), pkg("leaf")] },
	});
	const dep = (await composer.collect(dir)).deps.get(key("leaf"));
	const snapshot = structuredClone(dep);
	const matches = [{ dep: { ...dep, version: "1.0.0" }, cve: { id: "CVE-2099-0001" } }];
	require("../lib/findings/attribution").attributeMatchOrigins(matches);
	assert.equal(matches[0].dep.scope, "transitive");
	assert.equal(matches[0].dep.isDev, false);
	assert.deepEqual(matches[0].dep.viaPaths, [[key("site")], [key("tests")]]);
	const expanded = require("../lib/applications/inventory").expandComposerFindings(matches, dir);
	assert.deepEqual(expanded.map(m => [m.dep.scope, m.dep.isDev, m.dep.via, m.dep.depth]),
		[["transitive", true, [key("tests")], 1], ["transitive", false, [key("site")], 1]]);
	assert.notEqual(expanded[0].findingId, expanded[1].findingId);
	assert.deepEqual(dep, snapshot);
});

test("Composer mixed direct or unknown installations never inherit another occurrence's chain", async t => {
	for (const relation of ["direct", "unknown", "unreachable"]) {
		const dir = project(t, {
			"a/composer.json": { require: { "acme/site": "*" } },
			"a/composer.lock": { packages: [pkg("site", ["leaf"]), pkg("leaf")] },
			...(relation === "unknown" ? {} : { "b/composer.json": { require: { [`acme/${relation === "direct" ? "leaf" : "elsewhere"}`]: "*" } } }),
			"b/composer.lock": { packages: [pkg("leaf")] },
		});
		const dep = (await composer.collect(dir)).deps.get(key("leaf"));
		const matches = [{ dep: { ...dep, version: "1.0.0" } }];
		require("../lib/findings/attribution").attributeMatchOrigins(matches);
		assert.equal(matches[0].dep.scope, "prod", relation);
		assert.equal(matches[0].dep.via, undefined, relation);
		const expanded = require("../lib/applications/inventory").expandComposerFindings(matches, dir);
		assert.deepEqual(expanded.map(m => [m.dep.scope, m.dep.via, m.dep.viaPaths, m.dep.depth]),
			[["transitive", [key("site")], [[key("site")]], 1], ["prod", undefined, undefined, undefined]], relation);
	}
});
