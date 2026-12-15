const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const gradle = require("../lib/codecs/gradle.codec");
const { parseGradleLockfile } = require("../lib/codecs/gradle/parse");
const { expandWithTransitives, matchDepsAgainstCves } = require("../lib/advisories/cve-match");

function tree(t, files) {
	const root = fs.mkdtempSync(path.join(os.tmpdir(), "gradle-chains-"));
	// Hooks run in registration order: a cache opened under root is closed before root is removed (Windows).
	t.after(() => { require("../lib/cache/db").closeCacheDbs(); fs.rmSync(root, { recursive: true, force: true }); });
	for (const [file, text] of Object.entries(files)) {
		const fp = path.join(root, file);
		fs.mkdirSync(path.dirname(fp), { recursive: true });
		fs.writeFileSync(fp, text);
	}
	return root;
}

const lock = `example:root:2.0=compileClasspath,runtimeClasspath
example:leaf:1.0=runtimeClasspath
example:test-root:1.0=testCompileClasspath,testRuntimeClasspath
example:test-leaf:1.0=testRuntimeClasspath
empty=annotationProcessor
`;
const script = `dependencies {
 implementation("example:root:1.0")
 testImplementation("example:test-root:1.0")
 constraints { implementation("example:leaf:3.0") }
}
`;
const inventory = deps => [...deps.values()].map(d => [d.groupId, d.artifactId, d.version, d.versions, d.isDev, d.manifestPaths, d.versionPaths]);

function indexFor(deps) {
	const byPackageName = {};
	for (const d of deps.values()) {
		const key = `${d.groupId}:${d.artifactId}`;
		byPackageName[key.toLowerCase()] = [{ id: `CVE-2099-${Object.keys(byPackageName).length + 1000}`, severity: "HIGH",
			coordinateEvidence: "explicit-coordinate", exactPackageName: key,
			ranges: d.versions.map(version => ({ version, status: "affected" })),
		}];
	}
	return { byPackageName, byProduct: {} };
}
const findings = (deps, index) => matchDepsAgainstCves(deps, index).map(m => [m.dep.groupId, m.dep.artifactId, m.dep.version, m.cve.id]);

test("fully declared locks emit no coverage warning and pass strict inventory publication", async t => {
	const roots = [path.join(__dirname, "fixtures/gradle-groovy-lockfile"), tree(t, {
		"a/build.gradle": 'dependencies { implementation "example:a:1.0" }',
		"a/gradle.lockfile": "example:a:1.0=runtimeClasspath",
		"b/build.gradle.kts": 'dependencies { implementation("example:b:1.0") }',
		"b/gradle.lockfile": "example:b:1.0=runtimeClasspath",
	})];
	for (const root of roots) {
		const { deps, warnings } = await gradle.collect(root);
		assert.deepEqual(warnings, []);
		const result = require("../lib/scan/reliability").publication(warnings, { inventoryCount: deps.size, strict: ["inventory"] });
		assert.equal(result.cancel, false);
		assert.equal(result.incomplete, false);
	}
});

test("locked declarations distinguish direct/transitive without inventing edges or changing matching", async t => {
	const root = tree(t, { "gradle.lockfile": lock });
	const before = await gradle.collect(root);
	fs.writeFileSync(path.join(root, "build.gradle.kts"), script);
	const after = await gradle.collect(root);
	assert.deepEqual(inventory(after.deps), inventory(before.deps));
	assert.deepEqual(findings(after.deps, indexFor(before.deps)), findings(before.deps, indexFor(before.deps)));
	assert.equal(findings(after.deps, indexFor(before.deps)).length, 4);
	assert.deepEqual([...after.deps.values()].map(d => [d.name, d.scope, d.isDev]), [
		["root", "compile", false], ["leaf", "transitive", false],
		["test-root", "test", true], ["test-leaf", "transitive", true],
	]);
	for (const dep of after.deps.values()) {
		assert.equal(dep.via, undefined);
		assert.equal(dep.viaPaths, undefined);
	}
	assert.match(after.warnings[0].message, /2 locked entries.*no proven direct root/);
	assert.equal(after.warnings[0].type, "dependency-coverage");
	assert.equal(after.warnings[0].manifestPath, path.join(root, "gradle.lockfile"));
	await expandWithTransitives(after.deps, { fetcher: () => { throw Error("lockfiles must never trigger resolution"); } });
	assert.deepEqual(inventory(after.deps), inventory(before.deps));
});

test("lock alone, empty build, and catalog alone retain unknown directness with a notice", async t => {
	for (const files of [{}, { "build.gradle": "" }, { "gradle/libs.versions.toml": '[libraries]\nroot = "example:root:1.0"' }]) {
		const root = tree(t, { "gradle.lockfile": lock, ...files });
		const { deps, warnings } = await gradle.collect(root);
		assert.deepEqual([...deps.values()].map(d => d.scope), parseGradleLockfile(lock).deps.map(d => d.scope));
		assert.match(warnings[0].message, /4 entries retain their previous scope.*directness is unknown/);
	}
});

test("catalog references and explicit platforms are roots, unused aliases and management pins are not", async t => {
	const root = tree(t, {
		"build.gradle.kts": `dependencyManagement { dependencies { dependency("example:pinned:1.0") } }
dependencies { implementation(libs.root); implementation(platform("example:bom:1.0")) }`,
		"gradle/libs.versions.toml": '[libraries]\nroot = "example:root:1.0"\nunused = "example:unused:1.0"\n',
		"gradle.lockfile": ["root", "bom", "unused", "pinned"].map(n => `example:${n}:2.0=runtimeClasspath`).join("\n"),
	});
	const { deps } = await gradle.collect(root);
	assert.deepEqual([...deps.values()].map(d => [d.name, d.scope, d.version]), [
		["root", "compile", "2.0"], ["bom", "compile", "2.0"], ["unused", "transitive", "2.0"], ["pinned", "transitive", "2.0"],
	]);
});

test("unsupported declarations keep locked directness unknown, including mixed supported syntax", async t => {
	for (const declaration of [
		'implementation(group = "example", name = "app", version = "1.0")',
		'implementation(libs.bundles.security)',
		'implementation(appDependency)',
		'implementation(libs.missing)',
	]) {
		for (const known of ["", 'implementation("example:root:1.0")']) {
			const root = tree(t, {
				"build.gradle.kts": `dependencies { ${known}\n${declaration}\n }`,
				"gradle/libs.versions.toml": '[libraries]\napp = "example:app:1.0"\n[bundles]\nsecurity = ["app"]\n',
				"gradle.lockfile": "example:root:2.0=runtimeClasspath\nexample:app:1.0=runtimeClasspath\nexample:test:1.0=testRuntimeClasspath",
			});
			const { deps, warnings } = await gradle.collect(root);
			assert.deepEqual([...deps.values()].map(d => [d.scope, d.isDev]), [["compile", false], ["compile", false], ["test", true]], `${known}; ${declaration}`);
			assert.equal(findings(deps, indexFor(deps)).length, 3);
			assert.match(warnings[0].message, new RegExp(`${known ? 2 : 3} entries retain their previous scope.*directness is unknown`));
			assert.match(warnings[0].message, /declarations.*not fully understood/);
			for (const dep of deps.values()) {
				assert.equal(dep.via, undefined);
				assert.equal(dep.viaPaths, undefined);
			}
		}
	}
});

test("a nonempty build without recognized declarations cannot establish transitive directness", async t => {
	const root = tree(t, {
		"build.gradle.kts": 'plugins { java }',
		"gradle.lockfile": lock,
	});
	const { deps, warnings } = await gradle.collect(root);
	assert.deepEqual([...deps.values()].map(d => d.scope), parseGradleLockfile(lock).deps.map(d => d.scope));
	assert.match(warnings[0].message, /4 entries retain their previous scope.*directness is unknown/);
});

test("another project's declaration cannot prove a lock's root, and a missing local build stays unknown", async t => {
	const root = tree(t, {
		"a/build.gradle": 'dependencies { implementation "example:root:1.0" }',
		"a/gradle.lockfile": lock,
		"b/build.gradle": 'dependencies { implementation "example:leaf:1.0" }',
		"c/gradle.lockfile": 'example:orphan:1.0=runtimeClasspath',
	});
	const { deps, warnings } = await gradle.collect(root);
	assert.equal(deps.get("example:orphan").scope, "compile");
	assert.equal(deps.get("example:leaf").scope, "compile");
	assert.match(warnings.find(w => w.manifestPath.endsWith(path.join("a", "gradle.lockfile"))).message, /1 entries retain their previous scope/);
	assert.match(warnings.find(w => w.manifestPath.endsWith(path.join("c", "gradle.lockfile"))).message, /1 entries retain their previous scope/);
});

test("duplicate locked versions retain inventory and development flags; direct scope wins in either order", async t => {
	for (const lines of [
		['example:leaf:1.0=testRuntimeClasspath', 'example:leaf:2.0=runtimeClasspath'],
		['example:leaf:2.0=runtimeClasspath', 'example:leaf:1.0=testRuntimeClasspath'],
	]) {
		const root = tree(t, { "build.gradle": 'dependencies { implementation "example:root:1.0" }', "gradle.lockfile": lines.join("\n") });
		const { deps } = await gradle.collect(root);
		const leaf = deps.get("example:leaf");
		assert.equal(leaf.scope, "transitive");
		assert.equal(leaf.isDev, false);
		assert.equal(leaf.version, "2.0");
		assert.deepEqual([...leaf.versions].sort(), ["1.0", "2.0"]);
		assert.deepEqual(Object.keys(leaf.versionPaths).sort(), ["1.0", "2.0"]);
		assert.equal(findings(deps, indexFor(deps)).length, 2);
	}
	for (const [a, b] of [["testRuntimeClasspath", "runtimeClasspath"], ["runtimeClasspath", "testRuntimeClasspath"]]) {
		const root = tree(t, {
			"a/build.gradle": 'dependencies { implementation "example:root:1.0" }',
			"a/gradle.lockfile": `example:leaf:1.0=${a}`,
			"b/build.gradle": 'dependencies { implementation "example:leaf:2.0" }',
			"b/gradle.lockfile": `example:leaf:2.0=${b}`,
		});
		const { deps } = await gradle.collect(root);
		assert.notEqual(deps.get("example:leaf").scope, "transitive");
		assert.equal(deps.get("example:leaf").isDev, false);
		assert.deepEqual([...deps.get("example:leaf").versions].sort(), ["1.0", "2.0"]);
	}
});

async function graphFixture(t, extra = {}) {
	const root = tree(t, { "build.gradle.kts": fs.readFileSync(path.join(__dirname, "fixtures/gradle-chains/build.gradle.kts"), "utf8") });
	const graph = require("./fixtures/gradle-chains/graph.json");
	const cacheDir = path.join(root, "cache");
	const cache = require("../lib/providers/maven/cache");
	for (const [coord, children] of Object.entries(graph)) {
		const [g, a, v] = coord.split(":");
		const xml = `<project><modelVersion>4.0.0</modelVersion><groupId>${g}</groupId><artifactId>${a}</artifactId><version>${v}</version><dependencies>${children.map(c => {
			const [group, name, version] = c.split(":");
			return `<dependency><groupId>${group}</groupId><artifactId>${name}</artifactId><version>${version}</version></dependency>`;
		}).join("")}</dependencies></project>`;
		cache.write(path.join(cacheDir, `${g}__${a}__${v}.pom`), xml);
	}
	const collected = await gradle.collect(root);
	await expandWithTransitives(collected.deps, { offline: true, cacheDir, includeTestDeps: true,
		fetcher: () => { throw Error("offline fixture attempted network access"); }, ...extra });
	return { ...collected, root };
}

test("existing static resolution supplies chains, several roots, and dev-only provenance offline", async t => {
	const { deps, warnings } = await graphFixture(t);
	assert.equal(deps.size, 8);
	assert.equal([...deps.values()].filter(d => d.scope === "transitive").length, 5);
	assert.deepEqual(deps.get("example:shared").viaPaths, [["example:app"], ["example:alternate"]]);
	assert.deepEqual(deps.get("org.apache.logging.log4j:log4j-core").via, ["example:app", "example:middle"]);
	assert.deepEqual(deps.get("example:test-leaf").viaPaths, [["example:test-root"]]);
	assert.equal(deps.get("example:test-root").scope, "test");
	assert.equal(deps.get("example:test-leaf").scope, "transitive");
	assert.equal(deps.get("example:test-leaf").isDev, true);
	for (const d of deps.values()) {
		assert.equal(d.ecosystemType, "gradle");
		if (d.scope !== "transitive") continue;
		assert.deepEqual(d.viaPaths[0], d.via);
		assert.equal(new Set([...d.via, `${d.groupId}:${d.artifactId}`]).size, d.via.length + 1);
		assert.equal(d.depth, d.via.length);
	}
	assert.match(warnings[0].message, /POM-based transitive resolution can choose different versions/);
});

test("a cycle back to a root terminates and the existing depth bound limits static chains", async t => {
	let reachedLimit = false;
	const { deps } = await graphFixture(t, { maxDepth: 1, onDepthLimit: () => { reachedLimit = true; } });
	assert.equal(deps.size, 6);
	assert.equal(reachedLimit, true);
	assert.equal(deps.has("org.apache.logging.log4j:log4j-core"), false);
	for (const d of deps.values()) if (d.via) assert.equal(d.via.length, 1);
});

test("offline Fix Recos puts a vulnerable static transitive under its direct root", async t => {
	const { deps, warnings, root } = await graphFixture(t);
	const key = "org.apache.logging.log4j:log4j-core";
	const cveMatches = matchDepsAgainstCves(deps, { byPackageName: {
		[key]: [{ id: "CVE-2021-44228", severity: "CRITICAL", coordinateEvidence: "explicit-coordinate", exactPackageName: key,
			ranges: [{ version: "2.0", lessThan: "2.15.0", status: "affected" }] }],
	} });
	assert.equal(cveMatches.length, 1);
	const payload = {
		cveMatches, devCveMatches: [], embeddedMatches: [], retireMatches: [],
		eolResults: [], obsoleteResults: [], outdatedResults: [], resolvedDeps: deps,
		projectInfo: { name: "Gradle chain fixture", provenance: { mode: "offline" } }, warnings, locale: "en",
	};
	const { remediationPlan, findingKey } = require("../lib/findings/remediation-plan");
	const plan = remediationPlan(payload), changes = plan.owners.flatMap(o => o.changes);
	assert.deepEqual(plan.owners.map(o => o.location), [path.join(root, "build.gradle.kts")]);
	assert.deepEqual(changes.map(r => r.component), ["example:app"]);
	assert.deepEqual(changes[0].findingIds, cveMatches.map(findingKey));
	assert.deepEqual(changes[0].components.map(c => [c.component, c.relation, c.findingIds]),
		[[`maven:${key}`, "transitive", cveMatches.map(findingKey)]]);
	assert.ok(changes[0].dependencyPaths.some(p => p[0] === "example:app"));
	const html = require("../lib/reports/cve-report").generateHtmlReport(payload);
	fs.writeFileSync(path.join(root, "report.html"), html);
	const chapter = html.slice(html.indexOf('id="ch8"'), html.indexOf('id="chscan"'));
	assert.ok(chapter.length > 0);
	assert.match(chapter, /example:app/);
	assert.match(chapter, /org.apache.logging.log4j:(?:<br>)?log4j-core/);
});

test("locked vulnerable transitives leave direct update advice without a fabricated dispatch root", async t => {
	const root = tree(t, {
		"build.gradle.kts": 'dependencies { implementation("example:app:1.0") }',
		"gradle.lockfile": 'example:app:1.0=runtimeClasspath\norg.apache.logging.log4j:log4j-core:2.14.1=runtimeClasspath\n',
	});
	const { deps, warnings } = await gradle.collect(root);
	const key = "org.apache.logging.log4j:log4j-core";
	const index = { byPackageName: { [key]: [{ id: "CVE-2021-44228", severity: "CRITICAL",
		coordinateEvidence: "explicit-coordinate", exactPackageName: key,
		ranges: [{ version: "2.0", lessThan: "2.15.0", status: "affected" }],
	}] } };
	const previous = new Map([...deps].map(([k, d]) => [k, { ...d, scope: d.isDev ? "test" : "compile" }]));
	assert.deepEqual(findings(previous, index), findings(deps, index));
	const payload = { cveMatches: matchDepsAgainstCves(deps, index), eolResults: [], obsoleteResults: [], outdatedResults: [],
		resolvedDeps: deps, projectInfo: { name: "Locked Gradle fixture" }, warnings, locale: "en" };
	const { remediationPlan, findingKey } = require("../lib/findings/remediation-plan");
	const plan = remediationPlan(payload);
	assert.equal(plan.owners.length, 1);
	assert.deepEqual(plan.owners[0].changes, []);
	const exceptions = plan.owners[0].exceptions;
	assert.deepEqual(exceptions.map(r => [r.component, r.reason, r.findingIds]),
		[[payload.cveMatches[0].dep.coordKey, "no-direct-root", payload.cveMatches.map(findingKey)]]);
	assert.deepEqual(plan.summary.findingIds, payload.cveMatches.map(findingKey));
	assert.ok(exceptions.every(r => !r.dependencyPaths?.length));
	assert.deepEqual(require("../lib/reports/json-export").buildFindings(payload).remediation, plan);
	const html = require("../lib/reports/cve-report").generateHtmlReport(payload);
	const chapter = html.slice(html.indexOf('id="ch8"'), html.indexOf('id="chscan"'));
	assert.match(chapter, /org.apache.logging.log4j:log4j-core/);
	assert.match(chapter, /No direct root known/);
	assert.doesNotMatch(chapter, /example:app/);
	assert.equal(deps.get(key).via, undefined);
});

test("source transitive ownership uses only recorded root manifests and keeps missing ownership explicit", () => {
	const { buildRemediationPlan, findingKey } = require("../lib/findings/remediation-plan");
	const roots = ["app", "alternate"].map(name => ({ ecosystem: "maven", ecosystemType: "gradle", groupId: "example",
		artifactId: name, version: "1", scope: "compile", manifestPaths: [`${name}/build.gradle.kts`] }));
	const match = { dep: { ecosystem: "maven", ecosystemType: "gradle", groupId: "example", artifactId: "leaf",
		version: "1", scope: "transitive", pomPaths: [], via: ["example:app"], viaPaths: [["example:app"], ["example:alternate"]] },
		cve: { id: "CVE-2099-1001", severity: "HIGH", fixVersion: "2" } };
	const snapshot = structuredClone({ roots, match });
	const build = inventory => buildRemediationPlan({ cveMatches: [match], resolvedDeps: new Map(inventory.map(r => [r.artifactId, r])) });
	const plan = build(roots);
	assert.deepEqual(plan.owners.map(o => [o.location, o.changes.map(r => r.component), o.exceptions]),
		[["app/build.gradle.kts", ["example:app"], []], ["alternate/build.gradle.kts", ["example:alternate"], []]]);
	for (const owner of plan.owners) {
		const change = owner.changes[0];
		assert.deepEqual(change.findingIds, [findingKey(match)]);
		assert.ok(change.dependencyPaths.every(p => p[0] === change.component));
		assert.deepEqual(change.components.map(c => [c.component, c.relation]), [["maven:example:leaf", "transitive"]]);
	}
	const partial = build([roots[0]]);
	assert.deepEqual(partial.owners.flatMap(o => o.changes.map(r => r.component)), ["example:app"]);
	const unresolved = partial.owners.find(o => o.location === null);
	assert.ok(unresolved);
	assert.deepEqual(unresolved.exceptions.map(r => [r.component, r.reason, r.findingIds]),
		[["maven:example:leaf", "ownership-unresolved", [findingKey(match)]]]);
	const absent = build([]);
	assert.equal(absent.summary.directChanges, 0);
	assert.deepEqual(absent.owners[0].exceptions.map(r => r.reason), ["ownership-unresolved"]);
	assert.deepEqual({ roots, match }, snapshot);
});
