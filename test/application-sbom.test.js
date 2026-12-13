const { test } = require("node:test");
const assert = require("node:assert/strict");
const path = require("node:path");
const fs = require("node:fs");
const os = require("node:os");
const { buildCycloneDx } = require("../lib/reports/sbom-export");
const { runApplicationPlugins } = require("../lib/applications/plugins/runner");
const { allApplicationPlugins } = require("../lib/applications/plugins");
const composer = require("../lib/codecs/composer.codec");

const hasProperty = (component, name, value) => component.properties?.some(p => p.name === name && p.value === value);

test("Drupal 7 modules in one directory retain distinct inventory and advisory references", async () => {
	const root = fs.mkdtempSync(path.join(os.tmpdir(), "fad-drupal7-siblings-"));
	try {
		require("./helpers/drupal7-tree")(root);
		fs.writeFileSync(path.join(root, "sites/all/modules/views/views_ui.info"),
			'name = Views UI\ncore = 7.x\nversion = "7.x-3.20"\nproject = "views"\n');
		const result = await runApplicationPlugins(root, { plugins: allApplicationPlugins(), offline: true });
		const modules = result.inventory.filter(c => ["views", "views_ui"].includes(c.machineName));
		assert.equal(modules.length, 2);
		assert.notEqual(modules[0].id, modules[1].id);
		// Synthetic findings exercise owner references; Drupal 7 advisory coverage remains unsupported.
		const findings = modules.map(c => ({ ownerComponentIds: [c.id], applicationIds: [c.applicationId],
			dep: { ecosystem: "composer", namespace: "drupal", name: "views", version: c.version,
				coordKey: "composer:drupal/views", provenance: "application", manifestPaths: [c.evidence[0].path] },
			cve: { id: `TEST-${c.machineName}` } }));
		const bom = buildCycloneDx(new Map(), findings, { applications: result.applications, applicationInventory: result.inventory });
		assert.equal(bom.components.length, 4);
		assert.equal(new Set(bom.components.map(c => c["bom-ref"])).size, 4);
		for (const component of modules) {
			const exported = bom.components.find(c => c["bom-ref"] === component.id);
			assert.equal(exported.name, component.name);
			assert.ok(hasProperty(exported, "fad:evidence-path", component.evidence[0].path));
			assert.deepEqual(bom.vulnerabilities.find(v => v.id === `TEST-${component.machineName}`).affects, [{ ref: component.id }]);
		}
	} finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test("the synthetic Drupal 7 release exports core, System and Views without a finding", async () => {
	const root = fs.mkdtempSync(path.join(os.tmpdir(), "fad-drupal7-sbom-"));
	try {
		require("./helpers/drupal7-tree")(root);
		const { deps } = await composer.collect(root);
		const result = await runApplicationPlugins(root, { plugins: allApplicationPlugins(), resolvedDeps: deps,
			activeCodecIds: ["composer"], offline: true });
		const bom = buildCycloneDx(deps, result.findings, { projectInfo: { src: root },
			applications: result.applications, applicationInventory: result.inventory });
		assert.equal(result.inventory.length, 3);
		assert.deepEqual(bom.components.map(c => [c.name, c.version, c.purl]), [
			["Drupal", "7.101", "pkg:composer/drupal/core@7.101"],
			["System", "7.101", "pkg:composer/drupal/drupal@7.101"],
			["Views", "7.x-3.20", "pkg:composer/drupal/views@7.x-3.20"],
		]);
		assert.equal(bom.vulnerabilities.length, 0);
		assert.equal(result.coverage.find(c => c.capability === "advisories").result, "indeterminate");
	} finally { fs.rmSync(root, { recursive: true, force: true }); }
});

for (const [fixture, family, inventoryCount, beforeCount, afterCount] of [
	["drupal-custom", "drupal", 2, 4, 5],
	["wordpress-custom", "wordpress", 3, 1, 4],
	["php-symfony54", "symfony", 11, 11, 11],
	["spip-custom", "spip", 3, 1, 4],
]) test(`${family} fixture inventory reaches CycloneDX without findings`, async () => {
	const root = path.join(__dirname, "fixtures", fixture);
	const { deps } = await composer.collect(root);
	const result = await runApplicationPlugins(root, { plugins: allApplicationPlugins(), resolvedDeps: deps,
		activeCodecIds: ["composer", "npm"], offline: true });
	assert.deepEqual(result.applications.map(a => a.type), [family]);
	assert.equal(result.inventory.length, inventoryCount);
	assert.equal(result.findings.length, 0);
	const opts = { projectInfo: { src: root }, applications: result.applications, applicationInventory: result.inventory };
	const original = JSON.stringify(result.inventory);
	const dependencies = buildCycloneDx(deps, [], { projectInfo: opts.projectInfo });
	const bom = buildCycloneDx(deps, [], opts);
	assert.equal(dependencies.components.length, beforeCount);
	assert.equal(bom.components.length, afterCount);
	assert.equal(JSON.stringify(result.inventory), original, "export does not mutate inventory");
	assert.equal(new Set(bom.components.map(c => c["bom-ref"])).size, afterCount);
	for (const dep of dependencies.components) {
		const exported = bom.components.find(c => c["bom-ref"] === dep["bom-ref"]);
		assert.ok(exported, "no dependency disappears");
		for (const [key, value] of Object.entries(dep)) if (key !== "properties") assert.deepEqual(exported[key], value);
	}
	for (const item of result.inventory) {
		const exported = bom.components.filter(c => hasProperty(c, "fad:component-id", item.id));
		assert.equal(exported.length, 1, item.id);
		assert.equal(exported[0].version, item.version || undefined);
		assert.ok(hasProperty(exported[0], "fad:application-id", item.applicationId));
		for (const evidence of item.evidence || []) assert.ok(hasProperty(exported[0], "fad:evidence-path", evidence.path));
	}
});

test("local components retain report identity, evidence and unknown versions without guessed purls", () => {
	const applications = [{ id: "wp", type: "wordpress", root: "." }, { id: "spip", type: "spip", root: "spip" }];
	const applicationInventory = [
		{ id: "private-plugin", applicationId: "wp", kind: "plugin", name: "Private plugin", slug: "private", visibility: "private", version: null, evidence: [{ path: "wp-content/plugins/private/main.php" }] },
		{ id: "local-theme", applicationId: "wp", kind: "theme", name: "Local theme", slug: "local", version: "2", evidence: [{ path: "wp-content/themes/local/style.css" }] },
		{ id: "spip-plugin", applicationId: "spip", kind: "plugin", name: "Local SPIP", version: null, evidence: [{ path: "spip/plugins/local/paquet.xml" }] },
	];
	const bom = buildCycloneDx(new Map(), [], { applications, applicationInventory });
	assert.equal(bom.components.length, 3);
	for (const item of applicationInventory) {
		const component = bom.components.find(c => c["bom-ref"] === item.id);
		assert.equal(component.name, item.name);
		assert.equal(component.purl, undefined);
		if (!item.version) {
			assert.equal(Object.hasOwn(component, "version"), false);
			assert.ok(hasProperty(component, "fad:version-status", "unknown"));
		}
	}
});

test("WordPress catalogue components and findings share one occurrence per application", () => {
	const applications = ["a", "b"].map(root => ({ id: root, type: "wordpress", root }));
	const applicationInventory = applications.map(app => ({ id: `${app.id}:plugin`, applicationId: app.id,
		kind: "plugin", name: "Example", releaseSlug: "example", version: "1.2", evidence: [{ path: `${app.root}/plugin.php` }] }));
	const findings = applicationInventory.map(c => ({ ownerComponentIds: [c.id], applicationIds: [c.applicationId],
		dep: { ecosystem: "wordpress", namespace: "wordpress/plugin", name: "example", version: c.version,
			coordKey: "wordpress:plugin:example", provenance: "application", manifestPaths: [c.evidence[0].path] },
		cve: { id: `CVE-2099-${c.applicationId}` } }));
	const bom = buildCycloneDx(new Map(), [...findings, findings[0]], { applications, applicationInventory });
	assert.equal(bom.components.length, 2);
	for (const [index, component] of bom.components.entries()) {
		assert.equal(component.purl, "pkg:generic/wordpress/plugin/example@1.2");
		assert.deepEqual(bom.vulnerabilities[index].affects, [{ ref: component["bom-ref"] }]);
	}
	const withoutOwner = buildCycloneDx(new Map(), findings.map(f => ({ ...f, ownerComponentIds: [] })), { applications, applicationInventory });
	assert.equal(withoutOwner.components.length, 2, "evidence also joins findings that lack owner ids");
});

test("Composer inventory and advisory reuse only the proven installation and version", () => {
	const dep = { ecosystem: "composer", namespace: "drupal", name: "core", coordKey: "composer:drupal/core", version: "10.3.1",
		occurrences: ["a", "b"].map(site => ({ version: "10.3.1", manifestPath: `/audit/${site}/composer.lock` })) };
	const applications = ["a", "b", "c"].map(root => ({ id: root, type: "drupal", root }));
	const applicationInventory = applications.map(app => ({ id: `${app.id}:core`, applicationId: app.id,
		kind: "core", name: "Drupal", coord: "drupal/core", version: "10.3.1",
		evidence: [{ path: `${app.root}/core/lib/Drupal.php` }, { path: `${app.root}/composer.lock` }] }));
	applicationInventory.push({ ...applicationInventory[0], id: "a:unknown", version: null });
	const finding = { ownerComponentIds: ["a:core"], applicationIds: ["a"], dep: { ...dep, occurrences: undefined,
		provenance: "application", manifestPaths: ["a/composer.lock"] }, cve: { id: "CVE-2099-0001" } };
	const bom = buildCycloneDx(new Map([[dep.coordKey, dep]]), [finding], {
		projectInfo: { src: "/audit" }, applications, applicationInventory });
	assert.equal(bom.components.length, 4);
	const exported = id => bom.components.find(c => hasProperty(c, "fad:component-id", id));
	assert.deepEqual(bom.vulnerabilities[0].affects, [{ ref: exported("a:core")["bom-ref"] }]);
	assert.notEqual(exported("a:core")["bom-ref"], exported("b:core")["bom-ref"]);
	assert.equal(exported("a:unknown").version, undefined);
	assert.equal(exported("a:unknown").purl, "pkg:composer/drupal/core");
	assert.ok(hasProperty(exported("a:unknown"), "fad:version-status", "unknown"));
	assert.equal(exported("c:core")["bom-ref"], "c:core");
});

test("a WordPress catalogue finding does not duplicate its existing Composer component", () => {
	const dep = { ecosystem: "composer", namespace: "acme", name: "plugin", version: "1", coordKey: "composer:acme/plugin" };
	const component = { id: "wp:plugin", applicationId: "wp", kind: "plugin", name: "Example", coord: "acme/plugin",
		version: "1", releaseSlug: "example", evidence: [{ path: "plugin/main.php" }] };
	const finding = { ownerComponentIds: [component.id], dep: { ecosystem: "wordpress", namespace: "wordpress/plugin", name: "example",
		version: "1", coordKey: "wordpress:plugin:example", provenance: "application", manifestPaths: ["plugin/main.php"] },
		cve: { id: "WF-example" } };
	const bom = buildCycloneDx(new Map([[dep.coordKey, dep]]), [finding], {
		applications: [{ id: "wp", type: "wordpress", root: "." }], applicationInventory: [component] });
	assert.equal(bom.components.length, 1);
	assert.equal(bom.components[0].purl, "pkg:composer/acme/plugin@1");
	assert.deepEqual(bom.vulnerabilities[0].affects, [{ ref: bom.components[0]["bom-ref"] }]);
});

for (const manifest of ["composer.json", "web/modules/example/composer.lock"]) {
	test(`an application component reuses its dependency in ${manifest}`, () => {
		const dep = { ecosystem: "composer", namespace: "drupal", name: "example", version: "1", coordKey: "composer:drupal/example",
			occurrences: [{ version: "1", manifestPath: `/audit/${manifest}` }] };
		const component = { id: "drupal:example", applicationId: "drupal", kind: "module", name: "Example", coord: "drupal/example",
			version: "1", path: "web/modules/example", evidence: [{ path: "web/modules/example/example.info.yml" }] };
		const bom = buildCycloneDx(new Map([[dep.coordKey, dep]]), [], { projectInfo: { src: "/audit" },
			applications: [{ id: "drupal", type: "drupal", root: "." }], applicationInventory: [component] });
		assert.equal(bom.components.length, 1);
		assert.ok(hasProperty(bom.components[0], "fad:component-id", component.id));
	});
}
