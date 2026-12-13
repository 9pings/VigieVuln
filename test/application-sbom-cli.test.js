const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const { runApplicationPlugins } = require("../lib/applications/plugins/runner");
const drupal = require("../lib/applications/plugins/drupal");

function assertInventory(bom, inventory) {
	assert.equal(inventory.length, 3);
	assert.equal(bom.components.length, inventory.length);
	for (const item of inventory) {
		const component = bom.components.find(c => c["bom-ref"] === item.id);
		assert.ok(component, item.id);
		assert.equal(component.name, item.name);
		assert.equal(component.version, item.version);
		assert.ok(component.properties.some(p => p.name === "fad:application-id" && p.value === item.applicationId));
	}
}

test("scan --report-sbom exports the Drupal 7 inventory without findings", () => {
	const temp = fs.mkdtempSync(path.join(os.tmpdir(), "fad-sbom-cli-"));
	try {
		const root = path.join(temp, "site"), out = path.join(temp, "out");
		require("./helpers/drupal7-tree")(root);
		const raw = path.join(out, "raw.json"), sbom = path.join(out, "inv.cdx.json");
		const run = spawnSync(process.execPath, [path.join(__dirname, "..", "vigievuln.js"), "scan", root,
			"--offline", "--report-json", raw,
			"--report-sbom", sbom, "--report-output", out], {
			cwd: temp, encoding: "utf8", timeout: 30000,
			env: { ...process.env, HOME: temp, USERPROFILE: temp, FAD_CHECKER_ENV: "", VIGIEVULN_ENV: "", NO_COLOR: "1" },
		});
		assert.ifError(run.error);
		assert.equal(run.status, 0, run.stdout + run.stderr);
		const report = JSON.parse(fs.readFileSync(raw, "utf8"));
		const bom = JSON.parse(fs.readFileSync(sbom, "utf8"));
		assert.equal(report.applications[0].layout, "drupal7");
		assert.equal(bom.vulnerabilities.length, 0);
		assertInventory(bom, report.applicationInventory);
	} finally { fs.rmSync(temp, { recursive: true, force: true }); }
});

test("system scan SBOM writer forwards application inventory", async () => {
	const temp = fs.mkdtempSync(path.join(os.tmpdir(), "fad-system-sbom-"));
	try {
		const root = path.join(temp, "site"), sbom = path.join(temp, "inv.cdx.json");
		require("./helpers/drupal7-tree")(root);
		const result = await runApplicationPlugins(root, { plugins: [drupal], selection: "drupal", offline: true });
		require("../lib/cli-image").REPORTS.sbom.write({ resolvedDeps: new Map(), cveMatches: [],
			projectInfo: { src: root }, applications: result.applications, applicationInventory: result.inventory }, sbom);
		assertInventory(JSON.parse(fs.readFileSync(sbom, "utf8")), result.inventory);
	} finally { fs.rmSync(temp, { recursive: true, force: true }); }
});
