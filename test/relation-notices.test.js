const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { isBlocking, publication } = require("../lib/scan/reliability");
const { buildFindings } = require("../lib/reports/json-export");
const { generateHtmlReport } = require("../lib/reports/cve-report");

const cases = [
	["go", { "go.mod": "module example.com/app\ngo 1.21\nrequire example.com/leaf v1.0.0 // indirect\n" }, "dependency-chains-incomplete"],
	["nuget", { "packages.lock.json": JSON.stringify({ dependencies: { net8: { Leaf: { type: "Transitive", resolved: "1.0.0" } } } }) }, "nuget-dependency-chains"],
	["ruby", { "Gemfile.lock": "GEM\n  specs:\n    leaf (1.0.0)\n" }, "bundler-relations-unknown"],
	["pypi", { "poetry.lock": '[[package]]\nname = "leaf"\nversion = "1.0.0"\n' }, "dependency-relations"],
	["composer", { "composer.lock": JSON.stringify({ packages: [{ name: "acme/leaf", version: "1.0.0" }] }) }, "composer-graph-incomplete"],
	["gradle", { "build.gradle": 'dependencies { implementation "example:root:1.0" }',
		"gradle.lockfile": "example:root:1.0=runtimeClasspath\nexample:leaf:1.0=runtimeClasspath\n" }, null],
];

for (const [ecosystem, files, reason] of cases) test(`${ecosystem}: relation notices stay visible and strict publication remains complete`, async t => {
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), "relation-notices-"));
	t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
	for (const [name, content] of Object.entries(files)) fs.writeFileSync(path.join(dir, name), content);
	const { deps, warnings } = await require(`../lib/codecs/${ecosystem}.codec`).collect(dir, { offline: true });
	if (process.env.CHAINS_REPORT_DIR) {
		fs.mkdirSync(process.env.CHAINS_REPORT_DIR, { recursive: true });
		fs.writeFileSync(path.join(process.env.CHAINS_REPORT_DIR, `${ecosystem}-notices.json`), JSON.stringify({
			inventory: deps.size, warnings,
			publication: publication(warnings, { inventoryCount: deps.size }),
			strict: publication(warnings, { inventoryCount: deps.size, strict: ["inventory", "advisories"] }),
		}, null, 2));
	}
	assert.ok(deps.size > 0);
	assert.ok(warnings.length > 0);
	for (const notice of warnings) {
		if (reason) assert.equal(notice.reason, reason);
		assert.equal(notice.severity, "info");
		assert.equal(notice.affectsCompleteness, false);
		assert.equal(isBlocking(notice), false);
	}
	assert.deepEqual(publication(warnings, { inventoryCount: deps.size, strict: ["inventory", "advisories"] }),
		{ blockers: [], cancel: false, incomplete: false, reasons: [] });
	const input = { resolvedDeps: deps, warnings, projectInfo: { name: `${ecosystem} relation notice` }, locale: "en" };
	const json = buildFindings(input);
	assert.equal(json.summary.scanReliable, true);
	assert.equal(json.provenance.notices.length, warnings.length);
	const html = generateHtmlReport(input);
	assert.doesNotMatch(html, /class="fp-intro incomplete-banner"/);
	// Use a distinctive plain-text part of each notice, independent of HTML escaping.
	assert.ok(html.includes(warnings[0].message.split(/[<>&]/)[0]));
});

test("unreadable files block strict publication; versions the input leaves open are stated limits", async t => {
	for (const [ecosystem, files, type, failure] of [
		["composer", { "composer.lock": "not JSON" }, "parse-error", true],
		["nuget", { "packages.lock.json": "not JSON" }, "parse-error", true],
		["pypi", { "poetry.lock": "[[invalid" }, "parse-error", true],
		["go", { "go.mod": "module example.com/app\ngo 1.21\nrequire example.com/leaf v1.0.0\nreplace example.com/leaf => ./local\n" }, "local-replace", false],
		["gradle", { "build.gradle": 'dependencies { implementation "example:leaf:$missing" }' }, "unresolved-versions", false],
	]) {
		const dir = fs.mkdtempSync(path.join(os.tmpdir(), "inventory-notices-"));
		t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
		for (const [name, content] of Object.entries(files)) fs.writeFileSync(path.join(dir, name), content);
		const { deps, warnings } = await require(`../lib/codecs/${ecosystem}.codec`).collect(dir, { offline: true });
		assert.ok(warnings.some(w => w.type === type && isBlocking(w) === failure), ecosystem);
		assert.equal(publication(warnings, { inventoryCount: deps.size, strict: ["inventory"] }).cancel, failure, ecosystem);
	}
});
