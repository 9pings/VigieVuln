const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { buildRemediationPlan } = require("../lib/findings/remediation-plan");
const { attributeMatchOrigins } = require("../lib/findings/attribution");
const { buildFindings } = require("../lib/reports/json-export");
const { generateHtmlReport } = require("../lib/reports/cve-report");
const { serializeDeps } = require("../lib/inventory/deps-descriptor");
const { buildProjectDescriptor } = require("../lib/inventory/project-descriptor");

function workspace(t, files) {
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), "remediation-relations-"));
	t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
	for (const [file, text] of Object.entries(files)) {
		const fp = path.join(dir, file);
		fs.mkdirSync(path.dirname(fp), { recursive: true });
		fs.writeFileSync(fp, text);
	}
	return dir;
}

// Advisory inputs are synthetic; dependency evidence comes from the real codecs.
const finding = dep => ({ dep, cve: { id: "CVE-2099-1001", severity: "HIGH", fixVersion: "3" } });
const payloadFor = (deps, warnings, matches) => ({
	cveMatches: matches, resolvedDeps: deps, warnings, devCveMatches: [], embeddedMatches: [], retireMatches: [],
	eolResults: [], obsoleteResults: [], outdatedResults: [], projectInfo: { name: "Relation fixture" },
});
const withoutRelations = dep => { const { versionRelations, ...rest } = dep; return rest; };
const cases = [
	["ruby", "ruby:leaf", "compile", {
		"Gemfile.lock": "GEM\n  specs:\n    app (1)\n      leaf (= 1)\n    leaf (1)\n    leaf (2)\nDEPENDENCIES\n  app\n",
	}],
	["pypi", "pypi:leaf", "prod", {
		"poetry.lock": '[[package]]\nname="leaf"\nversion="1"\n',
	}],
	["gradle", "example:leaf", "compile", {
		"gradle.lockfile": "example:leaf:1=runtimeClasspath\n",
	}],
];

for (const [ecosystem, key, scope, files] of cases) {
	test(`${ecosystem}: unknown codec directness is an ownership exception, never a direct change`, async t => {
		const { deps, warnings } = await require(`../lib/codecs/${ecosystem}.codec`).collect(workspace(t, files), { offline: true });
		const dep = deps.get(key);
		assert.equal(dep.scope, scope);
		assert.ok(warnings.some(w => w.type === "dependency-coverage" && w.severity === "info" && w.affectsCompleteness === false));
		const plan = buildRemediationPlan({ cveMatches: [finding(dep)], resolvedDeps: deps, warnings });
		t.diagnostic(JSON.stringify({ directChanges: plan.summary.directChanges, exceptions: plan.summary.exceptions, findings: plan.summary.findingIds.length }));
		assert.equal(plan.summary.directChanges, 0);
		assert.equal(plan.summary.exceptions, 1);
		assert.deepEqual(plan.owners.flatMap(o => o.exceptions).map(e => e.reason), ["direct-relation-unknown"]);
		assert.equal(plan.summary.findingIds.length, 1);
		const matches = [finding(dep)];
		attributeMatchOrigins(matches);
		assert.equal(matches[0].dep.scope, scope);
		assert.deepEqual(matches[0].dep.versionRelations[dep.version], ["unknown"]);
		const payload = payloadFor(deps, warnings, matches);
		const json = buildFindings(payload);
		assert.equal(json.cve.length, 1);
		assert.equal(json.cve[0].dep.scope, scope);
		assert.equal(json.remediation.summary.directChanges, 0);
		assert.equal(json.remediation.owners[0].exceptions[0].reason, "direct-relation-unknown");
		assert.equal(json.provenance.notices.length, warnings.length);
		assert.equal(json.summary.scanReliable, true);
		const html = generateHtmlReport(payload);
		assert.match(html, /Direct relationship unknown/);
		assert.match(html, /class="chip direct"/); // The source finding column still uses historical scope.
		const { parseDocument, DomUtils } = require("htmlparser2");
		const text = DomUtils.textContent(parseDocument(html));
		for (const warning of warnings) assert.ok(text.includes(warning.message));
		assert.ok(buildProjectDescriptor(deps).deps.filter(d => d.name === dep.name).every(d => d.relation === "unknown"));
		// The legacy cache descriptor intentionally omits non-Cargo relation evidence.
		assert.deepEqual(serializeDeps(deps, { generatedAt: "fixed" }),
			serializeDeps(new Map([...deps].map(([key, d]) => [key, withoutRelations(d)])), { generatedAt: "fixed" }));
	});
}

const provenCases = [
	["ruby", "ruby:app", "ruby:leaf", {
		"Gemfile.lock": "GEM\n  specs:\n    app (1)\n      leaf\n    leaf (1)\nDEPENDENCIES\n  app\n",
	}],
	["pypi", "pypi:app", "pypi:leaf", {
		"pyproject.toml": '[project]\ndependencies=["app==1"]\n',
		"poetry.lock": '[[package]]\nname="app"\nversion="1"\n[package.dependencies]\nleaf="1"\n[[package]]\nname="leaf"\nversion="1"\n',
	}],
	["gradle", "example:app", "example:leaf", {
		"build.gradle": 'dependencies { implementation "example:app:1" }',
		"gradle.lockfile": "example:app:1=runtimeClasspath\nexample:leaf:1=runtimeClasspath\n",
	}],
];

for (const [ecosystem, root, leaf, files] of provenCases) {
	test(`${ecosystem}: proven direct and transitive evidence preserves attribution and renderings`, async t => {
		const { deps, warnings } = await require(`../lib/codecs/${ecosystem}.codec`).collect(workspace(t, files), { offline: true });
		assert.deepEqual(deps.get(root).versionRelations["1"], ["direct"]);
		assert.deepEqual(deps.get(leaf).versionRelations["1"], ["transitive"]);
		const beforeDeps = new Map([...deps].map(([key, d]) => [key, withoutRelations(d)]));
		const matches = [finding(deps.get(root)), finding(deps.get(leaf))];
		const beforeMatches = [finding(beforeDeps.get(root)), finding(beforeDeps.get(leaf))];
		attributeMatchOrigins(matches);
		attributeMatchOrigins(beforeMatches);
		assert.deepEqual(matches.map(m => withoutRelations(m.dep)), beforeMatches.map(m => m.dep));
		const payload = payloadFor(deps, warnings, matches), before = payloadFor(beforeDeps, warnings, beforeMatches);
		assert.deepEqual(buildRemediationPlan(payload), buildRemediationPlan(before));
		assert.equal(generateHtmlReport(payload), generateHtmlReport(before));
		const json = buildFindings(payload), previous = buildFindings(before);
		assert.deepEqual(json.cve.map(f => f.dep.managerRelation), ['direct', 'transitive']);
		const omitReportRelation = ({ dep: { managerRelation, ...dep }, ...f }) => ({ ...f, dep });
		assert.deepEqual(json.cve.map(omitReportRelation), previous.cve.map(omitReportRelation));
		assert.deepEqual(json.remediation, previous.remediation);
		assert.deepEqual(json.provenance, previous.provenance);
		assert.deepEqual(buildProjectDescriptor(deps).deps.map(d => [d.name, d.relation]), [["app", "direct"], ["leaf", "transitive"]]);
		assert.deepEqual(serializeDeps(deps, { generatedAt: "fixed" }), serializeDeps(beforeDeps, { generatedAt: "fixed" }));
	});
}

test("PyPI flat locks, requirements comments and manifest pins retain explicit evidence", async t => {
	for (const [files, expected] of [
		[{ "Pipfile.lock": JSON.stringify({ default: { leaf: { version: "==1" } } }) }, "unknown"],
		[{ "Pipfile.lock": JSON.stringify({ default: { leaf: { version: "==1" } } }), "Pipfile": '[packages]\nleaf="*"' }, "direct"],
		[{ "requirements.txt": "leaf==1\n" }, "unknown"],
		[{ "requirements.txt": "leaf==1\n    # via -r requirements.in\n" }, "direct"],
		[{ "pyproject.toml": '[project]\ndependencies=["leaf==1"]' }, "direct"],
	]) {
		const { deps } = await require("../lib/codecs/pypi.codec").collect(workspace(t, files), { offline: true });
		const dep = deps.get("pypi:leaf");
		assert.deepEqual(dep.versionRelations["1"], [expected]);
		const plan = buildRemediationPlan({ cveMatches: [finding(dep)], resolvedDeps: deps });
		assert.equal(plan.summary.directChanges, expected === "direct" ? 1 : 0);
		assert.equal(plan.summary.exceptions, expected === "direct" ? 0 : 1);
	}
});

for (const [ecosystem, key, files] of [
	["pypi", "pypi:leaf", {
		"a/poetry.lock": '[[package]]\nname="leaf"\nversion="1"',
		"b/pyproject.toml": '[project]\ndependencies=["leaf==2"]',
	}],
	["gradle", "example:leaf", {
		"a/gradle.lockfile": "example:leaf:1=runtimeClasspath",
		"b/build.gradle": 'dependencies { implementation "example:leaf:2" }',
	}],
]) {
	test(`${ecosystem}: merging a direct version cannot make an unknown version direct`, async t => {
		const { deps } = await require(`../lib/codecs/${ecosystem}.codec`).collect(workspace(t, files), { offline: true });
		const dep = deps.get(key);
		assert.deepEqual(dep.versionRelations, { "1": ["unknown"], "2": ["direct"] });
		for (const version of ["1", "2"]) {
			const matches = [finding({ ...dep, version })];
			attributeMatchOrigins(matches);
			const plan = buildRemediationPlan({ cveMatches: matches, resolvedDeps: deps });
			assert.equal(plan.summary.directChanges, version === "1" ? 0 : 1);
			assert.equal(plan.summary.exceptions, version === "1" ? 1 : 0);
			assert.equal(plan.summary.findingIds.length, 1);
		}
	});
}
