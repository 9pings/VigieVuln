const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { buildRemediationPlan } = require("../lib/findings/remediation-plan");
const { attributeMatchOrigins } = require("../lib/findings/attribution");
const { buildProjectDescriptor } = require("../lib/inventory/project-descriptor");
const { buildFindings } = require("../lib/reports/json-export");

const cases = [
	["pypi", "pypi:leaf", "pyproject.toml", "requirements.txt", {
		"pyproject.toml": '[project]\ndependencies=["leaf==1"]\n',
		"requirements.txt": "leaf==1\n",
	}],
	["pypi", "pypi:leaf", "b/pyproject.toml", "a/poetry.lock", {
		"a/poetry.lock": '[[package]]\nname="leaf"\nversion="1"\n',
		"b/pyproject.toml": '[project]\ndependencies=["leaf==1"]\n',
	}],
	["gradle", "example:leaf", "b/build.gradle", "a/gradle.lockfile", {
		"a/gradle.lockfile": "example:leaf:1=runtimeClasspath\n",
		"b/build.gradle": 'dependencies { implementation "example:leaf:1" }',
	}],
];

for (const [ecosystem, key, directFile, unknownFile, files] of cases) {
	test(`${ecosystem}: ${unknownFile} cannot demote the same version declared in ${directFile}`, async t => {
		const dir = fs.mkdtempSync(path.join(os.tmpdir(), "remediation-mixed-"));
		t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
		for (const [file, text] of Object.entries(files)) {
			const fp = path.join(dir, file);
			fs.mkdirSync(path.dirname(fp), { recursive: true });
			fs.writeFileSync(fp, text);
		}
		const { deps, warnings } = await require(`../lib/codecs/${ecosystem}.codec`).collect(dir, { offline: true });
		const dep = deps.get(key);
		assert.deepEqual(dep.versionRelations["1"], ["direct", "unknown"]);
		const matches = [{ dep, cve: { id: "CVE-2099-1001", severity: "HIGH", fixVersion: "3" } }];
		attributeMatchOrigins(matches);
		const payload = { cveMatches: matches, resolvedDeps: deps, warnings, projectInfo: { src: dir } };
		const plan = buildRemediationPlan(payload);
		t.diagnostic(JSON.stringify({ directChanges: plan.summary.directChanges, exceptions: plan.summary.exceptions, findings: plan.summary.findingIds.length }));
		assert.equal(plan.summary.directChanges, 1);
		assert.equal(plan.summary.exceptions, 1);
		assert.equal(plan.summary.findingIds.length, 1);
		const direct = plan.owners.find(o => o.location === directFile);
		const unknown = plan.owners.find(o => o.location === unknownFile);
		assert.deepEqual(direct.changes.map(c => [c.component, c.installed]), [[key, "1"]]);
		assert.equal(direct.exceptions.length, 0);
		assert.equal(unknown.changes.length, 0);
		assert.deepEqual(unknown.exceptions.map(e => e.reason), ["direct-relation-unknown"]);
		assert.deepEqual(direct.changes[0].findingIds, unknown.exceptions[0].findingIds);
		assert.deepEqual(buildFindings(payload).remediation, plan);
		assert.deepEqual(buildProjectDescriptor(deps).deps.map(d => [d.name, d.version, d.relation]), [["leaf", "1", "unknown"]]);
	});
}
