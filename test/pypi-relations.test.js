const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const path = require("path");
const os = require("os");
const P = require("../lib/codecs/pypi/parse");
const codec = require("../lib/codecs/pypi.codec");
const { attributeMatchOrigins } = require("../lib/findings/attribution");
const { isBlocking, publication } = require("../lib/scan/reliability");
const fixture = path.join(__dirname, "fixtures/python-relations");

function files(t, contents) {
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), "pypi-relations-"));
	t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
	for (const [name, content] of Object.entries(contents)) {
		fs.mkdirSync(path.dirname(path.join(dir, name)), { recursive: true });
		fs.writeFileSync(path.join(dir, name), content);
	}
	return dir;
}
const byName = result => Object.fromEntries(result.deps.map(d => [d.name, d]));

test("Poetry: direct roots, nested paths, multiple roots and development membership", async () => {
	const parsed = P.parsePoetryLock(path.join(fixture, "poetry.lock"), { relations: true });
	const d = byName(parsed);
	assert.equal(parsed.warnings.length, 0);
	assert.equal(d.requests.scope, "prod");
	assert.equal(d.pytest.scope, "dev");
	assert.equal(d.pluggy.scope, "transitive");
	assert.equal(d.pluggy.isDev, true);
	assert.deepEqual(d.pluggy.via, ["pypi:pytest"]);
	assert.deepEqual(d.h11.via, ["pypi:httpx", "pypi:httpcore"]);
	assert.deepEqual(d.certifi.viaPaths, [["pypi:requests"], ["pypi:httpx"]]);
	const { deps, parsedManifests } = await codec.collect(fixture);
	assert.deepEqual(deps.get("pypi:certifi").viaPaths, d.certifi.viaPaths);
	assert.ok(parsedManifests.includes(path.join(fixture, "pyproject.toml")));
	const filtered = await codec.collect(fixture, { ignoreTest: true });
	assert.equal(filtered.deps.size, 6);
	assert.ok(!filtered.deps.has("pypi:pluggy"));
});

test("uv: embedded roots, extras, development groups, cycles and exact duplicate versions", t => {
	const dir = files(t, { "uv.lock": `
[[package]]
name = "app"
version = "1"
source = { virtual = "." }
dependencies = [{name="a"}, {name="shared",version="2"}]
[package.dev-dependencies]
dev = [{name="dev-root"}]
[[package]]
name = "a"
version = "1"
dependencies = [{name="b"}]
[package.optional-dependencies]
extra = [{name="extra-leaf"}]
[[package]]
name = "b"
version = "1"
dependencies = [{name="a"}, {name="shared",version="1"}]
[[package]]
name = "shared"
version = "1"
[[package]]
name = "shared"
version = "2"
[[package]]
name = "dev-root"
version = "1"
groups = ["dev"]
dependencies = [{name="dev-leaf"}]
[[package]]
name = "dev-leaf"
version = "1"
groups = ["dev"]
[[package]]
name = "extra-leaf"
version = "1"
` });
	const result = P.parseUvLock(path.join(dir, "uv.lock"), { relations: true });
	assert.equal(result.warnings.length, 0);
	assert.equal(result.deps.length, 7);
	const one = result.deps.find(d => d.name === "shared" && d.version === "1");
	const two = result.deps.find(d => d.name === "shared" && d.version === "2");
	assert.equal(one.scope, "transitive");
	assert.deepEqual(one.via, ["pypi:a", "pypi:b"]);
	assert.equal(two.scope, "prod");
	assert.equal(two.via, undefined);
	assert.deepEqual(byName(result)["extra-leaf"].via, ["pypi:a"]);
	assert.equal(byName(result)["dev-leaf"].isDev, true);
});

test("PDM: PEP 508 edges and PEP 735 roots, without altering locked dev flags", t => {
	const dir = files(t, {
		"pyproject.toml": '[project]\ndependencies=["Root_Pkg>=1"]\n[dependency-groups]\ndev=["tester>=1"]\n',
		"pdm.lock": `[[package]]
name="root-pkg"
version="1"
dependencies=["leaf[extra]>=1; python_version >= '3.9'"]
[[package]]
name="tester"
version="1"
groups=["dev"]
dependencies=["leaf>=1", "test-leaf==1"]
[[package]]
name="leaf"
version="1"
groups=["default", "dev"]
[[package]]
name="test-leaf"
version="1"
groups=["dev"]
` });
	const d = byName(P.parsePdmLock(path.join(dir, "pdm.lock"), { relations: true }));
	assert.deepEqual(d.leaf.viaPaths, [["pypi:root-pkg"], ["pypi:tester"]]);
	assert.equal(d.leaf.isDev, false);
	assert.equal(d["test-leaf"].scope, "transitive");
	assert.equal(d["test-leaf"].isDev, true);
});

test("missing graph/manifest and disconnected packages retain scopes with coverage notices", t => {
	const dir = files(t, { "poetry.lock": '[[package]]\nname="a"\nversion="1"\n[package.dependencies]\nb="*"\n[[package]]\nname="b"\nversion="1"\n' });
	let r = P.parsePoetryLock(path.join(dir, "poetry.lock"), { relations: true });
	assert.ok(r.deps.every(d => d.scope === "prod" && !d.via));
	assert.ok(r.warnings.some(w => w.type === "dependency-coverage"));
	assert.ok(r.warnings.every(w => !isBlocking(w)));
	fs.writeFileSync(path.join(dir, "pyproject.toml"), '[project]\ndependencies=["b"]\n');
	r = P.parsePoetryLock(path.join(dir, "poetry.lock"), { relations: true });
	assert.equal(byName(r).a.scope, "prod");
	assert.ok(r.warnings.some(w => /existing scopes retained/.test(w.message)));
});

test("Pipfile identifies roots but never invents chains from its flat lock", t => {
	const dir = files(t, {
		"Pipfile.lock": JSON.stringify({ default: { a: {version:"==1"}, b: {version:"==2"} }, develop: { tester:{version:"==1"}, helper:{version:"==1"} } }),
	});
	assert.ok(P.parsePipfileLock(path.join(dir, "Pipfile.lock"), { relations: true }).deps.every(d => d.scope !== "transitive"));
	fs.writeFileSync(path.join(dir, "Pipfile"), '[packages]\na="*"\n[dev-packages]\ntester="*"\n');
	const r = P.parsePipfileLock(path.join(dir, "Pipfile.lock"), { relations: true }), d = byName(r);
	assert.equal(d.a.scope, "prod");
	assert.equal(d.b.scope, "transitive");
	assert.equal(d.b.via, undefined);
	assert.equal(d.tester.scope, "dev");
	assert.equal(d.helper.scope, "transitive");
	assert.equal(d.helper.isDev, true);
	assert.ok(r.warnings.some(w => /no dependency graph/.test(w.message)));
});

test("pip-tools: inline/multiline via, hashes, multiple roots, -c and missing comments", async t => {
	const dir = files(t, { "requirements-dev.txt": `a==1 \\
    --hash=sha256:abc
    # via -r requirements.in
b==1 # via -r requirements.in
middle==1
    # via a
leaf==1
    # via
    #   middle
    #   b
unknown==1
constrained==1
    # via -c constraints.txt
` });
	const r = P.parseRequirementsTxt(path.join(dir, "requirements-dev.txt")), d = byName(r);
	assert.deepEqual(d.leaf.viaPaths, [["pypi:a", "pypi:middle"], ["pypi:b"]]);
	assert.equal(d.unknown.scope, "prod");
	assert.equal(d.constrained.scope, "prod");
	assert.ok(r.warnings.some(w => /2 package/.test(w.message)));
	assert.ok(r.warnings.every(w => !isBlocking(w)));
	const { deps } = await codec.collect(dir);
	assert.equal(deps.get("pypi:leaf").scope, "transitive");
	assert.equal(deps.get("pypi:leaf").isDev, true);
});

test("ambiguous versions do not receive invented directness or chains", t => {
	const dir = files(t, {
		"pyproject.toml": '[project]\ndependencies=["a", "shared"]\n',
		"poetry.lock": '[[package]]\nname="a"\nversion="1"\n[package.dependencies]\nshared="1"\n[[package]]\nname="shared"\nversion="1"\n[[package]]\nname="shared"\nversion="2"\n',
	});
	const r = P.parsePoetryLock(path.join(dir, "poetry.lock"), { relations: true });
	assert.ok(r.deps.filter(d => d.name === "shared").every(d => d.scope === "prod" && !d.via));
	assert.ok(r.warnings.some(w => /ambiguous/.test(w.message)));
	assert.ok(r.warnings.every(w => !isBlocking(w)));
});

test("duplicate versions retain their own root through collection and finding attribution", async t => {
	const dir = files(t, { "uv.lock": `[[package]]
name="app"
version="1"
source={virtual="."}
dependencies=[{name="a"},{name="shared",version="2"}]
[[package]]
name="a"
version="1"
dependencies=[{name="shared",version="1"}]
[[package]]
name="shared"
version="1"
[[package]]
name="shared"
version="2"
` });
	const { deps } = await codec.collect(dir);
	const d = deps.get("pypi:shared");
	assert.deepEqual(d.versions, ["1", "2"]);
	assert.equal(d.scope, "prod");
	const matches = d.versions.map(version => ({ dep: { ...d, version } }));
	attributeMatchOrigins(matches);
	assert.equal(matches[0].dep.scope, "transitive");
	assert.deepEqual(matches[0].dep.via, ["pypi:a"]);
	assert.equal(matches[1].dep.scope, "prod");
	assert.equal(matches[1].dep.via, undefined);
});

test("root paths are bounded and cycles terminate", t => {
	const roots = Array.from({ length: 40 }, (_, i) => `root-${i}`);
	const dir = files(t, {
		"pyproject.toml": `[project]\ndependencies=${JSON.stringify(roots)}\n`,
		"poetry.lock": roots.map(name => `[[package]]\nname="${name}"\nversion="1"\n[package.dependencies]\nleaf="*"\n`).join("") + '[[package]]\nname="leaf"\nversion="1"\n[package.dependencies]\nroot-0="*"\n',
	});
	const r = P.parsePoetryLock(path.join(dir, "poetry.lock"), { relations: true });
	assert.equal(byName(r).leaf.viaPaths.length, 32);
	assert.ok(r.warnings.some(w => /limited/.test(w.message)));
	assert.ok(r.warnings.every(w => !isBlocking(w)));
});

test("uv uses versionless project and directory edges without adding packages to inventory", async t => {
	const dir = files(t, {
		"pyproject.toml": '[project]\ndependencies=["shared>=1"]\n',
		"uv.lock": `[[package]]
name="app"
source={editable="."}
dependencies=[{name="integration"}, {name="shared",version="2"}]
[[package]]
name="integration"
source={directory="packages/integration"}
dependencies=[{name="shared",version="1"}]
[[package]]
name="shared"
version="1"
[[package]]
name="shared"
version="2"
` });
	const parsed = P.parseUvLock(path.join(dir, "uv.lock"), { relations: true });
	assert.equal(parsed.deps.length, 2);
	assert.deepEqual(parsed.deps[0].via, ["pypi:integration"]);
	assert.equal(parsed.deps[1].scope, "prod");
	const { deps, warnings } = await codec.collect(dir);
	assert.equal(deps.size, 1);
	assert.deepEqual(deps.get("pypi:shared").versions, ["1", "2"]);
	const unversioned = warnings.find(w => /unversioned package/.test(w.message));
	assert.ok(unversioned);
	assert.equal(unversioned.severity, undefined);
	assert.equal(unversioned.affectsCompleteness, false);
	assert.ok(warnings.every(w => !isBlocking(w)));
});

test("relation-only gaps remain visible without failing scan reliability or strict publication", async t => {
	const dir = files(t, {
		"Pipfile.lock": JSON.stringify({ default: { requests: { version: "==2.31.0" }, urllib3: { version: "==2.0.4" } } }),
		"Pipfile": '[packages]\nrequests="*"\n',
	});
	const { deps, warnings } = await codec.collect(dir);
	assert.equal(warnings.length, 1);
	assert.match(warnings[0].message, /no dependency graph/);
	assert.equal(isBlocking(warnings[0]), false);
	const policy = publication(warnings, { inventoryCount: deps.size, strict: ["inventory", "advisories"] });
	assert.equal(policy.cancel, false);
	assert.equal(policy.incomplete, false);
	const report = require("../lib/reports/json-export").buildFindings({ resolvedDeps: deps, warnings });
	assert.equal(report.summary.scanReliable, true);
	assert.equal(report.provenance.notices.length, 1);
});

test("Pipfile with only direct dependencies needs no missing-chain notice", async t => {
	const dir = files(t, {
		"Pipfile.lock": JSON.stringify({ default: { a: { version: "==1" } }, develop: { tester: { version: "==1" } } }),
		"Pipfile": '[packages]\na="*"\n[dev-packages]\ntester="*"\n',
	});
	const { warnings } = await codec.collect(dir);
	assert.deepEqual(warnings, []);
});

test("root declaration problems name the manifest and do not degrade locked inventory coverage", async t => {
	for (const [label, manifest, content, lock] of [
		["cycle", "pyproject.toml", '[dependency-groups]\ndev=[{include-group="dev"}]\n', "poetry.lock"],
		["duplicate", "pyproject.toml", '[dependency-groups]\nDev=[]\ndev=[]\n', "poetry.lock"],
		["invalid", "pyproject.toml", '[project\n', "poetry.lock"],
		["pipfile", "Pipfile", '[packages\n', "Pipfile.lock"],
	]) {
		const dir = files(t, {
			[manifest]: content,
			[lock]: lock === "Pipfile.lock" ? '{"default":{"a":{"version":"==1"}}}' : '[[package]]\nname="a"\nversion="1"\n',
		});
		const { deps, warnings } = await codec.collect(dir);
		assert.equal(deps.size, 1, label);
		assert.ok(warnings.length, label);
		assert.ok(warnings.every(w => !isBlocking(w)), label);
		assert.ok(warnings.some(w => w.manifestPath === path.join(dir, manifest)), label);
		if (manifest === "pyproject.toml") {
			fs.unlinkSync(path.join(dir, lock));
			assert.ok((await codec.collect(dir)).warnings.some(isBlocking), "inventory parsing errors still block");
		}
	}
});

test("merged chain limits report a non-blocking relation notice", async t => {
	const contents = {};
	for (let i = 0; i < 33; i++) {
		contents[`project-${i}/requirements.txt`] = `root-${i}==1 # via -r requirements.in\nleaf==1 # via root-${i}\n`;
	}
	const { warnings, deps } = await codec.collect(files(t, contents));
	assert.equal(deps.get("pypi:leaf").viaPaths.length, 32);
	const notices = warnings.filter(w => w.reason === "dependency-relations");
	assert.ok(notices.some(w => /across manifests/.test(w.message)));
	assert.ok(notices.every(w => !isBlocking(w)));
	// Requirements without a lock are assessed for their pinned versions: a limit, stated, not a failure.
	assert.ok(warnings.some(w => w.type === "no-lockfile") && !warnings.some(isBlocking));
});

test("shared lock parsers and system collect retain their existing inventory contract", async t => {
	const contents = {
		"etc/os-release": "ID=debian\nVERSION_ID=12\n",
		"var/lib/dpkg/status": "Package: example\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1\n",
	};
	const cases = [
		["poetry.lock", P.parsePoetryLock], ["uv.lock", P.parseUvLock],
		["pdm.lock", P.parsePdmLock], ["Pipfile.lock", P.parsePipfileLock],
	];
	for (const [lock] of cases) {
		const base = `srv/${lock}`;
		contents[`${base}/${lock}`] = lock === "Pipfile.lock"
			? '{"default":{"a":{"version":"==1"},"b":{"version":"==1"}},"develop":{"tester":{"version":"==1"}}}'
			: '[[package]]\nname="a"\nversion="1"\n[package.dependencies]\nb="*"\n[[package]]\nname="b"\nversion="1"\n[[package]]\nname="tester"\nversion="1"\ncategory="dev"\n';
		contents[`${base}/${lock === "Pipfile.lock" ? "Pipfile" : "pyproject.toml"}`] = lock === "Pipfile.lock"
			? '[packages]\na="*"\n[dev-packages]\ntester="*"\n'
			: '[project]\ndependencies=["a"]\n[dependency-groups]\ndev=["tester"]\n';
	}
	const dir = files(t, contents);
	for (const [lock, parse] of cases) {
		const file = path.join(dir, "srv", lock, lock);
		assert.deepEqual(parse(file), {
			manifestPath: file, manifestType: lock,
			deps: [
				{ name: "a", version: "1", scope: "prod", isDev: false },
				{ name: "b", version: "1", scope: "prod", isDev: false },
				{ name: "tester", version: "1", scope: "dev", isDev: true },
			],
		}, lock);
		assert.equal((await codec.collect(path.dirname(file))).deps.get("pypi:b").scope, "transitive");
	}
	const output = path.join(dir, "inventory.json");
	require("node:child_process").execFileSync(process.execPath, [path.join(__dirname, "../vigievuln.js"),
		"system", "collect", dir, "--output", output], { timeout: 30000 });
	const [target] = require("../lib/artifacts/scan").readSnapshot(output);
	const deps = target.deps.filter(d => d.ecosystem === "pypi" && d.provenance === "lockfile");
	assert.equal(deps.length, 12);
	for (const dep of deps) {
		assert.equal(dep.scope, dep.name === "tester" ? "dev" : "prod");
		assert.equal(dep.via, undefined);
		assert.equal(dep.depth, undefined);
		assert.equal(dep.managerRelation, undefined);
	}
});

test("overlapping requirements gaps are counted once with every source file retained", async t => {
	const dir = files(t, {
		"requirements.txt": "a==1\n-r requirements-extra.txt\n",
		"requirements-extra.txt": "b==1\n",
	});
	let result = await codec.collect(dir);
	let notices = result.warnings.filter(w => w.reason === "dependency-relations");
	assert.equal(notices.length, 1);
	assert.match(notices[0].message, /2 package/);
	assert.deepEqual(notices[0].items.map(i => i.id).sort(), ["a@1", "b@1"]);
	assert.deepEqual(notices[0].manifestPaths.slice().sort(), ["requirements-extra.txt", "requirements.txt"].map(f => path.join(dir, f)));
	assert.deepEqual(notices[0].items.find(i => i.id === "b@1").manifestPaths.slice().sort(), notices[0].manifestPaths.slice().sort());
	assert.ok([...result.deps.values()].every(d => d.scope === "prod"));
	assert.equal(isBlocking(notices[0]), false);
	fs.writeFileSync(path.join(dir, "requirements-other.txt"), "b==2\n");
	result = await codec.collect(dir);
	notices = result.warnings.filter(w => w.reason === "dependency-relations");
	assert.equal(notices.length, 1);
	assert.match(notices[0].message, /3 package/);
	assert.deepEqual(notices[0].items.map(i => i.id).sort(), ["a@1", "b@1", "b@2"]);
	assert.equal(notices[0].manifestPaths.length, 3);
	assert.deepEqual(result.deps.get("pypi:b").versions.slice().sort(), ["1", "2"]);
});

test("explicit uv sources disambiguate equal versions with different child graphs", t => {
	const dir = files(t, { "uv.lock": `[[package]]
name="app"
source={virtual="."}
dependencies=[{name="a",version="1",source={registry="https://pypi.org/simple"}}]
[[package]]
name="a"
version="1"
source={registry="https://pypi.org/simple"}
dependencies=[{name="one"}]
[[package]]
name="a"
version="1"
source={registry="https://example.invalid/simple"}
dependencies=[{name="two"}]
[[package]]
name="one"
version="1"
[[package]]
name="two"
version="1"
` });
	const r = P.parseUvLock(path.join(dir, "uv.lock"), { relations: true });
	assert.deepEqual(byName(r).one.via, ["pypi:a"]);
	assert.equal(byName(r).two.via, undefined);
	assert.ok(r.warnings.some(w => /existing scopes retained/.test(w.message)));
});

test("merged manifests preserve both roots in attributed findings and direct declarations win", async t => {
	const contents = {};
	for (const root of ["a", "b"]) {
		contents[`${root}/pyproject.toml`] = `[project]\ndependencies=["${root}"]\n`;
		contents[`${root}/poetry.lock`] = `[[package]]\nname="${root}"\nversion="1"\n[package.dependencies]\nleaf="*"\n[[package]]\nname="leaf"\nversion="1"\n`;
	}
	const dir = files(t, contents);
	const { deps } = await codec.collect(dir);
	const matches = [{ dep: deps.get("pypi:leaf") }];
	attributeMatchOrigins(matches);
	assert.deepEqual(matches[0].dep.viaPaths.map(p => p[0]).sort(), ["pypi:a", "pypi:b"]);
	fs.writeFileSync(path.join(dir, "requirements.txt"), "leaf==1\n");
	const direct = (await codec.collect(dir)).deps.get("pypi:leaf");
	const directMatches = [{ dep: direct }];
	attributeMatchOrigins(directMatches);
	assert.equal(directMatches[0].dep.scope, "prod");
	assert.equal(directMatches[0].dep.via, undefined);
});

test("offline advisory matching is unchanged and Fix Recos dispatches urllib3 to requests", async () => {
	const { newOsvIndex, addOsvRecord, matchOsvDbDeps } = require("../lib/providers/osv/db");
	const { generateHtmlReport } = require("../lib/reports/cve-report");
	const { parseDocument } = require("htmlparser2");
	const { findOne, textContent } = require("domutils");
	const { deps, warnings } = await codec.collect(fixture);
	const index = newOsvIndex("PyPI");
	for (const record of require("./fixtures/python-relations/advisories.json").records) addOsvRecord(index, record);
	const matches = matchOsvDbDeps(deps, index);
	assert.equal(matches.length, 1);
	assert.equal(matches[0].cve.id, "CVE-2023-43804");
	const previous = new Map([...deps].map(([key, dep]) => [key, { ...dep, scope: dep.isDev ? "dev" : "prod", via: undefined, viaPaths: undefined, maskedVersions: undefined }]));
	const before = matchOsvDbDeps(previous, index);
	assert.deepEqual(matches.map(m => [m.dep.name, m.dep.version, m.cve]), before.map(m => [m.dep.name, m.dep.version, m.cve]));
	attributeMatchOrigins(matches);
	assert.equal(matches[0].dep.scope, "transitive");
	assert.deepEqual(matches[0].dep.via, ["pypi:requests"]);
	const payload = {
		cveMatches: matches, resolvedDeps: deps, warnings, devCveMatches: [], embeddedMatches: [], retireMatches: [],
		eolResults: [], obsoleteResults: [], outdatedResults: [], licenseResults: null,
		projectInfo: { name: "Python relation fixture", provenance: { mode: "offline" } },
	};
	const { remediationPlan, findingKey } = require("../lib/findings/remediation-plan");
	const plan = remediationPlan(payload), changes = plan.owners.flatMap(o => o.changes);
	assert.deepEqual(changes.map(r => r.component), ["pypi:requests"]);
	assert.deepEqual(changes[0].findingIds, matches.map(findingKey));
	assert.deepEqual(changes[0].components.map(c => [c.component, c.relation, c.findingIds]),
		[["pypi:urllib3", "transitive", matches.map(findingKey)]]);
	assert.deepEqual(changes[0].cveIds, ["CVE-2023-43804"]);
	assert.ok(changes[0].dependencyPaths.some(p => p[0] === "pypi:requests"));
	const chapter = html => textContent(findOne(n => n.attribs?.id === "ch8", parseDocument(html).children));
	const newChapter = chapter(generateHtmlReport(payload));
	assert.match(newChapter, /pypi:requests/);
	assert.match(newChapter, /urllib3/);
});
