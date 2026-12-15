const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("fs");
const os = require("os");
const path = require("path");
const go = require("../lib/codecs/go.codec");
const { parseGoMod } = require("../lib/codecs/go/parse");
const { addGoRelations, MAX_PATHS, MAX_DEPTH } = require("../lib/codecs/go/relations");
const { publication } = require("../lib/scan/reliability");

const fixture = path.join(__dirname, "fixtures/go-chains");
function temp(t) {
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), "go-chains-"));
	t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
	return dir;
}
function write(dir, file, text) {
	const fp = path.join(dir, file);
	fs.mkdirSync(path.dirname(fp), { recursive: true });
	fs.writeFileSync(fp, text);
}
const get = (result, name) => result.deps.get(`go:example.com/${name}`);

test("vendored imports prove five transitive chains, multiple roots and a cycle", async t => {
	t.mock.method(globalThis, "fetch", () => { throw new Error("unexpected network resolution"); });
	const result = await go.collect(fixture, { offline: true });
	assert.equal(result.deps.size, 7);
	assert.equal([...result.deps.values()].filter(d => d.scope === "compile").length, 2);
	for (const name of ["a", "b"]) assert.equal(get(result, name).via, undefined);
	for (const [name, chain] of [["c", ["a"]], ["d", ["a"]], ["e", ["a", "c"]], ["f", ["a", "d"]], ["g", ["a", "d", "f"]]]) {
		const dep = get(result, name);
		assert.equal(dep.scope, "transitive");
		assert.deepEqual(dep.via, chain.map(n => `go:example.com/${n}`));
		assert.equal(dep.depth, chain.length);
		assert.deepEqual(dep.versions, ["1.0.0"]);
	}
	assert.deepEqual(get(result, "c").viaPaths, [["go:example.com/a"], ["go:example.com/b"]]);
	assert.deepEqual(get(result, "e").viaPaths, [["go:example.com/a", "go:example.com/c"], ["go:example.com/b", "go:example.com/c"]]);
	assert.deepEqual(result.warnings, []);
});

test("modules.txt explicit markers and checksum order never invent edges or directness", async t => {
	const dir = temp(t);
	for (const file of ["go.mod", "go.sum", "vendor/modules.txt"]) write(dir, file, fs.readFileSync(path.join(fixture, file)));
	const result = await go.collect(dir);
	assert.equal(get(result, "c").scope, "transitive");
	assert.equal(get(result, "c").via, undefined);
	assert.match(result.warnings.find(w => w.reason === "dependency-chains-incomplete").message, /5 transitive entries/);
	assert.equal(publication(result.warnings, { inventoryCount: result.deps.size }).incomplete, false);
	assert.equal(publication(result.warnings, { inventoryCount: result.deps.size, strict: ["inventory"] }).cancel, false);
});

test("modern manifests without a graph disclose missing chains without blocking publication", async t => {
	const dir = temp(t);
	write(dir, "go.mod", "module example.com/app\ngo 1.21\nrequire example.com/a v1.0.0\nrequire example.com/x v1.3.0 // indirect\n");
	const result = await go.collect(dir);
	assert.equal(result.deps.size, 2);
	assert.equal(get(result, "a").scope, "compile");
	assert.equal(get(result, "x").scope, "transitive");
	assert.equal(get(result, "x").via, undefined);
	assert.match(result.warnings.find(w => w.reason === "dependency-chains-incomplete").message, /1 transitive entries/);
	assert.equal(publication(result.warnings, { inventoryCount: 2 }).incomplete, false);
	assert.equal(publication(result.warnings, { inventoryCount: 2, strict: ["inventory"] }).cancel, false);
});

test("relationship notices count only retained entries after exclusions", async t => {
	for (const manifest of ["go.mod", "go.sum"]) {
		const dir = temp(t);
		write(dir, manifest, manifest === "go.mod"
			? "module example.com/app\ngo 1.21\nrequire example.com/a v1.0.0\nrequire example.com/x v1.0.0 // indirect\nrequire example.com/y v1.0.0 // indirect\n"
			: "example.com/x v1.0.0 h1:x=\nexample.com/y v1.0.0 h1:y=\n");
		const result = await go.collect(dir, { deps2Exclude: /example\.com\/x/ });
		assert.equal(get(result, "x"), undefined);
		assert.equal([...result.deps.values()].filter(d => d.scope === "transitive").length, 1);
		const notice = result.warnings.find(w => w.reason === "dependency-chains-incomplete");
		assert.match(notice.message, /1 transitive entries/);
		assert.match(notice.message, manifest === "go.mod" ? /0 entries have uncertain directness/ : /1 entries have uncertain directness/);
		const excluded = await go.collect(dir, { deps2Exclude: /example\.com\/[xy]/ });
		assert.ok(!excluded.warnings.some(w => w.reason === "dependency-chains-incomplete"));
	}
});

test("go.sum without a manifest retains its historical scope with unknown directness and a notice", async t => {
	const dir = temp(t);
	write(dir, "go.sum", "example.com/c v1.0.0 h1:a=\nexample.com/c v2.0.0 h1:b=\n");
	const result = await go.collect(dir);
	assert.equal(get(result, "c").scope, "transitive");
	assert.equal(get(result, "c").version, "2.0.0");
	assert.equal(get(result, "c").via, undefined);
	assert.deepEqual(get(result, "c").versionRelations, { "2.0.0": ["unknown"] });
	assert.match(result.warnings.find(w => w.reason === "dependency-chains-incomplete").message, /1 entries have uncertain directness/);
	// go.sum records checksums, not the selected graph: a limit of the input, stated, not incomplete.
	assert.ok(result.warnings.some(w => w.reason === "module-graph-not-resolved"));
	assert.equal(publication(result.warnings, { inventoryCount: 1 }).incomplete, false);
	assert.equal(publication(result.warnings, { inventoryCount: 1, strict: ["inventory"] }).cancel, false);
});

test("pre-1.17 go.sum candidates gain chains only when the vendor version agrees", async t => {
	const dir = temp(t);
	fs.cpSync(fixture, dir, { recursive: true });
	write(dir, "go.mod", "module example.com/app\ngo 1.16\nrequire example.com/a v1.0.0\nrequire example.com/b v1.0.0\n");
	let result = await go.collect(dir);
	assert.deepEqual(get(result, "c").viaPaths, [["go:example.com/a"], ["go:example.com/b"]]);
	assert.deepEqual(get(result, "c").versionRelations["1.0.0"], ["unknown"]);
	write(dir, "go.sum", fs.readFileSync(path.join(dir, "go.sum"), "utf8") + "example.com/c v2.0.0 h1:new=\n");
	result = await go.collect(dir);
	assert.equal(get(result, "c").version, "2.0.0");
	assert.equal(get(result, "c").via, undefined);
	assert.equal(get(result, "e").via, undefined);
});

test("local replacements prove chains without adding dropped local modules to inventory", async t => {
	const dir = temp(t);
	write(dir, "go.mod", "module example.com/app\ngo 1.21\nrequire example.com/a v1.0.0\nrequire example.com/c v1.0.0 // indirect\nreplace example.com/a => ./vendor/local-a\n");
	write(dir, "vendor/local-a/go.mod", "module example.com/a\ngo 1.21\nrequire example.com/c v1.0.0\n");
	const result = await go.collect(dir);
	assert.equal(result.deps.size, 1);
	assert.equal(get(result, "a"), undefined);
	assert.deepEqual(get(result, "c").via, ["go:example.com/a"]);
	assert.ok(result.warnings.some(w => w.type === "local-replace"));
	assert.ok(!result.warnings.some(w => w.reason === "dependency-chains-incomplete"));
});

test("go.work use and workspace-relative replacements supply only local manifest edges", async t => {
	for (const work of ["use (\n .\n ./vendor/local-a\n)\n", "use .\nreplace example.com/a => ./vendor/local-a\n"]) {
		const dir = temp(t);
		write(dir, "go.work", "go 1.21\n" + work);
		write(dir, "go.mod", "module example.com/app\ngo 1.21\nrequire example.com/a v1.0.0\nrequire example.com/c v1.0.0 // indirect\n");
		write(dir, "vendor/local-a/go.mod", "module example.com/a\nrequire example.com/c v1.0.0\n");
		const result = await go.collect(dir);
		assert.deepEqual(get(result, "c").via, ["go:example.com/a"]);
		assert.ok(result.warnings.some(w => w.reason === "workspace-graph-not-resolved"));
	}
});

test("workspace member replacements withhold chains unless go.work establishes the inventoried target", async t => {
	for (const replacingModule of ["a", "other"]) {
		const dir = temp(t);
		const work = "go 1.21\nuse (\n .\n ./vendor/local-a\n ./vendor/other\n)\n";
		write(dir, "go.work", work);
		write(dir, "go.mod", "module example.com/app\ngo 1.21\nrequire example.com/a v1.0.0\nrequire example.com/x v1.3.0 // indirect\nrequire example.com/y v1.0.0 // indirect\n");
		write(dir, "vendor/local-a/go.mod", "module example.com/a\ngo 1.21\nrequire example.com/x v1.3.0\nrequire example.com/y v1.0.0\n" +
			(replacingModule === "a" ? "replace example.com/x => example.com/z v9.0.0\n" : ""));
		write(dir, "vendor/other/go.mod", "module example.com/other\ngo 1.21\n" +
			(replacingModule === "other" ? "replace example.com/x => example.com/z v9.0.0\n" : ""));
		const result = await go.collect(dir);
		assert.equal(result.deps.size, 3);
		assert.equal(get(result, "x").version, "1.3.0");
		assert.equal(get(result, "x").scope, "transitive");
		assert.equal(get(result, "x").via, undefined);
		assert.deepEqual(get(result, "y").via, ["go:example.com/a"]);
		assert.match(result.warnings.find(w => w.reason === "dependency-chains-incomplete").message, /1 transitive entries/);
		write(dir, "go.work", work + "replace example.com/x => example.com/x v1.3.0\n");
		assert.deepEqual(get(await go.collect(dir), "x").via, ["go:example.com/a"]);
	}
});

test("mismatched local requirements and paths outside the scanned tree cannot prove chains", async t => {
	const outer = temp(t), dir = path.join(outer, "app");
	write(outer, "local/go.mod", "module example.com/a\nrequire example.com/c v1.0.0\n");
	write(dir, "go.mod", "module example.com/app\ngo 1.21\nrequire example.com/a v1.0.0\nrequire example.com/c v2.0.0 // indirect\nreplace example.com/a => ../local\n");
	assert.equal(get(await go.collect(dir), "c").via, undefined);
	write(dir, "go.mod", fs.readFileSync(path.join(dir, "go.mod"), "utf8").replace("../local", "./vendor/local"));
	write(dir, "vendor/local/go.mod", "module example.com/a\nrequire example.com/c v1.0.0\n");
	assert.equal(get(await go.collect(dir), "c").via, undefined);
});

test("stale vendor versions, comments, strings and test-only imports cannot invent chains", async t => {
	const dir = temp(t);
	fs.cpSync(fixture, dir, { recursive: true });
	write(dir, "vendor/example.com/a/a.go", 'package a\n// import "example.com/d"\n/* import "example.com/d" */\nvar fake = `import "example.com/d"`\n');
	write(dir, "vendor/example.com/a/a_test.go", 'package a\nimport "example.com/d"\n');
	write(dir, "vendor/example.com/a/_ignored.go", 'package a\nimport "example.com/d"\n');
	write(dir, "vendor/example.com/a/generate.go", '//go:build ignore\n\npackage main\nimport "example.com/d"\n');
	write(dir, "vendor/modules.txt", fs.readFileSync(path.join(dir, "vendor/modules.txt"), "utf8").replace("# example.com/c v1.0.0", "# example.com/c v9.0.0"));
	const result = await go.collect(dir);
	for (const name of ["c", "d", "e", "f", "g"]) assert.equal(get(result, name).via, undefined);
});

test("relationship enrichment preserves development flags and scopes without guessing Go test scope", async () => {
	const modText = fs.readFileSync(path.join(fixture, "go.mod"), "utf8");
	const { deps } = parseGoMod(modText);
	deps[0].scope = "dev";
	deps[0].isDev = true;
	deps.find(d => d.name === "example.com/e").isDev = true;
	const before = deps.map(({ scope, isDev }) => ({ scope, isDev }));
	addGoRelations(deps, { dir: fixture, scanRoot: fixture, modText });
	assert.deepEqual(deps.map(({ scope, isDev }) => ({ scope, isDev })), before);
	const result = await go.collect(path.join(__dirname, "fixtures/go-app"));
	assert.equal(result.deps.get("go:github.com/stretchr/testify").isDev, false);
	assert.equal(result.deps.get("go:github.com/stretchr/testify").scope, "compile");
});

test("duplicate versions retain all version evidence and withhold ambiguous coordinate-wide chains", async t => {
	const dir = temp(t);
	for (const name of ["one", "two"]) fs.cpSync(fixture, path.join(dir, name), { recursive: true });
	for (const file of ["go.mod", "vendor/modules.txt"]) {
		const fp = path.join(dir, "two", file);
		fs.writeFileSync(fp, fs.readFileSync(fp, "utf8").replace("example.com/c v1.0.0", "example.com/c v2.0.0"));
	}
	const result = await go.collect(dir);
	assert.deepEqual(get(result, "c").versions.slice().sort(), ["1.0.0", "2.0.0"]);
	assert.equal(get(result, "c").scope, "transitive");
	assert.equal(get(result, "c").via, undefined);
	assert.ok(result.warnings.some(w => w.reason === "dependency-chains-multiple-versions"));
	assert.equal(publication(result.warnings, { inventoryCount: result.deps.size }).incomplete, false);
	assert.deepEqual(get(result, "d").viaPaths, [["go:example.com/a"]]);
});

test("a direct occurrence keeps precedence across projects and never retains transitive paths", async t => {
	const dir = temp(t);
	fs.cpSync(fixture, path.join(dir, "one"), { recursive: true });
	write(dir, "two/go.mod", "module example.com/two\ngo 1.21\nrequire example.com/c v1.0.0\n");
	const result = await go.collect(dir);
	assert.equal(get(result, "c").scope, "compile");
	assert.equal(get(result, "c").via, undefined);
	assert.deepEqual(get(result, "c").versionRelations["1.0.0"], ["direct", "transitive"]);
});

test("mixed direct and transitive versions keep per-version evidence and disclose the shared scope limit", async t => {
	const dir = temp(t);
	fs.cpSync(fixture, path.join(dir, "one"), { recursive: true });
	write(dir, "two/go.mod", "module example.com/two\ngo 1.21\nrequire example.com/c v2.0.0\n");
	const result = await go.collect(dir), dep = get(result, "c");
	assert.equal(dep.scope, "compile");
	assert.deepEqual(dep.versionRelations, { "1.0.0": ["transitive"], "2.0.0": ["direct"] });
	assert.equal(dep.via, undefined);
	assert.ok(result.warnings.some(w => w.reason === "dependency-scopes-multiple-versions"));
	assert.equal(publication(result.warnings, { inventoryCount: result.deps.size, strict: ["inventory"] }).cancel, false);
});

test("offline advisory matching and Fix Recos retain the transitive under its direct root", async t => {
	const { newOsvIndex, addOsvRecord, matchOsvDbDeps } = require("../lib/providers/osv/db");
	const { generateHtmlReport } = require("../lib/reports/cve-report");
	const result = await go.collect(fixture, { offline: true });
	const index = newOsvIndex("Go");
	for (const [i, name] of ["c", "d", "e", "f", "g"].entries()) addOsvRecord(index, {
		id: `GO-2099-000${i}`, summary: "Synthetic offline regression advisory",
		database_specific: { severity: "HIGH" },
		affected: [{ package: { ecosystem: "Go", name: `example.com/${name}` },
			ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "1.0.1" }] }] }],
	});
	const matches = matchOsvDbDeps(result.deps, index);
	assert.equal(matches.length, 5);
	const before = new Map([...result.deps].map(([key, dep]) => {
		const copy = { ...dep };
		delete copy.via; delete copy.viaPaths; delete copy.depth;
		return [key, copy];
	}));
	const signature = findings => findings.map(m => [m.dep.name, m.dep.version, m.cve.id, m.cve.fixVersion]).sort();
	assert.deepEqual(signature(matches), signature(matchOsvDbDeps(before, index)));
	const payload = { cveMatches: matches, resolvedDeps: result.deps,
		eolResults: [], obsoleteResults: [], outdatedResults: [], projectInfo: { name: "Go chains offline fixture" },
		warnings: result.warnings, locale: "en" };
	const { remediationPlan, findingKey } = require("../lib/findings/remediation-plan");
	const plan = remediationPlan(payload), changes = plan.owners.flatMap(o => o.changes);
	assert.deepEqual(changes.map(r => r.component).sort(), ["go:example.com/a", "go:example.com/b"]);
	assert.deepEqual(plan.summary.findingIds, matches.map(findingKey).sort());
	for (const match of matches) {
		assert.deepEqual(changes.filter(r => r.findingIds.includes(findingKey(match))).map(r => r.component).sort(),
			[...new Set(match.dep.viaPaths.map(p => p[0]))].sort());
		assert.ok(changes.every(r => r.component !== match.dep.coordKey));
		for (const change of changes.filter(r => r.findingIds.includes(findingKey(match)))) {
			const component = change.components.find(c => c.component === match.dep.coordKey);
			assert.equal(component.relation, "transitive");
			assert.ok(component.findingIds.includes(findingKey(match)));
		}
	}
	const html = generateHtmlReport(payload);
	write(temp(t), "report.html", html);
	const chapter = html.slice(html.indexOf('id="ch8"'), html.indexOf('id="chscan"'));
	assert.match(chapter, /go:example\.com\/a/);
	assert.match(chapter, /example\.com\/c/);
	assert.match(chapter, /go:example\.com\/b/);
});

test("alternate roots and long chains are bounded and reported as incomplete", async t => {
	const dir = temp(t);
	const roots = Array.from({ length: MAX_PATHS + 2 }, (_, i) => `example.com/root${i}`);
	const leaves = Array.from({ length: MAX_DEPTH + 2 }, (_, i) => `example.com/leaf${i}`);
	const names = [...roots, ...leaves];
	write(dir, "go.mod", `module example.com/app\ngo 1.21\nrequire (\n${names.map(n => `${n} v1.0.0${leaves.includes(n) ? " // indirect" : ""}`).join("\n")}\n)\n`);
	write(dir, "vendor/modules.txt", names.map(n => `# ${n} v1.0.0\n## explicit\n${n}\n`).join(""));
	for (const name of roots) write(dir, `vendor/${name}/root.go`, `package root\nimport "${leaves[0]}"\n`);
	for (let i = 0; i < leaves.length - 1; i++) write(dir, `vendor/${leaves[i]}/leaf.go`, `package leaf\nimport "${leaves[i + 1]}"\n`);
	const result = await go.collect(dir);
	assert.equal(result.deps.get(`go:${leaves[0]}`).viaPaths.length, MAX_PATHS);
	assert.equal(result.deps.get(`go:${leaves[MAX_DEPTH]}`).via, undefined);
	assert.match(result.warnings.find(w => w.reason === "dependency-chains-incomplete").message, /limits were reached/);
	assert.equal(publication(result.warnings, { inventoryCount: result.deps.size }).incomplete, false);
});
