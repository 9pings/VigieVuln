const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const crypto = require("node:crypto");
const { parseGemfileLock } = require("../lib/codecs/ruby/parse");
const { applyGemfileRelations, MAX_VIA_PATHS } = require("../lib/codecs/ruby/relations");
const ruby = require("../lib/codecs/ruby.codec");
const { publication } = require("../lib/scan/reliability");

function lock(specs, roots) {
	return `GEM\n  specs:\n${specs}\nDEPENDENCIES\n${roots.map(n => `  ${n}`).join("\n")}\n`;
}

function workspace(t, files) {
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), "ruby-chains-"));
	t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
	for (const [file, text] of Object.entries(files)) {
		const fp = path.join(dir, file);
		fs.mkdirSync(path.dirname(fp), { recursive: true });
		fs.writeFileSync(fp, text);
	}
	return dir;
}

test("Bundler fixture keeps its inventory and classifies only proven paths", async () => {
	const { deps, warnings } = await ruby.collect(path.join(__dirname, "fixtures/ruby-app"), { offline: true });
	assert.deepEqual([...deps.values()].map(d => [d.name, d.version]), [
		["actionpack", "6.1.4"], ["actionview", "6.1.4"], ["rack", "2.2.3"], ["rails", "6.1.4"], ["nokogiri", "1.13.0"],
	]);
	assert.equal(deps.get("ruby:rails").scope, "compile");
	assert.equal(deps.get("ruby:rails").via, undefined);
	for (const name of ["actionpack", "actionview", "rack"]) assert.equal(deps.get(`ruby:${name}`).scope, "transitive");
	assert.deepEqual(deps.get("ruby:rack").via, ["ruby:rails", "ruby:actionpack"]);
	assert.deepEqual(deps.get("ruby:rack").viaPaths, [["ruby:rails", "ruby:actionpack"]]);
	assert.equal(deps.get("ruby:rack").depth, 2);
	assert.equal(deps.get("ruby:nokogiri").scope, "compile");
	assert.equal(warnings.length, 1);
	assert.equal(warnings[0].reason, "bundler-relations-unknown");
	assert.equal(warnings[0].count, 1);
	assert.match(warnings[0].manifestPath, /Gemfile\.lock$/);
});

test("several roots, diamonds and cycles retain shortest simple chains", () => {
	const { deps, warnings } = parseGemfileLock(lock(
		"    a (1)\n      middle\n      leaf\n    b (1)\n      middle\n    middle (1)\n      leaf\n    leaf (1)\n      a", ["a", "b"]));
	const leaf = deps.find(d => d.name === "leaf");
	assert.deepEqual(leaf.via, ["ruby:a"]);
	assert.deepEqual(leaf.viaPaths, [["ruby:a"], ["ruby:b", "ruby:middle"]]);
	assert.equal(deps.find(d => d.name === "a").scope, "compile", "a root reached through a cycle stays direct");
	assert.ok(leaf.viaPaths.every(p => !p.includes("ruby:leaf") && new Set(p).size === p.length));
	assert.deepEqual(warnings, []);
});

test("classification preserves existing development flags and direct scope", () => {
	const text = lock("    rspec (3)\n      child\n    child (1)", ["rspec"]);
	const deps = [{ name: "rspec", version: "3", scope: "dev", isDev: true },
		{ name: "child", version: "1", scope: "dev", isDev: true }];
	assert.deepEqual(applyGemfileRelations(deps, text), []);
	assert.equal(deps[0].scope, "dev");
	assert.equal(deps[0].isDev, true);
	assert.equal(deps[1].scope, "transitive");
	assert.equal(deps[1].isDev, true);
	assert.deepEqual(deps[1].via, ["ruby:rspec"]);
});

test("development groups come from the sibling Gemfile read as text, never executed", async t => {
	const dir = workspace(t, {
		"Gemfile.lock": lock("    rspec (3)\n      child\n    child (1)", ["rspec"]),
		"Gemfile": 'raise "must not execute"\ngroup :development, :test do\n  gem "rspec"\nend\n',
	});
	const { deps } = await ruby.collect(dir, { offline: true });
	assert.equal(deps.get("ruby:rspec").scope, "compile");
	assert.equal(deps.get("ruby:child").scope, "transitive");
	// The Gemfile is text: its `raise` is never run; its development/test group marks rspec and
	// what only rspec reaches as development gems. A gem's name never decides it.
	assert.ok([...deps.values()].every(d => d.isDev === true), "rspec and its child are reachable only from the development group");
});

test("duplicate versions are not resolved by guessing; duplicate platform specs keep their inventory", () => {
	const text = lock("    app (1)\n      leaf (= 1)\n    leaf (1)\n    leaf (2)", ["app"]);
	const { deps, warnings } = parseGemfileLock(text);
	assert.deepEqual(deps.map(d => [d.name, d.version, d.scope]), [["app", "1", "compile"], ["leaf", "1", "compile"], ["leaf", "2", "compile"]]);
	assert.equal(warnings[0].count, 2);
	assert.ok(deps.every(d => !d.via));
	const platforms = parseGemfileLock(lock("    app (1)\n      leaf\n    leaf (1)\n    leaf (1-x86_64-linux)", ["app"]));
	assert.equal(platforms.deps.length, 2);
	assert.equal(platforms.deps[1].scope, "transitive");
	assert.deepEqual(platforms.deps[1].via, ["ruby:app"]);
});

test("missing graph/roots and invalid lock evidence leave scope unchanged with coverage notices", () => {
	for (const text of [
		"GEM\n  specs:\n    app (1)\n    leaf (1)\n",
		lock("    app (1)\n    leaf (1)", ["app"]),
		lock("    app (1)\n      leaf\n    leaf (1)", ["app"]) + "DEPENDENCIES\n  app\n",
		lock("    app (1)\n      leaf\n    leaf (1)", ["app"]) + "<<<<<<< conflict\n",
	]) {
		const { deps, warnings } = parseGemfileLock(text);
		assert.ok(deps.every(d => d.scope === "compile" && !d.via));
		assert.equal(warnings[0].type, "dependency-coverage");
		assert.equal(warnings[0].reason, "bundler-relations-unknown");
		assert.equal(publication(warnings, { inventoryCount: deps.length }).incomplete, false);
		assert.equal(publication(warnings, { inventoryCount: deps.length, strict: ["inventory"] }).cancel, false);
	}
});

test("GIT and PATH roots supply chains without changing registry relation evidence", () => {
	for (const section of ["GIT", "PATH"]) {
		const text = `${section}\n  remote: ./app\n  specs:\n    app (1)\n      leaf\n\n` + lock("    leaf (1)", ["app!"]);
		const { deps, warnings } = parseGemfileLock(text);
		assert.equal(deps[0].scope, "compile");
		assert.deepEqual(deps[0].managerRelations, ["unknown"]);
		assert.equal(deps[1].scope, "transitive");
		assert.deepEqual(deps[1].via, ["ruby:app"]);
		assert.deepEqual(warnings, []);
	}
});

test("root paths are bounded and truncation is visible", () => {
	const roots = Array.from({ length: MAX_VIA_PATHS + 3 }, (_, i) => `root${i}`);
	const { deps, warnings } = parseGemfileLock(lock(roots.map(n => `    ${n} (1)\n      leaf`).join("\n") + "\n    leaf (1)", roots));
	const leaf = deps.at(-1);
	assert.equal(leaf.scope, "transitive");
	assert.equal(leaf.viaPaths.length, MAX_VIA_PATHS);
	assert.deepEqual(leaf.via, leaf.viaPaths[0]);
	assert.equal(warnings[0].reason, "bundler-paths-truncated");
});

test("Mastodon path truncation keeps publication complete even with strict inventory coverage", async () => {
	const { deps, warnings } = await ruby.collect(path.join(__dirname, "fixtures/ruby-chains/mastodon"), { offline: true });
	assert.equal(deps.size, 315);
	assert.equal([...deps.values()].filter(d => d.scope === "transitive").length, 185);
	assert.deepEqual(warnings.map(w => w.reason), ["bundler-paths-truncated"]);
	for (const strict of [[], ["inventory"]]) {
		assert.deepEqual(publication(warnings, { inventoryCount: deps.size, strict }),
			{ blockers: [], cancel: false, incomplete: false, reasons: [] });
	}
});

test("cross-lockfile path truncation keeps publication complete even with strict inventory coverage", async t => {
	const roots = Array.from({ length: MAX_VIA_PATHS + 1 }, (_, i) => `root${i}`);
	const files = Object.fromEntries(roots.map(name => [`${name}/Gemfile.lock`,
		lock(`    ${name} (1)\n      leaf\n    leaf (1)`, [name])]));
	const { deps, warnings } = await ruby.collect(workspace(t, files), { offline: true });
	assert.equal(deps.size, roots.length + 1);
	assert.equal(deps.get("ruby:leaf").scope, "transitive");
	assert.equal(deps.get("ruby:leaf").viaPaths.length, MAX_VIA_PATHS);
	assert.deepEqual(warnings.map(w => w.reason), ["bundler-paths-truncated"]);
	assert.match(warnings[0].message, /across lockfiles/);
	for (const strict of [[], ["inventory"]]) {
		assert.deepEqual(publication(warnings, { inventoryCount: deps.size, strict }),
			{ blockers: [], cancel: false, incomplete: false, reasons: [] });
	}
});

test("collector merges root chains and keeps direct precedence across versions and projects", async t => {
	const files = {
		"a/Gemfile.lock": lock("    a (1)\n      leaf\n    leaf (1)", ["a"]),
		"b/Gemfile.lock": lock("    b (1)\n      leaf\n    leaf (1)", ["b"]),
	};
	const dir = workspace(t, files);
	let result = await ruby.collect(dir, { offline: true });
	const leaf = result.deps.get("ruby:leaf");
	assert.equal(leaf.scope, "transitive");
	assert.deepEqual(leaf.viaPaths.map(p => p[0]).sort(), ["ruby:a", "ruby:b"]);
	assert.equal(leaf.manifestPaths.length, 2);
	fs.writeFileSync(path.join(dir, "Gemfile.lock"), lock("    leaf (2)", ["leaf"]));
	result = await ruby.collect(dir, { offline: true });
	const direct = result.deps.get("ruby:leaf");
	assert.equal(direct.scope, "compile");
	assert.equal(direct.via, undefined);
	assert.equal(direct.viaPaths, undefined);
	assert.deepEqual(direct.versions.slice().sort(), ["1", "2"]);
	assert.deepEqual(direct.versionRelations, { "1": ["transitive"], "2": ["direct"] });
});

test("offline Ruby advisory matching is unchanged and Fix Recos puts rack under rails", async () => {
	const { collectRubyMatches } = require("../lib/providers/rubysec/advisories");
	const { generateHtmlReport } = require("../lib/reports/cve-report");
	const { deps, warnings } = await ruby.collect(path.join(__dirname, "fixtures/ruby-app"), { offline: true });
	const gems = { rack: require("./fixtures/ruby-chains/advisories.json").rack };
	const before = new Map([...deps].map(([key, dep]) => {
		const old = { ...dep, scope: "compile" };
		delete old.via; delete old.viaPaths; delete old.depth;
		return [key, old];
	}));
	const oldMatches = collectRubyMatches(before, gems), matches = collectRubyMatches(deps, gems);
	const identities = rows => rows.map(m => [m.dep.name, m.dep.version, m.cve]);
	assert.deepEqual(identities(matches), identities(oldMatches));
	assert.equal(matches.length, 1);
	const payload = { cveMatches: matches, resolvedDeps: deps, warnings,
		projectInfo: { name: "ruby-offline-fixture" }, locale: "en" };
	const { remediationPlan, findingKey } = require("../lib/findings/remediation-plan");
	const plan = remediationPlan(payload), changes = plan.owners.flatMap(o => o.changes);
	assert.deepEqual(changes.map(r => [r.component, r.installed]), [["ruby:rails", "6.1.4"]]);
	assert.deepEqual(changes[0].findingIds, matches.map(findingKey));
	assert.deepEqual(changes[0].components.map(c => [c.component, c.relation, c.findingIds]),
		[["ruby:rack", "transitive", matches.map(findingKey)]]);
	assert.ok(changes[0].dependencyPaths.some(p => JSON.stringify(p) === JSON.stringify(["ruby:rails", "ruby:actionpack"])));
	const chapter = generateHtmlReport(payload).split('id="ch8"')[1].split('id="chscan"')[0];
	assert.match(chapter, /ruby:rails/);
	assert.match(chapter, /ruby:rack/);
	assert.match(chapter, /6\.1\.4/);
});

test("repository and public lock snapshots preserve inventory and advisory matches", async () => {
	const { collectRubyMatches } = require("../lib/providers/rubysec/advisories");
	const gems = require("./fixtures/ruby-chains/advisories.json");
	// Inventory hashes were captured with the original parser at 1e8091d, before this change.
	const cases = [
		["ruby-app", 5, 3, 1, 2, "be936bfd526777f9bde4d2d6499265b74bf179751fabe940c09f7060ea8f7c80"],
		["descriptor-relations/ruby/a", 4, 1, 1, 0, "ddb9bb078084caf1f7b8c1bf272efbf340588b7a8e7d53728680b868447360f2"],
		["descriptor-relations/ruby/b", 2, 1, 0, 0, "f8376e3e8066131120b269988066d3cb49a44c3957193987f1bcff766c87bf4b"],
		["ruby-chains/bundler-site", 68, 62, 0, 0, "98aa87d8cd947ead6a72d18be7c8950c690fbf6a8970f28c64012f6c16f73a85"],
		["ruby-chains/mastodon", 315, 185, 0, 4, "15380e1bf8319db895ac2cc69be73259a1c8c7acfef910611502ed906d8c80ae"],
	];
	for (const [fixture, total, transitive, unknown, matched, inventoryHash] of cases) {
		const dir = path.join(__dirname, "fixtures", fixture);
		const parsed = parseGemfileLock(fs.readFileSync(path.join(dir, "Gemfile.lock"), "utf8"));
		const projection = parsed.deps.map(d => [d.name, d.version, d.isDev, d.managerRelations]);
		assert.equal(crypto.createHash("sha256").update(JSON.stringify(projection)).digest("hex"), inventoryHash, fixture);
		const { deps, warnings } = await ruby.collect(dir, { offline: true });
		assert.equal(deps.size, total, fixture);
		assert.equal([...deps.values()].filter(d => d.scope === "transitive").length, transitive, fixture);
		assert.equal(warnings.find(w => w.reason === "bundler-relations-unknown")?.count || 0, unknown, fixture);
		const before = new Map([...deps].map(([key, dep]) => {
			const old = { ...dep, scope: "compile" };
			delete old.via; delete old.viaPaths; delete old.depth;
			return [key, old];
		}));
		const identity = matches => matches.map(m => [m.dep.name, m.dep.version, m.cve]);
		const oldMatches = collectRubyMatches(before, gems), matches = collectRubyMatches(deps, gems);
		assert.equal(matches.length, matched, fixture);
		assert.deepEqual(identity(matches), identity(oldMatches), fixture);
	}
});

test("five vulnerable transitive chains agree with manually checked lockfile edges", async () => {
	const { collectRubyMatches } = require("../lib/providers/rubysec/advisories");
	const gems = require("./fixtures/ruby-chains/advisories.json");
	const cases = [
		["ruby-app", "rack", "CVE-2022-30122", ["ruby:rails", "ruby:actionpack"]],
		["ruby-chains/mastodon", "actionpack", "CVE-2024-54133", ["ruby:active_model_serializers"]],
		["ruby-chains/mastodon", "net-imap", "CVE-2025-43857", ["ruby:letter_opener_web", "ruby:actionmailer"]],
		["ruby-chains/mastodon", "rexml", "CVE-2024-35176", ["ruby:letter_opener_web"]],
		["ruby-chains/mastodon", "uri", "CVE-2025-27221", ["ruby:net-http"]],
	];
	for (const [fixture, name, id, via] of cases) {
		const { deps } = await ruby.collect(path.join(__dirname, "fixtures", fixture), { offline: true });
		const match = collectRubyMatches(deps, gems).find(m => m.dep.name === name && m.cve.id === id);
		assert.ok(match, `${fixture}: ${name} ${id}`);
		assert.equal(match.dep.scope, "transitive");
		assert.deepEqual(match.dep.via, via);
		assert.ok(match.dep.viaPaths.some(p => JSON.stringify(p) === JSON.stringify(via)));
	}
});
