const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { attributeMatchOrigins } = require("../lib/findings/attribution");
const { buildApplicationRelations, expandComposerFindings } = require("../lib/applications/inventory");
const { generateHtmlReport } = require("../lib/reports/cve-report");
const { newOsvIndex, addOsvRecord, matchOsvDbDeps } = require("../lib/providers/osv/db");
const { parseDocument } = require("htmlparser2");
const { findOne, textContent } = require("domutils");
const fixtures = path.join(__dirname, "fixtures");

function osvMatches(deps, ecosystem, records) {
	const index = newOsvIndex(ecosystem);
	for (const record of records) addOsvRecord(index, record);
	return matchOsvDbDeps(deps, index);
}

for (const ecosystem of ["go", "nuget", "ruby", "pypi", "composer", "gradle"]) {
	test(`${ecosystem}: offline source pipeline keeps vulnerable transitives under their direct root in chapter 5`, async t => {
		t.mock.method(globalThis, "fetch", () => { throw Error("offline pipeline must not fetch"); });
		let root = path.join(fixtures, { go: "go-chains", nuget: "nuget-chains/report", ruby: "ruby-app",
			pypi: "python-relations", composer: "composer-chains", gradle: "gradle-chains" }[ecosystem]);
		let expectedRoot, matches;
		if (ecosystem === "gradle") {
			root = fs.mkdtempSync(path.join(os.tmpdir(), "gradle-pipeline-"));
			t.after(() => fs.rmSync(root, { recursive: true, force: true }));
			fs.copyFileSync(path.join(fixtures, "gradle-chains/build.gradle.kts"), path.join(root, "build.gradle.kts"));
		}
		const { deps, warnings } = await require(`../lib/codecs/${ecosystem}.codec`).collect(root, { offline: true });
		if (ecosystem === "gradle") {
			const cacheDir = path.join(root, "cache");
			const cache = require("../lib/providers/maven/cache");
			t.after(() => require("../lib/cache/db").closeCacheDbs());
			for (const [coord, children] of Object.entries(require("./fixtures/gradle-chains/graph.json"))) {
				const [g, a, v] = coord.split(":");
				cache.write(path.join(cacheDir, `${g}__${a}__${v}.pom`),
					`<project><modelVersion>4.0.0</modelVersion><groupId>${g}</groupId><artifactId>${a}</artifactId><version>${v}</version><dependencies>${children.map(c => {
						const [group, name, version] = c.split(":");
						return `<dependency><groupId>${group}</groupId><artifactId>${name}</artifactId><version>${version}</version></dependency>`;
					}).join("")}</dependencies></project>`);
			}
			await require("../lib/advisories/cve-match").expandWithTransitives(deps, { offline: true, cacheDir,
				includeTestDeps: true, fetcher: () => { throw Error("offline POM walk must not fetch"); } });
			expectedRoot = "example:app";
			const key = "org.apache.logging.log4j:log4j-core";
			matches = require("../lib/advisories/cve-match").matchDepsAgainstCves(deps, { byPackageName: {
				[key]: [{ id: "CVE-2021-44228", severity: "CRITICAL", coordinateEvidence: "explicit-coordinate", exactPackageName: key,
					ranges: [{ version: "2.0", lessThan: "2.15.0", status: "affected" }] }],
			} });
		} else if (ecosystem === "go") {
			expectedRoot = "go:example.com/a";
			matches = osvMatches(deps, "Go", ["c", "d", "e", "f", "g"].map((name, i) => ({
				id: `GO-2099-000${i}`, summary: "Synthetic offline regression advisory", database_specific: { severity: "HIGH" },
				affected: [{ package: { ecosystem: "Go", name: `example.com/${name}` },
					ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "1.0.1" }] }] }],
			})));
		} else if (ecosystem === "nuget") {
			expectedRoot = "nuget:microsoft.aspnet.webapi.client";
			const advisory = require("./fixtures/nuget-chains/GHSA-5crp-9r3c-p9vr.json");
			const unknown = [];
			const index = newOsvIndex("NuGet");
			addOsvRecord(index, advisory);
			assert.equal(matchOsvDbDeps(deps, index, { onUnknown: e => unknown.push(e) }).length, 0);
			assert.equal(unknown.length, 1);
			// The native range stays indeterminate; the explicit version projection tests rendering only.
			matches = osvMatches(deps, "NuGet", [{ ...advisory,
				affected: [{ package: { ecosystem: "NuGet", name: "Newtonsoft.Json" }, versions: ["12.0.1"] }] }]);
		} else if (ecosystem === "ruby") {
			expectedRoot = "ruby:rails";
			matches = require("../lib/providers/rubysec/advisories").collectRubyMatches(deps,
				{ rack: require("./fixtures/ruby-chains/advisories.json").rack });
		} else if (ecosystem === "pypi") {
			expectedRoot = "pypi:requests";
			matches = osvMatches(deps, "PyPI", require("./fixtures/python-relations/advisories.json").records);
		} else {
			expectedRoot = "composer:acme/site";
			matches = require("../lib/providers/packagist/audit").collectPackagistMatches(deps,
				require("./fixtures/composer-chains/advisories.json"));
		}
		const identity = rows => rows.map(m => [m.dep.coordKey, m.dep.version, m.cve.id]);
		const original = identity(matches);
		assert.equal(matches.length, ecosystem === "go" ? 5 : 1);
		attributeMatchOrigins(matches);
		matches = expandComposerFindings(matches, root, buildApplicationRelations(root, [], [], deps));
		assert.deepEqual(identity(matches), original);
		const html = generateHtmlReport({ cveMatches: matches, resolvedDeps: deps, warnings,
			eolResults: [], obsoleteResults: [], outdatedResults: [], locale: "en",
			projectInfo: { name: `${ecosystem} full source pipeline`, src: root, provenance: { mode: "offline" } } });
		const chapter = textContent(findOne(n => n.attribs?.id === "ch8", parseDocument(html).children));
		const counts = { inventory: deps.size, findings: matches.length,
			transitiveFindings: matches.filter(m => m.dep.scope === "transitive").length,
			directUpdateRows: Number(/Direct deps to update \((\d+)\)/.exec(chapter)?.[1] || 0),
			expectedRoot, rootShown: chapter.includes(expectedRoot) };
		// Optional evidence artifacts for the task report; normal tests only use temporary files.
		if (process.env.CHAINS_REPORT_DIR) {
			fs.mkdirSync(process.env.CHAINS_REPORT_DIR, { recursive: true });
			fs.writeFileSync(path.join(process.env.CHAINS_REPORT_DIR, `${ecosystem}.html`), html);
			fs.writeFileSync(path.join(process.env.CHAINS_REPORT_DIR, `${ecosystem}.json`), JSON.stringify(counts, null, 2));
		}
		assert.match(chapter, /5\. Fix Recommendations/);
		assert.equal(counts.transitiveFindings, matches.length);
		assert.equal(counts.directUpdateRows, 0);
		assert.equal(counts.rootShown, true);
		assert.match(chapter, /Brought in by/);
	});
}
