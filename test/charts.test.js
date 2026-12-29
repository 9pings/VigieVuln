const { test } = require("node:test");
const assert = require("node:assert/strict");
const {
	cweByCriticality,
	vulnSubdepsByDep,
	unattributedSubdeps,
	directVsTransitive,
	fixPriority,
	renderCharts,
	mostVulnerableComponents,
} = require("../lib/reports/charts");

const m = (g, a, scope, sev, cwes, extra = {}) => ({
	dep: { groupId: g, artifactId: a, version: "1.0", scope, ecosystem: "maven", ecosystemType: "maven", namespace: g, name: a, coordKey: `${g}:${a}`, ...(extra.dep || {}) },
	cve: { id: extra.id || `CVE-${a}`, severity: sev, score: extra.score, cwes, kev: extra.kev, epssPercentile: extra.epss },
});

test("cweByCriticality: DIRECT vulns only, stacked by severity, multi-CWE counted under each CWE", () => {
	const rows = cweByCriticality([
		m("a", "b", "compile", "CRITICAL", ["CWE-79", "CWE-89"]),
		m("c", "d", "compile", "HIGH", ["CWE-79"]),
		m("e", "f", "transitive", "CRITICAL", ["CWE-79"]),   // transitive → excluded
	]);
	const byKey = Object.fromEntries(rows.map(r => [r.key, r]));
	assert.ok(byKey["CWE-79"], "CWE-79 present");
	// CWE-79: one critical (a:b) + one high (c:d) — the transitive e:f is NOT counted
	assert.equal(byKey["CWE-79"].segments.critical, 1);
	assert.equal(byKey["CWE-79"].segments.high, 1);
	assert.equal(byKey["CWE-79"].total, 2);
	// CWE-89 only on the critical a:b
	assert.equal(byKey["CWE-89"].segments.critical, 1);
	assert.equal(byKey["CWE-89"].total, 1);
	// sorted by total desc → CWE-79 first
	assert.equal(rows[0].key, "CWE-79");
});

test("vulnSubdepsByDep: counts sub-dep CVEs per root dep, each CVE in its own severity bucket", () => {
	const t = (root, sub, sev) => m("x", sub, "transitive", sev, [], { dep: { via: [root] } });
	const rows = vulnSubdepsByDep([
		t("org.spring:boot", "tomcat", "CRITICAL"),
		t("org.spring:boot", "tomcat", "LOW"),       // same sub-dep, 2nd CVE → a SEPARATE count
		t("org.spring:boot", "jackson", "HIGH"),
		t("com.acme:app", "guava", "MEDIUM"),
		m("d", "direct", "compile", "CRITICAL", []),  // direct → not a sub-dep, excluded
	]);
	const byKey = Object.fromEntries(rows.map(r => [r.key, r]));
	// boot has 3 sub-dep CVEs: tomcat(critical) + tomcat(low) + jackson(high)
	assert.equal(byKey["org.spring:boot"].total, 3);
	assert.equal(byKey["org.spring:boot"].segments.critical, 1);
	assert.equal(byKey["org.spring:boot"].segments.high, 1);
	assert.equal(byKey["org.spring:boot"].segments.low, 1, "each CVE counted in its own severity");
	assert.equal(byKey["com.acme:app"].total, 1);
});

test("vulnSubdepsByDep excludes transitives with no resolved root; they are counted separately", () => {
	const withRoot = m("x", "tomcat", "transitive", "HIGH", [], { dep: { via: ["org.spring:boot"] } });
	const noRoot1 = m("y", "lodash", "transitive", "HIGH", [], { dep: { via: [] } });        // npm-style: no root chain
	const noRoot2 = m("y", "minimist", "transitive", "CRITICAL", []);                          // no via at all
	const rows = vulnSubdepsByDep([withRoot, noRoot1, noRoot2]);
	assert.equal(rows.length, 1, "only the attributable root becomes a bar");
	assert.equal(rows[0].key, "org.spring:boot");
	assert.ok(!rows.some(r => /unknown/i.test(r.label)), "no bogus 'unknown root' bar");
	assert.equal(unattributedSubdeps([withRoot, noRoot1, noRoot2]), 2, "the two rootless transitives are counted");
});

test("vulnSubdepsByDep labels are the readable artifact/package name (not truncated to gibberish)", () => {
	const t = m("g", "x", "transitive", "HIGH", [], { dep: { via: ["org.springframework.boot:spring-boot-starter-web"] } });
	const rows = vulnSubdepsByDep([t], { formatDep: d => d.artifactId });
	assert.equal(rows[0].label, "spring-boot-starter-web", "shows the readable artifact name");
});

test("directVsTransitive: two slices (direct / transitive), each carrying its per-severity summary", () => {
	const rows = directVsTransitive([
		m("a", "b", "compile", "CRITICAL", []),
		m("a", "c", "compile", "HIGH", []),
		m("x", "t1", "transitive", "CRITICAL", []),
		m("x", "t2", "transitive", "HIGH", []),
		m("x", "t3", "transitive", "MEDIUM", []),
	]);
	const byKey = Object.fromEntries(rows.map(r => [r.key, r]));
	assert.equal(byKey["direct"].value, 2);
	assert.equal(byKey["transitive"].value, 3);
	assert.match(byKey["direct"].name, /1C/);       // severity breakdown in the legend label
	assert.match(byKey["direct"].name, /1H/);
	assert.match(byKey["transitive"].name, /1M/);
	assert.ok(byKey["direct"].color && byKey["transitive"].color && byKey["direct"].color !== byKey["transitive"].color, "direct and transitive use distinct colours");
});

test("directVsTransitive: drops a side with no findings", () => {
	const rows = directVsTransitive([m("a", "b", "compile", "HIGH", [])]);
	assert.equal(rows.length, 1);
	assert.equal(rows[0].key, "direct");
});

test("fixPriority: bands from composite priority — KEV lands in the exploited band", () => {
	const rows = fixPriority([
		m("a", "b", "compile", "CRITICAL", [], { kev: true }),     // → exploited
		m("c", "d", "compile", "CRITICAL", [], { score: 9.8 }),    // → critical
		m("e", "f", "compile", "MEDIUM", [], { score: 5 }),        // → medium
	]);
	const byKey = Object.fromEntries(rows.map(r => [r.key, r.value]));
	assert.equal(byKey["exploited"], 1);
	assert.equal(byKey["critical"], 1);
	assert.equal(byKey["medium"], 1);
});

test("fixPriority includes unknown signal in the chart total", () => {
	const rows = fixPriority([m("a", "unknown", "compile", "UNKNOWN", [], { score: null })]);
	assert.deepEqual(rows.map(r => [r.key, r.value]), [["unknown", 1]]);
});

test("renderCharts: emits 4 SVG charts in one row, each with a copy button", () => {
	const html = renderCharts({
		prodMatches: [
			m("a", "b", "compile", "CRITICAL", ["CWE-79"], { kev: true }),
			m("c", "d", "compile", "HIGH", ["CWE-502"]),
			m("x", "tomcat", "transitive", "HIGH", ["CWE-89"], { dep: { via: ["org.spring:boot"] } }),
		],
		embeddedMatches: [],
		prodTotal: 2, devTotal: 0, vendoredJsTotal: 0, embeddedTotal: 0,
		eolTotal: 1, obsoleteTotal: 0, outdatedTotal: 0, nativeBinaryCount: 0,
	}, { formatDep: d => `${d.groupId}:${d.artifactId}` });
	assert.equal((html.match(/<svg\b/g) || []).length, 4, "four SVG charts");
	assert.equal((html.match(/<svg class="chart-svg"[^>]*height="275"/g) || []).length, 4,
		"each exportable SVG keeps a 275px canvas");
	assert.ok((html.match(/chart-copy/g) || []).length >= 4, "a copy button per chart");
	assert.match(html, /class="charts-row"/, "single-row container");
	assert.ok(html.includes("CWE-79"), "CWE chart legend rendered");
	assert.ok(html.includes("Cross-site Scripting"), "CWE legend shows the human title, not just the id");
	assert.match(html, /<path[^>]*\bd="M/, "pie/donut slices drawn as SVG paths");
});

test("renderCharts: returns empty string when there is nothing to chart", () => {
	const html = renderCharts({ prodMatches: [], embeddedMatches: [], prodTotal: 0, devTotal: 0, vendoredJsTotal: 0, embeddedTotal: 0, eolTotal: 0, obsoleteTotal: 0, outdatedTotal: 0, nativeBinaryCount: 0 }, {});
	assert.equal(html, "");
});

test("category colours stay distinct while the outer ring preserves each severity count", () => {
	const html = renderCharts({ prodMatches: [
		m("a", "one", "compile", "CRITICAL", ["CWE-79"]),
		m("a", "one", "compile", "MEDIUM", ["CWE-79"]),
		m("b", "two", "compile", "HIGH", ["CWE-89"]),
	] });
	const cweCard = html.split('id="chart-cwe"')[1].split('</figure>')[0];
	const priorityCard = html.split('id="chart-priority"')[1].split('</figure>')[0];
	assert.equal((cweCard.match(/class="severity-arc"/g) || []).length, 3);
	assert.match(cweCard, /CWE-79 — Critical: 1\/2 \(50%\)/);
	assert.match(cweCard, /CWE-79 — Medium: 1\/2 \(50%\)/);
	assert.match(cweCard, /CWE-89 — High: 1\/1 \(100%\)/);
	assert.match(cweCard, /fill="#2563eb"/);
	assert.match(cweCard, /fill="#0d9488"/);
	assert.doesNotMatch(priorityCard, /severity-arc/, "priority already uses severity colours");
});

/* ---------------- Most vulnerable components ---------------- */


const names = new Map([
	["/p/api/pom.xml", "acme-api"],
	["/p/web/pom.xml", "acme-web"],
	["/p/legacy/pom.xml", "legacy/pom.xml"],   // no declared name → path, as resolveModuleNames does
]);
const hit = (sev, paths) => ({ cve: { severity: sev }, dep: { manifestPaths: paths, coordKey: "g:a" } });

test("components are ranked by critical+high only, and only the project's own modules appear", () => {
	const rows = mostVulnerableComponents([
		hit("CRITICAL", ["/p/api/pom.xml"]),
		hit("HIGH", ["/p/api/pom.xml"]),
		hit("HIGH", ["/p/web/pom.xml"]),
		hit("MEDIUM", ["/p/web/pom.xml"]),   // medium is not "major" — excluded
		hit("LOW", ["/p/web/pom.xml"]),
	], names);
	assert.deepEqual(rows.map(r => [r.label, r.value]), [["acme-api", 2], ["acme-web", 1]]);
	assert.notEqual(rows[0].color, rows[1].color, "modules have distinct category colours");
	assert.deepEqual([rows[0].segments.critical, rows[0].segments.high], [1, 1]);
	assert.deepEqual([rows[1].segments.critical, rows[1].segments.high], [0, 1]);
});

test("a module with no declared name is labelled by its relative path", () => {
	const rows = mostVulnerableComponents([hit("CRITICAL", ["/p/legacy/pom.xml"])], names);
	assert.deepEqual(rows.map(r => r.label), ["legacy/pom.xml"]);
});

test("a finding declared in several modules counts in each — they are all affected", () => {
	const rows = mostVulnerableComponents([hit("CRITICAL", ["/p/api/pom.xml", "/p/web/pom.xml"])], names);
	assert.deepEqual(rows.map(r => [r.label, r.value]).sort(), [["acme-api", 1], ["acme-web", 1]]);
});

test("a path with no entry in the name map still charts, under the path itself", () => {
	const rows = mostVulnerableComponents([hit("CRITICAL", ["/p/unknown/pom.xml"])], new Map());
	assert.deepEqual(rows.map(r => r.label), ["/p/unknown/pom.xml"]);
});

test("findings with no manifest path at all are skipped rather than charted as a phantom module", () => {
	assert.deepEqual(mostVulnerableComponents([hit("CRITICAL", [])], names), []);
	assert.deepEqual(mostVulnerableComponents([{ cve: { severity: "CRITICAL" }, dep: {} }], names), []);
	assert.deepEqual(mostVulnerableComponents([], names), []);
	assert.deepEqual(mostVulnerableComponents(null, names), []);
});

test("no critical or high anywhere → no chart data (the card falls back to a note)", () => {
	assert.deepEqual(mostVulnerableComponents([hit("MEDIUM", ["/p/api/pom.xml"]), hit("LOW", ["/p/web/pom.xml"])], names), []);
});

test("the list is capped and the remainder folded into a single '+N more'", () => {
	const many = [];
	for (let i = 0; i < 12; i++) for (let k = 0; k <= i; k++) many.push(hit("HIGH", [`/p/m${i}/pom.xml`]));
	const rows = mostVulnerableComponents(many, new Map(), { topN: 7 });
	assert.equal(rows.length, 8);
	assert.equal(rows[7].label, "+5 more");
	assert.equal(rows[0].value, 12, "highest count first");
	const charted = rows.reduce((a, r) => a + r.value, 0);
	assert.equal(charted, many.length, "nothing is silently dropped");
});

test("ties break alphabetically so a re-scan renders the same chart", () => {
	const rows = mostVulnerableComponents([hit("HIGH", ["/p/web/pom.xml"]), hit("HIGH", ["/p/api/pom.xml"])], names);
	assert.deepEqual(rows.map(r => r.label), ["acme-api", "acme-web"]);
});

/* ---------------- which card is shown ---------------- */


test("several descriptors → the components chart replaces direct-vs-transitive", () => {
	const html = renderCharts({
		prodMatches: [hit("CRITICAL", ["/p/api/pom.xml"]), hit("HIGH", ["/p/web/pom.xml"])],
		moduleNames: names,
		descriptorCount: 3,
	}, { interactive: false });
	assert.match(html, /Most vulnerable components/);
	assert.doesNotMatch(html, /Direct vs transitive/);
	assert.match(html, /acme-api/);
});

test("a single descriptor keeps the existing direct-vs-transitive chart", () => {
	// Ranking one module against itself says nothing; the scope split still does.
	const html = renderCharts({
		prodMatches: [hit("CRITICAL", ["/p/api/pom.xml"])],
		moduleNames: names,
		descriptorCount: 1,
	}, { interactive: false });
	assert.match(html, /Direct vs transitive/);
	assert.doesNotMatch(html, /Most vulnerable components/);
});

test("several descriptors but no critical/high → no empty module card, the direct-vs-transitive chart keeps the slot", () => {
	const html = renderCharts({
		prodMatches: [hit("MEDIUM", ["/p/api/pom.xml"])],
		moduleNames: names,
		descriptorCount: 4,
	}, { interactive: false });
	assert.doesNotMatch(html, /Most vulnerable components/);
	assert.match(html, /id="chart-scope"/);
	assert.doesNotMatch(html, /chart-empty/, "a chart is shown only when it has data");
});

test("unattributed critical transitive findings do not imply production is clean", () => {
	const payload = {
		prodMatches: [{ cve: { severity: "CRITICAL" }, dep: { scope: "transitive" } }],
		descriptorCount: 2,
	};
	// No module carries it, so no module chart; the scope chart still counts it, in English and in French.
	const html = renderCharts(payload, { interactive: false });
	assert.match(html, /Transitive · 1C · 1/);
	const french = renderCharts(payload, { interactive: false, t: require("../lib/reports/i18n").makeT("fr") });
	assert.match(french, /Transitives · 1 crit\. · 1/);
});

test("application scans rank exposed instances, counting shared occurrences in each", () => {
	const { mostVulnerableApplications } = require("../lib/reports/charts");
	const apps = [
		{ id: "wordpress:site-a", type: "wordpress", root: "site-a" },
		{ id: "drupal:site-b", type: "drupal", root: "site-b" },
	];
	// one shared finding (both instances), one site-a-only finding, one low (excluded)
	const shared = { ...m("v", "lib", "compile", "CRITICAL", []), findingId: "f1",
		applicationIds: ["wordpress:site-a", "drupal:site-b"], applicationRelation: "direct" };
	const only = { ...m("v", "lib2", "compile", "HIGH", []), findingId: "f2",
		applicationIds: ["wordpress:site-a"], applicationRelation: "indirect" };
	const low = { ...m("v", "lib3", "compile", "LOW", []), findingId: "f3",
		applicationIds: ["wordpress:site-a"] };
	const coverage = [
		{ applicationId: "wordpress:site-a", capability: "advisories", execution: "not-run" },
		{ applicationId: "drupal:site-b", capability: "advisories", execution: "completed" },
		{ applicationId: "drupal:site-b", capability: "inventory", execution: "partial" },
	];
	const chart = mostVulnerableApplications([shared, only, low], apps, coverage);
	const byLabel = Object.fromEntries(chart.rows.map(r => [r.label, r]));
	assert.equal(byLabel["wordpress · site-a"].value, 2);
	assert.equal(byLabel["drupal · site-b"].value, 1);
	// the slice total counts exposures; the distinct findings stay visible for the center
	assert.equal(chart.unique, 2);
	// coverage of the advisories capability is carried with the chart
	assert.equal(chart.incomplete, 1);
});

test("sites rank their instances only when there is more than one, never with the modules or scope chart", () => {
	const apps = [{ id: "wordpress:site-a", type: "wordpress", root: "site-a" }, { id: "drupal:site-b", type: "drupal", root: "site-b" }];
	const shared = { ...m("v", "lib", "compile", "CRITICAL", []), findingId: "f1",
		applicationIds: ["wordpress:site-a", "drupal:site-b"], applicationRelation: "direct" };
	const coverage = [{ applicationId: "wordpress:site-a", capability: "advisories", execution: "not-run" }];
	const html = renderCharts({ prodMatches: [shared], applications: apps, coverage });
	assert.match(html, /<h2 class="charts-heading">Sites overview<\/h2>/);
	assert.match(html, /id="site-chart-instances"/);
	assert.match(html, /Most vulnerable instances/);
	assert.match(html, /wordpress · site-a/);
	// The donut legend shows per-instance exposure counts; the note explains overlap.
	assert.match(html.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' '), /a shared occurrence counts in each/);
	assert.match(html.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' '), /1 advisory check incomplete/);
	assert.doesNotMatch(html, /chart-components|chart-scope|chart-cwe/);
	// One instance: nothing to rank it against.
	const one = renderCharts({ prodMatches: [{ ...shared, applicationIds: ["wordpress:site-a"] }], applications: apps.slice(0, 1), coverage });
	assert.doesNotMatch(one, /Most vulnerable instances/);
	// No critical or high application finding: no instances card at all, empty or not.
	const low = renderCharts({ prodMatches: [{ ...m("v", "lib", "compile", "LOW", []), applicationIds: ["wordpress:site-a"] }], applications: apps, coverage: [] });
	assert.doesNotMatch(low, /Most vulnerable instances/);
	assert.doesNotMatch(low, /chart-empty/);
});

test("sites have no CWE chart; a standalone source finding goes to the project row's", () => {
	const apps = [{ id: "wp", type: "wordpress", root: "wp" }];
	const inventory = [{ id: "wp:core", kind: "core", name: "WordPress", version: "6.6.2", applicationId: "wp" }];
	const coreDirect = { ...m("wordpress", "wordpress", "compile", "CRITICAL", ["CWE-79"], { dep: { version: "6.6.2", provenance: "application" } }),
		applicationIds: ["wp"], applicationRelation: "direct", ownerComponentIds: ["wp:core"] };
	const libIndirect = { ...m("v", "lib2", "compile", "HIGH", ["CWE-89"]),
		applicationIds: ["wp"], applicationRelation: "indirect" };
	const nonApp = m("x", "y", "compile", "HIGH", ["CWE-22"]);
	const html = renderCharts({ prodMatches: [coreDirect, libIndirect, nonApp], applications: apps, applicationInventory: inventory, coverage: [] });
	const [project, sites] = html.split('<h2 class="charts-heading">Sites overview</h2>');
	assert.match(project, /Project overview/);
	assert.match(project, /id="chart-cwe"[\s\S]*CWE-22/);
	assert.doesNotMatch(project, /CWE-79|CWE-89|core WordPress/);
	assert.doesNotMatch(sites, /chart-cwe|CWE-/);
	assert.match(sites, /id="site-chart-direct"[\s\S]*core WordPress 6\.6\.2 · 1/);
	assert.equal(cweByCriticality([coreDirect, libIndirect, nonApp]).length, 3, "non-app aggregator unchanged");
});

test("sites show their vulnerable core, plugins and themes themselves, then the CVEs of the libraries per component", () => {
	const { vulnByApplicationOrigin, vulnByApplicationComponent } = require("../lib/reports/charts");
	const apps = [{ id: "wp", type: "wordpress", root: "wp" }];
	const inventory = [
		{ id: "wp:core", kind: "core", name: "WordPress", applicationId: "wp" },
		{ id: "wp:plugin:acme", kind: "plugin", name: "Acme", version: "1.2", applicationId: "wp" },
	];
	const indirect = owner => ({ ...m("v", "lib", "compile", "HIGH", []),
		applicationIds: ["wp"], applicationRelation: "indirect",
		applicationExposures: [{ applicationId: "wp", ownerComponentIds: [owner], applicationRelation: "indirect", dependencyPaths: [] }] });
	const unknown = { ...m("v", "loose", "compile", "HIGH", []), applicationIds: ["wp"], applicationRelation: "unknown" };
	const chart = vulnByApplicationOrigin([indirect("wp:core"), indirect("wp:plugin:acme"), unknown], inventory);
	const byLabel = Object.fromEntries(chart.rows.map(r => [r.label, r]));
	assert.equal(byLabel["core WordPress"].total, 1);
	assert.equal(byLabel["plugin Acme 1.2"].total, 1);
	assert.equal(chart.unknown, 1, "unattributed indirect CVEs are counted, never invented an origin for");
	// The plugin itself is affected (its own exposure), the core through its owner ids. A library the plugin declares
	// is not the plugin; a library the instance declares, with no owner component, is under its instance.
	const own = { dep: { provenance: "application", version: "1.2" } };
	const plugin = { ...m("wp", "acme", "compile", "CRITICAL", [], own), findingId: "p1", applicationIds: ["wp"], applicationRelation: "direct",
		applicationExposures: [{ applicationId: "wp", ownerComponentIds: ["wp:plugin:acme"], applicationRelation: "direct" }] };
	const core = { ...m("wp", "wordpress", "compile", "MEDIUM", [], { dep: { provenance: "application", version: undefined } }), applicationIds: ["wp"], applicationRelation: "direct", ownerComponentIds: ["wp:core"] };
	const ownerless = { ...m("npm", "diff", "compile", "LOW", []), applicationIds: ["wp"], applicationRelation: "direct" };
	const declared = { ...m("npm", "library", "compile", "HIGH", []), findingId: "p2", applicationIds: ["wp"], applicationRelation: "direct",
		applicationExposures: [{ applicationId: "wp", ownerComponentIds: ["wp:plugin:acme", "wp:core"], applicationRelation: "direct" }] };
	const direct = vulnByApplicationComponent([plugin, plugin, core, ownerless, declared, indirect("wp:core")], inventory, apps);
	assert.deepEqual(direct.map(r => [r.label, r.total]).sort(), [["core WordPress", 1], ["plugin Acme 1.2", 1]]);
	const libraries = vulnByApplicationOrigin([plugin, core, ownerless, declared, indirect("wp:core")], inventory, { applications: apps });
	assert.deepEqual(libraries.rows.map(r => [r.label, r.total]).sort(), [["core WordPress", 2], ["plugin Acme 1.2", 1], ["wordpress · wp", 1]]);
	assert.equal(libraries.distinct, 3, "a library two components declare counts in each, once in the total");
	assert.equal(direct.find(r => r.label === "plugin Acme 1.2").segments.critical, 1);
	const html = renderCharts({ prodMatches: [plugin, core, indirect("wp:core"), indirect("wp:plugin:acme"), unknown],
		applications: apps, applicationInventory: inventory, coverage: [] });
	assert.match(html, /Vulnerable core, plugins and themes/);
	assert.match(html, /Dependency CVEs per component/);
	assert.match(html, /\+1 dependency CVE with no proven origin/);
	assert.doesNotMatch(html, /Indirect CVEs per direct dependency/);
	for (const [locale, words] of [["en", "Production CVEs of these components themselves"], ["fr", "CVE de production de ces composants eux-mêmes"]]) {
		const localized = renderCharts({ prodMatches: [plugin], applications: apps, applicationInventory: inventory }, { t: require("../lib/reports/i18n").makeT(locale) });
		assert.match(localized, new RegExp(`>${words}<`), locale);
	}
});

test("two instances of one CMS: a component label also names its instance", () => {
	const { vulnByApplicationComponent } = require("../lib/reports/charts");
	const apps = [{ id: "a", type: "prestashop", root: "var/www/html" }, { id: "b", type: "prestashop", root: "tmp/ps" }];
	const inventory = apps.map(app => ({ id: app.id + ":core", kind: "core", name: "PrestaShop", version: "8.2.1", applicationId: app.id }));
	const rows = vulnByApplicationComponent(apps.map(app => ({ ...m("p", "prestashop", "compile", "HIGH", [], { dep: { version: "8.2.1", provenance: "application" } }), applicationIds: [app.id],
		applicationRelation: "direct", ownerComponentIds: [app.id + ":core"] })), inventory, apps);
	assert.deepEqual(rows.map(r => r.label).sort(), ["core PrestaShop 8.2.1 · tmp/ps", "core PrestaShop 8.2.1 · var/www/html"]);
});

test('image-only charts group findings by image and omit source dependency scope',()=>{
 const matches=[{dep:{artifactTargetId:'a',scope:'transitive'},cve:{id:'CVE-2024-10000',severity:'HIGH',cwes:['CWE-79']}},{dep:{artifactTargetId:'a',scope:'transitive'},cve:{id:'CVE-2024-10001',severity:'LOW'}},{dep:{artifactTargetId:'b'},cve:{id:'CVE-2024-10002',severity:'CRITICAL'}}];
 const html=renderCharts({prodMatches:matches,artifacts:[{id:'a',metadata:{source:'image-a',platform:{os:'linux',architecture:'amd64'}}},{id:'b',metadata:{source:'image-b'}}]});
 assert.match(html,/Findings per image/);assert.match(html,/image-a \(linux\/amd64\) · 2/);assert.match(html,/image-b · 1/);
 // An image row has no CWE chart and no source dependency scope.
 assert.doesNotMatch(html,/CWE-79|Indirect CVEs per direct dependency|Direct vs transitive|no resolved root/);
 // A single image: its findings by severity instead.
 const one=renderCharts({prodMatches:matches.slice(0,2),artifacts:[{id:'a',metadata:{source:'image-a'}}]});
 assert.doesNotMatch(one,/Findings per image/);assert.match(one,/id="image-chart-severity"/);
});
test('mixed image and source charts never count image findings in source scope',()=>{
 const matches=[{dep:{artifactTargetId:'a',scope:'transitive'},cve:{id:'CVE-2024-10000',severity:'HIGH'}},{dep:{scope:'direct'},cve:{id:'CVE-2024-10001',severity:'LOW'}}];
 const html=renderCharts({prodMatches:matches,artifacts:[{id:'a',metadata:{source:'my-image'}}]});
 const [source,image]=html.split('<h2 class="charts-heading">Image overview</h2>');
 assert.match(source,/Direct vs transitive/);assert.doesNotMatch(source,/transitive CVEs? with no resolved root/);assert.match(source,/Direct · 1L · 1/);assert.doesNotMatch(source,/Transitive · 1H/);
 assert.match(image,/Fix availability/);assert.match(image,/High · 1/);assert.doesNotMatch(image,/Low · 1/);
});

test('fix availability reads the fixed version and the distribution status: an OS package without either has no published fix; the rest is not established',()=>{
 const {fixState,fixAvailability}=require('../lib/reports/charts');
 const os=(cve)=>({dep:{ecosystem:'system',artifactTargetId:'a'},cve:{severity:'HIGH',...cve}});
 assert.equal(fixState(os({fixVersion:'1.2-3'})),'available');
 for(const state of ['Affected','Fix deferred','No patch available'])assert.equal(fixState(os({fixVersion:null,distributionStatus:{source:'Red Hat',state}})),'pending',state);
 for(const state of ['Will not fix','Out of support scope'])assert.equal(fixState(os({distributionStatus:{source:'Red Hat',state}})),'wontfix',state);
 // An OS package without a fixed version or a status: the distribution's record states it affected, no fix published.
 assert.equal(fixState(os({})),'pending');assert.equal(fixState(os({fixVersion:null})),'pending');
 // A status the chart does not know, or sources that disagree on the fix: never fixed, never unfixed.
 assert.equal(fixState(os({distributionStatus:{state:'Under investigation'}})),'unknown');assert.equal(fixState(os({fixConflict:{sources:['a','b']}})),'unknown');
 // A library: a known fixed version or not established.
 assert.equal(fixState({dep:{ecosystem:'npm'},cve:{fixVersion:'4.17.21'}}),'available');assert.equal(fixState({dep:{ecosystem:'npm'},cve:{}}),'unknown');
 const rows=fixAvailability([os({fixVersion:'1'}),os({severity:'CRITICAL',distributionStatus:{state:'Will not fix'}}),os({}),{dep:{ecosystem:'npm'},cve:{severity:'LOW'}}]);
 assert.deepEqual(rows.map(r=>[r.label,r.value]),[['Fix available',1],['No fix to date',1],['Will not be fixed',1],['Not established',1]]);
 assert.equal(rows[2].segments.critical,1);
 const french=fixAvailability([os({fixVersion:'1'}),os({distributionStatus:{state:'Affected'}}),os({distributionStatus:{state:'Will not fix'}}),os({})],require('../lib/reports/i18n').makeT('fr'));
 assert.deepEqual(french.map(r=>[r.label,r.value]),[['Correctif disponible',1],['Sans correctif à ce jour',2],['Ne sera pas corrigée',1]]);
});

test('operating-system packages, application libraries and programs are told apart by ecosystem, by severity',()=>{
 const {osVsLibraries}=require('../lib/reports/charts');
 const f=(ecosystem,severity)=>({dep:{ecosystem,artifactTargetId:'a'},cve:{severity}});
 const rows=osVsLibraries([f('system','HIGH'),f('system','LOW'),f('npm','CRITICAL'),f('go','HIGH'),f('binary','MEDIUM'),f('image-product','HIGH')]);
 assert.deepEqual(rows.map(r=>[r.label,r.value]),[['Operating-system packages',2],['Application libraries',2],['Runtimes and programs',2]]);
 assert.deepEqual([rows[1].segments.critical,rows[1].segments.high],[1,1]);
 assert.deepEqual(osVsLibraries([f('system','HIGH')],require('../lib/reports/i18n').makeT('fr')).map(r=>r.label),['Paquets du système d’exploitation']);
});

test('image findings per image fold excess images into an explicitly counted remainder',()=>{
 const {findingsByImage}=require('../lib/reports/charts');
 const matches=Array.from({length:10},(_,i)=>({dep:{artifactTargetId:`image${i}`},cve:{id:`CVE-${i}`,severity:'LOW'}}));
 const rows=findingsByImage(matches,[],{topN:3});assert.equal(rows.length,4);assert.equal(rows.at(-1).label,'+7 more');assert.equal(rows.at(-1).total,7);assert.equal(rows.reduce((s,r)=>s+r.total,0),10);
});

test('synthetic mixed scan merges repeated physical finding IDs across proved owners',()=>{
 const {mostVulnerableApplications,mostVulnerableComponents}=require('../lib/reports/charts');
 const f=(id,dep,applicationIds=[])=>({findingId:id,dep,applicationIds,cve:{id,severity:'HIGH'}});
 const appA=f('same',{manifestPaths:['/one']},['a']),appB=f('same',{manifestPaths:['/two']},['b']);
 const moduleA=f('module',{manifestPaths:['/one']}),moduleB=f('module',{manifestPaths:['/two']});
 const image=f('image',{artifactTargetId:'img',manifestPaths:['/one']},['a']);
 const stray=f('stray',{manifestPaths:['/dependency/package.json']});
 const opts={applications:[{id:'a',root:'app-a'},{id:'b',root:'app-b'}],moduleNames:new Map([['/one','One'],['/two','Two']]),artifacts:[{id:'img',metadata:{source:'test-image'}}],topN:20};
 const apps=mostVulnerableApplications([appA,appB],opts.applications,[],{topN:20});
 assert.equal(apps.unique,1);assert.equal(apps.rows.reduce((sum,r)=>sum+r.total,0),2);
 const modules=mostVulnerableComponents([moduleA,moduleA,moduleB],opts.moduleNames,{topN:20});
 assert.equal(modules.reduce((sum,r)=>sum+r.total,0),2);
 const html=renderCharts({prodMatches:[appA,appB,moduleA,moduleB,image,stray],...opts,descriptorCount:2});
 // Three rows: the project's own modules, the two sites, the image.
 assert.deepEqual([...html.matchAll(/<h2 class="charts-heading">([^<]*)</g)].map(m=>m[1]),['Project overview','Sites overview','Image overview']);
 assert.match(html,/id="chart-components"[\s\S]*One · 1[\s\S]*Two · 1/);
 assert.match(html,/id="site-chart-instances"[\s\S]*application · app-a · 1/);
 assert.match(html,/id="image-chart-fix"/);
 assert.doesNotMatch(html,/chart-empty/);
});

test('image-only charts include a real severity chart rather than an inapplicable source-scope card',()=>{
 const html=renderCharts({prodMatches:[{dep:{artifactTargetId:'a'},cve:{severity:'HIGH'}}],artifacts:[{id:'a',metadata:{source:'sample'}}]});
 assert.equal((html.match(/class="chart-card"/g)||[]).length,4);
 assert.match(html,/Findings by severity/);assert.doesNotMatch(html,/Not applicable to image findings/);
});

test('source and image charts remain separate, including an empty image scan',()=>{
 const source={dep:{scope:'direct',manifestPaths:['source/pom.xml']},cve:{id:'CVE-2099-1000',severity:'HIGH',cwes:['CWE-79']}};
 const image={dep:{artifactTargetId:'image',scope:'direct'},cve:{id:'CVE-2099-1000',severity:'CRITICAL',cwes:['CWE-89']}};
 const opts={prodMatches:[source,image],artifacts:[{id:'image',metadata:{source:'isolated-image'}}]};
 const html=renderCharts(opts), split=html.indexOf('aria-label="Image overview charts"');
 assert.ok(split>0);const sourceRow=html.slice(0,split), imageRow=html.slice(split);
 assert.match(sourceRow,/<h2 class="charts-heading">Project overview<\/h2>/);
 assert.match(sourceRow,/<h2 class="charts-heading">Image overview<\/h2>/);
 assert.match(sourceRow,/CWE-79/);assert.doesNotMatch(sourceRow,/CWE-89|Critical · 1/);
 assert.match(imageRow,/Critical · 1/);assert.doesNotMatch(imageRow,/CWE-|High · 1/);
 // An image scan with no image finding: one line, no empty cards.
 const empty=renderCharts({...opts,prodMatches:[source]});
 const emptyRow=empty.slice(empty.indexOf('<h2 class="charts-heading">Image overview</h2>'));
 assert.match(emptyRow,/<section class="charts-empty" aria-label="Image overview charts"><p>No finding for the images\.<\/p><\/section>/);
 assert.doesNotMatch(emptyRow,/chart-card/);
});

test('CWE chart labels folded categories with the readable remainder, not an internal key',()=>{
 const matches=Array.from({length:9},(_,i)=>({dep:{scope:'direct'},cve:{id:`CVE-${i}`,severity:'HIGH',cwes:[`CWE-${1000+i}`]}}));
 const html=renderCharts({prodMatches:matches});
 const chart=html.slice(html.indexOf('id="chart-cwe"'),html.indexOf('id="chart-subdeps"'));
 assert.match(chart,/\+2 more/);assert.doesNotMatch(chart,/__more__/);
});

test("a long legend entry wraps instead of shrinking the four charts of the row", () => {
	// Three modules whose names are far longer than a legend line: the module chart prints each in full.
	const paths = Array.from({ length: 3 }, (_, i) => `/p/m${i}/pom.xml`);
	const long = i => `acme-${i}-` + "module-with-a-very-long-descriptive-name-".repeat(4) + "end";
	const moduleNames = new Map(paths.map((path, i) => [path, long(i)]));
	const direct = (sev, path) => ({ cve: { severity: sev }, dep: { manifestPaths: [path], coordKey: "g:a", scope: "compile" } });
	const html = renderCharts({ prodMatches: [direct("CRITICAL", paths[0]), direct("HIGH", paths[1]), direct("HIGH", paths[2])], moduleNames, descriptorCount: 3 }, { interactive: false });
	const widths = [...html.matchAll(/<svg class="chart-svg"[^>]* viewBox="0 0 (\d+) /g)].map(m => Number(m[1]));
	assert.equal(widths.length, 2, "modules and fix priority; no CWE and no indirect CVE in this fixture");
	assert.ok(widths.every(w => w === widths[0] && w <= 330), `one shared, bounded width: ${widths}`);
	// Nothing is cut: every module name is printed whole, over several lines.
	const legend = [...html.matchAll(/<text x="11"[^>]*>([^<]*)<\/text>/g)].map(m => m[1]);
	assert.ok(legend.every(line => line.length <= 72), "no line exceeds the wrap length");
	for (const name of moduleNames.values()) assert.ok(legend.join(" ").replace(/\s+/g, "").includes(name), name);
	assert.ok(legend.filter(line => /module-with-a-very-long/.test(line)).length > 3, "a long name spans several lines");
	assert.doesNotMatch(html, /…/);
});

test("each project chart says under its title which CVEs it counts, in the report language", () => {
	const { renderCharts } = require("../lib/reports/charts");
	const { makeT } = require("../lib/reports/i18n");
	const dep = (name, scope) => ({ ecosystem: "maven", groupId: "g", artifactId: name, version: "1", scope, manifestPaths: ["pom.xml"] });
	const match = (id, name, scope, severity) => ({ dep: dep(name, scope), cve: { id, severity, cwes: ["CWE-79"] } });
	const prodMatches = [match("CVE-2026-1001", "a", "compile", "HIGH"), { ...match("CVE-2026-1002", "b", "transitive", "CRITICAL"), dep: { ...dep("b", "transitive"), via: ["g:a"] } }];
	for (const [locale, words] of [["en", "Direct and indirect CVEs"], ["fr", "CVE directes et indirectes"]]) {
		const html = renderCharts({ prodMatches, includeAllProjectFindings: true }, { t: makeT(locale) });
		// CWE, direct vs transitive and fix priority count every finding; the indirect-CVE chart counts production CVEs.
		assert.equal((html.match(new RegExp(`font-size="8\\.5" fill="#6b7280">${words}<`, "g")) || []).length, 3, locale);
	}
	const direct = renderCharts({ prodMatches }, {});
	assert.match(direct, /CWE — direct vulnerabilities \(by severity\)<\/text><text[^>]*>Direct production CVEs</);
	assert.equal((direct.match(/>Production CVEs, direct and indirect</g) || []).length, 1, "fix priority");
	assert.match(direct, /Indirect CVEs per direct dependency/);
});

test("a host row shows its findings by severity, not a direct/transitive split it does not have", () => {
	const hostMatches = [{ cve: { id: "CVE-2026-2001", severity: "CRITICAL" }, dep: { ecosystem: "system", name: "openssl", version: "1", coordKey: "deb:openssl" } },
		{ cve: { id: "CVE-2026-2002", severity: "HIGH" }, dep: { ecosystem: "system", name: "libc6", version: "2", coordKey: "deb:libc6" } }];
	const html = renderCharts({ hostMatches, hasSourceProject: false }, { interactive: false });
	assert.doesNotMatch(html, /Direct vs transitive/);
	assert.match(html, /Findings by severity<\/text><text[^>]*>System CVEs, one per source package</);
});

/* ---------------- one row per type of audit ---------------- */

const { makeT } = require("../lib/reports/i18n");
const headings = html => [...html.matchAll(/<h2 class="charts-heading">([^<]*)</g)].map(m => m[1]);
const cardIds = html => [...html.matchAll(/<figure class="chart-card" id="([^"]+)"/g)].map(m => m[1]);
const linux = { id: "deb", kind: "image", distribution: { id: "debian", name: "Debian GNU/Linux 12" }, metadata: { tags: ["debian:12"] } };
const windows = { id: "win", kind: "image", distribution: { id: "windows", versionId: "10.0.17763.1" }, metadata: { source: "nano.tar" },
	windowsUpdates: { missingUpdates: [
		{ kb: "5048661", fixedBuild: "10.0.17763.6659", released: "2024-12-10T08:00:00Z", cves: 2, maxSeverity: "Critical", exploited: 0 },
		{ kb: "5046615", fixedBuild: "10.0.17763.6532", released: "2024-11-12T08:00:00Z", cves: 2, maxSeverity: "Important", exploited: 0 },
	] } };
const android = { id: "and", kind: "rootfs", distribution: { id: "android", versionId: "14" }, metadata: { source: "system.img" },
	androidUpdates: { missingUpdates: [
		{ fixingLevel: "2025-02-01", severity: "high", cves: ["CVE-2025-0001", "CVE-2025-0002"] },
		{ fixingLevel: "2025-02-05", severity: "critical", cves: ["CVE-2025-0003"] },
		{ fixingLevel: "2025-03-01", severity: "moderate", cves: ["CVE-2025-0004"] },
	] } };
const winOs = { ecosystem: "system", manager: "windows", name: "Windows", version: "10.0.17763.1", artifactTargetId: "win" };
const winFinding = (id, severity, fixes) => ({ dep: winOs, cve: { id, severity, fixVersion: fixes[0].fixedBuild,
	vendorEvidence: { source: "Microsoft MSRC", kb: fixes[0].kb, fixedBuild: fixes[0].fixedBuild, ...(fixes.length > 1 ? { fixes } : {}) } } });
const dec = { kb: "5048661", fixedBuild: "10.0.17763.6659" }, nov = { kb: "5046615", fixedBuild: "10.0.17763.6532" };

test("a system scan gives each family of system its own row: Linux, Windows, Android", () => {
	const hostMatches = [
		{ dep: { ecosystem: "system", manager: "dpkg", name: "openssl", artifactTargetId: "deb" }, cve: { id: "CVE-2026-1", severity: "HIGH", fixVersion: "3.0.1" } },
		winFinding("CVE-2024-1", "CRITICAL", [dec]),
		{ dep: { ecosystem: "system", manager: "android-os", artifactTargetId: "and" }, cve: { id: "CVE-2025-0001", severity: "HIGH", fixVersion: "2025-02-01", vendorEvidence: { fixingLevel: "2025-02-01" } } },
	];
	const html = renderCharts({ hostMatches, systemTargets: [linux, windows, android], hasSourceProject: false }, { interactive: false });
	assert.deepEqual(headings(html), ["Host overview", "Windows system overview", "Android system overview"]);
	assert.deepEqual(cardIds(html), ["host-chart-fix", "host-chart-origin", "host-chart-severity", "host-chart-priority",
		"windows-chart-updates", "windows-chart-severity", "windows-chart-priority",
		"android-chart-bulletins", "android-chart-severity", "android-chart-priority"]);
	const french = renderCharts({ hostMatches, systemTargets: [linux, windows, android], hasSourceProject: false }, { interactive: false, t: makeT("fr") });
	assert.deepEqual(headings(french), ["Vue d’ensemble de l’hôte", "Synthèse du système Windows", "Synthèse du système Android"]);
	// A family present with no finding: one line, no cards.
	const clean = renderCharts({ hostMatches: hostMatches.slice(0, 1), systemTargets: [linux, windows], hasSourceProject: false }, { interactive: false, t: makeT("fr") });
	assert.match(clean, /<h2 class="charts-heading">Synthèse du système Windows<\/h2><section class="charts-empty" aria-label="Graphiques de synthèse du système Windows"><p>Aucun résultat pour le système Windows\.<\/p><\/section>/);
	assert.doesNotMatch(clean, /windows-chart-/);
});

test("Windows: CVEs per missing cumulative update, labelled by release month and KB, by severity", () => {
	const { windowsUpdateRows } = require("../lib/reports/charts");
	const findings = [winFinding("CVE-2024-1", "CRITICAL", [dec]), winFinding("CVE-2024-2", "HIGH", [dec]),
		winFinding("CVE-2024-3", "HIGH", [nov]), winFinding("CVE-2024-4", "MEDIUM", [nov, dec])];
	const chart = windowsUpdateRows(findings, [windows]);
	assert.deepEqual(chart.rows.map(r => [r.label, r.name, r.total]), [["2024-12", "KB5048661", 3], ["2024-11", "KB5046615", 2]], "newest first");
	assert.deepEqual([chart.rows[0].segments.critical, chart.rows[0].segments.high, chart.rows[0].segments.medium], [1, 1, 1]);
	assert.equal(chart.distinct, 4);
	assert.equal(chart.overlap, true, "CVE-2024-4 is fixed by both updates");
	const html = renderCharts({ hostMatches: findings, systemTargets: [windows], hasSourceProject: false }, { interactive: false });
	assert.match(html, /CVEs per missing cumulative update<\/text><text[^>]*>Operating-system CVEs</);
	assert.match(html, /2024-12 · KB5048661 · 3/);
	assert.match(html, />A CVE fixed by several updates counts in each\.</);
	assert.match(html, /<text x="[\d.]+" y="[\d.]+" text-anchor="middle"[^>]*>4<\/text>/, "the center counts CVEs, not update slots");
	// Findings that name no update (an older report): the update's own CVE count, without a severity ring.
	const bare = windowsUpdateRows([{ dep: winOs, cve: { id: "CVE-2024-1", severity: "HIGH" } }], [windows]);
	assert.deepEqual(bare.rows.map(r => [r.label, r.total, r.segments]), [["2024-12", 2, undefined], ["2024-11", 2, undefined]]);
	// No Windows finding at all: no slice, whatever the artifact lists.
	assert.deepEqual(windowsUpdateRows([], [windows]).rows, []);
	const french = renderCharts({ hostMatches: findings, systemTargets: [windows], hasSourceProject: false }, { interactive: false, t: makeT("fr") });
	assert.match(french, /CVE par mise à jour cumulative manquante/);
	assert.match(french, /Une CVE corrigée par plusieurs mises à jour compte dans chacune\./);
});

test("Windows: installed programs with findings, when there are any", () => {
	const program = { ecosystem: "image-product", name: "7-Zip 19.00 (x64)", version: "19.00", artifactTargetId: "win", coordKey: "7zip", systemSection: "runtime" };
	const python = { ecosystem: "binary", name: "python", version: "3.8.0", artifactTargetId: "win", coordKey: "py", imageProduct: { label: "CPython" } };
	const findings = [winFinding("CVE-2024-1", "CRITICAL", [dec]),
		{ dep: program, cve: { id: "CVE-2022-29072", severity: "HIGH" } }, { dep: python, cve: { id: "CVE-2023-1", severity: "MEDIUM" } },
		{ dep: python, cve: { id: "CVE-2023-2", severity: "LOW" } }];
	const html = renderCharts({ hostMatches: findings, systemTargets: [windows], hasSourceProject: false }, { interactive: false });
	assert.deepEqual(cardIds(html), ["windows-chart-updates", "windows-chart-programs", "windows-chart-severity", "windows-chart-priority"]);
	const programs = html.slice(html.indexOf('id="windows-chart-programs"'), html.indexOf('id="windows-chart-severity"'));
	assert.match(programs, /CPython 3\.8\.0 · 2/);
	assert.match(programs, /7-Zip 19\.00 \(x64\) · 1/, "a version already in the name is not repeated");
	assert.doesNotMatch(programs, /Windows/);
	assert.match(renderCharts({ hostMatches: findings, systemTargets: [windows], hasSourceProject: false }, { t: makeT("fr") }), /Programmes installés avec des résultats/);
});

test("Android: CVEs per missing security bulletin, one slice per patch level month", () => {
	const { androidBulletinRows } = require("../lib/reports/charts");
	const os = { ecosystem: "system", manager: "android-os", artifactTargetId: "and" };
	const finding = (id, severity, level) => ({ dep: os, cve: { id, severity, fixVersion: level, vendorEvidence: { fixingLevel: level } } });
	const findings = [finding("CVE-2025-0001", "HIGH", "2025-02-01"), finding("CVE-2025-0002", "HIGH", "2025-02-01"),
		finding("CVE-2025-0003", "CRITICAL", "2025-02-05"), finding("CVE-2025-0004", "MEDIUM", "2025-03-01")];
	const rows = androidBulletinRows(findings, [android]);
	assert.deepEqual(rows.map(r => [r.label, r.total]), [["2025-03", 1], ["2025-02", 3]], "the -01 and -05 levels of a month are one bulletin");
	assert.deepEqual([rows[1].segments.critical, rows[1].segments.high], [1, 2]);
	// Findings that name no fixing level: the artifact's own list and severities; no Android finding: nothing.
	assert.deepEqual(androidBulletinRows([{ dep: os, cve: { severity: "HIGH" } }], [android]).map(r => [r.label, r.total, r.segments.critical, r.segments.medium]), [["2025-03", 1, 0, 1], ["2025-02", 3, 1, 0]]);
	assert.deepEqual(androidBulletinRows([], [android]), []);
	const html = renderCharts({ hostMatches: findings, systemTargets: [android], hasSourceProject: false }, { interactive: false, t: makeT("fr") });
	assert.match(html, /CVE par bulletin de sécurité manquant<\/text><text[^>]*>CVE du système d’exploitation</);
	assert.match(html, /2025-02 · 3/);
	assert.deepEqual(cardIds(html), ["android-chart-bulletins", "android-chart-severity", "android-chart-priority"]);
});

test("a Linux host with several systems shows its findings per system, named as the report names them", () => {
	const other = { id: "rocky", kind: "rootfs", distribution: { id: "rocky" }, metadata: { source: "/disks/rocky.qcow2" } };
	const f = (target, severity, cve = {}) => ({ dep: { ecosystem: "system", manager: "rpm", artifactTargetId: target }, cve: { severity, ...cve } });
	const hostMatches = [f("deb", "HIGH", { fixVersion: "1" }), f("rocky", "LOW", { distributionStatus: { source: "Red Hat", state: "Fix deferred" } }),
		f("rocky", "MEDIUM", { distributionStatus: { source: "Red Hat", state: "Will not fix" } })];
	const html = renderCharts({ hostMatches, systemTargets: [linux, other], targetLabel: a => "label:" + a.id, hasSourceProject: false }, { interactive: false });
	assert.deepEqual(cardIds(html), ["host-chart-fix", "host-chart-origin", "host-chart-targets", "host-chart-priority"]);
	assert.match(html, /Findings per system/);assert.match(html, /label:rocky · 2/);assert.match(html, /label:deb · 1/);
	assert.match(html, /Fix available · 1/);assert.match(html, /No fix to date · 1/);assert.match(html, /Will not be fixed · 1/);
});

test("a row keeps at most four charts and every chart has a subtitle, in English and in French", () => {
	const project = [m("a", "b", "compile", "CRITICAL", ["CWE-79"]), m("x", "t", "transitive", "HIGH", [], { dep: { via: ["a:b"] } })];
	const site = { ...m("wp", "wp", "compile", "HIGH", []), applicationIds: ["s1"], applicationRelation: "direct", ownerComponentIds: ["c1"] };
	const image = { dep: { ecosystem: "npm", artifactTargetId: "img" }, cve: { severity: "HIGH", fixVersion: "2" } };
	const payload = { prodMatches: [...project, site, { ...site, applicationIds: ["s2"], ownerComponentIds: ["c2"] }, image],
		applications: [{ id: "s1", type: "wordpress", root: "one" }, { id: "s2", type: "wordpress", root: "two" }],
		applicationInventory: [{ id: "c1", kind: "core", name: "WordPress", applicationId: "s1" }, { id: "c2", kind: "core", name: "WordPress", applicationId: "s2" }],
		artifacts: [{ id: "img", metadata: { source: "img.tar" } }], descriptorCount: 1 };
	for (const locale of ["en", "fr"]) {
		const html = renderCharts(payload, { interactive: false, t: makeT(locale) });
		const rows = html.split('<h2 class="charts-heading">').slice(1);
		assert.equal(rows.length, 3, locale);
		for (const row of rows) assert.ok((row.match(/class="chart-card"/g) || []).length <= 4, locale);
		const cards = html.split('<figure class="chart-card"').slice(1);
		for (const card of cards) assert.match(card, /<text x="0" y="24" [^>]*font-size="8\.5"[^>]*>[^<]+</, `${locale}: every chart says what it counts`);
	}
});
