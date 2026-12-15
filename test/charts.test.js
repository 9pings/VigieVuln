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

test("several descriptors but no critical/high → the components card renders its empty note", () => {
	const html = renderCharts({
		prodMatches: [hit("MEDIUM", ["/p/api/pom.xml"])],
		moduleNames: names,
		descriptorCount: 4,
	}, { interactive: false });
	assert.match(html, /Most vulnerable components/);
	assert.match(html, /No critical or high/i);
});

test("unattributed critical transitive findings do not imply production is clean", () => {
	const payload = {
		prodMatches: [{ cve: { severity: "CRITICAL" }, dep: { scope: "transitive" } }],
		descriptorCount: 2,
	};
	const html = renderCharts(payload, { interactive: false });
	assert.match(html, /No critical or high production findings attributed to a project descriptor\./);
	const french = renderCharts(payload, { interactive: false, t: require("../lib/reports/i18n").makeT("fr") });
	assert.match(french, /Aucun résultat critique ou élevé en production attribué à un fichier de description du projet\./);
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

test("application scans render the instances chart, not the modules or scope chart", () => {
	const apps = [{ id: "wordpress:site-a", type: "wordpress", root: "site-a" }];
	const shared = { ...m("v", "lib", "compile", "CRITICAL", []), findingId: "f1",
		applicationIds: ["wordpress:site-a"], applicationRelation: "direct" };
	const html = renderCharts({ prodMatches: [shared], applications: apps,
		coverage: [{ applicationId: "wordpress:site-a", capability: "advisories", execution: "not-run" }] });
	assert.match(html, /chart-instances/);
	assert.match(html, /Most vulnerable instances/);
	assert.match(html, /wordpress · site-a/);
	// The donut legend shows per-instance exposure counts; the note explains overlap.
	assert.match(html.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' '), /a shared occurrence counts in each/);
	assert.match(html.slice(html.indexOf('id="chart-instances"'), html.indexOf('id="chart-priority"')), /<circle\s+cx=/);
	assert.match(html.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' '), /1 advisory check\(s\) incomplete/);
	assert.doesNotMatch(html, /chart-components/);
	assert.doesNotMatch(html, /chart-scope/);
	// no critical/high application finding → the empty card says so
	const empty = renderCharts({ prodMatches: [{ ...m("v", "lib", "compile", "LOW", []),
		applicationIds: ["wordpress:site-a"] }], applications: apps, coverage: [] });
	assert.match(empty, /No critical or high application CVE\./);
});

test("application scans include direct application and standalone source CWEs", () => {
	const { cweByCriticality } = require("../lib/reports/charts");
	const apps = [{ id: "wp", type: "wordpress", root: "wp" }];
	const coreDirect = { ...m("v", "lib", "compile", "CRITICAL", ["CWE-79"]),
		applicationIds: ["wp"], applicationRelation: "direct" };
	const libIndirect = { ...m("v", "lib2", "compile", "HIGH", ["CWE-89"]),
		applicationIds: ["wp"], applicationRelation: "indirect" };
	const nonApp = m("x", "y", "compile", "HIGH", ["CWE-22"]);
	const html = renderCharts({ prodMatches: [coreDirect, libIndirect, nonApp], applications: apps, coverage: [] });
	// the CWE chart carries the application-direct lane only: never the indirect
	// libraries (chart 2's lane) nor the non-application findings (a different axis)
	assert.match(html, /chart-cwe[\s\S]*?CWE-79/);
	assert.doesNotMatch(html, /chart-cwe[\s\S]*?CWE-89/);
	assert.match(html, /chart-cwe[\s\S]*?CWE-22/);
	assert.equal(cweByCriticality([coreDirect, libIndirect, nonApp]).length, 3, "non-app aggregator unchanged");
});

test("application scans group indirect CVEs by their introducing component", () => {
	const { vulnByApplicationOrigin } = require("../lib/reports/charts");
	const apps = [{ id: "wp", type: "wordpress", root: "wp" }];
	const inventory = [
		{ id: "wp:core", kind: "core", name: "WordPress", applicationId: "wp" },
		{ id: "wp:plugin:acme", kind: "plugin", name: "Acme", applicationId: "wp" },
	];
	const indirect = owner => ({ ...m("v", "lib", "compile", "HIGH", []),
		applicationIds: ["wp"], applicationRelation: "indirect",
		applicationExposures: [{ applicationId: "wp", ownerComponentIds: [owner], applicationRelation: "indirect", dependencyPaths: [] }] });
	const unknown = { ...m("v", "loose", "compile", "HIGH", []), applicationIds: ["wp"], applicationRelation: "unknown" };
	const chart = vulnByApplicationOrigin([indirect("wp:core"), indirect("wp:plugin:acme"), unknown], inventory);
	const byLabel = Object.fromEntries(chart.rows.map(r => [r.label, r]));
	assert.equal(byLabel["core WordPress"].total, 1);
	assert.equal(byLabel["plugin Acme"].total, 1);
	assert.equal(chart.unknown, 1, "unattributed indirect CVEs are counted, never invented an origin for");
	const html = renderCharts({ prodMatches: [indirect("wp:core"), indirect("wp:plugin:acme"), unknown],
		applications: apps, applicationInventory: inventory, coverage: [] });
	// The project row's second chart: indirect CVEs under the application component that brings them.
	assert.match(html, /Indirect CVEs per direct dependency/);
	assert.match(html, /plugin Acme/);
	assert.match(html, /wordpress · wp/);
});

test('image-only charts group findings by image and omit source dependency scope',()=>{
 const matches=[{dep:{artifactTargetId:'a',scope:'transitive'},cve:{id:'CVE-2024-10000',severity:'HIGH',cwes:['CWE-79']}},{dep:{artifactTargetId:'a',scope:'transitive'},cve:{id:'CVE-2024-10001',severity:'LOW'}},{dep:{artifactTargetId:'b'},cve:{id:'CVE-2024-10002',severity:'CRITICAL'}}];
 const html=renderCharts({prodMatches:matches,artifacts:[{id:'a',metadata:{source:'image-a',platform:{os:'linux',architecture:'amd64'}}},{id:'b',metadata:{source:'image-b'}}]});
 assert.match(html,/Findings per component/);assert.match(html,/image-a \(linux\/amd64\)/);assert.match(html,/image-b/);assert.match(html,/CWE-79/);assert.doesNotMatch(html,/Sub-dep CVEs per dependency|Direct vs transitive|no resolved root/);
});
test('mixed image and source charts never count image findings in source scope',()=>{
 const matches=[{dep:{artifactTargetId:'a',scope:'transitive'},cve:{id:'CVE-2024-10000',severity:'HIGH'}},{dep:{scope:'direct'},cve:{id:'CVE-2024-10001',severity:'LOW'}}];
 const html=renderCharts({prodMatches:matches,artifacts:[{id:'a',metadata:{source:'my-image'}}]});assert.match(html,/Findings per component/);assert.match(html,/Direct vs transitive/);assert.doesNotMatch(html,/transitive CVE\(s\) with no resolved root/);assert.match(html,/Direct · 1L · 1/);assert.doesNotMatch(html,/Transitive · 1H/);
});

test('component chart preserves images, applications, modules and shared or unknown ownership without double counting',()=>{
 const {findingsByComponent}=require('../lib/reports/charts');
 const cv=(id,dep,extra={})=>({findingId:id,dep,cve:{id,severity:'HIGH'},...extra});
 const matches=[cv('i1',{artifactTargetId:'a'}),cv('i2',{artifactTargetId:'b'}),
  cv('wp',{manifestPaths:['/m1']},{applicationIds:['wp']}),cv('module',{manifestPaths:['/m1']}),
  cv('shared-app',{},{applicationIds:['wp','drupal']}),cv('shared-module',{manifestPaths:['/m2','/m1']}),
  cv('unknown',{}),cv('duplicate',{artifactTargetId:'a'}),cv('duplicate',{artifactTargetId:'a'})];
 const opts={artifacts:[{id:'a',metadata:{source:'image-a'}},{id:'b',metadata:{source:'image-b'}}],
  applications:[{id:'wp',type:'wordpress',root:'wp'},{id:'drupal',type:'drupal',root:'drupal'}],moduleNames:new Map([['/m1','module one'],['/m2','module two']]),topN:20};
 const rows=findingsByComponent(matches,opts);assert.equal(rows.reduce((n,r)=>n+r.total,0),8);
 for(const label of ['image-a','image-b','wordpress · wp','module one','Shared: drupal, wp','Shared: module one, module two','Unattributed']) assert.ok(rows.some(r=>r.label===label),label);
 const html=renderCharts({prodMatches:matches,...opts,descriptorCount:2});
 // The image row groups its findings per component; the project row's second chart takes indirect CVEs per direct dependency.
 assert.match(html,/Findings per component/);assert.match(html,/image-a/);assert.match(html,/wordpress · wp/);assert.match(html,/Indirect CVEs per direct dependency/);
});

test('component chart folds excess groups into an explicitly counted remainder',()=>{
 const {findingsByComponent}=require('../lib/reports/charts');
 const matches=Array.from({length:10},(_,i)=>({dep:{manifestPaths:[`/module${i}`]},cve:{id:`CVE-${i}`,severity:'LOW'}}));
 const rows=findingsByComponent(matches,{topN:3});assert.equal(rows.length,4);assert.equal(rows.at(-1).label,'+7 more');assert.equal(rows.at(-1).total,7);assert.equal(rows.reduce((s,r)=>s+r.total,0),10);
});

test('synthetic mixed scan merges repeated physical finding IDs across proved owners',()=>{
 const {findingsByComponent,mostVulnerableApplications,mostVulnerableComponents}=require('../lib/reports/charts');
 const f=(id,dep,applicationIds=[])=>({findingId:id,dep,applicationIds,cve:{id,severity:'HIGH'}});
 const appA=f('same',{manifestPaths:['/one']},['a']),appB=f('same',{manifestPaths:['/two']},['b']);
 const moduleA=f('module',{manifestPaths:['/one']}),moduleB=f('module',{manifestPaths:['/two']});
 const image=f('image',{artifactTargetId:'img',manifestPaths:['/one']},['a']);
 const stray=f('stray',{manifestPaths:['/dependency/package.json']});
 const opts={applications:[{id:'a',root:'app-a'},{id:'b',root:'app-b'}],moduleNames:new Map([['/one','One'],['/two','Two']]),artifacts:[{id:'img',metadata:{source:'test-image'}}],topN:20};
 const rows=findingsByComponent([appA,appB,moduleA,moduleB,image,stray],opts);
 assert.equal(rows.reduce((sum,r)=>sum+r.total,0),4);
 assert.deepEqual(rows.map(r=>r.label).sort(),['Shared: One, Two','Shared: app-a, app-b','Unattributed','test-image'].sort());
 const apps=mostVulnerableApplications([appA,appB],opts.applications,[],{topN:20});
 assert.equal(apps.unique,1);assert.equal(apps.rows.reduce((sum,r)=>sum+r.total,0),2);
 const modules=mostVulnerableComponents([moduleA,moduleA,moduleB],opts.moduleNames,{topN:20});
 assert.equal(modules.reduce((sum,r)=>sum+r.total,0),2);
 const html=renderCharts({prodMatches:[appA,appB,moduleA,moduleB,image,stray],...opts,descriptorCount:2});
 assert.equal((html.match(/class="chart-card"/g)||[]).length,8);
 assert.match(html,/Findings per component/);assert.match(html,/test-image/);assert.match(html,/Indirect CVEs per direct dependency/);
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
 assert.match(sourceRow,/CWE-79/);assert.doesNotMatch(sourceRow,/CWE-89|isolated-image/);
 assert.match(imageRow,/CWE-89/);assert.doesNotMatch(imageRow,/CWE-79/);
 const empty=renderCharts({...opts,prodMatches:[source]});
 assert.match(empty,/aria-label="Image overview charts"/);assert.match(empty,/id="image-chart-image-severity"/);
 assert.match(empty.slice(empty.indexOf('aria-label="Image overview charts"')),/No production CVE/);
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
	const prodMatches = [match("CVE-2026-1001", "a", "compile", "HIGH"), match("CVE-2026-1002", "b", "transitive", "CRITICAL")];
	for (const [locale, words] of [["en", "Direct and indirect CVEs"], ["fr", "CVE directes et indirectes"]]) {
		const html = renderCharts({ prodMatches, includeAllProjectFindings: true }, { t: makeT(locale) });
		// CWE and fix priority count every finding; the indirect-CVE and scope charts' titles already say what they count.
		assert.equal((html.match(new RegExp(`font-size="8\\.5" fill="#6b7280">${words}<`, "g")) || []).length, 2, locale);
	}
	const direct = renderCharts({ prodMatches }, {});
	assert.match(direct, /CWE — direct vulns \(by criticality\)<\/text><text[^>]*>Direct production CVEs</);
	assert.equal((direct.match(/>Production CVEs, direct and indirect</g) || []).length, 1, "fix priority");
	assert.match(direct, /Indirect CVEs per direct dependency/);
});

test("a host row shows its findings by severity, not a direct/transitive split it does not have", () => {
	const hostMatches = [{ cve: { id: "CVE-2026-2001", severity: "CRITICAL" }, dep: { ecosystem: "system", name: "openssl", version: "1", coordKey: "deb:openssl" } },
		{ cve: { id: "CVE-2026-2002", severity: "HIGH" }, dep: { ecosystem: "system", name: "libc6", version: "2", coordKey: "deb:libc6" } }];
	const html = renderCharts({ hostMatches, hasSourceProject: false }, { interactive: false });
	assert.doesNotMatch(html, /Direct vs transitive/);
	assert.match(html, /Findings by severity<\/text><text[^>]*>System CVEs</);
});
