/**
 * lib/reports/charts.js — compact, dependency-free SVG charts for the HTML report's
 * "Overview" row (rendered right under the summary totals).
 *
 * Why hand-rolled inline SVG (not <canvas>, not a chart lib, not pure-CSS):
 *   - self-contained: the report ships zero external assets, and an SVG is just
 *     markup — no runtime, no CDN. It even renders in the static .doc (no JS).
 *   - copy-to-Word: each chart rasterises SVG→<canvas>→PNG entirely in the
 *     browser (see the report's chart-copy script) and a PNG pastes into Word
 *     perfectly. A <div> has no native "→ PNG" API; an SVG does.
 *
 * Every visual attribute is INLINE on the SVG elements (fill/font-size/…), never
 * a CSS class — a class would not survive the canvas rasterisation (the document
 * stylesheet is not applied to the serialised SVG).
 *
 * One row of charts per type of audit present in the report, each under its heading, at most
 * four charts per row; a chart is shown only when it has data, and a row with no finding is
 * one line, never a set of empty cards. The rows, in order:
 *   - Project (source dependencies, no CMS): CWE of direct production CVEs; indirect CVEs per
 *     direct dependency (rootless ones as a note); most vulnerable modules (multi-module) else
 *     direct vs transitive; fix priority.
 *   - Sites (CMS and framework instances): vulnerable core, plugins and themes (direct
 *     application CVEs per component); indirect CVEs per component; most vulnerable instances
 *     (more than one instance); fix priority.
 *   - Images, and Linux systems (host): fix availability; operating-system packages vs
 *     libraries and programs; findings per image or system (more than one) else by severity;
 *     fix priority.
 *   - Windows systems: CVEs per missing cumulative update; installed programs with findings;
 *     findings by severity; fix priority.
 *   - Android systems: CVEs per missing security bulletin; findings by severity; fix priority.
 * Every card is a donut whose legend shows counts; overlapping groups (shared instances,
 * a CVE fixed by several updates) say so in a note.
 *
 * Pure: aggregators take match arrays + counts → plain data; renderers turn that
 * into SVG strings. No I/O, no network.
 *
 * @author: N.BRAUN
 * @email: pp9ping@gmail.com
 */
const { computePriority } = require("../findings/priority");
const { isWindowsTarget } = require("../artifacts/component-scope");

const CWE_NAMES = (() => {
	try { const raw = { ...require("../../data/cwe-names.json") }; delete raw._comment; return raw; }
	catch { return {}; }
})();
const cweName = id => CWE_NAMES[String(id || "").toUpperCase()] || "";

// Default translator: English, and it INTERPOLATES. An identity function would leave a
// literal "{n}" in the text of any caller that passes no translator — which is every
// existing caller of the aggregators, and the whole test suite.
const EN_T = (k, vars) => vars
	? Object.entries(vars).reduce((s, [name, v]) => s.split(`{${name}}`).join(String(v)), k)
	: k;

// French sets a no-break space before a colon and a percent sign; English does not.
const colon = t => t && t.locale === "fr" ? "\u00a0: " : ": ";
const percent = (t, n) => t && t.locale === "fr" ? `${n}\u00a0%` : `${n}%`;

function esc(s) {
	if (s == null) return "";
	return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

// Severity series (stacked bars) — colours mirror the report's severity badges.
const SEV_SERIES = [
	{ key: "critical", label: "Critical", abbr: "C", color: "#7c0008" },
	{ key: "high",     label: "High",     abbr: "H", color: "#c92a2a" },
	{ key: "medium",   label: "Medium",   abbr: "M", color: "#f08c00" },
	{ key: "low",      label: "Low",      abbr: "L", color: "#3b82f6" },
	{ key: "unknown",  label: "Unrated",  abbr: "U", color: "#9ca3af" },
];
// Category colours describe *what* is affected. The outer ring describes *how badly*.
// Assign by key order so a change in the ranking cannot recolour existing categories.
const CATEGORY_COLORS = ["#2563eb", "#0d9488", "#7c3aed", "#d97706",
	"#db2777", "#4d7c0f", "#0891b2", "#795548"];
function colorizeCategories(rows) {
	const keys = rows.filter(r => !r.more).map(r => String(r.key)).sort();
	const byKey = new Map(keys.map((key, i) => [key, CATEGORY_COLORS[i % CATEGORY_COLORS.length]]));
	return rows.map(r => ({ ...r, color: r.more ? "#9ca3af" : byKey.get(String(r.key)) }));
}
const SEV_RANK = { critical: 4, high: 3, medium: 2, low: 1, unknown: 0 };
const sevKey = m => {
	const s = (m && m.cve && m.cve.severity || "").toLowerCase();
	return s in SEV_RANK ? s : "unknown";
};
const emptySeg = () => ({ critical: 0, high: 0, medium: 0, low: 0, unknown: 0 });

// Keep the top-N rows; fold the remainder into a single "+K more" aggregate row
// (a chart must never silently drop categories).
function capRows(rows, topN, { stacked = false, t = EN_T } = {}) {
	if (rows.length <= topN) return rows;
	const kept = rows.slice(0, topN);
	const rest = rows.slice(topN);
	if (stacked) {
		const seg = emptySeg();
		let total = 0;
		for (const r of rest) { for (const k of Object.keys(seg)) seg[k] += r.segments[k] || 0; total += r.total; }
		kept.push({ key: "__more__", label: t("+{n} more", { n: rest.length }), segments: seg, total, more: true });
	} else {
		const value = rest.reduce((a, r) => a + r.value, 0);
		kept.push({ key: "__more__", label: t("+{n} more", { n: rest.length }), value, color: "#9ca3af", more: true });
	}
	return kept;
}

// ---------------------------------------------------------------- aggregators

/** Chart 1 — CWE distribution of DIRECT production vulns, with per-severity counts. */
function cweByCriticality(prodMatches, { topN = 7, t = EN_T, cweTitle = cweName, includeTransitive = false } = {}) {
	const map = new Map();
	for (const m of prodMatches || []) {
		if (!includeTransitive && m.dep && m.dep.scope === "transitive") continue; // source direct findings by default
		const cwes = Array.isArray(m.cve && m.cve.cwes) ? m.cve.cwes : [];
		if (!cwes.length) continue;                                   // a "by CWE" chart only counts categorised findings
		const sev = sevKey(m);
		for (const c of cwes) {
			const id = String(c || "").toUpperCase();
			if (!id) continue;
			if (!map.has(id)) map.set(id, emptySeg());
			map.get(id)[sev]++;
		}
	}
	const rows = [...map.entries()].map(([id, segments]) => ({
		key: id,
		label: id,
		name: cweTitle(id),
		segments,
		total: SEV_SERIES.reduce((a, s) => a + segments[s.key], 0),
	})).sort((a, b) => b.total - a.total || a.key.localeCompare(b.key));
	return capRows(rows, topN, { stacked: true, t });
}

// Readable label for a root coordKey: the artifact / package name (the part a
// human recognises), e.g. "org.spring.boot:spring-boot-starter-web" → "spring-boot-starter-web".
function readableDepLabel(coordKey) {
	const s = String(coordKey || "");
	const seg = s.split("/").pop();                                   // npm "@scope/name" path tail
	const tail = seg.includes(":") ? seg.slice(seg.indexOf(":") + 1) : seg;
	return tail || s;
}

// An image's name as its findings chapter shows it: the reference it was pulled by, else its tag or file, and its platform.
function imageLabel(target, id) {
	const m = target?.metadata || {};
	const source = m.acquisition?.reference || m.registryEvidence?.reference || m.tags?.[0] || m.source || id;
	const platform = m.platform && typeof m.platform === "object" ? [m.platform.os, m.platform.architecture, m.platform.variant].filter(Boolean).join("/") : m.platform;
	return platform ? `${source} (${platform})` : source;
}

/** Findings grouped by the image or system they were found in, with per-severity counts.
 *  `label(target)` names a target (a system report passes its own target names). */
function findingsByImage(matches, artifacts = [], { topN = 7, t = EN_T, label, groups = new Map() } = {}) {
	const by = new Map(), targets = new Map((artifacts || []).map(a => [a.id, a]));
	// The platforms of one image reference are one slice, under the first platform's name and their number.
	const slice = id => groups.get(id)?.ids[0] || id;
	for (const match of matches || []) {
		const id = match.dep?.artifactTargetId ? slice(match.dep.artifactTargetId) : null; if (!id) continue;
		if (!by.has(id)) by.set(id, { segments: emptySeg(), total: 0 });
		const group = by.get(id); group.segments[sevKey(match)]++; group.total++;
	}
	const rows = [...by].map(([id, group]) => {
		const target = targets.get(id);
		const platforms = groups.get(id)?.ids.length;
		return { key: id, label: platforms ? `${groups.get(id).reference} (${t(platforms === 1 ? "{n} platform" : "{n} platforms", { n: platforms })})` : (target && label && label(target)) || imageLabel(target, id), segments: group.segments, total: group.total };
	}).sort((a, b) => b.total - a.total || String(a.label).localeCompare(String(b.label)));
	return capRows(rows, topN, { stacked: true, t });
}

/** Chart 2 — sub-dep CVEs grouped by their ROOT (direct) dep, by severity.
 *  Counts CVEs (a sub-dep with 3 CVEs contributes 3), each in its own bucket. */
function vulnSubdepsByDep(prodMatches, { topN = 7, t = EN_T } = {}) {
	const roots = new Map();                                          // rootKey -> segments
	for (const m of prodMatches || []) {
		if (!m.dep || m.dep.scope !== "transitive") continue;
		const root = m.dep.via && m.dep.via[0];
		if (!root) continue;                                          // rootless → unattributedSubdeps()
		if (!roots.has(root)) roots.set(root, emptySeg());
		roots.get(root)[sevKey(m)]++;                                 // one count per CVE, in its own severity
	}
	const rows = [...roots.entries()].map(([root, segments]) => ({
		key: root,
		label: readableDepLabel(root),
		segments,
		total: SEV_SERIES.reduce((a, s) => a + segments[s.key], 0),
	})).filter(r => r.total > 0).sort((a, b) => b.total - a.total || a.key.localeCompare(b.key));
	return capRows(rows, topN, { stacked: true, t });
}

/** Sub-dep CVEs on transitive deps with no resolved root (e.g. npm). */
function unattributedSubdeps(prodMatches) {
	let n = 0;
	for (const m of prodMatches || []) {
		if (!m.dep || m.dep.scope !== "transitive") continue;
		if (m.dep.via && m.dep.via[0]) continue;
		n++;
	}
	return n;
}

/**
 * The instances a finding concerns, each with the components that own it and whether the advisory is about one
 * of these components itself (the core, a plugin, a theme…) or about a library they use: the rule of the
 * findings table (lib/reports/model/attribution.js findingRelation), so that every chart and count agree.
 */
function applicationPlaces(m, componentById) {
	const { findingRelation } = require("./model/attribution");
	const dep = m.dep || {}, name = dep.name || dep.artifactId, ns = dep.namespace || dep.groupId;
	const coord = dep.coord || (ns ? `${ns}${dep.ecosystem === "composer" ? "/" : ":"}${name}` : name);
	const f = { ...m, dep: { ...dep, coord } };
	const exposures = m.applicationExposures || [];
	return [...new Set([...(m.applicationIds || []), ...exposures.map(e => e.applicationId)])].filter(Boolean).map(id => {
		const own = exposures.filter(e => e.applicationId === id);
		const listed = own.length ? own.flatMap(e => e.ownerComponentIds || []) : m.ownerComponentIds || [];
		const owners = [...new Set(listed)].map(o => componentById.get(o)).filter(c => c && (!c.applicationId || c.applicationId === id));
		return { id, owners, self: findingRelation(f, id, componentById, null) === "self",
			// The component the advisory names, among its owners.
			named: owners.filter(c => c.coord && (c.coord === coord || c.coord === `${dep.ecosystem}:${coord}`)) };
	});
}

/**
 * Chart 2 (application scans) — the CVEs of the libraries, grouped by the component that INTRODUCES
 * them: the core, the framework, a plugin, a theme (plan §6.3: the application view attributes each
 * library to its origin), declared by it or brought by one of its dependencies. A library the instance
 * itself declares (its own lockfile) is under the instance. The others are counted in `unknown` and
 * shown as a note — an origin is never invented for them. `distinct`: the findings of the chart, each
 * once, since a library several components use counts in each.
 */
function vulnByApplicationOrigin(prodMatches, inventory = [], { topN = 7, t = EN_T, applications = [] } = {}) {
	const componentById = new Map((inventory || []).map(c => [c.id, c]));
	const appById = new Map((applications || []).map(a => [a.id, a]));
	const by = new Map();
	let unknown = 0, distinct = 0;
	for (const m of prodMatches || []) {
		if (!m.applicationIds?.length) continue;           // a different axis — never mixed in
		const places = applicationPlaces(m, componentById).filter(p => !p.self);   // the component itself is chart 1's lane
		if (!places.length) continue;
		const rows = new Map(places.flatMap(p => p.owners.map(c => [c.id, { component: c, label: componentLabel(c, c.id, t) }])));
		if (!rows.size && m.applicationRelation === "direct") for (const p of places) rows.set(`application:${p.id}`, { label: instanceLabel(appById.get(p.id), p.id) });
		if (!rows.size) { unknown++; continue; }
		distinct++;
		for (const [key, row] of rows) {
			let e = by.get(key);
			if (!e) { e = { ...row, segments: emptySeg(), total: 0 }; by.set(key, e); }
			e.segments[sevKey(m)]++; e.total++;
		}
	}
	const rows = [...by.entries()].map(([key, e]) => ({ key, ...e })).filter(r => r.total > 0).sort((a, b) => b.total - a.total || a.key.localeCompare(b.key));
	return { rows: capRows(withInstanceRoot(rows, applications), topN, { stacked: true, t }), unknown, distinct };
}

// An application component as the instance tables name it: its kind, name and version ("plugin Acme 1.2").
// The kind is a word of the report (cœur, extension, thème in French); an unlisted kind stays as recorded.
const COMPONENT_KINDS = { core: "core", framework: "framework", "framework-component": "component", plugin: "plugin", "mu-plugin": "must-use plugin", "drop-in": "drop-in", theme: "theme", module: "module", component: "component" };
const kindWord = (kind, t) => COMPONENT_KINDS[kind] ? t(COMPONENT_KINDS[kind]) : kind;
const componentLabel = (c, id, t = EN_T) => [kindWord((c && c.kind) || "component", t), (c && (c.name || c.coord)) || id, c && c.version].filter(Boolean).join(" ");
const instanceLabel = (app, id) => `${(app && app.type) || "application"} · ${(app && app.root) || id}`;
// Two instances of one CMS have components of the same name and version: such labels also name their instance.
function withInstanceRoot(rows, applications = []) {
	const appById = new Map((applications || []).map(a => [a.id, a])), count = new Map();
	for (const r of rows) count.set(r.label, (count.get(r.label) || 0) + 1);
	return rows.map(({ component, ...r }) => {
		if (count.get(r.label) < 2 || !component?.applicationId) return r;
		const app = appById.get(component.applicationId);
		return { ...r, label: `${r.label} · ${(app && app.root) || component.applicationId}` };
	});
}

/**
 * Sites — the CVEs of the core, the framework, a plugin, a theme… ITSELF, by severity. A library a
 * component declares is not the component: it is counted under what introduces it (vulnByApplicationOrigin).
 * One finding counts once per instance, under the component its advisory names.
 */
function vulnByApplicationComponent(prodMatches, inventory = [], applications = [], { topN = 7, t = EN_T } = {}) {
	const componentById = new Map((inventory || []).map(c => [c.id, c]));
	const appById = new Map((applications || []).map(a => [a.id, a]));
	const by = new Map(), seen = new Map();
	const add = (key, label, m, component) => {
		const identity = m.findingId || m;
		if (!seen.has(key)) seen.set(key, new Set());
		if (seen.get(key).has(identity)) return;
		seen.get(key).add(identity);
		let e = by.get(key);
		if (!e) { e = { key, label, component, segments: emptySeg(), total: 0 }; by.set(key, e); }
		e.segments[sevKey(m)]++; e.total++;
	};
	for (const m of prodMatches || []) {
		for (const place of applicationPlaces(m, componentById).filter(p => p.self)) {
			const component = place.named[0] || place.owners[0];
			if (component) add(`component:${component.id}`, componentLabel(component, component.id, t), m, component);
			else add(`application:${place.id}`, instanceLabel(appById.get(place.id), place.id), m);
		}
	}
	const rows = withInstanceRoot([...by.values()], applications).sort((a, b) => b.total - a.total || String(a.label).localeCompare(String(b.label)));
	return capRows(rows, topN, { stacked: true, t });
}

/** Chart 3 — where the risk lives: direct vs transitive production vulns, with
 *  each side's per-severity breakdown carried in the legend (e.g. "2C 1H 1M"). */
function directVsTransitive(prodMatches, t = EN_T) {
	const g = { direct: emptySeg(), transitive: emptySeg() };
	for (const m of prodMatches || []) {
		g[(m.dep && m.dep.scope === "transitive") ? "transitive" : "direct"][sevKey(m)]++;
	}
	const tot = seg => SEV_SERIES.reduce((a, s) => a + seg[s.key], 0);
	// One abbreviation per level ("2C 1H"): the initials of the French words collide (majeure, modérée, mineure).
	const summary = seg => SEV_SERIES.filter(s => seg[s.key] > 0).map(s => t.locale === "fr" ? `${seg[s.key]} ${t(s.abbr)}` : `${seg[s.key]}${t(s.abbr)}`).join(" ");
	const out = [];
	if (tot(g.direct))     out.push({ key: "direct",     label: t("Direct"),     name: summary(g.direct),     value: tot(g.direct), segments: g.direct, color: "#4338ca" });
	if (tot(g.transitive)) out.push({ key: "transitive", label: t("Transitive"), name: summary(g.transitive), value: tot(g.transitive), segments: g.transitive, color: "#d97706" });
	return out;
}

/** critical + high — what "major" means for the component ranking. */
const MAJOR_SEVERITIES = new Set(["critical", "high"]);

/**
 * Chart 3 (multi-module projects) — which of the SCANNED PROJECT'S OWN modules carry the
 * most critical/high production vulns. Slices are poms / package.json / … of the tree being
 * audited, never the dependencies they pull in: "which of my modules do I fix first".
 *
 * A finding declared in several modules counts in each, because each of them really does
 * ship it — so the slice total is component-affecting findings, not distinct CVEs.
 * A match with no attributed manifest is skipped rather than charted as a phantom module.
 *
 * @param {Map<string,string>} moduleNames absolute descriptor path → label (lib/inventory/module-names.js)
 */
function mostVulnerableComponents(prodMatches, moduleNames, { topN = 7, t = EN_T } = {}) {
	const by = new Map(), seen = new Map();
	for (const m of prodMatches || []) {
		const sev = sevKey(m);
		if (!MAJOR_SEVERITIES.has(sev)) continue;
		// A module's own exposure: the CVEs of the dependencies it declares, not of what they pull in.
		if (m.dep?.scope === "transitive") continue;
		for (const file of (m.dep && m.dep.manifestPaths) || []) {
			if (!file) continue;
			if (!seen.has(file)) seen.set(file, new Set());
			const identity = m.findingId || m;
			if (seen.get(file).has(identity)) continue;
			seen.get(file).add(identity);
			let e = by.get(file);
			if (!e) { e = { segments: emptySeg(), total: 0 }; by.set(file, e); }
			e.segments[sev]++; e.total++;
		}
	}
	const rows = [...by.entries()].map(([file, e]) => ({
		key: file,
		label: (moduleNames && moduleNames.get && moduleNames.get(file)) || file,
		value: e.total, total: e.total,
		segments: e.segments,
	}));
	// Alphabetical tie-break: a re-scan of unchanged code must render the same chart.
	rows.sort((a, b) => b.value - a.value || String(a.label).localeCompare(String(b.label)));
	return colorizeCategories(capRows(rows, topN, { stacked: true, t }).map(r => ({ ...r, value: r.total })));
}

/**
 * Chart 3 (application scans) — which CMS/framework INSTANCE carries the most
 * critical/high application findings (plan §6.4: instances are the projects).
 *
 * Instances overlap by construction: a shared physical occurrence counts in every
 * instance that ships it, so slice values are per-instance exposures, not distinct
 * findings. The returned `unique` keeps the distinct-finding count for the donut
 * center, and `incomplete` carries the advisories-coverage gaps so the chart can
 * state its own scope instead of implying exhaustive coverage.
 */
function mostVulnerableApplications(prodMatches, applications = [], coverage = [], { topN = 7, t = EN_T } = {}) {
	const by = new Map();
	const unique = new Set();
	const seen = new Map();
	for (const m of prodMatches || []) {
		const sev = sevKey(m);
		if (!MAJOR_SEVERITIES.has(sev)) continue;
		for (const appId of m.applicationIds || []) {
			const identity = m.findingId || m;
			unique.add(identity);
			if (!seen.has(appId)) seen.set(appId, new Set());
			if (seen.get(appId).has(identity)) continue;
			seen.get(appId).add(identity);
			let e = by.get(appId);
			if (!e) { e = { segments: emptySeg(), total: 0 }; by.set(appId, e); }
			e.segments[sev]++; e.total++;
		}
	}
	const appById = new Map((applications || []).map(a => [a.id, a]));
	const rows = [...by.entries()].map(([appId, e]) => ({ key: appId, label: instanceLabel(appById.get(appId), appId),
		value: e.total, total: e.total, segments: e.segments })).sort((a, b) => b.value - a.value || String(a.label).localeCompare(String(b.label)));
	return { rows: colorizeCategories(capRows(rows, topN, { stacked: true, t }).map(r => ({ ...r, value: r.total }))), unique: unique.size,
		incomplete: (coverage || []).filter(c => c.capability === "advisories" &&
			require("../scan/reliability").checkKind(c) === "failure").length };
}

const FIX_BANDS = [
	{ key: "exploited", label: "Exploited", color: "#7c0008" },
	// A band is a priority, not a severity: its words say so, so that "critical" counts of the severity
	// charts and of this one are never read as the same measure.
	{ key: "critical",  label: "Critical priority",  color: "#b91c1c" },
	{ key: "high",      label: "High priority",      color: "#ea580c" },
	{ key: "medium",    label: "Medium priority",    color: "#ca8a04" },
	{ key: "low",       label: "Low priority",       color: "#2563eb" },
	{ key: "unknown",   label: "Unrated",   color: "#9ca3af" },
];
/** Chart 4 — fix-priority distribution (composite KEV/EPSS-weighted bands). */
function fixPriority(prodMatches, t = EN_T) {
	const counts = { exploited: 0, critical: 0, high: 0, medium: 0, low: 0, unknown: 0 };
	for (const m of prodMatches || []) {
		const p = (m.cve && m.cve.priority) || computePriority(m.cve || {});
		if (counts[p.band] != null) counts[p.band]++;
	}
	return FIX_BANDS.map(b => ({ key: b.key, label: t(b.label), value: counts[b.key], color: b.color })).filter(r => r.value > 0);
}

const segTotal = seg => SEV_SERIES.reduce((a, s) => a + (seg[s.key] || 0), 0);

/** Findings by severity, one slice per severity. */
function severitySlices(matches, t = EN_T) {
	return SEV_SERIES.map(s => ({ key: s.key, label: t(s.label), color: s.color,
		value: (matches || []).filter(m => sevKey(m) === s.key).length })).filter(s => s.value);
}

// What a distribution states of a vulnerability it has not fixed: Red Hat's OVAL states
// (lib/providers/redhat/oval.js) and Microsoft's "No patch available" for Azure Linux
// (lib/system-inventory/advisories.js, lib/providers/azurelinux/assess.js).
// "fix not planned" and "pending upstream fix": Chainguard's OSV states (lib/providers/wolfi/unfixed.js).
const WILL_NOT_FIX = new Set(["will not fix", "out of support scope", "fix not planned"]);
const NOT_FIXED_YET = new Set(["affected", "fix deferred", "no patch available", "pending upstream fix"]);
// Colours away from the severity ring's (red, orange, blue; grey stays "unknown").
const FIX_STATES = [
	{ key: "available", label: "Fix available",     color: "#15803d" },
	{ key: "pending",   label: "No fix to date",  color: "#db2777" },
	{ key: "wontfix",   label: "Will not be fixed", color: "#475569" },
	{ key: "unknown",   label: "Not established",   color: "#9ca3af" },
];
/**
 * The fix state of one finding, from its own fields only: a fixed version (the
 * distribution's for an OS package, the advisory's for a library or a program) means a fix
 * is available; else the distribution's status says whether one is still to come or will
 * not come. An OS package with no fixed version and no status is the distribution's (or its
 * vendor's) record stating it affected without a fix: Debian and Ubuntu records state no
 * status, and "no fix to date" is what they say (39% and 47% of their OS findings in the
 * comparison bench). Anything else, a library without a fixed version, a status not listed
 * above or sources that disagree on the fix, is not established: it never counts as fixed or
 * as unfixed.
 */
function fixState(m) {
	if (m.cve?.fixVersion) return "available";
	// Fixed in a renamed package of the same software (Wolfi streams); never fixed in an end-of-life branch.
	if (m.cve?.renamedPackageFix) return "available";
	if (m.cve?.laterBranchFix) return m.cve.laterBranchFix.eol ? "wontfix" : "pending";
	if (m.cve?.successor?.some(h => h.fixed)) return "available";
	if (m.cve?.latestRelease?.fixed === false) return "pending";
	if (m.cve?.fixConflict) return "unknown";
	const state = String(m.cve?.distributionStatus?.state || "").toLowerCase();
	if (WILL_NOT_FIX.has(state)) return "wontfix";
	if (NOT_FIXED_YET.has(state)) return "pending";
	if (!state && m.dep?.ecosystem === "system") return "pending";
	return "unknown";
}
/** Images and systems — fix availability, each state by severity. */
function fixAvailability(matches, t = EN_T) {
	const by = Object.fromEntries(FIX_STATES.map(s => [s.key, emptySeg()]));
	for (const m of matches || []) by[fixState(m)][sevKey(m)]++;
	return FIX_STATES.map(s => ({ key: s.key, label: t(s.label), color: s.color, segments: by[s.key], value: segTotal(by[s.key]) })).filter(r => r.value);
}

// An installed OS package has the `system` ecosystem; runtimes, services and applications
// identified outside a package manager (binary evidence, programs of the Windows registry,
// application cores) are programs; a component of a language ecosystem is a library.
const PROGRAM_ECOSYSTEMS = new Set(["binary", "image-product", "application"]);
const ORIGIN_KINDS = [
	{ key: "os",      label: "Operating-system packages", color: "#4338ca" },
	{ key: "library", label: "Application libraries",     color: "#0d9488" },
	{ key: "program", label: "Runtimes and programs",     color: "#7c3aed" },
];
const originKind = m => m.dep?.manager === "android-apk" ? "program" : m.dep?.ecosystem === "system" ? "os" : PROGRAM_ECOSYSTEMS.has(m.dep?.ecosystem) ? "program" : "library";
/** Images and systems — operating-system packages vs application libraries (and programs), by severity. */
function osVsLibraries(matches, t = EN_T) {
	const by = Object.fromEntries(ORIGIN_KINDS.map(k => [k.key, emptySeg()]));
	for (const m of matches || []) by[originKind(m)][sevKey(m)]++;
	return ORIGIN_KINDS.map(k => ({ key: k.key, label: t(k.label), color: k.color, segments: by[k.key], value: segTotal(by[k.key]) })).filter(r => r.value);
}

const month = date => /^\d{4}-\d{2}/.test(String(date || "")) ? String(date).slice(0, 7) : null;

/**
 * Windows — the operating-system CVEs per missing cumulative update. The updates are the
 * artifacts' own list (windowsUpdates.missingUpdates, newest first); each is labelled by its
 * release month and KB, and counts the system's Windows CVEs whose Microsoft fixes name it
 * (by severity). When the system's Windows findings name no update (a report written before
 * they carried their fixes), the update's own CVE count is shown; with no Windows finding
 * (all suppressed), nothing. A CVE that several updates fix counts in each: `distinct` keeps
 * the number of CVEs for the center.
 */
function windowsUpdateRows(matches, systems = [], { topN = 7, t = EN_T } = {}) {
	const keyOf = u => `${u.fixedBuild}:${u.kb}`;
	const updates = new Map();
	for (const s of systems || []) for (const u of s.windowsUpdates?.missingUpdates || []) {
		const prior = updates.get(keyOf(u));
		if (prior) prior.listed += Number(u.cves) || 0;
		else updates.set(keyOf(u), { u, listed: Number(u.cves) || 0, segments: emptySeg() });
	}
	const os = (matches || []).filter(m => m.dep?.manager === "windows");
	const counted = new Set();
	let linked = 0;
	for (const m of os) {
		const evidence = m.cve?.vendorEvidence || {};
		for (const fix of new Map((evidence.fixes || [evidence]).map(f => [keyOf(f), f])).values()) {
			const update = updates.get(keyOf(fix));
			if (update) { update.segments[sevKey(m)]++; linked++; counted.add(JSON.stringify([m.dep?.artifactTargetId, m.cve?.id])); }
		}
	}
	if (!os.length) return { rows: [], distinct: null, overlap: false };
	const rows = [...updates.values()].map(({ u, listed, segments }) => ({
		key: keyOf(u), label: month(u.released) || (u.kb ? `KB${u.kb}` : u.fixedBuild), name: u.kb && month(u.released) ? `KB${u.kb}` : "",
		released: String(u.released || ""), ...(linked ? { segments } : {}), total: linked ? segTotal(segments) : listed,
	})).map(r => ({ ...r, value: r.total })).filter(r => r.total > 0)
		.sort((a, b) => b.released.localeCompare(a.released) || String(a.name).localeCompare(String(b.name)));
	const distinct = linked ? counted.size : null;
	const total = rows.reduce((n, r) => n + r.total, 0);
	const capped = capRows(rows, topN, { stacked: !!linked, t }).map(r => ({ ...r, total: r.total ?? r.value }));
	return { rows: capped, distinct, overlap: distinct != null && total > distinct };
}

const ANDROID_SEVERITY = { critical: "critical", high: "high", moderate: "medium", low: "low" };
/**
 * Android — the operating-system CVEs per missing security bulletin, one slice per patch
 * level month, from the artifacts' own list (androidUpdates.missingUpdates), newest first. Each
 * counts the system's Android CVEs whose fixing level falls in that month, by severity; when
 * the findings name no fixing level, the bulletin's own CVEs and severities are shown, and
 * with no Android finding (all suppressed), nothing.
 */
function androidBulletinRows(matches, systems = [], { topN = 7, t = EN_T } = {}) {
	const months = new Map();
	for (const s of systems || []) for (const group of s.androidUpdates?.missingUpdates || []) {
		const key = month(group.fixingLevel);
		if (!key) continue;
		if (!months.has(key)) months.set(key, { listed: emptySeg(), seen: new Set(), segments: emptySeg() });
		const entry = months.get(key);
		for (const id of group.cves || []) {
			const identity = JSON.stringify([s.id, id]);
			if (entry.seen.has(identity)) continue;
			entry.seen.add(identity); entry.listed[ANDROID_SEVERITY[group.severity] || "unknown"]++;
		}
	}
	let linked = 0;
	const os = (matches || []).filter(m => m.dep?.manager === "android-os");
	if (!os.length) return [];
	for (const m of os) {
		const entry = months.get(month(m.cve?.vendorEvidence?.fixingLevel || m.cve?.fixVersion));
		if (entry) { entry.segments[sevKey(m)]++; linked++; }
	}
	const rows = [...months].map(([key, e]) => {
		const segments = linked ? e.segments : e.listed;
		return { key, label: key, segments, total: segTotal(segments) };
	}).filter(r => r.total > 0).sort((a, b) => b.key.localeCompare(a.key));
	return capRows(rows, topN, { stacked: true, t });
}

/**
 * Windows — the system's findings outside the operating system (programs of the registry,
 * runtimes, the libraries they carry), per installed program, by severity.
 */
function installedPrograms(matches, { topN = 7, t = EN_T } = {}) {
	const by = new Map();
	for (const m of matches || []) {
		if (m.dep?.manager === "windows") continue;
		const dep = m.dep || {};
		const name = dep.imageProduct?.label || dep.name || dep.artifactId || dep.coordKey || t("Unknown");
		const label = dep.version && !String(name).includes(dep.version) ? `${name} ${dep.version}` : String(name);
		const key = JSON.stringify([dep.artifactTargetId || null, dep.coordKey || label]);
		if (!by.has(key)) by.set(key, { key, label, segments: emptySeg(), total: 0 });
		const e = by.get(key); e.segments[sevKey(m)]++; e.total++;
	}
	const rows = [...by.values()].sort((a, b) => b.total - a.total || a.label.localeCompare(b.label));
	return capRows(rows, topN, { stacked: true, t });
}

// ------------------------------------------------------------------ renderers

const FONT = "font-family='-apple-system,Segoe UI,Roboto,sans-serif'";

const legendStr = s => s.name ? `${s.label} · ${s.name} · ${s.value}` : `${s.label} · ${s.value}`;
const LEGEND_CHARW = 4.15;                          // ~px per char at the 7.5px legend font

// A legend entry keeps its full text (no ellipsis) but wraps past this length: the four
// donuts share one viewBox width, so a single long entry — "Shared: <seven modules>" —
// would otherwise shrink every chart of the row.
const LEGEND_MAX_CHARS = 72;
function legendLines(text) {
	const lines = [];
	let line = "";
	for (const word of String(text).split(" ")) {
		if (line && line.length + 1 + word.length > LEGEND_MAX_CHARS) { lines.push(line); line = ""; }
		line += (line ? " " : "") + word;
	}
	if (line) lines.push(line);
	return lines.flatMap(l => l.length > LEGEND_MAX_CHARS ? l.match(new RegExp(`.{1,${LEGEND_MAX_CHARS}}`, "g")) : [l]);
}

// The viewBox width needed to fit the legend lines. The caller takes the MAX across all
// four charts and feeds it to every donut, so they share one viewBox width → uniform
// donut size when each card is the same 25% slot.
function legendBoxWidth(slices, note) {
	const items = (slices || []).filter(s => s.value > 0);
	return Math.ceil(Math.max(0, ...items.flatMap(s => legendLines(legendStr(s)).map(l => 13 + l.length * LEGEND_CHARW)), note ? Math.min(note.length, LEGEND_MAX_CHARS) * 4 : 0)) + 8;
}

// A donut + a legend underneath. Category slices may carry per-severity `segments`;
// these become a thin, aligned outer ring. Fix priority has no segments and stays plain.
function donutChart({ slices, width = 250, note, centerValue, t = EN_T }) {
	const items = (slices || []).filter(s => s.value > 0);
	const total = items.reduce((a, s) => a + s.value, 0);
	// Overlapping groups (per-instance exposures) must not read as exclusive parts of a
	// whole: when the caller supplies the distinct-finding count, the center carries it.
	const center = centerValue != null ? centerValue : total;
	const legendTxt = legendStr;
	// Donut radius — 20% taller than the original 47; every vertical coordinate below
	// (center, hole, legend start) derives from R, so the whole card scales with it.
	const R = 56.4, cy = R + 4, cx = width / 2;
	const severityRing = items.some(s => s.segments);
	const mainR = severityRing ? R - 9 : R;
	const parts = [];
	if (items.length === 1) {
		parts.push(`<circle cx="${cx}" cy="${cy}" r="${mainR}" fill="${items[0].color}"><title>${esc(`${items[0].label}${colon(t)}${items[0].value}`)}</title></circle>`);
	} else {
		let a0 = -Math.PI / 2;
		for (const s of items) {
			const a1 = a0 + (s.value / total) * 2 * Math.PI;
			const x0 = cx + mainR * Math.cos(a0), y0 = cy + mainR * Math.sin(a0);
			const x1 = cx + mainR * Math.cos(a1), y1 = cy + mainR * Math.sin(a1);
			const large = (a1 - a0) > Math.PI ? 1 : 0;
			const tip = s.name ? `${s.label} — ${s.name}${colon(t)}${s.value}` : `${s.label}${colon(t)}${s.value}`;
			parts.push(`<path d="M${cx.toFixed(1)} ${cy.toFixed(1)} L${x0.toFixed(1)} ${y0.toFixed(1)} A${mainR} ${mainR} 0 ${large} 1 ${x1.toFixed(1)} ${y1.toFixed(1)} Z" fill="${s.color}" stroke="#ffffff" stroke-width="1"><title>${esc(tip)}</title></path>`);
			a0 = a1;
		}
	}
	if (severityRing) {
		const innerR = R - 8.5;
		let categoryStart = -Math.PI / 2;
		const point = (radius, angle) => `${(cx + radius * Math.cos(angle)).toFixed(2)} ${(cy + radius * Math.sin(angle)).toFixed(2)}`;
		for (const item of items) {
			const categoryAngle = item.value / total * 2 * Math.PI;
			let angle = categoryStart;
			for (const sev of SEV_SERIES) {
				const count = item.segments?.[sev.key] || 0;
				if (!count) continue;
				const next = angle + categoryAngle * count / item.value;
				const title = `${item.label} — ${t(sev.label)}${colon(t)}${count}/${item.value} (${percent(t, Math.round(count / item.value * 100))})`;
				if (next - angle >= 2 * Math.PI - 1e-9) {
					parts.push(`<circle class="severity-arc" cx="${cx}" cy="${cy}" r="${(R + innerR) / 2}" fill="none" stroke="${sev.color}" stroke-width="${R - innerR}"><title>${esc(title)}</title></circle>`);
				} else {
					const large = next - angle > Math.PI ? 1 : 0;
					const d = `M${point(R, angle)} A${R} ${R} 0 ${large} 1 ${point(R, next)} L${point(innerR, next)} A${innerR} ${innerR} 0 ${large} 0 ${point(innerR, angle)} Z`;
					parts.push(`<path class="severity-arc" d="${d}" fill="${sev.color}" stroke="#ffffff" stroke-width="0.6"><title>${esc(title)}</title></path>`);
				}
				angle = next;
			}
			categoryStart += categoryAngle;
		}
	}
	parts.push(`<circle cx="${cx}" cy="${cy}" r="${(R * 0.58).toFixed(1)}" fill="#ffffff"/>`);
	parts.push(`<text x="${cx}" y="${cy + 5}" text-anchor="middle" ${FONT} font-size="17" font-weight="700" fill="#374151">${center}</text>`);
	let ly = R * 2 + 23;                             // +10px breathing room donut → legend
	if (severityRing) {
		let x = 0;
		for (const sev of SEV_SERIES.filter(s => items.some(item => item.segments?.[s.key] > 0))) {
			const label = t(sev.label);
			parts.push(`<rect x="${x}" y="${ly - 7}" width="6" height="6" rx="1" fill="${sev.color}"/>`);
			parts.push(`<text x="${x + 9}" y="${ly - 1}" ${FONT} font-size="6.5" fill="#4b5563">${esc(label)}</text>`);
			x += 13 + label.length * 3.4;
		}
		ly += 12;
	}
	for (const s of items) {                         // full legend text — no ellipsis, long entries wrap
		parts.push(`<rect x="0" y="${ly - 7}" width="8" height="8" rx="1" fill="${s.color}"/>`);
		for (const [i, line] of legendLines(legendTxt(s)).entries()) {
			if (i) ly += 9;
			parts.push(`<text x="11" y="${ly}" ${FONT} font-size="7.5" fill="#4b5563">${esc(line)}</text>`);
		}
		ly += 11;
	}
	if (note) {
		const limit = Math.max(16, Math.floor(width / 4));
		let line = '';
		// Words break at ordinary spaces only: a no-break space (French « : ») keeps its sign on the line.
		for (const word of String(note).split(/[ \t\r\n]+/)) {
			if (line && `${line} ${word}`.length > limit) {
				parts.push(`<text x="0" y="${ly}" ${FONT} font-size="7" font-style="italic" fill="#9ca3af">${esc(line)}</text>`);
				ly += 11; line = '';
			}
			line += (line ? ' ' : '') + word;
		}
		if (line) { parts.push(`<text x="0" y="${ly}" ${FONT} font-size="7" font-style="italic" fill="#9ca3af">${esc(line)}</text>`); ly += 11; }
	}
	return { body: parts.join(""), width, height: ly + 2 };
}

// Rendered height of a chart in the report and in the copied PNG.
const CHART_HEIGHT = 275;
const SUBTITLE_CHARW = 4.4;                          // ~px per char at the 8.5px subtitle font
function chartCard({ id, title, subtitle, body, width, height, interactive, t = EN_T }) {
	// The title lives INSIDE the svg (so it travels with the copied PNG); the body
	// is shifted down to make room. The copy button is an HTML overlay (top-right).
	// The subtitle says which CVEs the chart counts; a long one wraps instead of being cut at the card's edge.
	const subLines = subtitle ? wrapWords(subtitle, Math.max(30, Math.floor(width / SUBTITLE_CHARW))) : [];
	const titleH = 18 + 12 * subLines.length;
	const h = Math.max(CHART_HEIGHT, Math.round(height + titleH));
	const exportHeight = CHART_HEIGHT;
	const titleSvg = `<text x="0" y="12" ${FONT} font-size="10.5" font-weight="700" fill="#4b5563">${esc(title)}</text>` +
		subLines.map((line, i) => `<text x="0" y="${24 + 12 * i}" ${FONT} font-size="8.5" fill="#6b7280">${esc(line)}</text>`).join("");
	const svg = `<svg class="chart-svg" xmlns="http://www.w3.org/2000/svg" width="${width}" height="${exportHeight}" viewBox="0 0 ${width} ${h}" role="img" aria-label="${esc(title)}"><rect x="0" y="0" width="${width}" height="${h}" fill="#ffffff"/>${titleSvg}<g transform="translate(0,${titleH})">${body}</g></svg>`;
	const copyBtn = interactive ? `<button class="btn-copy chart-copy" type="button" title="${esc(t("Copy this chart as a PNG — paste it into Word"))}">📋</button>` : "";
	return `<figure class="chart-card" id="${esc(id)}">${copyBtn}${svg}</figure>`;
}

function wrapWords(text, limit) {
	const lines = [];
	let line = "";
	for (const word of String(text).split(/[ \t\r\n]+/).filter(Boolean)) {
		if (line && line.length + 1 + word.length > limit) { lines.push(line); line = ""; }
		line += (line ? " " : "") + word;
	}
	if (line) lines.push(line);
	return lines;
}

// ------------------------------------------------------------------- rows

// A row keeps its first charts that have data, up to this many.
const MAX_ROW_CHARTS = 4;

// Stacked rows (with per-severity segments) become donut slices with distinct category colours.
const categorySlices = rows => colorizeCategories((rows || []).map(r => ({ key: r.key, label: r.label, name: r.name,
	value: r.total ?? r.value, segments: r.segments, more: r.more })));

/**
 * One row: its heading, then its charts that have data (at most four), sharing one viewBox
 * width so their donuts have one size; or, when none has data, one line saying so.
 * A chart spec: { id, title, subtitle, slices, note, centerValue }.
 */
function renderRow(row, { t, interactive }) {
	const charts = row.charts.filter(c => c && (c.slices || []).some(s => s.value > 0)).slice(0, MAX_ROW_CHARTS);
	const heading = `<h2 class="charts-heading">${esc(row.heading)}</h2>`;
	if (!charts.length) return `${heading}<section class="charts-empty" aria-label="${esc(row.label)}"><p>${esc(row.none)}</p></section>`;
	const width = Math.max(250, ...charts.map(c => legendBoxWidth(c.slices, c.note)));
	const cards = charts.map(c => chartCard({ t, id: `${row.prefix}chart-${c.id}`, title: c.title, subtitle: c.subtitle, interactive,
		...donutChart({ slices: c.slices, width, note: c.note, centerValue: c.centerValue, t }) }));
	return `${heading}<section class="charts-row" aria-label="${esc(row.label)}">${cards.join("")}</section>`;
}

/** Project (source dependencies, no CMS) — production exposure, as designed (CHANGELOG 1.5.0). */
function projectCharts(matches, payload, { t, cweTitle }) {
	const includeAll = !!payload.includeAllProjectFindings;
	const allScope = includeAll ? t("Direct and indirect CVEs") : null;
	const cwe = cweByCriticality(includeAll ? matches : matches.filter(m => m.dep?.scope !== "transitive"), { t, cweTitle, includeTransitive: includeAll });
	const subs = vulnSubdepsByDep(matches, { t });
	const unattr = unattributedSubdeps(matches);
	// On a multi-module tree, "which of my modules is worst" is actionable; the direct vs
	// transitive split is not module-specific and keeps its slot on a single-descriptor scan,
	// where ranking one component against itself would say nothing, and when no module has a
	// critical or high CVE of its own.
	const moduleNames = payload.moduleNames instanceof Map ? payload.moduleNames : new Map();
	const components = (Number(payload.descriptorCount) || 0) > 1 ? mostVulnerableComponents(matches, moduleNames, { t }) : [];
	const moduleUnique = new Set(matches.filter(m => MAJOR_SEVERITIES.has(sevKey(m)) && m.dep?.scope !== "transitive" &&
		(m.dep?.manifestPaths || []).some(Boolean)).map(m => m.findingId || m)).size;
	return [
		{ id: "cwe", title: includeAll ? t("CWE — findings (by severity)") : t("CWE — direct vulnerabilities (by severity)"),
			subtitle: allScope || t("Direct production CVEs"),
			slices: colorizeCategories(cwe.map(r => ({ key: r.key, label: r.more ? r.label : r.key, name: r.name, value: r.total, segments: r.segments, more: r.more }))) },
		{ id: "subdeps", title: t("Indirect CVEs per direct dependency"), subtitle: t("Production CVEs"), slices: categorySlices(subs),
			note: unattr ? t(unattr === 1 ? "+{n} transitive CVE with no resolved root" : "+{n} transitive CVEs with no resolved root", { n: unattr }) : "" },
		components.length
			? { id: "components", title: t("Most vulnerable components"), subtitle: t("Critical and high CVEs of direct production dependencies, per project module"),
				slices: components, centerValue: moduleUnique, note: t("Shared findings count once per affected module.") }
			: { id: "scope", title: t("Direct vs transitive (by severity)"), subtitle: allScope || t("Production CVEs"), slices: directVsTransitive(matches, t) },
		{ id: "priority", title: t("Fix priority"), subtitle: allScope || t("Production CVEs, direct and indirect"), slices: fixPriority(matches, t) },
	];
}

/** Sites (CMS and framework instances) — what to update in each site. No CWE chart: CMS advisories rarely carry one. */
function siteCharts(matches, payload, siteApps, { t }) {
	const inventory = payload.applicationInventory || [];
	const direct = vulnByApplicationComponent(matches, inventory, siteApps, { t });
	const origin = vulnByApplicationOrigin(matches, inventory, { t, applications: siteApps });
	const instances = siteApps.length > 1 ? mostVulnerableApplications(matches, siteApps, payload.coverage || [], { t }) : null;
	const prodScope = t("Production CVEs, direct and indirect");
	return [
		{ id: "direct", title: t("Vulnerable core, plugins and themes"), subtitle: t("Production CVEs of these components themselves"), slices: categorySlices(direct) },
		{ id: "subdeps", title: t("Dependency CVEs per component"), subtitle: t("Production CVEs of the libraries each component brings"), slices: categorySlices(origin.rows), centerValue: origin.distinct,
			note: [origin.rows.reduce((n, r) => n + r.total, 0) > origin.distinct ? t("A CVE of a library several components use counts in each.") : "",
				origin.unknown ? t(origin.unknown === 1 ? "+{n} dependency CVE with no proven origin" : "+{n} dependency CVEs with no proven origin", { n: origin.unknown }) : ""].filter(Boolean).join(" ") },
		instances && { id: "instances", title: t("Most vulnerable instances"), subtitle: prodScope, slices: instances.rows, centerValue: instances.unique,
			note: t("Critical/high application findings per exposed instance — a shared occurrence counts in each.") +
				(instances.incomplete ? " " + t(instances.incomplete === 1 ? "{n} advisory check incomplete." : "{n} advisory checks incomplete.", { n: instances.incomplete }) : "") },
		{ id: "priority", title: t("Fix priority"), subtitle: prodScope, slices: fixPriority(matches, t) },
	];
}

/** Images and Linux systems — can it be fixed, where it lives, which target, what first. */
function targetCharts(matches, targets, { t, scope, perTargetTitle, label, groups = new Map() }) {
	const many = new Set(matches.map(m => m.dep?.artifactTargetId).filter(Boolean).map(id => groups.get(id)?.key || id)).size > 1;
	return [
		{ id: "fix", title: t("Fix availability"), subtitle: scope, slices: fixAvailability(matches, t),
			note: t("Operating-system packages: the distribution's fixed version or status. Libraries and programs: a known fixed version.") },
		{ id: "origin", title: t("OS packages and libraries (by severity)"), subtitle: scope, slices: osVsLibraries(matches, t) },
		many
			? { id: "targets", title: perTargetTitle, subtitle: scope, slices: categorySlices(findingsByImage(matches, targets, { t, label, groups })) }
			: { id: "severity", title: t("Findings by severity"), subtitle: scope, slices: severitySlices(matches, t) },
		{ id: "priority", title: t("Fix priority"), subtitle: scope, slices: fixPriority(matches, t) },
	];
}

/** Windows systems — the missing cumulative updates, then what else is installed. */
function windowsCharts(matches, systems, { t }) {
	const updates = windowsUpdateRows(matches, systems, { t });
	const scope = t("System CVEs");
	return [
		{ id: "updates", title: t("CVEs per missing cumulative update"), subtitle: t("Operating-system CVEs"), slices: categorySlices(updates.rows),
			centerValue: updates.distinct ?? undefined, note: updates.overlap ? t("A CVE fixed by several updates counts in each.") : "" },
		{ id: "programs", title: t("Installed programs with findings"), subtitle: t("System CVEs outside the operating system"), slices: categorySlices(installedPrograms(matches, { t })) },
		{ id: "severity", title: t("Findings by severity"), subtitle: scope, slices: severitySlices(matches, t) },
		{ id: "priority", title: t("Fix priority"), subtitle: scope, slices: fixPriority(matches, t) },
	];
}

/** Android systems — the missing security bulletins. */
function androidCharts(matches, systems, { t }) {
	const scope = t("System CVEs");
	return [
		{ id: "bulletins", title: t("CVEs per missing security bulletin"), subtitle: t("Operating-system CVEs"), slices: categorySlices(androidBulletinRows(matches, systems, { t })) },
		{ id: "severity", title: t("Findings by severity"), subtitle: scope, slices: severitySlices(matches, t) },
		{ id: "priority", title: t("Fix priority"), subtitle: scope, slices: fixPriority(matches, t) },
	];
}

const systemFamily = target => isWindowsTarget(target) ? "windows" : target?.distribution?.id === "android" ? "android" : "linux";

/**
 * Build the overview: one row per type of audit present. Returns "" when no row applies.
 *
 * payload.prodMatches: production source findings and image findings (an image finding has
 * dep.artifactTargetId); payload.hostMatches: a system scan's host findings, split by the
 * family of their target (payload.systemTargets, named by payload.targetLabel); source and
 * image occurrences stay in separate rows, even for the same package and advisory.
 */
function renderCharts(payload = {}, opts = {}) {
	const { rows, t } = chartRows(payload, opts);
	const interactive = opts.interactive !== false;       // copy button only in the interactive HTML
	if (captureSink) captureSink.push(...rows.map(row => ({ prefix: row.prefix, heading: row.heading,
		charts: row.charts.filter(c => c && (c.slices || []).some(s => s.value > 0)).slice(0, MAX_ROW_CHARTS) })));
	return rows.map(row => renderRow(row, { t, interactive })).join("");
}

/**
 * The image and system rows count what the summary counts (lib/findings/summary.js): a distribution's
 * binary packages built from one source package are one vulnerability per CVE, source package and target;
 * the first occurrence speaks for the others. Any other finding counts once.
 */
function perSourcePackage(matches = [], groups = new Map()) {
	const seen = new Set();
	// The platforms of one image reference are one image (lib/findings/platforms.js): a pair counts once across them.
	return matches.filter(m => {
		const key = require("../findings/platforms").countingKey(m, groups);
		if (!key) return true;
		if (seen.has(key)) return false;
		seen.add(key);
		return true;
	});
}

/** The overview rows as data: { rows: [{ prefix, heading, label, none, charts: [{ id, title, subtitle, slices, note, centerValue }] }], t }. */
function chartRows(payload = {}, opts = {}) {
	// Injected by the report so this module needs no i18n dependency of its own; English by
	// default, which keeps every existing caller and test rendering English.
	const t = typeof opts.t === "function" ? opts.t : EN_T;
	const ctx = { t, cweTitle: typeof opts.cweName === "function" ? opts.cweName : cweName };
	const matches = payload.prodMatches || [];
	const source = matches.filter(m => !m.dep?.artifactTargetId);
	const groups = require("../findings/platforms").platformGroups([...(payload.artifacts || []), ...(payload.systemTargets || [])]);
	const images = perSourcePackage(matches.filter(m => !!m.dep?.artifactTargetId), groups);
	const rows = [];

	if (payload.hasSourceProject !== false) {
		// A CMS or framework instance is a site; a plain project found in a system is a project.
		const applications = payload.applications || [];
		const siteApps = applications.filter(a => a.type !== "project");
		const siteIds = new Set(siteApps.map(a => a.id));
		const inSite = m => (m.applicationIds || []).some(id => siteIds.has(id));
		const siteMatches = source.filter(inSite), projectMatches = source.filter(m => !inSite(m));
		if (projectMatches.length || (payload.hasSourceProject === true && (!siteApps.length || siteApps.length < applications.length)))
			rows.push({ prefix: "", heading: t("Project overview"), label: t("Overview charts"), none: t("No production finding for the project."),
				charts: projectCharts(projectMatches, payload, ctx) });
		if (siteApps.length)
			rows.push({ prefix: "site-", heading: t("Sites overview"), label: t("Sites overview charts"), none: t("No production finding for the sites."),
				charts: siteCharts(siteMatches, payload, siteApps, ctx) });
	}

	if (payload.hasImages || images.length || (payload.artifacts || []).length)
		rows.push({ prefix: "image-", heading: t("Image overview"), label: t("Image overview charts"), none: t("No finding for the images."),
			charts: targetCharts(images, payload.artifacts || [], { t, scope: t("Image CVEs, one per source package"), perTargetTitle: t("Findings per image"), groups }) });

	if (payload.hostMatches) {
		const systems = payload.systemTargets || [];
		const familyOf = new Map(systems.map(a => [a.id, systemFamily(a)]));
		const byFamily = { linux: [], windows: [], android: [] };
		for (const m of perSourcePackage(payload.hostMatches, groups)) byFamily[familyOf.get(m.dep?.artifactTargetId) || "linux"].push(m);
		const present = family => byFamily[family].length > 0 || systems.some(a => systemFamily(a) === family) || (!systems.length && family === "linux");
		const of = family => systems.filter(a => systemFamily(a) === family);
		if (present("linux"))
			rows.push({ prefix: "host-", heading: t("Host overview"), label: t("Host overview"), none: t("No finding for the system."),
				charts: targetCharts(byFamily.linux, of("linux"), { t, scope: t("System CVEs, one per source package"), perTargetTitle: t("Findings per system"), label: payload.targetLabel, groups }) });
		if (present("windows"))
			rows.push({ prefix: "windows-", heading: t("Windows system overview"), label: t("Windows system overview charts"), none: t("No finding for the Windows system."),
				charts: windowsCharts(byFamily.windows, of("windows"), ctx) });
		if (present("android"))
			rows.push({ prefix: "android-", heading: t("Android system overview"), label: t("Android system overview charts"), none: t("No finding for the Android system."),
				charts: androidCharts(byFamily.android, of("android"), ctx) });
	}

	return { rows, t };
}

// The rows of the overview as data, for the report redesign's parity check: run fn (a rendering of
// the previous report) and return the charts it drew, with their slices.
let captureSink = null;
function captureCharts(fn) {
	const prior = captureSink, sink = [];
	captureSink = sink;
	try { fn(); } finally { captureSink = prior; }
	return sink;
}

module.exports = {
	captureCharts,
	kindWord,
	chartRows,
	MAX_ROW_CHARTS,
	cweByCriticality,
	findingsByImage,
	vulnSubdepsByDep,
	unattributedSubdeps,
	directVsTransitive,
	mostVulnerableComponents,
	mostVulnerableApplications,
	vulnByApplicationOrigin,
	vulnByApplicationComponent,
	fixPriority,
	fixState,
	perSourcePackage,
	fixAvailability,
	osVsLibraries,
	windowsUpdateRows,
	androidBulletinRows,
	installedPrograms,
	renderCharts,
	SEV_SERIES,
};
