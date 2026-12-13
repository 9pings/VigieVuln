/**
 * lib/reports/csaf-export.js — emit a CSAF 2.0 VEX (csaf_vex) document from the resolved
 * deps + matches. buildCsaf is pure; writeCsaf writes the JSON to disk.
 *
 * Spec: https://docs.oasis-open.org/csaf/csaf/v2.0/csaf-v2.0.html
 *
 * @author: N.BRAUN
 * @email: pp9ping@gmail.com
 */
const fs = require("fs");
const { purlFor } = require("../inventory/purl");
const { variantsFor, matchingVariants } = require("../applications/exports");
const { europeanReferences, euvdExploited } = require("../findings/eu-refs");

function humanName(dep) {
	const ns = dep.namespace || dep.groupId || "";
	const name = dep.name || dep.artifactId;
	const base = dep.ecosystem === "composer" && ns ? `${ns}/${name}` : (ns && dep.ecosystem === "maven" ? `${ns}:${name}` : name);
	return dep.version ? `${base}@${dep.version}` : base;
}

// NVD "CVSS:3.1" → CVSS v3 JSON `version` field, or null when not a v3 score.
// Tolerates the legacy "CVSS:V31"/"CVSS:V30" labels still sitting in pre-fix NVD
// caches (the producer now emits "CVSS:3.1"; this keeps offline caches working).
function cvssV3Version(cvssVersion) {
	const v = String(cvssVersion || "");
	if (v.includes("3.1") || /v31\b/i.test(v)) return "3.1";
	if (v.includes("3.0") || v === "CVSS:3" || /v30\b/i.test(v)) return "3.0";
	return null;
}

// CVSS v3 `baseSeverity` is a closed enum (NONE|LOW|MEDIUM|HIGH|CRITICAL). OSV/GHSA
// often yield "UNKNOWN", which fails CSAF schema validation — derive it from the
// base score's standard v3 bands when the label isn't a valid enum value.
function cvssV3Severity(severity, score) {
	const s = String(severity || "").toUpperCase();
	if (["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"].includes(s)) return s;
	if (typeof score !== "number") return "NONE";
	if (score === 0) return "NONE";
	if (score < 4) return "LOW";
	if (score < 7) return "MEDIUM";
	if (score < 9) return "HIGH";
	return "CRITICAL";
}

/**
 * Build a CSAF 2.0 csaf_vex object.
 * opts: { projectInfo, toolVersion, timestamp }
 */
function buildCsaf(resolvedDeps, cveMatches, opts = {}) {
	const { projectInfo = {}, toolVersion = "0", timestamp } = opts;
	const now = timestamp || projectInfo.generatedAt || "1970-01-01T00:00:00Z";

	// Stable product ids + coordKey → product_id lookup.
	const full_product_names = [];
	const productVariantsByCoord = new Map();
	let n = 0;
	for (const dep of resolvedDeps.values()) {
		const versions = dep.ecosystem === 'cargo' && dep.versions?.length ? dep.versions : [dep.version];
		const entries = versions.flatMap(version => variantsFor({ ...dep, version }, projectInfo.src)).map(variant => {
			const pid = `PROD-${n++}`;
			const purl = purlFor(variant.dep);
			full_product_names.push({ product_id: pid,
				name: humanName(variant.dep) + (variant.location ? ` (${variant.location})` : "") + (variant.dep.artifactTargetId ? ` [${variant.dep.artifactTargetId}${variant.dep.artifactPath ? `; ${variant.dep.artifactPath}` : ""}]` : ""),
				...(purl ? { product_identification_helper: { purl } } : {}) });
			return { ...variant, pid };
		});
		productVariantsByCoord.set(dep.coordKey, entries);
	}
	const dynamicByKey = new Map();

	// One vulnerability per CVE, listing every affected product id.
	const byCve = new Map();
	// An advisory beyond the detail limit on every product it affects keeps its identity,
	// score and product status, not its texts and evidence notes (lib/reports/detail.js).
	const beyond = require('./detail').beyondDetailLimit(cveMatches);
	const detailedIds = new Set((cveMatches || []).filter(m => !beyond.has(m)).map(m => m.cve?.id));
	for (const m of cveMatches || []) {
		const id = m.cve?.id;
		if (!id) continue;
		const compact = !detailedIds.has(id);
		const entries = productVariantsByCoord.get(m.dep?.coordKey) || [];
		let pids = matchingVariants(m, entries, projectInfo.src).map(e => e.pid);
		// A match whose dep isn't in resolvedDeps (e.g. a Snyk-only finding) has no
		// product yet — register it on the fly so the CVE never ends up with an empty
		// known_affected[] (which is schema-invalid: product_status lists need ≥1 item).
		if (!pids.length && m.dep && m.dep.coordKey) {
			const key = `${m.dep.coordKey}\0${m.dep.version}\0${m.dep.manifestPaths?.[0] || ""}`;
			let pid = dynamicByKey.get(key);
			if (!pid) {
				pid = `PROD-${n++}`;
				dynamicByKey.set(key, pid);
				const purl = purlFor(m.dep);
				full_product_names.push({
					product_id: pid,
					name: humanName(m.dep),
					...(purl ? { product_identification_helper: { purl } } : {}),
				});
			}
			pids = [pid];
		}
		let v = byCve.get(id);
		if (!v) {
			const cve = m.cve;
			const risk=require('../findings/risk-evidence'),scoreSafe=!risk.relatedRisk(cve,'scoreSource'),severitySafe=!risk.relatedRisk(cve,'severitySource'),kevRelated=risk.relatedSignal(cve,'kev'),epssRelated=risk.relatedSignal(cve,'epss');
			const notes = [];
			const evidence=compact ? {} : risk.evidenceObject(cve);if(Object.keys(evidence).length)notes.push({category:'other',title:'Related risk evidence',text:JSON.stringify(evidence)});
			if (cve.description && !compact) notes.push({ category: "description", text: cve.description, title: "Description" });
			const extras = [];
			if (cve.epssPercentile != null) extras.push(`${epssRelated ? "Related upstream CVE EPSS percentile" : "EPSS percentile"} ${Math.round(cve.epssPercentile * 100)}%`);
			if (cve.kev) extras.push(`${kevRelated ? "Related upstream CVE in CISA KEV" : "CISA KEV (known exploited)"}${cve.kevDueDate ? `, remediate by ${cve.kevDueDate}` : ""}`);
			if (euvdExploited(cve)) extras.push(`ENISA EUVD (exploited${cve.euvd.exploitedSince ? ` since ${cve.euvd.exploitedSince}` : ""})`);
			if (cve.priority?.band) extras.push(`vigievuln priority: ${cve.priority.band}${cve.priority.score != null ? ` (${cve.priority.score}/100)` : ""}`);
			if (extras.length) notes.push({ category: "other", text: extras.join("; "), title: "Prioritization" });

			const v3ver = cvssV3Version(cve.cvssVersion);
			const scores = (scoreSafe && v3ver && cve.score != null) ? [{
				cvss_v3: {
					version: v3ver,
					baseScore: cve.score,
					baseSeverity: cvssV3Severity(severitySafe ? cve.severity : null, cve.score),
					// Only carry the vector when it actually IS a v3 vector — a v4 (or
					// mismatched) vector string fails the v3 schema's vectorString pattern.
					...((cve.cvssVector && /^CVSS:3\.[01]\//.test(cve.cvssVector)) ? { vectorString: cve.cvssVector } : {}),
				},
				products: [],
			}] : [];

			v = {
				...(id.startsWith("CVE-") ? { cve: id } : {
					ids: [{ system_name: String(m.source || "").includes("wordfence-v3") ? "Wordfence" :
						String(m.source || "").includes("drupal-security-advisories") ? "Drupal Security Advisory" : "Advisory",
						text: String(m.source || "").includes("wordfence-v3") && id.startsWith("WF-") ? id.slice(3) : id }],
				}),
				...(notes.length ? { notes } : {}),
				product_status: { known_affected: [] },
				...(scores.length ? { scores } : {}),
				...(cve.kev && !kevRelated ? { flags: [{ label: "exploited", product_ids: [] }] } : {}),
				...(europeanReferences(cve).length ? { references: europeanReferences(cve).map(r => ({ category: "external", summary: r.title ? `${r.source} ${r.id} — ${r.title}` : `${r.source} ${r.id}`, url: r.url })) } : {}),
			};
			byCve.set(id, v);
		}
		const relatedEvidence=compact ? {} : require('../findings/risk-evidence').evidenceObject(m.cve);
		if(Object.keys(relatedEvidence).length){const text=JSON.stringify(relatedEvidence);v.notes ||= [];if(!v.notes.some(n=>n.title==='Related risk evidence' && n.text===text))v.notes.push({category:'other',title:'Related risk evidence',text});}
		if(m.cve.historicalEvidence && !compact){const text=JSON.stringify({products:pids,evidence:m.cve.historicalEvidence});v.notes ||= [];if(!v.notes.some(n=>n.title==='Historical advisory evidence'&&n.text===text))v.notes.push({category:'other',title:'Historical advisory evidence',text});}
		for(const evidence of compact ? [] : require('../findings/applicability-evidence').applicabilityEvidence(m.cve)){const text=JSON.stringify({products:pids,...evidence});v.notes ||= [];if(!v.notes.some(n=>n.title==='Applicability evidence'&&n.text===text))v.notes.push({category:'other',title:'Applicability evidence',text});}
		if(m.cve.vendorEvidence && !compact){const text=JSON.stringify({products:pids,evidence:m.cve.vendorEvidence});v.notes ||= [];if(!v.notes.some(n=>n.title==='Vendor advisory evidence'&&n.text===text))v.notes.push({category:'other',title:'Vendor advisory evidence',text});}
		if (id.startsWith("CVE-") && m.advisoryId) {
			const system_name = String(m.source || "").includes("wordfence-v3") ? "Wordfence" :
				String(m.source || "").includes("drupal-security-advisories") ? "Drupal Security Advisory" : "Advisory";
			if (!(v.ids || []).some(item => item.system_name === system_name && item.text === m.advisoryId))
				v.ids = [...(v.ids || []), { system_name, text: m.advisoryId }];
		}
		// Accepted risk remains affected. Only an explicit scoped VEX assertion
		// may mark a product fixed/not affected.
		const status = m.suppressed && ["fixed", "known_not_affected"].includes(m.suppressionStatus)
			? m.suppressionStatus : "known_affected";
		if (m.suppressed) {
			v.notes ||= [];
			v.notes.push({ category: "other", title: "VigieVuln triage", text: JSON.stringify({
				product_ids: pids, suppressed: true, reason: m.suppressedReason || "ignored", status,
			}) });
		}
		v.product_status[status] ||= [];
		for (const pid of pids) if (pid && !v.product_status[status].includes(pid)) {
			v.product_status[status].push(pid);
			if (v.scores?.[0] && !v.scores[0].products.includes(pid)) v.scores[0].products.push(pid);
			if (v.flags?.[0] && !v.flags[0].product_ids.includes(pid)) v.flags[0].product_ids.push(pid);
		}
	}

	for (const v of byCve.values()) {
		const statuses = v.product_status;
		const affected = new Set(statuses.known_affected || []);
		// Contradictory assertions cannot clear a product; affected wins regardless
		// of input order. Different clearance statuses are also contradictory.
		for (const pid of statuses.fixed || [])
			if ((statuses.known_not_affected || []).includes(pid)) affected.add(pid);
		statuses.known_affected = [...affected];
		for (const status of ["fixed", "known_not_affected"])
			if (statuses[status]) statuses[status] = statuses[status].filter(pid => !affected.has(pid));
		for (const status of Object.keys(statuses)) if (!statuses[status].length) delete statuses[status];
		if (v.flags) {
			v.flags = v.flags.map(flag => ({ ...flag, product_ids: flag.product_ids.filter(pid => affected.has(pid)) }))
				.filter(flag => flag.product_ids.length);
			if (!v.flags.length) delete v.flags;
		}
	}
	return {
		document: {
			category: "csaf_vex",
			csaf_version: "2.0",
			title: `Vulnerability disclosure (VEX) — ${projectInfo.name || "project"}`,
			publisher: {
				category: "vendor",
				name: "VigieVuln",
				namespace: "https://github.com/9pings/VigieVuln",
			},
			tracking: {
				id: `vigievuln-${(projectInfo.name || "project").replace(/[^A-Za-z0-9._-]/g, "-")}-${String(now).slice(0, 10)}`,
				status: "final",
				version: "1",
				generator: { engine: { name: "VigieVuln", version: String(toolVersion) } },
				initial_release_date: now,
				current_release_date: now,
				revision_history: [{ number: "1", date: now, summary: "Initial automated VEX from vigievuln scan" }],
			},
		},
		product_tree: { full_product_names },
		// Drop any vulnerability that ended up with zero affected products (e.g. a
		// match with no usable dep) — an empty product_status is schema-invalid.
		vulnerabilities: [...byCve.values()].filter(v => Object.keys(v.product_status).length > 0),
	};
}

function writeCsaf(resolvedDeps, cveMatches, outputPath, opts = {}) {
	const doc = buildCsaf(resolvedDeps, cveMatches, opts);
	fs.writeFileSync(outputPath, JSON.stringify(doc, null, 2) + "\n");
	return doc;
}

module.exports = { buildCsaf, writeCsaf };
