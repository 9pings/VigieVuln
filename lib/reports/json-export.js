/**
 * lib/reports/json-export.js — emit a single machine-readable findings document.
 *
 * Unlike the CycloneDX SBOM (component-centric) or CSAF VEX (status-centric),
 * this is vigievuln's own flat findings format: every chapter (CVE, EOL,
 * obsolete, outdated, licenses, vendored) in one JSON, easy to diff between
 * audits and post-process. buildFindings is pure; writeFindings writes it.
 *
 * @author: N.BRAUN
 * @email: pp9ping@gmail.com
 */
const fs = require("fs");
const path = require("node:path");
const { purlFor } = require("../inventory/purl");
const { summarizeFindings, uniqueFindings } = require("../findings/summary");
const { europeanReferences, euvdExploited } = require("../findings/eu-refs");

// Reports are shareable artifacts. Keep locations relative to the project,
// without rewriting advisory evidence, URLs, stable IDs or the input payload.
function portableLocations(doc, source, sourceArchive) {
	if (typeof source !== "string" || source.startsWith("(")) return doc;
	const paths = path.win32.isAbsolute(source) && !path.posix.isAbsolute(source) ? path.win32 : path.posix;
	if (!paths.isAbsolute(source)) return doc;
	const normalized = paths.normalize(source);
	const volumeRoot = paths.parse(normalized).root;
	const root = normalized === volumeRoot ? volumeRoot : normalized.replace(/[\\/]+$/, "");
	const locationKeys = new Set(["src", "path", "file", "root", "manifestPath", "manifestPaths", "pomPath", "pomPaths",
		"archive", "dir", "location", "ignoreFile", "vexFile"]);
	const relative = value => {
		if (!paths.isAbsolute(value)) return value;
		const rel = paths.relative(root, value);
		return rel === ".." || rel.startsWith(`..${paths.sep}`) || paths.isAbsolute(rel)
			? `[external]/${paths.basename(value)}` : (rel || ".").split(paths.sep).join("/");
	};
	const walk = (value, key, warning = false) => {
		if (typeof value === "string") {
			if (locationKeys.has(key)) return relative(value);
			if (warning && key === "message") {
				const escape = text => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
				const prefix = root.endsWith(paths.sep) ? root : root + paths.sep;
				return value.split(/((?:https?:)?\/\/[^\s"'<>]+)/gi).map((part, index) => {
					if (index % 2) return part; // keep whole URLs, including query paths
					for (const p of new Set([prefix, prefix.replace(/\\/g, "/")])) {
						// A filesystem path starts at a text boundary, never inside a URL.
						// In particular source=/ must not strip slashes from https://...
						// or from a protocol-relative //host/path reference.
						part = part.replace(new RegExp(`(^|[\\s'"(=])${escape(p)}${p === "/" ? "(?!/)" : ""}(?=[^\\s'"),:;])`, "g"), "$1");
					}
					return part.replace(new RegExp(`(^|[\\s'"(=])${escape(root)}(?=$|[\\s'"),:;])`, "g"), "$1.");
				}).join("");
			}
			return value;
		}
		if (Array.isArray(value)) return value.map(v => walk(v, key, warning));
		if (value && typeof value === "object" && (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null)) return Object.fromEntries(Object.entries(value)
			.map(([k, v]) => [k, walk(v, k, warning || k === "warnings")]));
		return value;
	};
	const out = walk(doc);
	out.project.src = sourceArchive ? paths.basename(sourceArchive) : paths.basename(root) || ".";
	return out;
}

function coordOf(dep) {
	const ns = dep.namespace || dep.groupId || "";
	const name = dep.name || dep.artifactId;
	if (dep.ecosystem === "maven" && ns) return `${ns}:${name}`;
	if (dep.ecosystem === "composer" && ns) return `${ns}/${name}`;
	return name;
}

/** Every dependency path of a transitive package, the one the scan retained first. */
function dependencyChains(dep) {
	// npm: the chains of THIS version, not of another one of the same name (lib/codecs/npm/chains.js).
	if (dep.ecosystem === 'npm' && dep.versionViaPaths) return dep.versionViaPaths[dep.version] || [];
	const seen = new Set();
	return [dep.via, ...(dep.viaPaths || [])].filter(p => Array.isArray(p) && p.length && !seen.has(JSON.stringify(p)) && seen.add(JSON.stringify(p)));
}

/** One version in several lockfiles that declare it or bring it differently: what each of them says. */
function chainsByManifest(dep, all) {
	const relations = Object.entries(dep.ecosystem === 'npm' && dep.versionManifestRelations?.[dep.version] || {});
	const by = relations.map(([manifestPath, relation]) => ({ manifestPath, relation, viaPaths: relation === 'direct' ? [] : dep.versionManifestChains?.[dep.version]?.[manifestPath] || [] }));
	return by.length > 1 && by.some(x => x.relation !== by[0].relation || x.viaPaths.length !== all.length) ? by : null;
}

function depBrief(dep) {
	const chains = dependencyChains(dep), byManifest = chainsByManifest(dep, chains);
	const managerRelation = require('./model/attribution').declaredRelation(dep);
	return {
		ecosystem: dep.ecosystem,
		coord: coordOf(dep),
		version: dep.version || null,
		scope: dep.scope || null,
		isDev: !!dep.isDev,
		provenance: dep.provenance || "manifest",
		...(managerRelation ? { managerRelation } : {}),
		...(byManifest ? { manifestChains: byManifest } : {}),
		purl: purlFor(dep),
		...(dep.ecosystem === 'cargo' ? { cargoSource: dep.cargoSource, cargoCommit: dep.cargoCommit, cargoPackages: dep.cargoPackages, cargoDeclarations: dep.cargoDeclarations, via: dep.via || [], viaPaths: dep.viaPaths || [] }
			: chains.length ? { viaPaths: chains } : {}),
		manifestPaths: dep.manifestPaths || dep.pomPaths || [],
		// When the version was backfilled from an import/platform BOM, record which BOM
		// supplied it — { via: "bom", bom: "g:a:v" } — so the finding is traceable.
		versionSource: dep.versionSource || null,
		binaryEvidence: dep.binaryEvidence || null,
		installEvidence: dep.installEvidence || null,
		sbomEvidence: dep.sbomEvidence || null,
		artifactTargetId: dep.artifactTargetId || null,
		...(dep.cmsComponent ? {cmsComponent:dep.cmsComponent} : {}),
		...(dep.systemSection ? {systemSection:dep.systemSection,systemApplicationIds:dep.systemApplicationIds || []} : {}),
		...(dep.artifactTargetId ? {imageProduct:require('../artifacts/image-products').describe(dep),imageRole:dep.imageRole || null,imageSource:require('../artifacts/component-scope').imageComponentSource(dep)} : {}),
		artifactPath: dep.artifactPath || null,
		packageType: dep.packageType || null,
		manager: dep.manager || null,
		distribution: dep.distribution || null,
		sourceName: dep.sourceName || null,
		sourceVersion: dep.sourceVersion || null,
		packageMetadata: dep.packageMetadata || null,
		packageOrigin: dep.packageOrigin || null,
		osPackageOwners: dep.osPackageOwners || [],
	};
}

/**
 * Each text is exported once per finding. The evidence blocks used to repeat it: the
 * single NVD record already summarised by nvdEvidence, the description again in the NVD
 * and EUVD blocks, the EUVD details again under cveEvidence. On a package with thousands
 * of advisories (a kernel) this more than doubled the document.
 */
function slimEvidence(c) {
	const same = (a, b) => !!a && !!b && JSON.stringify(a) === JSON.stringify(b);
	const text = value => String(value || "").replace(/\s+/g, " ").trim();
	const own = text(c.description);
	// Sources reflow the same text; one contained in the finding's own description adds nothing.
	const repeats = value => { const other = text(value); return !!other && !!own && (own === other || own.includes(other)); };
	const withoutDescription = block => {
		if (!block || !block.description || !repeats(block.description)) return block;
		const { description, ...rest } = block;
		return rest;
	};
	let nvdEvidence = c.nvdEvidence || null;
	if (nvdEvidence) {
		nvdEvidence = withoutDescription({ ...nvdEvidence });
		if (Array.isArray(nvdEvidence.records)) {
			if (nvdEvidence.records.length === 1 && nvdEvidence.records[0]?.id === nvdEvidence.id) delete nvdEvidence.records;
			else nvdEvidence.records = nvdEvidence.records.map(r => r?.id === nvdEvidence.id ? { id: r.id, relationship: r.relationship } : withoutDescription(r));
		}
	}
	const cveEvidence = (c.cveEvidence || []).map(e => {
		if (!e) return e;
		let out = e;
		// CERT-FR notices are listed once for the document (certfrAdvisories); evidence keeps their references.
		if (Array.isArray(out.certfr)) out = { ...out, certfr: out.certfr.map(a => a?.ref || a) };
		if (!out.euvdDetails) return out;
		if (same(out.euvdDetails, c.euvdDetails)) { const { euvdDetails, ...rest } = out; return rest; }
		return { ...out, euvdDetails: withoutDescription(out.euvdDetails) };
	});
	return { nvdEvidence, cveEvidence, euvdDetails: withoutDescription(c.euvdDetails || null),
		summary: c.summary && repeats(c.summary) ? null : c.summary || null };
}

// An advisory detailed on another package of the same source (lib/reports/detail.js): the finding keeps what identifies and rates it (ids,
// component, severity, score, fix, exploitation signals, distribution evidence), not the texts.
const COMPACT_OMITTED = { summary: null, description: null, references: [], relatedAdvisories: [], applicabilityEvidence: [],
	cveEvidence: [], nvdEvidence: null, nvdRecordEvidence: null, euvdDetails: null };

// A compact entry has the same keys as a detailed one, so a consumer of fad-findings/1 reads
// both the same way; only the advisory texts and evidence are emptied.
function cveFinding(m, compact = false) {
	const finding = detailedFinding(m);
	return compact ? { ...finding, ...COMPACT_OMITTED, detail: "compact" } : finding;
}

function detailedFinding(m) {
	const c = m.cve;
	const slim = slimEvidence(c);
	return {
		id: c.id,
		aliases: c.aliases || [],
		upstream: c.upstream || [],
		// CVEs an erratum lists that the distribution's per-CVE records do not state for this package and release.
		...(c.upstreamOmitted?.length ? {upstreamOmitted:c.upstreamOmitted} : {}),
		related: c.related || [],
		advisorySource: c.advisorySource || null,
		...(c.sourceAdvisoryId ? {sourceAdvisoryId:c.sourceAdvisoryId} : {}),
		...(c.distributionUrgency ? {distributionUrgency:c.distributionUrgency} : {}),
		...(c.distributionStatus ? {distributionStatus:c.distributionStatus} : {}),
		// The fix is in another package of the same software (Wolfi streams) or only in later branches (end-of-life Alpine).
		...(c.renamedPackageFix ? {renamedPackageFix:c.renamedPackageFix} : {}),
		...(c.laterBranchFix ? {laterBranchFix:c.laterBranchFix} : {}),
		historicalEvidence: c.historicalEvidence || null,
		applicabilityEvidence: require('../findings/applicability-evidence').applicabilityEvidence(c),
		vendorEvidence: c.vendorEvidence || null,
		publisherEvidence: c.publisherEvidence || null,
		summary: slim.summary,
		published: c.published || null,
		modified: c.modified || null,
		description: c.description || null,
		copyrightNotice: c.copyrightNotice || null,
		references: [...new Set([...(c.osvRefs || []),...(c.references || [])].map(r => typeof r==='string'?r:r?.url).filter(u => {try{const parsed=new URL(u);return ['http:','https:'].includes(parsed.protocol)&&!parsed.username&&!parsed.password;}catch{return false;}}))],
		relatedAdvisories: Array.isArray(c.relatedAdvisories) ? c.relatedAdvisories : [],
		findingId: m.findingId || null,
		applicationIds: m.applicationIds || [],
		applicationExposures: m.applicationExposures || [],
		ownerComponentIds: m.ownerComponentIds || [],
		applicationRelation: m.applicationRelation || null,
		attributionStatus: m.attributionStatus || null,
		dependencyPaths: m.dependencyPaths || [],
		severity: c.severity || "UNKNOWN",
		severityOriginal: c.severityOriginal || null,
		severityScheme: c.severityScheme || null,
		severitySource: c.severitySource || null,
		descriptionSource: c.descriptionSource || null,
		scoreSource: c.scoreSource || null,
		riskEvidence: c.riskEvidence || null,
		cveEvidence: slim.cveEvidence,
		kevEvidence: c.kevEvidence || null,
		epssEvidence: c.epssEvidence || null,
		cvss: c.score ?? null,
		cvssVector: c.cvssVector || null,
		epss: c.epssScore ?? null,
		epssPercentile: c.epssPercentile ?? null,
		kev: !!c.kev,
		kevDueDate: c.kevDueDate || null,
		// What CISA names as exploited, in its own words; never compared with the package.
		kevVendor: c.kevVendor || null,
		kevProduct: c.kevProduct || null,
		kevName: c.kevName || null,
		euvd: c.euvd?.id || null,
		euvdExploited: euvdExploited(c),
		euvdExploitedSince: c.euvd?.exploitedSince || null,
		gcve: c.gcve || null,
		gcveSource: c.gcveSource || null,
		gcveRecordType: c.gcveRecordType || null,
		gcveRelationships: c.gcveRelationships || [],
		certfr: (c.certfr || []).map(a => a.ref),
		priority: c.priority ? { band: c.priority.band, score: c.priority.score } : null,
		cwes: c.cwes || [],
		nvdEvidence: slim.nvdEvidence,
		nvdRecordEvidence: c.nvdRecordEvidence || null,
		euvdDetails: slim.euvdDetails,
		fixVersion: c.fixVersion || null,
		...(c.fixVersion && c.fixEvidence ? { fixEvidence: c.fixEvidence } : {}),
		...(c.fixVersion ? { fixScope: 'advisory', packageFixVerified: false } : {}),
		...(c.fixConflict ? { fixConflict: c.fixConflict, fixCandidates: c._fixCandidates || [] } : {}),
		// What the advisories say of the package's published versions: the last of the installed branch, and the last of all.
		...(c.branchRelease ? { branchRelease: c.branchRelease } : {}),
		...(c.latestRelease ? { latestRelease: c.latestRelease } : {}),
		// No fix under this name: the packages that replaced it, with their last version.
		...(!c.fixVersion && c.successor?.length ? { successor: c.successor } : {}),
		...(!c.fixVersion && c.affectedThrough?.length ? { affectedThrough: c.affectedThrough } : {}),
		source: m.source || "cache",
		...(Array.isArray(c.affectedProviders) && c.affectedProviders.length ? { affectedProviders: c.affectedProviders } : {}),
		confidence: m.confidence || null,
		malicious: !!m.malicious,
		cpeFiltered: !!m.cpeFiltered,
		suppressed: !!m.suppressed,
		suppressedReason: m.suppressedReason || null,
		suppressionStatus: m.suppressionStatus || null,
		dep: depBrief(m.dep),
	};
}

/**
 * Build the findings document.
 * payload: { cveMatches, retireMatches, eolResults, obsoleteResults,
 *            outdatedResults, licenseResults, resolvedDeps, projectInfo, toolVersion }
 */
function buildFindings(payload = {}) {
	const {
		cveMatches = [], retireMatches = [], vendoredJsInventory = [], certFindings = [], hiddenText = null, eolResults = [], obsoleteResults = [],
		outdatedResults = [], licenseResults = null, resolvedDeps, projectInfo = {}, toolVersion = "0",
		typosquats = [], excludedDirs = [], diff = null,
		applications = [], applicationInventory = [], applicationRelations = [],
	} = payload;
	// Every warning and every check left open carries its kind: 'failure' (VigieVuln or a source it
	// needed failed: the report is incomplete) or 'limit' (what the input or the sources leave open,
	// information on what was assessed). See lib/scan/reliability.js.
	const reliability = require("../scan/reliability");
	const warnings = reliability.classifyWarnings(payload.warnings || []);
	const withKind = checks => (checks || []).map(c => { const kind = reliability.checkKind(c); return kind && c.kind !== kind ? { ...c, kind } : c; });
	const coverage = withKind(payload.coverage);

	const { buildInventory } = require("../inventory/unmanaged");
	const systems = new Set((projectInfo.artifacts || []).filter(a=>a.metadata?.systemApplications).map(a=>a.id));
	const sourceDep = dep => !dep?.artifactTargetId || systems.has(dep.artifactTargetId);
	const sourceDeps = new Map([...(resolvedDeps || [])].filter(([, dep]) => sourceDep(dep)));
	const unmanaged = buildInventory(sourceDeps);

	const { buildEmbeddedInventory } = require("../inventory/embedded");
	const embeddedMatches = cveMatches.filter(m => sourceDep(m.dep) && m.dep?.provenance === "embedded");
	const embedded = buildEmbeddedInventory(sourceDeps, embeddedMatches);

	const uniqueCveMatches = uniqueFindings(cveMatches);
	const findingSummary = summarizeFindings(uniqueCveMatches, { artifacts: projectInfo.artifacts || [] });
	// Count diagnostic signals as well as incomplete application capabilities.
	// Several signals can describe the same gap; this is not a count of sources.
	const applicationCoverageIncomplete = coverage.filter(c => c.affectsCompleteness !== false && c.kind === reliability.FAILURE).length;
	const classifiedNotices = require('./notices').partitionReportNotices(warnings);
	const provenance = projectInfo.provenance || payload.provenance || null;
	const reportProvenance = classifiedNotices.notices.length || classifiedNotices.freshness.length ? { ...(provenance || {}),
		notices: reliability.classifyWarnings([...(provenance?.notices || []), ...classifiedNotices.notices]),
		freshnessNotices: [...(provenance?.freshnessNotices || []), ...classifiedNotices.freshness] }
		: provenance?.notices?.length ? { ...provenance, notices: reliability.classifyWarnings(provenance.notices) } : provenance;
	// Limits are counted apart, as what was assessed; they never count as incomplete coverage.
	const coverageWarningTypes = new Set(["source-unavailable", "source-stale", "packagist-advisory-data-unknown", "dependency-coverage", "osv-coverage", "go-coverage", "unresolved-versions", "no-lockfile", "parse-error", "missing-include", "local-replace", "private-libs"]);
	const coverageWarnings = classifiedNotices.warnings.filter(w => w.affectsCompleteness !== false && w.kind !== reliability.LIMIT && (coverageWarningTypes.has(w.type) || reliability.isBlocking(w))).length;
	const assessmentLimits = warnings.filter(w => w.kind === reliability.LIMIT).length;
	const artifactCoverageIncomplete = (projectInfo.artifacts || []).flatMap(a => a.coverage || []).filter(c => c.affectsCompleteness !== false && reliability.checkKind(c) === reliability.FAILURE).length;

	const compactFindings = require("./detail").beyondDetailLimit(uniqueCveMatches);
	// Decision view of each assessed system (lib/findings/system-summary.js) and, per finding, its
	// source package, the gesture that closes it, its kernel role and the tracker's own context.
	const systemView = projectInfo.artifacts ? require("../findings/system-summary").systemSummary(payload) : null;
	const { distributionContext } = require("../findings/distribution-context");
	const findingContext = m => {
		const system = systemView?.finding(m), context = distributionContext(m.cve);
		return { ...(system ? { sourcePackage: system.sourcePackage, remediationGesture: system.gesture, ...(system.kernel ? { kernel: system.kernel } : {}) } : {}),
			...(context ? { distributionContext: context } : {}) };
	};
	const certfrNotices = new Map();
	for (const m of uniqueCveMatches) for (const notice of [...(m.cve?.certfr || []), ...(m.cve?.cveEvidence || []).flatMap(e => e?.certfr || [])])
		if (notice?.ref && !certfrNotices.has(notice.ref)) { const { ref, ...rest } = notice; certfrNotices.set(ref, rest); }
	const certfrAdvisories = certfrNotices.size ? Object.fromEntries([...certfrNotices].sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0)) : null;

	const eolEntry = e => ({
		product: e.product, productSlug: e.productSlug || null, via: e.via || null, viaKey: e.viaKey || null,
		eol: e.eol,
		// For a dead cycle `latest` is the MIGRATION TARGET, not the branch's final patch;
		// `supportedCycle` names the cycle it comes from. A machine consumer needs the
		// version to move to, which is the whole point of the finding.
		latest: e.latest || null, supportedCycle: e.supportedCycle || null,
		// Lifecycle level: "eol" (no fixes at all) | "unsupported" (bug-fix support ended,
		// security fixes still provided — only present with --eol-support).
		status: e.status || "eol",
		supportPhase: e.status === "unsupported" ? "security-only" : e.status === "supported" ? "supported" : "end-of-life",
		securitySupportUntil: typeof e.eol === "string" && /^\d{4}-\d{2}-\d{2}$/.test(e.eol) ? e.eol : null,
		cycle: e.cycle || null,
		support: e.support ?? null,
		// Paid support beyond the OSS end of life: a future date, "true" (offered, no date), or null.
		extendedSupport: e.extendedSupport || null,
		// The last PUBLIC release of the cycle; the build of THIS branch every CVE found needs
		// ({fixed}|{after}, cves, withBound); the newest vendor build when a vendor repository
		// is configured ({version, meetsBranchFix}).
		cycleLatest: e.cycleLatest || null,
		branchFix: e.branchFix || null,
		latestCommercial: e.latestCommercial || null,
		// What established the cycle or bounds the choice of a version, in a sentence.
		notes: e.notes || null,
		// Grouped framework finding (one row per framework/manifest/cycle): the anchor that
		// determined the cycle + every component at that cycle.
		anchor: e.anchor || null,
		components: e.components || null,
		dep: depBrief(e.dep),
	});

	return portableLocations({
		schema: "fad-findings/1",
		remediation: require("../findings/remediation-plan").remediationPlan(payload),
		tool: { name: "VigieVuln", version: String(toolVersion) },
		generatedAt: projectInfo.generatedAt || null,
		disclaimer: require('./notices').DISCLAIMER,
		project: { name: projectInfo.name || null, src: projectInfo.src || null },
		...(projectInfo.artifacts ? { artifacts: require('../artifacts/report-inventory').reportArtifacts(projectInfo.artifacts.map(a => a.coverage ? { ...a, coverage: withKind(a.coverage) } : a),cveMatches) } : {}),
		...(projectInfo.imageReferences?.length ? { imageReferences: projectInfo.imageReferences } : {}),
		// Scan-provenance manifest (data-source freshness + run configuration) for a
		// reproducible/defensible audit. Null if the caller didn't supply one.
		provenance: reportProvenance,
		summary: {
			dependencies: resolvedDeps?.size ?? null,
			// total: per (vulnerability, source package) for a distribution's packages; occurrences: every binary package.
			cve: { ...findingSummary.bySeverity, kev: findingSummary.kev, total: findingSummary.total, occurrences: findingSummary.occurrences, distinctAdvisories: findingSummary.distinctAdvisories,
				...(compactFindings.size ? { compact: compactFindings.size } : {}),
				// Findings of development dependencies (npm dev, Bundler development/test groups); counted in total.
				development: uniqueCveMatches.filter(m => m.dep?.isDev && !m.suppressed && !m.cpeFiltered).length },
			// One entry per assessed system: state (end-of-life kept apart from no known vulnerability),
			// counts by (vulnerability, source package), the gesture that closes each, the running kernel.
			...(systemView ? { systems: systemView.systems } : {}),
			eol: eolResults.length,
			unsupported: eolResults.filter(e => e.status === "unsupported").length,
			obsolete: obsoleteResults.length,
			outdated: outdatedResults.length,
			licensesFlagged: licenseResults?.flagged?.length || 0,
			vendored: retireMatches.length,
			unmanaged: unmanaged.length,
			unmanagedContentMismatch: unmanaged.filter(u => u.contentMismatch).length,
			embedded: embedded.length,
			vendoredJs: vendoredJsInventory.length,
			certificates: certFindings.length,
			certPrivateKeys: certFindings.filter(c => c.kind === "private-key").length,
			hiddenTextFiles: hiddenText?.findings?.length || 0,
			suppressed: uniqueCveMatches.filter(m => m.suppressed).length,
			malicious: uniqueCveMatches.filter(m => m.malicious && !m.suppressed).length,
			typosquat: typosquats.length,
			excludedDirs: excludedDirs.length,
			applications: applications.length,
			applicationComponents: applicationInventory.length,
			applicationCoverageIncomplete,
			coverageWarnings,
			...(projectInfo.artifacts ? { artifacts: projectInfo.artifacts.length, artifactCoverageIncomplete } : {}),
			// Complete when every unit to check was checked (lib/freshness/verification.js); scanReliable is the
			// name of 1.5, kept one minor version.
			complete: projectInfo.verification ? projectInfo.verification.state === 'complete' : !warnings.some(reliability.isBlocking),
			scanReliable: projectInfo.verification ? projectInfo.verification.state === 'complete' : !warnings.some(reliability.isBlocking),
			coverageIncomplete: applicationCoverageIncomplete + coverageWarnings + artifactCoverageIncomplete,
			assessmentLimits,
		},
		findingSummary,
		cve: uniqueCveMatches.map(m => ({ ...cveFinding(m, compactFindings.has(m)), ...findingContext(m) })),
		// Each CERT-FR notice once; findings and their evidence cite it by reference.
		...(certfrAdvisories ? { certfrAdvisories } : {}),
		vendored: retireMatches.map(m => cveFinding(m)),
		eol: eolResults.map(eolEntry),
		// End-of-life dates within 90 days of components not reported at end of life (still supported, or
		// security-only support without --eol-support): what a watch warns about in advance (eol-soon).
		...(payload.eolUpcoming?.length ? { eolUpcoming: payload.eolUpcoming.map(eolEntry) } : {}),
		obsolete: obsoleteResults.map(o => ({ reason: o.reason || null, replacement: o.replacement || null, source: o.source || null, dep: depBrief(o.dep) })),
		outdated: outdatedResults.map(o => ({ latest: o.latest, ...(o.atLeast ? { atLeast: o.atLeast } : {}), releaseDate: o.releaseDate || null, dep: depBrief(o.dep) })),
		licenses: (licenseResults?.assessed || []).map(e => ({ category: e.category, licenses: e.ids.concat(e.raw), source: e.source || null, dep: depBrief(e.dep) })),
		unmanaged,
		embedded,
		vendoredJs: vendoredJsInventory,
		certificates: certFindings,
		// Runs of invisible characters in text files; null when the check did not run.
		hiddenText: hiddenText ? { examined: hiddenText.examined, findings: hiddenText.findings || [], notExamined: hiddenText.notExamined || [] } : null,
		typosquat: typosquats,
		applications,
		applicationInventory,
		applicationRelations,
		coverage,
		// When each package/version was last checked, by which source; the oldest check (lib/scan/freshness.js).
		freshness: projectInfo.freshness || null,
		// Which units were checked, by which source and when; whether the report is complete (lib/freshness/verification.js).
		...(projectInfo.verification ? { verification: projectInfo.verification } : {}),
		warnings: classifiedNotices.warnings,
		excludedDirs,
		// The dependency descriptors the scan read, with the direct dependencies each declares.
		descriptors: projectInfo.src === '(artifact inventory)' ? [] : require('./model/extras').descriptors(resolvedDeps, payload.parsedManifests, p => p),
		// Differential audit vs a --baseline document (summary + per-category deltas).
		// Null when no baseline was provided.
		diff: diff || null,
	}, projectInfo.src, projectInfo.sourceArchive);
}

function writeFindings(payload, outputPath) {
	const doc = buildFindings(payload);
	fs.writeFileSync(outputPath, JSON.stringify(doc) + "\n");
	return doc;
}

module.exports = { COMPACT_OMITTED, buildFindings, writeFindings };
