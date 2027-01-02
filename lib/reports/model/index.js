'use strict';
/**
 * lib/reports/model — fad-findings/1 documents → the report model (vigievuln-report-model/1).
 *
 * One report can hold several scan documents (a source scan, image scans…). Every target
 * keeps its lane ("source" or "system"): the two are never summed.
 *
 * The model is split in two parts:
 *   core    — what the first screens, the tables and the dispatch need (columnar findings)
 *   details — advisory texts and references, read only when a finding is opened
 */
const crypto = require('node:crypto');
const path = require('node:path').posix;
const { COMPACT_OMITTED } = require('../json-export');
const { localPath, containingRoot, fileKind, findingRelation, managerRelationOf, instanceVersion } = require('./attribution');

const SEV = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'];
const sevIndex = s => { const i = SEV.indexOf(String(s || 'UNKNOWN').toUpperCase()); return i < 0 ? 4 : i; };
const short = (value, n = 10) => crypto.createHash('sha256').update(JSON.stringify(value)).digest('hex').slice(0, n);
// Within this many days an end-of-life date is "soon" (the window of the watch alerts, lib/watch/compare.js EOL_SOON_DAYS).
const EOL_SOON_DAYS = 90;

class Dict {
	constructor() { this.list = []; this.map = new Map(); }
	add(value) {
		if (value == null || value === '') return -1;
		const key = String(value);
		if (!this.map.has(key)) { this.map.set(key, this.list.length); this.list.push(key); }
		return this.map.get(key);
	}
}

const stripEco = (component, eco) => {
	const c = String(component || '');
	return eco && c.startsWith(eco + ':') ? c.slice(eco.length + 1) : c;
};

function ecosystemOf(dep) {
	if (dep.ecosystem === 'system') return dep.packageType || dep.manager || 'system';
	return dep.ecosystem || 'unknown';
}

// What the exposure rules set aside (lib/findings/exposure.js): neither a limit nor a failure. The report says
// them once, translated, beside the counts they explain; the older kernels are a maintenance item.
const SET_ASIDE_TYPES = new Set(['kernel-not-running', 'other-origin', 'distribution-dismissed']);
// The optional enrichments: what they did not add changes nothing to what was checked.
const OPTIONAL_ENRICHMENT = new Set(['euvd-details']);
// "200 of 7605 CVEs consulted; 200 enriched; 5698 unavailable": the counts of the run, before the exposure rules
// set findings aside. A document that recounted them against the counted findings carries countedCves.
// The counts of an optional enrichment recounted against the counted findings, when the scan recorded them.
const countedOf = (doc, collector) => { for (const a of doc.artifacts || []) for (const c of a.coverage || []) if (c.collector === collector && Number.isFinite(c.countedCves)) return { countedCves: c.countedCves, countedEnriched: c.countedEnriched }; return {}; };
const enrichmentNote = c => {
	if (!OPTIONAL_ENRICHMENT.has(c.collector) || !/^\d+ of \d+ CVEs consulted(; \d+ (enriched|unavailable|stale))*$/.test(String(c.reason || ''))) return null;
	return Number.isFinite(c.countedCves) ? `EUVD details are an optional enrichment: ${c.countedEnriched || 0} of the ${c.countedCves} counted CVEs have them; completeness does not depend on them.`
		: 'EUVD details are an optional enrichment, added where saved or available; completeness does not depend on them.';
};
function classifyNotices(doc) {
	// Candidates first, then failures before limits before notes: one message is listed once,
	// under the strongest kind any record gives it.
	const candidates = [], setAside = [];
	for (const w of [...(doc.warnings || []), ...(doc.provenance?.notices || [])]) if (SET_ASIDE_TYPES.has(w.type) && !setAside.some(x => x.message === w.message && x.target === (w.artifactTargetId || null)))
		setAside.push({ type: w.type, message: w.message, target: w.artifactTargetId || null, count: w.count ?? null, findings: w.findings ?? null, ...(Number.isFinite(w.images) ? { images: w.images } : {}) });
	for (const w of (doc.warnings || []).filter(x => !SET_ASIDE_TYPES.has(x.type))) candidates.push({ kind: w.kind || 'note', item: { type: w.type, code: w.code || w.reason || null, message: w.message, target: w.artifactTargetId || null,
		manifest: w.manifestPath || null, application: w.applicationId || null, count: w.count || (w.items ? w.items.length : null), source: w.source || null,
		items: (w.items || []).map(i => i.id || i.reference || i.path || String(i)) } });
	for (const a of doc.artifacts || []) for (const c of a.coverage || []) {
		if (!c.kind || !c.reason) continue;
		const optional = enrichmentNote(c);
		candidates.push({ kind: optional ? 'note' : c.kind, item: { type: 'check', code: c.collector, message: optional || c.reason, target: a.id, source: c.collector, count: c.count || null, items: [] } });
	}
	for (const n of doc.provenance?.notices || []) if (n.kind && !SET_ASIDE_TYPES.has(n.type)) candidates.push({ kind: n.kind, item: { type: n.type, message: n.message, target: null, source: n.source || null, items: [] } });
	for (const l of doc.provenance?.sourceLimitations || []) candidates.push({ kind: 'limit', item: { type: 'source-limitation', message: l.message, target: null, source: l.source || null, items: [] } });
	// An optional enrichment says the same thing on every target, some with one more detail: the fullest wording
	// speaks for the others ("237 requests failed: X; Y" covers "237 requests failed: Y").
	const tail = s => String(s).replace(/^[^:]*: /, '');
	for (const c of candidates) {
		if (c.item.type !== 'check' || !OPTIONAL_ENRICHMENT.has(c.item.code)) continue;
		const fuller = candidates.find(o => o !== c && o.item.type === 'check' && o.item.code === c.item.code && o.kind === c.kind && o.item.message !== c.item.message
			&& o.item.message.length > c.item.message.length && o.item.message.includes(tail(c.item.message)));
		if (fuller) { (fuller.item.covers ||= []).push(c.item.target); c.item.message = fuller.item.message; }
	}
	const out = { failure: [], limit: [], note: [] }, seen = new Map();
	for (const kind of ['failure', 'limit', 'note']) for (const c of candidates) {
		if (c.kind !== kind || !c.item.message) continue;
		const prior = seen.get(c.item.message);
		// One message of several targets (the platforms of one image): listed once, naming every target it concerns.
		if (prior) { if (!prior.items.length && c.item.items.length) prior.items = c.item.items; if (c.item.target && !prior.also.includes(c.item.target) && c.item.target !== prior.target) prior.also.push(c.item.target); continue; }
		c.item.also = [];
		seen.set(c.item.message, c.item); out[kind].push(c.item);
	}
	return { failures: out.failure, limits: out.limit, notes: out.note, setAside: mergeSetAside(setAside) };
}
// A document written before 1.6 has one such note per system: the platforms of one image say the same thing,
// some with other occurrence counts. One line per document, as the scan now writes it (lib/findings/exposure.js),
// when every system sets aside as many CVEs (packages).
const SET_ASIDE_TEXT = {
	'distribution-dismissed': (n, m, x) => `${n} CVE(s) the distribution rates without security impact ("unimportant", "negligible") are not counted (${m} occurrence(s)); --include-minor shows them. ${x?.exploitation === 'not-checked' ? 'A CVE with a published fix is always counted; known exploitation (KEV) was not checked in this run.' : 'A CVE with a published fix, or known to be exploited (KEV), is always counted.'}`,
	'other-origin': (n, m) => `${n} package(s) from another origin (backports, third-party repositories): the distribution's records do not decide their versions; upstream ranges checked where available (${m} occurrence(s) set aside).`,
};
function mergeSetAside(list) {
	const out = [];
	for (const x of list) {
		const prior = SET_ASIDE_TEXT[x.type] && out.find(y => y.type === x.type && y.count === x.count && Number.isFinite(x.count) && Number.isFinite(x.findings));
		if (!prior) { out.push({ ...x }); continue; }
		prior.findings += x.findings; prior.target = null; prior.message = SET_ASIDE_TEXT[x.type](prior.count, prior.findings, prior);
	}
	return out;
}

// CWE titles are not in findings.json: the current report reads them from the CLI's own tables. The model
// reads the same two files (read only) so that the CWE chart and the detail panel can name a weakness.
function defaultCweNames() {
	// Literal require() paths: bun build --compile bundles only what it can name (a computed path is
	// missing from the standalone executable, which then drew raw CWE ids).
	try { return { en: require('../../../data/cwe-names.json'), fr: require('../../../data/cwe-names-fr.json') }; }
	catch { return null; }
}

// What belongs to the advisory record (shared by every component it affects, unless a source
// words it differently for one of them) and what belongs to the occurrence (this package, this
// version, this place). Both are kept whole: the detail panel shows every fact the export carries.
const ADV_KEYS = ['id', 'aliases', 'upstream', 'upstreamOmitted', 'related', 'summary', 'published', 'modified', 'description', 'copyrightNotice', 'references',
	'relatedAdvisories', 'severity', 'severityOriginal', 'severityScheme', 'severitySource', 'descriptionSource', 'scoreSource', 'riskEvidence', 'cveEvidence',
	'kevEvidence', 'epssEvidence', 'cvss', 'cvssVector', 'epss', 'epssPercentile', 'kev', 'kevDueDate', 'kevVendor', 'kevProduct', 'kevName', 'euvd', 'euvdExploited',
	'euvdExploitedSince', 'gcve', 'gcveSource', 'gcveRecordType', 'gcveRelationships', 'certfr', 'priority', 'cwes', 'nvdEvidence', 'nvdRecordEvidence', 'euvdDetails'];
const ADV_SET = new Set(ADV_KEYS);
const empty = v => v == null || v === false || (Array.isArray(v) && !v.length) || (typeof v === 'object' && !Array.isArray(v) && !Object.keys(v).length);
function splitDetail(f, extra) {
	const adv = {}, occ = {};
	for (const [k, v] of Object.entries(f)) { if (empty(v) && k !== 'kev') continue; (ADV_SET.has(k) ? adv : occ)[k] = v; }
	if (extra?.cve && Object.keys(extra.cve).length) adv.x = extra.cve;
	if (extra?.dep && Object.keys(extra.dep).length) occ.x = extra.dep;
	if (extra?.advisoryId) occ.advisoryId = extra.advisoryId;
	return [adv, occ];
}

const GESTURES = ['reboot', 'package-update', 'no-fix', 'not-running'];
const contextLabel = context => { try { return require('../../findings/distribution-context').contextLabel(context) || null; } catch { return null; } };
/**
 * Adapter: the decision view of a system (lib/findings/system-summary.js: summary.systems, and per finding
 * sourcePackage and remediationGesture). A document that has it is rendered as is ('native'); an older one
 * gets the source package of its distribution packages and a gesture from the published fix ('derived').
 */
function decisionSource(doc, options = {}) {
	if (options.decisions === 'native' || options.decisions === 'derived') return options.decisions;
	return Array.isArray(doc.summary?.systems) ? 'native' : 'derived';
}
function findingDecision(f, native) {
	if (native) return { sourcePackage: f.sourcePackage || null, gesture: f.remediationGesture || null };
	const d = f.dep || {};
	if (d.ecosystem !== 'system' || !['dpkg', 'apk', 'rpm'].includes(d.manager)) return { sourcePackage: null, gesture: null };
	return { sourcePackage: d.sourceName || d.coord || null, gesture: f.fixVersion ? 'package-update' : 'no-fix' };
}

/**
 * Adapter: where the plan's end-of-life migrations come from. The remediation model gained a
 * `migration` change type (lib/findings/remediation-plan.js, summary.migrations): a document that has
 * it is rendered as is ('native'); an older document gets one migration per end-of-life entry and
 * target, derived here as the design study did ('derived'). options.migrations forces one or the other.
 */
function migrationSource(doc, options = {}) {
	if (options.migrations === 'native' || options.migrations === 'derived') return options.migrations;
	return doc.remediation?.summary && Object.hasOwn(doc.remediation.summary, 'migrations') ? 'native' : 'derived';
}

/** Everything of a document the report shows outside the findings table: inventories, chapters, scan context. */
function scanAnnex(doc, extras) {
	const { cve, remediation, ...rest } = doc;
	return { ...rest, extras: extras ? { cveDataDate: extras.cveDataDate, modules: extras.modules, descriptors: extras.descriptors, eol: extras.eol, retire: extras.retire, diff: extras.diff, licenses: extras.licenses } : null };
}

// The verification of a document as the report shows it: the statement in both languages (dates localised),
// the table per source, every unit not checked or not checkable.
function verificationModel(v) {
	const { statement, sourceLabel, T } = require('../../freshness/statement');
	const both = f => ({ en: f('en'), fr: f('fr') });
	const why = g => both(lang => { const f = T[lang].cause[g.cause] || T[lang].cause.error; return f(sourceLabel(g.source, lang), g.since ? String(g.since).slice(0, 10) : '?', g.limit || '?'); });
	const text = Object.fromEntries(['en', 'fr'].map(lang => [lang, (s => ({ label: s.label, banner: s.banner, lines: s.lines }))(statement(v, { lang, dates: 'local' }))]));
	return { state: v.state, asOf: v.asOf, preset: v.policy?.preset || null, text,
		coordinates: v.coordinates, exploitation: v.exploitation || null,
		sources: (v.sources || []).map(s => ({ id: s.id, label: { en: sourceLabel(s.id, 'en'), fr: sourceLabel(s.id, 'fr') }, role: s.role, units: s.units, asOf: s.asOf || null, newest: s.newest || null, notAnswered: s.notAnswered || null })),
		unverified: (v.unverified || []).map(g => ({ unit: g.unit, aspect: g.aspect || null, cause: g.cause, why: why(g), source: g.source, scope: g.scope, targets: g.targets || [], count: g.count,
			items: g.items || [] })),
		notCheckable: (v.notCheckable || []).map(n => ({ reason: n.reason, label: both(lang => T[lang].reason[n.reason] || n.reason), unit: n.unit || 'package', count: n.count, items: n.items || [] })),
		targets: v.targets || [] };
}

/**
 * The date of a consulted source a document's provenance table leaves undated: the oldest date its checks record
 * (several checks of one source, each dated: a table written before 1.6 kept a date only when they agreed), else
 * the date the verification gives the source of that name.
 */
function sourceDate(doc, label) {
	const dates = [];
	for (const a of doc.artifacts || []) for (const c of a.coverage || []) {
		if (!['advisories', 'sources'].includes(c.capability) || (c.sourceId || c.source || c.collector || c.ecosystem) !== label) continue;
		const at = typeof c.fetchedAt === 'number' ? c.fetchedAt : Date.parse(c.fetchedAt || '');
		if (Number.isFinite(at) && at > 1) dates.push(at);
	}
	if (dates.length) return new Date(Math.min(...dates)).toISOString();
	return (doc.verification?.sources || []).find(s => s.id === label)?.asOf || null;
}

/**
 * What the exposure rules of a document set aside (lib/findings/exposure.js), for the one line of the synthesis:
 * the older kernel images and the packages of their releases, the packages of another origin, the CVEs the
 * distribution rates without security impact, and the distributions that rate them.
 */
function exposureOf(doc) {
	const out = { kernelImages: 0, kernelPackages: 0, otherOrigin: new Set(), dismissed: new Set(), distributions: new Set() };
	for (const s of doc.summary?.systems || []) {
		out.kernelImages += (s.runningKernel?.notRunningImages || []).length;
		out.kernelPackages += (s.runningKernel?.notRunningPackages || []).length;
	}
	const names = new Map((doc.artifacts || []).map(a => [a.id, a.distribution?.name || null]));
	// The platforms of one image are one image (lib/findings/platforms.js): a package of it counts once.
	const groups = require('../../findings/platforms').platformGroups(doc.artifacts || []), target = id => groups.get(id)?.key || id || '';
	for (const f of doc.cve || []) {
		const status = f.suppressionStatus || '';
		if (/^other-origin/.test(status)) out.otherOrigin.add(JSON.stringify([target(f.dep?.artifactTargetId), f.dep?.sourceName || f.dep?.name || f.dep?.coord]));
		if (status === 'distribution-dismissed') {
			out.dismissed.add(f.id);
			const name = names.get(f.dep?.artifactTargetId);
			if (name) out.distributions.add(String(name).replace(/\s+(GNU\/Linux\b.*|Linux\b.*|\d.*|\(.*)$/, '').trim() || name);
		}
	}
	return { kernelImages: out.kernelImages, kernelPackages: out.kernelPackages, otherOrigin: out.otherOrigin.size, dismissed: out.dismissed.size, distributions: [...out.distributions] };
}

// The command that removes packages, by package manager.
const REMOVE_COMMAND = { dpkg: 'sudo apt purge', rpm: 'sudo dnf remove', apk: 'apk del' };

function buildReportModel(docs, options = {}) {
	if (options.cweNames === undefined) options = { ...options, cweNames: defaultCweNames() };
	const dcd = new Dict(), krd = new Dict(), spd = new Dict(), ssd = new Dict(), comp = new Dict(), ver = new Dict(), eco = new Dict(), loc = new Dict(), fixd = new Dict(), srcd = new Dict();
	const cwe = new Dict(), advCwe = [];
	// Same rules as lib/reports/charts.js: priority band, fix state, where the component comes from.
	const BANDS = ['exploited', 'critical', 'high', 'medium', 'low', 'unknown'];
	const WILL_NOT_FIX = new Set(['will not fix', 'out of support scope', 'fix not planned']), NOT_FIXED_YET = new Set(['affected', 'fix deferred', 'no patch available', 'pending upstream fix']);
	const fixState = f => { if (f.fixVersion || f.renamedPackageFix || !f.laterBranchFix && f.successor?.some(h => h.fixed)) return 0; if (f.laterBranchFix) return f.laterBranchFix.eol ? 2 : 1; if (f.latestRelease?.fixed === false) return 1; if (f.fixConflict) return 3; const st = String(f.distributionStatus?.state || '').toLowerCase();
		return NOT_FIXED_YET.has(st) || (!st && f.dep?.ecosystem === 'system') ? 1 : WILL_NOT_FIX.has(st) ? 2 : 3; };
	const originKind = dep => dep.manager === 'android-apk' ? 2 : dep.ecosystem === 'system' ? 0 : ['binary', 'image-product', 'application'].includes(dep.ecosystem) ? 2 : 1;
	// rowPair: what a target counts once (a CVE and source package of a system); rowLane: what its family counts once,
	// the platforms of one image reference being one image (lib/findings/platforms.js).
	const rowPair = [], rowLane = [];
	// pf: 1 on the row that counts its vulnerability for its target (one per CVE and source package); ss: why a row is
	// set aside (its suppressionStatus, "rule" for a suppression rule of the user), -1 when it is counted.
	const F = { n: 0, fi: [], pf: [], ss: [], sp: [], g: [], dc: [], kr: [], da: [], do: [], b: [], fs: [], ok: [], k: [], a: [], sev: [], cvss: [], epss: [], xp: [], c: [], v: [], e: [], t: [], fx: [], p: [], st: [], rel: [], manager: [], kind: [], loc: [], pub: [], src: [] };
	// Rows of a distribution package (the system's package manager updates them), for the plan only.
	const osRow = [], apkRow = [], findingKeys = new Set();
	let findingCount = 0;
	const findingRecords = []; // by F.fi
	// An action is one work item of one scan: two scans of the same project in a portfolio have the same plan ids.
	const actionIds = new Set();
	const actionId = (id, scanIndex) => { let own = id; for (let k = scanIndex; actionIds.has(own); k++) own = id + '-s' + k; actionIds.add(own); return own; };
	const advisories = [], advisoryIndex = new Map(), details = { adv: [], occ: [], scans: [] }, advDetail = new Map(), occDetail = new Map();
	const targets = [], actions = [], scans = [], maintenance = [], annex = {};

	docs.forEach((doc, scanIndex) => {
		const label = options.labels?.[scanIndex] || null;
		const isSystem = !!(doc.artifacts && doc.artifacts.length);
		const notices = classifyNotices(doc);
		const scan = {
			id: 's' + scanIndex, name: label || doc.project?.name || doc.project?.src || 'scan ' + (scanIndex + 1),
			kind: isSystem ? 'system' : 'source', generatedAt: doc.generatedAt, tool: doc.tool?.version || null,
			mode: doc.provenance?.mode || null, complete: doc.verification ? doc.verification.state === 'complete' : doc.summary?.complete ?? doc.summary?.scanReliable !== false,
			// What was checked, when, and what was not: the statement in both languages, the table per source,
			// the units not checked and not checkable (lib/freshness/verification.js, statement.js).
			verification: doc.verification ? verificationModel(doc.verification) : null,
			dependencies: doc.summary?.dependencies ?? null,
			failures: notices.failures, limits: notices.limits, notes: notices.notes, setAside: notices.setAside,
			// Occurrences set aside, by reason (suppressionStatus; "rule" for a suppression rule of the user).
			setAsideCounts: (doc.cve || []).reduce((n, f) => { if (f.suppressed) { const k = f.suppressionStatus || 'rule'; n[k] = (n[k] || 0) + 1; } return n; }, {}),
			exposure: exposureOf(doc),
			sources: (doc.provenance?.dataSources || []).map(s => ({ label: s.label || s.id, status: s.status, asOf: s.asOf || sourceDate(doc, s.label || s.id),
				detail: enrichmentNote({ collector: s.label || s.id, reason: s.detail, ...countedOf(doc, s.label || s.id) }) || s.detail || null })),
			// When the package/versions were last checked, and the oldest check (lib/scan/freshness.js).
			freshness: doc.freshness ? { checked: doc.freshness.checked || 0, unchecked: doc.freshness.unchecked || 0, partial: doc.freshness.partial || 0,
				oldestCheckAt: doc.freshness.oldestCheckAt || null, perSource: Object.entries(doc.freshness.perSource || {}).map(([source, s]) => ({ source, checked: s.checked, oldestCheckAt: s.oldestCheckAt || null })) } : null,
			excluded: (doc.excludedDirs || []).map(x => x.path || x.dir || x.name || String(x)),
			counts: { eol: doc.summary?.eol || 0, obsolete: doc.summary?.obsolete || 0, outdated: doc.summary?.outdated || 0,
				suppressed: doc.summary?.suppressed || 0, malicious: doc.summary?.malicious || 0, unmanaged: doc.summary?.unmanaged || 0,
				certificates: doc.summary?.certificates || 0, applications: doc.summary?.applications || 0,
				compact: doc.summary?.cve?.compact || 0 },
			synthetic: !!doc.__synthetic,
			targets: [],
		};
		scans.push(scan);
		const inventory = scanAnnex(doc, options.extras?.[scanIndex] || null);
		details.scans.push(inventory);
		{
			const x = options.extras?.[scanIndex] || {}, n = (k, v) => { annex[k] = (annex[k] || 0) + (v || 0); };
			n('descriptors', (x.descriptors || doc.descriptors || []).length); n('excluded', (doc.excludedDirs || []).length);
			n('licenses', (doc.licenses || []).length + (x.licenses?.flagged || []).length);
			// The annex has several independent units. Use presence for navigation.
			n('unmanaged', Number(!!((doc.embedded || []).length || (doc.unmanaged || []).length || (doc.vendoredJs || []).length ||
				(doc.vendored || []).length || (doc.certificates || []).length || doc.hiddenText || (doc.typosquat || []).length)));
			n('applications', (doc.applications || []).length + (doc.applicationInventory || []).length + (doc.coverage || []).length);
			n('systems', (doc.artifacts || []).length + (doc.imageReferences || []).length);
			n('eol', (doc.eol || []).length); n('changes', doc.diff || x.diff ? 1 : 0);
		}

		// ---- targets: remediation owners, then artifacts and manifests the plan does not name
		// In a portfolio a target carries the name of its document, unless it is that name (an image scanned alone).
		const prefix = options.prefixes?.[scanIndex] || '';
		const prefixed = name => !prefix || prefix === name + ' · ' || String(name).startsWith(prefix) ? name : prefix + name;
		// The projects by the name they declare (package.json, pom.xml…); one that declares none keeps its path.
		const declaredNames = new Map([...(doc.descriptors || []), ...(options.extras?.[scanIndex]?.descriptors || [])].filter(d => d.name).map(d => [localPath(d.path) || d.path, d.name]));
		const projectName = (file, fallback) => declaredNames.get(localPath(file) || file) || fallback;
		const ownerTarget = new Map(), byLocation = new Map(), byArtifact = new Map(), byApplication = new Map();
		const owners = doc.remediation?.owners || [];
		const ownersById = new Map(owners.map(o => [o.id, o]));
		const components = new Map((doc.applicationInventory || []).map(c => [c.id, c]));
		const applications = new Map((doc.applications || []).map(app => [app.id, app]));
		const addTarget = t => {
			t.index = targets.length; t.scan = scanIndex; t.id = 't' + short([scanIndex, t.kind, t.key]);
			Object.assign(t, { sev: [0, 0, 0, 0, 0], dev: 0, xp: 0, fix: 0, nofix: 0, findings: 0, actions: 0, exceptions: 0, maint: 0, eol: [], support: [], ecos: [], top: [] });
			targets.push(t); scan.targets.push(t.index);
			return t;
		};
		const artifactMeta = a => a ? {
			digest: a.metadata?.digest || null, distribution: a.distribution?.name || null,
			platform: a.metadata?.platform ? require('../../images/registry').formatPlatform(a.metadata.platform) : null,
			components: a.componentCount ?? null, inventoryAt: a.inventoryAt || null, evidence: a.evidence || null,
			update: a.imageUpdate ? { status: a.imageUpdate.status, target: a.imageUpdate.targetReference || null, branch: a.imageUpdate.branch || null, reason: a.imageUpdate.reason || null,
				...(a.imageUpdate.branchEnded ? { ended: a.imageUpdate.branchEnded } : {}), ...(a.imageUpdate.program ? { program: a.imageUpdate.program, last: a.imageUpdate.branchLatest, newest: a.imageUpdate.newestBranch,
					sentences: Object.fromEntries(['fr', 'en'].map(l => [l, require('../../artifacts/remediation-report').branchSentences(a.imageUpdate, l)])) } : {}) } : null,
			...(a.androidApplications ? { androidApplications: a.androidApplications } : {}),
			inventory: (a.coverage || []).filter(c => c.capability === 'inventory' && c.execution === 'completed' && c.count > 0).map(c => ({ collector: c.collector, count: c.count })),
		} : null;
		// The platforms of one multi-platform image share its name: each target carries its platform ("nginx:1.24.0 · linux/arm64/v8").
		const platformGroups = require('../../findings/platforms').platformGroups(doc.artifacts || []);
		const ownerNames = new Map();
		for (const o of doc.remediation?.owners || []) if (o.artifactTargetId) ownerNames.set(o.name, (ownerNames.get(o.name) || 0) + 1);
		const withPlatform = (name, artifact) => {
			const p = artifact?.metadata?.platform;
			return p && ownerNames.get(name) > 1 ? `${name} · ${require('../../images/registry').formatPlatform(p)}` : name;
		};
		const addOwner = o => {
			const artifact = o.artifactTargetId ? (doc.artifacts || []).find(a => a.id === o.artifactTargetId) : null;
			const app = applications.get(o.applicationId);
			const artifactId = o.kind === 'application' ? null : o.artifactTargetId || null;
			const hostArtifact = app?.artifactTargetId || ownersById.get(o.parentId)?.artifactTargetId || null;
			const t = addTarget({ key: o.id, kind: o.kind === 'host' ? 'system' : o.kind, name: prefixed(withPlatform(o.kind === 'project' && o.location && o.name === o.location ? projectName(o.location, o.name) : o.name, artifact)), location: o.location || null,
				...(platformGroups.has(o.artifactTargetId) ? { group: { key: scanIndex + ':' + platformGroups.get(o.artifactTargetId).key, name: prefixed(o.name), n: platformGroups.get(o.artifactTargetId).ids.length } } : {}),
				lane: ['image', 'host'].includes(o.kind) || (isSystem && (o.parentId || hostArtifact)) ? 'system' : 'source',
				parentOwner: o.parentId || null, meta: artifactId ? artifactMeta(artifact) : null, artifact: artifactId,
				...(o.applicationId ? { application: o.applicationId, hostArtifact, version: app ? instanceVersion(app, doc.applicationInventory || []) : null } : {}) });
			ownerTarget.set(o.id, t);
			if (artifactId) byArtifact.set(artifactId, t);
			if (o.applicationId) byApplication.set(o.applicationId, t);
			if (o.location && o.kind === 'project') byLocation.set(localPath(o.location) || o.location, t);
		};
		for (const o of owners) if (o.kind !== 'project') addOwner(o);
		for (const app of applications.values()) if (!byApplication.has(app.id)) {
			addOwner({ id: app.id, applicationId: app.id, kind: 'application', name: app.name || app.type || app.id, location: app.root });
		}
		for (const a of doc.artifacts || []) if (!byArtifact.has(a.id)) {
			// A target without an owner of the plan (nothing to change): the platforms of one image keep their name and group.
			const g = platformGroups.get(a.id), base = g ? g.name : a.metadata?.source || a.metadata?.reference || a.id;
			const t = addTarget({ key: a.id, kind: a.kind === 'image' || a.metadata?.reference ? 'image' : 'system',
				name: prefixed(g ? `${base} · ${require('../../images/registry').formatPlatform(a.metadata.platform)}` : base),
				...(g ? { group: { key: scanIndex + ':' + g.key, name: prefixed(base), n: g.ids.length } } : {}),
				location: a.metadata?.source || null, lane: 'system', parentOwner: null, meta: artifactMeta(a), artifact: a.id });
			byArtifact.set(a.id, t);
		}
		const applicationRoots = [...byApplication.values()].filter(t => t.lane === 'source');
		const applicationAt = path => containingRoot(applicationRoots, path);
		let shared = null;
		const sharedTarget = () => shared ||= addTarget({ key: 'shared-files', kind: 'project', name: prefixed('Unassigned components'),
			location: null, lane: 'source', parentOwner: null, meta: null, sharedFiles: true });
		const filePaths = new Set([
			...(doc.vendoredJs || []).map(r => r.file),
			...(doc.vendored || []).flatMap(f => f.dep?.manifestPaths || []),
			...(doc.embedded || []).map(r => r.archive),
			...(doc.unmanaged || []).map(r => r.path),
			...(doc.cve || []).filter(f => fileKind(f.dep)).flatMap(f => [f.dep.artifactPath, ...(f.dep.manifestPaths || [])]),
		].filter(Boolean).map(file => localPath(file) || file));
		const fileOwners = [];
		for (const o of owners) if (o.kind === 'project') {
			const file = localPath(o.location);
			const app = !o.parentId && !isSystem && applicationAt(file);
			const root = app && localPath(app.location);
			const descriptor = app && (root === '.' ? file : file?.slice(root.length + 1));
			if (!o.parentId && !isSystem && o.location && filePaths.has(file || o.location)) {
				fileOwners.push([o.id, file || o.location]);
			} else if (descriptor && /^(package(?:-lock)?\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lock|composer\.(?:json|lock)|symfony\.lock)$/.test(descriptor)) {
				ownerTarget.set(o.id, app);
				byLocation.set(file, app);
			} else addOwner(o);
		}
		const sourceTarget = path => {
			const key = localPath(path) || path;
			if (byLocation.has(key)) return byLocation.get(key);
			const inApplication = applicationAt(path);
			if (inApplication) return inApplication;
			const t = addTarget({ key: path, kind: 'project', name: projectName(path, path), location: path, lane: 'source', parentOwner: null, meta: null });
			byLocation.set(key, t);
			return t;
		};
		const projectRoots = new Map();
		for (const f of doc.cve || []) {
			if (f.dep?.artifactTargetId || f.applicationIds?.length || fileKind(f.dep)) continue;
			for (const file of f.dep?.manifestPaths || []) {
				const key = localPath(file);
				if (key && !applicationAt(key)) projectRoots.set(key, { location: path.dirname(key), file });
			}
		}
		// A project the scan read owns its files even when none of its dependencies has a finding.
		for (const file of projectFiles(doc, options.extras?.[scanIndex])) {
			const key = localPath(file);
			if (key && !projectRoots.has(key) && !applicationAt(key)) projectRoots.set(key, { location: path.dirname(key), file });
		}
		for (const [file, t] of byLocation) if (t.kind === 'project' && !t.artifact) {
			const key = localPath(file);
			if (key) projectRoots.set(key, { location: projectRoots.get(key)?.location || (path.extname(key) ? path.dirname(key) : key), target: t });
		}
		const fileRoots = [...applicationRoots, ...projectRoots.values()];
		const hostRoots = new Map();
		for (const t of byApplication.values()) if (t.hostArtifact) {
			if (!hostRoots.has(t.hostArtifact)) hostRoots.set(t.hostArtifact, []);
			hostRoots.get(t.hostArtifact).push({ location: t.location?.replace(/^\/+/, ''), target: t });
		}
		const ownerAtFile = file => {
			const root = containingRoot(fileRoots, file);
			return !root ? sharedTarget() : root.target || (root.file ? sourceTarget(root.file) : root);
		};
		for (const [id, file] of fileOwners) ownerTarget.set(id, ownerAtFile(file));
		const artifactFileTarget = (id, file) => containingRoot(hostRoots.get(id) || [], file?.replace(/^\/+/, ''))?.target || byArtifact.get(id);
		let unresolved = null;
		const unresolvedTarget = () => unresolved || (unresolved = addTarget({ key: 'unresolved', kind: 'unresolved', name: 'Unresolved ownership', location: null, lane: 'system', parentOwner: null, meta: null }));
		const targetsOf = dep => {
			if (dep.artifactTargetId) return [fileKind(dep) ? artifactFileTarget(dep.artifactTargetId, dep.artifactPath || dep.manifestPaths?.[0])
				: byArtifact.get(dep.artifactTargetId)].filter(Boolean);
			if (fileKind(dep)) return (dep.manifestPaths?.length ? dep.manifestPaths : [dep.artifactPath]).map(ownerAtFile);
			return (dep.manifestPaths || []).map(sourceTarget);
		};
		inventory.fileOwners = {};
		// JavaScript libraries of a target: one per name and version (a file whose library is not identified counts alone), as its tab lists them.
		const jsLibrary = (t, name, version, file) => (t.jsKeys ||= new Set()).add(JSON.stringify([name?.toLowerCase(), version, name && version ? null : file]));
		inventory.retireRows = [];
		for (const [field, kind, file] of [['vendoredJs', 'javascript', 'file'], ['embedded', 'archives', 'archive'],
			['unmanaged', 'binaries', 'path'], ['certificates', 'certificates', 'path']]) {
			inventory.fileOwners[field] = (doc[field] || []).map(row => {
				const t = row.artifactTargetId ? artifactFileTarget(row.artifactTargetId, row[file]) || sharedTarget() : ownerAtFile(row[file]);
				t.inventory ||= {};
				t.inventory[kind] = (t.inventory[kind] || 0) + 1;
				if (kind === 'javascript') jsLibrary(t, row.component, row.version, row.file);
				return t.index;
			});
		}
		// Native archives can also carry hashes in the unmanaged inventory.
		const archivePaths = new Set((doc.embedded || []).map(r => JSON.stringify([r.artifactTargetId || null, r.archive])));
		inventory.fileOwners.unmanaged.forEach((ti, i) => {
			const r = inventory.unmanaged[i];
			if (ti != null && archivePaths.has(JSON.stringify([r.artifactTargetId || null, r.path]))) targets[ti].inventory.binaries--;
		});
		// A project nested in an application (a private module of a CMS instance) owns the changes the plan gives it:
		// the findings those changes address are that project's, not the instance's (else the project would read
		// clean beside its own action). Advisory + installed version → { nested target, its application target }.
		const nestedClaims = new Map();
		for (const o of doc.remediation?.owners || []) {
			const parent = o.parentId ? ownersById.get(o.parentId) : null;
			// The application's own changes keep their findings on the application too.
			const app = o.kind === 'application' ? o : parent && parent.kind === 'application' ? parent : null;
			if (!app) continue;
			for (const r of [...(o.changes || []), ...(o.exceptions || [])]) for (const c of r.components || []) for (const id of c.advisoryIds || []) {
				const key = id + '\u0000' + (c.installed || '');
				if (!nestedClaims.has(key)) nestedClaims.set(key, []);
				nestedClaims.get(key).push({ t: ownerTarget.get(o.id), app: ownerTarget.get(app.id), component: c });
			}
		}
		// The targets that claim a finding of an application: its nested projects and itself, as the plan says; else itself.
		const matchesComponent = (f, c) => {
			const dep = f.dep || {};
			if (f.findingId && c.sourceFindingIds?.length) return c.sourceFindingIds.includes(f.findingId);
			const coord = stripEco(c.component, dep.ecosystem);
			return (coord === dep.coord || coord.endsWith(':' + dep.coord)) &&
				(!c.location || [dep.artifactPath, ...(dep.manifestPaths || [])].some(path => path === c.location));
		};
		const claimedBy = (f, app) => { const list = [...new Set((nestedClaims.get(f.id + '\u0000' + (f.dep?.version || '')) || []).filter(x => x.app === app && x.t && matchesComponent(f, x.component)).map(x => x.t))];
			return list.length ? list : [app]; };

		// ---- findings (columnar)
		const nativeDecisions = decisionSource(doc, options) === 'native';
		const lookup = new Map(); // advisory + version → finding indexes, to join the plan
		const extras = options.extras?.[scanIndex] || null;
		let findingIndex = 0;
		const firstFinding = findingCount;
		// An advisory is written in full on one package of its source: its other packages show the same record.
		const sourceAdvisory = f => JSON.stringify([f.dep?.artifactTargetId || null, f.dep?.sourceName || null, f.dep?.sourceVersion || null, f.id]);
		const fullRecord = new Map((doc.cve || []).filter(f => f.detail !== 'compact').map(f => [sourceAdvisory(f), f]));
		const addFinding = (f, retireIndex = null) => {
			const full = f.detail === 'compact' && f.dep?.sourceName ? fullRecord.get(sourceAdvisory(f)) : null;
			if (full) { const { detail, ...own } = f; f = { ...own, ...Object.fromEntries(Object.keys(COMPACT_OMITTED).map(k => [k, full[k]])) }; }
			const dep = f.dep || {};
			const kind = retireIndex != null ? 'javascript' : fileKind(dep);
			const appIds = new Set([...(f.applicationIds || []), ...(f.applicationExposures || []).map(e => e.applicationId)]);
			const applicationTargets = [...appIds].map(id => byApplication.get(id)).filter(Boolean).flatMap(app => claimedBy(f, app));
			const list = [...new Set(applicationTargets.length ? applicationTargets : kind === 'javascript' && !dep.artifactTargetId
				? (dep.manifestPaths?.length ? dep.manifestPaths : [dep.vendoredFile]).map(ownerAtFile) : targetsOf(dep))];
			// A finding no owner claims is never dropped: the only system of the document, else a target of its own.
			if (!list.length) list.push(isSystem ? ((doc.artifacts || []).length === 1 ? byArtifact.get(doc.artifacts[0].id) : unresolvedTarget()) : sourceTarget(doc.project?.name || '.'));
			let ai = advisoryIndex.get(f.id);
			if (ai == null) {
				ai = advisories.length; advisoryIndex.set(f.id, ai);
				advisories.push(f.id);
				advCwe.push((f.cwes || []).map(x => cwe.add(String(x).toUpperCase())).filter(x => x >= 0));
			}
			const [da, dOcc] = splitDetail(f, retireIndex == null ? extras?.findings?.[findingIndex] : extras?.retire?.[retireIndex]);
			findingIndex++; findingCount++;
			findingRecords.push(f);
			const advKey = JSON.stringify(da), occKey = JSON.stringify(dOcc);
			if (!advDetail.has(advKey)) { advDetail.set(advKey, details.adv.length); details.adv.push(da); }
			if (!occDetail.has(occKey)) { occDetail.set(occKey, details.occ.length); details.occ.push(dOcc); }
			for (const t of list) {
				const i = F.n++;
				// The JavaScript files of a source tree are counted apart; those of an image are findings of that image.
				const state = f.suppressed ? 2 : f.cpeFiltered ? 3 : kind === 'javascript' && !dep.artifactTargetId ? 4 : dep.isDev ? 1 : 0;
				F.b.push(Math.max(0, BANDS.indexOf(f.priority?.band || 'unknown'))); F.fs.push(fixState(f)); F.ok.push(originKind(dep));
				const file = dep.artifactPath || (dep.manifestPaths?.includes(t.location) ? t.location : null) || dep.manifestPaths?.[0] || dep.vendoredFile || null;
				const legacyKey = short([scanIndex, t.key, f.id, dep.coord, dep.version, dep.artifactPath], 9);
				const key = retireIndex == null && !findingKeys.has(legacyKey) ? legacyKey
					: short([scanIndex, t.key, f.id, dep.coord, dep.version, f.findingId || file, kind, i], 12);
				findingKeys.add(key);
				F.k.push(key);
				F.a.push(ai); F.sev.push(sevIndex(f.severity)); F.cvss.push(typeof f.cvss === 'number' ? f.cvss : null);
				F.epss.push(typeof f.epss === 'number' ? Math.round(f.epss * 1000) : null);
				F.xp.push((f.kev ? 1 : 0) | (f.euvdExploited ? 2 : 0) | (f.malicious ? 4 : 0));
				F.c.push(comp.add(dep.coord)); F.v.push(ver.add(dep.version)); F.e.push(eco.add(ecosystemOf(dep))); osRow.push(dep.ecosystem === 'system'); apkRow.push(dep.manager === 'android-apk');
				F.t.push(t.index); F.fx.push(fixd.add(f.fixVersion)); F.p.push(f.priority?.score ?? null); F.st.push(state);
				const application = t.application || ownersById.get(t.parentOwner)?.applicationId;
				const manager = managerRelationOf(dep, dOcc.x, t.location);
				F.rel.push(findingRelation(f, application, components, manager)); F.manager.push(manager); F.kind.push(kind);
				F.loc.push(loc.add(file));
				F.pub.push(f.published ? String(f.published).slice(0, 10) : null); F.src.push(srcd.add(f.source));
				F.da.push(advDetail.get(advKey)); F.do.push(occDetail.get(occKey)); F.fi.push(findingCount - 1);
				F.ss.push(f.suppressed ? ssd.add(f.suppressionStatus || 'rule') : -1); F.pf.push(0);
				// Counted once per (vulnerability, source package) for a distribution's packages (lib/findings/summary.js).
				const pairSource = dep.ecosystem === 'system' ? f.sourcePackage?.name || dep.sourceName || null : null;
				rowPair.push(pairSource ? `p\u0000${scanIndex}\u0000${dep.artifactTargetId || ''}\u0000${f.id}\u0000${pairSource}` : `f\u0000${findingCount - 1}`);
				const groupKey = platformGroups.has(dep.artifactTargetId) ? require('../../findings/platforms').countingKey({ dep, cve: { id: f.id }, sourcePackage: f.sourcePackage }, platformGroups) : null;
				rowLane.push(groupKey ? `g\u0000${scanIndex}\u0000${groupKey}` : rowPair[rowPair.length - 1]);
				const decision = findingDecision(f, nativeDecisions);
				F.sp.push(spd.add(decision.sourcePackage)); F.g.push(decision.gesture == null ? -1 : GESTURES.indexOf(decision.gesture));
				// What the distribution's tracker says next to the finding ("debian: unimportant · no-dsa (Minor issue)"), and a kernel's role.
				F.dc.push(dcd.add(contextLabel(f.distributionContext))); F.kr.push(krd.add(f.kernel?.role || null));
				const joinKey = f.id + '\u0000' + (dep.version || '');
				if (!lookup.has(joinKey)) lookup.set(joinKey, []);
				lookup.get(joinKey).push({ i, finding: f, t: t.index });
				if (retireIndex != null) (inventory.retireRows[retireIndex] ||= []).push(i);
				if (kind) {
					t.fileFindings ||= {};
					t.fileFindings[kind] = (t.fileFindings[kind] || 0) + 1;
					if (kind === 'javascript') jsLibrary(t, dep.coord, dep.version, dep.manifestPaths?.[0]);
				}
				if (state === 1) t.dev++;
				if (state === 0 && !(t.pairs ||= new Set()).has(rowPair[i])) {
					t.pairs.add(rowPair[i]); F.pf[i] = 1;
					t.findings++; t.sev[F.sev[i]]++;
					if (t.lane === 'source') {
						t.relations ||= {};
						t.relations[F.rel[i]] = (t.relations[F.rel[i]] || 0) + 1;
					}
					if (F.xp[i] & 3) t.xp++;
					if (f.fixVersion) t.fix++; else t.nofix++;
				}
			}
		};
		for (const f of doc.cve || []) addFinding(f);
		(doc.vendored || []).forEach((f, index) => addFinding(f, index));
		// The JavaScript files found in an image are findings of the image: listed with the other JavaScript files too.
		const imageJs = new Map();
		for (let i = 0; i < F.n; i++) if (F.fi[i] >= firstFinding && F.kind[i] === 'javascript' && findingRecords[F.fi[i]].dep?.artifactTargetId) {
			if (!imageJs.has(F.fi[i])) imageJs.set(F.fi[i], []);
			imageJs.get(F.fi[i]).push(i);
		}
		if (imageJs.size) {
			inventory.vendored = [...(doc.vendored || [])];
			for (const [fi, rows] of imageJs) { inventory.retireRows[inventory.vendored.length] = rows; inventory.vendored.push(findingRecords[fi]); }
		}

		const scanDay = String(doc.generatedAt || '').slice(0, 10);
		const soonLimit = /^\d{4}-\d{2}-\d{2}$/.test(scanDay) ? new Date(Date.parse(scanDay) + EOL_SOON_DAYS * 86400e3).toISOString().slice(0, 10) : null;
		const isoDay = v => typeof v === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(v) ? v : null;
		// State of an entry: 'eol' (no fixes any more), 'soon' (its end-of-life date is ahead; for an entry out of
		// active support, only within EOL_SOON_DAYS, as the watch alerts decide it), 'unsupported' (active support
		// ended, security fixes still published: not an end of life, never shown as one).
		const eolFacts = (doc.eol || []).map(e => {
			const date = isoDay(e.eol), unsupported = e.status === 'unsupported';
			const state = unsupported ? (date && date > scanDay && soonLimit && date <= soonLimit ? 'soon' : 'unsupported') : date && date > scanDay ? 'soon' : 'eol';
			return { e, unsupported, fact: { product: e.product, cycle: e.cycle || null, date, state, ...(unsupported ? { support: isoDay(e.support) } : {}), latest: e.latest || null, supported: e.supportedCycle || null, cycleLatest: e.cycleLatest || null,
				ext: e.extendedSupport || null, branch: e.branchFix ? { fixed: e.branchFix.fixed || e.branchFix.after || null, cves: e.branchFix.cves || 0 } : null,
				comp: e.dep?.coord || null, v: e.dep?.version || null, n: (e.components || []).length, system: e.dep?.ecosystem === 'system' } };
		});
		const nativeMigrations = migrationSource(doc, options) === 'native';
		const eolFactFor = r => {
			const l = r.lifecycle || {};
			const facts = eolFacts.filter(x => (l.product && x.e.product === l.product && (x.e.cycle || null) === (l.cycle || null)) || (!l.product && x.e.product === r.component));
			const hit = facts.find(x => x.e.dep?.manifestPaths?.includes(r.location)) || (facts.length === 1 ? facts[0] : null);
			if (hit) return hit.fact;
			const date = typeof l.eol === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(l.eol) ? l.eol : null;
			return { product: l.product || r.component, cycle: l.cycle || null, date, state: date && date > scanDay ? 'soon' : 'eol', latest: r.target || null, supported: l.supportedCycle || null,
				cycleLatest: null, ext: l.extendedSupport || null, branch: null, comp: null, v: l.installed || r.installed || null, n: 0, system: false };
		};
		// ---- actions: the remediation plan, joined to findings
		for (const o of doc.remediation?.owners || []) {
			const add = (r, exception) => {
				const t = r.kind === 'migration' && !o.parentId && o.kind === 'project' && !isSystem
					? byLocation.get(localPath(r.location)) || applicationAt(r.location) || ownerTarget.get(o.id) : ownerTarget.get(o.id);
				const whole = ['image', 'system-packages', 'windows-update', 'android-update'].includes(r.kind);
				// Updating the system's packages closes only what has a published fix, in the system's own packages: the
				// change's CVEs (a plan written before 1.6 listed every finding of the system under that change; the
				// libraries of an application, a Go binary's standard library, are not updated by the package manager).
				const packages = r.kind === 'system-packages' && !exception;
				// The system update of an Android device replaces no application.
				const systemOnly = r.kind === 'android-update';
				const own = packages ? new Set([...(r.cveIds || []), ...(r.advisoryIds || [])]) : null;
				let findings = [];
				if (whole) {
					for (let i = 0; i < F.n; i++) if (F.t[i] === t.index && F.st[i] === 0 && !(systemOnly && apkRow[i]) && (!packages || (F.fx[i] >= 0 && osRow[i] && (!own.size || own.has(advisories[F.a[i]]))))) findings.push(i);
					if (packages && !findings.length) return;
				} else {
					for (const c of r.components || []) for (const id of c.advisoryIds || []) {
						const hits = (lookup.get(id + '\u0000' + (c.installed || '')) || []).filter(h => h.t === t.index);
						const component = /^artifact:/.test(c.component) ? { ...c, component: decodeArtifactComponent(c.component) } : c;
						findings.push(...hits.filter(h => matchesComponent(h.finding, component)).map(h => h.i));
					}
				}
				findings = [...new Set(findings)];
				const components = (r.components || []).map(c => ({ c: /^artifact:/.test(c.component) ? decodeArtifactComponent(c.component) : c.component,
					v: c.installed, rel: exception ? null : c.relation, n: vulnerabilityCount(c), sev: sevIndex(c.worstSeverity),
					fix: (c.advisoryCandidates || []).filter(a => a.target).length, of: (c.advisoryCandidates || []).length }))
					.filter(c => !packages || c.fix > 0)
					.sort((a, b) => a.sev - b.sev || b.n - a.n);
				const relations = {};
				for (const i of findings) {
					const relation = F.rel[i];
					(relations[relation] ||= new Set()).add(F.fi[i]);
				}
				const relationCounts = Object.fromEntries(Object.entries(relations).map(([relation, ids]) => [relation, ids.size]));
				// The number an action announces is the number of identifiers it lists, whatever their database (CVE, GHSA, MAL…).
				const vulnerabilities = new Set(findings.map(i => F.a[i]));
				const fixable = packages ? new Set(findings.map(i => advisories[F.a[i]])) : null;
				const action = {
					id: actionId(r.id, scanIndex), t: t.index, kind: r.kind, exception: exception ? r.reason : null, ...(r.kind === 'migration' ? { eol: eolFactFor(r) } : {}),
					comp: /^artifact:/.test(r.component) ? decodeArtifactComponent(r.component) : r.component, from: packages ? `${components.length} packages` : r.installed || null, to: r.target || null, latest: r.latest && r.latest !== r.target ? r.latest : null, toStatus: r.targetStatus || 'unknown',
					loc: r.location || t.location || null, n: vulnerabilities.size || vulnerabilityCount(r), cves: r.cveCount || 0, sev: packages ? Math.min(...findings.map(i => F.sev[i])) : sevIndex(r.worstSeverity),
					// Every exploited identifier: the views show an excerpt, the counts and the exports the whole list.
					xp: (r.exploitedCveIds || []).filter(id => !fixable || fixable.has(id)), kev: !!r.kev, f: findings, relations: relationCounts,
					chains: r.dependencyPaths || [],
					comps: components,
					ids: (r.cveIds || []).length ? null : r.advisoryIds || [],
					...(r.successor?.length ? { successor: r.successor } : {}),
					...(exception ? { later: elsewhereFixes(findings.map(i => findingRecords[F.fi[i]])) } : {}),
				};
				action.index = actions.length; actions.push(action);
				if (exception) t.exceptions++; else if (action.n > 0 || action.kind === 'migration' || action.kind === 'reboot') t.actions++; else t.maint++;
				// The older kernels that do not run: one maintenance item, every package with the command that removes them.
				if (r.kind === 'remove-old-kernels' && !exception) {
					const list = (r.components || []).map(c => [c.component, c.installed]).filter(([name]) => name);
					const manager = (t.meta?.inventory || []).map(x => x.collector).find(x => REMOVE_COMMAND[x]);
					maintenance.push({ type: 'kernels', t: t.index, action: action.id, images: Number(/^(\d+)/.exec(r.installed || '')?.[1]) || null, n: list.length,
						packages: list.map(([name, version]) => version ? `${name} ${version}` : name), running: r.target || null,
						command: manager && list.length ? `${REMOVE_COMMAND[manager]} ${list.map(([name]) => name).join(' ')}` : null });
				}
			};
			for (const r of o.changes || []) add(r, false);
			for (const r of o.exceptions || []) add(r, true);
		}

		// ---- maintenance
		// A package of an application or a project found on a system belongs to that target, not to the whole system.
		const maintenanceTargets = dep => {
			const apps = [...new Set((dep?.systemApplicationIds || []).map(id => byApplication.get(id)).filter(Boolean))];
			return apps.length ? apps : [...new Set(targetsOf(dep || {}))];
		};
		const attach = (dep, entry) => {
			for (const t of maintenanceTargets(dep)) {
				// What brings it in this project: another lockfile of the scan can bring the same version by other packages.
				const own = dep?.manifestChains?.find(x => x.manifestPath === t.location);
				const via = entry.type === 'outdated' ? [] : own ? own.viaPaths : dep?.viaPaths || [];
				maintenance.push({ ...entry, ...(via.length ? { via } : {}), t: t.index });
			}
		};
		// End of life: one fact per entry, named on its targets; the plan's migration action is the model's own
		// change when the remediation model has the type, else derived here (adapter, see migrationSource()).
		for (const { e, unsupported, fact } of eolFacts) {
			attach(e.dep, { type: unsupported ? 'unsupported' : 'eol', ...fact, dev: !!e.dep?.isDev });
			for (const t of maintenanceTargets(e.dep)) {
				// Out of active support is listed apart: not a product to migrate, unless its end of life is near.
				if (fact.state === 'unsupported') t.support.push(fact); else t.eol.push(fact);
				if (nativeMigrations || unsupported || e.dep?.isDev) continue;
				const action = { id: 'eol-' + short([scanIndex, t.id, e.product, e.cycle]), t: t.index, kind: 'migration', exception: null, eol: fact, derived: true,
					comp: e.product, from: e.cycle || fact.v, to: fact.supported || fact.latest, toStatus: 'supported-cycle', loc: (e.dep?.manifestPaths || [])[0] || t.location || null,
					n: 0, sev: 1, xp: [], kev: false, f: [], chains: [], comps: (e.components || []).map(x => ({ c: x.name, v: x.version, rel: x.scope === 'transitive' ? 'transitive' : 'direct', n: 0, sev: 4, fix: 0, of: 0 })),
					compsMore: Math.max(0, (e.components || []).length - 14), ids: null };
				action.index = actions.length; actions.push(action); t.actions++;
			}
		}
		for (const o of doc.obsolete || []) attach(o.dep, { type: 'obsolete', comp: o.dep?.coord, v: o.dep?.version, product: null, latest: o.replacement || null, note: o.reason || null, dev: !!o.dep?.isDev });
		for (const o of doc.outdated || []) attach(o.dep, { type: 'outdated', comp: o.dep?.coord, v: o.dep?.version, product: null, latest: o.latest, date: o.releaseDate || null, dev: !!o.dep?.isDev });

		// ---- decision view of each system (summary.systems), or the adapter's own when the document predates it
		for (const t of scan.targets.map(i => targets[i])) {
			if (!t.artifact) continue;
			const native = nativeDecisions ? (doc.summary?.systems || []).find(x => x.artifactTargetId === t.artifact) : null;
			t.decision = native ? { state: native.state, gestures: Object.fromEntries(GESTURES.map(g => [g, native.gestures?.[g]?.vulnerabilities || 0])),
				findings: native.gestures ? Object.fromEntries(GESTURES.map(g => [g, native.gestures[g]?.findings || 0])) : null,
				sourcePackages: native.findings?.sourcePackages ?? null, pairs: native.findings?.vulnerabilitySourcePairs ?? null,
				kernel: native.runningKernel ? { state: native.runningKernel.state, release: native.runningKernel.release || null, reboot: (native.runningKernel.rebootTargets || []).map(r => r.release || r.name) } : null,
				lifecycle: native.lifecycle || null, derived: false } : null;
		}
		// ---- package groups no source covering them checked (findings.json freshness.notAssessed, lib/scan/freshness.js):
		// a system's from its decision state; the scanned project's own packages (no target) for its source targets.
		const unassessed = doc.verification ? [] : doc.freshness?.notAssessed || [];
		for (const t of scan.targets.map(i => targets[i])) {
			// The target's own verification: the chip of a target says its state, not the scan's (lib/freshness/verification.js).
			const own = doc.verification ? (doc.verification.targets || []).find(x => (x.id || null) === (t.artifact || null) && (t.artifact || t.lane === 'source')) : null;
			if (doc.verification) {
				t.checked = own ? { state: own.state, asOf: own.asOf, total: own.total, verified: own.verified, unverified: own.unverified } : null;
				t.notAssessed = own?.state === 'none' ? [{ group: t.artifact ? 'distribution' : 'application', packages: own.unverified,
					ecosystems: [...new Set((doc.verification.unverified || []).filter(g => (g.artifactTargetId || null) === (t.artifact || null) && g.scope).map(g => g.scope))].sort() }] : null;
				continue;
			}
			const legacy = unassessed.filter(x => t.artifact ? x.artifactTargetId === t.artifact : !x.artifactTargetId && t.lane === 'source');
			t.notAssessed = legacy.length ? legacy.map(x => ({ group: x.group, packages: x.packages, ecosystems: x.ecosystems || [] })) : null;
		}

		// ---- notices: name the target they concern, when they name one
		for (const list of [scan.failures, scan.limits, scan.notes, scan.setAside]) for (const item of list) {
			const t = byApplication.get(item.application) || (item.target ? byArtifact.get(item.target)
				: item.manifest && (byLocation.get(localPath(item.manifest) || item.manifest) || applicationAt(item.manifest)));
			item.target = t ? t.index : null;
			item.targets = item.target != null && item.also?.length ? [item.target, ...item.also.map(id => byArtifact.get(id)?.index).filter(i => i != null)] : null;
			delete item.application; delete item.manifest; delete item.also;
		}

		// ---- baseline differences recorded by the scan itself
		if (doc.diff?.summary) scan.diff = doc.diff.summary;
		const delta = options.extras?.[scanIndex]?.delta;
		if (delta && delta.html) scan.delta = delta.html;
	});

	// Two projects of the same name (package-lock.json and composer.lock of one directory, copies): the path tells them apart.
	{
		const same = new Map();
		for (const t of targets) if (t.kind === 'project' && t.location) same.set(t.name, [...(same.get(t.name) || []), t]);
		for (const list of same.values()) if (list.length > 1) for (const t of list) if (t.name !== t.location) t.name = `${t.name} (${t.location})`;
	}
	// ---- per-target derived facts
	const perTarget = targets.map(() => ({ ecos: new Map(), comps: new Map() }));
	for (let i = 0; i < F.n; i++) {
		if (F.st[i] !== 0) continue;
		const d = perTarget[F.t[i]];
		d.ecos.set(F.e[i], (d.ecos.get(F.e[i]) || 0) + 1);
		const key = F.c[i] + '@' + F.v[i];
		const c = d.comps.get(key) || { c: F.c[i], v: F.v[i], n: 0, sev: [0, 0, 0, 0, 0] };
		c.n++; c.sev[F.sev[i]]++; d.comps.set(key, c);
	}
	// Derived decision view (older documents): vulnerabilities per gesture, counted once per (advisory, source package).
	for (const t of targets) {
		if (!t.artifact || t.decision) continue;
		const seen = new Set(), gestures = Object.fromEntries(GESTURES.map(g => [g, 0])), sources = new Set();
		for (let i = 0; i < F.n; i++) {
			if (F.t[i] !== t.index || F.st[i] !== 0 || F.g[i] < 0) continue;
			const k = F.a[i] + ':' + F.sp[i];
			sources.add(F.sp[i]);
			if (seen.has(k)) continue;
			seen.add(k); gestures[GESTURES[F.g[i]]]++;
		}
		if (seen.size) t.decision = { state: null, gestures, findings: null, sourcePackages: sources.size, pairs: seen.size, kernel: null, lifecycle: null, derived: true };
	}
	// The platforms of one image that have exactly the same findings: each says on how many platforms (t.same), so that
	// eight identical rows read as one image, not as eight sets of vulnerabilities.
	{
		const signature = new Map();
		for (let i = 0; i < F.n; i++) if (F.st[i] === 0 && targets[F.t[i]].group) { const t = targets[F.t[i]]; if (!signature.has(t.index)) signature.set(t.index, new Set()); signature.get(t.index).add(rowLane[i]); }
		const alike = new Map();
		for (const t of targets) if (t.group) {
			const key = t.group.key + '\u0000' + short([...(signature.get(t.index) || [])].sort(), 16);
			if (!alike.has(key)) alike.set(key, []);
			alike.get(key).push(t.index);
		}
		for (const list of alike.values()) if (list.length > 1) for (const i of list) targets[i].same = list;
	}
	targets.forEach((t, i) => {
		t.ecos = [...perTarget[i].ecos].sort((a, b) => b[1] - a[1]).map(([e, n]) => [eco.list[e], n]);
		t.components = perTarget[i].comps.size;
		t.top = [...perTarget[i].comps.values()].sort((a, b) => {
			for (let s = 0; s < 4; s++) if (a.sev[s] !== b.sev[s]) return b.sev[s] - a.sev[s];
			return b.n - a.n;
		}).slice(0, 6).map(c => ({ c: comp.list[c.c], v: ver.list[c.v] ?? null, n: c.n, sev: c.sev }));
		const scan = scans[t.scan];
		const concerns = x => x.target === t.index || (x.targets || []).includes(t.index);
		t.failures = scan.failures.filter(x => x.target == null || concerns(x)).length;
		t.limits = scan.limits.filter(concerns).length;
		delete t.key; delete t.pairs;
		if (t.jsKeys) { t.libraries = t.jsKeys.size; delete t.jsKeys; }
	});

	// A family counts each finding of its documents once, as the document's summary does, even when the finding
	// is shown under several targets (a library declared by two projects): the targets count their occurrences.
	const lanes = {};
	for (const lane of ['source', 'system']) {
		const list = targets.filter(t => t.lane === lane), inLane = new Set(list.map(t => t.index));
		const eol = new Map();
		for (const t of list) for (const e of t.eol) { const k = e.product + ' ' + e.cycle; if (!eol.has(k)) eol.set(k, { ...e, targets: [] }); eol.get(k).targets.push(t.index); }
		// A vulnerability seen on several packages or platforms: its worst severity, exploited if one occurrence is,
		// with a fix only when every occurrence has one (as the watch follows it).
		const seen = new Set(), row = { sev: [0, 0, 0, 0, 0], xp: 0, fix: 0, nofix: 0, findings: 0, dev: 0, retire: 0 }, agg = new Map();
		for (let i = 0; i < F.n; i++) {
			if (!inLane.has(F.t[i]) || F.st[i] !== 0) continue;
			const a = agg.get(rowLane[i]);
			if (!a) agg.set(rowLane[i], { sev: F.sev[i], xp: !!(F.xp[i] & 3), fix: F.fx[i] >= 0, relation: F.rel[i] });
			else { a.sev = Math.min(a.sev, F.sev[i]); a.xp ||= !!(F.xp[i] & 3); a.fix &&= F.fx[i] >= 0; if (a.relation !== F.rel[i]) a.relation = 'unknown'; }
		}
		for (let i = 0; i < F.n; i++) {
			if (!inLane.has(F.t[i]) || (F.st[i] === 2 || F.st[i] === 3) || seen.has(rowLane[i])) continue;
			seen.add(rowLane[i]);
			if (F.st[i] === 1) { row.dev++; continue; }
			if (F.st[i] === 4) { row.retire++; continue; }
			const a = agg.get(rowLane[i]);
			row.findings++; row.sev[a.sev]++;
			if (lane === 'source') {
				row.relations ||= {};
				row.relations[a.relation] = (row.relations[a.relation] || 0) + 1;
			}
			if (a.xp) row.xp++;
			if (a.fix) row.fix++; else row.nofix++;
		}
		// The platforms of one image reference: one unit of the family, named with their number.
		const groups = new Map(), groupOf = new Map();
		for (const t of list) if (t.group) { if (!groups.has(t.group.key)) groups.set(t.group.key, { key: t.group.key, name: t.group.name, n: 0, sev: [0, 0, 0, 0, 0] }); groups.get(t.group.key).n++; groupOf.set(t.index, groups.get(t.group.key)); }
		// Each group's vulnerabilities by severity, counted once across its platforms (the per-target chart of the family).
		if (groups.size) { const once = new Set(); for (let i = 0; i < F.n; i++) { const g = groupOf.get(F.t[i]); if (!g || F.st[i] !== 0 || once.has(rowLane[i])) continue; once.add(rowLane[i]); g.sev[agg.get(rowLane[i]).sev]++; } }
		lanes[lane] = { eol: [...eol.values()].sort((a, b) => String(a.date).localeCompare(String(b.date))), targets: list.length,
			units: list.length - [...groups.values()].reduce((n, g) => n + g.n - 1, 0), platformGroups: [...groups.values()],
			// Targets without findings whose packages no covering source checked: never counted as clean.
			notAssessed: list.filter(t => t.notAssessed && !t.findings).length, ...row };
	}

	// What the exposure rules set aside in the system family (lib/findings/exposure.js), for the one line of the
	// synthesis: never counted, never shown as a limit.
	{
		const x = { kernelImages: 0, kernelPackages: 0, otherOrigin: 0, dismissed: 0, distributions: new Set(), occurrences: {} };
		for (const scan of scans) {
			if (!scan.targets.some(i => targets[i].lane === 'system')) continue;
			for (const k of ['kernelImages', 'kernelPackages', 'otherOrigin', 'dismissed']) x[k] += scan.exposure[k];
			for (const d of scan.exposure.distributions) x.distributions.add(d);
			for (const [k, n] of Object.entries(scan.setAsideCounts)) x.occurrences[k] = (x.occurrences[k] || 0) + n;
		}
		lanes.system.setAside = { ...x, distributions: [...x.distributions] };
	}

	const generatedAt = docs.map(d => d.generatedAt).filter(Boolean).sort().at(-1) || null;
	const core = {
		schema: 'vigievuln-report-model/1',
		id: short([generatedAt, scans.map(s => s.name), F.n], 12),
		generatedAt, tool: docs[0]?.tool?.version || null,
		title: options.title || defaultTitle(scans),
		disclaimer: docs[0]?.disclaimer || null,
		...(targets.some(t => t.kind === 'system' || t.kind === 'image') ? { systemNotice: require('../notices').SYSTEM_NOTICE } : {}),
		synthetic: options.synthetic || null,
		scans, targets, lanes, actions, maintenance, annex,
		// The overview rows of the previous report (lib/reports/charts.js rules), both languages: from the scan's
		// payload, else from the findings documents alone (report render), their limits said under the charts.
		charts: docs.length === 1 && options.extras?.[0]?.charts && !options.extras[0].charts.error ? options.extras[0].charts : chartsOfDocs(docs, options),
		dict: { ss: ssd.list, dc: dcd.list, kr: krd.list, sp: spd.list, gestures: GESTURES, comp: comp.list, ver: ver.list, eco: eco.list, loc: loc.list, fix: fixd.list, src: srcd.list, adv: advisories, cwe: cwe.list },
		advCwe,
		// Names of the CWE met, English and French, when the caller supplies the tables (data/cwe-names*.json of the CLI).
		cweNames: options.cweNames ? Object.fromEntries(cwe.list.map(id => [id, [options.cweNames.en?.[id]?.name || options.cweNames.en?.[id] || null, options.cweNames.fr?.[id]?.name || options.cweNames.fr?.[id] || null]]).filter(([, v]) => v[0] || v[1])) : {},
		F,
	};
	return { core, details };
}

function chartsOfDocs(docs, options) {
	if (!docs.length || docs.some(d => d?.schema !== 'fad-findings/1')) return null;
	const charts = require('./charts-data').chartsFromFindings(docs, { labels: options.labels || [] });
	return charts && !charts.error ? charts : null;
}

/**
 * The title of a report without --title: the name of its scan, or the names of its scans when they are few and
 * short ("alpha, beta"). null otherwise: the page then says how many scans it gathers, in its language.
 */
function defaultTitle(scans) {
	const names = [...new Set(scans.map(s => s.name).filter(Boolean))];
	const joined = names.join(', ');
	return names.length && names.length <= 3 && joined.length <= 60 ? joined : null;
}

// The files that declare the projects the scan read: from the scan's own list, else every record that names one.
function projectFiles(doc, extras) {
	const declared = [...(doc.descriptors || []), ...(extras?.descriptors || [])].map(d => d.path);
	const rows = [...(doc.cve || []), ...(doc.licenses || []), ...(doc.outdated || []), ...(doc.obsolete || []), ...(doc.eol || [])];
	const recorded = rows.map(r => r.dep).filter(d => d && !d.artifactTargetId && !fileKind(d)).flatMap(d => d.manifestPaths || []);
	return new Set([...declared, ...recorded].filter(Boolean));
}

// The count of a plan's record whose findings are not in the report: an advisory without a CVE counts too (a plan written before 1.6.1 has no vulnerabilityCount).
const vulnerabilityCount = r => r.vulnerabilityCount ?? (r.cveCount || (r.advisoryIds || []).length);

// The fixes that exist outside the installed branch or package: [{ id, where, version }].
function elsewhereFixes(list) {
	const out = new Map();
	for (const f of list) for (const [where, fix] of [[f.laterBranchFix?.branch, f.laterBranchFix], [f.renamedPackageFix?.origin, f.renamedPackageFix]]) {
		if (!fix) continue;
		for (const x of fix.fixes || []) { const row = { id: f.id, where: x.branch || x.stream || where || null, version: x.version || null }; out.set(JSON.stringify(row), row); }
	}
	// No fixed version: what the sources still say, the last version they call affected and the last one published.
	for (const f of list) if (f.successor?.length) { const row = { id: f.id, successor: f.successor }; out.set(JSON.stringify(row), row); }
	for (const f of list) if (!f.successor?.length && !f.laterBranchFix && !f.renamedPackageFix && (f.affectedThrough?.length || f.latestRelease)) {
		const row = { id: f.id, through: f.affectedThrough || [], latest: f.latestRelease?.version || null, open: f.latestRelease?.fixed === false };
		out.set(JSON.stringify(row), row);
	}
	return [...out.values()];
}

// "artifact:oci:sha256:…:dpkg:tar:1.34%2Bdfsg…:amd64:%2Fvar…" → "tar" ; binary modules → module path
function decodeArtifactComponent(key) {
	const m = String(key).match(/^artifact:[^:]+:sha256:[0-9a-f]+:(.*)$/) || String(key).match(/^artifact:[^:]+:[^:]+:(.*)$/);
	if (!m) return key;
	// A lockfile occurrence of a collected system (lib/cli-collect.js): ["lockfile", file, ecosystem, namespace, name, version, dev].
	if (m[1].startsWith('["lockfile"')) {
		try {
			const [, , ecosystem, namespace, name] = JSON.parse(m[1]);
			if (name) return namespace ? `${namespace}${['maven', 'gradle'].includes(ecosystem) ? ':' : '/'}${name}` : String(name);
		} catch { /* not a lockfile key: the general case below */ }
	}
	// An Android application (lib/system-inventory/android/adb.js, lib/codecs/android/collect.js): ["android-apk", package, version code].
	if (m[1].startsWith('["android-apk')) {
		try { const name = JSON.parse(m[1])[1]; if (name) return String(name); } catch { /* the general case below */ }
	}
	const parts = m[1].split(':');
	try {
		// A JavaScript library found in a file of an image (lib/artifacts/retire.js): retire:<file>:<name>@<version>.
		if (parts[0] === 'retire') return parts.slice(1).join(':').split(':').pop().replace(/(.)@[^@]*$/, '$1');
		if (parts[0] === 'binary-module') return decodeURIComponent(parts.slice(2).join(':')).replace(/@[^@]*$/, '');
		if (parts[0] === 'binary') return decodeURIComponent(parts.slice(1).join(':'));
		return decodeURIComponent(parts[1] || parts[0]);
	} catch { return parts[1] || key; }
}

module.exports = { decisionSource, GESTURES, migrationSource, buildReportModel, buildModel: buildReportModel, SEV };
