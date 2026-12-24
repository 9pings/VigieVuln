'use strict';
/**
 * What a system really exposes: a finding must be a vulnerability of what runs, as the distribution
 * itself rates it. Two kinds of findings are kept out of the counts, the gates and the alerts (marked
 * `suppressed` with their reason, still in the JSON, the SBOM and the CSAF exports, never dropped):
 *
 *   kernel-not-running      a kernel image installed beside the one that runs (or that the machine
 *                           boots, when the running kernel is unknown: lib/system-inventory/running-kernel.js
 *                           'assumed'), and the code bound to its release. One maintenance item instead:
 *                           remove the older kernels (summary.systems[].runningKernel.notRunningImages).
 *   distribution-dismissed  a CVE the distribution rates as without security impact: Debian and Freexian
 *                           urgency "unimportant", Ubuntu priority "negligible", a "not affected" state.
 *                           Shown with --include-minor. Always counted: a CVE with a published fix for the
 *                           installed version, a CVE CISA lists as known exploited (KEV). The KEV catalogue read
 *                           in this run decides, whatever its age (it only adds entries: an old copy lacks only
 *                           the latest). Without any KEV data (--no-kev, never fetched and no saved copy), the
 *                           dismissal stands and its note says exploitation was not checked (options.kevRead).
 *                           "no-dsa", "not yet assigned" and Red Hat "Will not fix" (a support decision on
 *                           a product Red Hat states affected) stay counted, as no-fix findings.
 *   other-origin-not-affected / other-origin-undecided
 *                           a package from another archive than the release (backports ~bpo, another
 *                           vendor's repository, a version above every archive version the tracker
 *                           knows that does not carry the release's own suffix, +debNNuN…): an open
 *                           distribution record without a fixed version does not decide its version ("a
 *                           record decides only the versions it names"). The NVD record's ranges on the
 *                           upstream version decide where they exist (affected: counted); otherwise it is
 *                           set aside, said once per system. A KEV entry stays shown. The upstream verdict
 *                           never overrules the distribution for the upstream version of the archive.
 */
const DISMISSED_URGENCY = /^(unimportant|negligible)$/i;
const DISMISSED_STATE = /^not affected$/i;

// The upstream version of a distribution package version: no epoch, no Debian or RPM revision, no repack tag.
const upstreamVersion = v => String(v || '').replace(/^\d+:/, '').replace(/-[^-]*$/, '').replace(/[+~](dfsg|ds|repack|really|bpo)[^+~]*$/i, '').replace(/[+~](dfsg|ds|repack)\d*$/i, '') || null;
/**
 * Does the installed version come from another archive than the release the distribution record
 * describes? Backports (~bpo), a package of another vendor, or a version above every archive version the
 * tracker knows for the release. → 'backports' | 'third-party' | 'other-archive' | null
 */
const escapeRe = s => String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
/**
 * Does a version carry the release's own suffix: an update the release published (Debian `+deb13u5`,
 * `~deb13u1`; Ubuntu `ubuntu0.24.04.1`, `~24.04.1`; Red Hat and its rebuilds `.el9`, `.el9_4`)? Such a
 * version newer than the saved tracker data is the release's, never another origin.
 */
function releaseSuffix(version, distribution = {}) {
	const v = String(version || ''), d = distribution || {}, id = String(d.id || '').toLowerCase(), like = String(d.idLike || '').toLowerCase();
	const versionId = String(d.versionId || ''), major = versionId.split('.')[0];
	if (!major) return false;
	if (id === 'debian' || (id !== 'ubuntu' && /\bdebian\b/.test(like))) return new RegExp(`[+~]deb${escapeRe(major)}u\\d+`).test(v);
	if (id === 'ubuntu' || /\bubuntu\b/.test(like)) return new RegExp(`(?:ubuntu0\\.|~)${escapeRe(versionId)}(?:\\.\\d+)*(?:\\+[a-z0-9]+)?$`).test(v);
	if (/\b(rhel|centos|fedora)\b/.test(`${id} ${like}`)) return new RegExp(`\\.el${escapeRe(major)}(?:[_.]|$)`).test(v);
	return false;
}
function originOf(dep = {}, archiveVersions = []) {
	const version = dep.sourceVersion || dep.version || '';
	if (/~bpo\d/.test(version)) return 'backports';
	if (['third-party'].includes(dep.packageOrigin?.status)) return 'third-party';
	// A release update newer than the saved tracker data: the release's records decide it.
	if (releaseSuffix(version, dep.distribution)) return null;
	if (archiveVersions.length && dep.manager === 'dpkg') {
		const cmp = require('../system-inventory/versions').debian;
		if (archiveVersions.every(v => { try { return cmp(version, v) > 0; } catch { return false; } })) return 'other-archive';
	}
	return null;
}
/**
 * What upstream data says of a CVE for an upstream version: the NVD record's CPE configurations naming the
 * product of the source package. → true (affected), false (not affected), null (nothing decides).
 */
function upstreamVerdict(cveId, sourceName, version, { cacheDir } = {}) {
	if (!version || !sourceName) return null;
	let record = null;
	try { const nvd = require('../providers/nvd/enrich'); record = cacheDir ? nvd.readCache(cveId, true, cacheDir) : nvd.readCache(cveId, true); } catch { return null; }
	const configurations = record?.configurations || [];
	if (!configurations.length) return null;
	const cpe = require('../providers/nvd/cpe');
	const norm = x => String(x || '').toLowerCase().replace(/[-_.]/g, '');
	const name = norm(sourceName).replace(/\d+$/, '');
	const isProduct = leaf => { const p = cpe.parseCpe23(leaf.criteria || ''); return !!p && p.part === 'a' && (norm(p.product) === name || norm(p.product) === norm(sourceName)); };
	let seen = false, affected = false, unknown = false;
	for (const c of configurations) for (const node of c.nodes || []) {
		if (!(node.cpeMatch || []).some(isProduct) && !(node.nodes || []).some(n => (n.cpeMatch || []).some(isProduct))) continue;
		seen = true;
		const v = cpe.evaluateProductConfiguration(node, isProduct, leaf => cpe.matchVersionRange(version, leaf));
		if (v === true) affected = true; else if (v === null) unknown = true;
	}
	return !seen ? null : affected ? true : unknown ? null : false;
}

/** The distribution's own reason to rate a finding without security impact, or null. */
function dismissal(cve = {}) {
	const ctx = require('./distribution-context').distributionContext(cve);
	if (!ctx) return null;
	if (ctx.urgency && DISMISSED_URGENCY.test(ctx.urgency)) return { source: ctx.source || null, rating: ctx.urgency.toLowerCase() };
	if (ctx.state && DISMISSED_STATE.test(ctx.state)) return { source: ctx.source || null, rating: ctx.state.toLowerCase() };
	return null;
}

/**
 * Mark, in place, the findings of `payload.cveMatches` that are no exposure. → {kernel: {findings, images},
 * dismissed: {findings, cves, bySource}, notes: [warnings]} — the notes say each, once, with the override.
 */
function applyExposure(payload, options = {}) {
	// kevRead: KEV data was read in this run, at any age (lib/freshness/record.js read('kev')); the scans pass it.
	const { includeMinor = false, kevRead = true } = options;
	const matches = payload.cveMatches || [];
	const artifacts = payload.projectInfo?.artifacts || payload.artifacts || [];
	const out = { kernel: { findings: 0, images: [] }, dismissed: { findings: 0, cves: 0, bySource: {} }, otherOrigin: { findings: 0, notAffected: 0, undecided: 0 }, notes: [] };
	if (!artifacts.length || !matches.length) return out;
	const view = require('./system-summary').systemSummary({ ...payload, cveMatches: matches, projectInfo: { ...(payload.projectInfo || {}), artifacts } });
	const dismissedIds = new Set(), perTarget = new Map();
	const target = id => { if (!perTarget.has(id)) perTarget.set(id, { kernel: 0, dismissed: 0, cves: new Set(), other: new Set(), otherFindings: 0, otherAffected: 0 }); return perTarget.get(id); };
	// The archive versions the trackers name for the release, per installed source package (any of its findings says it).
	const archive = new Map(), pkgKey = d => JSON.stringify([d.artifactTargetId || '', d.sourceName || d.name, d.sourceVersion || d.version]);
	for (const m of matches) for (const e of m.cve?.applicabilityEvidence || []) {
		const repos = e?.evidence?.details?.repositories;
		if (e?.kind === 'source-observation' && repos && typeof repos === 'object') {
			const k = pkgKey(m.dep || {}); if (!archive.has(k)) archive.set(k, new Set());
			for (const v of Object.values(repos)) if (typeof v === 'string') archive.get(k).add(v);
		}
	}
	for (const m of matches) {
		if (m.suppressed || m.cpeFiltered || m.dep?.ecosystem !== 'system') continue;
		const f = view.finding(m);
		if (f?.kernel?.role === 'installed-not-running') {
			Object.assign(m, { suppressed: true, suppressionStatus: 'kernel-not-running',
				suppressedReason: 'Kernel image installed beside the one that runs: no exposure while it does not run (remove it).' });
			out.kernel.findings++; target(m.dep.artifactTargetId).kernel++;
			continue;
		}
		if (m.cve?.kev || m.malicious) continue;
		// From another archive than the release (backports, another vendor, a version above the release's): an
		// open distribution record without a fixed version does not decide it; upstream ranges do, where they exist.
		// A vendor's own feed (nginx.org for its packages) decides its versions: the rule is for the distribution's records.
		const vendor = m.cve?.vendorEvidence || /vendor-advisories/.test(String(m.source || ''));
		const archived = [...(archive.get(pkgKey(m.dep)) || [])];
		// The upstream version of an archive version: the distribution's record speaks of it, upstream data never overrules it.
		const sameUpstream = archived.some(v => upstreamVersion(v) === upstreamVersion(m.dep.sourceVersion || m.dep.version));
		const origin = !m.cve?.fixVersion && !vendor && !sameUpstream ? originOf(m.dep, archived) : null;
		if (origin) {
			const verdict = upstreamVerdict(m.cve.id, m.dep.sourceName || m.dep.name, upstreamVersion(m.dep.sourceVersion || m.dep.version), options);
			const t = target(m.dep.artifactTargetId);
			t.other.add(m.dep.sourceName || m.dep.name);
			if (verdict === true) { t.otherAffected++; m.cve.originEvidence = { origin, upstream: 'affected' }; }
			else {
				Object.assign(m, { suppressed: true, suppressionStatus: verdict === false ? 'other-origin-not-affected' : 'other-origin-undecided',
					suppressedReason: verdict === false ? `From another archive (${origin}): the upstream ranges of the CVE do not include version ${upstreamVersion(m.dep.sourceVersion || m.dep.version)}.`
						: `From another archive (${origin}): the distribution's record does not decide this version and no upstream range does.` });
				t.otherFindings++; out.otherOrigin.findings++; out.otherOrigin[verdict === false ? 'notAffected' : 'undecided']++;
				continue;
			}
		}
		// A published fix for the installed version is an exposure to close, whatever the rating.
		if (includeMinor || m.cve?.fixVersion) continue;
		const why = dismissal(m.cve);
		if (!why) continue;
		Object.assign(m, { suppressed: true, suppressionStatus: 'distribution-dismissed',
			suppressedReason: `${why.source ? why.source + ' rates it ' : 'Rated '}"${why.rating}": no security impact for the distribution (shown with --include-minor).` });
		out.dismissed.findings++; dismissedIds.add(m.cve.id);
		out.dismissed.bySource[`${why.source || 'distribution'}: ${why.rating}`] = (out.dismissed.bySource[`${why.source || 'distribution'}: ${why.rating}`] || 0) + 1;
		const t = target(m.dep.artifactTargetId); t.dismissed++; t.cves.add(m.cve.id);
	}
	out.dismissed.cves = dismissedIds.size;
	// The notes are scan data: written in English whatever --lang, translated where a report shows them
	// (lib/reports/tool-messages.js). The older kernels are one note per system (each its own packages to remove);
	// the other two are one note per document, the systems with their own counts in `targets` and, only when the
	// counts differ between them, in the folded items.
	const label = id => { const a = artifacts.find(x => x.id === id); if (!a) return id; const name = require('../artifacts/system-report').targetName(a), p = a.metadata?.platform;
		return p ? `${name} (${require('../images/registry').formatPlatform(p)})` : name; };
	for (const system of view.systems) {
		const t = perTarget.get(system.artifactTargetId), old = system.runningKernel?.notRunningImages || [], companions = system.runningKernel?.notRunningPackages || [];
		const all = [...old, ...companions];
		if (all.length) out.kernel.images.push(...all.map(i => ({ ...i, artifactTargetId: system.artifactTargetId })));
		if (all.length) out.notes.push({ type: 'kernel-not-running', severity: 'info', kind: 'limit', affectsCompleteness: false, capability: 'advisories',
			artifactTargetId: system.artifactTargetId, count: all.length, images: old.length, packages: companions.length, findings: t?.kernel || 0, items: all.map(i => `${i.name} ${i.version}`),
			message: `${old.length} older kernel image(s) installed, not running${companions.length ? `, and ${companions.length} package(s) of their releases (headers, modules, kbuild)` : ''}: none of their vulnerabilities is counted (${t?.kernel || 0} occurrence(s)). Remove them: ${all.map(i => i.name).join(' ')}.` });
	}
	const systems = view.systems.map(s => [s.artifactTargetId, perTarget.get(s.artifactTargetId)]).filter(([, t]) => t);
	const perSystem = (list, count, findings, unit) => {
		const targets = list.map(([id, t]) => ({ artifactTargetId: id, count: count(t), findings: findings(t) }));
		const same = targets.every(x => x.count === targets[0].count && x.findings === targets[0].findings);
		return { ...(targets.length === 1 ? { artifactTargetId: targets[0].artifactTargetId } : { artifactTargetIds: targets.map(x => x.artifactTargetId) }), targets,
			items: targets.length > 1 && !same ? targets.map(x => `${label(x.artifactTargetId)}: ${x.count} ${unit}, ${x.findings} occurrence(s)`) : [] };
	};
	const other = systems.filter(([, t]) => t.other.size);
	if (other.length) {
		const packages = new Set(other.flatMap(([, t]) => [...t.other])), findings = other.reduce((n, [, t]) => n + t.otherFindings, 0);
		const split = perSystem(other, t => t.other.size, t => t.otherFindings, 'package(s)');
		out.notes.push({ type: 'other-origin', severity: 'info', kind: 'limit', affectsCompleteness: false, capability: 'advisories', ...split, count: packages.size, findings,
			items: split.items.length ? split.items : [...packages].sort(),
			message: `${packages.size} package(s) from another origin (backports, third-party repositories): the distribution's records do not decide their versions; upstream ranges checked where available (${findings} occurrence(s) set aside).` });
	}
	const dismissed = systems.filter(([, t]) => t.dismissed);
	if (dismissed.length) {
		const findings = dismissed.reduce((n, [, t]) => n + t.dismissed, 0);
		out.notes.push({ type: 'distribution-dismissed', severity: 'info', kind: 'limit', affectsCompleteness: false, capability: 'advisories',
			...perSystem(dismissed, t => t.cves.size, t => t.dismissed, 'CVE(s)'), count: dismissedIds.size, findings,
			message: `${dismissedIds.size} CVE(s) the distribution rates without security impact ("unimportant", "negligible") are not counted (${findings} occurrence(s)); --include-minor shows them. ${kevRead ? 'A CVE with a published fix, or known to be exploited (KEV), is always counted.' : 'A CVE with a published fix is always counted; known exploitation (KEV) was not checked in this run.'}`, ...(kevRead ? {} : { exploitation: 'not-checked' }) });
	}
	return out;
}

module.exports = { applyExposure, dismissal, originOf, releaseSuffix, upstreamVerdict, upstreamVersion };
