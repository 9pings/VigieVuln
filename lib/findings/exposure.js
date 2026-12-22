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
 *                           urgency "unimportant", Ubuntu priority "negligible", Red Hat "Will not fix".
 *                           Shown with --include-minor. A CVE CISA lists as known exploited (KEV) is
 *                           always shown, whatever the distribution's rating. "no-dsa" and "not yet
 *                           assigned" stay: the distribution states them affected.
 */
const DISMISSED_URGENCY = /^(unimportant|negligible)$/i;
const DISMISSED_STATE = /^(will not fix|not affected)$/i;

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
function applyExposure(payload, { includeMinor = false, lang = 'en' } = {}) {
	const matches = payload.cveMatches || [];
	const artifacts = payload.projectInfo?.artifacts || payload.artifacts || [];
	const out = { kernel: { findings: 0, images: [] }, dismissed: { findings: 0, cves: 0, bySource: {} }, notes: [] };
	if (!artifacts.length || !matches.length) return out;
	const view = require('./system-summary').systemSummary({ ...payload, cveMatches: matches, projectInfo: { ...(payload.projectInfo || {}), artifacts } });
	const dismissedIds = new Set(), perTarget = new Map();
	const target = id => { if (!perTarget.has(id)) perTarget.set(id, { kernel: 0, dismissed: 0, cves: new Set() }); return perTarget.get(id); };
	for (const m of matches) {
		if (m.suppressed || m.cpeFiltered || m.dep?.ecosystem !== 'system') continue;
		const f = view.finding(m);
		if (f?.kernel?.role === 'installed-not-running') {
			Object.assign(m, { suppressed: true, suppressionStatus: 'kernel-not-running',
				suppressedReason: 'Kernel image installed beside the one that runs: no exposure while it does not run (remove it).' });
			out.kernel.findings++; target(m.dep.artifactTargetId).kernel++;
			continue;
		}
		if (includeMinor || m.cve?.kev || m.malicious) continue;
		const why = dismissal(m.cve);
		if (!why) continue;
		Object.assign(m, { suppressed: true, suppressionStatus: 'distribution-dismissed',
			suppressedReason: `${why.source ? why.source + ' rates it ' : 'Rated '}"${why.rating}": no security impact for the distribution (shown with --include-minor).` });
		out.dismissed.findings++; dismissedIds.add(m.cve.id);
		out.dismissed.bySource[`${why.source || 'distribution'}: ${why.rating}`] = (out.dismissed.bySource[`${why.source || 'distribution'}: ${why.rating}`] || 0) + 1;
		const t = target(m.dep.artifactTargetId); t.dismissed++; t.cves.add(m.cve.id);
	}
	out.dismissed.cves = dismissedIds.size;
	const fr = lang === 'fr';
	for (const system of view.systems) {
		const t = perTarget.get(system.artifactTargetId), old = system.runningKernel?.notRunningImages || [];
		if (old.length) out.kernel.images.push(...old.map(i => ({ ...i, artifactTargetId: system.artifactTargetId })));
		if (old.length) out.notes.push({ type: 'kernel-not-running', severity: 'info', kind: 'limit', affectsCompleteness: false, capability: 'advisories',
			artifactTargetId: system.artifactTargetId, count: old.length, findings: t?.kernel || 0, items: old.map(i => `${i.name} ${i.version}`),
			message: fr ? `${old.length} noyau(x) plus ancien(s) installé(s), qui ne tourne(nt) pas : aucune de leurs vulnérabilités n’est comptée (${t?.kernel || 0} occurrence(s)). Les supprimer : ${old.map(i => i.name).join(' ')}.`
				: `${old.length} older kernel image(s) installed, not running: none of their vulnerabilities is counted (${t?.kernel || 0} occurrence(s)). Remove them: ${old.map(i => i.name).join(' ')}.` });
		if (t?.dismissed) out.notes.push({ type: 'distribution-dismissed', severity: 'info', kind: 'limit', affectsCompleteness: false, capability: 'advisories',
			artifactTargetId: system.artifactTargetId, count: t.cves.size, findings: t.dismissed,
			message: fr ? `${t.cves.size} CVE que la distribution classe sans impact de sécurité (« unimportant », « negligible », « will not fix ») ne sont pas comptées (${t.dismissed} occurrence(s)) ; --include-minor les montre. Une CVE connue comme exploitée (KEV) est toujours montrée.`
				: `${t.cves.size} CVE(s) the distribution rates without security impact ("unimportant", "negligible", "will not fix") are not counted (${t.dismissed} occurrence(s)); --include-minor shows them. A CVE known to be exploited (KEV) is always shown.` });
	}
	return out;
}

module.exports = { applyExposure, dismissal };
