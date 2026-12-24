'use strict';
// An Alpine branch past its end of life records no new fix: its security database stops, and a vulnerability published
// later has no entry there. The later branches keep recording fixes for the same source package (zlib CVE-2026-85091:
// fixed in 1.3.2-r1 on 3.21 to 3.24, nothing on 3.20, which ended on 2026-04-01). For an installed package of such a
// branch, a CVE is reported affected, with no fix in its branch, when all of these hold:
// - a later branch records a fix for the same source package, above the installed version;
// - the installed branch states nothing for that CVE (no record of its own names it);
// - the CVE record's affected range for that software covers the installed upstream version (lib/advisories/upstream-range.js).
// The gesture is the branch upgrade the end-of-life finding already proposes. A maintained branch is never read so: a
// missing entry there may be a fix still to come or a version not affected, which the branch's own data must state.
const { upstreamRelease } = require('../../advisories/upstream-range');
const CVE = /^CVE-\d{4}-\d{4,}$/;
const cveOf = record => [record.id, ...(Array.isArray(record.aliases) ? record.aliases : []), (/^[A-Z]+-(CVE-\d{4}-\d{4,})$/.exec(String(record.id)) || [])[1]]
	.find(id => typeof id === 'string' && CVE.test(id)) || null;
const idsOf = record => [record.id, ...(Array.isArray(record.aliases) ? record.aliases : []), cveOf(record)].filter(Boolean);

/** The fixes later branches record above the installed version that the installed branch does not state: Map CVE → [{branch, version}]. */
function unstatedFixes(dep, ownRecords, laterRecords, compare) {
	const stated = new Set(ownRecords.flatMap(idsOf)), fixes = new Map();
	for (const record of laterRecords) {
		const id = cveOf(record), a = record.affected?.[0];
		if (!id || !a || stated.has(id) || stated.has(record.id)) continue;
		const fixed = (a.ranges || []).flatMap(r => r.events || []).map(e => e?.fixed).find(v => typeof v === 'string');
		if (!fixed || compare(dep.sourceVersion || dep.version, fixed) >= 0) continue;
		const branch = String(a.package?.ecosystem || '').replace(/^[^:]*:/, '');
		const list = fixes.get(id) || [];
		if (!list.some(f => f.branch === branch)) list.push({ branch, version: fixed });
		fixes.set(id, list);
	}
	return fixes;
}

function laterBranchCandidates(dep, ownRecords, laterRecords, verdictOf, compare) {
	const out = { matches: [], undetermined: [] }, fixes = unstatedFixes(dep, ownRecords, laterRecords, compare);
	const release = upstreamRelease(dep.sourceVersion || dep.version);
	for (const [id, list] of fixes) {
		list.sort((x, y) => x.branch.localeCompare(y.branch, 'en', { numeric: true }));
		const result = verdictOf(id, dep.sourceName, release, { os: 'linux', arch: dep.architecture || null });
		if (result.verdict === true) out.matches.push({ id, fixes: list, evidence: result.evidence });
		else if (result.verdict === null) out.undetermined.push({ id, fixes: list, reason: result.reason, ...(result.missing ? { missing: true } : {}) });
	}
	return out;
}

function laterBranchMatch(dep, item, s, lifecycle) {
	const [first] = item.fixes, branch = s.ecosystem.replace(/^[^:]*:/, '');
	return { dep, source: 'osv', advisoryId: item.id, cve: { id: item.id, summary: '', description: '', severity: 'UNKNOWN', score: null,
		sourceAdvisoryId: item.id, distributionAdvisory: { source: s.base, release: s.ecosystem },
		distributionStatus: { source: s.base, release: s.ecosystem, state: `No fix in ${branch} (end of life); fixed in ${first.branch} ${first.version}` },
		laterBranchFix: { branch, eol: lifecycle?.eol ?? null, fixes: item.fixes },
		applicabilityEvidence: [{ kind: 'later-branch-fix', evidence: { branch, eol: lifecycle?.eol ?? null, fixes: item.fixes,
			installedUpstream: upstreamRelease(dep.sourceVersion || dep.version), cveRecord: item.evidence || [],
			statement: `${s.base} ${branch} is past its end of life and records nothing for this vulnerability; ${item.fixes.map(f => `${f.branch} fixes ${dep.sourceName} in ${f.version}`).join(', ')}; the CVE record's affected range covers the installed upstream version.` } }],
		published: null, modified: null, aliases: [], upstream: [], related: [], advisorySource: `https://security.alpinelinux.org/vuln/${item.id}`, osvRefs: [], fixVersion: null } };
}

module.exports = { unstatedFixes, laterBranchCandidates, laterBranchMatch };
