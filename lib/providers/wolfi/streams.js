'use strict';
// Fixes Wolfi files under a renamed package of the same software. Wolfi publishes some software as one package per
// release line (openssl-4.0 beside openssl, glibc-2.43 and glibc-2.44 instead of glibc) and records later fixes
// under those names only: on the comparison bench's Wolfi image (2026-12-24), 22 OpenSSL and 19 glibc CVEs fixed
// in openssl-4.0 or glibc-2.4x had no entry under openssl or glibc, the origins of the installed packages.
//
// Such a CVE is reported for an installed package when all of these hold:
// - Wolfi records a fix for it under `<origin>-<X.Y>` (a stream of the package's origin);
// - the origin's own statements name it nowhere (neither a fix nor "0", not affected);
// - the CVE record's affected range for that software covers the installed upstream version
//   (lib/advisories/upstream-range.js); a record that cannot be read or evaluated reports nothing and is listed.
// There is no update of the installed package that closes it: the finding says which renamed package fixes it.
// A stream's "0" (never affected) speaks of that stream's own versions only: it vetoes nothing for the installed line
// (openssl-4.0 "0" does not clear an openssl 3.0 that openssl-3.0 fixes). CVE-2026-97399 (glibc, Power8 strncasecmp)
// stays out because Wolfi records no fix for it in any package: its only statements are "0" under glibc-2.43 and
// glibc-2.44 (secdb of 2026-12-24), so no stream is a candidate; its CNA record also restricts it to "Power8".
// The CVE record's affected entries restricted to other platforms are not this package's (upstream-range.js).

const { upstreamRelease, recordVerdicts } = require('../../advisories/upstream-range');
const CVE = /^CVE-\d{4}-\d{4,}$/;

const fixOf = record => (record.affected?.[0]?.ranges?.[0]?.events || []).map(e => e?.fixed).find(v => typeof v === 'string');
const idsOf = record => [record.id, ...(Array.isArray(record.aliases) ? record.aliases : [])].filter(id => typeof id === 'string');

/**
 * The renamed-package findings of one installed package.
 * - dep: the installed package; ownRecords: the records of its origin and its own name (as the secdb lane read them);
 * - streams: the stream names of its origin; readStream(name) → records of that stream;
 * - verdictOf(id, software, release, target) → { verdict, reason } (lib/advisories/upstream-range.js recordVerdicts);
 * - compare: the version order of the distribution.
 * Returns { matches: [{ id, stream, version, verdict }], undetermined: [{ id, stream, version, reason }] }.
 */
function renamedStreamCandidates(dep, ownRecords, streams, readStream, verdictOf, compare) {
	const origin = dep.sourceName || dep.name, out = { matches: [], undetermined: [] };
	if (!streams?.length) return out;
	const stated = new Set(ownRecords.flatMap(idsOf));
	const fixes = new Map();
	for (const stream of streams) for (const record of readStream(stream)) {
		const fixed = fixOf(record);
		if (!fixed || fixed === '0') continue;
		if (!CVE.test(record.id)) continue;
		const list = fixes.get(record.id) || [];
		if (!list.some(f => f.stream === stream)) list.push({ stream, version: fixed });
		fixes.set(record.id, list);
	}
	const release = upstreamRelease(dep.sourceVersion || dep.version);
	for (const [id, list] of fixes) {
		if (stated.has(id)) continue;
		// A fix at or below the installed version (a stream that carries the history of the package) is not missing from it.
		if (compare && list.every(f => compare(dep.version, f.version) >= 0)) continue;
		// The earliest stream that fixes it is the one closest to the installed line.
		list.sort((a, b) => a.stream.localeCompare(b.stream, 'en', { numeric: true }));
		const result = verdictOf(id, origin, release, { os: 'linux', arch: dep.architecture || null });
		if (result.verdict === true) out.matches.push({ id, fixes: list, evidence: result.evidence });
		else if (result.verdict === null) out.undetermined.push({ id, fixes: list, reason: result.reason, ...(result.missing ? { missing: true } : {}) });
	}
	return out;
}

function streamMatch(dep, item, s, sourceUrl) {
	const [first] = item.fixes;
	const state = `Fixed in the renamed package ${first.stream} ${first.version}`;
	return { dep, source: 'osv', advisoryId: item.id, cve: { id: item.id, summary: '', description: '', severity: 'UNKNOWN', score: null,
		sourceAdvisoryId: item.id, distributionAdvisory: { source: s.base, release: s.ecosystem },
		distributionStatus: { source: s.base, release: s.ecosystem, state },
		renamedPackageFix: { origin: dep.sourceName || dep.name, fixes: item.fixes },
		applicabilityEvidence: [{ kind: 'renamed-package-fix', evidence: { origin: dep.sourceName || dep.name, fixes: item.fixes,
			installedUpstream: upstreamRelease(dep.sourceVersion || dep.version), cveRecord: item.evidence || [],
			statement: `${s.base} records this vulnerability fixed under ${item.fixes.map(f => `${f.stream} ${f.version}`).join(', ')}, a renamed package of the same software, and nowhere under ${dep.sourceName || dep.name}; the CVE record's affected range covers the installed upstream version.` } }],
		published: null, modified: null, aliases: [], upstream: [], related: [], advisorySource: sourceUrl || null, osvRefs: [], fixVersion: null } };
}

module.exports = { renamedStreamCandidates, streamMatch };
