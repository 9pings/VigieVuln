'use strict';
/**
 * Microsoft's OVAL data for CBL-Mariner and Azure Linux, read beside the OSV records of the
 * same releases. Both are Microsoft's, but its OSV export lacks definitions the OVAL file
 * has: on 2026-12-14, 142 fixed (CVE, package) pairs of CBL-Mariner 2.0 (libarchive
 * CVE-2026-4111, ncurses CVE-2025-69720, nghttp2 CVE-2026-27135…: its OSV records stop in
 * March 2026, its OVAL file in May) and 1,067 of Azure Linux 3.0, 918 of them for the
 * kernel. Trivy and Grype read the OVAL file.
 *
 * Each installed package is compared, under its own name and under its source package name,
 * with the definitions of the release. A CVE another lane already reports for the package
 * is not reported again.
 */
const { FILES, REPOSITORY } = require('./index');
const { readOval, affected } = require('./oval');
const { rpm: compare, installedEpoch } = require('../../system-inventory/versions');
// Every bound of these files is written "0:", also for builds Microsoft publishes with an epoch
// ("0:1.19.4-5.cm2" for krb5 1:1.19.4-5.cm2): the "0:" states no epoch. As in the OSV records of
// the same releases (`epochless`, lib/system-inventory/advisories.js), a bound takes the epoch of
// the installed version it is compared with.
const stated = v => typeof v === 'string' ? v.replace(/^0:/, '') : v;
const comparing = version => { const c = installedEpoch(compare, version); return (a, b) => c(stated(a), stated(b)); };

const SOURCE = 'azurelinux-oval', FORMAT = 1, TTL_MS = 24 * 3600 * 1000, MAX_DOWNLOAD_BYTES = 128 * 1024 * 1024, TIMEOUT_MS = 120000;
const PRODUCTS = { mariner: 'CBL-Mariner', azurelinux: 'Azure Linux' };

/** The release whose OVAL file describes this distribution, or null. */
function release(distribution) {
	const id = String(distribution?.id || '').toLowerCase(), major = String(distribution?.versionId || '').split('.')[0];
	if (!Object.hasOwn(PRODUCTS, id) || !/^\d+$/.test(major)) return null;
	const key = `${major}.0`;
	// Release tags of the packages Microsoft builds: 2.0.20240301-1.cm2, 3.3.7-7.azl3.
	return { key, name: `${PRODUCTS[id]} ${key}`, published: Object.hasOwn(FILES, key), built: new RegExp(`\\.${id === 'mariner' ? 'cm' : 'azl'}${major}(?![0-9A-Za-z])`) };
}
const repositoryOf = opts => opts.repository || require('../../cache/repository').createCacheRepository(opts.cacheDir || require('../../cache/directory').getCacheDir());

async function refresh(key, opts) {
	const deadline = AbortSignal.timeout(opts.azureLinuxOvalTimeoutMs ?? TIMEOUT_MS), signal = opts.signal ? AbortSignal.any([opts.signal, deadline]) : deadline;
	// noSourceRetry: the file is served by raw.githubusercontent.com, a host the CVE list also
	// uses; a failure here is this lane's own, it does not declare the CVE list unreachable.
	const response = await require('..').getResource('azurelinux', 'oval', { release: key }, { fetcher: opts.fetcher, noStore: true, streaming: true, noSourceRetry: true, signal });
	if (!response.ok) throw Error(`Azure Linux OVAL HTTP ${response.status}`);
	if (Number(response.headers?.get?.('content-length')) > MAX_DOWNLOAD_BYTES) throw Error('Azure Linux OVAL file exceeds its size limit');
	const bytes = Buffer.from(await response.arrayBuffer());
	if (!bytes.length || bytes.length > MAX_DOWNLOAD_BYTES) throw Error('Azure Linux OVAL file is empty or exceeds its size limit');
	const parsed = readOval(bytes);
	return { format: FORMAT, fetchedAt: Date.now(), published: parsed.timestamp, count: parsed.count, packages: parsed.packages };
}

// The version a definition names: the binary package's own, or its source package's. A
// subpackage that does not reveal its source epoch takes the one all the bounds agree on.
function installedVersion(dep, sourceSide, statement) {
	if (!sourceSide) return dep.version || null;
	const version = dep.sourceVersion || null;
	if (!version || !dep.sourceEpochUnknown) return version;
	const epochs = new Set((statement.criteria || []).map(([, bound]) => (/^(\d+):/.exec(bound) || [, '0'])[1]));
	return epochs.size === 1 ? ([...epochs][0] === '0' ? version : `${[...epochs][0]}:${version}`) : null;
}

async function assessAzureLinuxOval(inventory, opts = {}) {
	const result = { matches: [], observations: [], coverage: [], warnings: [], assessments: [], withdrawn: [] };
	const scope = release(inventory?.distribution);
	if (!scope) return result;
	if (!scope.published) {
		result.coverage.push({ source: SOURCE, execution: 'not-applicable', result: 'not-consulted', expected: false, reason: `Microsoft publishes no OVAL data for ${scope.name}.` });
		return result;
	}
	const packages = (inventory.packages || []).filter(p => p.manager === 'rpm' && p.name && !['third-party', 'ambiguous'].includes(p.packageOrigin?.status));
	if (!packages.length) { result.coverage.push({ source: SOURCE, execution: 'not-applicable', result: 'not-applicable' }); return result; }

	const repository = repositoryOf(opts), namespace = `${SOURCE}:${scope.key}`;
	let saved = repository.get(namespace, 'definitions')?.value, failure = null;
	if (saved?.format !== FORMAT) saved = null;
	const policy = require('../../cache/policy');
	const stale = () => !saved || !(Date.now() - saved.fetchedAt < TTL_MS || policy.reuseSaved(saved.fetchedAt)) || saved.fetchedAt > Date.now();
	if (!opts.offline && (stale() || policy.pastMaxAge(saved.fetchedAt, Date.now(), 'azurelinux') || opts.forceUpdate || opts.refresh)) {
		try { saved = await refresh(scope.key, opts); repository.put(namespace, 'definitions', saved, { fetchedAt: saved.fetchedAt }); }
		catch (error) { if (opts.signal?.aborted) throw error; failure = error; result.warnings.push({ type: 'source-unavailable', source: SOURCE, message: `Azure Linux OVAL: ${error.message}${saved && policy.withinMaxAge(saved.fetchedAt) ? '; saved data retained.' : ''}` }); }
	}
	// --max-advisory-age: saved definitions older than the bound are no answer, as if none were saved.
	if (saved && !policy.withinMaxAge(saved.fetchedAt)) {
		const reason = policy.tooOld(`The saved Microsoft OVAL data for ${scope.name}`, saved.fetchedAt);
		const note = policy.savedDataNote(opts.offline, SOURCE, 'too-old', saved.fetchedAt);
		result.warnings.push({ type: 'source-unavailable', source: SOURCE, message: `Azure Linux OVAL: ${reason}.`, ...note });
		result.coverage.push({ source: SOURCE, execution: 'failed', result: 'indeterminate', release: scope.name, reason, fetchedAt: saved.fetchedAt, ...note });
		return result;
	}
	if (!saved) {
		const note = policy.savedDataNote(opts.offline, SOURCE, 'missing');
		if (opts.offline) result.warnings.push({ type: 'source-unavailable', source: SOURCE, message: `Azure Linux OVAL: no saved data for ${scope.name}.`, ...note });
		result.coverage.push({ ...note, source: SOURCE, execution: failure ? 'failed' : 'not-run', result: 'indeterminate', release: scope.name, reason: failure?.message || `No Microsoft OVAL data cached for ${scope.name}.` });
		return result;
	}

	const depKey = dep => [dep.manager || '', dep.name || '', dep.version || '', dep.architecture || ''].join('\0');
	const reported = new Map();
	for (const match of opts.confirmedMatches || []) if (match?.dep) for (const id of [match.cve?.id, ...(match.cve?.aliases || []), ...(match.cve?.upstream || []), ...(match.cve?.related || [])])
		if (typeof id === 'string') { const key = depKey(match.dep) + '\0' + id; (reported.get(key) || reported.set(key, []).get(key)).push(match); }
	const url = REPOSITORY.replace('https://raw.githubusercontent.com/', 'https://github.com/').replace(/\/main\/$/, '/blob/main/') + FILES[scope.key];
	const unknown = [];
	let examined = 0, skipped = 0, already = 0, completed = 0;
	const fixOf = statement => statement.patchable ? statement.criteria?.find(([operator]) => operator === '<')?.[1]?.replace(/^0:/, '') || null : null;
	// An Azure Linux OSV record bounded by "last_affected" alone (`lastAffected`,
	// lib/system-inventory/advisories.js) states a CVE unfixed up to the build it names, where this
	// file, which Microsoft regenerates several times a day, may state otherwise for the same package
	// and CVE. When a definition states the installed build affected, the finding stays and names
	// that definition's fix, if it has one, instead of claiming none. When the definitions state the
	// build fixed, by a fix it already includes, the OVAL file is followed: it names the fixing build
	// and the changelogs agree (openssl 1.1.1k-38.cm2: AZL-75348 "last_affected 1.1.1k-38",
	// definition 75348 "less than 1.1.1k-38.cm2", a build whose changelog lists the matching OpenSSL
	// fixes). The finding is withdrawn (`withdrawn`) and kept as an observation naming both
	// statements. A definition that cannot be evaluated changes nothing.
	const weigh = (matches, dep, statements) => {
		const open = matches.filter(m => m.cve?.lastAffected && !m.cve.fixVersion && m.cve.distributionAdvisory?.source === 'Azure Linux' && !result.withdrawn.includes(m));
		if (!open.length) return;
		const verdicts = statements.map(([statement, sourceSide]) => {
			const version = installedVersion(dep, sourceSide, statement);
			return { statement, verdict: version ? affected(version, statement.criteria, comparing(version)) : null };
		});
		if (verdicts.some(v => v.verdict === null)) return;
		const affecting = verdicts.filter(v => v.verdict);
		if (affecting.length) {
			const fixing = affecting.find(v => v.statement.patchable)?.statement;
			if (!fixing) return;
			for (const match of open.filter(m => m.cve.distributionStatus)) {
				delete match.cve.distributionStatus;
				Object.assign(match.cve, { fixVersion: fixOf(fixing), osvRefs: [...(match.cve.osvRefs || []), { type: 'ADVISORY', url }] });
			}
			if (open.some(m => m.cve.fixVersion)) completed++;
			return;
		}
		const fixed = verdicts.find(v => v.statement.patchable)?.statement;
		if (!fixed) return;
		for (const match of open) {
			result.withdrawn.push(match);
			const bound = String(match.cve.lastAffected).trim(), fix = fixOf(fixed);
			result.observations.push({ dep: match.dep, cveId: fixed.cve, source: SOURCE, status: 'fixed', sourceUrl: url,
				reason: `Microsoft's OVAL definition ${fixed.def} states the fix in ${fix}; the OSV record's last affected bound (${match.cve.sourceAdvisoryId}, ${bound}) is older than that statement.`,
				evidence: { release: scope.name, definition: fixed.def, fixedIn: fix, osvRecord: match.cve.sourceAdvisoryId, lastAffected: bound } });
		}
	};
	for (const dep of packages) {
		// A package another vendor built under a Microsoft name is not the package Microsoft describes.
		if (!scope.built.test(`${dep.version || ''} ${dep.release || ''}`)) { skipped++; continue; }
		examined++;
		const found = new Set(), names = [[dep.name, false], ...(dep.sourceName && dep.sourceName !== dep.name ? [[dep.sourceName, true]] : [])], before = unknown.length;
		for (const [name, sourceSide] of names) for (const statement of saved.packages[name] || []) {
			if (found.has(statement.cve)) continue;
			const confirmed = reported.get(depKey(dep) + '\0' + statement.cve);
			if (confirmed) {
				already++; found.add(statement.cve);
				weigh(confirmed, dep, names.flatMap(([other, side]) => (saved.packages[other] || []).filter(s => s.cve === statement.cve).map(s => [s, side])));
				continue;
			}
			const version = installedVersion(dep, sourceSide, statement), verdict = version ? affected(version, statement.criteria, comparing(version)) : null;
			if (verdict === null) { unknown.push({ id: statement.cve, package: dep.name, version: dep.version, reason: `Microsoft OVAL definition ${statement.def} does not establish whether this version is affected.` }); continue; }
			if (!verdict) continue;
			found.add(statement.cve);
			result.matches.push({ dep, source: SOURCE, cve: { id: statement.cve, summary: statement.title, description: statement.title,
				severity: statement.severity, score: null, fixVersion: fixOf(statement), published: statement.date, modified: null, aliases: [], upstream: [], related: [],
				sourceAdvisoryId: `${scope.name} OVAL definition ${statement.def}`, distributionAdvisory: { source: 'Microsoft', release: scope.name },
				// "No patch is available currently": affected up to the version named, no fix to name.
				...(statement.patchable ? {} : { distributionStatus: { source: 'Microsoft', release: scope.name, state: 'No patch available' } }),
				advisorySource: url, osvRefs: [{ type: 'ADVISORY', url }] } });
		}
		// The whole release's statements were read for this version: a package advisory source besides OSV.
		if (!failure && unknown.length === before) opts.onPackageConsulted?.(dep, SOURCE, saved.fetchedAt);
	}
	if (unknown.length) result.warnings.push({ ...require('../../scan/diagnostics').advisoryEvidenceDiagnostic(unknown), source: SOURCE });
	const old = stale();
	if (old && !failure && !opts.offline) result.warnings.push({ type: 'source-stale', source: SOURCE, message: 'Azure Linux OVAL data is older than a day.' });
	result.coverage.push({ source: SOURCE, execution: failure ? 'partial' : 'completed', result: unknown.length ? 'indeterminate' : result.matches.length ? 'affected' : 'no-match',
		release: scope.name, count: examined, ...(skipped ? { skipped } : {}), ...(already ? { alreadyReported: already } : {}),
		...(completed ? { fixesCompleted: completed } : {}), ...(result.withdrawn.length ? { withdrawn: result.withdrawn.length } : {}), ...(unknown.length ? { unknown: unknown.length, affectsAssessment: true } : {}),
		advisories: saved.count, fetchedAt: saved.fetchedAt, published: saved.published, ...(failure ? { reason: failure.message } : {}) });
	return result;
}

module.exports = { assessAzureLinuxOval, release, SOURCE };
