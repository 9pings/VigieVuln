'use strict';
// Which published version fixes a finding. The advisories are taken at their word: a version one of them states fixed
// is the fix, even when another source names none. Then the versions actually published for the package are read from its
// registry and put to the same advisories, so that every finding can say:
// - fixVersion: the version an advisory names, else the first published one its affected ranges leave out ("<= 2.13.0" → 2.14.0);
// - branchRelease: the last release of the installed branch (major.minor), and whether the advisories still affect it;
// - latestRelease: the last release of all, and the same question. Both affected: there is no fix to install.
// A distribution's package follows its distribution: the later releases of Debian that fix it, from the tracker already read.
const NAMESPACE = 'published-versions-v2';
const TTL_MS = 24 * 3600 * 1000;

/** The version ordering of an ecosystem: (a, b) → -1 | 0 | 1 | null when it cannot be told. */
function comparatorFor(ecosystem) {
	const safe = fn => (a, b) => { try { const c = fn(String(a), String(b)); return Number.isFinite(c) ? Math.sign(c) : null; } catch { return null; } };
	if (ecosystem === 'maven' || ecosystem === 'gradle') return safe(require('../codecs/maven/version').compareMavenVersions);
	if (ecosystem === 'composer' || ecosystem === 'wordpress') return safe(require('../providers/packagist/audit').cmpComposerVersions);
	if (ecosystem === 'ruby') return safe(require('../codecs/ruby/version').compareRubyVersions);
	if (ecosystem === 'pypi') return safe((a, b) => { const pep = require('@renovatebot/pep440'); return pep.valid(a) && pep.valid(b) ? pep.compare(a, b) : NaN; });
	if (ecosystem === 'nuget') return safe((a, b) => {
		const [x, y] = [a, b].map(v => /^(\d+(?:\.\d+){0,3})(-[0-9A-Za-z.-]+)?(?:\+.*)?$/.exec(v)); if (!x || !y) return NaN;
		const [p, q] = [x, y].map(m => m[1].split('.').map(Number));
		for (let i = 0; i < 4; i++) if ((p[i] || 0) !== (q[i] || 0)) return (p[i] || 0) - (q[i] || 0);
		// NuGet compares prerelease labels without case.
		const [l, r] = [x, y].map(m => m[2]?.toLowerCase());
		return l === r ? 0 : !l ? 1 : !r ? -1 : require('../providers/osv/db').compareSemver('0.0.0' + l, '0.0.0' + r) ?? NaN;
	});
	return safe((a, b) => { const c = require('../providers/osv/db').compareSemver(a.replace(/^v/, ''), b.replace(/^v/, '')); return c == null ? NaN : c; });
}

/** Is `candidate` a later release than `installed`? A version the ecosystem's ordering cannot read is compared on its leading numbers only. */
function isLater(ecosystem, candidate, installed) {
	const order = comparatorFor(ecosystem)(candidate, installed);
	if (order !== null) return order > 0;
	const [x, y] = [candidate, installed].map(v => /^v?(\d+(?:\.\d+)*)/.exec(String(v))?.[1].split('.').map(Number));
	if (!x || !y) return false;
	for (let i = 0; i < Math.max(x.length, y.length); i++) if ((x[i] || 0) !== (y[i] || 0)) return (x[i] || 0) > (y[i] || 0);
	return false;
}

// "custom" bounds that are plain dotted numbers are ordered as such. Detection keeps its stricter rule: the question here
// is only which published version the range leaves out.
const PLAIN = /^\d+(?:\.\d+)*(?:-?(?:rc|alpha|beta)\.?\d*)?$/i;
const ordered = ranges => (ranges || []).map(r => /^custom$/i.test(r?.versionType || '') && PLAIN.test(r.version) && PLAIN.test(r.lessThan ?? r.lessThanOrEqual ?? '') ? { ...r, versionType: 'maven' } : r);
// "Affected before 2.11.4" names the version that fixes it, even when the record does not state the others (default "unknown").
const outside = p => p.defaultStatus === 'unknown' && (p.ranges || []).some(r => r?.status === 'affected' && r.lessThan != null && r.lessThan !== '*') ? 'unaffected' : p.defaultStatus;

/** Does this evidence say the version is affected? true | false | null. */
function evidenceVerdict(evidence, version) {
	try {
		if (evidence.kind === 'cve') {
			const { affectedVerdict } = require('../providers/cveproject/version-verdict');
			const states = evidence.providers.map(p => affectedVerdict(String(version), ordered(p.ranges), outside(p)));
			return states.includes(true) ? true : states.length && states.every(s => s === false) ? false : null;
		}
		if (evidence.kind === 'native') {
			const states = evidence.entries.map(a => require('../advisories/native-package-match').versionVerdict(String(version), a, evidence.ecosystem));
			return states.includes(true) ? true : states.length && states.every(s => s === false) ? false : null;
		}
		if (evidence.kind === 'composer') return require('../providers/packagist/audit').satisfiesComposerConstraint(String(version), evidence.constraint);
		if (evidence.kind === 'osv') {
			const { vulnVerdict } = require('../providers/osv/db');
			return vulnVerdict(String(version).replace(/^v(?=\d)/, ''), { affected: evidence.affected }, evidence.ecosystem, { source: evidence.source, compareVersion: require('../providers/osv/query').fixComparator(evidence.ecosystem) });
		}
		if (evidence.kind === 'nvd') {
			const { matchVersionRange } = require('../providers/nvd/cpe'), states = evidence.leaves.map(leaf => matchVersionRange(String(version), leaf));
			return states.includes(true) ? true : states.length && states.every(s => s === false) ? false : null;
		}
		if (evidence.kind === 'versions') return Object.hasOwn(evidence.verdicts, version) ? evidence.verdicts[version] : null;
	} catch { /* an evidence that cannot be evaluated says nothing */ }
	return null;
}

/** All the evidence of a finding: one source that says affected is enough, one that says fixed too when none contradicts it. */
function affectedAt(cve, version) {
	const states = (cve._affects || []).map(e => evidenceVerdict(e, version));
	return states.includes(true) ? true : states.includes(false) ? false : null;
}

const branchOf = version => /^v?(\d+)\.(\d+)/.exec(String(version))?.slice(1, 3).join('.') ?? null;
const PRERELEASE = /(?:^|[-._+]|\d)(?:alpha|beta|preview|pre|rc|cr|dev|snapshot|canary|next|nightly|ea|(?:m|a|b|c|pr)(?=\d))\d*(?:[-._]\d+)*(?:$|[-._+])/i;
// What follows "+" is build metadata (SemVer, NuGet, Composer) or a local version (PEP 440), never a prerelease; Maven reads it as a qualifier.
const isPrerelease = (version, ecosystem) => PRERELEASE.test(ecosystem === 'maven' || ecosystem === 'gradle' ? version : String(version).replace(/\+.*$/, ''));
// "32.1.3-jre" and "32.1.3-android" are two lines of releases: a version is only compared within its own.
const flavour = v => /[-.](jre|android|jdk\d+|java\d+|native-mt)\d*$/i.exec(String(v))?.[1].toLowerCase() || '';

/** Annotate the findings of one package version from its published versions. */
function annotate(matches, versions, ecosystem) {
	const compare = comparatorFor(ecosystem);
	for (const m of matches) {
		const installed = String(m.dep.version), cve = m.cve, own = branchOf(installed);
		const later = versions.filter(v => !isPrerelease(v, ecosystem) && flavour(v) === flavour(installed) && compare(v, installed) > 0).sort((a, b) => compare(a, b) || 0);
		// An advisory that names the fix is believed for the later versions of that same branch.
		const verdict = v => {
			const state = affectedAt(cve, v);
			return state === null && cve.fixVersion && branchOf(cve.fixVersion) === branchOf(v) && compare(v, cve.fixVersion) >= 0 ? false : state;
		};
		if (!cve.fixVersion) {
			// An advisory may leave out a branch that was no longer maintained ("5.3.x and 6.1.x are affected"): 6.0.0 is not a fix.
			// The first unaffected version counts right after an affected one of its branch, or when none after it is affected.
			const states = later.map(verdict), open = states.lastIndexOf(true);
			const first = later.find((v, i) => states[i] === false && (i > open || i > 0 && states[i - 1] === true && branchOf(later[i - 1]) === branchOf(v)));
			if (first) { cve.fixVersion = first; cve.fixEvidence = 'first-unaffected-release'; cve.fixEvaluation = 'verified'; }
		}
		const state = version => ({ version, fixed: { true: false, false: true }[verdict(version)] ?? null });
		const branch = own == null ? null : later.filter(v => branchOf(v) === own).at(-1) || installed;
		const latest = later.at(-1) || installed; // nothing published after it
		if (branch) cve.branchRelease = state(branch);
		if (latest) cve.latestRelease = state(latest);
	}
}

// The published versions of a package, from the registry that serves it.
async function fetchVersions(dep, ctx) {
	const { ecosystem } = dep, registries = ctx.registriesFor?.(ecosystem === 'yarn' ? 'npm' : ecosystem) || [], opts = { registries, ...(ctx.fetcher ? { fetcher: ctx.fetcher } : {}) };
	const full = [dep.namespace || dep.groupId, dep.name || dep.artifactId].filter(Boolean).join('/');
	const keys = object => object && typeof object === 'object' && !Array.isArray(object) ? Object.keys(object) : null;
	if (ecosystem === 'maven' || ecosystem === 'gradle') {
		const { fetchMavenMetadata, buildRepoList } = require('../providers/maven/repo');
		const hit = await fetchMavenMetadata(ctx.mavenRepos?.length ? ctx.mavenRepos : buildRepoList([], []), dep.groupId, dep.artifactId, { userAgent: 'vigievuln-outdated-checker' });
		return hit?.body ? require('../maintenance/outdated').parseMavenMetadataVersions(hit.body) : null;
	}
	if (ecosystem === 'composer') {
		if (require('../providers/packagist/audit').belongsToOtherComposerRegistry(dep)) return null;
		const pkg = await require('../codecs/composer/registry').fetchPackage(full.toLowerCase(), opts);
		return pkg?.error ? null : keys(pkg?.versions)?.filter(v => /^v?\d+(\.\d+)*(?:-?p(?:l|atch)?\d*)?$/i.test(v)).map(v => v.replace(/^v/, '')) || null;
	}
	if (ecosystem === 'npm' || ecosystem === 'yarn') {
		const doc = await require('../codecs/npm/registry').fetchPackument(require('../providers/osv/query').osvPkgName(dep), opts);
		const all = doc?.error ? null : keys(doc?.versions), kept = all?.filter(v => !doc.versions[v]?.deprecated);
		return kept?.length ? kept : all; // a package deprecated as a whole still has a last version
	}
	if (ecosystem === 'pypi') {
		const doc = await require('../codecs/pypi/registry').fetchProject(dep.name || dep.artifactId, opts);
		return doc?.error ? null : keys(doc?.releases)?.filter(v => doc.releases[v]?.length && !doc.releases[v].every(f => f.yanked)) || null;
	}
	if (ecosystem === 'nuget') {
		const doc = await require('../codecs/nuget/registry').fetchRegistration(dep.name || dep.artifactId, { ...opts, version: dep.version });
		return doc?.error || !doc ? null : (doc.items || []).flatMap(p => p.items || []).map(l => l.catalogEntry).filter(e => e?.version && e.listed !== false).map(e => e.version);
	}
	if (ecosystem === 'cargo') {
		const res = await require('../providers').getResource('cargo', 'crate-index', { name: dep.name || dep.artifactId }, { fetcher: ctx.fetcher });
		return res.ok ? (await res.text()).trim().split(/\r?\n/).filter(Boolean).map(l => JSON.parse(l)).filter(r => !r.yanked).map(r => r.vers) : null;
	}
	if (ecosystem === 'go') {
		const mod = require('../providers/osv/query').osvPkgName(dep), registry = require('../codecs/go/registry');
		if (!registries.length) {
			try {
				const res = await require('../providers').getResource('go', 'module-versions', { module: registry.escapeModule(mod) }, { fetcher: ctx.fetcher });
				const list = res.ok ? (await res.text()).split(/\s+/).filter(v => /^v\d/.test(v)) : [];
				if (list.length) return list.map(v => v.replace(/^v/, ''));
			} catch { /* the last version alone, below */ }
		}
		const last = await registry.fetchLatest(mod, opts);
		return last?.latest ? [last.latest] : null;
	}
	if (ecosystem === 'ruby') {
		const doc = await require('../codecs/ruby/registry').fetchGem(dep.name || dep.artifactId, opts);
		return doc?.version ? [doc.version] : null;
	}
	return null;
}

const packageKey = dep => JSON.stringify([dep.ecosystem === 'yarn' ? 'npm' : dep.ecosystem, dep.namespace || dep.groupId || '', dep.name || dep.artifactId || '']);

async function versionsOf(dep, repo, ctx) {
	const policy = require('../cache/policy'), key = packageKey(dep), saved = repo.get(NAMESPACE, key);
	if (saved && (ctx.offline || policy.fresh(saved.fetchedAt, TTL_MS) && !policy.shouldForceUpdate?.())) return saved.value;
	if (ctx.offline) return null;
	let versions = null;
	try { versions = await fetchVersions(dep, ctx); } catch { /* a registry that does not answer: the saved list, else none */ }
	if (!versions?.length) return saved?.value || null;
	versions = [...new Set(versions.filter(v => typeof v === 'string' && v.length < 100))];
	repo.put(NAMESPACE, key, versions, { fetchedAt: Date.now() });
	return versions;
}

// WordPress core: WPVulnerability answers for one version, without a fixed version. The same question is asked for the
// last release of the installed branch and for the last release: a vulnerability absent from the answer is fixed there.
async function wordpressReleases(matches, repo, ctx) {
	const cycles = await require('../maintenance/outdated').getEolCycles('wordpress', { offline: ctx.offline });
	const releases = [...new Set((cycles || []).map(c => c.latest).filter(v => /^\d+(\.\d+)+$/.test(v || '')))];
	if (!releases.length) return;
	const compare = comparatorFor('wordpress'), { fetchComponent, advisoryIdsAt } = require('../providers/wpvulnerability/assess');
	const byVersion = new Map();
	for (const m of matches) { if (!byVersion.has(m.dep.version)) byVersion.set(m.dep.version, []); byVersion.get(m.dep.version).push(m); }
	for (const [installed, list] of byVersion) {
		const last = [...releases].sort((a, b) => compare(a, b) || 0).at(-1), branch = releases.find(v => branchOf(v) === branchOf(installed));
		const verdicts = new Map();
		for (const version of new Set([branch, last].filter(Boolean))) {
			try { verdicts.set(version, advisoryIdsAt(await fetchComponent({ kind: 'core', subject: version }, ctx))); }
			catch { /* that version stays without a verdict */ }
		}
		for (const m of list) if (String(m.source).split('+').includes('wpvulnerability')) {
			const ids = [m.cve.id, ...(m.cve.aliases || [])];
			const evidence = { kind: 'versions', verdicts: Object.fromEntries([...verdicts].map(([v, known]) => [v, ids.some(id => known.has(id))])) };
			m.cve = { ...m.cve, _affects: [...(m.cve._affects || []), evidence] };
		}
		annotate(list, [...new Set([installed, branch, last].filter(Boolean))], 'wordpress');
		// Only two later versions were asked: the first of them that is fixed is a fix, not the first one published.
		for (const m of list) if (m.cve.fixEvidence === 'first-unaffected-release') m.cve.fixEvidence = 'unaffected-release';
	}
}

// Debian: no fix for the installed release, but the tracker states the one of a later stable release.
const DEBIAN = ['buster', 'bullseye', 'bookworm', 'trixie', 'forky', 'duke'];
function debianLaterReleases(matches, repo, cycles) {
	const { withinMaxAge } = require('../cache/policy'), snapshots = new Map(), compare = require('../system-inventory/versions').debian;
	const released = new Set((cycles || []).filter(c => c.releaseDate && Date.parse(c.releaseDate) <= Date.now()).map(c => String(c.codename || '').toLowerCase()));
	for (const m of matches) {
		const d = m.dep.distribution, codename = String(d?.codename || '').toLowerCase(), at = DEBIAN.indexOf(codename);
		if (at < 0 || m.cve.fixVersion || m.cve.laterBranchFix || m.cve.renamedPackageFix || ['third-party', 'ambiguous'].includes(m.dep.packageOrigin?.status)) continue;
		const ns = `freexian-tracker:v1:${d.versionId}:${codename}`;
		if (!snapshots.has(ns)) { const saved = repo.get(ns, 'snapshot'); snapshots.set(ns, saved && withinMaxAge(saved.fetchedAt) ? saved.value : null); }
		const records = snapshots.get(ns)?.packages?.[m.dep.sourceName];
		const record = [m.cve.id, ...(m.cve.aliases || [])].map(id => records?.[id]).find(Boolean);
		if (!record?.releases) continue;
		const fixes = DEBIAN.slice(at + 1).filter(r => released.has(r)).map(r => ({ r, x: record.releases[r] }))
			.filter(({ x }) => x?.status === 'resolved' && typeof x.fixed_version === 'string' && x.fixed_version !== '0' && compare(x.fixed_version, m.dep.sourceVersion || m.dep.version) > 0)
			.map(({ r, x }) => ({ branch: r, version: x.fixed_version }));
		if (fixes.length) m.cve = { ...m.cve, laterBranchFix: { branch: codename, eol: null, fixes } };
	}
}

const REGISTRIES = new Set(['maven', 'gradle', 'composer', 'npm', 'yarn', 'pypi', 'nuget', 'cargo', 'go', 'ruby']);
/**
 * Complete the findings with the versions that fix them. Only packages that already have a finding are asked for: their
 * names were sent to the advisory sources before. A registry that does not answer leaves the advisories' own statement.
 */
async function applyPublishedReleases(matches, ctx = {}) {
	const repo = ctx.repository || require('../cache/repository').createCacheRepository(ctx.cacheDir || require('../cache/directory').getCacheDir());
	const open = (matches || []).filter(m => m?.dep?.version && m.cve?.id && !m.malicious && !/\$\{|SNAPSHOT/i.test(m.dep.version));
	const groups = new Map();
	for (const m of open) if (REGISTRIES.has(m.dep.ecosystem)) { const k = packageKey(m.dep); if (!groups.has(k)) groups.set(k, []); groups.get(k).push(m); }
	const limit = require('p-limit')(12); let done = 0;
	await Promise.all([...groups.values()].map(list => limit(async () => {
		const versions = await versionsOf(list[0].dep, repo, ctx);
		if (versions?.length) annotate(list, versions, list[0].dep.ecosystem);
		ctx.onProgress?.(++done, groups.size);
	})));
	const { applySuccessors, assessWithOsv } = require('./successors');
	await applySuccessors(open.filter(m => REGISTRIES.has(m.dep.ecosystem)), { obsolete: ctx.obsolete,
		lastVersion: async dep => { const compare = comparatorFor(dep.ecosystem); return ((await versionsOf(dep, repo, ctx)) || []).filter(v => !isPrerelease(v, dep.ecosystem)).sort((a, b) => compare(a, b) || 0).at(-1) || null; },
		assess: ctx.assess || (deps => assessWithOsv(deps, { offline: ctx.offline, cacheDir: ctx.cacheDir, ...(ctx.fetcher ? { fetcher: ctx.fetcher } : {}) })) });
	const core = open.filter(m => m.dep.ecosystem === 'wordpress' && m.dep.groupId === 'wordpress-core');
	if (core.length) await wordpressReleases(core, repo, ctx);
	const debian = open.filter(m => m.dep.ecosystem === 'system' && m.dep.distribution?.id === 'debian');
	if (debian.length) debianLaterReleases(debian, repo, await require('../maintenance/outdated').getEolCycles('debian', { offline: ctx.offline }));
	return { packages: groups.size };
}

module.exports = { isLater, applyPublishedReleases, affectedAt, evidenceVerdict, annotate, comparatorFor, debianLaterReleases, NAMESPACE };
