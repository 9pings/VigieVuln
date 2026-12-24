'use strict';
/**
 * lib/findings/system-summary.js — the decision view of an assessed system (host, image, disk).
 *
 * A distribution's binary packages share one source package: a kernel CVE is found once per
 * linux-image, linux-headers and linux-libc-dev installed, an OpenSSL CVE once per libssl and
 * openssl. The findings (occurrences) stay as they are; this view counts what a decision is
 * made on — a vulnerability in a source package — and the gesture that closes it:
 *
 *   reboot          the running kernel is affected and a kernel image that fixes it is already
 *                   installed: a reboot onto it closes the vulnerability ("fix installed, reboot
 *                   required")
 *   package-update  the distribution publishes a fixed version: updating the packages closes it
 *   no-fix          no fixed version is published
 *   not-running     a kernel vulnerability of an installed kernel that is not the one running
 *                   (an older image, headers): no exposure until it is booted; removing or
 *                   updating the package closes it
 *
 * The gesture of a (vulnerability, source package) pair is decided by the running kernel when
 * the source package is the kernel's; a finding of a non-running image keeps its own role.
 * Without evidence of the running kernel, kernel findings are counted by their fix like any
 * other package and the running kernel is stated as unknown.
 *
 * Each system also gets an assessment state, kept apart from "no known vulnerability": a
 * release past its end of life has a frozen security tracker, so the absence of findings
 * proves nothing; a target one of whose package groups no source covering it ever checked
 * (offline, the saved data lacks the distribution's or the ecosystem's advisories:
 * lib/scan/freshness.js notAssessed) is 'not-assessed', a limit, never a clean result.
 */
const {uniqueFindings} = require('./summary');
const {matchRunningKernel, kernelImageRelease, installedFix, kernelBoundRelease, runsWithKernel, sameKernelRelease, compareFor} = require('../system-inventory/running-kernel');

const CVE = /^CVE-\d{4}-\d{4,}$/i;
const GESTURES = ['reboot', 'package-update', 'no-fix', 'not-running'];
const OS_MANAGERS = new Set(['dpkg', 'apk', 'rpm']);
const cache = new WeakMap();

// The vulnerabilities a finding stands for: its CVE identifiers, else its advisory identifier.
function vulnerabilityIds(cve = {}) {
	const ids = [...new Set([cve.id, ...(cve.aliases || []), ...(cve.upstream || [])].filter(id => typeof id === 'string' && CVE.test(id)).map(id => id.toUpperCase()))];
	return ids.length ? ids : cve.id ? [String(cve.id)] : [];
}
const isOsPackage = d => d?.ecosystem === 'system' && OS_MANAGERS.has(d.manager);
const sourceOf = d => d.sourceName || d.name || d.artifactId || '';
const active = m => !m.suppressed && !m.cpeFiltered;

/**
 * summary.systems of findings.json and the per-finding context.
 *   payload  {cveMatches, eolResults, warnings, projectInfo:{artifacts}}
 * → {systems:[…], finding(m) → {sourcePackage, gesture, kernel}|null}
 */
function systemSummary(payload = {}) {
	const key = payload.projectInfo?.artifacts || payload.cveMatches;
	const prior = key && cache.get(key);
	const freshness = payload.projectInfo?.verification || payload.projectInfo?.freshness || null;
	if (prior && prior.matches === payload.cveMatches && prior.eol === payload.eolResults && prior.warnings === payload.warnings && prior.freshness === freshness) return prior.value;
	const value = build(payload);
	if (key) cache.set(key, {matches: payload.cveMatches, eol: payload.eolResults, warnings: payload.warnings, freshness, value});
	return value;
}

function build(payload) {
	const artifacts = (payload.projectInfo?.artifacts || []).filter(a => a && a.id);
	const matches = uniqueFindings(payload.cveMatches || []).filter(active);
	const eolResults = payload.eolResults || [];
	const reliability = require('../scan/reliability');
	const warnings = reliability.classifyWarnings(payload.warnings || []);
	const perFinding = new Map();
	const findingKey = m => JSON.stringify([m.dep?.artifactTargetId || '', m.dep?.coordKey || m.dep?.name || '', m.cve?.id || '', m.findingId || '']);
	const systems = [];
	for (const artifact of artifacts) {
		// Windows and Android targets have no OS package findings (one OS update action of their
		// own in the remediation plan): they get the state and lifecycle only.
		const distribution = artifact.distribution || null;
		const own = matches.filter(m => m.dep?.artifactTargetId === artifact.id);
		const os = own.filter(m => isOsPackage(m.dep));
		const packages = (artifact.components || artifact.packages || []).filter(c => OS_MANAGERS.has(c.manager));
		const kernel = matchRunningKernel(packages, artifact.metadata?.runningKernel || null);
		const known = ['installed', 'build-differs', 'assumed'].includes(kernel.state);
		const kernelSources = new Set(kernel.images.map(i => i.sourceName).filter(Boolean));
		const runningImage = kernel.images.find(i => i.running) || null;
		const isRunningImage = d => !!runningImage && d.name === runningImage.name && (d.version || null) === runningImage.version && (!runningImage.architecture || d.architecture === runningImage.architecture);
		// Running: the running image, and the code bound to its release that runs with it (its modules,
		// kernel-core beside kernel on Red Hat). A package built from the kernel sources but bound to no
		// release (linux-perf, bpftool, kernel-tools) is userspace: the booted kernel says nothing about it.
		const bound = d => kernelBoundRelease(d, kernel.images);
		const isRunning = d => isRunningImage(d) || (known && runsWithKernel(d) && sameKernelRelease(bound(d), kernel.release));
		const userspace = d => !bound(d);
		// An image newer than the one that runs, and the code bound to its release: the kernel the next reboot
		// loads. Not set aside: its vulnerabilities are counted (only older images are "remove them").
		const newer = d => !!runningImage && compareFor(d.manager)(d.sourceVersion || d.version || '0', runningImage.sourceVersion || runningImage.version || '0') > 0;
		const nextBoot = d => known && !isRunning(d) && (!!kernelImageRelease(d) || (!!bound(d) && !sameKernelRelease(bound(d), kernel.release))) && newer(d);

		// Groups: (vulnerability, source package).
		const groups = new Map(), pairs = new Set();
		for (const m of os) {
			const source = sourceOf(m.dep);
			for (const id of vulnerabilityIds(m.cve)) {
				pairs.add(JSON.stringify([id, m.dep.name, m.dep.architecture || '']));
				const k = JSON.stringify([id, source]);
				if (!groups.has(k)) groups.set(k, {id, source, members: []});
				groups.get(k).members.push(m);
			}
		}
		const gestures = Object.fromEntries(GESTURES.map(g => [g, {vulnerabilities: 0, findings: 0}]));
		const reboots = new Map();
		for (const group of groups.values()) {
			const kernelSource = kernelSources.has(group.source) || group.members.some(m => kernelImageRelease(m.dep));
			const fixOf = list => list.map(m => m.cve?.fixVersion).find(Boolean) || null;
			let gesture, fixed = null;
			if (kernelSource && known) {
				const running = group.members.filter(m => isRunning(m.dep)), tools = group.members.filter(m => userspace(m.dep) || nextBoot(m.dep));
				if (running.length) {
					const fix = fixOf(running);
					fixed = installedFix(kernel, fix);
					gesture = fixed ? 'reboot' : fix ? 'package-update' : 'no-fix';
				} else if (tools.length) gesture = fixOf(tools) ? 'package-update' : 'no-fix';
				else gesture = 'not-running';
			} else gesture = fixOf(group.members) ? 'package-update' : 'no-fix';
			gestures[gesture].vulnerabilities++;
			if (fixed) reboots.set(fixed.name, fixed);
			for (const m of group.members) {
				const k = findingKey(m), d = m.dep;
				const image = kernelImageRelease(d);
				let role = null, own = gesture;
				if (kernelSource && userspace(d)) own = fixOf([m]) ? 'package-update' : 'no-fix';
				else if (kernelSource && nextBoot(d)) { role = 'installed-next-boot'; own = fixOf([m]) ? 'package-update' : 'no-fix'; }
				else if (kernelSource) {
					// An image that does not run, and the code bound to its release (its modules, its headers): installed, not running.
					role = !known ? (image ? 'running-unknown' : 'kernel-package') : isRunning(d) ? (image ? 'running' : 'kernel-package')
						: image || (bound(d) && !sameKernelRelease(bound(d), kernel.release)) ? 'installed-not-running' : 'kernel-package';
					if (known && !isRunning(d)) own = 'not-running';
				}
				const prev = perFinding.get(k);
				// A finding standing for several CVEs keeps its most demanding gesture.
				const rank = g => ({'package-update': 4, 'no-fix': 3, reboot: 2, 'not-running': 1})[g] || 0;
				if (prev && rank(prev.gesture) >= rank(own)) continue;
				perFinding.set(k, {sourcePackage: group.source, gesture: own,
					...(role ? {kernel: {role, runningRelease: kernel.release, ...(role === 'running' && own === 'reboot' && fixed ? {fixInstalled: fixed} : {})}} : {})});
			}
		}
		for (const m of os) { const f = perFinding.get(findingKey(m)); if (f) gestures[f.gesture].findings++; }

		// Lifecycle of the release (system maintenance lane: endoflife.date, cached).
		const lifecycleHit = eolResults.find(e => e.dep?.artifactTargetId === artifact.id && ['os-release', 'windows-registry'].includes(e.via));
		const lifecycle = lifecycleHit ? {status: lifecycleHit.status || 'eol', product: lifecycleHit.product || null, cycle: lifecycleHit.cycle || null,
			eol: lifecycleHit.eol || null, extendedSupport: lifecycleHit.extendedSupport || null, supportedCycle: lifecycleHit.supportedCycle || null,
			latest: lifecycleHit.latest || null} : null;
		// This target's verification (lib/freshness/verification.js): partly checked, or no package checked at all.
		const verification = payload.projectInfo?.verification || null;
		const checked = verification?.targets?.find(t => t.id === artifact.id) || null;
		const failures = verification ? (checked && ['partial', 'beyond-limit'].includes(checked.state) ? 1 : 0)
			: warnings.filter(w => reliability.isBlocking(w) && (!w.artifactTargetId || w.artifactTargetId === artifact.id)).length;
		// Every package of it not checkable (sources excluded, no source for it): nothing was checked either.
		if (checked && checked.state === 'complete' && !checked.total && checked.notCheckable) checked.state = 'none', checked.unverified = checked.notCheckable;
		const notAssessed = verification ? (checked?.state === 'none' ? [{group: 'distribution', packages: checked.unverified,
			ecosystems: [...new Set((verification.unverified || []).filter(g => g.artifactTargetId === artifact.id && g.scope).map(g => g.scope))].sort()}] : [])
			: (payload.projectInfo?.freshness?.notAssessed || []).filter(t => t.artifactTargetId === artifact.id)
				.map(t => ({group: t.group, packages: t.packages, ecosystems: t.ecosystems || []}));
		const state = lifecycle?.status === 'eol' ? 'end-of-life' : notAssessed.length && !own.length ? 'not-assessed' : failures ? 'incomplete' : own.length ? 'vulnerable' : !distribution ? 'not-identified'
			: notAssessed.length ? 'not-assessed' : 'no-known-vulnerability';
		systems.push({
			artifactTargetId: artifact.id,
			distribution: distribution ? {id: distribution.id || null, versionId: distribution.versionId || null, name: distribution.name || null} : null,
			state,
			...(notAssessed.length ? {notAssessed} : {}),
			lifecycle,
			findings: {
				occurrences: own.length,
				osPackageOccurrences: os.length,
				vulnerabilityPackagePairs: pairs.size,
				vulnerabilitySourcePairs: groups.size,
				sourcePackages: new Set([...groups.values()].map(g => g.source)).size,
				kev: new Set(os.filter(m => m.cve?.kev).flatMap(m => vulnerabilityIds(m.cve).map(id => id + '\0' + sourceOf(m.dep)))).size,
			},
			gestures,
			runningKernel: {state: kernel.state, release: kernel.release, ...(kernel.build ? {build: kernel.build} : {}), source: kernel.source,
				package: kernel.package, installedImages: kernel.images.length,
				// The images installed beside the one that runs (or is assumed to): no finding of theirs is reported; remove them.
				// Only the older ones: a newer image is the one a reboot takes.
				notRunningImages: known && runningImage ? kernel.images.filter(i => !i.running && compareFor(i.manager)(i.sourceVersion || i.version || '0', runningImage.sourceVersion || runningImage.version || '0') < 0)
					.map(i => ({name: i.name, version: i.version, release: i.release})) : [],
				// The packages bound to those older releases (headers, modules, kbuild…): removed with them.
				notRunningPackages: known && runningImage ? packages.filter(p => !kernelImageRelease(p) && bound(p) && !sameKernelRelease(bound(p), kernel.release)
					&& compareFor(p.manager)(p.sourceVersion || p.version || '0', runningImage.sourceVersion || runningImage.version || '0') < 0)
					.map(p => ({name: p.name, version: p.version, release: bound(p)})) : [],
				// The images newer than the one that runs: the next reboot loads one; their vulnerabilities are counted.
				...(known && runningImage && kernel.images.some(i => !i.running && newer(i)) ? {nextBootImages: kernel.images.filter(i => !i.running && newer(i)).map(i => ({name: i.name, version: i.version, release: i.release}))} : {}),
				...(reboots.size ? {rebootTargets: [...reboots.values()]} : {})},
		});
	}
	return {systems, finding: m => perFinding.get(findingKey(m)) || null};
}

/**
 * What the running kernel leaves open, as notes on what was assessed (limits, never failures):
 * a system with kernel images installed whose running kernel is unknown, is no installed
 * package any more, or runs an older build than its installed package.
 */
function runningKernelNotices(artifacts = []) {
	const {coverageWarning} = require('../scan/reliability');
	const notes = [];
	for (const a of artifacts) {
		const packages = (a.components || a.packages || []).filter(c => OS_MANAGERS.has(c.manager));
		const k = matchRunningKernel(packages, a.metadata?.runningKernel || null);
		const message = k.state === 'assumed'
			? `The running kernel is unknown: the newest installed kernel ${k.release} (${k.package.name} ${k.package.version}), the one the machine boots, is assessed as the running one${k.images.length > 1 ? `; the ${k.images.length - 1} older image(s) are not` : ''}. To assess the kernel that runs, collect the live host, or copy /proc/version (or the output of uname -r into vigievuln-running-kernel) into the tree.`
			: k.state === 'not-installed' ? `The running kernel ${k.release} is not an installed package (removed or replaced since boot): a reboot is pending and the running kernel itself is not assessed.`
			: k.state === 'build-differs' ? `The running kernel ${k.release} is build ${k.build}, older than its installed package ${k.package.version} (upgraded in place): a reboot is pending; the kernel findings are those of the installed package.`
			: null;
		// What the running kernel is (a note on what was assessed, never a failure of the scan: type running-kernel).
		if (message) notes.push(coverageWarning(message, {type: 'running-kernel', artifactTargetId: a.id, code: 'running-kernel-' + k.state, capability: 'advisories', kind: 'limit'}));
		const running = ['installed', 'build-differs'].includes(k.state) ? k.images.find(i => i.running) : null;
		const next = running ? k.images.filter(i => !i.running && compareFor(i.manager)(i.sourceVersion || i.version || '0', running.sourceVersion || running.version || '0') > 0) : [];
		if (next.length) notes.push(coverageWarning(`${next.length} kernel image(s) newer than the running one installed (${next.map(i => `${i.name} ${i.version}`).join(', ')}): the next reboot loads the newest; their vulnerabilities are counted.`,
			{type: 'running-kernel', artifactTargetId: a.id, code: 'running-kernel-next-boot', capability: 'advisories', kind: 'limit', severity: 'info', affectsCompleteness: false, items: next.map(i => `${i.name} ${i.version}`)}));
	}
	return notes;
}

module.exports = {systemSummary, runningKernelNotices, vulnerabilityIds, GESTURES};
