'use strict';
/**
 * lib/reports/terminal.js — the end-of-scan summary printed in the terminal.
 *
 * Shared by the project scan (vigievuln.js) and the system scan (lib/cli-image.js), so both
 * show findings with the same severity labels and colours, notes on what was assessed the
 * same way, and the files written in the same "Output" section. Colours follow chalk's own
 * detection (none in a pipe, with NO_COLOR or FORCE_COLOR=0); nothing here reads the scan's
 * machine-readable outputs or decides an exit code.
 */
const chalk = require('chalk');
const ui = require('../ui');
const S = require('./html/app/severity.js');

// The sign of a level before its count ("💣 1 critical"), where the terminal shows emoji (ui.asciiSigns); a terminal
// without emoji keeps the words alone, which say the level already. Nothing is aligned after a sign.
const signOf = (level, ascii) => ascii ? '' : S.mark(level) + ' ';

// "💣 1 critical  🚨 42 high  ⚠️ 23 medium  🔔 4 low  ℹ️ 2 unrated" in the severity colours, "none" when empty.
function fmtStats(s = {}, { ascii = ui.asciiSigns() } = {}) {
	const sev = ui.sevColor;
	return [
		s.critical ? sev('CRITICAL')(`${signOf(0, ascii)}${s.critical} critical`) : null,
		s.high ? sev('HIGH')(`${signOf(1, ascii)}${s.high} high`) : null,
		s.medium ? sev('MEDIUM')(`${signOf(2, ascii)}${s.medium} medium`) : null,
		s.low ? sev('LOW')(`${signOf(3, ascii)}${s.low} low`) : null,
		s.unknown ? chalk.gray(`${signOf(4, ascii)}${s.unknown} unrated`) : null,
	].filter(Boolean).join('  ') || chalk.gray('none');
}

// "  Label  (n)  extra" — one block of the Results section.
function heading(label, n, extra = '') {
	console.log('\n  ' + chalk.bold(label) + chalk.dim(`  (${n})`) + (extra ? '  ' + extra : ''));
}

const kevBadge = (n, { ascii = ui.asciiSigns() } = {}) => chalk.bgRed.white(n === undefined ? ` ${signOf('kev', ascii)}KEV ` : ` ${signOf('kev', ascii)}${n} KEV `);

// npm deps show as "npm:name", installed OS packages as "<package type>:name", others as "g:a".
// A vendor-less coord (the PHP runtime finding: namespace "" / name "php") has no group to show.
function depLabel(d = {}) {
	if (d.ecosystem === 'system') return `${d.packageType || d.manager || 'os'}:${d.artifactId || d.name}`;
	return d.ecosystem === 'npm' ? `npm:${d.artifactId}` : d.groupId ? `${d.groupId}:${d.artifactId}` : `${d.ecosystem}:${d.artifactId || d.name}`;
}

// One finding: severity, advisory, component and version, then EPSS percentile and KEV unless
// `scores` is false (embedded binaries show where they were found instead).
function findingLine(m, { suffix = '', scores = true } = {}) {
	const sev = ui.sevColor;
	const epss = scores && m.cve?.epssPercentile != null ? chalk.dim(` epss ${Math.round(m.cve.epssPercentile * 100)}%`) : '';
	const kevProduct = scores && m.cve?.kev ? require('../providers/kev/enrich').kevProductLabel(m.cve) : '';
	const kev = scores && m.cve?.kev ? ' ' + kevBadge() + (kevProduct ? chalk.dim(` ${kevProduct}`) : '') : '';
	return '    ' + sev(m.cve?.severity)((m.cve?.severity || 'UNKNOWN').padEnd(8)) + ' ' + chalk.white(m.cve?.id) + '  ' +
		chalk.dim(`${depLabel(m.dep)}:${m.dep?.version}`) + epss + kev + suffix;
}

// What qualifies a finding for the reader's decision, never its verdict: a development
// dependency, the distribution tracker's urgency or no-DSA decision (lib/findings/distribution-context.js),
// and for a system the kernel role and closing gesture (lib/findings/system-summary.js).
function findingNotes(m, system = null) {
	const notes = [];
	if (m.dep?.isDev) notes.push('dev dependency');
	const context = require('../findings/distribution-context').contextLabel(require('../findings/distribution-context').distributionContext(m.cve));
	if (context) notes.push(context);
	if (system?.kernel?.role === 'installed-not-running') notes.push('installed kernel not running');
	if (system?.kernel?.role === 'installed-next-boot') notes.push('installed kernel, loaded at the next reboot');
	else if (system?.kernel?.role === 'kernel-package' && system.gesture === 'not-running') notes.push('not the running kernel');
	if (system?.gesture === 'reboot') notes.push('fix installed, reboot required' + (system.kernel?.fixInstalled?.release ? ` (${system.kernel.fixInstalled.release})` : ''));
	return notes.length ? chalk.dim('  [' + notes.join('; ') + ']') : '';
}

// The first `limit` findings, then how many more the report holds. `context(m)` gives a finding's
// system context; `group(m)` a key under which findings are shown once ("+2 packages").
function printFindings(matches, limit, more = n => `…and ${n} more (see the report)`, { context = null, group = null } = {}) {
	let rows = matches.map(m => ({ m, also: 0 }));
	if (group) {
		const seen = new Map(); rows = [];
		for (const m of matches) {
			const key = group(m);
			if (key && seen.has(key)) { seen.get(key).also++; continue; }
			const row = { m, also: 0 }; rows.push(row); if (key) seen.set(key, row);
		}
	}
	for (const { m, also } of rows.slice(0, limit))
		console.log(findingLine(m, { suffix: (also ? chalk.dim(`  +${ui.count(also, 'package')} of the same source package`) : '') + findingNotes(m, context?.(m)) }));
	if (rows.length > limit) console.log(chalk.dim('    ' + more(rows.length - limit)));
}

// When a lifecycle ends or ended, as the EOL blocks state it.
const eolWhenText = e => e.status === 'unsupported' ? `active support ended ${e.support}` : (e.eol === true || e.eol === 'true' ? 'end of life' : `end of life since ${e.eol}`);

/**
 * Scan issues (VigieVuln's own failures) and notes on what was assessed (limits of the input
 * or of the sources, lib/scan/reliability.js), grouped as the report groups them.
 * `message` may rewrite a warning's message for the terminal (system paths).
 */
function printScanWarnings(warnings = [], { systemIds, message, label = id => id } = {}) {
	if (!warnings.length) return;
	const reliability = require('../scan/reliability');
	const { groupReportWarnings } = require('./notices');
	const shown = message ? warnings.map(w => ({ ...w, message: message(w) })) : warnings;
	const limits = shown.filter(w => reliability.warningKind(w) === 'limit');
	const issues = groupReportWarnings(shown.filter(w => !limits.includes(w)), systemIds);
	const groupedLimits = groupReportWarnings(limits, systemIds);
	console.log();
	if (issues.length) ui.warn(`${ui.count(issues.length, 'scan issue')}:`);
	if (groupedLimits.length) ui.info(`What was assessed: ${ui.count(groupedLimits.length, 'note')} on the input and the sources.`);
	for (const w of [...issues, ...groupedLimits]) {
		// A check folded with its generic duplicates keeps only its detail: name the check.
		const text = w.collector && typeof w.message === 'string' && !w.message.startsWith(w.collector) ? `${w.collector}: ${w.message}` : w.message;
		ui.info(chalk.dim(`[${w.type}] ${text}`));
		// Items may be plain strings or { id, manifestPaths } objects (the
		// unresolved-versions warning carries the defining manifest paths).
		for (const it of (w.items || []).slice(0, 4)) {
			const id = typeof it === 'string' ? it : it.id;
			console.log('      ' + chalk.dim(`· ${label(id)}`));
		}
		if ((w.items || []).length > 4) console.log('      ' + chalk.dim(`· …and ${w.items.length - 4} more`));
	}
}

// What was checked, when, and what was not: the one statement of the verification (lib/freshness/statement.js),
// three lines at most, the same words as the report and the alerts.
function printVerification(verification, lang = 'en') {
	if (!verification) return;
	const { statement } = require('../freshness/statement');
	const s = statement(verification, { lang });
	if (!s.lines.length) return;
	console.log();
	for (const line of s.lines) {
		if (line.level === 'ok') ui.ok(line.text);
		else if (line.level === 'warn') ui.warn(line.text);
		else ui.info(chalk.dim(line.text));
	}
}
/** Former name, kept for callers of 1.5: the freshness block is now the verification. */
function printFreshness() {}
// "▸ Output" with one "✓ label → path" line per written file.
function printOutput(written) {
	if (!written.length) return;
	ui.section('Output');
	for (const [label, file] of written) ui.ok(`${label} → ${chalk.white(file)}`);
}

// A proxy URL without credentials, query or fragment; "configured" when it does not parse.
function proxyLabel(value) {
	try { const url = new URL(value); url.username = ''; url.password = ''; url.search = ''; url.hash = ''; return url.toString(); }
	catch { return 'configured'; }
}

// "OS packages (dpkg) 120 · npm 650 · binary 3": the components of one target by origin.
function componentCounts(deps) {
	const counts = new Map();
	for (const d of deps) {
		const key = d.ecosystem === 'system' ? `OS packages${d.manager ? ` (${d.manager})` : ''}` : d.ecosystem === 'image-product' ? 'runtimes and services' : d.ecosystem || 'other';
		counts.set(key, (counts.get(key) || 0) + 1);
	}
	return [...counts].sort(([a, x], [b, y]) => (b.startsWith('OS') - a.startsWith('OS')) || y - x).map(([key, n]) => `${n} ${key}`).join(chalk.dim(' · '));
}

// "image · linux/arm64", "root filesystem", "VM disk (qcow2) · partition 2", "SBOM".
function targetKind(target) {
	const meta = target.metadata || {};
	const kind = target.kind === 'rootfs' ? (meta.androidPartitions ? meta.diskFormat.replace('Android', 'Android image') : meta.diskFormat ? `VM disk (${meta.diskFormat})` : 'root filesystem') : target.kind === 'sbom' ? 'SBOM' : target.kind || 'target';
	const platform = meta.platform ? require('../images/registry').formatPlatform(meta.platform) : '';
	return [kind, platform, meta.partition ? `partition ${meta.partition}` : ''].filter(Boolean).join(' · ');
}

const truncate = (text, max = 110) => { const plain = String(text || '').replace(/\s+/g, ' ').trim(); return plain.length > max ? plain.slice(0, max - 1) + '…' : plain; };

/**
 * The system scan's results, one block per target (image, root filesystem, disk partition,
 * inventory target, SBOM): what it is, its distribution, its components, its findings by
 * severity with KEV and fixed-version counts, end-of-life distribution and runtimes, whether
 * its assessment is complete (failures only: a limit never makes it incomplete), and its
 * findings in priority order.
 *   artifacts   assessed targets (result.artifacts)
 *   deps        every assessed component (result.resolvedDeps values)
 *   matches     every finding (result.cveMatches)
 *   eolResults  end-of-life results of the system maintenance assessment
 *   blockers    failures that make the report incomplete (reliability.publication().blockers)
 *   limits      notes on what was assessed (warnings of kind 'limit')
 *   name        a target's display name
 */
function printSystemTargets({ artifacts = [], deps = [], matches = [], eolResults = [], blockers = [], limits = [], name = a => a.id, summary = null, verification = null } = {}) {
	const { computeStats } = require('./cve-report');
	const { sortByPriority } = require('../findings/priority');
	const several = artifacts.length > 1;
	const top = several ? 5 : 12;
	const row = (label, value) => console.log('    ' + chalk.dim(String(label).padEnd(12)) + ' ' + value);
	const ofTarget = (list, id, key = x => x.artifactTargetId) => list.filter(x => key(x) === id);
	// The platforms of one image reference are one image (lib/findings/platforms.js): one line counts its
	// vulnerabilities once across them; a platform with the same findings as one printed before says so in one line.
	const groups = require('../findings/platforms').platformGroups(artifacts);
	const pairsOf = id => new Set(ofTarget(matches, id, m => m.dep?.artifactTargetId).filter(m => !m.suppressed && !m.cpeFiltered)
		.map(m => require('../findings/platforms').countingKey(m, groups) || JSON.stringify([m.cve?.id, m.dep?.name, m.dep?.version])));
	// Same findings and same verification state (a platform partly checked is never folded into a complete one).
	const stateOf = id => { const v = verification?.targets?.find(t => t.id === id); return JSON.stringify([v?.state || null, v?.unverified || 0, blockers.filter(w => w.artifactTargetId === id).length]); };
	const signatures = new Map(artifacts.filter(a => groups.has(a.id)).map(a => [a.id, stateOf(a.id) + '\n' + [...pairsOf(a.id)].sort().join('\n')]));
	const printedGroups = new Set(), printedSignature = new Map();
	const platformOf = a => require('../images/registry').formatPlatform(a.metadata?.platform || '');
	for (const artifact of artifacts) {
		const meta = artifact.metadata || {};
		const group = groups.get(artifact.id);
		if (group && !printedGroups.has(group.key)) {
			printedGroups.add(group.key);
			const union = new Set(group.ids.flatMap(id => [...pairsOf(id)]));
			console.log('\n  ' + chalk.bold.white(group.reference) + chalk.dim(`  image · ${group.ids.length} platforms`) + '  ' + chalk.white(ui.count(union.size, 'vulnerability', 'vulnerabilities')) + chalk.dim(' counted once across its platforms'));
		}
		const twin = group ? printedSignature.get(group.key + '\u0000' + signatures.get(artifact.id)) : null;
		if (twin) {
			console.log('\n  ' + chalk.bold.white(name(artifact)) + chalk.dim(`  ${targetKind(artifact)}`) + chalk.dim(`  — same findings as ${platformOf(twin)}`));
			continue;
		}
		if (group) printedSignature.set(group.key + '\u0000' + signatures.get(artifact.id), artifact);
		console.log('\n  ' + chalk.bold.white(name(artifact)) + chalk.dim(`  ${targetKind(artifact)}`));
		const distribution = artifact.distribution;
		const release = distribution?.versionId && !String(distribution.name || '').includes(distribution.versionId) ? ` (${distribution.versionId})` : '';
		row('system', distribution ? chalk.white((distribution.name || distribution.id) + release) : chalk.dim('not identified'));
		const own = ofTarget(deps, artifact.id);
		row('components', chalk.white(String(own.length || artifact.componentCount || 0)) + (own.length ? chalk.dim(' — ') + componentCounts(own) : ''));
		const occurrences = sortByPriority(ofTarget(matches, artifact.id, m => m.dep?.artifactTargetId).filter(m => !m.suppressed && !m.cpeFiltered));
		// Counted per (vulnerability, source package): a distribution's binary packages are one finding (lib/findings/summary.js).
		const pairSeen = new Set(), active = occurrences.filter(m => { const src = m.dep?.ecosystem === 'system' ? m.dep.sourceName || null : null;
			if (!src) return true; const k = m.cve?.id + '\u0000' + src; if (pairSeen.has(k)) return false; pairSeen.add(k); return true; });
		const stats = computeStats(active);
		const fixed = active.filter(m => m.cve?.fixVersion).length;
		const system = summary?.systems.find(x => x.artifactTargetId === artifact.id);
		const devCount = active.filter(m => m.dep?.isDev).length;
		row('findings', chalk.white(String(active.length)) + (active.length ? '  ' + fmtStats(stats) : '') + (stats.kev ? '  ' + kevBadge(stats.kev) : '') +
			(active.length ? chalk.dim(`  · fixed version published for ${fixed}`) : '') + (devCount ? chalk.dim(` · ${devCount} in development dependencies`) : '') +
			(occurrences.length > active.length ? chalk.dim(` · ${ui.count(occurrences.length, 'occurrence')} in binary packages`) : ''));
		if (system) printSystemDecision(system, row);
		if (artifact.androidApplications) printApplications(artifact.androidApplications, row);
		// An end-of-life distribution has its own status line (printSystemDecision).
		const eol = ofTarget(eolResults, artifact.id, e => e.dep?.artifactTargetId).filter(e => !(system?.state === 'end-of-life' && ['os-release', 'windows-registry'].includes(e.via)));
		if (eol.length) row('end of life', signOf('eol', ui.asciiSigns()) + eol.slice(0, 4).map(e => chalk.yellow(productCycle(e)) + chalk.dim(` (${eolWhenText(e)})`)).join(', ') +
			(eol.length > 4 ? chalk.dim(` +${eol.length - 4} more`) : ''));
		// A failure without a target concerns the whole assessment, hence every target.
		const failures = blockers.filter(w => !w.artifactTargetId || w.artifactTargetId === artifact.id);
		const notes = limits.filter(w => !w.artifactTargetId || w.artifactTargetId === artifact.id).length;
		const noteText = notes ? chalk.dim(` · ${ui.count(notes, 'note')} on what was assessed`) : '';
		// This target's own verification (lib/freshness/verification.js): checked, partly, or nothing.
		const checked = verification?.targets?.find(t => t.id === artifact.id);
		const day = at => at ? String(at).slice(0, 10) : null;
		if (system?.state === 'not-assessed') { /* the status row says it */ }
		else if (checked) row('checked', checked.state === 'complete' ? chalk.green(`complete${checked.asOf ? ` as of ${day(checked.asOf)}` : ''}`) + chalk.dim(` · ${ui.count(checked.verified, 'package')} checked`) + noteText
			: checked.state === 'none' ? chalk.yellow(`no package checked (${ui.count(checked.unverified, 'package')})`) + noteText
			: checked.state === 'beyond-limit' ? chalk.yellow(`beyond the limit asked for — ${ui.count(checked.unverified, 'package')}, results from the data of ${day(checked.since) || '?'}`) + noteText
			: checked.unverified ? chalk.yellow(`partly — ${ui.count(checked.unverified, 'package')} not checked of ${checked.total}`) + noteText
			// Every package checked, a check of the target not done (an unreadable file, a required check): say that.
			: chalk.yellow(`partly — ${ui.count((verification.unverified || []).filter(g => g.unit === 'check' && g.artifactTargetId === artifact.id).reduce((n, g) => n + (g.count || 0), 0) || 1, 'check')} not done`) + noteText);
		else if (failures.length) row('checked', chalk.yellow(`partly — ${ui.count(failures.length, 'check')} not done`) + noteText);
		else row('checked', chalk.green('complete') + noteText);
		const groupKey = m => m.dep?.ecosystem === 'system' && m.dep.sourceName ? `${m.cve?.id}\0${m.dep.sourceName}` : null;
		// A kernel that does not run comes after what exposes the system now (same order otherwise).
		const shown = summary ? [...occurrences.filter(m => summary.finding(m)?.gesture !== 'not-running'), ...occurrences.filter(m => summary.finding(m)?.gesture === 'not-running')] : occurrences;
		if (active.length) printFindings(shown, top, undefined, { context: summary?.finding, group: groupKey });
	}
}

const n = value => Number(value || 0).toLocaleString('en-US');
// "Alpine Linux v3.16", not "Alpine Linux v3.16 3.16".
const productCycle = e => !e?.product ? '' : e.cycle && !String(e.product).includes(e.cycle) ? `${e.product} ${e.cycle}` : e.product;
// The decision view of one system (lib/findings/system-summary.js): its state, what a decision
// is made on (a vulnerability in a source package), the gesture closing each, the running kernel.
/** The applications of an Android target: their origins, those no official store is established for, and the lists compared. */
function printApplications(a, row) {
	const words = { factory: 'factory', 'factory-updated': 'factory, updated since', 'google-play': 'Google Play', store: 'other official store', alternative: 'alternative store', adb: 'by ADB', file: 'from a file',
		application: 'by another application', contradictory: 'contradictory origin', 'not-stated': 'origin not stated' };
	row('applications', Object.entries(a.counts).map(([k, v]) => `${words[k]} ${n(v)}`).join(chalk.dim(' · ')));
	const how = x => { const kind = x.update || x.origin;
		return (x.update ? 'factory application, updated since ' : '') + (kind === 'contradictory' ? `${x.by} is named as the installer, but ${x.initiator} started the installation`
			: words[kind] + (x.by && kind !== 'adb' ? ` (${x.by})` : '')); };
	for (const [i, x] of a.outside.entries()) row(i ? '' : 'no store', chalk.white(x.package) + chalk.dim(` — ${how(x)}`));
	const g = a.google;
	if (g) row('by Google', g.recognised ? `${ui.count(g.recognised.length, 'application')} identical to versions in Google's public log` + chalk.dim(` · ${g.absent.length + g.partly.length ? `no full match: ${[...g.partly, ...g.absent].join(', ')} (proves nothing) · ` : ''}log of ${g.fetchedAt.slice(0, 10)}${g.status === 'outdated' ? ', not refreshed' : ''}`)
		: chalk.dim(g.status === 'excluded' ? 'log outside the selected region, not consulted' : g.status === 'not-served' ? 'log not served by the proxy: origin not verified' : 'log not read: origin not verified'));
	const k = a.known, lists = k.lists.map(l => `${l.name} ${!l.files ? l.status === 'excluded' ? 'outside the selected region' : l.status === 'not-served' ? 'not served by the proxy' : 'not read' : `of ${String(l.fetchedAt).slice(0, 10)}`}`).join(', ');
	for (const [i, x] of [...k.exact].sort((x, y) => (x.kind === 'watchware') - (y.kind === 'watchware')).entries()) row(i ? '' : 'listed', (x.kind === 'watchware' ? chalk.yellow : chalk.red.bold)(`${x.package} is ${x.name} (${x.kind === 'watchware' ? 'monitoring application' : x.kind})`) + chalk.dim(` — exact file, ${x.listName}`));
	for (const [i, x] of k.names.entries()) row(i ? '' : 'to check', chalk.white(x.package) + chalk.dim(` — same package name as ${x.listed.map(l => `${l.name} (${l.kind})`).join(', ')}; a name alone is no verdict`));
	row('malware', k.lists.every(l => !l.files) ? chalk.yellow('not compared: no list was read')
		: `${k.exact.length ? '' : 'no compared file is in the lists consulted'}${k.exact.length ? 'see above' : ''}` + chalk.dim(` · ${ui.count(k.compared, 'application')} compared${k.withoutHash ? `, ${k.withoutHash} without a hash` : ''} · ${lists}`));
}
function printSystemDecision(system, row) {
	const f = system.findings, g = system.gestures, life = system.lifecycle;
	if (system.state === 'end-of-life')
		row('status', chalk.yellow.bold(`end of life${life?.eol && life.eol !== 'true' ? ' since ' + life.eol : ''}`) + chalk.yellow(` — ${productCycle(life) || 'this release'} is no longer tracked: an absence of findings does not mean it is safe`) +
			(life?.latest || life?.supportedCycle ? chalk.dim(` · migrate to ${life.supportedCycle || life.latest}`) : ''));
	else if (system.state === 'no-known-vulnerability') row('status', chalk.green('no known vulnerability in the sources consulted'));
	else if (system.state === 'not-identified') row('status', chalk.dim('system not identified: its packages were not assessed against a distribution'));
	else if (system.state === 'not-assessed') row('status', chalk.yellow.bold('no package checked') + chalk.yellow(` — ${(system.notAssessed || []).map(t => `${n(t.packages)} package(s)${t.ecosystems.length ? ` (${t.ecosystems.join(', ')})` : ''}`).join(', ')}: an absence of findings proves nothing for them`));
	if (f.osPackageOccurrences) {
		row('to decide', chalk.white(n(f.vulnerabilitySourcePairs)) + chalk.dim(` vulnerability × source package pairs (${ui.count(f.sourcePackages, 'source package')})`) +
			chalk.dim(` · ${n(f.vulnerabilityPackagePairs)} × binary package · ${ui.count(f.osPackageOccurrences, 'occurrence')}`));
		const parts = [
			g.reboot.vulnerabilities ? chalk.cyan(`reboot onto the installed kernel ${n(g.reboot.vulnerabilities)}`) : null,
			g['package-update'].vulnerabilities ? `package update ${n(g['package-update'].vulnerabilities)}` : null,
			g['no-fix'].vulnerabilities ? chalk.dim(`no published fix ${n(g['no-fix'].vulnerabilities)}`) : null,
			g['not-running'].vulnerabilities ? chalk.dim(`installed kernel not running ${n(g['not-running'].vulnerabilities)}`) : null,
		].filter(Boolean);
		if (parts.length) row('closed by', parts.join(chalk.dim(' · ')));
	}
	const k = system.runningKernel;
	if (k && k.state !== 'no-kernel-package' && (k.installedImages || k.release)) {
		const targets = (k.rebootTargets || []).map(t => t.release).join(', ');
		const text = k.state === 'assumed' ? chalk.yellow(`not known: the newest installed kernel ${k.release} is assessed as the running one`) + chalk.dim(' (collect the live host, or add proc/version or vigievuln-running-kernel to the tree)')
			: k.state === 'unknown' ? chalk.dim('running kernel unknown (add proc/version or vigievuln-running-kernel to the tree, or collect the live host)')
			: k.state === 'not-installed' ? chalk.yellow(`running ${k.release}, not an installed package: a reboot is pending, the running kernel is not assessed`)
			: k.state === 'build-differs' ? chalk.yellow(`running ${k.release} build ${k.build}, older than the installed package ${k.package?.version}: reboot pending; findings are the package's`)
			: chalk.white(`running ${k.release}`) + (targets ? chalk.cyan(` · fix installed (${targets}): reboot required`) : '');
		row('kernel', text);
	}
}

// What a local input is, for the header of system scan and system collect.
function describeLocalInput(file) {
	const fs = require('node:fs'), path = require('node:path');
	const stat = fs.statSync(file, { throwIfNoEntry: false });
	if (stat && require('../system-inventory/android/image/read').isAndroidImage(file)) return { kind: 'Android image', label: file };
	if (stat?.isDirectory()) return fs.existsSync(path.join(file, 'oci-layout')) ? { kind: 'OCI image layout', label: file }
		: { kind: 'root filesystem', label: file === path.parse(file).root ? file + ' (this host)' : file };
	if (require('../artifacts/disk').isDisk(file)) return { kind: 'VM disk', label: file };
	return { kind: 'archive', label: file + ' (image or root filesystem)' };
}

module.exports = { printVerification, printFreshness, describeLocalInput, fmtStats, heading, kevBadge, depLabel, findingLine, findingNotes, printFindings, printSystemDecision, eolWhenText, printScanWarnings, printOutput, proxyLabel, componentCounts, targetKind, printSystemTargets };
