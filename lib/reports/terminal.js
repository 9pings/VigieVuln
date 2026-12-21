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

// "1 critical  42 high  23 medium  4 low" in the severity colours, "none" when empty.
function fmtStats(s = {}) {
	const sev = ui.sevColor;
	return [
		s.critical ? sev('CRITICAL')(`${s.critical} critical`) : null,
		s.high ? sev('HIGH')(`${s.high} high`) : null,
		s.medium ? sev('MEDIUM')(`${s.medium} medium`) : null,
		s.low ? sev('LOW')(`${s.low} low`) : null,
		s.unknown ? chalk.gray(`${s.unknown} unknown`) : null,
	].filter(Boolean).join('  ') || chalk.gray('none');
}

// "  Label  (n)  extra" — one block of the Results section.
function heading(label, n, extra = '') {
	console.log('\n  ' + chalk.bold(label) + chalk.dim(`  (${n})`) + (extra ? '  ' + extra : ''));
}

const kevBadge = n => chalk.bgRed.white(n === undefined ? ' KEV ' : ` ${n} KEV `);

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

// The first `limit` findings, then how many more the report holds.
function printFindings(matches, limit, more = n => `…and ${n} more (see report)`) {
	for (const m of matches.slice(0, limit)) console.log(findingLine(m));
	if (matches.length > limit) console.log(chalk.dim('    ' + more(matches.length - limit)));
}

// When a lifecycle ends or ended, as the EOL blocks state it.
const eolWhenText = e => e.status === 'unsupported' ? `support ended ${e.support}` : (e.eol === true || e.eol === 'true' ? 'EOL' : `EOL ${e.eol}`);

/**
 * Scan issues (VigieVuln's own failures) and notes on what was assessed (limits of the input
 * or of the sources, lib/scan/reliability.js), grouped as the report groups them.
 * `message` may rewrite a warning's message for the terminal (system paths).
 */
function printScanWarnings(warnings = [], { systemIds, message } = {}) {
	if (!warnings.length) return;
	const reliability = require('../scan/reliability');
	const { groupReportWarnings } = require('./notices');
	const shown = message ? warnings.map(w => ({ ...w, message: message(w) })) : warnings;
	const limits = shown.filter(w => reliability.warningKind(w) === 'limit');
	const issues = groupReportWarnings(shown.filter(w => !limits.includes(w)), systemIds);
	const groupedLimits = groupReportWarnings(limits, systemIds);
	console.log();
	if (issues.length) ui.warn(`${issues.length} scan issue(s):`);
	if (groupedLimits.length) ui.info(`What was assessed: ${groupedLimits.length} note(s) on the input and the sources.`);
	for (const w of [...issues, ...groupedLimits]) {
		// A check folded with its generic duplicates keeps only its detail: name the check.
		const text = w.collector && typeof w.message === 'string' && !w.message.startsWith(w.collector) ? `${w.collector}: ${w.message}` : w.message;
		ui.info(chalk.dim(`[${w.type}] ${text}`));
		// Items may be plain strings or { id, manifestPaths } objects (the
		// unresolved-versions warning carries the defining manifest paths).
		for (const it of (w.items || []).slice(0, 4)) {
			const id = typeof it === 'string' ? it : it.id;
			console.log('      ' + chalk.dim(`· ${id}`));
		}
		if ((w.items || []).length > 4) console.log('      ' + chalk.dim(`· …and ${w.items.length - 4} more`));
	}
}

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
	const kind = target.kind === 'rootfs' ? (meta.diskFormat ? `VM disk (${meta.diskFormat})` : 'root filesystem') : target.kind === 'sbom' ? 'SBOM' : target.kind || 'target';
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
function printSystemTargets({ artifacts = [], deps = [], matches = [], eolResults = [], blockers = [], limits = [], name = a => a.id } = {}) {
	const { computeStats } = require('./cve-report');
	const { sortByPriority } = require('../findings/priority');
	const several = artifacts.length > 1;
	const top = several ? 5 : 12;
	const row = (label, value) => console.log('    ' + chalk.dim(String(label).padEnd(12)) + ' ' + value);
	const ofTarget = (list, id, key = x => x.artifactTargetId) => list.filter(x => key(x) === id);
	for (const artifact of artifacts) {
		const meta = artifact.metadata || {};
		console.log('\n  ' + chalk.bold.white(name(artifact)) + chalk.dim(`  ${targetKind(artifact)}`));
		const distribution = artifact.distribution;
		const release = distribution?.versionId && !String(distribution.name || '').includes(distribution.versionId) ? ` (${distribution.versionId})` : '';
		row('system', distribution ? chalk.white((distribution.name || distribution.id) + release) : chalk.dim('not identified'));
		const own = ofTarget(deps, artifact.id);
		row('components', chalk.white(String(own.length || artifact.componentCount || 0)) + (own.length ? chalk.dim(' — ') + componentCounts(own) : ''));
		const active = sortByPriority(ofTarget(matches, artifact.id, m => m.dep?.artifactTargetId).filter(m => !m.suppressed && !m.cpeFiltered));
		const stats = computeStats(active);
		const fixed = active.filter(m => m.cve?.fixVersion).length;
		row('findings', chalk.white(String(active.length)) + (active.length ? '  ' + fmtStats(stats) : '') + (stats.kev ? '  ' + kevBadge(stats.kev) : '') +
			(active.length ? chalk.dim(`  · fixed version published for ${fixed}`) : ''));
		const eol = ofTarget(eolResults, artifact.id, e => e.dep?.artifactTargetId);
		if (eol.length) row('end of life', eol.slice(0, 4).map(e => chalk.yellow(`${e.product}${e.cycle ? ' ' + e.cycle : ''}`) + chalk.dim(` (${eolWhenText(e)})`)).join(', ') +
			(eol.length > 4 ? chalk.dim(` +${eol.length - 4} more`) : ''));
		// A failure without a target concerns the whole assessment, hence every target.
		const failures = blockers.filter(w => !w.artifactTargetId || w.artifactTargetId === artifact.id);
		const notes = limits.filter(w => !w.artifactTargetId || w.artifactTargetId === artifact.id).length;
		const noteText = notes ? chalk.dim(` · ${notes} note(s) on what was assessed`) : '';
		if (failures.length) {
			// One target: the scan issues below are its own. Several: say which failures concern this one.
			row('assessment', chalk.yellow(`incomplete — ${failures.length} check(s) failed`) + (several ? '' : chalk.dim(' (scan issues below)')) + noteText);
			if (several) for (const w of failures.slice(0, 3)) console.log('    ' + ' '.repeat(13) + chalk.yellow('· ') + chalk.dim(truncate(w.message)));
			if (several && failures.length > 3) console.log('    ' + ' '.repeat(13) + chalk.dim(`· …and ${failures.length - 3} more (see below)`));
		} else row('assessment', chalk.green('complete') + noteText);
		if (active.length) printFindings(active, top);
	}
}

// What a local input is, for the header of system scan and system collect.
function describeLocalInput(file) {
	const fs = require('node:fs'), path = require('node:path');
	const stat = fs.statSync(file, { throwIfNoEntry: false });
	if (stat?.isDirectory()) return fs.existsSync(path.join(file, 'oci-layout')) ? { kind: 'OCI image layout', label: file }
		: { kind: 'root filesystem', label: file === path.parse(file).root ? file + ' (this host)' : file };
	if (require('../artifacts/disk').isDisk(file)) return { kind: 'VM disk', label: file };
	return { kind: 'archive', label: file + ' (image or root filesystem)' };
}

module.exports = { describeLocalInput, fmtStats, heading, kevBadge, depLabel, findingLine, printFindings, eolWhenText, printScanWarnings, printOutput, proxyLabel, componentCounts, targetKind, printSystemTargets };
