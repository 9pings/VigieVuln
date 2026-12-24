'use strict';
/**
 * lib/watch/runner.js — run the scans of a check: the ordinary commands, in child processes.
 *
 * A check is what a person would type: `scan <dir>`, `system collect /` then `system scan
 * <inventory>`, `system scan <file|image>`, with the entry's options and the previous findings as
 * baseline (the report's changes chapter). Each child reads the same configuration
 * (config.json, VIGIEVULN_ENV) as a scan run by hand. Their output goes to a log file.
 */
const fs = require('node:fs');
const path = require('node:path');
const { spawn } = require('node:child_process');

const CLI = path.join(__dirname, '..', '..', 'vigievuln.js');
const SCAN_TIMEOUT_MS = 6 * 3600000;

// The standalone executable (bun build --compile): its own script is in the embedded file system,
// /$bunfs/root/… (Windows: B:\~BUN\root\…), as process.argv[1] says; __filename keeps the path of the
// build machine and cannot tell (lib/artifacts/disk.js reads argv[1] the same way).
const isCompiled = ({ versions = process.versions, argv1 = process.argv[1] } = {}) =>
	!!versions.bun && /(?:^|[\\/])(?:\$bunfs|~BUN)[\\/]/.test(String(argv1 || ''));
// This CLI as a command line: node and the script, or the compiled binary alone.
function selfCommand({ execPath = process.execPath, ...runtime } = {}) {
	return isCompiled(runtime) ? [execPath] : [execPath, CLI];
}

// A child past its time gets SIGTERM, then SIGKILL after KILL_GRACE_MS: one that ignores SIGTERM
// never holds the entry's lock for ever. Stopped so, the step is a failure.
const KILL_GRACE_MS = 30000;
const duration = ms => ms >= 3600000 && ms % 3600000 === 0 ? `${ms / 3600000} h` : ms >= 60000 ? `${Math.round(ms / 60000)} min` : `${Math.ceil(ms / 1000)} s`;
function runCliWith(args, { log, timeoutMs = SCAN_TIMEOUT_MS, graceMs = KILL_GRACE_MS, env = process.env, command = selfCommand() } = {}) {
	const [program, ...prefix] = command;
	return new Promise(resolve => {
		fs.mkdirSync(path.dirname(log), { recursive: true, mode: 0o700 });
		const fd = fs.openSync(log, 'a', 0o600);
		fs.writeSync(fd, `$ vigievuln ${args.join(' ')}\n`);
		const child = spawn(program, [...prefix, ...args], { stdio: ['ignore', fd, fd], env: { ...env, FORCE_COLOR: '0', NO_COLOR: '1' }, windowsHide: true });
		let timedOut = false, killer = null;
		const timer = setTimeout(() => {
			timedOut = true;
			child.kill('SIGTERM');
			killer = setTimeout(() => child.kill('SIGKILL'), graceMs);
		}, timeoutMs);
		let finished = false;
		const done = result => {
			if (finished) return;
			finished = true; clearTimeout(timer); clearTimeout(killer);
			try { fs.closeSync(fd); } catch { /* closed */ }
			resolve(result);
		};
		child.on('error', error => done({ code: null, error: error.message }));
		child.on('exit', (code, signal) => done({ code, signal,
			error: timedOut ? `no result within ${duration(timeoutMs)} (stopped by ${signal || `exit ${code}`})` : signal ? `stopped by ${signal}` : null }));
	});
}

// The last meaningful lines of a log: why a step failed, without the whole scan output.
function logTail(log, lines = 3) {
	try {
		return fs.readFileSync(log, 'utf8').split('\n').map(l => l.replace(/\x1b\[[0-9;]*m/g, '').trim())
			.filter(l => l && !l.startsWith('$ ') && !/^[·ℹ]/.test(l)).slice(-lines).join(' | ').slice(0, 400);
	} catch { return ''; }
}

function readFindings(file) {
	try { return require('../findings/diff').validateFindingsDocument(JSON.parse(fs.readFileSync(file, 'utf8'))); }
	catch { return null; }
}

// What made a report incomplete: VigieVuln's own failures (lib/scan/reliability.js), never limits.
function incompleteReasons(doc) {
	// The verification's one statement (lib/freshness/statement.js): what was not checked, where, why.
	if (doc?.verification) return doc.verification.state === 'complete' ? []
		: require('../freshness/statement').statement(doc.verification).lines.filter(l => l.level === 'warn').map(l => l.text);
	if (!doc || doc.summary?.scanReliable !== false) return [];
	const reliability = require('../scan/reliability');
	const reasons = [...new Set((doc.warnings || []).filter(w => w.affectsCompleteness !== false && reliability.warningKind(w) !== 'limit')
		.map(w => String(w.message || w.type || '').replace(/\s+/g, ' ').slice(0, 200)).filter(Boolean))];
	return reasons.length ? reasons.slice(0, 5).concat(reasons.length > 5 ? [`and ${reasons.length - 5} more (see the report)`] : []) : ['see chapter 0 of the report'];
}

// The entry's report language and template (watch add|update|defaults --lang, --report-template, --report-var).
// The entry's freshness (watch add|update --freshness, --refresh-after, --max-age): the scan of each check reads it.
const freshnessArgs = w => [...(w?.freshness?.preset ? ['--freshness', w.freshness.preset] : []),
	...(w?.freshness?.refreshAfter || []).flatMap(v => ['--refresh-after', v]), ...(w?.freshness?.maxAge || []).flatMap(v => ['--max-age', v])];
const reportArgs = (out, baseline, settings = {}) => ['--report-output', out, ...(baseline ? ['--baseline', baseline] : []), ...freshnessArgs(settings.watch),
	...(settings.lang ? ['--lang', settings.lang] : []), ...(settings.reportTemplate ? ['--report-template', settings.reportTemplate] : []),
	...Object.entries(settings.reportVars || {}).flatMap(([k, v]) => ['--report-var', `${k}=${v}`])];

/**
 * Run the scan of an entry into `out`. → { doc, inventory, incomplete: [...], failure: string|null, log }
 * dataDir: the entry's data of the last check (store.dataDir), with its inventories.
 * mode: 'full' (default: collect or acquire again), 'assess' (systems: the last collected inventory,
 * against today's advisories), 'packages-only' (hosts: package databases only), 'collected' (hosts:
 * the inventory the collection unit left in <entry>/collected/).
 * → also collectedAt: when the inventory assessed was collected; packagesAt: a later package refresh.
 */
async function runScan(settings, { out, baseline, entryDir, dataDir = entryDir, mode = 'full', env = process.env, command }) {
	const runCli = (args, options) => runCliWith(args, { ...options, env, command });
	const log = path.join(out, 'check.log'), incomplete = [];
	fs.rmSync(out, { recursive: true, force: true });
	fs.mkdirSync(out, { recursive: true, mode: 0o700 });
	const fail = failure => ({ doc: null, inventory: null, incomplete, failure, log });
	const w = settings.watch || {};
	if (settings.kind === 'project') {
		const args = ['scan', settings.source, ...reportArgs(out, baseline, settings), '--report-html', path.join(out, 'cve-report.html'), '--report-json', path.join(out, 'findings.json'),
			...(w.excludePath?.length ? ['--exclude-path', ...w.excludePath] : []), ...(w.ignoreTest ? ['--ignore-test'] : [])];
		if (!fs.existsSync(settings.source)) return fail(`the project directory ${settings.source} no longer exists`);
		const result = await runCli(args, { log });
		const doc = readFindings(path.join(out, 'findings.json'));
		if (!doc) return fail(`the scan ${result.error || `ended with exit code ${result.code}`}${logTail(log) ? `: ${logTail(log)}` : ''}`);
		return { doc, inventory: null, collectedAt: new Date().toISOString(), incomplete: incompleteReasons(doc), failure: null, log };
	}
	let input = settings.source, inventory = null, packagesAt = null;
	const extra = [], current = path.join(dataDir, 'inventory.json'), full = path.join(dataDir, 'inventory-full.json');
	if (settings.sourceType === 'inventory') {
		if (!fs.existsSync(input)) return fail(`the inventory file ${input} no longer exists`);
	} else if (mode === 'assess') {
		// A passive entry: its last collected inventory, assessed against today's advisories.
		if (!fs.existsSync(current)) return fail(`no inventory collected yet: vigievuln system watch collect ${settings.name}`);
		inventory = path.join(out, 'inventory.json');
		fs.copyFileSync(current, inventory);
		input = inventory;
	} else if (settings.sourceType === 'host') {
		inventory = path.join(out, 'inventory.json');
		if (mode === 'packages-only') {
			const base = fs.existsSync(full) ? full : current;
			if (!fs.existsSync(base)) return fail(`no full inventory to refresh yet: vigievuln system watch collect ${settings.name}`);
			try {
				const refreshed = await require('./packages').refreshHostInventory(base, inventory);
				incomplete.push(...refreshed.incomplete);
				packagesAt = new Date().toISOString();
			} catch (error) { return fail(`reading the package databases failed: ${error.message}`); }
		} else if (mode === 'collected') {
			const status = require('./store').readJson(path.join(entryDir, 'collected', 'status.json'));
			const collected = path.join(entryDir, 'collected', 'inventory.json');
			if (!status || !fs.existsSync(collected)) return fail('the collection unit left no inventory (see journalctl -u vigievuln-system-watch-collect)');
			if (Date.now() - Date.parse(status.at) > 6 * 3600000) return fail(`the last collection is from ${status.at}; the collection unit did not run (see journalctl -u vigievuln-system-watch-collect)`);
			if (status.failure) return fail(`collecting this host failed: ${status.failure}`);
			incomplete.push(...(status.incomplete || []));
			fs.renameSync(collected, inventory);
		} else {
			const collected = await collectHost(settings, inventory, log, env);
			if (collected.failure) return fail(collected.failure);
			incomplete.push(...collected.incomplete);
		}
		input = inventory;
	} else {
		// An image, archive or directory is acquired again; its inventory is kept for later assessments.
		inventory = path.join(out, 'inventory.json');
		extra.push('--export-inventory', inventory);
	}
	const result = await runCli(['system', 'scan', input, ...reportArgs(out, baseline, settings), '-r', 'html,json', ...extra,
		...(settings.sourceType === 'path' && mode !== 'assess' && w.excludePath?.length ? ['--exclude-path', ...w.excludePath] : [])], { log });
	const doc = readFindings(path.join(out, 'findings.json'));
	if (!doc) return fail(`the system scan ${result.error || `ended with exit code ${result.code}`}${logTail(log) ? `: ${logTail(log)}` : ''}`);
	if (settings.sourceType === 'inventory') inventory = input;
	if (inventory && !fs.existsSync(inventory)) inventory = null;
	// The date of the collection this assessment rests on: the full collection, which a package refresh
	// keeps as its own date; the refresh, dated on the host target, is the packages date.
	let collectedAt = inventoryDate(inventory);
	if (mode === 'packages-only') collectedAt = inventoryDate(fs.existsSync(full) ? full : current) || collectedAt;
	if (mode === 'assess') packagesAt = inventoryPackagesDate(inventory) || require('./store').readState(settings.kind, settings.name).collection?.packagesAt || null;
	return { doc, inventory, collectedAt, packagesAt, incomplete: [...incomplete, ...incompleteReasons(doc)], failure: null, log };
}

function inventoryDate(file) {
	if (!file) return null;
	const valid = at => typeof at === 'string' && !Number.isNaN(Date.parse(at));
	try {
		const doc = JSON.parse(fs.readFileSync(file, 'utf8'));
		// A tree of the shell collector read into the inventory later: the date of its collection (lib/system-inventory/collect.js).
		const collected = (doc.targets || []).map(t => t?.metadata?.collectedAt).filter(valid).sort()[0];
		const at = collected || doc.generatedAt;
		return valid(at) ? new Date(at).toISOString() : null;
	} catch { return null; }
}

// When the packages of an inventory's host were read again after its full collection (lib/watch/packages.js).
function inventoryPackagesDate(file) {
	if (!file) return null;
	try {
		const at = JSON.parse(fs.readFileSync(file, 'utf8')).targets?.find(t => t?.metadata?.acquisition?.kind === 'rootfs-directory')?.metadata?.packagesInventoryAt;
		return typeof at === 'string' && !Number.isNaN(Date.parse(at)) ? new Date(at).toISOString() : null;
	} catch { return null; }
}

// `system collect /`: exit 2 with an inventory written means a part of the collection failed.
async function collectHost(settings, output, log, env = process.env) {
	const runCli = (args, options) => runCliWith(args, { ...options, env });
	const w = settings.watch || {};
	const result = await runCli(['system', 'collect', '/', '-o', output, ...(w.images ? ['--docker'] : []),
		...(w.excludePath?.length ? ['--exclude-path', ...w.excludePath] : [])], { log });
	if (!fs.existsSync(output)) return { failure: `collecting this host ${result.error || `ended with exit code ${result.code}`}${logTail(log) ? `: ${logTail(log)}` : ''}`, incomplete: [] };
	return { failure: null, incomplete: result.code === 0 ? [] : [`the collection was partial: ${logTail(log, 2) || 'see check.log'}`] };
}

module.exports = { KILL_GRACE_MS, SCAN_TIMEOUT_MS, runScan, inventoryDate, inventoryPackagesDate, runCli: runCliWith, collectHost, selfCommand, isCompiled, readFindings, incompleteReasons, logTail, CLI };
