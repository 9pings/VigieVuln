'use strict';
/**
 * lib/watch/check.js — one check of one watched entry.
 *
 * Scan (lib/watch/runner.js), compare with the last check (lib/watch/compare.js), keep the
 * report, findings and inventory, alert (lib/watch/alert.js, notify.js), update the hosted copy
 * (hosted.js). The first check is the baseline: it records, it does not alert. Three failed checks
 * in a row alert once, so that a broken watch is noticed.
 */
const fs = require('node:fs');
const path = require('node:path');
const store = require('./store');
const { runScan, collectHost } = require('./runner');
const { compareChecks, carryForward } = require('./compare');
const { buildAlert } = require('./alert');

const FAILURES_BEFORE_ALERT = 3, DEFAULT_MAX_AGE_DAYS = 30;
const ageDays = (iso, now) => iso ? (now.getTime() - Date.parse(iso)) / 86400000 : 0;

/**
 * → { name, kind, status: 'baseline'|'checked'|'failed'|'busy', events, alert, complete, incomplete,
 *     failure, report, deliveries: {delivered, failed, dropped}, hosted: {pushed, error, skipped, leftOut, created, projectId, name} }
 * options: mode ('full'|'assess'|'packages-only'|'collected'), notify (false: record only), session (hosted), injected (tests)
 */
async function checkEntry(settings, { mode = 'full', notify = true, session, injected = {}, now = () => new Date() } = {}) {
	const { kind, name } = settings;
	const result = { name, kind, status: 'checked', events: [], alert: null, complete: false, incomplete: [], failure: null, report: null,
		deliveries: { delivered: [], failed: [], dropped: 0 }, hosted: null };
	const unlock = store.lock(kind, name);
	if (!unlock) return { ...result, status: 'busy', failure: 'another check of this entry is running' };
	try {
		const dir = store.entryDir(kind, name), state = store.readState(kind, name), data = store.dataDir(kind, name, state);
		const previousFile = path.join(data, 'findings.json'), next = path.join(dir, 'next'), reportDir = path.join(dir, 'report');
		// findings.json: the last check as it was, the baseline of the report's changes chapter; base.json,
		// when it differs: the comparison base, with the followed findings it did not show (carryForward).
		// Unreadable (damaged, removed): compared with the alerts already recorded rather than failing at every check.
		const { readFindings } = require('./runner'), baseFile = path.join(data, 'base.json');
		const previousDoc = state.lastResult ? readFindings(previousFile) : null;
		const baseDoc = !previousDoc ? null : fs.existsSync(baseFile) ? readFindings(baseFile) : previousDoc;
		const scan = await (injected.runScan || runScan)(settings, { out: next, baseline: previousDoc ? previousFile : null, entryDir: dir, dataDir: data, mode });
		const at = now().toISOString(), level = settings.level || 'high';
		result.collection = state.collection || null;
		let events = [];
		if (scan.failure) {
			state.failures = (state.failures || 0) + 1;
			result.status = 'failed'; result.failure = scan.failure; result.incomplete = scan.incomplete || [];
			const failedDir = path.join(dir, 'failed');
			fs.rmSync(failedDir, { recursive: true, force: true });
			if (fs.existsSync(next)) fs.renameSync(next, failedDir);
			state.lastCheck = { at, mode, complete: false, failure: scan.failure, log: path.join(failedDir, 'check.log') };
			if (state.failures >= FAILURES_BEFORE_ALERT && !state.failureAlerted) {
				events = [{ type: 'check-failing', key: 'check-failing', message: `the last ${state.failures} checks failed; the last one: ${scan.failure}` }];
				state.failureAlerted = true;
			}
		} else {
			const complete = !(scan.incomplete || []).length;
			let previous = baseDoc;
			if (state.lastResult && !previous) {
				result.recovered = `the findings of the last check could not be read (${previousDoc ? baseFile : previousFile}); this check is compared with the alerts already recorded`;
				previous = { schema: 'fad-findings/1', cve: [], warnings: [], coverage: [] };
			}
			const compared = compareChecks({ previous, current: scan.doc, alerted: state.alerted || {}, level, complete, baseline: !previous });
			events = compared.events;
			result.status = previous ? 'checked' : 'baseline';
			result.complete = complete; result.incomplete = scan.incomplete || [];
			// The next generation of the entry's data, written whole before the state names it.
			const generation = store.newGeneration(), staged = path.join(dir, 'data', generation);
			fs.mkdirSync(staged, { recursive: true, mode: 0o700 });
			fs.copyFileSync(path.join(next, 'findings.json'), path.join(staged, 'findings.json'));
			const base = carryForward(previous, scan.doc, compared.alerted);
			if (base !== scan.doc) fs.writeFileSync(path.join(staged, 'base.json'), JSON.stringify(base), { mode: 0o600 });
			// inventory.json: what later assessments read; inventory-full.json: the last full collection,
			// the base of a package refresh (never another refresh). Kept from the last generation otherwise.
			const fresh = settings.sourceType !== 'inventory' && mode !== 'assess' && fs.existsSync(path.join(next, 'inventory.json')) ? path.join(next, 'inventory.json') : null;
			if (fresh) fs.copyFileSync(fresh, path.join(staged, 'inventory.json'));
			else carry(path.join(data, 'inventory.json'), path.join(staged, 'inventory.json'));
			if (fresh && mode !== 'packages-only') fs.copyFileSync(fresh, path.join(staged, 'inventory-full.json'));
			else carry(path.join(data, 'inventory-full.json'), path.join(staged, 'inventory-full.json'));
			state.generation = generation;
			fs.rmSync(reportDir, { recursive: true, force: true });
			fs.renameSync(next, reportDir);
			fs.rmSync(path.join(dir, 'failed'), { recursive: true, force: true });
			const inventory = settings.sourceType === 'inventory' ? settings.source
				: fs.existsSync(path.join(staged, 'inventory.json')) ? path.join(staged, 'inventory.json') : null;
			const collection = { collectedAt: scan.collectedAt || at, packagesAt: scan.packagesAt || null };
			if (mode === 'assess' && !collection.packagesAt) collection.packagesAt = state.collection?.packagesAt || null;
			state.collection = collection;
			result.collection = collection;
			// An old inventory is a limit of what was assessed: one reminder, until the next collection.
			const maxAge = settings.watch?.maxAgeDays ?? DEFAULT_MAX_AGE_DAYS, age = ageDays(collection.collectedAt, now());
			if (settings.kind === 'system' && age > maxAge) {
				result.stale = { days: Math.floor(age), maxAge };
				if (state.staleReminderFor !== collection.collectedAt) {
					compared.events.push({ type: 'stale-inventory', key: `stale:${collection.collectedAt}`,
						message: `the inventory assessed was collected ${Math.floor(age)} days ago (more than ${maxAge}); collect it again: vigievuln system watch collect ${settings.name}` });
					state.staleReminderFor = collection.collectedAt;
				}
			}
			result.report = fs.existsSync(path.join(reportDir, 'cve-report.html')) ? path.join(reportDir, 'cve-report.html') : null;
			state.alerted = compared.alerted;
			state.failures = 0; state.failureAlerted = false;
			state.lastResult = { at, complete, mode };
			state.lastCheck = { at, mode, complete, incomplete: result.incomplete, report: result.report, open: compared.counts.open,
				summary: scan.doc.summary?.cve ? { ...scan.doc.summary.cve } : null };
			// A partial inventory would replace the hosted copy and drop what it missed: only a complete
			// check updates it; the service keeps watching the last complete one.
			if (settings.hosted && !complete) {
				result.hosted = { pushed: false, skipped: 'this check is incomplete; the hosted copy keeps the last complete one' };
				state.hosted = { ...(state.hosted || {}), skippedAt: at };
			} else if (settings.hosted) {
				try {
					const pushed = await (injected.pushHosted || require('./hosted').pushHosted)(store.ensureId(kind, name), { inventory, hosted: state.hosted || {}, session, fetcher: injected.fetcher });
					state.hosted = { projectId: pushed.projectId, revision: pushed.revision, digest: pushed.digest, pushedAt: pushed.pushed ? at : state.hosted?.pushedAt || null,
						name: pushed.name || state.hosted?.name || null };
					result.hosted = { pushed: pushed.pushed, leftOut: pushed.leftOut || [], created: !!pushed.created, projectId: pushed.projectId, name: pushed.name || null };
				} catch (error) {
					result.hosted = { pushed: false, error: error.message };
					state.hosted = { ...(state.hosted || {}), error: error.message, errorAt: at };
				}
			}
		}
		result.events = events;
		if (events.length) {
			result.alert = buildAlert({ settings, checkedAt: at, level, complete: result.complete, incomplete: result.incomplete, events, report: result.report, collection: result.collection });
			store.appendHistory(kind, name, result.alert);
		}
		if (state.lastCheck) state.lastCheck.alerts = events.length;
		// Queued before the state records the findings as alerted: an interruption never loses it.
		if (notify && result.alert) require('./notify').enqueue(settings, result.alert);
		store.writeState(kind, name, state);
		if (state.generation) dropOtherGenerations(dir, state.generation);
		if (notify) result.deliveries = await require('./notify').deliver(settings, null, { injected });
		require('./status').writeStatus();
		return result;
	} finally { unlock(); }
}

// A file of the last generation, in the next one: linked (nothing rewrites them), else copied.
function carry(from, to) {
	if (!fs.existsSync(from)) return;
	try { fs.linkSync(from, to); } catch { fs.copyFileSync(from, to); }
}
// Once the state names a generation: the others, and the files of an entry written before generations.
function dropOtherGenerations(dir, generation) {
	let names = [];
	try { names = fs.readdirSync(path.join(dir, 'data')); } catch { /* none */ }
	for (const other of names) if (other !== generation) fs.rmSync(path.join(dir, 'data', other), { recursive: true, force: true });
	for (const file of ['findings.json', 'inventory.json', 'inventory-full.json']) fs.rmSync(path.join(dir, file), { force: true });
}

// The collection unit of a scheduled system watch: collect each watched host, nothing else.
async function collectOnly(settings) {
	const dir = path.join(store.entryDir(settings.kind, settings.name), 'collected');
	fs.rmSync(dir, { recursive: true, force: true });
	fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
	const collected = await collectHost(settings, path.join(dir, 'inventory.json'), path.join(dir, 'collect.log'));
	const status = { at: new Date().toISOString(), failure: collected.failure, incomplete: collected.incomplete };
	store.writeJson(path.join(dir, 'status.json'), status);
	return status;
}

module.exports = { checkEntry, collectOnly, ageDays, FAILURES_BEFORE_ALERT, DEFAULT_MAX_AGE_DAYS };
