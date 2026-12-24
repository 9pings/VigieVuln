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
const { runScan, collectHost, SCAN_TIMEOUT_MS } = require('./runner');
const { compareChecks, carryForward, followedBase, eolEvents, notAssessedTargets, migrateFollowedKeys } = require('./compare');
const { buildAlert } = require('./alert');

const FAILURES_BEFORE_ALERT = 3, DEFAULT_MAX_AGE_DAYS = 30;
const ageDays = (iso, now) => iso ? (now.getTime() - Date.parse(iso)) / 86400000 : 0;

// A lock held longer than a check can last (a collection and a scan, each stopped at SCAN_TIMEOUT_MS):
// its holder is stuck. The check then fails, and counts toward the three-failures alert.
const BUSY_LIMIT_MS = 2 * SCAN_TIMEOUT_MS + 3600000;

/**
 * → { name, kind, status: 'baseline'|'checked'|'failed'|'busy', events, alert, complete, incomplete,
 *     failure, report, deliveries: {delivered, failed, dropped, deferred}, hosted: {pushed, error, skipped, leftOut, created, projectId, name},
 *     stale: {days, maxAge, reminded}, warnings: [...] }
 * options: mode ('full'|'assess'|'packages-only'|'collected'), notify (false: record only), session (hosted), injected (tests)
 * Nothing it meets stops the caller: a file it cannot read or write fails this entry's check, recorded
 * as a failure. Alerts are delivered after the entry's lock is released (notify.deliver has its own).
 */
async function checkEntry(settings, { mode = 'full', notify = true, session, injected = {}, now = () => new Date() } = {}) {
	const { kind, name } = settings;
	const result = { name, kind, status: 'checked', events: [], alert: null, complete: false, incomplete: [], failure: null, report: null,
		deliveries: { delivered: [], failed: [], dropped: 0, deferred: [] }, hosted: null, warnings: [] };
	let unlock = null;
	try { unlock = store.lock(kind, name); }
	catch (error) { return failed(settings, result, `the lock of this entry cannot be taken: ${error.message}`, { mode, notify, now, injected }); }
	if (!unlock) {
		// Held: how long, on the monotonic clock of this boot (a suspended machine does not count it), and
		// whether its holder lives. A live holder is never advised away.
		const holder = store.lockHolder(kind, name), held = store.heldMs(holder, now().getTime());
		if (!(held > BUSY_LIMIT_MS)) return { ...result, status: 'busy', failure: 'another check of this entry is running', warnings: store.takeWarnings() };
		const pid = Number.isSafeInteger(holder?.pid) ? ` (pid ${holder.pid})` : '';
		return failed(settings, result, store.holderAlive(kind, name)
			? `another check of this entry${pid} has been running since ${holder.at}, longer than a check can last: it is stuck; stop it`
			: `another check of this entry has held its lock since ${holder?.at || 'an unknown date'}${pid}, longer than a check can last: stop it, or remove ${path.join(store.entryDir(kind, name), 'lock')} when no check runs`,
		{ mode, notify, now, injected });
	}
	let stopped = null;
	try { await runCheck(settings, result, { mode, notify, session, injected, now }); }
	catch (error) { stopped = error; }
	finally { unlock(); }
	if (stopped) return failed(settings, result, `the check stopped: ${stopped.message}`, { mode, notify, now, injected });
	return after(settings, result, { notify, injected });
}

// Delivery, status and warnings, outside the entry's lock.
async function after(settings, result, { notify, injected }) {
	// An entry removed since (watch rm waits for the check's lock, not for the delivery): nothing to send.
	if (notify && store.exists(settings.kind, settings.name)) {
		try { result.deliveries = await require('./notify').deliver(settings, null, { injected }); }
		catch (error) { result.deliveries = { delivered: [], failed: [{ alert: null, channel: 'every channel', error: error.message }], dropped: 0, deferred: [] }; }
	}
	require('./status').writeStatus();
	result.warnings = [...result.warnings, ...store.takeWarnings()];
	return result;
}

// A check that could not run to its end: recorded as a failure from the state on disk (what the
// stopped check had changed in memory is not kept), and alerted at the third in a row.
async function failed(settings, result, failure, { mode, notify, now, injected }) {
	Object.assign(result, { status: 'failed', failure, events: [], alert: null, complete: false, incomplete: [] });
	try {
		const state = store.readState(settings.kind, settings.name), at = now().toISOString();
		const events = applyFailure(state, failure, { at, mode });
		record(settings, state, result, events, { at, level: settings.level || 'high', notify });
	} catch (error) { result.failure = `${failure}; it could not be recorded either: ${error.message}`; }
	return after(settings, result, { notify, injected });
}

// A failed check in the state; → the events it alerts (the third failure in a row, or the third
// check in a row that was not complete, once until a complete check).
function applyFailure(state, failure, { at, mode, log = null }) {
	state.failures = (state.failures || 0) + 1;
	state.notComplete = (state.notComplete || 0) + 1;
	state.lastCheck = { at, mode, complete: false, failure, ...(log ? { log } : {}) };
	if (state.notComplete < FAILURES_BEFORE_ALERT || state.failureAlerted) return [];
	state.failureAlerted = true;
	return [{ type: 'check-failing', key: 'check-failing', message: state.failures >= FAILURES_BEFORE_ALERT
		? `the last ${state.failures} checks failed; the last one: ${failure}`
		: `the last ${state.notComplete} checks were not complete; the last one failed: ${failure}` }];
}
// A check with a result: complete, it ends a run of checks that were not; incomplete, it keeps its
// findings and counts toward the health alert (a source lost for weeks is said, not hidden behind
// the findings the others still give). → the events it alerts.
function applyResult(state, complete, incomplete) {
	state.failures = 0;
	if (complete) { state.notComplete = 0; state.failureAlerted = false; return []; }
	state.notComplete = (state.notComplete || 0) + 1;
	if (state.notComplete < FAILURES_BEFORE_ALERT || state.failureAlerted) return [];
	state.failureAlerted = true;
	const reasons = (incomplete || []).join('; ') || 'see the report';
	return [{ type: 'check-failing', key: 'check-failing', message: `the last ${state.notComplete} checks were incomplete; the last one: ${reasons}` }];
}

// The alert of a check, then its state: the alert is queued before the state records it.
function record(settings, state, result, events, { at, level, notify }) {
	const { kind, name } = settings;
	result.events = events;
	if (events.length) {
		result.alert = buildAlert({ settings, checkedAt: at, level, complete: result.complete, incomplete: result.incomplete, events, report: result.report, collection: result.collection,
			verification: result.verification || null });
		store.appendHistory(kind, name, result.alert);
	}
	// The alerts as every channel counts them: the resolved are counted apart (lib/reports/delta alertCounts).
	if (state.lastCheck) { const counted = require('../reports/delta').alertCounts(events); state.lastCheck.alerts = counted.alerts; state.lastCheck.resolved = counted.resolved; }
	// Queued before the state records the findings as alerted: an interruption never loses it.
	if (notify && result.alert) require('./notify').enqueue(settings, result.alert);
	store.writeState(kind, name, state);
	if (state.generation) dropOtherGenerations(store.entryDir(kind, name), state.generation);
}

async function runCheck(settings, result, { mode, notify, session, injected, now }) {
	const { kind, name } = settings;
	const dir = store.entryDir(kind, name), state = store.readState(kind, name), data = store.dataDir(kind, name, state);
	const previousFile = path.join(data, 'findings.json'), next = path.join(dir, 'next'), reportDir = path.join(dir, 'report');
	// The comparison base: base.json when the last check wrote one (its findings and the followed ones
	// it did not show, carryForward), else findings.json; it is also the scan's --baseline, so the
	// report's changes chapter and the alerts compare with the same thing.
	const { readFindings } = require('./runner'), baseFile = path.join(data, 'base.json');
	// The state was lost (damaged, and its copy too) although the entry has results: the newest
	// findings kept on disk are the base, the findings at the level in them count as alerted, and the
	// check says so. Without them, nothing is taken as known: every finding at the level is new.
	let lostState = null;
	if (state.lost) {
		const file = store.lastResultFile(kind, name), doc = file ? readFindings(file) : null;
		lostState = { file: doc ? file : null, doc };
		if (doc) {
			const { openFindings, atLevel } = require('./compare'), known = {};
			for (const f of openFindings(doc).open.values()) if (atLevel(f, settings.level || 'high'))
				known[f.key] = { id: f.id, package: f.package, severity: f.severity, score: f.score, kev: f.kev, malicious: f.malicious, fixedIn: f.fixedIn };
			state.alerted = known;
			state.eolAlerted = eolEvents({ current: doc, eolAlerted: {}, today: now().toISOString().slice(0, 10), baseline: true }).eolAlerted;
		}
	}
	const previousDoc = lostState ? lostState.doc : state.lastResult ? readFindings(previousFile) : null;
	const hasBase = !!state.lastResult && fs.existsSync(baseFile), readBase = hasBase ? readFindings(baseFile) : null;
	// base.json unreadable: the last check's findings, the followed findings rebuilt as below.
	const savedBase = readBase || previousDoc, baselineFile = readBase ? baseFile : lostState ? lostState.file : previousDoc ? previousFile : null;
	if (hasBase && !readBase && previousDoc) result.recovered = `the comparison base of the last check could not be read (${baseFile}); this check is compared with its findings and the alerts already recorded`;
	const scan = await (injected.runScan || runScan)(settings, { out: next, baseline: baselineFile, entryDir: dir, dataDir: data, mode });
	const at = now().toISOString(), level = settings.level || 'high';
	result.collection = state.collection || null;
	let events = [];
	if (scan.failure) {
		result.status = 'failed'; result.failure = scan.failure; result.incomplete = scan.incomplete || [];
		const failedDir = path.join(dir, 'failed');
		fs.rmSync(failedDir, { recursive: true, force: true });
		if (fs.existsSync(next)) fs.renameSync(next, failedDir);
		events = applyFailure(state, scan.failure, { at, mode, log: path.join(failedDir, 'check.log') });
	} else {
		const complete = !(scan.incomplete || []).length;
		// The check's verification without its proof layer (lib/freshness/verification.js), for the alert and the status page.
		result.verification = require('../freshness/verification').summaryOf(scan.doc?.verification);
		if (result.verification && settings.kind === 'system' && scan.collectedAt) result.verification.inventory = { collectedAt: scan.collectedAt };
		let previous = savedBase;
		if (lostState && !savedBase) previous = { schema: 'fad-findings/1', cve: [], warnings: [], coverage: [] };
		if (state.lastResult && !savedBase) {
			// Unreadable (damaged, removed): the followed findings are rebuilt from the alerts recorded
			// (followedBase), so that a complete check can still establish what is resolved.
			result.recovered = `the findings of the last check could not be read (${previousFile}${hasBase ? ` nor ${baseFile}` : ''}); this check is compared with the alerts already recorded`;
			previous = { schema: 'fad-findings/1', cve: [], warnings: [], coverage: [] };
		}
		// A state of a 1.6 pre-release followed distribution packages by binary package: by source package now.
		state.alerted = migrateFollowedKeys(state.alerted || {}, [previous, previousDoc, scan.doc]).alerted;
		if (previous) previous = followedBase(previous, scan.doc, state.alerted || {});
		const compared = compareChecks({ previous, current: scan.doc, alerted: state.alerted || {}, level, complete, baseline: !previous });
		events = compared.events;
		if (lostState) {
			result.recovered = lostState.doc ? `the saved state of this entry could not be read; this check is compared with the findings kept on disk (${lostState.file})`
				: 'the saved state of this entry could not be read and no earlier findings are kept: every finding at the level is alerted as new';
			events.unshift({ type: 'check-failing', key: 'state-lost', message: lostState.doc
				? 'the saved state of this entry could not be read (state.json and its copy); this check was compared with the findings kept on disk; the alerts and failures it recorded are lost'
				: 'the saved state of this entry could not be read (state.json and its copy) and no earlier findings are kept; every finding at the level is alerted as new' });
		}
		result.status = previous ? 'checked' : 'baseline';
		result.complete = complete; result.incomplete = scan.incomplete || [];
		// Targets no source covering their packages checked: a limit, not incomplete, but never "ok" (status.js).
		result.notAssessed = notAssessedTargets(scan.doc);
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
			result.stale = { days: Math.floor(age), maxAge, reminded: false };
			if (state.staleReminderFor !== collection.collectedAt) {
				// The first check records without alerting, this reminder included (the terminal still says it).
				if (previous) compared.events.push({ type: 'stale-inventory', key: `stale:${collection.collectedAt}`,
					message: `the inventory assessed was collected ${Math.floor(age)} days ago (more than ${maxAge}); collect it again: vigievuln system watch collect ${settings.name}` });
				state.staleReminderFor = collection.collectedAt;
				result.stale.reminded = !!previous;
			}
		}
		// End of life: once when a component reaches it, once per date when it is near. An entry checked
		// before end-of-life alerts existed records what it has without alerting, as a first check does.
		const eol = eolEvents({ current: scan.doc, eolAlerted: state.eolAlerted || {}, today: at.slice(0, 10), complete, baseline: (!previous || !state.eolAlerted) && !(lostState && !lostState.doc) });
		compared.events.push(...eol.events);
		state.eolAlerted = eol.eolAlerted;
		result.report = fs.existsSync(path.join(reportDir, 'cve-report.html')) ? path.join(reportDir, 'cve-report.html') : null;
		state.alerted = compared.alerted;
		delete state.lost;
		compared.events.push(...applyResult(state, complete, result.incomplete));
		state.lastResult = { at, complete, mode };
		state.lastCheck = { at, mode, complete, incomplete: result.incomplete, ...(result.notAssessed.length ? { notAssessed: result.notAssessed } : {}), ...(result.verification ? { verification: result.verification } : {}), report: result.report, open: compared.counts.open, openCounts: compared.counts,
			summary: scan.doc.summary?.cve ? { ...scan.doc.summary.cve } : null };
		// A partial inventory would replace the hosted copy and drop what it missed: only a complete
		// check updates it; the service keeps watching the last complete one.
		// Only an inventory that could not be read whole keeps the hosted copy as it was: a source's silence does not.
		const inventoryFailed = result.verification ? (scan.doc.verification.unverified || []).some(g => g.unit === 'check' && g.cause === 'unreadable')
			|| (scan.incomplete || []).length > require('./runner').incompleteReasons(scan.doc).length : !complete;
		if (settings.hosted && inventoryFailed) {
			result.hosted = { pushed: false, skipped: 'the inventory of this check could not be read whole; the hosted copy keeps the last complete one' };
			state.hosted = { ...(state.hosted || {}), skippedAt: at };
		} else if (settings.hosted && Date.parse(state.hosted?.retryAt || '') > now().getTime()) {
			// The service asked to wait (Retry-After): the local check is done, the hosted part is not tried before then.
			result.hosted = { pushed: false, error: `${state.hosted.error || 'the hosted service asked to wait'} (not tried again before ${state.hosted.retryAt})`, ...(state.hosted.errorCode ? { code: state.hosted.errorCode } : {}) };
		} else if (settings.hosted) {
			try {
				// The name a creation asks for, the time and the content are recorded first: a reply lost on the way is
				// found again (hosted.js). Only that is written to the state on disk: the findings this check
				// records as alerted are written by record(), after their alert is queued, never before.
				const onCreating = (asked, extra = {}) => {
					const creating = { name: asked, at: now().toISOString(), ...extra };
					state.hosted = { ...(state.hosted || {}), creating };
					const onDisk = store.readState(kind, settings.name);
					onDisk.hosted = { ...(onDisk.hosted || {}), creating };
					store.writeState(kind, settings.name, onDisk);
				};
				const pushed = await (injected.pushHosted || require('./hosted').pushHosted)(store.ensureId(kind, name), { inventory, hosted: state.hosted || {}, session, fetcher: injected.fetcher, onCreating });
				// An attached project stays attached: deleted on the service, it is refused, never created again.
				state.hosted = { projectId: pushed.projectId, revision: pushed.revision, digest: pushed.digest, pushedAt: pushed.pushed ? at : state.hosted?.pushedAt || null,
					verifiedAt: pushed.verifiedAt || (pushed.pushed ? at : state.hosted?.verifiedAt || null),
					name: pushed.name || state.hosted?.name || null, ...(state.hosted?.attached ? { attached: true, attachedAt: state.hosted.attachedAt || null } : {}) };
				result.hosted = { pushed: pushed.pushed, leftOut: pushed.leftOut || [], created: !!pushed.created, projectId: pushed.projectId, name: pushed.name || null };
			} catch (error) {
				const wait = Number.isSafeInteger(error.retryAfterSeconds) && error.retryAfterSeconds > 0 ? error.retryAfterSeconds : null;
				const { retryAt: _previous, errorCode: _code, ...kept } = state.hosted || {};
				// Refused by the service: nothing was created, no name is kept to adopt a project later.
				if (error.creationRefused) delete kept.creating;
				result.hosted = { pushed: false, error: error.message, ...(error.code ? { code: error.code } : {}) };
				state.hosted = { ...kept, error: error.message, errorAt: at, ...(typeof error.code === 'string' && /^[A-Z_]{1,40}$/.test(error.code) ? { errorCode: error.code } : {}),
					...(wait ? { retryAt: new Date(now().getTime() + wait * 1000).toISOString() } : {}) };
			}
		}
	}
	record(settings, state, result, events, { at, level, notify });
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

module.exports = { checkEntry, collectOnly, ageDays, FAILURES_BEFORE_ALERT, DEFAULT_MAX_AGE_DAYS, BUSY_LIMIT_MS };
