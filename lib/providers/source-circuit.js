'use strict';
// The state of the network during one run, as lib/providers/index.js (getResource) sees it:
//
//   - a circuit per source: once a few distinct lookups of a source have failed with no usable
//     answer in between, the source is not asked again during the run. Its remaining lookups
//     are answered from the cache when it has them, sent directly to the source when that is
//     allowed (route.directFallback and a provider declaring `directFallback`), and fail at
//     once otherwise. A refusal by the proxy itself (unknown key, terms, outdated client)
//     opens the proxy for every source at the first answer: asking again cannot change it.
//   - time budgets: a scan-wide one (--timeout) and one per source (--source-timeout), measured
//     on a monotonic clock (a suspended machine does not spend them). A spent budget stops
//     the lookups it covers; the scan goes on with what it has and says what was not done.
//   - a resume watch: when the wall clock jumps ahead of the monotonic clock the machine slept;
//     requests in flight across the sleep are aborted (their connections are dead) and retried once.
//
// The circuit opens on unusable answers only: a 404 or any answer the source gave is usable.
// A 429 whose Retry-After the lookup can wait for is pacing, not a failure.

const monotonic = () => performance.now();

function formatDuration(ms) {
	if (ms >= 3600000 && ms % 3600000 === 0) return `${ms / 3600000}h`;
	if (ms >= 60000 && ms % 60000 === 0) return `${ms / 60000}m`;
	return `${Math.round(ms / 1000)}s`;
}

/** "90s", "15m", "2h", "1d", or a bare number of seconds → milliseconds. */
function parseDuration(raw, flag = '--timeout') {
	const m = /^(\d+(?:\.\d+)?)\s*(ms|s|m|h|d)?$/i.exec(String(raw ?? '').trim());
	const unit = {ms: 1, s: 1000, m: 60000, h: 3600000, d: 86400000}[(m?.[2] || 's').toLowerCase()];
	const ms = m ? Math.round(Number(m[1]) * unit) : NaN;
	if (!Number.isSafeInteger(ms) || ms < 1000 || ms > 30 * 86400000) throw new Error(`${flag} expects a duration from 1s to 30d such as 90s, 15m or 2h, got "${raw}"`);
	return ms;
}

/** The names --source-timeout accepts: each provider, and each circuit a provider declares (nvd-mirror). */
function sourceNames() {
	return [...new Set(require('./index').providers.flatMap(p => [p.id, ...(p.circuitKeys || [])]))].sort();
}

/** "nvd=5m,freexian=2m" → {nvd: 300000, freexian: 120000}. An unknown name is refused, never ignored. */
function parseSourceBudgets(raw) {
	const out = {};
	for (const part of String(raw || '').split(',').map(s => s.trim()).filter(Boolean)) {
		const m = /^([a-z][a-z0-9-]{0,40})=(.+)$/i.exec(part);
		if (!m) throw new Error(`--source-timeout expects <source>=<duration>[,…] such as nvd=5m,freexian=2m, got "${part}"`);
		const name = m[1].toLowerCase(), known = sourceNames();
		if (!known.includes(name)) throw new Error(`--source-timeout: unknown source "${name}" — expected one of: ${known.join(', ')}`);
		out[name] = parseDuration(m[2], '--source-timeout');
	}
	return out;
}

function budgetError(code, message) { return Object.assign(new Error(message), {code}); }

// The longest delay a timer keeps: Node fires any longer one after 1 ms (TimeoutOverflowWarning).
const MAX_TIMER_MS = 2 ** 31 - 1;
/** Call `fn` after `ms`, however long (budgets reach 30 days): steps that each fit a timer. Unref'd. */
// → cancel(): the run that set it is over (a long-lived process keeps no late timer).
function longTimer(setTimer, fn, ms, clearTimer = clearTimeout) {
	let timer = null, cancelled = false;
	const arm = rest => {
		const step = Math.min(rest, MAX_TIMER_MS), left = rest - step;
		timer = setTimer(() => { if (cancelled) return; if (left > 0) arm(left); else fn(); }, step);
		timer?.unref?.();
	};
	arm(ms);
	return () => { cancelled = true; try { clearTimer(timer); } catch { /* an injected timer */ } };
}

function createSourceCircuits({threshold = 3, now = monotonic, deadlineMs = null, sourceBudgets = {}, notify = null, setTimer = setTimeout} = {}) {
	const startedAt = now(), states = new Map(), listeners = new Set(), timers = [];
	let proxy = null; // {failure, at}
	const globalStop = new AbortController();
	if (deadlineMs != null) {
		timers.push(longTimer(setTimer, () => globalStop.abort(budgetError('SCAN_TIME_BUDGET', `the scan time budget (--timeout ${formatDuration(deadlineMs)}) is spent`)), deadlineMs));
	}
	function state(key) {
		let s = states.get(key);
		if (!s) {
			s = {key, failed: new Set(), failedLookups: new Set(), open: null, firstAt: null, budget: null, waiting: new AbortController(), stats: {sent: 0, answered: 0, failed: 0, limited: 0, cached: 0, direct: 0, skipped: 0, deferred: 0}, lastFailure: null};
			states.set(key, s);
		}
		return s;
	}
	function budgetOf(key, id) { return sourceBudgets[key] ?? sourceBudgets[id] ?? null; }
	function open(key, reason, failure, label) {
		const s = state(key);
		if (s.open) return s.open;
		s.open = {reason, failure, label, at: now()};
		s.waiting.abort(budgetError(reason === 'time-budget' ? 'SOURCE_TIME_BUDGET' : 'SOURCE_CIRCUIT_OPEN', `${label || key} is not asked again during this scan: ${failure?.cause || reason}`));
		for (const listener of listeners) try { listener(key, s.open); } catch { /* a listener never breaks a lookup */ }
		return s.open;
	}
	return {
		parseDuration, formatDuration,
		/** Note that a lookup of `key` is about to be made; starts its own time budget. */
		touch(key, id = key) {
			const s = state(key);
			if (s.firstAt == null) {
				s.firstAt = now();
				const budget = budgetOf(key, id);
				if (budget != null) {
					s.budget = new AbortController();
					timers.push(longTimer(setTimer, () => {
						const error = budgetError('SOURCE_TIME_BUDGET', `the time budget of ${id} (--source-timeout ${id}=${formatDuration(budget)}) is spent`);
						s.budget.abort(error);
						open(key, 'time-budget', {class: 'time-budget', cause: error.message, remedy: 'raise --source-timeout, or run again: what was fetched is cached'}, id);
					}, budget));
				}
			}
			return s;
		},
		/** Why `key` must not be asked now, or null. */
		check(key) {
			if (globalStop.signal.aborted) return {reason: 'time-budget', error: globalStop.signal.reason, failure: {class: 'time-budget', cause: globalStop.signal.reason.message, remedy: 'raise --timeout, or run again: what was fetched is cached'}};
			const s = states.get(key);
			if (s?.open) return {reason: s.open.reason, failure: s.open.failure, error: s.waiting.signal.reason};
			if (proxy) return {reason: 'proxy-refused', failure: proxy.failure, proxy: true, error: budgetError('PROXY_REFUSED', `the proxy refused this key: ${proxy.failure.cause}`)};
			return null;
		},
		proxyRefused: () => proxy,
		/** The proxy itself refused the key: no request through it can succeed during this run. */
		refuseProxy(failure) {
			if (proxy) return false;
			proxy = {failure, at: now()};
			for (const s of states.values()) s.waiting.abort(budgetError('PROXY_REFUSED', `the proxy refused this key: ${failure.cause}`));
			for (const listener of listeners) try { listener('*proxy*', {reason: 'proxy-refused', failure}); } catch { /* ignore */ }
			return true;
		},
		/** A usable answer: the failures counted so far were not an outage. */
		success(key) { const s = state(key); s.failed.clear(); s.stats.answered++; },
		/** An unusable answer for the lookup `requestKey`. → the open state when this failure opened the circuit. */
		failure(key, requestKey, failure, label) {
			const s = state(key);
			s.failedLookups.add(requestKey || `anonymous:${s.failedLookups.size}`);
			s.stats.failed = s.failedLookups.size; s.lastFailure = failure;
			if (s.open) return null;
			s.failed.add(requestKey || `anonymous:${s.failed.size}`);
			return s.failed.size >= threshold ? open(key, 'failures', failure, label) : null;
		},
		open,
		/** Aborts when waiting for `key` is pointless: its circuit opened or the proxy refused the key. */
		waitSignal(key) { return state(key).waiting.signal; },
		/** Aborts when the scan-wide or this source's time budget is spent. */
		budgetSignal(key) { const s = state(key); return s.budget ? AbortSignal.any([globalStop.signal, s.budget.signal]) : globalStop.signal; },
		deadlineSignal: () => globalStop.signal,
		count(key, field) { state(key).stats[field]++; },
		stats: () => [...states.values()].map(s => ({key: s.key, ...s.stats, open: !!s.open})),
		opened: () => [...states.values()].filter(s => s.open).map(s => ({key: s.key, ...s.open, stats: {...s.stats}})),
		onOpen(listener) { listeners.add(listener); return () => listeners.delete(listener); },
		elapsedMs: () => now() - startedAt,
		/** The run is over: its budget timers are cleared and fire no more. */
		close() { for (const cancel of timers.splice(0)) cancel(); },
		notify,
	};
}

/**
 * Detect a suspended machine: the wall clock moves on during a suspend, the monotonic one does
 * not. Requests in flight across the sleep are aborted with code SYSTEM_RESUMED so their caller
 * retries them once on a new connection.
 */
function createResumeWatch({intervalMs = 5000, toleranceMs = 30000, wallNow = Date.now, now = monotonic, setTimer = setInterval, notify = null} = {}) {
	let controller = new AbortController(), lastWall = wallNow(), lastMono = now(), timer = null, resumes = 0;
	function tick() {
		const wall = wallNow(), mono = now(), slept = (wall - lastWall) - (mono - lastMono);
		lastWall = wall; lastMono = mono;
		if (slept > toleranceMs) {
			resumes++;
			const previous = controller;
			controller = new AbortController();
			previous.abort(Object.assign(new Error(`the machine resumed after about ${Math.round(slept / 60000)} min of sleep`), {code: 'SYSTEM_RESUMED'}));
			notify?.(`Network: the machine resumed after about ${Math.max(1, Math.round(slept / 60000))} min of sleep; requests in flight are sent again.`);
		}
	}
	return {
		start() { if (!timer) { timer = setTimer(tick, intervalMs); timer?.unref?.(); } return this; },
		stop() { if (timer) clearInterval(timer); timer = null; },
		tick,
		signal: () => controller.signal,
		resumes: () => resumes,
	};
}

module.exports = {createSourceCircuits, createResumeWatch, parseDuration, parseSourceBudgets, formatDuration};
