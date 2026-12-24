'use strict';
/**
 * The checks of whole data sets made during the running scan (the KEV catalogue, the EPSS scores…),
 * with the date of the data each one gave: read by the verification (lib/freshness/verification.js).
 * A per-package check is recorded by the discovery table instead (lib/scan/reliability.js consulted()).
 * One scan per process: begin() starts a new record (watch runs its scans in child processes).
 */
let run = { scopes: new Map(), startedAt: null };
function begin() { run = { scopes: new Map(), startedAt: Date.now() }; return run; }
/** When the running scan began (begin()): a check obtained since then always counts (lib/freshness/policy.js). */
function startedAt() { return run.startedAt; }
/** A data set answered (fresh, or its saved copy): `at` is the date of the data, null when unknown. The oldest is kept. */
function checked(source, at = null, extra = {}) {
	const valid = Number.isFinite(at) && at > 1 ? at : null;
	const prior = run.scopes.get(source);
	const date = prior ? (prior.at == null ? valid : valid == null ? prior.at : Math.min(prior.at, valid)) : valid;
	run.scopes.set(source, { ...(prior || {}), ...extra, source, at: date, answered: true });
}
function scopes() { return [...run.scopes.values()]; }
/**
 * Was this data set read in the running scan, at any age (fresh, or its saved copy)? The exposure rules read it
 * for KEV (lib/findings/exposure.js): a catalogue that only adds entries decides a dismissal even when old.
 */
function read(source) { return !!run.scopes.get(source)?.answered; }
/**
 * Was this data set checked in the running scan, under its policy: answered, by data obtained during the run
 * or saved data whose check counts (lib/freshness/policy.js).
 */
function counts(source) {
	const s = run.scopes.get(source);
	if (!s?.answered) return false;
	if (s.at == null || (run.startedAt != null && s.at >= run.startedAt)) return true;
	const P = require('./policy');
	return P.decide(P.current(), source, s.at).counts;
}
module.exports = { begin, checked, scopes, startedAt, counts, read };
