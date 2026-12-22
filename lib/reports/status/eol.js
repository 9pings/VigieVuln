'use strict';
/**
 * lib/reports/status/eol.js — the end of life of a watched entry, from the findings of its last check
 * (eol[] of fad-findings/1): what status.json carries per entry (lib/watch/status.js) and the status
 * page draws. Pure.
 */

// Within this many days an end-of-life date is "soon" (the window of the watch alerts, lib/watch/compare.js).
const EOL_SOON_DAYS = 90;
/**
 * An eol entry of fad-findings/1 → { product, cycle, date, state: 'eol' | 'soon' | 'unsupported' }. Out of active
 * support (security fixes still published) is 'unsupported', or 'soon' when its end-of-life date is within the window;
 * never an end of life.
 */
function eolFact(e, today) {
	const date = typeof e.eol === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(e.eol) ? e.eol : null;
	const limit = /^\d{4}-\d{2}-\d{2}/.test(String(today || '')) ? new Date(Date.parse(String(today).slice(0, 10)) + EOL_SOON_DAYS * 86400e3).toISOString().slice(0, 10) : null;
	const state = e.status === 'unsupported' ? (date && date > today && limit && date <= limit ? 'soon' : 'unsupported') : date && date > today ? 'soon' : 'eol';
	return { product: String(e.product || ''), cycle: e.cycle || null, date, state };
}
/** One fact per product and cycle, the earliest date first. */
function eolOfDoc(doc, today) {
	const seen = new Map();
	for (const e of doc?.eol || []) { if (!e || !e.product) continue; const f = eolFact(e, today); const k = f.product + '\u0000' + (f.cycle || ''); if (!seen.has(k)) seen.set(k, f); }
	return [...seen.values()].sort((a, b) => String(a.date).localeCompare(String(b.date)));
}

module.exports = { eolFact, eolOfDoc };
