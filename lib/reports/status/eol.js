'use strict';
/**
 * lib/reports/status/eol.js — the end of life of a watched entry, from the findings of its last check
 * (eol[] of fad-findings/1): what status.json carries per entry (lib/watch/status.js) and the status
 * page draws. Pure.
 */

/** An eol entry of fad-findings/1 → { product, cycle, date, state: 'eol' | 'soon' }. */
function eolFact(e, today) {
	const date = typeof e.eol === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(e.eol) ? e.eol : null;
	const state = e.status === 'unsupported' || (date && date > today) ? 'soon' : 'eol';
	return { product: String(e.product || ''), cycle: e.cycle || null, date, state };
}
/** One fact per product and cycle, the earliest date first. */
function eolOfDoc(doc, today) {
	const seen = new Map();
	for (const e of doc?.eol || []) { if (!e || !e.product) continue; const f = eolFact(e, today); const k = f.product + '\u0000' + (f.cycle || ''); if (!seen.has(k)) seen.set(k, f); }
	return [...seen.values()].sort((a, b) => String(a.date).localeCompare(String(b.date)));
}

module.exports = { eolFact, eolOfDoc };
