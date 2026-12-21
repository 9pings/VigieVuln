'use strict';
/**
 * lib/findings/distribution-context.js — what the distribution's tracker says about a finding,
 * next to it: its urgency ("unimportant", "low"…), a "no DSA" decision and its reason, a state
 * (Red Hat "Will not fix"), and the notes the tracker attaches. It is context for the reader's
 * decision: a finding is never dropped or re-rated because of it.
 *
 * Sources, as the advisory lanes record them on the finding (nothing is fetched here):
 *   cve.distributionUrgency   OSV distribution records (ecosystem_specific.urgency), Freexian tracker
 *   cve.distributionStatus    Red Hat unfixed states, Azure Linux / Microsoft
 *   cve.historicalEvidence    Debian tracker history (tracker urgency, no-dsa / ignored / postponed
 *                             annotations and their note), Freexian tracker (urgency, nodsa, reason)
 */

const clean = value => typeof value === 'string' ? value.replace(/\s+/g, ' ').trim().slice(0, 300) : '';
// "(Minor issue; can be fixed via point release)" → "Minor issue; can be fixed via point release"
const unwrap = note => clean(note).replace(/^\((.*)\)$/, '$1').trim();

function distributionContext(cve = {}) {
	if (!cve || typeof cve !== 'object') return null;
	const urgency = cve.distributionUrgency, status = cve.distributionStatus, history = cve.historicalEvidence;
	const out = { source: null, release: null, urgency: null, noDsa: false, noDsaReason: null, state: null, notes: [] };
	const note = text => { const t = unwrap(text); if (t && !out.notes.includes(t)) out.notes.push(t); };
	if (urgency?.value) Object.assign(out, { source: urgency.source || null, release: urgency.release || null, urgency: clean(urgency.value) || null });
	if (status?.state) {
		out.state = clean(status.state) || null;
		out.source ||= status.source || null; out.release ||= status.release || null;
	}
	if (history && typeof history === 'object') {
		const d = history.distribution;
		out.source ||= d?.id ? String(d.id) : null;
		out.release ||= d?.codename || d?.versionId || null;
		// Debian tracker history: "unimportant" in the package line, no-dsa/ignored/postponed per release.
		if (!out.urgency && history.trackerUrgency) out.urgency = clean(history.trackerUrgency);
		if (!out.urgency && history.urgency) out.urgency = clean(history.urgency);
		for (const a of Array.isArray(history.annotations) ? history.annotations : []) {
			if (a?.kind === 'no-dsa') { out.noDsa = true; out.noDsaReason ||= unwrap(a.note) || null; }
			else if (a?.kind) { out.state ||= a.kind; }
			if (a?.note) note(a.note);
		}
		// Freexian tracker.
		if (history.nodsa === true || typeof history.nodsa === 'string') {
			out.noDsa = true;
			out.noDsaReason ||= unwrap(history.nodsaReason || (typeof history.nodsa === 'string' ? history.nodsa : '')) || null;
		}
		if (history.nodsaReason) note(history.nodsaReason);
	}
	if (!out.urgency && !out.noDsa && !out.state && !out.notes.length) return null;
	return out;
}

// "Debian: unimportant · no-dsa (Minor issue)" — the terminal's short form.
function contextLabel(context) {
	if (!context) return '';
	const parts = [];
	if (context.urgency && !/^not yet assigned$/i.test(context.urgency)) parts.push(context.urgency);
	if (context.noDsa) parts.push('no-dsa' + (context.noDsaReason ? ` (${context.noDsaReason.slice(0, 60)})` : ''));
	if (context.state) parts.push(context.state.toLowerCase());
	if (!parts.length) return '';
	return (context.source ? String(context.source) + ': ' : '') + parts.join(' · ');
}

module.exports = { distributionContext, contextLabel };
