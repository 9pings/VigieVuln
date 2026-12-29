'use strict';
/**
 * lib/reports/html/messages.js — the French wording of the tool's own sentences and codes that the
 * scan data records in English (coverage reasons, warnings, notices, source states, coverage codes).
 *
 * The page switches language in the browser and the translation tables of lib/reports/tool-messages.js
 * stay in Node: the build translates every such text the page carries once, and the model takes the
 * table (core.texts.fr: { english → french }, codes under "code:<value>"). render.js shows
 * c.msg(text) / c.code(value). Advisory texts never pass through here: tool-messages recognises only
 * the sentences VigieVuln writes and returns anything else unchanged, which is then left out.
 */
const { localizeMessage, coverageLabel, VOCABULARY } = require('../tool-messages');
const { makeT } = require('../i18n');
const TYPO = require('./app/typography');

// Keys whose values are sentences the tool wrote; keys whose values are codes of its vocabulary.
const SENTENCE_KEYS = new Set(['message', 'reason', 'reasons', 'detail', 'note', 'notes', 'limitation', 'statement', 'suppressedReason']);
const CODE_KEYS = new Set(['status', 'execution', 'result', 'capability', 'kind']);
// The data source states of the provenance manifest, worded as the previous report did.
const SOURCE_STATE = { missing: 'not warmed' };

function frenchTexts(...roots) {
	const t = makeT('fr'), out = {}, seen = new Set();
	const sentence = s => {
		if (seen.has(s) || s.length > 2000) return;
		seen.add(s);
		let fr = localizeMessage(s, 'fr');
		// A sentence the previous report translated as a whole entry of its catalogue (lib/reports/i18n.js).
		if (!fr || fr === s || fr === localizeMessage(s, 'en')) fr = t(s);
		if (fr && fr !== s && fr !== localizeMessage(s, 'en')) out[s] = TYPO.fr(fr);
	};
	const codeOf = s => {
		const key = 'code:' + s;
		if (key in out) return;
		const kind = Object.keys(VOCABULARY).find(k => Object.hasOwn(VOCABULARY[k], s));
		const fr = kind ? coverageLabel(kind, s, 'fr') : t(SOURCE_STATE[s] || s);
		if (fr && fr !== s) out[key] = TYPO.fr(fr);
	};
	const walk = (value, key, depth) => {
		if (depth > 40 || value == null) return;
		if (typeof value === 'string') {
			if (SENTENCE_KEYS.has(key)) sentence(value);
			else if (CODE_KEYS.has(key) && /^[a-z][a-z-]{1,40}$/.test(value)) codeOf(value);
			return;
		}
		if (Array.isArray(value)) { for (const v of value) walk(v, key, depth + 1); return; }
		if (typeof value === 'object') for (const [k, v] of Object.entries(value)) walk(v, k, depth + 1);
	};
	for (const root of roots) walk(root, '', 0);
	// The words of the coverage vocabulary, wherever a table shows them.
	for (const kind of Object.keys(VOCABULARY)) for (const code of Object.keys(VOCABULARY[kind])) codeOf(code);
	for (const s of Object.keys(SOURCE_STATE).concat(['cached', 'disabled', 'completed', 'partial', 'failed'])) codeOf(s);
	return out;
}

module.exports = { frenchTexts };
