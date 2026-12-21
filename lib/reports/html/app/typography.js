/* lib/reports/html/app/typography.js — French typography of VigieVuln's own texts.

   One convention everywhere a French text is written (reports, status and fleet pages, alerts,
   terminal), the same as the hosted site's (server docs/TRANSLATION-REVIEW-2026-12.md): a no-break
   space (U+00A0) before « : », « % » and « » » and after « « »; a narrow no-break space (U+202F)
   before « ; », « ? » and « ! »; the typographic apostrophe (’). The dictionaries are written with ordinary spaces and either
   apostrophe; this function is applied to a French wording BEFORE its {placeholders} are filled,
   so that a value from scanned data (a path, a URL, a package name) is never touched.

   Runs in Node and in the browser (report, status page, fleet view). */
(function (root, factory) {
	if (typeof module === 'object' && module.exports) module.exports = factory();
	else root.VVTypo = factory();
})(typeof self !== 'undefined' ? self : this, function () {
	'use strict';
	const LETTER = 'A-Za-zÀ-ÖØ-öø-ÿŒœ';
	const APOSTROPHE = new RegExp(`([${LETTER}])'(?=[${LETTER}])`, 'g');
	/** French wording → the same wording with no-break spaces and typographic apostrophes. */
	function fr(text) {
		if (typeof text !== 'string' || !text) return text;
		// The sign must end a word ("Cible : x", "fin ?"), so that ":warning:", "a:b" or "?q=" are left alone.
		return text
			.replace(/[ \u00A0\u202F]([:%])(?=\s|$|[»)\].,*_`])/g, '\u00A0$1')
			.replace(/[ \u00A0\u202F]([;?!])(?=\s|$|[»)\].,*_`])/g, '\u202F$1')
			.replace(/[ \u202F]»/g, '\u00A0»')
			.replace(/«[ \u202F]/g, '«\u00A0')
			.replace(APOSTROPHE, '$1’');
	}
	/** The wording in the language's typography (English is left as written). */
	const apply = (lang, text) => lang === 'fr' ? fr(text) : text;
	return { fr, apply };
});
