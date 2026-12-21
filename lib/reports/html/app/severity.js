/* lib/reports/html/app/severity.js — the severity system of every VigieVuln rendering.

   One gauge mark, one word, one badge and one colour per level, the same in HTML (drawn as SVG,
   so that no font decides), in plain text (the Unicode character) and in pure ASCII (the
   fallback): the report, the delta page, the status page, the fleet view, alerts (mail, Slack,
   ntfy) and the terminal. Known exploitation (KEV), a malicious package and an end of life are
   signals of their own, outside the scale. The word is always written next to the mark: a level
   is never told by its colour alone.

   Decided by the maintainer (report design study, iteration 3 and final decisions):
   - marks: the gauge (█ ▆ ▄ ▂ ·, ASCII [####] [###-] [##--] [#---] [?]);
   - colours: critical is a softened black badge with a red border and red ink and gauge, in the
     light and the dark theme alike (never inverted); high is white on red; medium black on
     orange; low black on yellow; unrated grey with a dotted outline;
   - KEV: the radioactive sign (U+2622 U+FE0E in text, ASCII [KEV]) in its own badge;
   - malicious package: the biohazard sign (U+2623 U+FE0E, "contaminé");
   - end of life: the hourglass (⌛, ASCII [EOL]) in its violet badge.

   Runs in Node (static views, text channels, tests) and in the browser (the report's script). */
(function (root, factory) {
	if (typeof module === 'object' && module.exports) module.exports = factory();
	else root.VVSeverity = factory();
})(typeof self !== 'undefined' ? self : this, function () {
	'use strict';
	const GAUGE = (filled) => [
		'M.8 8h2v3.2h-2z', 'M3.7 5.6h2v5.6h-2z', 'M6.6 3.2h2v8h-2z', 'M9.5.8h2v10.4h-2z',
	].map((d, i) => `<path d="${d}"${i < filled ? '' : ' opacity=".3"'}/>`).join('');
	const RADIATION = '<path d="M0.4 6A5.6 5.6 0 0 1 3.2 1.15L5.05 4.35A1.9 1.9 0 0 0 4.1 6zM8.8 1.15A5.6 5.6 0 0 1 11.6 6L7.9 6A1.9 1.9 0 0 0 6.95 4.35zM8.8 10.85A5.6 5.6 0 0 1 3.2 10.85L5.05 7.65A1.9 1.9 0 0 0 6.95 7.65z"/><circle cx="6" cy="6" r="1.15"/>';
	const BIOHAZARD = '<path d="M7.93 2.04A2.45 2.45 0 1 1 4.07 2.04M8.72 10.10A2.45 2.45 0 1 1 10.65 6.76M1.35 6.76A2.45 2.45 0 1 1 3.28 10.10" fill="none" stroke="currentColor" stroke-width="1.35"/><circle cx="6" cy="6.3" r="1.15"/>';
	const HOURGLASS = '<path d="M2.4.9h7.2v1.5c0 1.5-1 2.6-2.2 3.6 1.2 1 2.2 2.1 2.2 3.6v1.5H2.4V9.6c0-1.5 1-2.6 2.2-3.6C3.4 5 2.4 3.9 2.4 2.4z"/>';
	// The critical badge: the same in both themes. Its border is brighter on a dark page so that the black badge
	// keeps its outline there (contrast of the border against #0b1723: 5.9).
	const CRITICAL = { bg: '#1d1d21', ink: '#ff6b6b' };
	const SETS = {
		final: {
			title: 'VigieVuln severity scale',
			allPills: true, wordAlways: true,
			words: { fr: ['Critique', 'Majeure', 'Modérée', 'Mineure', 'Non notée'], en: ['Critical', 'High', 'Medium', 'Low', 'Unrated'] },
			plurals: { fr: ['critique|critiques', 'majeure|majeures', 'modérée|modérées', 'mineure|mineures', 'non notée|non notées'], en: ['critical|critical', 'high|high', 'medium|medium', 'low|low', 'unrated|unrated'] },
			levels: [
				{ char: '█', ascii: '####', style: 'solid', svg: GAUGE(4) },
				{ char: '▆', ascii: '###-', style: 'solid', svg: GAUGE(3) },
				{ char: '▄', ascii: '##--', style: 'solid', svg: GAUGE(2) },
				{ char: '▂', ascii: '#---', style: 'solid', svg: GAUGE(1) },
				{ char: '·', ascii: '?', style: 'dashed', svg: GAUGE(0) },
			],
			// U+2622 and U+2623 followed by U+FE0E in text: ask for the text form rather than a colour emoji.
			kev: { char: '\u2622\uFE0E', ascii: 'KEV', svg: RADIATION },
			mal: { char: '\u2623\uFE0E', ascii: 'CONTAMINE', label: { fr: 'Contaminé', en: 'Malicious' }, svg: BIOHAZARD },
			eol: { char: '\u231B', ascii: 'EOL', svg: HOURGLASS },
			// Bars and rings. Critical keeps its black in the dark theme too, outlined in red (barStroke).
			colors: { light: ['#1d1d21', '#dc2626', '#ffa733', '#ffe600', '#6b8196'], dark: ['#1d1d21', '#e5383b', '#ffa733', '#ffe600', '#8fa6ba'] },
			barStroke: { light: '#e5383b', dark: '#ff5a5a' },
			pills: mode => c => [
				{ bg: CRITICAL.bg, ink: CRITICAL.ink, line: mode === 'light' ? '#e5383b' : '#ff5a5a', mark: CRITICAL.ink },
				{ bg: '#dc2626', ink: '#ffffff', line: mode === 'light' ? '#dc2626' : '#ff5a5a', mark: mode === 'light' ? '#dc2626' : '#e5383b' },
				{ bg: c[2], ink: '#000000', line: mode === 'light' ? '#c97a12' : c[2], mark: mode === 'light' ? '#c97a12' : c[2] },
				{ bg: c[3], ink: '#000000', line: mode === 'light' ? '#b3a100' : c[3], mark: mode === 'light' ? '#b3a100' : c[3] },
				null,
			],
			kevColors: { light: { bg: '#152d41', ink: '#ffffff', mark: '#ffb52e' }, dark: { bg: '#f2f5fc', ink: '#0b1723', mark: '#a96400' } },
			malColors: { bg: '#b0126b', ink: '#ffffff' },
		},
	};
	const active = 'final';
	const WORDS = SETS.final.words;
	const INDEX = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, MODERATE: 2, LOW: 3, UNKNOWN: 4, NONE: 4 };
	const indexOf = s => typeof s === 'number' ? (s >= 0 && s <= 4 ? s : 4) : INDEX[String(s || 'UNKNOWN').toUpperCase()] ?? 4;
	const word = (level, lang = 'en') => (WORDS[lang] || WORDS.en)[indexOf(level)];

	/** Plain text: "█ Critique", "☢︎ KEV", "⌛ EOL". With ascii: "[####] Critique", "[KEV]", "[EOL]". */
	function text(level, lang = 'en', { ascii = false } = {}) {
		const s = SETS.final;
		if (level === 'kev') return ascii ? '[KEV]' : s.kev.char + ' KEV';
		if (level === 'eol') return ascii ? '[EOL]' : s.eol.char + ' EOL';
		if (level === 'mal') { const label = s.mal.label[lang] || s.mal.label.en; return ascii ? '[' + s.mal.ascii + '] ' + label : s.mal.char + ' ' + label; }
		const i = indexOf(level), l = s.levels[i];
		return (ascii ? '[' + l.ascii + ']' : l.char) + ' ' + word(i, lang);
	}
	/** The mark alone: "█", "☢︎"; with ascii: "####", "KEV". */
	const mark = (level, { ascii = false } = {}) => {
		const s = SETS.final;
		const l = level === 'kev' ? s.kev : level === 'mal' ? s.mal : level === 'eol' ? s.eol : s.levels[indexOf(level)];
		return ascii ? l.ascii : l.char;
	};

	return { SETS, active, WORDS, indexOf, word, text, mark, HOURGLASS };
});
