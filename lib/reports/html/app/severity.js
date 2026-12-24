/* lib/reports/html/app/severity.js — the severity system of every VigieVuln rendering.

   One sign, one word, one badge and one colour per level, the same in HTML, in plain text and in
   pure ASCII (the fallback): the report, the delta page, the status page, the fleet view, alerts
   (mail, Slack, ntfy) and the terminal. Known exploitation (KEV), a malicious package and an end of
   life are signals of their own, outside the scale. The word is always written next to the sign:
   a level is never told by its colour or its sign alone.

   Decided by the maintainer (report design study, final decisions; signs of 2026-12-22):
   - signs: the Unicode emoji 💣 critique, 🚨 majeure, ⚠️ modérée, 🔔 mineure, ℹ️ non notée,
     ☠️ KEV (exploitée), ☣️ malveillant, 🪦 fin de vie — the same characters everywhere, with their
     emoji variation selector (U+FE0F) where the character has a text form, so that a copied text
     carries them. In the HTML pages a subset of Noto Color Emoji (lib/reports/templates/sign-font.js)
     draws them, the system emoji font where the browser cannot read it;
   - ASCII: [CRIT] [MAJ] [MOD] [MIN] [INFO] in French, [CRIT] [HIGH] [MED] [LOW] [INFO] in English,
     [KEV] [MAL] [EOL] in both;
   - colours: critical is a softened black badge with a red border and red ink, in the light and the
     dark theme alike (never inverted); high is white on red; medium black on orange; low black on
     yellow; unrated grey with a dotted outline. Charts, bars and legend swatches draw critical as a
     plain filled segment, without the red outline (lifted to a charcoal on a dark surface, where black
     would vanish);
   - KEV, malicious package and end of life keep badges of their own (navy, magenta, violet);
   - critical, high, medium and low badges (2026-12-24): the sign on a white segment, cut from the coloured word
     by a slanted edge, so that the bomb, the siren, the warning sign and the bell stay visible on their colour
     (style.css, status/kit.css); unrated, zero, KEV, malicious and end-of-life badges are unchanged;
   - the level of a whole target (project, CMS, image, system) is the signal gauge, rising bars filled up to the
     level (gauge(), with its label); the emoji stay on counts and on single vulnerabilities.

   Runs in Node (static views, text channels, tests) and in the browser (the report's script). */
(function (root, factory) {
	if (typeof module === 'object' && module.exports) module.exports = factory();
	else root.VVSeverity = factory();
})(typeof self !== 'undefined' ? self : this, function () {
	'use strict';
	// The fonts of a sign: the embedded subset first (its @font-face is written by lib/reports/templates),
	// then the colour emoji fonts of the systems. Quotes are single: the stack also goes into SVG attributes.
	const SIGN_FONTS = "'VigieVuln Signs', 'Noto Color Emoji', 'Apple Color Emoji', 'Segoe UI Emoji', 'Twemoji Mozilla', 'EmojiOne Color', sans-serif";
	// The critical badge: the same in both themes. Its border is brighter on a dark page so that the black badge
	// keeps its outline there (contrast of the border against #0b1723: 5.9).
	const CRITICAL = { bg: '#1d1d21', ink: '#ff6b6b' };
	// The gauge of a level: four rising bars, filled up to the level (4 critical … 1 low, 0 unrated or none), the others faint.
	const BARS = ['M.8 8h2v3.2h-2z', 'M3.7 5.6h2v5.6h-2z', 'M6.6 3.2h2v8h-2z', 'M9.5.8h2v10.4h-2z'];
	const esc = v => String(v).replace(/[&<>"]/g, ch => '&#' + ch.charCodeAt(0) + ';');
	const SETS = {
		final: {
			title: 'VigieVuln severity scale',
			allPills: true, wordAlways: true,
			words: { fr: ['Critique', 'Majeure', 'Modérée', 'Mineure', 'Non notée'], en: ['Critical', 'High', 'Medium', 'Low', 'Unrated'] },
			plurals: { fr: ['critique|critiques', 'majeure|majeures', 'modérée|modérées', 'mineure|mineures', 'non notée|non notées'], en: ['critical|critical', 'high|high', 'medium|medium', 'low|low', 'unrated|unrated'] },
			// The ASCII form is the fallback of a terminal or a channel without emoji: one per language.
			levels: [
				{ char: '\u{1F4A3}', ascii: { fr: 'CRIT', en: 'CRIT' }, style: 'solid' },
				{ char: '\u{1F6A8}', ascii: { fr: 'MAJ', en: 'HIGH' }, style: 'solid' },
				{ char: '\u26A0\uFE0F', ascii: { fr: 'MOD', en: 'MED' }, style: 'solid' },
				{ char: '\u{1F514}', ascii: { fr: 'MIN', en: 'LOW' }, style: 'solid' },
				{ char: '\u2139\uFE0F', ascii: { fr: 'INFO', en: 'INFO' }, style: 'dashed' },
			],
			kev: { char: '\u2620\uFE0F', ascii: 'KEV' },
			mal: { char: '\u2623\uFE0F', ascii: 'MAL', label: { fr: 'Contaminé', en: 'Malicious' } },
			eol: { char: '\u{1FAA6}', ascii: 'EOL' },
			// Badges, and the colour of a sign drawn as text where no colour emoji font is found.
			colors: { light: ['#1d1d21', '#dc2626', '#ffa733', '#ffe600', '#6b8196'], dark: ['#1d1d21', '#e5383b', '#ffa733', '#ffe600', '#8fa6ba'] },
			// Bars, rings and legend swatches: plain filled segments, critical without outline. On a dark surface
			// black would vanish (contrast 1.1 against #0b1723): critical is lifted to a charcoal there (3.4 against
			// the card, 3.1 against the bar track), still the darkest and only neutral of the scale.
			chartColors: { light: ['#1d1d21', '#dc2626', '#ffa733', '#ffe600', '#6b8196'], dark: ['#686c75', '#e5383b', '#ffa733', '#ffe600', '#8fa6ba'] },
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
	const signal = level => level === 'kev' || level === 'mal' || level === 'eol' ? SETS.final[level] : null;

	/** The sign alone: "💣", "☠️"; with ascii: "[CRIT]" ("[MAJ]" in French for high, "[HIGH]" in English), "[KEV]". */
	const mark = (level, { ascii = false, lang = 'en' } = {}) => {
		const x = signal(level);
		if (x) return ascii ? '[' + x.ascii + ']' : x.char;
		const l = SETS.final.levels[indexOf(level)];
		return ascii ? '[' + (l.ascii[lang] || l.ascii.en) + ']' : l.char;
	};
	/** Sign and word: "💣 Critique", "☠️ KEV", "🪦 EOL", "☣️ Contaminé"; with ascii: "[CRIT] Critique", "[KEV]", "[EOL]", "[MAL] Contaminé". */
	function text(level, lang = 'en', { ascii = false } = {}) {
		const s = SETS.final;
		if (level === 'kev') return ascii ? '[KEV]' : s.kev.char + ' KEV';
		if (level === 'eol') return ascii ? '[EOL]' : s.eol.char + ' EOL';
		if (level === 'mal') return mark('mal', { ascii }) + ' ' + (s.mal.label[lang] || s.mal.label.en);
		return mark(level, { ascii, lang }) + ' ' + word(level, lang);
	}
	// Every sign of the scale, without its variation selector: what the embedded font draws (unicode-range).
	const SIGNS = [...SETS.final.levels, SETS.final.kev, SETS.final.mal, SETS.final.eol].map(x => x.char.replace(/\uFE0F/g, ''));

	/** The gauge of the level of a target, as SVG: `level` 0 critical … 4 unrated, null for no level (no vulnerability);
	    `label` ("Niveau : critique") is its accessible name and tooltip. Coloured by the class gc-<level> (currentColor). */
	const gauge = (level, label) => {
		const i = level == null ? 4 : indexOf(level), filled = 4 - i;
		return `<svg class="gauge gc-${i}" viewBox="0 0 12 12" role="img" aria-label="${esc(label)}"><title>${esc(label)}</title>${BARS.map((d, k) => `<path d="${d}"${k < filled ? '' : ' opacity=".3"'}/>`).join('')}</svg>`;
	};

	return { SETS, active, WORDS, indexOf, word, text, mark, gauge, SIGNS, SIGN_FONTS };
});
