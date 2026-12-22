'use strict';
/**
 * lib/reports/templates — report templates: a declarative theme, never code.
 *
 * A template is a directory with template.json and the image files it names. It can set
 * brand name, logo, accent colour, a few shape and font choices from closed lists, and a
 * closed list of brand texts. It cannot carry HTML, CSS, script or a URL, and it cannot
 * rename or hide a result: the labels that carry a verdict are not in the list.
 */
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
// The bundled templates are read through lib/reports/assets.js (embedded in the standalone executable); other paths are the disk.
const afs = require('../assets');

const FONTS = {
	system: 'system-ui, -apple-system, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif',
	// VigieVuln's own face: used when the reader's machine has it, never downloaded.
	inter: 'Inter, system-ui, -apple-system, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif',
	serif: '"Iowan Old Style", "Palatino Linotype", Palatino, Georgia, "Times New Roman", serif',
	mono: '"IBM Plex Mono", ui-monospace, "SF Mono", "Cascadia Mono", "Roboto Mono", Menlo, Consolas, monospace',
};
// Brand texts a template may set. Nothing that states a result.
const TEXT_KEYS = { 'report.title': 120, 'home.eyebrow': 80, 'cover.subtitle': 200, 'cover.lines': 0, footer: 140, classification: 60, 'disclaimer.extra': 600 };
const HEX = /^#[0-9a-fA-F]{6}$/;
const LIMITS = { logoBytes: 96 * 1024, manifestBytes: 64 * 1024, coverLines: 6, variables: 12, variableChars: 200 };
// Control characters (tab and line feed aside) and bidirectional overrides and isolates: refused in every text.
const REFUSED = /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u2028\u2029\u202a-\u202e\u2066-\u2069]/;
const isObject = value => value != null && typeof value === 'object' && !Array.isArray(value);

// Neutral colours follow VigieVuln's site (docs/assets/site.css: night sea, teal beam, amber light);
// severity colours are the active set of tools/app/severity.js and are not themable.
const SEVERITY = require('../html/app/severity.js');
const SEV = SEVERITY.SETS[SEVERITY.active];
const BASE = {
	light: { bg: '#f5f9fc', surface: '#ffffff', surface2: '#edf4f9', ink: '#152d41', ink2: '#435c72', ink3: '#6b8196', line: '#cfdee9', lineStrong: '#a8c1d4',
		accent: '#007bab', fail: '#b42318', ok: '#16764b' },
	dark: { bg: '#050d14', surface: '#0b1723', surface2: '#102231', ink: '#f2f5fc', ink2: '#b2c3d4', ink3: '#8fa6ba', line: '#1b3445', lineStrong: '#355269',
		accent: '#18b9ff', fail: '#ff7588', ok: '#52d8a0' },
};
const NIGHT = { bg: '#08131e', ink: '#f2f5fc', ink2: '#9fb4c7', line: '#1b3445', card: '#0b1723', accent: '#18b9ff' };

const rgb = hex => [1, 3, 5].map(i => parseInt(hex.slice(i, i + 2), 16));
const toHex = c => '#' + c.map(v => Math.round(Math.max(0, Math.min(255, v))).toString(16).padStart(2, '0')).join('');
const mix = (a, b, t) => { const x = rgb(a), y = rgb(b); return toHex(x.map((v, i) => v * (1 - t) + y[i] * t)); };
const lum = hex => { const [r, g, b] = rgb(hex).map(v => { v /= 255; return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4; }); return 0.2126 * r + 0.7152 * g + 0.0722 * b; };
const contrast = (a, b) => { const x = lum(a), y = lum(b); return (Math.max(x, y) + 0.05) / (Math.min(x, y) + 0.05); };

function severityTokens(mode, surface, set = SEV, colors = null) {
	const c = colors || set.colors[mode], k = set.kevColors[mode], soft = mode === 'light' ? 0.1 : 0.2, ink = mode === 'light' ? ['#000000', 0.18] : ['#ffffff', 0.22];
	const onSolid = bg => contrast(bg, '#ffffff') >= 4.2 ? '#ffffff' : '#1a1206';
	const line = BASE[mode].lineStrong, ink2 = BASE[mode].ink2;
	// One badge description per level: background, ink, border, and the colour of the mark when it stands alone.
	const explicit = set.pills ? set.pills(mode)(c) : [];
	const pills = set.levels.map((l, i) => explicit[i] || (l.style === 'solid' ? { bg: c[i], ink: onSolid(c[i]), line: c[i], mark: c[i] }
		: l.style === 'tint' ? { bg: mix(surface, c[i], soft), ink: mix(c[i], ink[0], ink[1] + (i === 3 && mode === 'light' ? 0.1 : 0)), line: mix(surface, c[i], 0.45), mark: c[i] }
		: { bg: 'transparent', ink: ink2, line, mark: c[i] }));
	// Bar segments: plain fills, critical without outline (lifted to a charcoal on a dark surface: chartColors).
	const bars = colors || (set.chartColors && set.chartColors[mode]) || c;
	const out = { '--sev-critical': bars[0], '--sev-high': bars[1], '--sev-medium': bars[2], '--sev-low': bars[3], '--sev-unknown': bars[4],
		'--mal-bg': set.malColors ? set.malColors.bg : k.bg, '--mal-ink': set.malColors ? set.malColors.ink : k.ink,
		'--kev-bg': k.bg, '--kev-ink': k.ink, '--kev-mark': k.mark,
		// End of life: a hue used nowhere else, so that it is never read as a severity.
		'--eol-bg': mode === 'light' ? '#6d2fb5' : '#b58cf0', '--eol-ink': mode === 'light' ? '#ffffff' : '#160a2b', '--eol-soft': mix(surface, mode === 'light' ? '#6d2fb5' : '#b58cf0', mode === 'light' ? 0.1 : 0.18), '--eol-text': mode === 'light' ? '#5a2599' : '#c9a9f5' };
	pills.forEach((p, i) => { out[`--p${i}-bg`] = p.bg; out[`--p${i}-ink`] = p.ink; out[`--p${i}-line`] = p.line; out[`--p${i}-mark`] = p.mark; });
	return out;
}

function tokens(mode, accent, sidebar) {
	const b = { ...BASE[mode], accent: accent || BASE[mode].accent };
	const accentInk = contrast(b.accent, '#ffffff') >= contrast(b.accent, '#111318') ? '#ffffff' : '#111318';
	const accentStrong = mode === 'light' ? mix(b.accent, '#000000', 0.22) : mix(b.accent, '#ffffff', 0.18);
	const accentSoft = mix(b.surface, b.accent, mode === 'light' ? 0.11 : 0.2);
	const night = sidebar === 'night';
	const side = night ? NIGHT.bg : sidebar === 'tinted' ? mix(b.bg, b.accent, mode === 'light' ? 0.06 : 0.08) : sidebar === 'plain' ? b.surface : b.bg;
	return {
		'--bg': b.bg, '--surface': b.surface, '--surface-2': b.surface2, '--ink': b.ink, '--ink-2': b.ink2, '--ink-3': b.ink3, '--line': b.line, '--line-strong': b.lineStrong,
		'--hover': mix(b.surface, b.ink, 0.05) + 'cc', '--hover-solid': mix(b.surface, b.ink, 0.045),
		'--accent': b.accent, '--accent-ink': accentInk, '--accent-strong': accentStrong, '--accent-soft': accentSoft, '--link': accentStrong, '--focus': b.accent,
		// The menu has its own inks: a night menu stays night in the light theme.
		'--side-bg': side, '--side-ink': night ? NIGHT.ink : b.ink, '--side-ink-2': night ? NIGHT.ink2 : b.ink2, '--side-line': night ? NIGHT.line : b.line,
		'--side-card': night ? NIGHT.card : b.surface, '--side-hover': night ? '#ffffff12' : mix(b.surface, b.ink, 0.05) + 'cc',
		'--side-active': night ? mix(NIGHT.bg, NIGHT.accent, 0.2) : accentSoft, '--side-active-ink': night ? '#ffffff' : accentStrong, '--side-mark': night ? NIGHT.accent : b.accent,
		'--fail': b.fail, '--ok': b.ok,
		...severityTokens(mode, b.surface),
	};
}
// In a night menu the severity marks take their dark-surface colours, whatever the page theme.
const sideSeverity = sidebar => sidebar === 'night' ? `.side{${Object.entries(severityTokens('dark', NIGHT.bg)).map(([k, v]) => `${k}:${v}`).join(';')}}\n` : '';

// A CSS string made only of escapes and plain characters: nothing a text could close or open.
const cssString = text => '"' + [...String(text)].map(ch => /[A-Za-z0-9 .,:()\-]/.test(ch) ? ch : '\\' + ch.codePointAt(0).toString(16) + ' ').join('') + '"';

// The signs of the severity scale are Unicode emoji (a copied text keeps them): a subset of Noto Color Emoji
// (COLRv1, SIL OFL 1.1, licenses/noto-emoji/; tools/sign-font/build.py) draws them the same way in every browser
// that reads COLRv1, offline (the page's policy allows data: fonts); elsewhere the system emoji font does.
// unicode-range keeps every other character on the text fonts.
let signFont = null;
function signFontFace() {
	if (!signFont) { const f = require('./sign-font.js'); signFont = `@font-face{font-family:"${f.family}";src:url(data:font/woff2;base64,${f.woff2}) format("woff2");unicode-range:${f.unicodeRange};font-display:block}\n`; }
	return signFont;
}

function tokenCss(t = {}, running = {}) {
	const light = tokens('light', t.accent?.light, t.sidebar), dark = tokens('dark', t.accent?.dark, t.sidebar);
	const block = o => Object.entries(o).map(([k, v]) => `${k}:${v}`).join(';');
	// Every text stack starts with the sign font: limited to the eight signs by its unicode-range, it draws them
	// wherever a text holds one (a legend, a copied ticket shown in the page), the same as in the badges.
	const signs = stack => `"VigieVuln Signs",${stack}`;
	const shape = `--radius:${t.radius ?? 6}px;--font-sans:${signs(FONTS[t.fonts?.text || 'system'])};--font-heading:${signs(FONTS[t.fonts?.heading || t.fonts?.text || 'system'])};--font-mono:${signs(FONTS.mono)};--font-sign:${SEVERITY.SIGN_FONTS};--wordmark:${t.wordmark || 'inherit'}`;
	return signFontFace() + `:root{color-scheme:light;${shape};${block(light)}}\n` +
		`@media (prefers-color-scheme:dark){:root:not([data-theme="light"]){color-scheme:dark;${block(dark)}}}\n` +
		`:root[data-theme="dark"]{color-scheme:dark;${block(dark)}}\n` +
		`@media print{:root,:root[data-theme="dark"],:root:not([data-theme="light"]){color-scheme:light;${block(light)}}}\n` +
		sideSeverity(t.sidebar).replace(/\\n$/, '\n') +
		// Running footer of printed pages: page margin boxes, text from the template, page numbers from the browser.
		`@page{@bottom-left{content:${cssString(running.left || '')};font:8pt ${FONTS.system};color:#555}@bottom-right{content:${cssString(running.right ? running.right + ' · ' : '')} counter(page) " / " counter(pages);font:8pt ${FONTS.system};color:#555}}\n`;
}

function checkLogo(file, errors) {
	const name = path.basename(file), ext = path.extname(file).toLowerCase();
	let bytes;
	try { bytes = afs.readFileSync(file); } catch { errors.push(`brand.logo: file not found (${name})`); return null; }
	if (bytes.length > LIMITS.logoBytes) { errors.push(`brand.logo: ${name} is ${bytes.length} bytes, limit ${LIMITS.logoBytes}`); return null; }
	if (ext === '.png' && bytes.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))) return 'data:image/png;base64,' + bytes.toString('base64');
	if (['.jpg', '.jpeg'].includes(ext) && bytes[0] === 0xff && bytes[1] === 0xd8) return 'data:image/jpeg;base64,' + bytes.toString('base64');
	if (ext === '.svg') {
		const text = bytes.toString('utf8');
		const bad = [[/<\s*script/i, 'a script element'], [/\son[a-z]+\s*=/i, 'an event handler attribute'], [/<\s*foreignObject/i, 'a foreignObject element'],
			[/<!ENTITY|<!DOCTYPE/i, 'a DTD or entity'], [/(?:href|src)\s*=\s*(?!["']#)/i, 'a reference outside the file'], [/&#|&[a-z]+;/i, 'a character reference (it can spell a script URL)'], [/url\(\s*["']?(?!#)/i, 'a url() outside the file'],
			[/@import|javascript:/i, 'an import or a script URL'], [/<\s*(?:iframe|object|embed|image|use|style|link|meta|animate|set)\b/i, 'an element outside the allowed set']];
		const hit = bad.find(([re]) => re.test(text));
		if (hit) { errors.push(`brand.logo: ${name} contains ${hit[1]}`); return null; }
		if (!/^\s*(?:<\?xml[^>]*\?>\s*)?<svg[\s>]/i.test(text)) { errors.push(`brand.logo: ${name} is not an SVG document`); return null; }
		// As an <img> source an SVG runs no script and loads nothing; the checks above are a second barrier.
		return 'data:image/svg+xml;base64,' + bytes.toString('base64');
	}
	errors.push(`brand.logo: ${name} is not a PNG, JPEG or SVG file`);
	return null;
}

/** → { ok, errors[], warnings[], css, brand } */
function loadTemplate(dir, vars = {}, lang = 'fr') {
	const errors = [], warnings = [];
	if (!dir) dir = path.join(__dirname, 'builtin', 'default'); // the default template is a template like the others
	const manifestPath = path.join(dir, 'template.json');
	let raw, doc;
	try { raw = afs.readFileSync(manifestPath); } catch { return { ok: false, errors: ['template.json not found in ' + dir], warnings, css: tokenCss(), brand: {} }; }
	if (raw.length > LIMITS.manifestBytes) return { ok: false, errors: ['template.json is too large'], warnings, css: tokenCss(), brand: {} };
	try { doc = JSON.parse(raw.toString('utf8')); } catch (e) { return { ok: false, errors: ['template.json is not valid JSON: ' + e.message], warnings, css: tokenCss(), brand: {} }; }
	if (!isObject(doc)) return { ok: false, errors: ['template.json: expected an object'], warnings, css: tokenCss(), brand: {} };
	// Every part of the manifest is checked for its type first: a malformed template is an error, never a crash.
	const object = (value, where) => { if (value == null) return {}; if (isObject(value)) return value; errors.push(`${where}: expected an object`); return {}; };
	if (doc.schema !== 'vigievuln-report-template/1') errors.push('schema: expected "vigievuln-report-template/1"');
	if (typeof doc.description !== 'undefined' && typeof doc.description !== 'string') errors.push('description: expected a text');
	if (typeof doc.name !== 'string' || !/^[a-z0-9][a-z0-9-]{1,40}$/.test(doc.name)) errors.push('name: lowercase letters, digits and dashes, 2 to 41 characters');
	const known = new Set(['schema', 'name', 'description', 'brand', 'tokens', 'texts', 'variables', 'sections']);
	for (const key of Object.keys(doc)) if (!known.has(key)) errors.push(`${key}: unknown key`);

	const t = { ...object(doc.tokens, 'tokens') };
	if (t.accent != null) t.accent = { ...object(t.accent, 'tokens.accent') };
	for (const key of Object.keys(t)) if (!['accent', 'sidebar', 'radius', 'fonts', 'wordmark'].includes(key)) errors.push(`tokens.${key}: unknown token`);
	for (const mode of ['light', 'dark']) {
		const value = t.accent?.[mode];
		if (value == null) continue;
		if (typeof value !== 'string' || !HEX.test(value)) { errors.push(`tokens.accent.${mode}: expected a colour such as #1a2b3c`); if (t.accent) delete t.accent[mode]; continue; }
		const ratio = contrast(value, BASE[mode].surface);
		if (ratio < 3) errors.push(`tokens.accent.${mode}: contrast ${ratio.toFixed(2)}:1 against the page surface, 3:1 required`);
		const used = tokens(mode, value, t.sidebar);
		const text = contrast(used['--accent-strong'], used['--accent-soft']);
		if (text < 4.5) errors.push(`tokens.accent.${mode}: links and the current menu entry would have a contrast of ${text.toFixed(2)}:1, 4.5:1 required`);
	}
	if (t.sidebar != null && !['tinted', 'plain', 'page', 'night'].includes(t.sidebar)) errors.push('tokens.sidebar: tinted, plain, page or night');
	if (t.wordmark != null && (typeof t.wordmark !== 'string' || !HEX.test(t.wordmark))) { errors.push('tokens.wordmark: expected a colour such as #1a2b3c'); delete t.wordmark; }
	else if (t.wordmark && contrast(t.wordmark, t.sidebar === 'night' ? NIGHT.bg : BASE.light.bg) < 3) errors.push('tokens.wordmark: contrast under 3:1 against the menu');
	if (t.radius != null && !(Number.isInteger(t.radius) && t.radius >= 0 && t.radius <= 12)) errors.push('tokens.radius: an integer from 0 to 12');
	for (const [k, v] of Object.entries(object(t.fonts, 'tokens.fonts'))) if (!['text', 'heading'].includes(k) || !['system', 'inter', 'serif'].includes(v)) errors.push(`tokens.fonts.${k}: system, inter or serif`);

	// A variable's value (its default, or --report-var at generation: user input) is checked like the texts it
	// fills, then each text is checked again once filled (limits and characters apply to what is shown).
	const variables = {};
	let variableRefused = false;
	vars = isObject(vars) ? vars : {};
	for (const [name, rawSpec] of Object.entries(object(doc.variables, 'variables')).slice(0, LIMITS.variables)) {
		if (!/^[a-z][a-zA-Z0-9]{0,30}$/.test(name)) { errors.push(`variables.${name}: invalid name`); continue; }
		const spec = object(rawSpec, `variables.${name}`);
		if (spec.default != null && typeof spec.default !== 'string') { errors.push(`variables.${name}.default: expected a text`); continue; }
		const given = vars[name] != null, where = given ? `--report-var ${name}` : `variables.${name}`;
		const value = String(given ? vars[name] : spec.default ?? '');
		if (spec.required && !value) errors.push(`variables.${name}: required, give --report-var ${name}=…`);
		if (value.length > LIMITS.variableChars) errors.push(`${where}: ${value.length} characters, limit ${LIMITS.variableChars}`);
		if (REFUSED.test(value)) { errors.push(`${where}: control or direction-override characters are refused`); variableRefused = true; }
		variables[name] = value;
	}
	for (const name of Object.keys(vars)) if (!(name in variables)) warnings.push(`--report-var ${name}: the template declares no such variable`);
	const fill = (text, where) => String(text).replace(/\{\{\s*(\w+)\s*\}\}/g, (_, name) => { if (!(name in variables)) { errors.push(`${where}: unknown variable {{${name}}}`); return ''; } return variables[name]; });
	const plain = (value, where, max) => {
		if (typeof value !== 'string') { errors.push(`${where}: expected a text`); return ''; }
		const tooLong = value.length > max, refused = REFUSED.test(value);
		if (tooLong) errors.push(`${where}: ${value.length} characters, limit ${max}`);
		if (refused) errors.push(`${where}: control or direction-override characters are refused`);
		// Markup is not interpreted: it would be shown as text. Say so rather than surprise the author.
		if (/<[a-z!/]/i.test(value)) warnings.push(`${where}: contains "<…": templates carry text only, it will be shown literally`);
		const filled = fill(value, where);
		if (!tooLong && filled.length > max) errors.push(`${where}: ${filled.length} characters once filled, limit ${max}`);
		if (!refused && !variableRefused && REFUSED.test(filled)) errors.push(`${where}: control or direction-override characters are refused once filled`);
		return filled;
	};

	const byLang = {};
	for (const [lang, texts] of Object.entries(object(doc.texts, 'texts'))) {
		if (!['fr', 'en'].includes(lang)) { errors.push(`texts.${lang}: unsupported language`); continue; }
		const out = byLang[lang] = { texts: {} };
		for (const [key, value] of Object.entries(object(texts, `texts.${lang}`))) {
			if (!(key in TEXT_KEYS)) { errors.push(`texts.${lang}.${key}: not a text a template may set`); continue; }
			if (key === 'cover.lines') {
				if (!Array.isArray(value) || value.length > LIMITS.coverLines) { errors.push(`texts.${lang}.cover.lines: a list of at most ${LIMITS.coverLines} lines`); continue; }
				out.coverLines = value.map((v, i) => plain(v, `texts.${lang}.cover.lines[${i}]`, 140));
			} else {
				const text = plain(value, `texts.${lang}.${key}`, TEXT_KEYS[key]);
				if (key === 'report.title' || key === 'home.eyebrow') out.texts[key] = text;
				if (key === 'home.eyebrow') out.eyebrow = text;
				if (key === 'cover.subtitle') out.coverSubtitle = text;
				if (key === 'footer') out.footer = text;
				if (key === 'classification') out.classification = text;
				if (key === 'disclaimer.extra') out.disclaimerExtra = text;
			}
		}
	}

	const docBrand = object(doc.brand, 'brand');
	const brand = { name: docBrand.name != null && docBrand.name !== '' ? plain(docBrand.name, 'brand.name', 60) : null, byLang, texts: Object.fromEntries(Object.entries(byLang).map(([l, v]) => [l, v.texts])) };
	for (const key of ['logo', 'favicon']) if (docBrand[key] != null && typeof docBrand[key] !== 'string') { errors.push(`brand.${key}: expected a file name`); delete docBrand[key]; }
	if (docBrand.logo) {
		const file = path.resolve(dir, docBrand.logo);
		if (path.dirname(file) !== path.resolve(dir)) errors.push('brand.logo: the file must be in the template directory');
		else brand.logo = checkLogo(file, errors);
	}
	if (docBrand.favicon) {
		const file = path.resolve(dir, docBrand.favicon);
		if (path.dirname(file) !== path.resolve(dir) || path.extname(file).toLowerCase() !== '.png') errors.push('brand.favicon: a PNG file of the template directory');
		else { const before = errors.length; const uri = checkLogo(file, errors); if (errors.length === before && uri.length > 12 * 1024) errors.push('brand.favicon: larger than 12 KB once embedded'); else brand.favicon = uri; }
	}
	// Two-tone name: the end of the name in the wordmark colour ("Vigie" + "Vuln").
	if (docBrand.nameAccent != null) {
		if (typeof docBrand.nameAccent !== 'string' || !brand.name || !brand.name.endsWith(docBrand.nameAccent)) errors.push('brand.nameAccent: must be the end of brand.name');
		else brand.nameAccent = docBrand.nameAccent;
	}
	const hideable = new Set(['maintenance', 'changes']);
	const hide = object(doc.sections, 'sections').hide ?? [];
	if (!Array.isArray(hide)) errors.push('sections.hide: expected a list');
	brand.hide = (Array.isArray(hide) ? hide : []).filter(s => { if (hideable.has(s)) return true; errors.push(`sections.hide: "${s}" cannot be hidden`); return false; });

	// The alert texts of the template (alerts/): logic-free, validated by the text engine (lib/reports/text).
	try { const alerts = require('../text').validateAlertTemplates(dir); errors.push(...alerts.errors); warnings.push(...alerts.warnings); }
	catch (error) { errors.push('alerts: ' + error.message); }
	// The fingerprint: the manifest, the images it names and the alert texts, each file framed by its name.
	const hash = crypto.createHash('sha256').update(raw);
	const add = (name, file) => { try { const bytes = afs.readFileSync(file); hash.update(`\u0000${name}\u0000${bytes.length}\u0000`); hash.update(bytes); } catch { /* reported above */ } };
	for (const key of ['logo', 'favicon']) if (docBrand[key]) add(key, path.resolve(dir, docBrand[key]));
	let alertFiles = [];
	try { alertFiles = afs.readdirSync(path.join(dir, 'alerts')).sort(); } catch { /* no alert texts */ }
	for (const name of alertFiles) add('alerts/' + name, path.join(dir, 'alerts', name));
	brand.accent = t.accent?.light || BASE.light.accent; brand.wordmark = t.wordmark || null;
	brand.templateName = typeof doc.name === 'string' ? doc.name : null;
	brand.templateHash = hash.digest('hex').slice(0, 12);
	const texts = byLang[lang] || byLang.fr || byLang.en || {};
	return { ok: !errors.length, errors, warnings, css: tokenCss(errors.length ? {} : t, errors.length ? {} : { left: texts.footer || brand.name || '', right: texts.classification || '' }), brand: errors.length ? {} : brand };
}


const BUILTIN = path.join(__dirname, 'builtin');
/**
 * Where user templates live: <templates>/<name>/, the templates directory of lib/cache/state-dirs.js
 * ($XDG_CONFIG_HOME/vigievuln/templates, by default ~/.config/vigievuln/templates; macOS
 * ~/Library/Application Support/VigieVuln/templates; Windows %LOCALAPPDATA%\VigieVuln\templates;
 * VIGIEVULN_STATE_DIR/templates when set). Never under ~/.vigie-vuln/, which vigievuln 1.5.x erases.
 */
function userTemplateDir() {
	try { return require('../../cache/state-dirs').templatesDir(); } catch { return null; }
}
const NAME = /^[a-z0-9][a-z0-9-]{1,40}$/;
/**
 * A template given by directory or by name → its directory. A name is looked up in the user's
 * templates (userTemplateDir()/<name>/), then among the bundled ones. null → the default.
 */
function resolveTemplate(value) {
	if (value == null || value === '' || value === 'default') return path.join(BUILTIN, 'default');
	const text = String(value);
	if (afs.existsSync(text) && afs.statSync(text).isDirectory()) return path.resolve(text);
	if (NAME.test(text)) {
		const user = userTemplateDir();
		for (const dir of [user && path.join(user, text), path.join(BUILTIN, text)]) if (dir && afs.existsSync(path.join(dir, 'template.json'))) return dir;
	}
	const error = new Error(`report template not found: ${text} (a directory with template.json, or the name of a template under ${userTemplateDir() || '~/.config/vigievuln/templates'} or bundled: ${listTemplates().filter(t => t.origin === 'bundled').map(t => t.name).join(', ')})`);
	error.code = 'VV_TEMPLATE_NOT_FOUND';
	throw error;
}

/** Every template that can be named: the user's, then the bundled ones, with validity and fingerprint. */
function listTemplates(lang = 'en') {
	const out = [], seen = new Set();
	const user = userTemplateDir();
	for (const [origin, root] of [['user', user], ['bundled', BUILTIN]]) {
		if (!root || !afs.existsSync(root)) continue;
		for (const name of afs.readdirSync(root).sort()) {
			const dir = path.join(root, name);
			if (!NAME.test(name) || seen.has(name) || !afs.existsSync(path.join(dir, 'template.json'))) continue;
			seen.add(name);
			// Variables a template requires are given at generation: listing checks the rest, with placeholders.
			let description = null, placeholders = {};
			try { const doc = JSON.parse(afs.readFileSync(path.join(dir, 'template.json'), 'utf8')); description = doc.description || null; placeholders = Object.fromEntries(Object.keys(doc.variables || {}).map(k => [k, '…'])); } catch { /* reported by the validation */ }
			const result = loadTemplate(dir, placeholders, lang);
			const errors = result.errors;
			out.push({ name, origin, dir, valid: !errors.length, errors, fingerprint: result.brand?.templateHash || null, description });
		}
	}
	return out;
}

/** Copy the default template into a new directory, as the starting point of a brand template. */
function initTemplate(dir) {
	const target = path.resolve(dir);
	if (afs.existsSync(target) && afs.readdirSync(target).length) throw new Error(`${target} is not empty`);
	fs.mkdirSync(target, { recursive: true });
	afs.copyDir(path.join(BUILTIN, 'default'), target);
	const file = path.join(target, 'template.json');
	const doc = JSON.parse(afs.readFileSync(file, 'utf8'));
	doc.name = (path.basename(target).toLowerCase().replace(/[^a-z0-9-]+/g, '-').replace(/^-+|-+$/g, '') || 'my-template').slice(0, 41).padEnd(2, '0');
	fs.writeFileSync(file, JSON.stringify(doc, null, 2) + '\n');
	return target;
}

module.exports = { resolveTemplate, listTemplates, initTemplate, BUILTIN, loadTemplate, tokenCss, severityTokens, contrast, mix, FONTS, TEXT_KEYS, BASE, NIGHT };

if (require.main === module) {
	// node tools/template.js validate <dir> [key=value…]
	const [command, dir, ...pairs] = process.argv.slice(2);
	if (command !== 'validate' || !dir) { console.error('usage: template.js validate <dir> [var=value…]'); process.exit(2); }
	const result = loadTemplate(dir, Object.fromEntries(pairs.map(p => p.split(/=(.*)/s).slice(0, 2))));
	for (const e of result.errors) console.log('error    ' + e);
	for (const w of result.warnings) console.log('warning  ' + w);
	console.log(result.ok ? `valid: template "${result.brand.templateName}", fingerprint ${result.brand.templateHash}` : `invalid: ${result.errors.length} error(s), the template is not applied`);
	process.exit(result.ok ? 0 : 1);
}
