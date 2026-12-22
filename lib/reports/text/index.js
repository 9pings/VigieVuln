'use strict';
/**
 * lib/reports/text/index.js — the text channels of an alert or a delta: mail (subject and body), Slack,
 * ntfy (title and message) and the terminal (vigievuln diff). Each is a logic-free template
 * (engine.js) filled with a prepared view (view.js) and escaped for its channel.
 *
 * Templates live in the alerts/ directory of a report template: the default one
 * (lib/reports/templates/builtin/default/alerts/), which another template may override file by file.
 * A file is `<channel>.<lang>.txt` (or `<channel>.txt` for every language). The webhook JSON
 * (vigievuln-watch-alert/1) is a contract and is never templated.
 */
const path = require('node:path');
const T = require('./engine');
// The default alert texts are read through lib/reports/assets.js (embedded in the standalone executable).
const afs = require('../assets');
const { alertView } = require('./view');
const TYPO = require('../html/app/typography');

const DEFAULT_DIR = path.join(__dirname, '..', 'templates', 'builtin', 'default');
// Channel → escaping, and how many events of a group each lists before counting the rest.
const CHANNELS = {
	'mail.subject': { escape: 'header', perGroup: 20 }, 'mail.body': { escape: 'text', perGroup: 20 },
	slack: { escape: 'slack', perGroup: 6 },
	'ntfy.title': { escape: 'header', perGroup: 3 }, 'ntfy.body': { escape: 'text', perGroup: 3 },
	terminal: { escape: 'text', perGroup: 25 },
};
// A template that shows the events must also show the state of the check: it can arrange, never hide.
const MUST_SHOW = { 'mail.body': ['#incomplete', '#groups'], slack: ['#incomplete', '#groups'], 'ntfy.body': ['#incomplete', '#groups'], terminal: ['#incomplete', '#groups', '#unassessed'] };
const FILE = /^(mail\.subject|mail\.body|slack|ntfy\.title|ntfy\.body|terminal|fleet\.(?:mail\.subject|mail\.body|slack|ntfy\.title|ntfy\.body))(?:\.(fr|en))?\.txt$/;
const LANGS = ['fr', 'en'];

/** The errors and warnings of the alerts/ directory of a template directory (absent: nothing to say). */
function validateAlertTemplates(templateDir) {
	const errors = [], warnings = [], dir = path.join(templateDir, 'alerts');
	let files;
	try { files = afs.readdirSync(dir, { withFileTypes: true }); } catch (error) { if (error.code === 'ENOENT') return { errors, warnings }; errors.push(`alerts: ${error.message}`); return { errors, warnings }; }
	for (const file of files) {
		const where = `alerts/${file.name}`;
		if (!file.isFile()) { errors.push(`${where}: only text files`); continue; }
		const m = FILE.exec(file.name);
		if (!m) { errors.push(`${where}: not an alert template (expected <channel>[.fr|.en].txt, channels ${Object.keys(CHANNELS).join(', ')})`); continue; }
		let parsed;
		try { parsed = T.parse(afs.readFileSync(path.join(dir, file.name), 'utf8')); } catch (error) { errors.push(`${where}: ${error.message}`); continue; }
		const used = T.names(parsed);
		for (const name of MUST_SHOW[m[1]] || []) if (!used.has(name)) errors.push(`${where}: must show {{${name}}}…{{/${name.slice(1)}}}: a template arranges the alert, it cannot hide what the check says`);
	}
	return { errors, warnings };
}

const cache = new Map();
function templateFor(name, lang, dirs) {
	for (const file of [`${name}.${lang}.txt`, `${name}.txt`, `${name}.en.txt`]) for (const dir of dirs) {
		const full = path.join(dir, 'alerts', file);
		let stat;
		try { stat = afs.statSync(full); } catch { continue; }
		const key = full + '\u0000' + stat.mtimeMs + '\u0000' + stat.size + '\u0000' + lang;
		// The template's own wording takes the language's typography (no-break spaces, apostrophes); values never do.
		if (!cache.has(key)) cache.set(key, T.parse(TYPO.apply(lang, afs.readFileSync(full, 'utf8'))));
		return cache.get(key);
	}
	throw new Error(`no alert template ${name} (${lang})`);
}

// The template directories, most specific first. An override is validated before anything is rendered from it.
function directories(templateDir) {
	if (!templateDir || path.resolve(templateDir) === DEFAULT_DIR) return [DEFAULT_DIR];
	const { errors } = validateAlertTemplates(templateDir);
	if (errors.length) throw new Error(`the alert templates of ${templateDir} are refused:\n  ${errors.join('\n  ')}`);
	return [templateDir, DEFAULT_DIR];
}

function renderChannel(name, source, { lang = 'en', templateDir = null, brand = {}, ascii = false, now = null, extra = {}, perGroup } = {}) {
	if (!CHANNELS[name]) throw new Error('unknown channel ' + name);
	if (!LANGS.includes(lang)) lang = 'en';
	const view = alertView(source, { lang, ascii, brand, now, extra, perGroup: perGroup ?? CHANNELS[name].perGroup });
	const text = T.render(templateFor(name, lang, directories(templateDir)), view, CHANNELS[name].escape);
	return CHANNELS[name].escape === 'header' ? text.replace(/[ \t\r\n]+/g, ' ').trim() : text.replace(/\n{3,}/g, '\n\n').replace(/\s+$/, '') + '\n';
}

/**
 * Every human channel of an alert (vigievuln-watch-alert/1) or of a delta (vigievuln-delta/1).
 * → { subject, text, slack: { text }, ntfy: { title, body, priority, tags } }
 */
function renderAlert(source, options = {}) {
	const urgent = (source.summary?.critical || 0) > 0 || (source.summary?.kev || 0) > 0;
	return {
		subject: renderChannel('mail.subject', source, options),
		text: renderChannel('mail.body', source, options),
		slack: { text: renderChannel('slack', source, options).replace(/\n$/, '') },
		ntfy: { title: renderChannel('ntfy.title', source, options), body: renderChannel('ntfy.body', source, options).slice(0, 3800), priority: urgent ? 'high' : 'default', tags: [urgent ? 'rotating_light' : 'warning'] },
	};
}

/** The terminal text of a delta (vigievuln diff). options.extra: { files: {baseline, current}, production: {added, bySeverity} }. */
function renderTerminal(delta, options = {}) { return renderChannel('terminal', delta, options); }

module.exports = { renderAlert, renderTerminal, renderChannel, validateAlertTemplates, CHANNELS, DEFAULT_DIR, headerValue: T.headerValue, decodeHeader: T.decodeHeader };
