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
const { alertView, rank } = require('./view');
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
// The fleet texts (fleet.*) show their hosts not checked completely: their events are per host count, not groups.
const MUST_SHOW = { 'mail.body': ['#incomplete', '#groups'], slack: ['#incomplete', '#groups'], 'ntfy.body': ['#incomplete', '#groups'], terminal: ['#incomplete', '#groups', '#unassessed'],
	'fleet.mail.body': ['#incomplete'], 'fleet.slack': ['#incomplete'], 'fleet.ntfy.body': ['#incomplete'] };
// What a mandatory section must hold, directly (not under a further condition), to show what it is for. The
// section itself is at the top level of the template, never inverted nor nested in another section.
const HOLDS = {
	incomplete: { what: 'a visible text or a value', ok: node => node.children.some(c => (c.text != null && /[\p{L}\p{N}]/u.test(c.text)) || c.name) },
	groups: { what: '{{label}} and {{count}} or {{#events}}…{{id}}…{{/events}}', ok: node => node.children.some(c => c.name === 'label')
		&& node.children.some(c => c.name === 'count' || (c.section === 'events' && !c.inverted && c.children.some(e => e.name === 'id'))) },
	unassessed: { what: '{{unassessed}}', ok: node => node.children.some(c => c.name === 'unassessed') },
};
// A subject or a title shows the state of the check through {{headline}}, or a {{#incomplete}} section of its own.
const STATE_IN_HEADLINE = new Set(['mail.subject', 'ntfy.title']);
function mandatoryErrors(parsed, channel, where) {
	const errors = [];
	if (STATE_IN_HEADLINE.has(channel) && !parsed.children.some(c => c.name === 'headline')
		&& !parsed.children.some(c => c.section === 'incomplete' && !c.inverted && HOLDS.incomplete.ok(c)))
		errors.push(`${where}: must show {{headline}}, or {{#incomplete}}…{{/incomplete}} with a visible text, at the top level of the template: a subject cannot read as a clean check when it is not`);
	for (const name of MUST_SHOW[channel] || []) {
		const section = name.slice(1), rule = HOLDS[section];
		const top = parsed.children.filter(c => c.section === section && !c.inverted);
		if (!top.length) errors.push(`${where}: must show {{${name}}}…{{/${section}}} at the top level of the template (not inverted, not inside another section): a template arranges the alert, it cannot hide what the check says`);
		else if (!top.some(rule.ok)) errors.push(`${where}: must show {{${name}}}…{{/${section}}} with ${rule.what} directly inside: a template arranges the alert, it cannot hide what the check says`);
	}
	return errors;
}
// At render: the output must change with what a mandatory section shows (letters and digits compared).
const visible = text => String(text).replace(/[^\p{L}\p{N}]+/gu, '');
const SHOWN = {
	incomplete: view => view.incomplete ? { ...view, incomplete: false } : null,
	groups: view => view.groups && view.groups.length ? { ...view, groups: [] } : null,
	unassessed: view => view.unassessed ? { ...view, unassessed: 0, unassessedList: [] } : null,
};
function showsMandatory(channel, parsed, view, text, escape) {
	if (STATE_IN_HEADLINE.has(channel) && view.incomplete) {
		const without = { ...view, incomplete: false, headline: String(view.headline).slice(String(view.headlineState || '').length) };
		if (visible(T.render(parsed, without, escape)) === visible(text)) return false;
	}
	for (const name of MUST_SHOW[channel] || []) {
		const without = SHOWN[name.slice(1)](view);
		if (without && visible(T.render(parsed, without, escape)) === visible(text)) return false;
	}
	return true;
}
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
		errors.push(...mandatoryErrors(parsed, m[1], where));
	}
	return { errors, warnings };
}

const cache = new Map();
// The template's text in the language, else its text for every language, then the bundled ones the same way;
// English, the last resort, only after every directory had its say (a template's English never replaces the
// bundled French).
function templateFor(name, lang, dirs) {
	const order = [...dirs.flatMap(dir => [`${name}.${lang}.txt`, `${name}.txt`].map(file => [dir, file])), ...dirs.map(dir => [dir, `${name}.en.txt`])];
	for (const [dir, file] of order) {
		const full = path.join(dir, 'alerts', file);
		let stat;
		try { stat = afs.statSync(full); } catch { continue; }
		const key = full + '\u0000' + stat.mtimeMs + '\u0000' + stat.size + '\u0000' + lang;
		// The template's own wording takes the language's typography (no-break spaces, apostrophes); values never do.
		if (!cache.has(key)) cache.set(key, T.parse(TYPO.apply(lang, afs.readFileSync(full, 'utf8'))));
		return { parsed: cache.get(key), dir };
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
	const escape = CHANNELS[name].escape, chosen = templateFor(name, lang, directories(templateDir));
	let text = T.render(chosen.parsed, view, escape);
	// A template's text that does not show the state of the check, the events or the entries not comparable
	// (whatever its form) gives way to the default text of the channel: the alert is never sent without them.
	if (chosen.dir !== DEFAULT_DIR && !showsMandatory(name, chosen.parsed, view, text, escape)) text = T.render(templateFor(name, lang, [DEFAULT_DIR]).parsed, view, escape);
	return escape === 'header' ? text.replace(/[ \t\r\n]+/g, ' ').trim() : text.replace(/\n{3,}/g, '\n\n').replace(/\s+$/, '') + '\n';
}

/**
 * Every human channel of an alert (vigievuln-watch-alert/1) or of a delta (vigievuln-delta/1).
 * → { subject, text, slack: { text }, ntfy: { title, body, priority, tags } }
 */
// ntfy shows its tags as emoji before the title (its emoji short names, docs.ntfy.sh/emojis): the sign of the worst
// severity among the alerts, then those of known exploitation, a malicious package and an end of life.
const NTFY_SEVERITY = ['bomb', 'rotating_light', 'warning', 'bell', 'information_source'];
function ntfyTags(source) {
	const events = source.events || [];
	const isEol = e => e.type === 'eol' || e.type === 'eol-soon';
	const active = events.filter(e => ['new', 'worse', 'fix-available'].includes(e.type));
	const worst = active.reduce((w, e) => Math.min(w, rank(e.severity)), 5);
	const tags = [];
	if (worst < 5) tags.push(NTFY_SEVERITY[worst]);
	if (active.some(e => e.kev)) tags.push('skull_and_crossbones');
	if (active.some(e => e.malicious)) tags.push('biohazard');
	if (events.some(isEol) || (source.endOfLife || []).some(e => e.type !== 'eol-unchanged')) tags.push('headstone');
	// Only notices (a check failing, an inventory too old: ❗, never ⚠️, which is the sign of a medium severity) or
	// only resolved findings.
	if (!tags.length) tags.push(events.some(e => ['check-failing', 'stale-inventory'].includes(e.type)) ? 'exclamation' : 'information_source');
	return tags;
}

function renderAlert(source, options = {}) {
	const urgent = (source.summary?.critical || 0) > 0 || (source.summary?.kev || 0) > 0;
	return {
		subject: renderChannel('mail.subject', source, options),
		text: renderChannel('mail.body', source, options),
		slack: { text: renderChannel('slack', source, options).replace(/\n$/, '') },
		ntfy: { title: renderChannel('ntfy.title', source, options), body: renderChannel('ntfy.body', source, options).slice(0, 3800), priority: urgent ? 'high' : 'default', tags: ntfyTags(source) },
	};
}

/** The terminal text of a delta (vigievuln diff). options.extra: { files: {baseline, current}, production: {added, bySeverity} }. */
function renderTerminal(delta, options = {}) { return renderChannel('terminal', delta, options); }

module.exports = { renderAlert, renderTerminal, renderChannel, ntfyTags, validateAlertTemplates, CHANNELS, DEFAULT_DIR, headerValue: T.headerValue, decodeHeader: T.decodeHeader };
