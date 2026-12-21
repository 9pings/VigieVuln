'use strict';
/**
 * lib/reports/text/engine.js — logic-free text templates (a Mustache subset) for alerts and deltas.
 *
 *   {{name}} {{a.b}} {{.}}     a value, escaped for the channel being written
 *   {{#list}}…{{/list}}        repeat for each item, or show when true
 *   {{^list}}…{{/list}}        show when empty or false
 *
 * Nothing else exists: no raw output ({{{x}}} and {{&x}} are refused), no partial, no helper, no
 * expression, no comment, no delimiter change. The view is prepared by the tool (lib/reports/text/view.js);
 * a template only arranges it. Values come from advisories and scanned content, so the CHANNEL decides
 * the escaping, never the template author. Pure.
 */
// Control characters, line and paragraph separators, and bidirectional overrides: never carried by a value.
const CONTROL = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f\u0080-\u009f\u2028\u2029\u202a-\u202e\u2066-\u2069]/g;
const oneLine = s => String(s).replace(CONTROL, '').replace(/[\r\n\t]+/g, ' ');
const ESCAPE = {
	// Mail body, terminal, ntfy message: plain text; a value never brings a line break.
	text: oneLine,
	// Mail subject, ntfy title: one header line, bounded.
	header: s => oneLine(s).slice(0, 180),
	// Slack mrkdwn: the three characters Slack interprets (so no <!channel> can be injected), and the code-span delimiter.
	slack: s => oneLine(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/`/g, 'ʼ'),
	html: s => String(s).replace(CONTROL, '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])),
	// Markdown tickets: inert inside and outside code spans; a line never starts a heading, list or quote.
	markdown: s => oneLine(s).replace(/([\\`*_{}[\]<>|#~!])/g, '\\$1'),
};
const LIMITS = { templateBytes: 16 * 1024, outputBytes: { text: 64 * 1024, header: 200, slack: 38000, html: 256 * 1024, markdown: 64 * 1024 } };

/** Parse a template; throws on anything outside the subset. */
function parse(source) {
	if (typeof source !== 'string') throw new Error('a template is a text');
	if (Buffer.byteLength(source) > LIMITS.templateBytes) throw new Error('template larger than ' + LIMITS.templateBytes + ' bytes');
	if (/\{\{\s*\{|\{\{\s*&/.test(source)) throw new Error('raw output ({{{x}}} or {{&x}}) is not allowed');
	if (/\{\{\s*[>!=]/.test(source)) throw new Error('partials, comments and delimiter changes are not allowed');
	// A line holding only a section tag leaves no blank line behind.
	source = source.replace(/^[ \t]*(\{\{\s*[#^/][^}]*\}\})[ \t]*\r?\n/gm, '$1');
	const root = { children: [] }, stack = [root];
	const re = /\{\{\s*([#^/]?)\s*([A-Za-z_][\w]*(?:\.[A-Za-z_][\w]*)*|\.)\s*\}\}/g;
	let last = 0, m;
	while ((m = re.exec(source))) {
		const top = stack[stack.length - 1];
		if (m.index > last) top.children.push({ text: source.slice(last, m.index) });
		last = re.lastIndex;
		const [, kind, name] = m;
		if (kind === '#' || kind === '^') { const node = { section: name, inverted: kind === '^', children: [] }; top.children.push(node); stack.push(node); }
		else if (kind === '/') { if (stack.length < 2 || top.section !== name) throw new Error(`unexpected {{/${name}}}`); stack.pop(); }
		else top.children.push({ name });
	}
	if (stack.length > 1) throw new Error(`section {{#${stack[stack.length - 1].section}}} is not closed`);
	if (/\{\{|\}\}/.test(source.replace(re, ''))) throw new Error('malformed tag');
	if (last < source.length) root.children.push({ text: source.slice(last) });
	return root;
}

/** The names a parsed template refers to (values and sections), to validate a template against a view. */
function names(node, out = new Set()) {
	for (const child of node.children || []) {
		if (child.name) out.add(child.name);
		if (child.section) { out.add('#' + child.section); names(child, out); }
	}
	return out;
}

const own = (o, k) => o && typeof o === 'object' && Object.prototype.hasOwnProperty.call(o, k);
function lookup(scopes, name) {
	if (name === '.') return scopes[scopes.length - 1];
	const [head, ...rest] = name.split('.');
	for (let i = scopes.length - 1; i >= 0; i--) {
		if (!own(scopes[i], head)) continue;
		let value = scopes[i][head];
		for (const key of rest) value = own(value, key) ? value[key] : undefined;
		return value;
	}
	return undefined;
}

function renderNode(node, scopes, escape) {
	let out = '';
	for (const child of node.children) {
		if (child.text != null) out += child.text;
		else if (child.name) { const v = lookup(scopes, child.name); out += v == null || typeof v === 'object' || typeof v === 'function' || typeof v === 'boolean' ? '' : escape(v); }
		else {
			const v = lookup(scopes, child.section), empty = v == null || v === false || v === '' || v === 0 || (Array.isArray(v) && !v.length);
			if (child.inverted) { if (empty) out += renderNode(child, scopes, escape); }
			else if (Array.isArray(v)) for (const item of v) out += renderNode(child, [...scopes, item], escape);
			else if (!empty) out += renderNode(child, typeof v === 'object' ? [...scopes, v] : scopes, escape);
		}
	}
	return out;
}

/** render(templateText | parsed, view, channel) → text. Throws on a template that is not valid. */
function render(source, view, channel) {
	const escape = ESCAPE[channel];
	if (!escape) throw new Error('unknown channel ' + channel);
	const text = renderNode(typeof source === 'string' ? parse(source) : source, [view], escape);
	const max = LIMITS.outputBytes[channel];
	if (Buffer.byteLength(text) <= max) return text;
	return Buffer.from(text).subarray(0, max - 6).toString('utf8').replace(/\uFFFD+$/, '') + ' […]';
}

/**
 * A header value for mail (Subject) and ntfy (Title): one line, bounded, and RFC 2047 encoded-words
 * (UTF-8, base64) when it is not plain ASCII, so that no byte outside ASCII is written into a header.
 */
function headerValue(value) {
	const line = ESCAPE.header(value);
	if (/^[\x20-\x7e]*$/.test(line)) return line;
	// Encoded words of at most 75 characters, cut on character boundaries.
	const words = [];
	let chunk = '';
	for (const ch of line) {
		if (Buffer.byteLength(chunk + ch) > 45) { words.push(chunk); chunk = ''; }
		chunk += ch;
	}
	if (chunk) words.push(chunk);
	return words.map(w => '=?UTF-8?B?' + Buffer.from(w, 'utf8').toString('base64') + '?=').join(' ');
}

/** The reverse of headerValue, for tests and for reading a header back. */
function decodeHeader(value) {
	return String(value).replace(/=\?UTF-8\?B\?([A-Za-z0-9+/=]*)\?=(?:\s+(?==\?UTF-8\?B\?))?/gi, (_, b64) => Buffer.from(b64, 'base64').toString('utf8'));
}

module.exports = { render, parse, names, ESCAPE, LIMITS, headerValue, decodeHeader };
