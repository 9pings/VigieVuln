'use strict';
/**
 * XML ↔ plain objects, over the sax parser. Reads POMs, NuGet files, CMS manifests and the nginx advisories.
 *
 * parseXml('<a k="1"><b>x</b><b/></a>') → { a: { $: { k: '1' }, b: ['x', ''] } }: a repeated element is always
 * an array, `$` holds the attributes and `_` the text of an element that also has attributes or children.
 *
 * Nothing outside the text is ever read: sax loads no DTD and no external entity, and an entity the document
 * declares itself is an error in strict mode, so neither XXE nor entity expansion can happen.
 */
const sax = require('sax');

// An own property whatever its name: `__proto__` in a hostile document is data like any other.
const set = (object, key, value) => Object.defineProperty(object, key, { value, writable: true, enumerable: true, configurable: true });
const CHUNK = 64 * 1024;

/**
 * @param {string|Buffer} text
 * @param {{explicitArray?: boolean, trim?: boolean}} [options] explicitArray false: an array only for a repeated element
 * @returns {object|null} null for a document without any element; throws on malformed XML
 */
function parseXml(text, { explicitArray = true, trim = false } = {}) {
	const source = String(text).replace(/^\uFEFF/, '');
	if (!source.trim()) return null;
	const parser = sax.parser(true, { trim: false, normalize: false });
	const stack = [];
	let result = null, failure = null;
	// sax goes on to the end of the chunk after an error: the first one before the end of the root decides.
	parser.onerror = error => { if (!result) failure = failure || error; };
	parser.onopentag = ({ name, attributes }) => stack.push({ name, attributes, children: {}, text: '', cdata: false });
	parser.ontext = chunk => { if (stack.length) stack[stack.length - 1].text += chunk; };
	parser.oncdata = chunk => { if (stack.length) { const top = stack[stack.length - 1]; top.text += chunk; top.cdata = true; } };
	parser.onclosetag = () => {
		const { name, attributes, children, text: raw, cdata } = stack.pop();
		const names = Object.keys(attributes), hasText = cdata || /\S/.test(raw), body = trim ? raw.trim() : raw;
		let value = {};
		if (hasText) value._ = body;
		if (names.length) { value.$ = {}; for (const key of names) set(value.$, key, attributes[key]); }
		for (const key of Object.keys(children)) set(value, key, children[key]);
		const keys = Object.keys(value);
		if (!keys.length) value = raw; // '' or only white space, left as written
		else if (keys.length === 1 && hasText) value = body;
		if (!stack.length) { result = result || set({}, name, value); return; }
		const siblings = stack[stack.length - 1].children;
		if (!Object.hasOwn(siblings, name)) set(siblings, name, explicitArray ? [value] : value);
		else if (Array.isArray(siblings[name])) siblings[name].push(value);
		else set(siblings, name, [siblings[name], value]);
	};
	// What follows the root element is not read, as the readers of these files never needed it.
	for (let at = 0; at < source.length && !failure && !result; at += CHUNK) parser.write(source.slice(at, at + CHUNK));
	if (!failure && !result) parser.close();
	if (failure) throw failure;
	return result;
}

const escapeText = value => String(value).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/\r/g, '&#xD;');
const escapeAttribute = value => escapeText(value).replace(/"/g, '&quot;').replace(/\t/g, '&#x9;').replace(/\n/g, '&#xA;');

/** The document of an object as parseXml() returns it. Text is always escaped: no CDATA section is written. */
function buildXml(object) {
	const element = (name, value, indent) => {
		if (value === null || value === undefined) value = '';
		if (typeof value !== 'object') return `${indent}<${name}${value === '' ? '/>' : `>${escapeText(value)}</${name}>`}`;
		const attributes = Object.entries(value.$ || {}).map(([key, v]) => ` ${key}="${escapeAttribute(v)}"`).join('');
		const text = value._ === undefined ? '' : escapeText(value._);
		const lines = [];
		for (const [key, child] of Object.entries(value)) {
			if (key === '$' || key === '_') continue;
			for (const one of Array.isArray(child) ? child : [child]) lines.push(element(key, one, text ? '' : indent + '  '));
		}
		if (!lines.length) return `${indent}<${name}${attributes}${text ? `>${text}</${name}>` : '/>'}`;
		if (text) return `${indent}<${name}${attributes}>${text}${lines.join('')}</${name}>`; // no layout inside mixed text
		return `${indent}<${name}${attributes}>\n${lines.join('\n')}\n${indent}</${name}>`;
	};
	const [[root, value]] = Object.entries(object);
	return `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n${element(root, value, '')}`;
}

module.exports = { parseXml, buildXml };
