'use strict';
/**
 * XML ↔ plain objects, over the sax parser. Reads POMs, NuGet files, CMS manifests and the nginx advisories.
 *
 * parseXml('<a k="1"><b>x</b><b/></a>') → { a: { $: { k: '1' }, b: ['x', ''] } }: a repeated element is always
 * an array, `$` holds the attributes and `_` the text of an element that also has attributes or children.
 *
 * Nothing outside the text is ever read: sax loads no DTD and no external entity, and an entity the document
 * declares itself is never expanded, so neither XXE nor entity expansion can happen.
 *
 * Files that Maven reads although they are not quite XML must be read here too: check a new version of sax
 * against the documents of test/xml.test.js before taking it (sax 2 refuses an empty line before `<?xml`).
 */
const fs = require('fs');
const sax = require('sax');

// An own property whatever its name: `__proto__` in a hostile document is data like any other.
const set = (object, key, value) => Object.defineProperty(object, key, { value, writable: true, enumerable: true, configurable: true });
const CHUNK = 64 * 1024;

// What Maven reads is read too. After these two errors sax goes on as if nothing was wrong: the next attribute
// starts, and an unknown entity stays in the text as it is written (`&x;`), never replaced by anything.
const TOLERATED = /^(?:No whitespace between attributes|Invalid character entity)/;

/**
 * The text of an XML file, decoded as the file says: byte order mark, UTF-16 without one, then UTF-8, and the
 * encoding of the declaration for bytes that are not UTF-8.
 * @param {Buffer|Uint8Array} bytes
 * @returns {string}
 */
function decodeXml(bytes) {
	const [a, b, c, d] = bytes;
	if ((a === 0xff && b === 0xfe) || (a === 0x3c && b === 0 && c === 0x3f && d === 0)) return new TextDecoder('utf-16le').decode(bytes);
	if ((a === 0xfe && b === 0xff) || (a === 0 && b === 0x3c && c === 0 && d === 0x3f)) return new TextDecoder('utf-16be').decode(bytes);
	try { return new TextDecoder('utf-8', { fatal: true }).decode(bytes); } catch { /* not UTF-8 */ }
	const head = Buffer.from(bytes.subarray(0, 1024)).toString('latin1');
	const declared = /^\s*<\?xml\s[^>]*?\bencoding\s*=\s*["']([\w.:-]+)["']/.exec(head)?.[1];
	if (declared && !/^utf-?16/i.test(declared)) {
		try { return new TextDecoder(declared).decode(bytes); } catch { /* unknown encoding */ }
	}
	return new TextDecoder('utf-8').decode(bytes);
}

/** @param {string} file @returns {string} */
const readXmlText = file => decodeXml(fs.readFileSync(file));

/**
 * @param {string|Buffer} text
 * @param {{explicitArray?: boolean, trim?: boolean, root?: string}} [options] explicitArray false: an array only for a
 *   repeated element; root: the name of the root element, whose namespace prefix is then dropped (`<m:project>`)
 * @returns {object|null} null for a document without any element; throws on malformed XML
 */
function parseXml(text, { explicitArray = true, trim = false, root = null } = {}) {
	const source = String(text).replace(/^\uFEFF/, '');
	if (!source.trim()) return null;
	const parser = sax.parser(true, { trim: false, normalize: false });
	const stack = [];
	let result = null, failure = null;
	// sax goes on to the end of the chunk after an error: the first one before the end of the root decides.
	parser.onerror = error => {
		if (TOLERATED.test(error.message)) parser.error = null;
		else if (!result) failure = failure || error;
	};
	let prefix = null;
	parser.onopentag = ({ name, attributes }) => {
		if (!stack.length && root && name.endsWith(`:${root}`)) prefix = name.slice(0, -root.length);
		stack.push({ name: prefix && name.startsWith(prefix) ? name.slice(prefix.length) : name, attributes, children: {}, text: '', cdata: false });
	};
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

module.exports = { parseXml, buildXml, decodeXml, readXmlText };
