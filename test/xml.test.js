'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { parseXml, buildXml } = require('../lib/xml');
const plain = value => JSON.parse(JSON.stringify(value));

test('XML: elements, attributes, text, CDATA and comments', () => {
	const doc = parseXml('\uFEFF<?xml version="1.0"?><!-- c --><a k="1&amp;2">\n <b> x </b><b/><c v="2">t</c><d><![CDATA[<z> ]]></d>\n</a>');
	assert.deepEqual(plain(doc), { a: { $: { k: '1&2' }, b: [' x ', ''], c: [{ $: { v: '2' }, _: 't' }], d: ['<z> '] } });
	assert.deepEqual(plain(parseXml('<a><b> x </b><c>1</c><c>2</c></a>', { explicitArray: false, trim: true })), { a: { b: 'x', c: ['1', '2'] } });
	assert.deepEqual(plain(parseXml('<a><b> \n </b><b></b></a>')), { a: { b: [' \n ', ''] } });
	for (const empty of [' \n', '<!-- only a comment -->']) assert.equal(parseXml(empty), null);
	assert.deepEqual(plain(parseXml('<a>1</a><b>2</b>')), { a: '1' }, 'the first root');
	const long = 'é€'.repeat(100_000);
	assert.equal(parseXml(`<a><b>${long}</b></a>`).a.b[0], long);
});

test('XML: no external entity, no entity expansion, malformed text is refused', () => {
	for (const text of [
		'<!DOCTYPE a [<!ENTITY x SYSTEM "file:///etc/passwd">]><a>&x;</a>',
		'<!DOCTYPE a [<!ENTITY b "bbbb"><!ENTITY c "&b;&b;&b;">]><a>&c;</a>',
		'<!DOCTYPE a [<!ENTITY x SYSTEM "file:///etc/passwd">]><a k="&x;"/>',
		'<a><b></a>', '<a>', 'not xml', '<a k="1"l="2"/>',
	]) assert.throws(() => parseXml(text), text);
});

test('XML: names that exist on every object are plain data', () => {
	const doc = parseXml('<a __proto__="z"><__proto__><polluted>1</polluted></__proto__><constructor>c</constructor><toString>s</toString></a>');
	assert.equal({}.polluted, undefined);
	assert.equal(Object.getPrototypeOf(doc.a), Object.prototype);
	assert.deepEqual(Object.getOwnPropertyDescriptor(doc.a, 'constructor').value, ['c']);
	assert.deepEqual(Object.getOwnPropertyDescriptor(doc.a, 'toString').value, ['s']);
});

test('XML: what is written reads back the same, whatever the text holds', () => {
	const doc = { project: { $: { q: '"<&>\'\n\t' }, name: [']]><evil/>]]>&amp;\r'], empty: [''], list: ['1', '2'], sub: [{ $: { a: '1' }, _: 'text' }, { x: ['y'] }, { _: 'mixed\n', b: ['z'] }] } };
	assert.deepEqual(plain(parseXml(buildXml(doc))), doc);
	assert.match(buildXml({ a: { b: [null, undefined, 3] } }), /<b\/>\n {2}<b\/>\n {2}<b>3<\/b>/);
});
