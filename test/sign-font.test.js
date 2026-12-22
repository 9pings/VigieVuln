'use strict';
// The signs of the severity scale in the HTML pages: Unicode emoji drawn by an embedded subset of Noto Color Emoji
// (tools/sign-font/build.py), never an image, so that a copied text keeps the characters.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const font = require('../lib/reports/templates/sign-font.js');
const record = require('../lib/reports/templates/sign-font.BUILD.json');
const S = require('../lib/reports/html/app/severity.js');
const { loadTemplate, resolveTemplate } = require('../lib/reports/templates');

test('the committed subset is the one its build record names, small, and covers exactly the signs', () => {
	const bytes = Buffer.from(font.woff2, 'base64');
	assert.equal(bytes.subarray(0, 4).toString('latin1'), 'wOF2');
	const digest = crypto.createHash('sha256').update(bytes).digest('hex');
	assert.equal(digest, font.sha256);
	assert.equal(digest, record.files['sign-font.js (woff2)'], 'rebuild with tools/sign-font/build.py and commit its outputs together');
	assert.equal(record.license, 'OFL-1.1');
	assert.match(record.sourceSha256, /^[0-9a-f]{64}$/);
	assert.ok(font.woff2.length <= 30 * 1024, `${font.woff2.length} bytes of base64`);
	const range = font.unicodeRange.split(',').map(u => parseInt(u.slice(2), 16)).sort((a, b) => a - b);
	const signs = [...S.SIGNS.map(c => c.codePointAt(0)), 0xFE0F].sort((a, b) => a - b);
	assert.deepEqual(range, signs);
	assert.deepEqual(record.unicodes.map(u => parseInt(u.slice(2), 16)).sort((a, b) => a - b), signs);
});

test('every page carries the @font-face, limited to the signs, first in the text stacks', () => {
	const { css } = loadTemplate(resolveTemplate(null), {}, 'fr');
	const face = /@font-face\{font-family:"VigieVuln Signs";src:url\(data:font\/woff2;base64,([A-Za-z0-9+/=]+)\) format\("woff2"\);unicode-range:([^;]+);/.exec(css);
	assert.ok(face, 'the rule');
	assert.equal(face[1], font.woff2);
	assert.equal(face[2], font.unicodeRange);
	for (const v of ['--font-sans', '--font-heading', '--font-mono']) assert.match(css, new RegExp(`${v}:"VigieVuln Signs",`));
	assert.match(css, /--font-sign:'VigieVuln Signs', 'Noto Color Emoji'/);
	// No remote font: the page stays offline.
	assert.doesNotMatch(css, /url\((?!data:)/);
});
