'use strict';
// The changes view of the HTML report reads the baseline difference a findings document carries
// (diff.summary). A document written by an older version or another tool may carry only part of it:
// the view shows what is there, never a crash and never a zero for a count it was not given.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { buildFindings } = require('../lib/reports/json-export');
const { allMatches } = require('../lib/reports/model/extras');
const { renderHtml } = require('../lib/reports/html');
const R = require('../lib/reports/html/app/render.js');
const { textOf } = require('./helpers/report-parity');

function docWith(summary) {
	const payload = require('./fixtures/report-payload/full')('en'); payload.licenseResults = null;
	const doc = buildFindings({ ...payload, cveMatches: allMatches(payload) });
	doc.diff = { summary };
	return doc;
}
const views = (doc, lang) => {
	const result = renderHtml([doc], { lang });
	return ['#/', '#/changes', '#/annex/changes'].map(hash => textOf(String(R.page(result.context, R.parseRoute(hash))))).join(' | ');
};

test('changes view: a diff summary without cve, licenses or other categories renders, without inventing counts', () => {
	const shapes = [
		{ eol: { added: 1, removed: 0, unchanged: 2 } },
		{ cve: { added: 3, removed: 1, unchanged: 4 } },
		{ cve: {}, licenses: null, eol: 'x' },
		{ cve: { added: 2 } },
	];
	for (const summary of shapes) for (const lang of ['en', 'fr']) {
		let text;
		assert.doesNotThrow(() => { text = views(docWith(summary), lang); }, JSON.stringify(summary));
		assert.doesNotMatch(text, /undefined|NaN|\[object Object\]/, JSON.stringify(summary));
	}
	// Given counts are shown; a count the summary does not give is not a zero.
	const partial = views(docWith({ cve: { added: 3, removed: 1, unchanged: 4 } }), 'en');
	assert.match(partial, /3 New/i);
	const onlyEol = textOf(String(R.page(renderHtml([docWith({ eol: { added: 1, removed: 0, unchanged: 2 } })], { lang: 'en' }).context, R.parseRoute('#/changes'))));
	assert.doesNotMatch(onlyEol, /\b0\s+New\b/i, 'no CVE comparison given: no "0 new"');
});
