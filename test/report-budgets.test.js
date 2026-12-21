'use strict';
// Size and speed budgets of the HTML report (report design study, chapter 11): 10,000 occurrences in 3 MB at
// most, built in well under a second on a developer machine (the bound here is loose: test machines are shared),
// the embedded script and styles around 250 KB. The browser timings are measured by tools/report/budgets.js.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { renderHtml } = require('../lib/reports/html');
const { syntheticDoc } = require('./helpers/report-stress');

test('10,000 occurrences: under 3 MB, built in less than 5 s; script and styles under 270 KB', () => {
	const doc = syntheticDoc(10000);
	const started = process.hrtime.bigint();
	const { sizes } = renderHtml([doc], { lang: 'fr' });
	const ms = Number((process.hrtime.bigint() - started) / 1000000n);
	assert.equal(sizes.findings, 10000);
	assert.ok(sizes.html < 3 * 1024 * 1024, `${sizes.html} bytes`);
	assert.ok(ms < 5000, `${ms} ms`);
	assert.ok(sizes.script + sizes.css < 270 * 1024, `script ${sizes.script} + styles ${sizes.css}`);
	// The details are compressed: the page does not grow with the advisory texts.
	assert.ok(sizes.detailsEmbedded < sizes.detailsRaw / 10);
});
