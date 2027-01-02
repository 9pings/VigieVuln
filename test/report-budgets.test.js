'use strict';
// Size and speed budgets of the HTML report (report design study, chapter 11): 10,000 occurrences in 3 MB at
// most, built in well under a second on a developer machine (the bound here is loose: test machines are shared),
// the embedded script and styles around 250 KB. The browser timings are measured by tools/report/budgets.js.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { renderHtml } = require('../lib/reports/html');
const { syntheticDoc } = require('./helpers/report-stress');

test('10,000 scan occurrences plus Retire.js: under 3 MB, built in less than 5 s; script and styles under 348 KB', () => {
	const doc = syntheticDoc(10000);
	const started = process.hrtime.bigint();
	const { sizes } = renderHtml([doc], { lang: 'fr' });
	const ms = Number((process.hrtime.bigint() - started) / 1000000n);
	assert.equal(sizes.findings, 10000 + doc.vendored.length);
	assert.ok(sizes.html < 3 * 1024 * 1024, `${sizes.html} bytes`);
	assert.ok(ms < 5000, `${ms} ms`);
	// The sign font (8 emoji of the severity scale, WOFF2 in base64) is data, not code: it has a budget of its own.
	assert.ok(sizes.signFont > 0 && sizes.signFont < 12 * 1024, `sign font ${sizes.signFont}`);
	// 272 KB: 270 until the 'not assessed' state of a target (2 KB: texts in both languages, its family line), 2026-12-22.
	// 280 KB: the verification block of "What was assessed", its badge, banner and target states (4 KB, both languages), 2026-12-22.
	// 290 KB: what the exposure rules set aside (the synthesis line, the "Not counted" block, the counted line of the
	// Vulnerabilities page), the older kernels as a maintenance item, one action and one row for the platforms of an image (7 KB, both languages), 2026-12-22.
	// 291 KB: review r4, 2026-12-24 (0.9 KB, both languages): the kernel of the next boot, the reboot target "already
	// installed", the assumed running kernel (raw keys before), one row per image in the family's per-target chart.
	// 292 KB: 2026-12-24 (0.5 KB, both languages): the two remediation exceptions of a fix that exists only in a renamed
	// package (Wolfi streams) or only in the later branches of an end-of-life release (Alpine), and what to do for each.
	// 294 KB: 2026-12-24 (1.5 KB, both languages): the "About VigieVuln" page, last entry of the menu (maintainer).
	// 332 KB (2026-12-29): the bilingual relationship filters, the file inventories and their records, and what each proof does not establish.
	// 344 KB (2027-01-02): where the applications of an Android device come from and the lists compared, in both languages.
	// 348 KB (2027-01-02): what Google's public log says of the applications of an Android device, both languages.
	assert.ok(sizes.script + sizes.css - sizes.signFont < 348 * 1024, `script ${sizes.script} + styles ${sizes.css - sizes.signFont}`);
	// The details are compressed: the page does not grow with the advisory texts.
	assert.ok(sizes.detailsEmbedded < sizes.detailsRaw / 10);
});
