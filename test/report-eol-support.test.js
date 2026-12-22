'use strict';
// "Out of active support" (endoflife.date: active support ended, security fixes still published; status
// "unsupported", reported by default on systems with --eol-support) is not an end of life: every rendering
// names it as such. "End of life soon" comes only from a real end-of-life date within the window (90 days),
// as the watch alerts decide it (lib/watch/compare.js eolEvents).
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { buildFindings } = require('../lib/reports/json-export');
const { allMatches } = require('../lib/reports/model/extras');
const { renderHtml } = require('../lib/reports/html');
const { renderAllViews } = require('./helpers/report-parity');
const { buildDelta } = require('../lib/reports/delta');
const { deltaPage } = require('../lib/reports/delta/view');
const { eolFact } = require('../lib/reports/status/eol');
const K = require('../lib/reports/status/kit.js');

// The fixture is generated on 2026-09-19; its Node.js 14 entry is "unsupported".
function docWithNode(node) {
	const payload = require('./fixtures/report-payload/full')('en'); payload.licenseResults = null;
	payload.eolResults = payload.eolResults.map(e => e.product === 'Node.js' ? { ...e, ...node } : e);
	return { payload, doc: buildFindings({ ...payload, cveMatches: allMatches(payload) }) };
}
const reportText = (doc, lang) => renderAllViews(renderHtml([doc], { lang }));

test('V3: an entry out of active support is named so in the report, never "end of life soon"', () => {
	for (const eol of ['2028-06-30', 'false']) {
		const { doc } = docWithNode({ status: 'unsupported', support: '2024-06-10', eol });
		const en = reportText(doc, 'en'), fr = reportText(doc, 'fr');
		assert.doesNotMatch(en, /End of life soon/i, `eol ${eol}`);
		assert.doesNotMatch(fr, /Fin de vie proche/i, `eol ${eol}`);
		assert.match(en, /Out of active support/);
		assert.match(fr, /Hors support actif/);
		assert.match(en, /active support ended 2024-06-10/);
		assert.match(fr, /fin du support actif le 2024-06-10/);
	}
	// Out of active support with its end of life within 90 days: that end of life is soon, and said so.
	const { doc } = docWithNode({ status: 'unsupported', support: '2024-06-10', eol: '2026-11-30' });
	assert.match(reportText(doc, 'en'), /End of life soon/);
});

test('V3: the changes of two audits classify "end of life soon" from a real date inside the window only', () => {
	const at = (doc, day) => ({ ...doc, generatedAt: day });
	const delta = node => buildDelta(at(docWithNode({}).doc, '2026-09-01'), at(docWithNode(node).doc, '2026-09-19'), { level: 'low' });
	const node = list => list.endOfLife.filter(e => e.product === 'Node.js');
	assert.deepEqual(node(delta({ status: 'unsupported', support: '2024-06-10', eol: 'false' })), [], 'no end-of-life date: nothing');
	assert.deepEqual(node(delta({ status: 'unsupported', support: '2024-06-10', eol: '2028-06-30' })), [], 'end of life in 2028: not soon');
	assert.deepEqual(node(delta({ status: 'unsupported', support: '2024-06-10', eol: '2026-11-30' })).map(e => e.type), ['eol-soon']);
	for (const lang of ['en', 'fr']) {
		const page = deltaPage(delta({ status: 'unsupported', support: '2024-06-10', eol: 'false' }), { lang });
		assert.doesNotMatch(page, /Node\.js/, 'no end-of-life row for an entry out of active support');
	}
});

test('V3: the status page states "out of active support" apart from end of life', () => {
	const fact = eolFact({ product: 'Debian', cycle: '12', status: 'unsupported', support: '2026-06-10', eol: '2028-06-30' }, '2026-12-22');
	assert.equal(fact.state, 'unsupported');
	assert.equal(eolFact({ product: 'Debian', cycle: '12', status: 'unsupported', eol: '2027-01-31' }, '2026-12-22').state, 'soon');
	assert.equal(eolFact({ product: 'Debian', cycle: '11', status: 'eol', eol: '2026-08-31' }, '2026-12-22').state, 'eol');
	for (const [lang, word] of [['en', 'Out of active support'], ['fr', 'Hors support actif']]) {
		const pill = K.eolPill(K.makeT(lang), fact).toString();
		assert.ok(pill.includes(word), pill);
		assert.doesNotMatch(pill, /soon|proche/i);
	}
});
