'use strict';
// A source warning a producer emits without kind, severity or affectsCompleteness (a bare
// {type:'source-unavailable', message}) says that a source failed: sourceFailed() counts it as a
// failure, so the report's own verdict (warningKind, publication(), summary.scanReliable) must too.
// The producers emit such shapes for failed refreshes and lookups (vigievuln.js EPSS, KEV, OSV,
// GCVE, Packagist…; distribution sources; the system scan enrichment lanes).
const test = require('node:test');
const assert = require('node:assert/strict');
const reliability = require('../lib/scan/reliability');

const bare = [
	{type: 'source-unavailable', message: 'EPSS: HTTP 503; enrichment is incomplete.'},
	{type: 'source-unavailable', source: 'redhat-oval', message: 'Red Hat OVAL: HTTP 502'},
	{type: 'source-unavailable', capability: 'sources', source: 'kev', message: 'KEV observations stale for 2 eligible CVE(s).'},
	{type: 'source-stale', message: 'OSV: refresh failed'},
];

test('a bare source warning is a failure for publication() as for sourceFailed()', () => {
	for (const w of bare) {
		assert.equal(reliability.sourceFailed(w), true, w.message);
		assert.equal(reliability.warningKind(w), 'failure', `${w.message}: kind ${reliability.warningKind(w)}`);
		assert.equal(reliability.publication([w]).incomplete, true, w.message);
	}
});

test('a source warning stated as a limit stays a limit', () => {
	for (const w of [{type: 'source-unavailable', severity: 'info', message: 'x'}, {type: 'source-unavailable', affectsCompleteness: false, message: 'x'}, {type: 'source-unavailable', kind: 'limit', message: 'x'}]) {
		assert.equal(reliability.warningKind(w), 'limit');
		assert.equal(reliability.sourceFailed(w), false);
		assert.equal(reliability.publication([w]).incomplete, false);
	}
});
