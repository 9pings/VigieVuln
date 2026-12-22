'use strict';
// Offline the saved data is taken as it is: no source warns about the age of what it read. The scan
// keeps a table of the package/version coordinates it checked, with the date of the data each source
// answered from, and says once (a limit) what was never checked and how old the oldest check is.
require('./helpers/isolated-cache')('scan-freshness');
const {test, afterEach} = require('node:test');
const assert = require('node:assert/strict');
const policy = require('../lib/cache/policy');
const reliability = require('../lib/scan/reliability');
const freshness = require('../lib/scan/freshness');

const DAY = 86400000;
afterEach(() => policy.setRefreshPolicy({}));
const npm = (name, version) => ({ecosystem: 'npm', name, version, coordKey: `npm:${name}@${version}`});
const deps = (...list) => new Map(list.map(d => [d.coordKey, d]));

test('the checked-coordinates table keeps the date of each source check, the oldest kept', () => {
	const coverage = reliability.createDiscoveryCoverage(), a = npm('a', '1.0.0'), b = npm('b', '2.0.0'), now = Date.now();
	coverage.consulted(a, 'osv', undefined, now - 3 * DAY);
	coverage.consulted(a, 'osv', undefined, now - 5 * DAY);
	coverage.consulted(a, 'cveproject', undefined, now - DAY);
	coverage.consulted(b, 'osv', undefined, now - 2 * DAY);
	coverage.consulted(b, 'packagist');
	assert.deepEqual(coverage.assessAll(deps(a, b), {options: {}}), []);
	const summary = coverage.freshness();
	assert.equal(summary.checked, 2);
	assert.equal(summary.unchecked, 0);
	assert.equal(summary.oldestCheckAt, new Date(now - 5 * DAY).toISOString());
	assert.equal(summary.perSource.osv.checked, 2);
	assert.equal(summary.perSource.osv.oldestCheckAt, new Date(now - 5 * DAY).toISOString());
	assert.equal(summary.undatedChecks, 1, 'a check without a date is counted apart, never as fresh');
	assert.deepEqual(summary.coordinates.find(c => c.id === 'a@1.0.0').checks, {osv: new Date(now - 5 * DAY).toISOString(), cveproject: new Date(now - DAY).toISOString()});
});

test('offline, a version no saved answer covers is a limit in the freshness table, not a failure', () => {
	const coverage = reliability.createDiscoveryCoverage(), a = npm('a', '1.0.0'), b = npm('b', '2.0.0'), c = npm('c', '3.0.0');
	coverage.consulted(a, 'osv', undefined, Date.now() - DAY);
	coverage.consulted(a, 'cveproject', undefined, Date.now() - DAY);
	coverage.consulted(b, 'osv', undefined, Date.now() - DAY);
	const warnings = coverage.assessAll(deps(a, b, c), {options: {offline: true}});
	assert.ok(!warnings.some(w => reliability.warningKind(w) === 'failure'), JSON.stringify(warnings));
	const summary = coverage.freshness();
	assert.deepEqual([summary.checked, summary.unchecked, summary.partial], [2, 1, 0], 'OSV alone is the one source that exists for b: nothing missing');
	assert.equal(summary.uncheckedItems[0].id, 'c@3.0.0');
	// Online, the same gaps are failures of the sources that should have answered.
	const online = reliability.createDiscoveryCoverage();
	online.consulted(a, 'osv');
	assert.ok(online.assessAll(deps(a, c), {options: {}}).some(w => reliability.warningKind(w) === 'failure'));
});

test('offline, nothing checked at all is still nothing reliable to show', () => {
	const coverage = reliability.createDiscoveryCoverage();
	const [warning] = coverage.assessAll(deps(npm('a', '1.0.0')), {options: {offline: true}});
	assert.equal(warning.fatal, true);
	assert.equal(reliability.warningKind(warning), 'failure');
});

test('fold: saved-data statements become one limit warning, with the oldest date and the remedy', () => {
	const coverage = reliability.createDiscoveryCoverage(), a = npm('a', '1.0.0'), b = npm('b', '2.0.0');
	coverage.consulted(a, 'osv', undefined, Date.now() - 20 * DAY);
	coverage.consulted(a, 'cveproject', undefined, Date.now() - 20 * DAY);
	coverage.assessAll(deps(a, b), {options: {offline: true}});
	const kev = {type: 'source-unavailable', source: 'kev', message: 'KEV: no saved catalogue.', ...policy.savedDataNote(true, 'kev', 'missing')};
	const horizon = {type: 'dependency-coverage', kind: 'limit', reason: 'android-feed-horizon', savedData: true, message: 'Android bulletins read from saved data.'};
	const other = {type: 'parse-error', message: 'package-lock.json could not be read'};
	const {warnings, freshness: block} = freshness.fold([kev, horizon, other], coverage.freshness(), {offline: true});
	assert.equal(warnings.length, 3, 'the KEV statement is folded; the Android horizon note (boolean savedData) and the parse error stay');
	assert.ok(warnings.includes(horizon) && warnings.includes(other));
	const one = warnings.find(w => w.code === 'saved-data-freshness');
	assert.equal(one.kind, 'limit');
	assert.equal(reliability.warningKind(one), 'limit');
	assert.equal(reliability.sourceFailed(one), false);
	assert.equal(reliability.isBlocking(one), false);
	assert.equal(reliability.publication([one]).incomplete, false);
	assert.match(one.message, /1 never checked/);
	assert.match(one.message, /oldest check older than 168h \(default threshold\)/);
	assert.match(one.message, /cache prepare/);
	assert.equal(block.savedData[0].source, 'kev');
	assert.equal(block.unchecked, 1);
	assert.equal(block.threshold.from, 'default');
});

test('fold: the threshold is --max-advisory-age when given; nothing to say, no warning', () => {
	const coverage = reliability.createDiscoveryCoverage(), a = npm('a', '1.0.0');
	coverage.consulted(a, 'osv', undefined, Date.now() - 2 * DAY);
	coverage.consulted(a, 'cveproject', undefined, Date.now() - 2 * DAY);
	coverage.assessAll(deps(a), {options: {offline: true}});
	assert.equal(freshness.fold([], coverage.freshness(), {offline: true}).warnings.length, 0, 'two days old, under the 7-day default');
	policy.setRefreshPolicy({maxAgeMs: DAY});
	const [one] = freshness.fold([], coverage.freshness(), {offline: true, lang: 'fr'}).warnings;
	assert.match(one.message, /plus ancienne vérification au-delà de 24 h \(--max-advisory-age\)/);
	assert.match(one.message, /le plus ancien le \d{4}-\d\d-\d\d/);
});
