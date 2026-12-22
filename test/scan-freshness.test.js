'use strict';
// Offline the saved data is taken as it is: no source warns about the age of what it read. The scan
// keeps a table of the package/version coordinates it checked, with the date of the data each source
// answered from, and records the units the verification judges (lib/freshness/verification.js): what
// was never checked, and what is past the run's max-age (--max-advisory-age is an alias of --max-age).
require('./helpers/isolated-cache')('scan-freshness');
const {test, afterEach} = require('node:test');
const assert = require('node:assert/strict');
const policy = require('../lib/cache/policy');
const reliability = require('../lib/scan/reliability');
const freshness = require('../lib/scan/freshness');

const DAY = 86400000;
const fpolicy = require('../lib/freshness/policy');
afterEach(() => { policy.setRefreshPolicy({}); fpolicy.install(null); });
// The verification of the units a discovery table recorded (lib/freshness/verification.js).
const verify = (coverage, offline) => require('../lib/freshness/verification').buildVerification({
	...require('../lib/freshness/from-scan').fromScan({units: coverage.verificationUnits(), offline}), policy: fpolicy.current(), offline});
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
	// Online, the same gap is no warning either: the verification says c was not checked, and why.
	const online = reliability.createDiscoveryCoverage();
	online.consulted(a, 'osv', undefined, Date.now());
	assert.deepEqual(online.assessAll(deps(a, c), {options: {}}), []);
	const v = verify(online, false);
	assert.equal(v.state, 'partial');
	assert.deepEqual(v.units.map(u => [u.id, u.state, u.cause || null]), [['a@1.0.0', 'verified', null], ['c@3.0.0', 'unverified', 'source-unreachable']]);
});

test('offline, nothing checked at all is still nothing reliable to show: the verification says so', () => {
	const coverage = reliability.createDiscoveryCoverage();
	assert.deepEqual(coverage.assessAll(deps(npm('a', '1.0.0')), {options: {offline: true}}), [], 'no warning of its own');
	const v = verify(coverage, true);
	assert.equal(v.state, 'partial');
	assert.equal(v.nothingChecked, true, 'exit 2 (lib/freshness/outcome.js)');
	assert.equal(v.units[0].cause, 'not-saved');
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

test('--max-advisory-age: a check older than the limit is past it in the verification, not a fold warning', () => {
	const coverage = reliability.createDiscoveryCoverage(), a = npm('a', '1.0.0'), at = Date.now() - 2 * DAY;
	coverage.consulted(a, 'osv', undefined, at);
	coverage.consulted(a, 'cveproject', undefined, at);
	coverage.assessAll(deps(a), {options: {offline: true}});
	assert.equal(freshness.fold([], coverage.freshness(), {offline: true}).warnings.length, 0, 'two days old, under the 7-day default');
	assert.equal(verify(coverage, true).state, 'complete');
	// --offline --max-advisory-age 1d (an alias of --max-age 1d).
	fpolicy.install(fpolicy.resolve({preset: 'offline', maxAge: '1d'}));
	assert.equal(freshness.fold([], coverage.freshness(), {offline: true, lang: 'fr'}).warnings.length, 0, 'the fold no longer judges the age');
	const v = verify(coverage, true);
	assert.equal(v.state, 'partial');
	assert.equal(v.nothingChecked, false);
	assert.deepEqual([v.units[0].state, v.units[0].cause, v.units[0].lastCheckAt], ['unverified', 'expired', new Date(at).toISOString()]);
	assert.ok(v.unverified.some(g => g.cause === 'expired' && g.limit === '24h' && g.explicit === true && g.since === new Date(at).toISOString()));
});

// Checked means checked by a source covering the coordinate's ecosystem: the general lanes (the CVE list,
// GCVE, NVD product consultations) name products, not the package/versions of a distribution or a language.
const rpm = (name, version, target = 'img') => ({ecosystem: 'system', manager: 'rpm', packageType: 'rpm', name, version, sourceName: name, artifactTargetId: target,
	distribution: {id: 'almalinux', versionId: '9'}, coordKey: `artifact:${target}:${name}@${version}`});

test('covers: the general lanes check only C/C++ components; every other source checks its own ecosystem', () => {
	for (const source of ['cveproject', 'gcve', 'nvd']) {
		assert.equal(freshness.covers(source, 'system'), false, source);
		assert.equal(freshness.covers(source, 'npm'), false, source);
		assert.equal(freshness.covers(source, 'cpp'), true, source);
	}
	for (const source of ['osv', 'redhat-errata', 'freexian-tracker', 'azurelinux-oval', 'vigievuln', 'packagist', 'rubysec', 'github-publisher'])
		assert.equal(freshness.covers(source, 'system') && freshness.covers(source, 'maven'), true, source);
});

test('offline, distribution packages the CVE list alone consulted are never checked: their target is not assessed, a limit', () => {
	const coverage = reliability.createDiscoveryCoverage(), now = Date.now();
	const a = rpm('acl', '2.4.0-2.el9'), b = rpm('bash', '5.1.8-9.el9');
	for (const dep of [a, b]) coverage.consulted(dep, 'cveproject', undefined, now - DAY);
	const warnings = coverage.assessAll(deps(a, b), {options: {offline: true}});
	assert.ok(!warnings.some(w => reliability.warningKind(w) === 'failure'), 'saved data offline: never a failure');
	const summary = coverage.freshness();
	assert.deepEqual([summary.checked, summary.unchecked, summary.partial], [0, 2, 0]);
	assert.equal(summary.oldestCheckAt, null, 'no check of a covering source: no oldest check');
	assert.equal(summary.perSource.cveproject.checked, 2, 'the consultation stays in the table, with its date');
	assert.equal(summary.perSource.cveproject.general, true);
	assert.deepEqual(summary.notAssessed, [{artifactTargetId: 'img', group: 'distribution', packages: 2, ecosystems: ['rpm almalinux 9']}]);
	assert.match(summary.uncheckedItems[0].detail, /checked only by cveproject, which does not cover rpm almalinux 9/);
	assert.equal(summary.uncheckedItems[0].name, 'acl');
	const {warnings: [one]} = freshness.fold([], summary, {offline: true, targetName: id => id === 'img' ? 'almalinux:9' : null});
	assert.equal(reliability.warningKind(one), 'limit');
	assert.equal(reliability.publication([one]).incomplete, false, 'not incomplete: --fail-on-incomplete keeps the maintainer rule');
	assert.match(one.message, /not assessed: almalinux:9 — 2 distribution package\(s\) \(rpm almalinux 9\) never checked by a source covering their ecosystem/);
	assert.match(one.message, /To check them: an online scan, or `vigievuln cache prepare`/);
	assert.deepEqual(one.notAssessed.map(t => [t.name, t.packages]), [['almalinux:9', 2]]);
	const fr = freshness.fold([], summary, {offline: true, lang: 'fr'}).warnings[0];
	assert.match(fr.message, /non évalué : img — 2 paquet\(s\) de la distribution/);
});

test('offline, one distribution package checked by its OSV data leaves the target assessed; the others are listed never checked', () => {
	const coverage = reliability.createDiscoveryCoverage(), a = rpm('acl', '2.4.0-2.el9'), b = rpm('bash', '5.1.8-9.el9');
	coverage.consulted(a, 'osv', undefined, Date.now() - DAY);
	coverage.consulted(b, 'cveproject', undefined, Date.now() - DAY);
	coverage.assessAll(deps(a, b), {options: {offline: true}});
	const summary = coverage.freshness();
	assert.deepEqual([summary.checked, summary.unchecked], [1, 1]);
	assert.deepEqual(summary.notAssessed, []);
});

test('offline, language packages checked by the CVE list alone are never checked; a C/C++ component the NVD product lane checked is', () => {
	const coverage = reliability.createDiscoveryCoverage(), a = npm('a', '1.0.0');
	const cpp = {ecosystem: 'cpp', name: 'zlib', version: '1.3', coordKey: 'cpp:zlib@1.3'};
	coverage.consulted(a, 'cveproject', undefined, Date.now() - DAY);
	coverage.consulted(cpp, 'nvd', undefined, Date.now() - DAY);
	coverage.assessAll(deps(a, cpp), {options: {offline: true}});
	const summary = coverage.freshness();
	assert.equal(summary.unchecked, 1);
	assert.equal(summary.uncheckedItems[0].id, 'a@1.0.0');
	assert.equal(summary.checked, 1, 'the C/C++ component');
	// The project's own packages (no target): an application group with one checked package is assessed.
	assert.deepEqual(summary.notAssessed, []);
	const only = reliability.createDiscoveryCoverage();
	only.consulted(a, 'cveproject', undefined, Date.now() - DAY);
	only.assessAll(deps(a), {options: {offline: true}});
	assert.deepEqual(only.freshness().notAssessed, [{artifactTargetId: null, group: 'application', packages: 1, ecosystems: ['npm']}]);
	// merge() (one summary per target) keeps the groups.
	assert.deepEqual(freshness.merge([only.freshness(), null]).notAssessed, only.freshness().notAssessed);
});
