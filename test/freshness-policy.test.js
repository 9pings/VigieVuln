'use strict';
// The one freshness policy (lib/freshness/policy.js): the decision table of the study, the bounds,
// the overrides and their errors.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const P = require('../lib/freshness/policy');

const H = 3600e3, D = 24 * H, NOW = Date.UTC(2026, 11, 22, 12);
const at = age => age == null ? null : NOW - age;
const row = (opts, source, age) => {
	const d = P.decide(P.resolve(opts), source, at(age), NOW);
	return [d.ask ? 'ask' : '-', d.counts ? (d.current ? 'current' : 'counts') : 'not'];
};

test('decision table: four strategies, OSV checked 2 h, 1 d, 10 d ago, or never', () => {
	const ages = [2 * H, D, 10 * D, null];
	const expect = {
		online: [['-', 'current'], ['ask', 'counts'], ['ask', 'not'], ['ask', 'not']],
		cached: [['-', 'current'], ['-', 'counts'], ['ask', 'not'], ['ask', 'not']],
		// Offline the saved data counts as it is, whatever its age.
		offline: [['-', 'current'], ['-', 'counts'], ['-', 'counts'], ['-', 'not']],
		strict: [['-', 'current'], ['ask', 'not'], ['ask', 'not'], ['ask', 'not']],
	};
	for (const [preset, rows] of Object.entries(expect))
		assert.deepEqual(ages.map(a => row({ preset }, 'osv', a)), rows, preset);
});

test('overrides: an explicit --max-age is a hard bound, offline too; --refresh-after by source, family or for all', () => {
	assert.deepEqual(row({ preset: 'offline', maxAge: '30d' }, 'osv', 10 * D), ['-', 'counts']);
	assert.deepEqual(row({ preset: 'offline', maxAge: '30d' }, 'osv', 40 * D), ['-', 'not']);
	const expired = P.decide(P.resolve({ preset: 'offline', maxAge: '1h' }), 'osv', at(5 * H), NOW);
	assert.equal(expired.expired, true); assert.equal(expired.explicit, true);
	assert.deepEqual(row({ refreshAfter: 'nvd=24h' }, 'nvd', 10 * H), ['-', 'current']);
	assert.deepEqual(row({ refreshAfter: 'nvd=24h' }, 'osv', 10 * H), ['ask', 'counts']);
	assert.deepEqual(row({ refreshAfter: 'cveproject=never' }, 'cveproject', 3 * D), ['-', 'current']);
	assert.deepEqual(row({ refreshAfter: '0' }, 'osv', 60e3), ['ask', 'counts']);
	assert.equal(P.refreshesEverything(P.resolve({ refreshAfter: '0' })), true);
	// KEV: signals 24 h / 7 d by default, 72 h on request; strict imposes its 24 h.
	assert.deepEqual(row({}, 'kev', 30 * H), ['ask', 'counts']);
	assert.deepEqual(row({ maxAge: 'kev=72h' }, 'kev', 80 * H), ['ask', 'not']);
	assert.deepEqual(row({ maxAge: 'kev=72h' }, 'osv', 80 * H), ['ask', 'counts']);
	assert.deepEqual(row({ preset: 'strict' }, 'kev', 30 * H), ['ask', 'not']);
	// The families that do not count: a --max-age without key leaves them alone.
	assert.deepEqual(row({ maxAge: '1h' }, 'eol', 10 * D), ['ask', 'counts']);
	// Facts bound to a published version never expire.
	assert.deepEqual(row({ preset: 'strict' }, 'hashid', 400 * D), ['-', 'current']);
});

test('a check from the future beyond the clock skew, or undated, does not count', () => {
	assert.equal(P.decide(P.resolve(), 'osv', NOW + 10 * 60e3, NOW).counts, false);
	assert.equal(P.decide(P.resolve(), 'osv', null, NOW).counts, false);
	assert.equal(P.decide(P.resolve(), 'osv', NOW + 60e3, NOW).counts, true);
	// Exact bound: at max-age the check no longer counts.
	assert.equal(P.decide(P.resolve(), 'osv', NOW - 7 * D, NOW).counts, false);
	assert.equal(P.decide(P.resolve(), 'osv', NOW - 7 * D + 1, NOW).counts, true);
});

test('settle: an answer of this run is current; a proxy answer it could not refresh is judged by its date', () => {
	const pol = P.resolve();
	assert.equal(P.settle(pol, 'osv', null, { answered: true }, NOW).checkedAt, NOW);
	const stale = P.settle(pol, 'osv', null, { answered: true, stale: true, dataAt: NOW - 8 * D }, NOW);
	assert.equal(stale.counts, false);
	assert.equal(P.settle(pol, 'osv', NOW - 2 * D, { answered: false }, NOW).counts, true);
});

test('durations need their unit; unknown keys and strategies are refused with the option named', () => {
	assert.equal(P.parseDuration('90s'), 90e3);
	assert.equal(P.parseDuration('7d'), 7 * D);
	assert.equal(P.parseDuration('never'), Infinity);
	assert.equal(P.parseDuration('0'), 0);
	assert.throws(() => P.parseDuration('30', '--max-age'), /--max-age: "30" is not a duration/);
	assert.throws(() => P.parseOverrides('foo=1h', '--max-age'), /unknown family or source "foo"/);
	assert.throws(() => P.parseOverrides(' , ', '--max-age'), /is empty/);
	assert.throws(() => P.resolve({ preset: 'fast' }), /unknown strategy "fast"/);
	assert.deepEqual(P.parseOverrides(['6h', 'kev=72h'], '--max-age'), { '*': 6 * H, kev: 72 * H });
	assert.deepEqual(P.parseOverrides({ advisories: '3d', cve: '1d' }), { advisories: 3 * D, cveproject: D });
});

test('describe: the policy as the report states it', () => {
	assert.deepEqual(P.describe(P.resolve()), { preset: 'online', network: true,
		refreshAfter: { advisories: '6h', signals: '24h', lifecycle: '7d', registry: '24h' },
		maxAge: { advisories: '7d', signals: '7d', lifecycle: '30d', registry: '30d' }, explicitMaxAge: false, failOnPartial: false });
	const offline = P.describe(P.resolve({ preset: 'offline' }));
	assert.equal(offline.maxAge.advisories, null);
	assert.equal(offline.refreshAfter.advisories, 'never');
	const strict = P.describe(P.resolve({ preset: 'strict' }));
	assert.equal(strict.maxAge.advisories, '6h');
	assert.equal(strict.explicitMaxAge, true);
	assert.equal(strict.failOnPartial, true);
	assert.deepEqual(P.describe(P.resolve({ maxAge: 'kev=72h' })).sources, { kev: { refreshAfter: '24h', maxAge: '3d' } });
});
