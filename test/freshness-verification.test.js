'use strict';
// The verification of a scan (lib/freshness/verification.js) and its one statement
// (lib/freshness/statement.js): the requirement matrix row by row, the causes, the notes, the caps.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const P = require('../lib/freshness/policy');
const { buildVerification } = require('../lib/freshness/verification');
const { fromScan } = require('../lib/freshness/from-scan');
const { statement, render } = require('../lib/freshness/statement');

const H = 3600e3, D = 24 * H, NOW = Date.UTC(2026, 11, 22, 12);
const unit = (name, kind, checks, extra = {}) => ({ id: `${name}@1.0.0`, kind, ecosystem: kind, scope: kind, name, version: '1.0.0', checks, ...extra });
const build = (input, policy = P.resolve()) => buildVerification({ policy, now: NOW, ...input });

test('matrix: the required source suffices; a complementary source missing changes neither the state nor the date', () => {
	const rows = [
		['npm', { osv: NOW - H }], ['maven', { osv: NOW - H }], ['pypi', { osv: NOW - H }], ['go', { osv: NOW - H }],
		['cargo', { osv: NOW - H }], ['nuget', { osv: NOW - H }], ['ruby', { rubysec: NOW - H }], ['ruby', { osv: NOW - H }],
		['composer', { packagist: NOW - H }], ['composer', { osv: NOW - H }], ['cpp', { cveproject: NOW - H }], ['product', { cveproject: NOW - H }],
		['system', { osv: NOW - H }], ['system', { 'azurelinux-oval': NOW - H }],
	];
	for (const [kind, checks] of rows) {
		const v = build({ units: [unit('a', kind, checks)] });
		assert.equal(v.state, 'complete', `${kind} ${JSON.stringify(checks)}`);
		assert.equal(v.asOf, new Date(NOW - H).toISOString());
	}
	// A complementary source alone checks nothing.
	for (const [kind, checks] of [['npm', { cveproject: NOW - H, gcve: NOW - H }], ['product', { nvd: NOW - H }], ['system', { 'debian-security-tracker-history': NOW - H }]])
		assert.equal(build({ units: [unit('a', kind, checks)] }).state, 'partial', kind);
	// An older complementary check never moves the date.
	assert.equal(build({ units: [unit('a', 'npm', { osv: NOW - H, cveproject: NOW - 5 * D })] }).asOf, new Date(NOW - H).toISOString());
});

test('the CVE list, GCVE and GitHub failing while OSV answered: complete, no mention of a second source', () => {
	const input = fromScan({ units: [unit('lodash', 'npm', { osv: NOW - H }), unit('minimist', 'npm', { osv: NOW - H })], warnings: [
		{ type: 'source-unavailable', message: 'cveproject refresh failed: fetch failed' },
		{ type: 'source-unavailable', message: 'GCVE refresh failed: fetch failed; previous index retained.' },
		{ type: 'source-unavailable', source: 'github', message: 'GitHub API unavailable' }] });
	const v = build(input);
	assert.equal(v.state, 'complete');
	const text = render(statement(v)).join('\n');
	assert.doesNotMatch(text, /second|another/i);
	assert.match(text, /^✔ Complete as of 2026-12-22 · 2 packages checked/);
	// The CVE list did not answer and has no data at all: one note.
	assert.deepEqual(v.complementaryNotDone.map(c => c.source), ['cveproject']);
	assert.match(text, /Complementary check not done: CVE list/);
});

test('a non-existent package never makes a report partial: OSV answered "nothing known"; a private one is not checkable', () => {
	const v = build({ units: [unit('lodahs', 'npm', { osv: NOW - 60e3 }), unit('internal', 'npm', {}, { exempt: 'private' })] }, P.resolve({ preset: 'strict' }));
	assert.equal(v.state, 'complete');
	assert.equal(v.coordinates.notCheckable, 1);
	assert.deepEqual(v.notCheckable, [{ reason: 'private', count: 1, items: ['internal@1.0.0'] }]);
	assert.match(render(statement(v)).join('\n'), /Not checkable: 1 \(private 1\)/);
	for (const exempt of ['version-unknown', 'no-source', 'excluded', 'no-source-identity'])
		assert.equal(build({ units: [unit('x', 'npm', {}, { exempt })] }, P.resolve({ preset: 'strict' })).state, 'complete', exempt);
});

test('a Go binary\'s modules checked by OSV alone, six hours ago, network down: complete and dated', () => {
	const units = Array.from({ length: 25 }, (_, i) => unit(`golang.org/x/m${i}`, 'go', { osv: NOW - 6 * H - i * 60e3 }));
	const v = build(fromScan({ units, warnings: [{ type: 'source-unavailable', message: 'OSV: refresh failed; coverage is incomplete (fetch failed).' }, { type: 'source-unavailable', message: 'cveproject refresh failed: fetch failed' }] }));
	assert.equal(v.state, 'complete');
	assert.equal(v.coordinates.verified, 25);
	assert.equal(render(statement(v))[0], '✔ Complete as of 2026-12-22 · 25 packages checked · Complementary check not done: CVE list'.split(' · Complementary')[0]);
});

test('offline with a saved cache: "Complete as of <date>", whatever its age; a package not saved is not checked, localised', () => {
	const offline = P.resolve({ preset: 'offline' });
	const v = build({ units: [unit('a', 'npm', { osv: NOW - 25 * D })], offline: true }, offline);
	assert.equal(v.state, 'complete');
	assert.equal(render(statement(v, { lang: 'fr' }))[0], '✔ Complet au 2026-11-27 · 1 paquet vérifié');
	const partial = build({ units: [unit('a', 'npm', { osv: NOW - D }), unit('b', 'npm', {}, { artifactTargetId: 'img' })], offline: true, targetName: id => id ? 'node:22-alpine' : null }, offline);
	assert.equal(partial.state, 'partial');
	assert.deepEqual(partial.unverified.map(g => [g.cause, g.source, g.count, g.targets]), [['not-saved', 'osv', 1, ['node:22-alpine']]]);
	assert.deepEqual(partial.targets.map(t => [t.name, t.state]), [[null, 'complete'], ['node:22-alpine', 'none']]);
	const lines = render(statement(partial));
	assert.equal(lines.length, 2);
	assert.equal(lines[0], '✔ Checked as of 2026-12-21: 1 of 2 packages');
	assert.match(lines[1], /^⚠ Not checked: 1 of 2 packages \(npm, node:22-alpine\) — not in the saved data — the rest stands · to do: `vigievuln cache prepare`/);
});

test('nothing checked: the state says so and the statement says an absence proves nothing', () => {
	const v = build({ units: [unit('a', 'system', {}, { scope: 'rpm almalinux 9.9' }), unit('b', 'system', {}, { scope: 'rpm almalinux 9.9' })], offline: true }, P.resolve({ preset: 'offline' }));
	assert.equal(v.nothingChecked, true);
	const lines = render(statement(v, { lang: 'fr' }));
	assert.equal(lines.length, 1);
	assert.match(lines[0], /^⚠ Non vérifiés : 2 paquets sur 2 \(rpm almalinux 9.9\) — absents des données enregistrées — l’absence de résultat ne prouve rien pour eux/);
});

test('a limit the user asked for: results given, the statement says it is the user\'s limit and the date of the data', () => {
	const v = build({ units: [unit('a', 'npm', { osv: NOW - 5 * H }), unit('b', 'npm', { osv: NOW - 5 * H })], offline: true }, P.resolve({ preset: 'offline', maxAge: '1h' }));
	assert.equal(v.state, 'partial');
	assert.equal(v.unverified[0].cause, 'expired');
	assert.deepEqual(render(statement(v)), ['⚠ Beyond the limit asked for (1 h): 2 of 2 packages — results given from the data of 2026-12-22']);
	assert.equal(v.units[0].lastCheckAt, new Date(NOW - 5 * H).toISOString());
});

test('online: a check within max-age counts when the source does not answer; past it, not checked with its date', () => {
	const v = build(fromScan({ units: [unit('a', 'npm', { osv: NOW - 2 * D }), unit('b', 'npm', { osv: NOW - 9 * D })],
		warnings: [{ type: 'source-unavailable', message: 'OSV: refresh failed; coverage is incomplete (fetch failed).' }] }));
	assert.equal(v.coordinates.verified, 1);
	assert.deepEqual(v.unverified.map(g => [g.cause, g.count, g.explicit]), [['expired', 1, false]]);
	assert.match(render(statement(v))[1], /last checked on 2026-12-13, more than 7 d ago/);
});

test('exploitation: KEV required — unreachable with nothing that counts leaves the CVEs unchecked; EPSS only a note', () => {
	const units = [unit('a', 'npm', { osv: NOW - H })];
	const cves = { ids: ['CVE-2026-0001', 'CVE-2026-0002'], kev: null, rating: { unverified: [] } };
	const ok = build({ units, cves, scopes: [{ source: 'kev', at: NOW - 3 * D, answered: true }] });
	assert.equal(ok.state, 'complete');
	assert.equal(ok.asOf, new Date(NOW - 3 * D).toISOString());
	assert.equal(ok.asOfSource, 'kev');
	assert.match(render(statement(ok))[0], /Complete as of 2026-12-19 \(KEV\)/);
	const down = build({ units, cves, events: [{ source: 'kev', cause: 'source-unreachable' }] });
	assert.equal(down.state, 'partial');
	assert.deepEqual(down.unverified.map(g => [g.aspect, g.count]), [['exploitation', 2]]);
	assert.match(render(statement(down))[1], /Exploitation not checked for 2 CVE — KEV did not answer/);
	const epss = build({ units, cves, scopes: [{ source: 'kev', at: NOW - H, answered: true }], events: [{ source: 'epss', cause: 'source-unreachable' }] });
	assert.equal(epss.state, 'complete');
	assert.deepEqual(epss.complementaryNotDone.map(c => c.source), ['epss']);
	const excluded = build({ units, cves: { ...cves, kev: 'excluded' } });
	assert.equal(excluded.state, 'complete');
});

test('VigieVuln\'s own failures make the report partial where they happened', () => {
	const input = fromScan({ units: [unit('a', 'npm', { osv: NOW - H })], warnings: [{ type: 'parse-error', message: 'package-lock.json: unexpected token', artifactTargetId: 'web01' }] });
	const v = build({ ...input, targetName: id => id });
	assert.equal(v.state, 'partial');
	assert.deepEqual(v.unverified.map(g => [g.unit, g.cause, g.targets]), [['check', 'unreadable', ['web01']]]);
	assert.match(render(statement(v))[1], /^⚠ 1 check not done \(web01\) — could not be read/i);
});

test('the statement holds in three lines at most, and uses none of the words withdrawn', () => {
	const v = build(fromScan({ units: [unit('a', 'npm', { osv: NOW - H }), unit('b', 'npm', {}), unit('c', 'npm', {}, { exempt: 'version-unknown' })],
		warnings: [{ type: 'source-unavailable', message: 'OSV: refresh failed (HTTP 503)' }, { type: 'source-unavailable', message: 'cveproject refresh failed' }] }));
	for (const lang of ['en', 'fr']) {
		const s = statement(v, { lang });
		assert.ok(s.lines.length <= 3);
		const text = [...render(s), s.label, s.banner].join('\n');
		assert.doesNotMatch(text, /stale|périmé|\bdaté|may be missing|peuvent manquer|incomplete|incomplet|\bfiable|\breliable/i, text);
	}
});

test('every package past the user\'s own limit: its results are given, never "not checked" (target state beyond-limit, the badge, the terminal)', () => {
	const units = ['a', 'b'].map(n => ({ ...unit(n, 'system', { osv: NOW - 5 * H }), artifactTargetId: 'host-1' }));
	const v = build({ units, offline: true, targetName: () => 'host' }, P.resolve({ preset: 'offline', maxAge: '1h' }));
	assert.equal(v.nothingChecked, false);
	assert.deepEqual(v.targets.map(t => [t.state, t.unverified, t.since]), [['beyond-limit', 2, new Date(NOW - 5 * H).toISOString()]]);
	assert.equal(statement(v, { lang: 'en' }).label, 'Beyond the limit asked for · data of 2026-12-22');
	assert.equal(statement(v, { lang: 'fr' }).label, 'Au-delà de la limite demandée · données du 2026-12-22');
	const lines = [], artifact = { id: 'host-1', kind: 'rootfs', distribution: { id: 'debian', versionId: '13' }, metadata: {}, components: [] };
	const { systemSummary } = require('../lib/findings/system-summary');
	const sys = systemSummary({ cveMatches: [], projectInfo: { artifacts: [artifact], verification: v } }).systems[0];
	assert.notEqual(sys.state, 'not-assessed');
	assert.equal(sys.notAssessed, undefined);
	const log = console.log;
	console.log = (...a) => lines.push(a.join(' '));
	try { require('../lib/reports/terminal').printSystemTargets({ artifacts: [artifact], matches: [], verification: v, name: () => 'host' }); }
	finally { console.log = log; }
	const text = lines.join('\n').replace(/\x1b\[[0-9;]*m/g, '');
	assert.doesNotMatch(text, /no package checked/);
	assert.match(text, /beyond the limit asked for — 2 packages, results from the data of 2026-12-22/);
	// The watch status of such a check: incomplete, never "not assessed".
	const nothing = build({ units: [{ ...units[0], checks: {} }], offline: true }, P.resolve({ preset: 'offline' }));
	assert.equal(nothing.targets[0].state, 'none', 'nothing saved at all is still "not checked"');
});

test('a system scan of a collected inventory says its date, and once it is older than the inventory max-age, to collect it again', () => {
	const units = [unit('libc6', 'system', { osv: NOW - H })];
	const fresh = build({ units, inventory: { collectedAt: new Date(NOW - 2 * D).toISOString() } });
	assert.equal(render(statement(fresh))[0], '✔ Complete as of 2026-12-22 · 1 package checked · inventory of 2026-12-20');
	const old = build({ units, inventory: { collectedAt: '2026-11-02T03:17:00Z' } });
	assert.equal(old.state, 'complete', 'an old inventory is a limit of what was assessed, never a gap');
	assert.equal(render(statement(old))[0], '✔ Complete as of 2026-12-22 · 1 package checked · inventory of 2026-11-02, older than 30 d: collect it again');
	assert.equal(render(statement(old, { lang: 'fr' }))[0], '✔ Complet au 2026-12-22 · 1 paquet vérifié · inventaire du 2026-11-02, plus ancien que 30 j : à collecter de nouveau');
	// The user's own limit, whatever the strategy (offline included).
	const offline60 = build({ units, inventory: { collectedAt: '2026-11-02T03:17:00Z' } }, P.resolve({ preset: 'offline', maxAge: ['inventory=60d'] }));
	assert.equal(offline60.inventory.older, undefined);
	assert.equal(build({ units, inventory: { collectedAt: '2026-11-02T03:17:00Z' } }, P.resolve({ preset: 'offline' })).inventory.older, true);
	assert.equal(build({ units }).inventory, null);
});

test('a watch keeps its own inventory line and reminder: the statement of its checks leaves the inventory out', () => {
	const old = build({ units: [unit('libc6', 'system', { osv: NOW - H })], inventory: { collectedAt: '2026-11-02T03:17:00Z' } });
	assert.equal(render(statement(old, { context: 'alert' }))[0], '✔ Complete as of 2026-12-22 · 1 package checked');
});
