'use strict';
// The fleet view (lib/reports/fleet): a factorised model of several hosts (one integer per host and
// package), drift measured against the peers' majority, hosts not checked completely named as such,
// the five views and the hand-over texts of a group.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { fleetFromDocs, deriveFleet, fleetPage, handover } = require('../lib/reports/fleet');
const View = require('../lib/reports/fleet/view.js');
const { systemDoc, inventory } = require('./fixtures/watch-pages/docs.js');

const NOW = Date.parse('2026-12-21T12:00:00Z');
const OLD = '1.1.1w-0+deb11u9', NEW = '1.1.1w-0+deb11u10'; // u10 sorts after u9 in Debian order, before it as text
const findingsAt = version => version === OLD ? [['openssl', 'CVE-2026-0001', 'CRITICAL', NEW, true], ['openssl', 'CVE-2026-0002', 'HIGH', NEW], ['zlib', 'CVE-2026-0009', 'MEDIUM', null]] : [['zlib', 'CVE-2026-0009', 'MEDIUM', null]];
function web(name, version, extra = {}) {
	const packages = { openssl: version, zlib: '1:1.2.11.dfsg-2+deb11u2' };
	return { name, doc: systemDoc({ packages, findings: findingsAt(version), eol: { date: '2026-08-31', moveTo: '13' }, ...extra }), inv: inventory('debian', packages) };
}
function build(hosts, options = {}) {
	return fleetFromDocs(hosts.map(h => h.doc), { names: hosts.map(h => h.name), tags: hosts.map(h => h.tags || ['prod', 'web']), inventories: hosts.map(h => h.inv || null), meta: hosts.map(h => h.meta || {}), now: NOW, ...options });
}

test('model: one package per distribution, a ladder in the distribution order, one rung per host', () => {
	const fleet = build([web('web-01', NEW), web('web-02', NEW), web('web-03', OLD), web('web-04', NEW)]);
	assert.equal(fleet.schema, 'vigievuln-fleet-model/1');
	const openssl = fleet.packages.find(p => p.name === 'openssl');
	assert.deepEqual(openssl.ladder, [OLD, NEW], 'Debian order, not text order');
	assert.deepEqual(openssl.rung, [1, 1, 0, 1]);
	const fixed = fleet.vulns.filter(v => fleet.packages[v.pkg].name === 'openssl');
	assert.ok(fixed.every(v => v.fix === 1 && !v.on), 'the hosts below the fixing rung are what the scans said: not stored');
	const nofix = fleet.vulns.find(v => v.id === 'CVE-2026-0009');
	assert.equal(nofix.fix, -1); assert.deepEqual(nofix.on, [0, 1, 2, 3], 'no fix published: the affected hosts are stored');
	// Size follows packages, not hosts × findings.
	const many = build(Array.from({ length: 60 }, (_, i) => web(`web-${i}`, i % 7 ? NEW : OLD)));
	assert.equal(many.packages.length, 2); assert.equal(many.vulns.length, 3);
	assert.ok(JSON.stringify(many).length < 20000);
});

test('drift: the reference is the version most peers have; laggards and the CVEs catching up fixes', () => {
	const d = deriveFleet(build([web('web-01', NEW), web('web-02', NEW), web('web-03', OLD), web('web-04', NEW)]));
	assert.equal(d.drift.length, 1);
	const p = d.drift[0];
	assert.equal(p.name, 'openssl'); assert.equal(p.ladder[p.ref], NEW);
	assert.deepEqual(p.lagging.map(i => d.H[i].name), ['web-03']);
	assert.deepEqual(p.gain.map(v => v.id).sort(), ['CVE-2026-0001', 'CVE-2026-0002']);
	assert.equal(d.H[2].kev, 1); assert.equal(d.H[2].lag, 1); assert.equal(d.H[0].lag, 0);
	// When most hosts lag, the majority's version is the reference: nobody "lags" behind a minority.
	const d2 = deriveFleet(build([web('web-01', OLD), web('web-02', OLD), web('web-03', NEW)]));
	assert.equal(d2.drift.length, 0);
});

test('a host not checked completely keeps the fleet incomplete for it; an old inventory is flagged', () => {
	const hosts = [web('web-01', NEW), web('web-02', OLD, { reliable: false, failure: 'Debian tracker unreachable' }), { name: 'web-03', doc: null, meta: { check: 'failed', failure: 'SSH refused' } },
		{ ...web('web-04', NEW, { generatedAt: '2026-10-01T00:00:00.000Z' }), meta: { maxAgeDays: 30 } }];
	const fleet = build(hosts);
	assert.deepEqual(fleet.hosts.map(h => h.check), ['complete', 'incomplete', 'failed', 'complete']);
	assert.equal(fleet.hosts[1].failure, 'Debian tracker unreachable'); assert.equal(fleet.hosts[2].distro, null);
	const d = deriveFleet(fleet);
	assert.equal(d.H[3].stale, true); assert.equal(d.H[0].stale, false);
	const html = View.render(fleet, { name: '', query: {} }, { lang: 'en' }).toString();
	assert.match(html, /Fleet partly checked: 2 hosts could not be checked entirely\.<\/b>Nothing is reported resolved for these hosts\./);
	assert.match(html, /web-02<\/span> — Debian tracker unreachable/);
	assert.match(html, /SSH refused/);
	assert.match(View.render(fleet, { name: 'hosts', query: {} }, { lang: 'fr' }).toString(), /collecte en échec/);
});

test('views and page: five views, EOL block, self-contained page; hand-over texts short and neutralised', () => {
	const hosts = [web('web-01', NEW), web('web-02', NEW), web('web-03', OLD), { ...web('db-01', OLD), tags: ['db', 'prod'] }, { ...web('db-02', NEW), tags: ['db', 'prod'] }, { ...web('db-03', NEW), tags: ['db', 'prod'] }];
	hosts[2].name = 'web-03`|x';
	const fleet = build(hosts, { title: 'prod' });
	for (const name of ['', 'vulns', 'hosts', 'drift', 'dispatch']) {
		const html = View.render(fleet, { name, query: {} }, { lang: 'fr' }).toString();
		assert.match(html, new RegExp(`href="#/${name}" aria-current="page"`));
	}
	const home = View.render(fleet, { name: '', query: {} }, { lang: 'fr' }).toString();
	assert.match(home, /Distributions en fin de vie/); assert.match(home, /class="pill eol "/);
	const prompt = handover(fleet, 'prod/web', 'prompt', { lang: 'en' });
	assert.match(prompt, /^Goal: /); assert.match(prompt, /CVE-2026-0001/); assert.match(prompt, /vigievuln system watch collect --tag prod web/);
	assert.match(prompt, /end of life since 2026-08-31/);
	assert.ok(prompt.length < 1500, 'short');
	assert.doesNotMatch(prompt, /`\|x/, 'a host name cannot break the table');
	const ticket = handover(fleet, 'db/prod', 'ticket', { lang: 'fr', assign: { 'db/prod': 'équipe base' } });
	assert.match(ticket, /^## \[Sécurité\] db\/prod — 1 paquet à mettre à niveau sur 1 hôte/); assert.match(ticket, /équipe base/);
	const { html, csp } = fleetPage(fleet, { lang: 'en' });
	assert.match(csp, /^default-src 'none'; script-src 'sha256-/);
	assert.doesNotMatch(csp, /connect-src/, 'the fleet page reads nothing');
	assert.doesNotMatch(html.replace(/<script[\s\S]*?<\/script>/g, ''), /\ssrc="(?!data:)|@import/);
	assert.doesNotMatch(html, /\sstyle="/);
	assert.ok(View.parseRoute('#/drift?host=web-03').name === 'drift' && View.parseRoute('#/nope').name === '');
});
