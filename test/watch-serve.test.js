'use strict';
// `vigievuln watch serve` (lib/watch/serve.js): a read-only server on the loopback interface by default,
// four addresses and nothing else, GET and HEAD only; and the same pages written as files.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const store = require('../lib/watch/store');
const { serve, writePages, isLoopback } = require('../lib/watch/serve');
const { systemDoc, inventory } = require('./fixtures/watch-pages/docs.js');

function setup(t) {
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-serve-'));
	store.setRoot(path.join(dir, 'watch'));
	t.after(() => { store.setRoot(null); fs.rmSync(dir, { recursive: true, force: true }); });
	const at = new Date().toISOString();
	const add = (kind, name, tags, doc, inv, o = {}) => {
		store.writeSettings(kind, name, { name, kind, id: name, source: `/srv/${name}`, sourceType: kind === 'system' ? 'image' : 'directory', tags, level: 'high', watch: { maxAgeDays: 30 } });
		const generation = store.newGeneration();
		const state = { generation, lastResult: doc ? { at, complete: true } : null, alerted: o.alerted || {},
			lastCheck: { at, mode: 'full', complete: !o.failure, incomplete: [], failure: o.failure || null, report: null }, collection: kind === 'system' ? { collectedAt: at } : undefined };
		store.writeState(kind, name, state);
		const data = path.join(store.entryDir(kind, name), 'data', generation);
		fs.mkdirSync(data, { recursive: true });
		if (doc) fs.writeFileSync(path.join(data, 'findings.json'), JSON.stringify(doc));
		if (inv) fs.writeFileSync(path.join(data, 'inventory.json'), JSON.stringify(inv));
	};
	const pk = v => ({ openssl: v });
	add('project', 'api', [], { schema: 'fad-findings/1', cve: [], eol: [{ product: 'Spring Framework', cycle: '5.3', eol: '2024-08-31', dep: { ecosystem: 'maven' } }], summary: { scanReliable: true } });
	add('system', 'web-01', ['prod', 'web'], systemDoc({ packages: pk('1.0-2'), eol: { date: '2026-08-31' } }), inventory('debian', pk('1.0-2')));
	add('system', 'web-02', ['prod', 'web'], systemDoc({ packages: pk('1.0-1'), findings: [['openssl', 'CVE-2026-1', 'HIGH', '1.0-2']] }), inventory('debian', pk('1.0-1')),
		{ alerted: { k: { severity: 'HIGH', kev: false, fixedIn: '1.0-2' } } });
	add('system', 'web-03', ['prod', 'web'], null, null, { failure: 'ssh: connection refused' });
	return dir;
}
function request(url, { method = 'GET', host, path: p = '/' } = {}) {
	const u = new URL(url);
	return new Promise((resolve, reject) => {
		const req = http.request({ hostname: u.hostname, port: u.port, path: p, method, headers: host ? { Host: host } : {} }, res => {
			const chunks = []; res.on('data', c => chunks.push(c)); res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString('utf8') }));
		});
		req.on('error', reject); req.end();
	});
}

test('loopback by default, read-only, four addresses, nothing else', async t => {
	setup(t);
	const running = await serve({ port: 0, lang: 'en', title: 'veille-01' });
	t.after(() => running.close());
	assert.equal(running.server.address().address, '127.0.0.1');
	const page = await request(running.url, { path: '/' });
	assert.equal(page.status, 200);
	assert.equal(page.headers['x-content-type-options'], 'nosniff');
	assert.match(page.headers['content-security-policy'], /^default-src 'none'; connect-src 'self'; .*frame-ancestors 'none'$/);
	assert.match(page.headers['content-type'], /^text\/html; charset=utf-8$/);
	assert.match(page.body, /<h1>veille-01<\/h1>/);
	assert.equal((await request(running.url, { path: '/status.html' })).body, page.body);
	const json = await request(running.url, { path: '/status.json?t=1' });
	assert.equal(json.headers['cache-control'], 'no-store');
	const status = JSON.parse(json.body);
	assert.equal(status.schema, 'vigievuln-watch-status/1');
	assert.deepEqual(status.entries.find(e => e.name === 'api').eol, [{ product: 'Spring Framework', cycle: '5.3', date: '2024-08-31', state: 'eol' }], 'end of life from the last findings');
	const head = await request(running.url, { method: 'HEAD', path: '/status.json' });
	assert.equal(head.status, 200); assert.equal(head.body, ''); assert.ok(Number(head.headers['content-length']) > 0);
	for (const method of ['POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS']) {
		const r = await request(running.url, { method, path: '/status.json' });
		assert.equal(r.status, 405, method); assert.equal(r.headers.allow, 'GET, HEAD');
	}
	for (const p of ['/../../etc/passwd', '/%2e%2e/%2e%2e/etc/passwd', '//etc/passwd', '/status.json/../../settings.json', '/watch/systems/web-01/state.json', '/index.html', '/status.html/']) {
		const r = await request(running.url, { path: p });
		assert.ok([404, 200].includes(r.status), p);
		assert.doesNotMatch(r.body, /root:|"generation"|"webhook"/, p);
		if (r.status === 200) assert.match(r.body, /vigievuln-watch-status\/1/, `${p}: only a known page`);
	}
	assert.equal((await request(running.url, { path: '/index.html' })).status, 404);
	assert.equal((await request(running.url, { path: '/', host: 'evil.example:80' })).status, 421, 'a rebound domain name is refused');
	assert.equal((await request(running.url, { path: '/', host: 'localhost' })).status, 200);
});

test('fleet pages for the systems that share tags; an unknown group is not found', async t => {
	setup(t);
	const running = await serve({ port: 0, lang: 'fr' });
	t.after(() => running.close());
	const index = await request(running.url, { path: '/fleet.html' });
	assert.equal(index.status, 200); assert.match(index.body, /fleet\.html\?group=prod%2Fweb/);
	const fleet = await request(running.url, { path: '/fleet.html?group=prod%2Fweb' });
	assert.equal(fleet.status, 200);
	assert.match(fleet.body, /Parc vérifié en partie[ \u00a0]: 1 hôte n’a pas pu être vérifié entièrement\./);
	assert.match(fleet.body, /Rien n’est annoncé résolu pour ces hôtes\./);
	assert.match(fleet.body, /ssh: connection refused/);
	const model = JSON.parse(fleet.body.match(/<script type="application\/json" id="vv-fleet">([\s\S]*?)<\/script>/)[1]);
	assert.deepEqual(model.packages[0].rung, [1, 0], 'one rung per host of the distribution');
	assert.equal((await request(running.url, { path: '/fleet.html?group=nope' })).status, 404);
});

test('written pages, the command, and the loopback names', async t => {
	const dir = setup(t), out = path.join(dir, 'site');
	const files = writePages(out, { lang: 'en', title: 'x' }).map(f => path.basename(f)).sort();
	assert.deepEqual(files, ['fleet-prod__web.html', 'status.html', 'status.json']);
	assert.match(fs.readFileSync(path.join(out, 'status.html'), 'utf8'), /"static":true/);
	const logs = [];
	const code = await require('../lib/cli-watch').run('system', ['serve', '--write', path.join(dir, 'cli'), '--lang', 'fr'], { log: s => logs.push(s), warn: s => logs.push(s) });
	assert.equal(code, 0, logs.join('\n'));
	assert.ok(fs.existsSync(path.join(dir, 'cli', 'status.html')));
	assert.match(fs.readFileSync(path.join(dir, 'cli', 'status.html'), 'utf8'), /<html lang="fr">/);
	assert.equal(await require('../lib/cli-watch').run('project', ['serve', '--write', path.join(dir, 'bad'), '--report-template', path.join(__dirname, 'fixtures/report-templates/rejected-example')], { log() {}, warn: s => logs.push(s) }), 2);
	assert.match(logs.at(-1), /report template refused/);
	let stopped = false;
	const served = await require('../lib/cli-watch').run('project', ['serve', '--port', '0'], { log: s => logs.push(s), warn: s => logs.push(s), untilStopped: async running => {
		const r = await request(running.url, { path: '/status.json' }); assert.equal(r.status, 200); stopped = true; } });
	assert.equal(served, 0); assert.ok(stopped);
	for (const h of ['127.0.0.1', '::1', '[::1]', 'localhost', '127.4.5.6']) assert.equal(isLoopback(h), true, h);
	for (const h of ['0.0.0.0', '192.168.1.2', 'example.org', '::']) assert.equal(isLoopback(h), false, h);
});

test('status.json names the machine, the next scheduled check when known, and each entry\'s end of life', t => {
	const dir = setup(t);
	const { buildStatus } = require('../lib/watch/status');
	const os = require('node:os');
	let s = buildStatus({ nextRun: () => null });
	assert.deepEqual(s.machine, { title: os.hostname(), hostname: os.hostname() });
	assert.deepEqual(s.entries.find(e => e.name === 'api').eol, [{ product: 'Spring Framework', cycle: '5.3', date: '2024-08-31', state: 'eol' }]);
	assert.equal(s.entries.find(e => e.name === 'web-01').eol[0].date, '2026-08-31');
	assert.equal(s.entries.find(e => e.name === 'web-03').eol, null, 'no readable findings: nothing invented');
	// The title set with watch defaults --status-title; the next check, from the timer the schedule installed.
	store.writeDefaults({ statusTitle: 'veille-prod' });
	fs.writeFileSync(path.join(store.root(), 'schedule.json'), JSON.stringify({ system: { scope: 'system', files: [], enabled: 'vigievuln-system-watch.timer', at: '2026-12-01T00:00:00.000Z', every: '1d' } }));
	s = buildStatus({ nextRun: item => item.enabled === 'vigievuln-system-watch.timer' ? '2026-12-22T03:17:00.000Z' : null });
	assert.equal(s.machine.title, 'veille-prod');
	assert.deepEqual(s.schedule.system, { scope: 'system', enabled: 'vigievuln-system-watch.timer', at: '2026-12-01T00:00:00.000Z', every: '1d', next: '2026-12-22T03:17:00.000Z' });
	// The page draws what status.json says: its title, the next check, the end of life; --title still wins.
	const { statusPage } = require('../lib/reports/status');
	const page = statusPage(s, { lang: 'en', now: Date.parse('2026-12-21T12:00:00Z') }).html;
	assert.match(page, /<h1>veille-prod<\/h1>/);
	assert.match(page, /Next scheduled check[^<]*<b>[^<]*2026[^<]*<\/b>/);
	assert.match(page, /systems checked every 1d/);
	assert.match(statusPage(s, { lang: 'en', title: 'autre' }).html, /<h1>autre<\/h1>/);
	const written = writePages(path.join(dir, 'out'), { lang: 'fr' });
	assert.match(fs.readFileSync(written.find(f => f.endsWith('status.html')), 'utf8'), /<h1>veille-prod<\/h1>/);
	assert.equal(JSON.parse(fs.readFileSync(written.find(f => f.endsWith('status.json')), 'utf8')).machine.title, 'veille-prod');
});

test('C5: the server keeps one parsed copy per entry and document, whatever the number of checks', t => {
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-serve-cache-'));
	store.setRoot(path.join(dir, 'watch'));
	t.after(() => { store.setRoot(null); fs.rmSync(dir, { recursive: true, force: true }); });
	const serveModule = require('../lib/watch/serve');
	const entry = { kind: 'system', name: 'db' };
	store.writeSettings('system', 'db', { name: 'db', kind: 'system', source: '/srv/db', sourceType: 'image', tags: [], level: 'high' });
	for (let i = 0; i < 3; i++) {
		// Each check: a new generation directory, named by the state.
		const generation = store.newGeneration(), data = path.join(store.entryDir('system', 'db'), 'data', generation);
		fs.mkdirSync(data, { recursive: true });
		fs.writeFileSync(path.join(data, 'findings.json'), JSON.stringify({ schema: 'fad-findings/1', cve: [], n: i }));
		store.writeState('system', 'db', { generation, lastResult: { at: new Date().toISOString(), complete: true } });
		assert.equal(serveModule.findingsOf(entry).n, i);
	}
	assert.deepEqual(serveModule.cacheSlots().filter(s => s.startsWith('system/db/')), ['system/db/findings.json']);
	// An entry no longer watched is dropped at the next status.
	store.remove('system', 'db');
	serveModule.statusDocument();
	assert.deepEqual(serveModule.cacheSlots().filter(s => s.startsWith('system/db/')), []);
});
