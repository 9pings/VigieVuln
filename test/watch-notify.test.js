'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const { buildAlert, subject, text, ntfy } = require('../lib/watch/alert');
const notify = require('../lib/watch/notify');

function home(t) {
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-watch-notify-'));
	const previous = process.env.HOME;
	process.env.HOME = dir;
	t.after(() => { process.env.HOME = previous; fs.rmSync(dir, { recursive: true, force: true }); });
	return dir;
}
function program(dir, name, body) {
	const file = path.join(dir, name);
	fs.writeFileSync(file, `#!/bin/sh\n${body}\n`, { mode: 0o755 });
	return file;
}
const event = { type: 'new', key: 'k1', id: 'CVE-2026-0001', aliases: [], package: 'openssl', version: '3.0.1', ecosystem: 'deb', distribution: 'debian 12', target: 'host',
	severity: 'CRITICAL', score: 9.8, kev: true, malicious: false, fixedIn: null, link: 'https://www.cve.org/CVERecord?id=CVE-2026-0001' };
const settings = { name: 'prod-1', kind: 'system', source: '/', tags: ['prod'], level: 'high', mail: [], command: null, webhook: null, webhookFormat: 'json' };
const alert = (events = [event]) => buildAlert({ settings, checkedAt: '2026-12-21T08:00:00.000Z', level: 'high', complete: true, events, report: '/r/cve-report.html',
	collection: { collectedAt: '2026-12-18T07:14:00.000Z', packagesAt: null } });

test('the alert names its entry in every event and keeps a stable id', () => {
	const a = alert();
	assert.equal(a.schema, 'vigievuln-watch-alert/1');
	assert.equal(a.id, alert().id); assert.match(a.id, /^[0-9a-f]{32}$/);
	assert.equal(a.events[0].entry, 'prod-1'); assert.deepEqual(a.entry.tags, ['prod']); assert.equal(a.events[0].key, undefined);
	assert.deepEqual(a.summary, { alerts: 1, maxSeverity: 'CRITICAL', critical: 1, high: 0, medium: 0, low: 0, kev: 1, resolved: 0 });
	assert.equal(subject(a), '[VigieVuln] prod-1: 1 alert (1 critical, 1 KEV)');
	assert.match(text(a), /Inventory collected 2026-12-18 07:14 UTC, 3 days ago/);
	assert.match(text(a), /Fixed in: no fix published yet/);
	assert.equal(subject(alert([{ ...event, type: 'resolved' }])), '[VigieVuln] prod-1: 1 resolved');
	assert.deepEqual(ntfy(a).headers, { Title: subject(a), Priority: 'high', Tags: 'rotating_light' });
});

test('mail goes through the sendmail program with recipients as arguments; a missing program is said', async t => {
	const dir = home(t), out = path.join(dir, 'mail.txt');
	const sendmail = program(dir, 'sendmail', `printf '%s\\n' "$*" > ${out}; cat >> ${out}`);
	assert.deepEqual(await notify.sendMail(alert(), ['ops@example.org'], { sendmail, mailFrom: 'vigie@example.org' }), { ok: true });
	const mail = fs.readFileSync(out, 'utf8');
	assert.match(mail, /^-i -f vigie@example.org -- ops@example.org\n/);
	assert.match(mail, /\r\nSubject: \[VigieVuln\] prod-1: 1 alert \(1 critical, 1 KEV\)\r\n/);
	assert.match(mail, /Content-Type: text\/plain; charset=utf-8/);
	const missing = await notify.sendMail(alert(), ['ops@example.org'], { sendmail: path.join(dir, 'none') });
	assert.equal(missing.ok, false); assert.match(missing.error, /no sendmail program at .*--sendmail/);
	assert.throws(() => notify.checkMail('ops@example.org\r\nBcc: x@y'), /invalid e-mail/);
});

test('a command gets the alert JSON on standard input and the summary in its environment, without a shell', async t => {
	const dir = home(t), out = path.join(dir, 'out');
	const command = program(dir, 'hook', `echo "$VIGIEVULN_WATCH_NAME $VIGIEVULN_WATCH_ALERTS $VIGIEVULN_WATCH_MAX_SEVERITY" > ${out}.env; cat > ${out}.json`);
	assert.deepEqual(await notify.runCommand(alert(), command), { ok: true });
	assert.equal(fs.readFileSync(`${out}.env`, 'utf8'), 'prod-1 1 CRITICAL\n');
	assert.equal(JSON.parse(fs.readFileSync(`${out}.json`, 'utf8')).id, alert().id);
	const failing = await notify.runCommand(alert(), program(dir, 'fail', 'echo broken >&2; exit 3'));
	assert.deepEqual(failing, { ok: false, error: 'exit 3: broken' });
});

test('webhooks: HTTPS or loopback only, json, Slack and ntfy bodies, no redirect to another host', async t => {
	const received = [];
	const server = http.createServer((req, res) => {
		let body = ''; req.on('data', c => { body += c; });
		req.on('end', () => {
			received.push({ url: req.url, headers: req.headers, body });
			if (req.url === '/moved') { res.writeHead(307, { location: '/hook' }); return res.end(); }
			if (req.url === '/away') { res.writeHead(307, { location: 'https://elsewhere.example/hook' }); return res.end(); }
			res.writeHead(req.url === '/hook' ? 200 : 500); res.end();
		});
	});
	await new Promise(r => server.listen(0, '127.0.0.1', r));
	t.after(() => server.close());
	const base = `http://127.0.0.1:${server.address().port}`;
	assert.deepEqual(await notify.postWebhook(alert(), `${base}/hook`, 'json'), { ok: true });
	assert.equal(JSON.parse(received.at(-1).body).schema, 'vigievuln-watch-alert/1');
	assert.equal(received.at(-1).headers['x-vigievuln-alert'], alert().id);
	await notify.postWebhook(alert(), `${base}/hook`, 'slack');
	assert.match(JSON.parse(received.at(-1).body).text, /^\*\[VigieVuln\] prod-1: 1 alert/);
	await notify.postWebhook(alert(), `${base}/hook`, 'ntfy');
	assert.equal(received.at(-1).headers.priority, 'high'); assert.match(received.at(-1).body, /^System prod-1/);
	assert.deepEqual(await notify.postWebhook(alert(), `${base}/moved`, 'json'), { ok: true }, 'a redirect on the same host is followed');
	assert.match((await notify.postWebhook(alert(), `${base}/away`, 'json')).error, /refused a redirect to another host/);
	assert.deepEqual(await notify.postWebhook(alert(), `${base}/error`, 'json'), { ok: false, error: 'HTTP 500' });
	assert.throws(() => notify.checkWebhook('http://hooks.example.org/x'), /must use HTTPS/);
	assert.throws(() => notify.checkWebhook('https://user:pw@hooks.example.org/x'), /user name or password/);
	assert.equal(notify.webhookLabel('https://hooks.slack.com/services/T000/B000/secret'), 'https://hooks.slack.com/…');
});

test('a failed channel keeps the alert pending; the next delivery retries it once accepted', async t => {
	const dir = home(t), flag = path.join(dir, 'up'), out = path.join(dir, 'got');
	const command = program(dir, 'flaky', `[ -f ${flag} ] || exit 1; cat >> ${out}`);
	const entry = { ...settings, kind: 'project', name: 'shop', command };
	const first = await notify.deliver(entry, alert());
	assert.equal(first.failed.length, 1); assert.equal(notify.readPending('project', 'shop').length, 1);
	fs.writeFileSync(flag, '');
	const second = await notify.deliver(entry, null);
	assert.equal(second.delivered.length, 1); assert.equal(notify.readPending('project', 'shop').length, 0);
	assert.equal(JSON.parse(fs.readFileSync(out, 'utf8')).id, alert().id);
	// A channel removed in the meantime is not retried.
	fs.rmSync(flag); await notify.deliver(entry, alert([{ ...event, key: 'k2', id: 'CVE-2026-0002' }]));
	assert.equal(notify.readPending('project', 'shop').length, 1);
	const removed = await notify.deliver({ ...entry, command: null }, null);
	assert.deepEqual([removed.failed.length, notify.readPending('project', 'shop').length], [0, 0]);
});
