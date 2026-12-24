'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const { buildAlert, subject, text, ntfy } = require('../lib/watch/alert');
const { headerValue, decodeHeader } = require('../lib/reports/text');
const notify = require('../lib/watch/notify');
// The programs some tests give the mail and command channels are /bin/sh scripts: Windows does not start
// them without a shell (and VigieVuln never uses one), so those tests run where a script is a program.
const shellPrograms = { skip: process.platform === 'win32' && 'the test programs are /bin/sh scripts, which Windows does not start without a shell' };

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
	// The marks of the severity scale: the gauge of critical, the radioactive sign of KEV.
	assert.equal(subject(a), '[VigieVuln] prod-1: 1 alert (\u{1F4A3} 1 critical, \u2620\uFE0F 1 KEV)');
	assert.match(text(a), /Inventory collected 2026-12-18 07:14 UTC, 3 days ago/);
	assert.match(text(a), /No published fix yet\./);
	assert.equal(subject(alert([{ ...event, type: 'resolved' }])), '[VigieVuln] prod-1: 1 resolved');
	// An HTTP header carries ASCII only: the title is RFC 2047 encoded, and reads back as written.
	assert.deepEqual(ntfy(a).headers, { Title: headerValue('prod-1: 1 alert (\u{1F4A3} 1 critical, \u2620\uFE0F 1 KEV)'), Priority: 'high', Tags: 'bomb,skull_and_crossbones' });
	assert.match(ntfy(a).headers.Title, /^[\x20-\x7e]+$/);
	assert.equal(decodeHeader(ntfy(a).headers.Title), 'prod-1: 1 alert (\u{1F4A3} 1 critical, \u2620\uFE0F 1 KEV)');
});

test('mail goes through the sendmail program with recipients as arguments; a missing program is said', shellPrograms, async t => {
	const dir = home(t), out = path.join(dir, 'mail.txt');
	const sendmail = program(dir, 'sendmail', `printf '%s\\n' "$*" > ${out}; cat >> ${out}`);
	assert.deepEqual(await notify.sendMail(alert(), ['ops@example.org'], { sendmail, mailFrom: 'vigie@example.org' }), { ok: true });
	const mail = fs.readFileSync(out, 'utf8');
	assert.match(mail, /^-i -f vigie@example.org -- ops@example.org\n/);
	const header = /\r\nSubject: ([^\r\n]+)\r\n/.exec(mail)[1];
	assert.match(header, /^[\x20-\x7e]+$/, 'the subject header is RFC 2047 encoded');
	assert.equal(decodeHeader(header), '[VigieVuln] prod-1: 1 alert (\u{1F4A3} 1 critical, \u2620\uFE0F 1 KEV)');
	assert.match(mail, /Content-Type: text\/plain; charset=utf-8/);
	const missing = await notify.sendMail(alert(), ['ops@example.org'], { sendmail: path.join(dir, 'none') });
	assert.equal(missing.ok, false); assert.match(missing.error, /no sendmail program at .*--sendmail/);
	assert.throws(() => notify.checkMail('ops@example.org\r\nBcc: x@y'), /invalid e-mail/);
});

test('a command gets the alert JSON on standard input and the summary in its environment, without a shell', shellPrograms, async t => {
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
	assert.equal(received.at(-1).headers.priority, 'high'); assert.match(received.at(-1).body, /^1 new\.\nNew:\n\u{1F4A3} Critical \u2620\uFE0F KEV CVE-2026-0001/u);
	assert.match(decodeHeader(received.at(-1).headers.title), /^prod-1: 1 alert/);
	assert.deepEqual(await notify.postWebhook(alert(), `${base}/moved`, 'json'), { ok: true }, 'a redirect on the same host is followed');
	assert.match((await notify.postWebhook(alert(), `${base}/away`, 'json')).error, /refused a redirect to another host/);
	assert.deepEqual(await notify.postWebhook(alert(), `${base}/error`, 'json'), { ok: false, error: 'HTTP 500' });
	assert.throws(() => notify.checkWebhook('http://hooks.example.org/x'), /must use HTTPS/);
	assert.throws(() => notify.checkWebhook('https://user:pw@hooks.example.org/x'), /user name or password/);
	assert.equal(notify.webhookLabel('https://hooks.slack.com/services/T000/B000/secret'), 'https://hooks.slack.com/…');
});

test('a failed channel keeps the alert pending; the next delivery retries it once accepted', shellPrograms, async t => {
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

test('a delivery tries a failing channel once, sends the oldest first and at most its cap', shellPrograms, async t => {
	const dir = home(t);
	const store = require('../lib/watch/store');
	store.setRoot(path.join(dir, 'watch'));
	t.after(() => store.setRoot(null));
	const s = { ...settings, webhook: 'https://hooks.example.org/x', command: program(dir, 'ok', 'cat > /dev/null') };
	const at = i => `2026-12-${String(i + 1).padStart(2, '0')}T00:00:00.000Z`;
	for (let i = 0; i < 5; i++) {
		const a = buildAlert({ settings: s, checkedAt: at(i), level: 'high', complete: true, events: [{ ...event, key: `k${i}`, id: `CVE-2026-000${i}` }] });
		notify.enqueue(s, a, { now: Date.parse(at(i)) });
	}
	let calls = 0;
	const r = await notify.deliver(s, null, { now: Date.parse('2026-12-20T00:00:00.000Z'), maxSends: 4, injected: { fetcher: async () => { calls++; return new Response('', { status: 503 }); } } });
	assert.equal(calls, 1, 'the webhook failed once: not tried again in this delivery');
	assert.equal(r.failed.length, 1);
	assert.equal(r.delivered.length, 3, 'the command took the 3 oldest within the cap of 4 sends');
	const order = notify.readPending('system', 'prod-1').map(p => p.createdAt);
	assert.deepEqual(order, [...order].sort(), 'oldest first');
	assert.equal(r.deferred.filter(d => /failed earlier/.test(d.reason)).length, 4);
	assert.equal(r.deferred.filter(d => /more than 4 sends/.test(d.reason)).length, 2);
	// A queued alert that cannot be read is set aside, not fatal.
	fs.writeFileSync(path.join(store.entryDir('system', 'prod-1'), 'pending', 'f'.repeat(32) + '.json'), '{"alert":');
	store.takeWarnings();
	assert.equal(notify.readPending('system', 'prod-1').length, 5);
	assert.match(store.takeWarnings()[0], /could not be read .* set aside/);
});

test('an entry\'s language and report template choose the texts of its alerts, on every channel', shellPrograms, async t => {
	const dir = home(t), out = path.join(dir, 'mail.txt');
	const sendmail = program(dir, 'sendmail', `cat > ${out}`);
	const fr = { ...settings, lang: 'fr', reportTemplate: 'atelier-exemple', reportVars: { client: 'ACME' } };
	const options = notify.textOptions(fr);
	assert.deepEqual([options.lang, options.brand.name, path.basename(options.templateDir)], ['fr', 'Atelier Exemple', 'atelier-exemple']);
	assert.equal((await notify.sendMail(alert(), ['ops@example.org'], { sendmail }, options)).ok, true);
	const mail = fs.readFileSync(out, 'utf8');
	assert.equal(decodeHeader(/\r\nSubject: ([^\r\n]+)\r\n/.exec(mail)[1]), '[Atelier Exemple] prod-1\u00a0: 1 alerte (\u{1F4A3} 1 critique, \u2620\uFE0F 1 KEV)');
	assert.match(mail, /Voici ce qui a changé pour prod-1/, 'the template\'s own French mail body');
	const bodies = [];
	const fetcher = async (url, init) => { bodies.push(init); return { status: 200, ok: true, headers: new Map(), body: null }; };
	assert.equal((await notify.postWebhook(alert(), 'https://hooks.example/x', 'slack', { fetcher, textOptions: options })).ok, true);
	assert.match(JSON.parse(bodies[0].body).text, /^\*\[Atelier Exemple\] prod-1\u00a0: 1 alerte/);
	assert.equal((await notify.postWebhook(alert(), 'https://hooks.example/x', 'ntfy', { fetcher, textOptions: { lang: 'fr' } })).ok, true);
	assert.match(bodies[1].body, /1 nouvelle/);
	// JSON is a contract: never translated.
	assert.equal((await notify.postWebhook(alert(), 'https://hooks.example/x', 'json', { fetcher, textOptions: options })).ok, true);
	assert.deepEqual(JSON.parse(bodies[2].body), alert());
	// A template gone since the entry was set: the default texts, in the entry's language, never a lost alert.
	const gone = notify.textOptions({ ...fr, reportTemplate: path.join(dir, 'missing') });
	assert.deepEqual([gone.lang, gone.templateDir, gone.brand], ['fr', undefined, undefined]);
	assert.match(gone.fallback, /not found/);
	assert.deepEqual(notify.textOptions(settings), { lang: 'en' });
});

test('F16: a --command program that ignores SIGTERM is killed after the grace period', async t => {
	// Node itself, reading its script on standard input: a program on every platform. It ignores SIGTERM
	// where signals exist; Windows has no SIGTERM to ignore (child.kill() ends the process at once).
	const started = Date.now();
	const stubborn = "process.on('SIGTERM', () => {}); setInterval(() => {}, 1000);\n";
	const r = await require('../lib/watch/notify').run(process.execPath, [], { input: stubborn, env: process.env, timeout: 300, graceMs: 300 });
	assert.equal(r.ok, false);
	assert.match(r.error, /no answer within 0\.3 s|SIGKILL/);
	assert.ok(Date.now() - started < 5000, 'not held for ever');
});

test('a program that cannot even be started fails its channel, never the delivery; Windows batch files are refused by name', async () => {
	// execFile throws at once for some programs (a NUL in the path; on Windows a .bat or .cmd file, EINVAL).
	const r = await notify.run('/nowhere/hook\0x', [], { input: '{}', env: process.env, timeout: 1000 });
	assert.equal(r.ok, false); assert.match(r.error, /^cannot be started: /);
	const batch = await notify.run('C:\\hooks\\alert\0.cmd', [], { input: '{}', env: process.env, timeout: 1000, platform: 'win32' });
	assert.deepEqual(batch, { ok: false, error: notify.batchRefusal('C:\\hooks\\alert\0.cmd') });
	assert.match(notify.batchRefusal('C:\\hooks\\alert.cmd'), /only through cmd\.exe, a shell, .*give an executable \(\.exe\)/);
	// watch add / update --command: refused before anything is stored.
	const { resolveProgram } = require('../lib/cli-watch');
	for (const program of ['C:\\hooks\\alert.cmd', 'C:\\hooks\\ALERT.BAT'])
		assert.throws(() => resolveProgram(program, { platform: 'win32' }), /^Error: --command: .* is a batch file: Windows runs it only through cmd\.exe/);
	assert.throws(() => resolveProgram('/nowhere/alert.cmd', { platform: 'linux' }), /no executable program/);
});
