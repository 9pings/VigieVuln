'use strict';
/**
 * lib/watch/notify.js — deliver an alert: mail, a program, a webhook.
 *
 * Mail goes through a sendmail-compatible program (no SMTP credentials here). A program gets the
 * alert JSON on its standard input, without a shell. A webhook is HTTPS (plain HTTP only to this
 * machine), never follows a redirect to another host, and times out. An alert is queued per channel
 * (pending/) before the check records it; a channel that fails keeps it pending, and the next check
 * retries it (at least once delivery: the alert id is stable).
 */
const fs = require('node:fs');
const path = require('node:path');
const { execFile } = require('node:child_process');
const { subject, text, slack, ntfy } = require('./alert');
const { headerValue } = require('../reports/text');
const store = require('./store');

const MAIL = /^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$/;
const COMMAND_TIMEOUT_MS = 60000, WEBHOOK_TIMEOUT_MS = 15000, PENDING_DAYS = 30;

function checkMail(address) {
	if (typeof address !== 'string' || address.length > 254 || !MAIL.test(address)) throw new Error(`invalid e-mail address: ${String(address).slice(0, 80)}`);
	return address;
}
function isLoopback(hostname) {
	const host = hostname.replace(/^\[|\]$/g, '');
	return host === 'localhost' || host === '::1' || /^127(?:\.\d{1,3}){3}$/.test(host);
}
function checkWebhook(value) {
	let url;
	try { url = new URL(value); } catch { throw new Error(`invalid webhook URL: ${String(value).slice(0, 80)}`); }
	if (url.username || url.password) throw new Error('a webhook URL must not carry a user name or password');
	if (url.protocol !== 'https:' && !(url.protocol === 'http:' && isLoopback(url.hostname)))
		throw new Error('a webhook must use HTTPS (plain HTTP is accepted only for this machine: localhost, 127.0.0.1, ::1)');
	return url.href;
}
// Shown in lists and messages: the path and query of a webhook URL often hold its secret.
function webhookLabel(value) { try { const u = new URL(value); return `${u.protocol}//${u.host}/…`; } catch { return 'webhook'; } }

// A program past its time gets SIGTERM, then SIGKILL KILL_GRACE_MS later: one that ignores SIGTERM
// never holds the delivery (and its lock) for ever.
const KILL_GRACE_MS = 5000;
// Windows starts a .bat or .cmd file only through cmd.exe, a shell, which a channel never uses (Node
// refuses to spawn one without it, EINVAL).
const BATCH = /\.(bat|cmd)$/i;
const batchRefusal = program => `${program} is a batch file: Windows runs it only through cmd.exe, a shell, which VigieVuln never uses to run a program; give an executable (.exe)`;
function run(program, args, { input, env, timeout, graceMs = KILL_GRACE_MS, platform = process.platform }) {
	return new Promise(resolve => {
		let killer = null, watchdog = null, child;
		try {
			child = execFile(program, args, { timeout, env, maxBuffer: 1024 * 1024, windowsHide: true }, (error, stdout, stderr) => {
				clearTimeout(killer); clearTimeout(watchdog);
				if (!error) return resolve({ ok: true });
				const reason = error.code === 'ENOENT' ? 'program not found' : error.killed ? `no answer within ${timeout / 1000} s` :
					`exit ${error.code ?? error.signal}${stderr ? ': ' + String(stderr).trim().split('\n').pop().slice(0, 200) : ''}`;
				resolve({ ok: false, error: reason });
			});
		} catch (error) {
			// A program that cannot even be started (a batch file on Windows, an invalid path) fails this
			// channel like any other failure: the alert stays pending, the delivery goes on.
			return resolve({ ok: false, error: platform === 'win32' && BATCH.test(String(program)) ? batchRefusal(program) : `cannot be started: ${error.code || error.message}` });
		}
		watchdog = setTimeout(() => { killer = setTimeout(() => { try { child.kill('SIGKILL'); } catch { /* gone */ } }, graceMs); }, timeout);
		child.stdin.on('error', () => {});
		child.stdin.end(input);
	});
}

/**
 * The language and report template of an entry's alert texts (watch add|update|defaults --lang,
 * --report-template, --report-var) → the options of the text channels: { lang, templateDir, brand }.
 * A template that no longer resolves or validates: the default texts in the entry's language, and why
 * (fallback): an alert is never lost to its wording.
 */
// The template variables of an entry, over those of the configuration file (reportVars), as its scans get them.
function reportVars(settings) {
	let configured = {};
	try { const v = require('../config').get('reportVars'); if (v && typeof v === 'object' && !Array.isArray(v)) configured = v; } catch { /* no configuration */ }
	return { ...configured, ...(settings?.reportVars || {}) };
}
function textOptions(settings) {
	const lang = settings?.lang === 'fr' ? 'fr' : 'en';
	if (!settings?.reportTemplate) return { lang };
	try {
		const T = require('../reports/templates');
		const dir = T.resolveTemplate(settings.reportTemplate);
		const loaded = T.loadTemplate(dir, reportVars(settings), lang);
		if (!loaded.ok) throw new Error(`report template ${settings.reportTemplate} refused: ${loaded.errors.join('; ')}`);
		const brand = { ...loaded.brand, ...(loaded.brand.byLang?.[lang] || {}) };
		return { lang, templateDir: dir, brand: { name: brand.name || undefined, footer: brand.footer || undefined } };
	} catch (error) { return { lang, fallback: error.message }; }
}

async function sendMail(alert, recipients, { sendmail = '/usr/sbin/sendmail', mailFrom = null } = {}, options = {}) {
	if (!fs.existsSync(sendmail))
		return { ok: false, error: `no sendmail program at ${sendmail}: install one (msmtp-mta, Postfix, Exim…) or name it with watch defaults --sendmail <program>` };
	const headers = [
		...(mailFrom ? [`From: ${checkMail(mailFrom)}`] : []),
		`To: ${recipients.map(checkMail).join(', ')}`,
		// One line; RFC 2047 encoded-words when the subject is not ASCII (the marks of the severity scale).
		`Subject: ${headerValue(subject(alert, options))}`,
		`Date: ${new Date().toUTCString()}`,
		`X-VigieVuln-Alert: ${alert.id}`,
		'MIME-Version: 1.0', 'Content-Type: text/plain; charset=utf-8', 'Content-Transfer-Encoding: 8bit',
	];
	// -i: a line holding a dot does not end the message. Recipients are arguments, never read from headers.
	const args = ['-i', ...(mailFrom ? ['-f', mailFrom] : []), '--', ...recipients];
	return run(sendmail, args, { input: headers.join('\r\n') + '\r\n\r\n' + text(alert, options).replace(/\r?\n/g, '\r\n') + '\r\n', env: process.env, timeout: COMMAND_TIMEOUT_MS });
}

async function runCommand(alert, program) {
	const env = { ...process.env, VIGIEVULN_WATCH_NAME: alert.entry.name, VIGIEVULN_WATCH_KIND: alert.entry.kind,
		VIGIEVULN_WATCH_ALERTS: String(alert.summary.alerts), VIGIEVULN_WATCH_MAX_SEVERITY: alert.summary.maxSeverity || 'NONE' };
	return run(program, [], { input: JSON.stringify(alert) + '\n', env, timeout: COMMAND_TIMEOUT_MS });
}

async function postWebhook(alert, target, format = 'json', { fetcher = globalThis.fetch, timeoutMs = WEBHOOK_TIMEOUT_MS, textOptions: options = {} } = {}) {
	let url = checkWebhook(target);
	const origin = new URL(url).origin;
	const request = format === 'slack' ? { body: JSON.stringify(slack(alert, options)), headers: { 'content-type': 'application/json' } }
		: format === 'ntfy' ? (({ body, headers }) => ({ body, headers: { ...headers, 'content-type': 'text/plain; charset=utf-8' } }))(ntfy(alert, options))
		: { body: JSON.stringify(alert), headers: { 'content-type': 'application/json' } };
	request.headers['x-vigievuln-alert'] = alert.id;
	request.headers['user-agent'] = `vigievuln/${require('../../package.json').version}`;
	const controller = new AbortController(), timer = setTimeout(() => controller.abort(), timeoutMs);
	try {
		for (let hop = 0; hop < 4; hop++) {
			const response = await fetcher(url, { method: 'POST', redirect: 'manual', body: request.body, headers: request.headers, signal: controller.signal });
			void response.body?.cancel?.().catch(() => {});
			if (response.status >= 300 && response.status < 400) {
				const location = response.headers.get('location');
				const next = location ? new URL(location, url) : null;
				if (!next || next.origin !== origin) return { ok: false, error: `refused a redirect to another host (HTTP ${response.status})` };
				url = next.href; continue;
			}
			return response.ok ? { ok: true } : { ok: false, error: `HTTP ${response.status}` };
		}
		return { ok: false, error: 'too many redirects' };
	} catch (error) {
		return { ok: false, error: controller.signal.aborted ? `no answer within ${timeoutMs / 1000} s` : `unreachable (${error.cause?.code || error.message})` };
	} finally { clearTimeout(timer); }
}

// The channels an entry sends to. The hosted service sends its own e-mails.
function channels(settings) {
	return [...(settings.mail?.length ? ['mail'] : []), ...(settings.command ? ['command'] : []), ...(settings.webhook ? ['webhook'] : [])];
}

async function deliverTo(channel, alert, settings, defaults, injected = {}) {
	if (channel === 'mail') return sendMail(alert, settings.mail, defaults, textOptions(settings));
	if (channel === 'command') return runCommand(alert, settings.command);
	if (channel === 'webhook') return postWebhook(alert, settings.webhook, settings.webhookFormat, { ...injected, textOptions: textOptions(settings) });
	return { ok: false, error: 'unknown channel' };
}
const channelLabel = (channel, settings) => channel === 'mail' ? `mail to ${settings.mail.join(', ')}` : channel === 'command' ? `command ${settings.command}` : `webhook ${webhookLabel(settings.webhook)}`;

const pendingDir = (kind, name) => path.join(store.entryDir(kind, name), 'pending');
// Oldest first. A file that cannot be parsed is set aside (store.readJson, quarantine) with a warning.
function readPending(kind, name) {
	let files = [];
	try { files = fs.readdirSync(pendingDir(kind, name)).filter(f => /^[0-9a-f]{32}\.json$/.test(f)).sort(); } catch (error) { if (error.code !== 'ENOENT') throw error; }
	const items = [];
	for (const base of files) {
		const file = path.join(pendingDir(kind, name), base), item = store.readJson(file, null, { quarantine: true });
		if (!item) continue;
		if (typeof item.alert?.id !== 'string' || !Array.isArray(item.channels)) { store.setAside(file, 'not a queued alert'); continue; }
		items.push({ file, ...item });
	}
	const at = item => { const t = Date.parse(item.createdAt); return Number.isNaN(t) ? 0 : t; };
	return items.sort((a, b) => at(a) - at(b));
}

const pendingFile = (kind, name, alert) => path.join(pendingDir(kind, name), `${alert.id}.json`);

// Queue an alert for each channel of the entry, durably, before the check records it as alerted:
// a check stopped during delivery leaves it here, and the next check sends it. → the file, or null
// when the entry has no channel (the alert is printed only).
function enqueue(settings, alert, { now = Date.now() } = {}) {
	const wanted = channels(settings);
	if (!alert || !wanted.length) return null;
	const file = pendingFile(settings.kind, settings.name, alert);
	if (!fs.existsSync(file)) store.writeJson(file, { alert, channels: wanted, createdAt: new Date(now).toISOString() });
	return file;
}

// At most this many sends per delivery: a long queue (a channel down for days) does not make one
// check last for ever; the oldest go first, the others wait for the next check.
const MAX_SENDS_PER_DELIVERY = 20;

/**
 * Deliver the pending alerts of an entry (`alert`, when given, is queued first), oldest first. Each
 * channel that accepts an alert is acknowledged at once: the alert stays pending for the others only.
 * A channel that fails is not tried again in this delivery (the next check retries it), and at most
 * MAX_SENDS_PER_DELIVERY sends are made. One delivery of an entry at a time (its deliver.lock, apart
 * from the check's lock): another one running, this one sends nothing (busy).
 * → { delivered: [{alert, channel}], failed: [{alert, channel, error}], deferred: [{alert, channel, reason}], dropped: n, busy }
 */
const DELIVER_LOCK_GRACE_MS = 5000;
async function deliver(settings, alert, { defaults = store.readDefaults(), injected = {}, now = Date.now(), maxSends = MAX_SENDS_PER_DELIVERY } = {}) {
	const { kind, name } = settings, result = { delivered: [], failed: [], deferred: [], dropped: 0, busy: false };
	if (alert) enqueue(settings, alert, { now });
	// Its owner gone (a check stopped while delivering), the lock is taken over at once: at worst an
	// alert is sent twice, never lost. A lock that cannot be read yet (a filesystem without hard links
	// creates it empty, then fills it) is not taken before DELIVER_LOCK_GRACE_MS.
	const release = store.lock(kind, name, { file: 'deliver.lock', graceMs: DELIVER_LOCK_GRACE_MS, deadGraceMs: 0 });
	if (!release) return { ...result, busy: true };
	try {
		const failing = new Set();
		let sends = 0;
		for (const item of readPending(kind, name)) {
			const { file } = item;
			// A channel removed since stays removed: an alert is not sent where it is no longer wanted.
			let remaining = item.channels.filter(c => channels(settings).includes(c));
			const acknowledge = () => remaining.length ? store.writeJson(file, { alert: item.alert, channels: remaining, createdAt: item.createdAt }) : fs.rmSync(file, { force: true });
			if (remaining.length !== item.channels.length) acknowledge();
			for (const channel of [...remaining]) {
				if (failing.has(channel) || sends >= maxSends) {
					result.deferred.push({ alert: item.alert.id, channel: channelLabel(channel, settings), reason: failing.has(channel) ? 'failed earlier in this delivery' : `more than ${maxSends} sends` });
					continue;
				}
				sends++;
				const outcome = await deliverTo(channel, item.alert, settings, defaults, injected);
				if (outcome.ok) {
					result.delivered.push({ alert: item.alert.id, channel: channelLabel(channel, settings) });
					remaining = remaining.filter(c => c !== channel);
					acknowledge();
				} else {
					failing.add(channel);
					result.failed.push({ alert: item.alert.id, channel: channelLabel(channel, settings), error: outcome.error });
				}
			}
			if (remaining.length && now - Date.parse(item.createdAt) > PENDING_DAYS * 86400000) { fs.rmSync(file, { force: true }); result.dropped++; }
		}
	} finally { release(); }
	return result;
}

module.exports = { run, batchRefusal, BATCH, textOptions, reportVars, MAX_SENDS_PER_DELIVERY, deliver, enqueue, sendMail, runCommand, postWebhook, checkMail, checkWebhook, webhookLabel, channels, readPending, isLoopback, PENDING_DAYS };
