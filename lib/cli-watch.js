'use strict';
/**
 * lib/cli-watch.js — `vigievuln watch` and `vigievuln system watch`: keep named projects and
 * systems under local surveillance and alert when their findings change.
 * The work is in lib/watch/; this file is the command line.
 */
const fs = require('node:fs');
const path = require('node:path');
const { Command, Option } = require('commander');
const store = require('./watch/store');

const SEVERITY_ORDER = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'];
const prefix = kind => kind === 'system' ? 'vigievuln system watch' : 'vigievuln watch';
const noun = kind => kind === 'system' ? 'system' : 'project';

// ---------------------------------------------------------------- options

function alertOptions(command, { negations = false, defaults = false } = {}) {
	command.optionsGroup('When to alert:')
		.addOption(new Option('--level <level>', 'minimum severity that alerts; a known exploited vulnerability (KEV) always alerts' + (defaults ? '' : ' (default: high, or watch defaults)')).choices(store.LEVELS));
	command.optionsGroup('How to alert:')
		.option('--mail <address...>', 'send an e-mail through the local sendmail program')
		.option('--command <program>', 'run this program with the alert JSON on its standard input (no shell)')
		.option('--webhook <url>', 'POST the alert to this HTTPS address')
		.addOption(new Option('--webhook-format <format>', 'webhook body: the alert JSON, a Slack message or an ntfy notification (default: json)').choices(store.WEBHOOK_FORMATS))
		.option('--hosted', 'also keep it under watch on the hosted VigieVuln service, which e-mails you itself (sign-in required)')
		.option('--exclude <regex>', 'with --hosted: packages whose name matches are not sent (internal packages); a project matches "namespace:name", a system the package or its source package');
	command.optionsGroup('Texts and report:')
		.addOption(new Option('--lang <language>', 'language of the alerts and of the HTML report of each check (default: en)').choices(['en', 'fr']))
		.option('--report-template <dir|name>', 'report template of the alerts and of the HTML report of each check: a directory with template.json, or a name')
		.option('--report-var <key=value...>', 'a variable the report template declares');
	if (negations) command.option('--no-report-template', 'back to the default texts and report (also forgets the variables)');
	if (negations) command
		.option('--no-mail', 'stop sending e-mails')
		.option('--no-command', 'stop running the program')
		.option('--no-webhook', 'stop calling the webhook')
		.option('--no-hosted', 'stop updating the hosted copy (it stays on the service until watch rm --delete-hosted)')
		.option('--no-exclude', 'send every package to the hosted service again');
	return command;
}

function watchOptions(command, kind, { negations = false } = {}) {
	command.optionsGroup('Freshness of each check (lib/freshness/options.js):');
	command.addOption(new Option('--freshness <strategy>', 'the strategy of the checks: online (default), cached, offline or strict').choices(['online', 'cached', 'offline', 'strict']));
	command.option('--refresh-after <[family|source=]duration>', 'ask a source again past this age, e.g. nvd=24h (repeatable)', (v, p) => [...(p || []), v]);
	command.option('--max-age <[family|source=]duration>', kind === 'system'
		? 'a saved check older than this no longer counts, e.g. 7d, kev=72h; inventory=60d: remind once when the inventory assessed is older (default 30d) (repeatable)'
		: 'a saved check older than this no longer counts, e.g. 7d, kev=72h (repeatable)', (v, p) => [...(p || []), v]);
	if (negations) command.option('--no-freshness', 'back to the default strategy and durations');
	command.optionsGroup('What to watch:');
	if (kind === 'project') {
		command.option('--exclude-path <glob...>', 'leave these sub-paths of the project out');
		command.option('--ignore-test', 'leave test dependencies out');
		if (negations) command.option('--no-exclude-path', 'clear the excluded paths').option('--no-ignore-test', 'include test dependencies again');
	} else {
		command.addOption(new Option('--collect <when>', 'collect again at each check, or only on request (system watch collect); an inventory file is read again at each check (default: each-check)').choices(COLLECT));
		command.option('--images', 'this host: also the images of the local Docker Engine (as system collect --docker)');
		command.option('--exclude-path <path...>', 'this host or root: directories to leave out (a data volume, a backup)');
		if (negations) command.option('--no-images', 'stop collecting the local Docker images').option('--no-exclude-path', 'clear the excluded directories');
	}
	return command;
}

const COLLECT = ['each-check', 'on-request'];
/**
 * The freshness settings of an entry: {preset, refreshAfter: [...], maxAge: [...]} given to each check's scan,
 * and, for a system, the inventory's age (--max-age inventory=60d) kept in days. Units are required.
 */
function freshnessSettings(kind, options, current = {}) {
	const P = require('./freshness/policy');
	const out = { ...(current.freshness || {}) };
	let inventoryDays;
	if (options.freshness === false) return { freshness: null, inventoryDays: undefined };
	if (options.freshness !== undefined) out.preset = options.freshness;
	if (options.refreshAfter !== undefined) out.refreshAfter = joinChecked(options.refreshAfter, '--refresh-after');
	if (options.maxAge !== undefined) {
		const kept = [];
		for (const raw of options.maxAge) for (const part of String(raw).split(',').map(x => x.trim()).filter(Boolean)) {
			const parsed = P.parseOverrides(part, '--max-age');
			if ('inventory' in parsed) {
				if (kind !== 'system') throw new Error('--max-age inventory=… concerns the inventory of a system watch');
				const days = parsed.inventory / P.D;
				if (!Number.isInteger(days) || days < 1 || days > 3650) throw new Error('--max-age inventory= takes a number of days from 1d to 3650d');
				inventoryDays = days;
			} else kept.push(part);
		}
		if (kept.length) out.maxAge = kept;
	}
	// Validated as a scan would read it.
	require('./freshness/options').policyFromOptions({ freshness: out.preset, refreshAfter: out.refreshAfter, maxAge: out.maxAge });
	return { freshness: Object.keys(out).length ? out : null, inventoryDays };
}
function joinChecked(list, option) {
	const out = [];
	for (const raw of list) for (const part of String(raw).split(',').map(x => x.trim()).filter(Boolean)) { require('./freshness/policy').parseOverrides(part, option); out.push(part); }
	return out;
}

function resolveProgram(program, { platform = process.platform } = {}) {
	if (typeof program !== 'string' || !program) throw new Error('--command needs a program');
	const notify = require('./watch/notify');
	if (platform === 'win32' && notify.BATCH.test(program)) throw new Error(`--command: ${notify.batchRefusal(program)}`);
	const candidates = path.isAbsolute(program) || program.includes('/') ? [path.resolve(program)]
		: (process.env.PATH || '').split(path.delimiter).filter(Boolean).map(dir => path.join(dir, program));
	for (const file of candidates) {
		try { fs.accessSync(file, fs.constants.X_OK); if (fs.statSync(file).isFile()) return file; } catch { /* next */ }
	}
	throw new Error(`--command: no executable program ${program} (give its path)`);
}

// The alert settings of `options`, validated; only what was given.
function alertSettings(options) {
	const { checkMail, checkWebhook } = require('./watch/notify');
	const out = {};
	if (options.level !== undefined) out.level = options.level;
	if (options.mail !== undefined) out.mail = options.mail === false ? [] : [...new Set(options.mail.map(checkMail))];
	if (options.command !== undefined) out.command = options.command === false ? null : resolveProgram(options.command);
	if (options.webhook !== undefined) out.webhook = options.webhook === false ? null : checkWebhook(options.webhook);
	if (options.webhookFormat !== undefined) out.webhookFormat = options.webhookFormat;
	if (options.hosted !== undefined) out.hosted = options.hosted !== false;
	if (options.exclude !== undefined) out.hostedExclude = options.exclude === false ? null : checkExclude(options.exclude);
	if (options.lang !== undefined) out.lang = options.lang;
	if (options.reportTemplate === false) { out.reportTemplate = null; out.reportVars = {}; }
	else if (options.reportTemplate !== undefined) out.reportTemplate = templateValue(options.reportTemplate);
	if (options.reportVar !== undefined) out.reportVars = require('./reports/html/options').parseVars(options.reportVar);
	return out;
}

// A template directory is kept as an absolute path, a name as a name (looked up at each use).
function templateValue(value) {
	const dir = require('./reports/templates').resolveTemplate(value);
	return fs.existsSync(value) && path.resolve(value) === dir ? dir : value;
}
// The template of the settings must validate with their variables (and the configuration's), before it is saved.
function checkTemplateSettings(settings) {
	if (!settings.reportTemplate) return settings;
	const T = require('./reports/templates');
	const loaded = T.loadTemplate(T.resolveTemplate(settings.reportTemplate), require('./watch/notify').reportVars(settings), settings.lang || 'en');
	if (!loaded.ok) throw new Error(`--report-template ${settings.reportTemplate} is refused:\n  ${loaded.errors.join('\n  ')}`);
	return settings;
}
const textsText = s => `${s.lang || 'en'}${s.reportTemplate ? `, template ${s.reportTemplate}${Object.keys(s.reportVars || {}).length ? ` (${Object.entries(s.reportVars).map(([k, v]) => `${k}=${v}`).join(', ')})` : ''}` : ''}`;

function watchSettings(kind, options, current = {}) {
	const out = { ...current };
	if (options.excludePath !== undefined) out.excludePath = options.excludePath === false ? [] : [...new Set(options.excludePath)];
	if (kind === 'project' && options.ignoreTest !== undefined) out.ignoreTest = !!options.ignoreTest;
	if (kind === 'system' && options.images !== undefined) out.images = !!options.images;
	if (kind === 'system' && options.collect !== undefined) out.collect = options.collect;
	const { freshness, inventoryDays } = freshnessSettings(kind, options, current);
	if (freshness) out.freshness = freshness; else delete out.freshness;
	if (kind === 'system' && inventoryDays !== undefined) out.maxAgeDays = inventoryDays;
	return out;
}

// ---------------------------------------------------------------- tags and selection

const TAG = /^[a-z0-9][a-z0-9._-]{0,31}$/;
function checkTags(tags) {
	for (const tag of tags) if (!TAG.test(tag)) throw new Error(`invalid tag "${String(tag).slice(0, 40)}": 1 to 32 lowercase letters, digits, ".", "_" or "-"`);
	return [...new Set(tags)].sort();
}
function tagOptions(command, { update = false } = {}) {
	command.optionsGroup('Tags:').option('--tag <tag...>', update ? 'replace the tags (select entries with --tag in list, check, show, rm)' : 'tags to select entries by, e.g. prod web (list, check, show, rm --tag)');
	if (update) command.option('--add-tag <tag...>', 'add these tags').option('--remove-tag <tag...>', 'remove these tags');
	return command;
}
function selectorOption(command, verb) {
	return command.option('--tag <tag...>', `${verb} the entries that have all these tags`);
}
// Names as given, or every entry; --tag keeps those carrying all the tags.
function selectEntries(kind, names, tags, { all = true } = {}) {
	const known = store.list(kind);
	for (const name of names) if (!known.includes(store.checkName(name))) throw new Error(`no ${noun(kind)} named "${name}" is watched`);
	let selected = names.length ? [...new Set(names)] : all || tags?.length ? known : [];
	if (tags?.length) {
		const wanted = checkTags(tags);
		// An entry whose settings cannot be read has no known tags: left out here, said by check and list.
		selected = selected.filter(name => { let have = []; try { have = store.readSettings(kind, name).tags || []; } catch { /* unreadable */ } return wanted.every(tag => have.includes(tag)); });
	}
	return selected;
}

// ---------------------------------------------------------------- sources

const isRoot = () => typeof process.getuid === 'function' && process.getuid() === 0;
const SNIFF_BYTES = 4096;

function systemSource(value, watch) {
	if (value === '/') {
		if (!isRoot()) throw new Error('watching this host collects all of "/": run it as root (sudo vigievuln system watch add …)');
		return { source: '/', sourceType: 'host' };
	}
	if (watch.images) throw new Error('--images applies to this host ("/") only');
	const stat = fs.statSync(value, { throwIfNoEntry: false });
	if (stat?.isFile()) {
		const file = fs.realpathSync(value);
		let inventory = false;
		try {
			// The start of the file only: system collect writes its schema first. The inventory itself is
			// read by each check.
			const head = Buffer.alloc(SNIFF_BYTES), fd = fs.openSync(file, 'r');
			let read;
			try { read = fs.readSync(fd, head, 0, SNIFF_BYTES, 0); } finally { fs.closeSync(fd); }
			const text = head.subarray(0, read).toString('utf8');
			if (/^\uFEFF?\s*\{/.test(text)) {
				const schema = /^\uFEFF?\s*\{\s*"schema"\s*:\s*"([^"\\]{0,100})"/.exec(text)?.[1];
				if (schema !== require('./artifacts/scan').SNAPSHOT_SCHEMA) throw new Error(`${value} is not an inventory written by system collect`);
				inventory = true;
			}
		} catch (error) { if (/not an inventory/.test(error.message)) throw error; throw new Error(`cannot read ${value}: ${error.message}`); }
		if (inventory && watch.excludePath?.length) throw new Error('--exclude-path applies when collecting; an inventory file is read as it is');
		if (inventory && watch.collect === 'on-request') throw new Error('an inventory file is read again at each check: write it again with system collect to refresh it');
		return { source: file, sourceType: inventory ? 'inventory' : 'image' };
	}
	if (stat?.isDirectory()) return { source: fs.realpathSync(value), sourceType: 'path' };
	if (/^(?:\/|\.\/|\.\.\/|~)/.test(value)) throw new Error(`${value} does not exist`);
	try { require('./images/registry').parseReference(value); }
	catch { throw new Error(`${value} is neither "/", an existing file or directory, nor an image reference`); }
	if (watch.excludePath?.length) throw new Error('--exclude-path applies to this host or a directory, not to an image');
	return { source: value, sourceType: 'image' };
}

function projectSource(value) {
	const stat = fs.statSync(value, { throwIfNoEntry: false });
	if (!stat?.isDirectory()) throw new Error(`${value} is not a project directory`);
	return { source: fs.realpathSync(value), sourceType: 'directory' };
}

// ---------------------------------------------------------------- display

function channelsText(settings) {
	const { webhookLabel } = require('./watch/notify');
	const parts = [...(settings.mail?.length ? [`mail ${settings.mail.join(', ')}`] : []), ...(settings.command ? [`command ${path.basename(settings.command)}`] : []),
		...(settings.webhook ? [`${settings.webhookFormat || 'json'} webhook ${webhookLabel(settings.webhook)}`] : [])];
	return parts.length ? parts.join('; ') : 'printed only';
}
// "1 open finding", "3 open findings".
const count = (n, one, many = one + 's') => `${n} ${n === 1 ? one : many}`;
// One open finding: severity, identifier, KEV, package, then its fixed version or "no published fix".
const openLine = f => `${String(f.severity).padEnd(8)} ${(String(f.id) + (f.kev ? ' [KEV]' : '')).padEnd(20)}  ${f.package || ''}  ${f.fixedIn ? `fixed in ${f.fixedIn}` : 'no published fix'}`;
function when(iso) { return iso ? iso.replace('T', ' ').replace(/\.\d+Z$/, ' UTC') : 'never'; }
function lastText(state) {
	const c = state.lastCheck;
	if (!c) return 'never';
	if (c.verification && !c.failure) return `${when(c.at)}${c.verification.state === 'complete' ? '' : c.verification.coordinates?.verified ? ` (${c.verification.coordinates.unverified} not checked)` : ' (no package checked)'}`;
	return `${when(c.at)}${c.failure ? ' (failed)' : !c.complete ? ' (partly checked)' : c.notAssessed?.length ? ' (no package checked)' : ''}`;
}
function table(rows) {
	const widths = rows[0].map((_, i) => Math.max(...rows.map(r => String(r[i]).length)));
	return rows.map(r => r.map((v, i) => i === r.length - 1 ? String(v) : String(v).padEnd(widths[i])).join('  ')).join('\n');
}
const sortSeverity = (a, b) => (Number(!!b.kev) - Number(!!a.kev)) || (SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity)) || String(a.id).localeCompare(String(b.id));

function printList(kind, names, log, tags) {
	if (!names.length) { log(tags?.length ? `No ${noun(kind)} has the tags ${tags.join(', ')}.` : `No ${noun(kind)} is watched. Start with: ${prefix(kind)} add <name> ${kind === 'system' ? '<source>' : '<dir>'}`); return; }
	const rows = [['NAME', 'TAGS', kind === 'system' ? 'SOURCE' : 'DIRECTORY', 'LEVEL', 'NOTIFICATIONS', 'HOSTED', 'LAST CHECK', 'OPEN']];
	for (const name of names) {
		let s;
		try { s = store.readSettings(kind, name); }
		catch (error) { rows.push([name, '-', `(settings unreadable: ${error.message.replace(/^cannot read \S+: /, '')})`, '-', '-', '-', '-', '-']); continue; }
		const state = store.readState(kind, name);
		const open = state.lastResult ? Object.keys(state.alerted || {}).length : '-';
		rows.push([name, (s.tags || []).join(',') || '-', s.source, s.level, channelsText(s), s.hosted ? (state.hosted?.error ? 'error' : state.hosted?.projectId ? 'yes' : 'pending') : 'no', lastText(state), open]);
	}
	log(table(rows));
	log(`\nOPEN: findings at or above the entry's level in its last check. Details: ${prefix(kind)} show <name>`);
}

function printShow(kind, name, log) {
	const s = store.readSettings(kind, name), state = store.readState(kind, name), c = state.lastCheck;
	const lines = [`${noun(kind)[0].toUpperCase() + noun(kind).slice(1)} ${name}`,
		`  Source:         ${s.source}${kind === 'system' ? ` (${({ host: 'this host, collected at each check', inventory: 'inventory file, read again at each check', image: 'image, acquired again at each check', path: 'directory' })[s.sourceType]})` : ''}`,
		...(s.tags?.length ? [`  Tags:           ${s.tags.join(', ')}`] : []),
		...(s.watch?.excludePath?.length ? [`  Left out:       ${s.watch.excludePath.join(', ')}`] : []),
		...(s.watch?.ignoreTest ? ['  Test dependencies left out'] : []), ...(s.watch?.images ? ['  Local Docker images included'] : []),
		`  Alert level:    ${s.level} (known exploited vulnerabilities always alert)`,
		`  Notifications:  ${channelsText(s)}`,
		`  Texts:          ${textsText(s)}`,
		`  Freshness:      ${s.watch?.freshness ? [s.watch.freshness.preset || 'online', ...(s.watch.freshness.refreshAfter || []).map(v => `--refresh-after ${v}`), ...(s.watch.freshness.maxAge || []).map(v => `--max-age ${v}`)].join(' ') : 'online (the default durations)'}`,
		`  Hosted:         ${s.hosted ? (state.hosted?.projectId ? `project ${state.hosted.name ? `"${state.hosted.name}" ` : ''}${state.hosted.projectId}${state.hosted.attached && !state.hosted.pushedAt ? ' (attached, not sent yet)' : ''}${state.hosted.pushedAt ? `, sent ${when(state.hosted.pushedAt)}` : ''}` : 'not sent yet') + (state.hosted?.error ? ` — last error: ${state.hosted.error}` : '') +
			(state.hosted?.skippedAt ? ` — not updated by the incomplete check of ${when(state.hosted.skippedAt)}` : '') : 'no'}`,
		...(s.hosted && s.hostedExclude ? [`  Not sent:       packages matching /${s.hostedExclude}/`] : []),
		...(kind === 'system' ? [`  Collection:     ${s.sourceType === 'inventory' ? 'the file is read again at each check' : s.watch?.collect === 'on-request' ? 'on request (system watch collect), checks assess the last inventory' : 'at each check'}; reminder after ${s.watch?.maxAgeDays ?? 30} days`] : []),
		`  Last check:     ${lastText(state)}${c?.mode && c.mode !== 'full' ? ` (${c.mode})` : ''}`,
		...(kind === 'system' && state.collection?.collectedAt ? [`  Inventory:      ${require('./watch/alert').collectionText(state.collection)}`] : [])];
	if (c?.failure) lines.push(`  Failure:        ${c.failure}`, ...(c.log ? [`  Log:            ${c.log}`] : []));
	if (state.failures) lines.push(`  Failed checks in a row: ${state.failures}`);
	if (state.lastResult && state.lastResult.at !== c?.at) lines.push(`  Last result:    ${when(state.lastResult.at)}`);
	// The check's one statement (lib/freshness/statement.js): what was checked, when; what was not, where and why.
	if (c && !c.failure && c.verification) for (const l of require('./freshness/statement').statement(c.verification, { context: 'alert' }).lines) lines.push(`  ${l.level === 'warn' ? 'Not checked:   ' : 'Checked:       '} ${l.text}`);
	else {
		if (c && !c.failure && !c.complete) lines.push(`  Partly checked: ${(c.incomplete || []).join('; ')}`, '                  Nothing is announced resolved for what was not checked.');
		if (c && !c.failure && c.notAssessed?.length) lines.push(`  No package checked: ${c.notAssessed.join('; ')}`, '                  An absence of findings proves nothing for them; nothing they held is announced resolved.');
	}
	if (c?.report) lines.push(`  Report:         ${c.report}`);
	const open = Object.values(state.alerted || {}).sort(sortSeverity);
	if (state.lastResult) {
		lines.push('', `Open findings at ${s.level} or above: ${open.length}`);
		for (const f of open.slice(0, 50)) lines.push(`  ${openLine(f)}`);
		if (open.length > 50) lines.push(`  …and ${open.length - 50} more (see the report)`);
	}
	const history = store.readHistory(kind, name), pending = require('./watch/notify').readPending(kind, name);
	if (history.length) lines.push('', `Alerts kept: ${history.length}, the last on ${when(history.at(-1).checkedAt)}: ${require('./watch/alert').subject(history.at(-1), require('./watch/notify').textOptions(s))}`);
	if (pending.length) lines.push(`Alerts waiting for delivery: ${pending.length} (retried at the next check)`);
	log(lines.join('\n'));
}

// ---------------------------------------------------------------- commands

function mergeAlertDefaults(kind) {
	const d = store.readDefaults()[kind];
	return { level: d.level, mail: d.mail, command: d.command, webhook: d.webhook, webhookFormat: d.webhookFormat, hosted: d.hosted, ...(d.hostedExclude ? { hostedExclude: d.hostedExclude } : {}),
		...(d.lang ? { lang: d.lang } : {}), ...(d.reportTemplate ? { reportTemplate: d.reportTemplate } : {}), ...(Object.keys(d.reportVars || {}).length ? { reportVars: d.reportVars } : {}) };
}

// A regular expression the user writes to keep internal package names off the hosted service.
function checkExclude(text) {
	if (typeof text !== 'string' || !text || text.length > 500) throw new Error('--exclude takes a regular expression of 1 to 500 characters');
	try { new RegExp(text); } catch (error) { throw new Error(`--exclude is not a valid regular expression: ${error.message}`); }
	return text;
}

function hostedNotice(warn) {
	warn('Hosted: the service receives the dependency coordinates and versions of a project (private package names included), or the distribution and packages of a system; never source code, paths, hostnames or credentials.');
}

async function runChecks(kind, names, opts, io) {
	const { checkEntry, collectOnly } = require('./watch/check');
	// Each entry on its own: one whose settings cannot be read is said and fails (exit 2); the others are checked.
	let code = 0, selected = [];
	for (const name of selectEntries(kind, names)) {
		let settings;
		try { settings = store.readSettings(kind, name); }
		catch (error) { io.warn(`${name}: not checked: ${error.message}`); code = 2; continue; }
		if (opts.tag?.length && !checkTags(opts.tag).every(tag => (settings.tags || []).includes(tag))) continue;
		selected.push(settings);
	}
	if (opts.tag?.length && !selected.length) { if (!opts.quiet) io.log(`No ${noun(kind)} has the tags ${opts.tag.join(', ')}.`); return code; }
	if (opts.packagesOnly || opts.collectOnly) {
		selected = selected.filter(s => s.sourceType === 'host' && !(opts.collectOnly && s.watch?.collect === 'on-request'));
		if (!selected.length) { if (!opts.quiet) io.log('No watched host ("/"): nothing to do.'); return code; }
	}
	if (!selected.length) { if (!opts.quiet && !code) io.log(`No ${noun(kind)} is watched.`); return code; }
	if (opts.collectOnly) {
		for (const s of selected) {
			let status;
			try { status = await collectOnly(s); } catch (error) { status = { failure: error.message, incomplete: [] }; }
			if (status.failure) { code = 2; io.warn(`${s.name}: collection failed: ${status.failure}`); }
			else if (!opts.quiet) io.log(`${s.name}: collected${status.incomplete.length ? ` (partial: ${status.incomplete.join('; ')})` : ''}`);
		}
		return code;
	}
	if (opts.settle !== undefined) await require('./watch/packages').settle({ quietMs: opts.settle * 1000 });
	const session = require('./watch/hosted').sessionProvider(io.dependencies || {});
	for (const s of selected) {
		if (s.sourceType === 'host' && !isRoot() && entryMode(s, opts) !== 'assess') {
			io.warn(`${s.name}: collecting this host needs root; run the check as root`);
			code = 2; continue;
		}
		const mode = entryMode(s, opts);
		if (!opts.quiet) io.log(`${s.name}: ${({ full: s.kind === 'system' && s.sourceType !== 'inventory' ? 'collecting and checking' : 'checking', assess: 'checking the last collected inventory of', 'packages-only': 'reading the package databases of', collected: 'checking the collected inventory of' })[mode]} ${s.source}…`);
		// checkEntry records what stops it as a failure of the entry; anything else is said here, and the next entry is checked.
		let r;
		try { r = await checkEntry(s, { mode, notify: opts.notify !== false, session, injected: io.injected }); }
		catch (error) { io.warn(`${s.name}: check failed: ${error.message}`); code = 2; continue; }
		code = Math.max(code, reportCheck(r, s, opts, io));
	}
	return code;
}

// full: collect (or read) again; assess: the last collected inventory, against today's advisories.
function entryMode(settings, opts) {
	if (opts.packagesOnly) return 'packages-only';
	if (opts.collectNow || settings.kind !== 'system' || settings.sourceType === 'inventory') return 'full';
	// On request: only `collect` collects; without an inventory yet, the check fails and says so.
	if (settings.watch?.collect === 'on-request') return 'assess';
	return opts.collected && settings.sourceType === 'host' ? 'collected' : 'full';
}

// Prints one check; → its exit code (0 nothing new, 1 alerts, 2 failed, partly checked or undelivered).
function reportCheck(r, settings, opts, io) {
	const { eventLine } = require('./watch/alert');
	let code = 0;
	for (const warning of r.warnings || []) io.warn(`${r.name}: ${warning}`);
	if (r.status === 'busy') { io.warn(`${r.name}: another check is running; skipped`); return 0; }
	if (r.recovered) io.warn(`${r.name}: ${r.recovered}`);
	if (r.status === 'failed') { io.warn(`${r.name}: check failed: ${r.failure}`); code = 2; }
	else if (!r.complete) { if (!r.verification) io.warn(`${r.name}: partly checked: ${r.incomplete.join('; ')}`); code = 2; }
	// A limit (exit code unchanged), but never told clean: what it held is not reported resolved.
	if (r.status !== 'failed' && r.verification) { for (const l of require('./freshness/statement').statement(r.verification, { context: 'alert' }).lines.filter(l => l.level === 'warn')) io.warn(`${r.name}: ${l.text}`); }
	else if (r.status !== 'failed' && r.notAssessed?.length) io.warn(`${r.name}: no package checked: ${r.notAssessed.join('; ')}; nothing they held is announced resolved`);
	const { collectionText } = require('./watch/alert');
	const inventoryLine = settings.kind === 'system' && r.collection?.collectedAt && r.status !== 'failed' ? `  Inventory ${collectionText(r.collection)}.` : null;
	if (inventoryLine && !opts.quiet) io.log(inventoryLine);
	// Once, with the reminder alert: not at every check (cron mails what is written on standard error).
	if (r.stale?.reminded) io.warn(`${r.name}: the inventory assessed is ${r.stale.days} days old (limit ${r.stale.maxAge}): vigievuln system watch collect ${r.name}`);
	if (r.status === 'baseline' && !opts.quiet) {
		const open = Object.keys(store.readState(r.kind, r.name).alerted || {}).length;
		io.log(`${r.name}: baseline recorded, ${count(open, 'open finding')} at ${settings.level} or above. Later checks alert on what changes.`);
	}
	if (r.alert) {
		code = Math.max(code, 1);
		io.log(`${r.name}: ${require('./watch/alert').subject(r.alert, { ascii: require('./ui').asciiSigns() }).replace(/^\[VigieVuln\] [^:]+: /, '')}`);
		if (inventoryLine && opts.quiet) io.log(inventoryLine);
		for (const e of r.alert.events) io.log(eventLine(e, { ascii: require('./ui').asciiSigns() }).split('\n').map(l => '  ' + l).join('\n'));
	} else if (r.status === 'checked' && !opts.quiet) io.log(`${r.name}: nothing new at ${settings.level} or above.`);
	if (opts.collectNow && r.status === 'checked') {
		// After an update: what it resolved and what is still open, in a few lines.
		const resolved = (r.events || []).filter(e => e.type === 'resolved').length;
		const open = Object.values(store.readState(r.kind, r.name).alerted || {}).sort(sortSeverity);
		io.log(`  Resolved: ${resolved}${!r.complete && open.length ? ' (incomplete check: nothing can be confirmed resolved)' : ''}. Still open at ${settings.level} or above: ${open.length}`);
		for (const f of open.slice(0, 20)) io.log(`    ${openLine(f)}`);
		if (open.length > 20) io.log(`    …and ${open.length - 20} more: ${prefix(r.kind)} show ${r.name}`);
	}
	if (r.report && !opts.quiet) io.log(`  Report: ${r.report}`);
	for (const d of r.deliveries.delivered) if (!opts.quiet) io.log(`  Sent: ${d.channel}`);
	for (const d of r.deliveries.failed) { io.warn(`${r.name}: not delivered (${d.channel}): ${d.error}; retried at the next check`); code = 2; }
	const waiting = (r.deliveries.deferred || []).filter(d => !r.deliveries.failed.some(f => f.channel === d.channel));
	if (waiting.length) io.warn(`${r.name}: ${count(waiting.length, 'alert delivery', 'alert deliveries')} wait for the next check (at most ${require('./watch/notify').MAX_SENDS_PER_DELIVERY} per check, oldest first)`);
	const held = (r.deliveries.deferred || []).length - waiting.length;
	if (held) io.warn(`${r.name}: ${count(held, 'more alert delivery', 'more alert deliveries')} to a channel that failed in this check ${held === 1 ? 'waits' : 'wait'} for the next check`);
	if (r.deliveries.busy && !opts.quiet) io.log('  Alerts are being delivered by another check.');
	if (r.deliveries.dropped) io.warn(`${r.name}: ${count(r.deliveries.dropped, 'alert')} undelivered for ${require('./watch/notify').PENDING_DAYS} days ${r.deliveries.dropped === 1 ? 'was' : 'were'} dropped`);
	if (r.hosted?.error) { io.warn(`${r.name}: hosted copy not updated: ${r.hosted.error}`); code = 2; }
	else if (r.hosted?.skipped) io.warn(`${r.name}: hosted copy not updated: ${r.hosted.skipped}`);
	else if (r.hosted?.created) {
		const plain = `${noun(r.kind)} ${r.name}`;
		io.log(`  Hosted project created: "${r.hosted.name}" (${r.hosted.projectId})${r.hosted.name !== plain ? `; the account already has a project named "${plain}", from another machine or entry` : ''}.`);
	} else if (r.hosted?.pushed && !opts.quiet) io.log('  Hosted copy updated.');
	// A limit of the hosted copy, the same at every check: not under --quiet (alerts and failures only).
	if (!opts.quiet) for (const item of r.hosted?.leftOut || []) io.warn(`${r.name}: not sent to the hosted service: ${item.target}: ${item.count ? count(item.count, 'package') + ', ' : ''}${item.reason}`);
	return code;
}

function scheduleCommand(kind, every, opts, io) {
	const schedule = require('./watch/schedule');
	const key = kind;
	if (every === undefined) {
		const item = schedule.readRecord()[key];
		io.log(item ? `Installed (${item.scope} units, ${item.at}): ${item.files.join(', ')}` : `No schedule installed. Example: ${prefix(kind)} schedule ${kind === 'system' ? '1d' : '6h'}`);
		return 0;
	}
	if (every === 'off') {
		const removed = schedule.uninstall(key);
		io.log(removed ? `Removed: ${removed.files.join(', ')}` : 'No schedule was installed by vigievuln.');
		return 0;
	}
	const unsupported = schedule.unsupportedHere(kind);
	if (unsupported) throw new Error(unsupported);
	const generated = schedule.units(kind, every);
	// Projects need no root, and their scans are not run as root: user units, installed by their user.
	if (kind === 'project' && isRoot() && !opts.print)
		throw new Error('project checks are not scheduled as root: run vigievuln watch schedule as the user who watches the projects (--print shows the user units)');
	// Where the units will look for the entries, and, as root, what they would run (lib/watch/schedule.js).
	const problems = schedule.scheduleProblems(kind, generated.scope);
	if (opts.print) for (const line of [...problems.errors, ...problems.warnings]) io.log(`# ${line}`);
	else {
		if (problems.errors.length) throw new Error(`${problems.errors.join('; ')}. Nothing installed (--print shows the units).`);
		for (const line of problems.warnings) io.warn(line);
	}
	if (opts.print || !schedule.hasSystemd(generated.scope)) {
		// Without systemd, cron is the only way: an interval it cannot keep is refused, never rounded.
		const none = generated.scope === 'user' ? 'no systemd user manager answers here' : 'this machine does not run systemd';
		if (!opts.print && !generated.cron) throw new Error(`${none}, and ${generated.interval.cronError}: nothing installed`);
		if (!opts.print) io.log(`${none[0].toUpperCase() + none.slice(1)}: nothing installed. Units and a crontab line to use:\n`);
		io.log(schedule.render(generated.files));
		if (!generated.cron) io.log(`# crontab: ${generated.interval.cronError}`);
		else io.log(`# crontab${generated.scope === 'system' ? ' of root' : ''} (crontab -e)${generated.interval.cronNote ? `: ${generated.interval.cronNote}` : ''}\n${generated.cron}`);
		if (kind === 'system' && generated.scope === 'system') io.log('# With cron, the collection and the check run in one process, with the network.');
		return 0;
	}
	try {
		const files = schedule.install(key, { scope: generated.scope, files: generated.files, enable: generated.timer, every: generated.interval.text });
		io.log(`Installed and started ${generated.timer} (every ${generated.interval.text}): ${files.join(', ')}`);
		if (generated.scope === 'user') io.log(`So that the checks also run when you are not logged in: loginctl enable-linger ${require('node:os').userInfo().username}`);
		io.log(`Follow: ${generated.scope === 'user' ? 'systemctl --user' : 'systemctl'} list-timers ${generated.timer}; journalctl ${generated.scope === 'user' ? '--user ' : ''}-u ${generated.timer.replace('.timer', '.service')}`);
	} catch (error) {
		throw new Error(`installing the systemd units failed (${String(error.stderr || error.message).trim().split('\n')[0]}); print them with --print`);
	}
	return 0;
}

function hooksCommand(state, opts, io) {
	const schedule = require('./watch/schedule');
	if (state === undefined) {
		const item = schedule.readRecord().hooks;
		io.log(item ? `On (${item.at}): ${item.files.join(', ')}` : 'Off. Turn on with: sudo vigievuln system watch hooks on');
		return 0;
	}
	if (state === 'off') {
		const removed = schedule.uninstall('hooks');
		io.log(removed ? `Removed: ${removed.files.join(', ')}` : 'No package hook was installed by vigievuln.');
		return 0;
	}
	if (state !== 'on') throw new Error('hooks expects on or off');
	if (!store.list('system').some(name => store.readSettings('system', name).sourceType === 'host'))
		throw new Error('no watched host: first sudo vigievuln system watch add <name> /');
	const systemd = schedule.hasSystemd('system');
	if (opts.print || !systemd) {
		if (!opts.print) io.log('This machine does not run systemd: nothing installed. The package managers\' own hooks to use:\n');
		if (systemd || opts.print) { try { io.log(schedule.render(schedule.hookUnits().files)); } catch (error) { io.log(`# ${error.message}`); } }
		io.log(schedule.packageManagerHooks());
		return 0;
	}
	if (!isRoot()) throw new Error('package hooks watch the system\'s package databases: run as root');
	const problems = schedule.scheduleProblems('system', 'system');
	if (problems.errors.length) throw new Error(`${problems.errors.join('; ')}. Nothing installed (--print shows the units).`);
	const generated = schedule.hookUnits();
	const files = schedule.install('hooks', { scope: 'system', files: generated.files, enable: generated.path });
	io.log(`On: a change of ${generated.databases.join(', ')} triggers a check of the package databases a minute after the last change.\n${files.join(', ')}`);
	io.log('Full collections (binaries, applications, images) stay on the schedule: system watch schedule <every>.');
	return 0;
}

function defaultsCommand(kind, opts, io) {
	const values = alertSettings(opts);
	const stored = store.readDefaults().stored;
	const changed = Object.keys(values).length || opts.sendmail !== undefined || opts.mailFrom !== undefined || opts.statusTitle !== undefined;
	if (changed) {
		stored[kind] = checkTemplateSettings({ ...(stored[kind] || {}), ...values });
		if (opts.sendmail !== undefined) {
			if (opts.sendmail === false || opts.sendmail === '') delete stored.sendmail;
			else { stored.sendmail = path.resolve(opts.sendmail); if (!fs.existsSync(stored.sendmail)) io.warn(`warning: ${stored.sendmail} does not exist yet; e-mails fail until it does`); }
		}
		if (opts.mailFrom !== undefined) {
			if (opts.mailFrom === false) delete stored.mailFrom;
			else stored.mailFrom = require('./watch/notify').checkMail(opts.mailFrom);
		}
		if (opts.statusTitle !== undefined) {
			if (opts.statusTitle === false) delete stored.statusTitle;
			else if (typeof opts.statusTitle !== 'string' || !opts.statusTitle.trim() || opts.statusTitle.length > 80 || /[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/.test(opts.statusTitle))
				throw new Error('--status-title takes 1 to 80 characters, without control characters');
			else stored.statusTitle = opts.statusTitle.trim();
		}
		store.writeDefaults(stored);
		if (values.hosted) hostedNotice(io.warn);
	}
	const d = store.readDefaults(), a = d[kind];
	io.log([`Defaults for new ${noun(kind)} entries${changed ? ' (saved)' : ''}:`,
		`  Alert level:    ${a.level}`, `  Notifications:  ${channelsText(a)}`, `  Texts:          ${textsText(a)}`, `  Hosted:         ${a.hosted ? 'yes' : 'no'}${a.hostedExclude ? `, packages matching /${a.hostedExclude}/ not sent` : ''}`,
		'Every entry:', `  Sendmail:       ${d.sendmail}${fs.existsSync(d.sendmail) ? '' : ' (not found: e-mails cannot be sent)'}`, `  Sender:         ${d.mailFrom || 'chosen by the sendmail program'}`,
		`  Status title:   ${d.statusTitle || `${require('node:os').hostname()} (the host name)`}`,
		...(changed ? [] : [`Existing entries keep their own options: ${prefix(kind)} update <name> …`])].join('\n'));
	return 0;
}

const EXAMPLES = {
	project: `
Examples:
  vigievuln watch add shop ./shop --mail ops@example.org        first check now (the baseline), alerts at high and above
  vigievuln watch add api ~/src/api --level critical --webhook https://ntfy.sh/my-topic --webhook-format ntfy
  vigievuln watch schedule 6h                                    check every 6 hours (systemd user timer)
  vigievuln watch check                                          check everything now
  vigievuln watch update shop --level medium --no-mail --command /usr/local/bin/page-oncall
  vigievuln watch defaults --mail ops@example.org --sendmail /usr/bin/msmtp

A check runs a normal scan with the entry's options and compares it with the previous one.
Alerts: a new finding at or above the level, one that became worse (higher severity, known
exploited), a fix published for an open finding, and a finding resolved (only when both
checks were complete). Exit codes of check: 0 nothing new, 1 alerts, 2 a check failed, was
incomplete, or an alert could not be delivered. Guide: docs/USAGE.md, "Watch".`,
	system: `
Examples:
  sudo vigievuln system watch add prod-1 / --mail ops@example.org   this host, collected at each check
  vigievuln system watch add db inventory.json                       an inventory written by system collect
  vigievuln system watch add edge nginx:1.27 --level critical        an image, acquired again at each check
  sudo vigievuln system watch schedule 1d                            daily: collection without network, then the check
  sudo vigievuln system watch hooks on                               also check after each package installation

Same alerts and exit codes as vigievuln watch. Guide: docs/USAGE.md, "Watch".`,
};

function buildProgram(kind, io) {
	const program = new Command(prefix(kind))
		.description(kind === 'system'
			? 'Keep named systems under watch (this host, inventories, images) and alert when their vulnerabilities change.'
			: 'Keep named projects under watch and alert when their vulnerabilities change.')
		.usage('<command> [options]')
		.showHelpAfterError()
		.configureOutput({ writeOut: s => io.out(s), writeErr: s => io.err(s) })
		.addHelpText('after', EXAMPLES[kind]);
	let code = 0;
	const set = value => { code = value; };
	const what = kind === 'system' ? '<source>' : '<dir>';

	selectorOption(program.command('list').description(`list the ${noun(kind)}s under watch: tags, level, notifications, last check, open findings`)
		.argument('[name...]', 'the entries to list (default: all)'), 'list')
		.action((names, opts) => printList(kind, selectEntries(kind, names, opts.tag), io.log, opts.tag));

	const add = program.command('add').description(`start watching a ${noun(kind)}; its first check runs now and only records the baseline`)
		.argument('<name>', 'a short name: lowercase letters, digits, ".", "_", "-"')
		.argument(what, kind === 'system' ? '"/" (this host, needs root), an inventory file from system collect, or an image reference or archive' : 'the project directory');
	watchOptions(add, kind);
	alertOptions(add);
	tagOptions(add);
	add.optionsGroup('Options:').option('--no-check', 'do not run the first check now (the next check records the baseline)')
		.addHelpText('after', EXAMPLES[kind].split('\n').filter(l => / add /.test(l)).length ? '\nExamples:\n' + EXAMPLES[kind].split('\n').filter(l => / add /.test(l)).join('\n') : '')
		.action(async (name, source, opts) => {
			store.checkName(name);
			if (store.exists(kind, name)) throw new Error(`"${name}" is already watched; change it with ${prefix(kind)} update ${name}`);
			const watch = watchSettings(kind, opts, kind === 'project' ? { excludePath: [], ignoreTest: false } : { excludePath: [], images: false, collect: 'each-check', maxAgeDays: 30 });
			const src = kind === 'system' ? systemSource(source, watch) : projectSource(source);
			const settings = checkTemplateSettings({ name, kind, id: store.newEntryId(), ...src, tags: checkTags(opts.tag || []), watch, ...mergeAlertDefaults(kind), ...alertSettings(opts), createdAt: new Date().toISOString() });
			store.writeSettings(kind, name, settings);
			io.log(`Watching ${noun(kind)} ${name}: ${settings.source}. Alerts at ${settings.level} or above: ${channelsText(settings)}${settings.hosted ? '; hosted copy' : ''}.`);
			if (settings.hosted) hostedNotice(io.warn);
			if (opts.check === false) { io.log(`The first check (${prefix(kind)} check ${name}) records the baseline.`); return; }
			// The first check of an entry collected on request collects: there is nothing to assess yet.
		set(await runChecks(kind, [name], { collectNow: settings.watch?.collect === 'on-request' }, io) === 2 ? 2 : 0);
			if (!store.readState(kind, name).lastResult) io.warn(`${name} is watched, but its baseline is not recorded yet: the next check records it.`);
		});

	const update = program.command('update').description('change the options given; the others keep their value')
		.argument('<name>', `the ${noun(kind)} to change`);
	watchOptions(update, kind, { negations: true });
	alertOptions(update, { negations: true });
	update.option('--hosted-project <id>', 'send to this existing hosted project (its id, from vigievuln project status) instead of the one the entry created; implies --hosted');
	tagOptions(update, { update: true });
	// Under the entry's lock (V4): a running check would otherwise write its state over the change.
	update.action((name, opts) => store.withLock(kind, store.checkName(name), () => updateEntry(name, opts)));
	async function updateEntry(name, opts) {
		const settings = store.readSettings(kind, store.checkName(name));
		const changes = { ...alertSettings(opts) };
		if (opts.hostedProject !== undefined) {
			if (!require('./watch/hosted').UUID.test(opts.hostedProject)) throw new Error('--hosted-project takes the id of a hosted project (xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx)');
			if (opts.hosted === false) throw new Error('--hosted-project and --no-hosted contradict each other');
			changes.hosted = true;
			// Attached on purpose: the next complete check sends to it (hosted.js never adopts a project by its name).
			const state = store.readState(kind, name), before = state.hosted?.projectId;
			if (before?.toLowerCase() !== opts.hostedProject.toLowerCase()) {
				state.hosted = { projectId: opts.hostedProject.toLowerCase(), attached: true, attachedAt: new Date().toISOString() };
				store.writeState(kind, name, state);
				io.log(`${name} is attached to the hosted project ${state.hosted.projectId}: the next complete check sends it there.`);
				if (before) io.warn(`The hosted project ${before} stays on the service; remove it there if it is no longer wanted.`);
			}
		}
		const watch = watchSettings(kind, opts, settings.watch);
		if (kind === 'system' && watch.images && settings.sourceType !== 'host') throw new Error('--images applies to this host ("/") only');
		if (kind === 'system' && watch.excludePath?.length && !['host', 'path'].includes(settings.sourceType)) throw new Error('--exclude-path applies to this host or a directory');
		if (kind === 'system' && watch.collect === 'on-request' && settings.sourceType === 'inventory') throw new Error('an inventory file is read again at each check: write it again with system collect to refresh it');
		let tags = opts.tag ? checkTags(opts.tag) : settings.tags || [];
		if (opts.addTag) tags = checkTags([...tags, ...opts.addTag]);
		if (opts.removeTag) { const gone = checkTags(opts.removeTag); tags = tags.filter(tag => !gone.includes(tag)); }
		const next = checkTemplateSettings({ ...settings, ...changes, tags, watch });
		if (JSON.stringify(next) === JSON.stringify(settings)) { if (opts.hostedProject === undefined) io.log(`Nothing changed for ${name}.`); return; }
		if (changes.level && changes.level !== settings.level) {
			// The open findings now at the level are known: they do not alert as new at the next check.
			const state = store.readState(kind, name), last = require('./watch/runner').readFindings(path.join(store.dataDir(kind, name, state), 'findings.json'));
			if (last && state.lastResult) {
				const { compareChecks, openFindings, migrateFollowedKeys } = require('./watch/compare');
				const baseline = compareChecks({ current: last, level: changes.level, baseline: true }).alerted, present = openFindings(last).present;
				const before = migrateFollowedKeys(state.alerted || {}, [last]).alerted, added = Object.keys(baseline).filter(key => !before[key]).length;
				state.alerted = { ...Object.fromEntries(Object.entries(before).filter(([key]) => !present.has(key))), ...baseline };
				store.writeState(kind, name, state);
				if (added) io.log(`${count(added, 'open finding')} of the last check now at ${changes.level} or above ${added === 1 ? 'was' : 'were'} recorded as known: ${added === 1 ? 'it does' : 'they do'} not alert as new (${prefix(kind)} show ${name}).`);
			}
		}
		store.writeSettings(kind, name, { ...next, updatedAt: new Date().toISOString() });
		if (changes.hosted && !settings.hosted) hostedNotice(io.warn);
		if (changes.hosted === false && settings.hosted) io.warn(`The hosted copy stays on the service; remove it there, or with ${prefix(kind)} rm ${name} --delete-hosted.`);
		io.log(`Updated ${name}. Alerts at ${next.level} or above: ${channelsText(next)}${next.hosted ? '; hosted copy' : ''}.`);
	}

	selectorOption(program.command('rm').description(`stop watching ${noun(kind)}s and delete their local state`)
		.argument('[name...]', `the ${noun(kind)}s to forget`), 'forget')
		.option('--delete-hosted', 'also delete their copy on the hosted service (kept otherwise)')
		.action(async (names, opts) => {
			if (!names.length && !opts.tag?.length) throw new Error('name the entries to forget, or select them with --tag');
			const selected = selectEntries(kind, names, opts.tag);
			if (!selected.length) { io.log(`No ${noun(kind)} has the tags ${opts.tag.join(', ')}.`); return; }
			for (const name of selected) await store.withLock(kind, store.checkName(name), () => forget(name, opts));
		});
	async function forget(name, opts) {
			const settings = store.readSettings(kind, store.checkName(name)), state = store.readState(kind, name);
			if (opts.deleteHosted) {
				if (!state.hosted?.projectId) io.warn(`${name} has no hosted copy to delete.`);
				else { await require('./watch/hosted').deleteHosted(state.hosted.projectId, { service: settings.hostedService, session: require('./watch/hosted').sessionProvider(io.dependencies || {}) }); io.log(`Hosted project ${state.hosted.projectId} deleted.`); }
			} else if (state.hosted?.projectId) io.log(`The hosted project ${state.hosted.projectId} stays on the service (delete it with --delete-hosted).`);
			store.remove(kind, name);
			io.log(`${name} is no longer watched (${settings.source}).`);
			if (!store.list(kind).length && require('./watch/schedule').readRecord()[kind]) io.log(`Nothing is watched any more; the schedule still runs: ${prefix(kind)} schedule off`);
	}

	const check = selectorOption(program.command('check').description('check now: scan, compare with the last check, alert on what changed')
		.argument('[name...]', 'the entries to check (default: all)'), 'check')
		.option('--quiet', 'print only alerts and failures (under cron, MAILTO then sends mail only when there is something to say)')
		.option('--no-notify', 'compare and record, send nothing')
		.addOption(new Option('--packages-only', 'hosts: read only the package databases (the package hooks use it)').hideHelp(kind !== 'system'))
		.addOption(new Option('--settle <seconds>', 'first wait until the package databases have been quiet this long').argParser(v => { const n = Number(v); if (!Number.isInteger(n) || n < 0 || n > 3600) throw new Error('--settle takes 0 to 3600 seconds'); return n; }).hideHelp())
		.addOption(new Option('--collected', 'hosts: use the inventory the collection unit wrote').hideHelp())
		.addOption(new Option('--collect-only', 'hosts: collect only, for the scheduled collection unit').hideHelp())
		.addHelpText('after', '\nExit codes: 0 nothing new, 1 alerts emitted, 2 a check failed or was incomplete, or an alert could not be delivered (retried at the next check).')
		.action(async (names, opts) => {
			if (kind !== 'system' && (opts.packagesOnly || opts.collected || opts.collectOnly)) throw new Error('--packages-only, --collected and --collect-only apply to system watch');
			set(await runChecks(kind, names, opts, io));
		});
	void check;

	if (kind === 'system') selectorOption(program.command('collect').description('collect again now (after an update), then check: confirms what is resolved, lists what is still open')
		.argument('[name...]', 'the systems to collect again'), 'collect')
		.option('--quiet', 'print only alerts and failures')
		.option('--no-notify', 'compare and record, send nothing')
		.addHelpText('after', '\nRun it after updating a system. Exit codes as for check: 0 nothing new, 1 alerts (a resolved finding is one), 2 failed or incomplete.')
		.action(async (names, opts) => {
			if (!names.length && !opts.tag?.length) throw new Error('name the systems to collect again, or select them with --tag');
			set(await runChecks(kind, names, { ...opts, collectNow: true }, io));
		});

	selectorOption(program.command('show').description('show the last check: date, completeness, open findings at or above the level, report')
		.argument('[name...]', 'the entries to show'), 'show')
		.action((names, opts) => {
			if (!names.length && !opts.tag?.length) throw new Error('name the entries to show, or select them with --tag');
			const selected = selectEntries(kind, names, opts.tag);
			if (!selected.length) io.log(`No ${noun(kind)} has the tags ${opts.tag.join(', ')}.`);
			selected.forEach((name, i) => { if (i) io.log(''); printShow(kind, name, io.log); });
		});

	program.command('schedule').description('check periodically (systemd timer), or stop; without an argument, show what is installed')
		.argument('[every]', 'an interval like 30m, 6h or 1d, or off')
		.option('--print', 'print the systemd units and a crontab line instead of installing')
		.addHelpText('after', kind === 'system'
			? '\nAs root: system units; the collection of this host runs in its own unit without network\n(PrivateNetwork=yes) and with a read-only view of the system, then the check runs.\nAs a user: user units. Without systemd: printed, with a crontab line.'
			: '\nInstalls systemd user units (vigievuln-watch.service and .timer), as the user who watches the\nprojects: never as root, a project scan needs no root. For checks while you are not logged in:\nloginctl enable-linger $USER. Without a systemd user manager: printed, with a crontab line.')
		.action((every, opts) => set(scheduleCommand(kind, every, opts, io)));

	const defaults = program.command('defaults').description('set the alert options given to new entries; without options, print them');
	alertOptions(defaults, { negations: true, defaults: true });
	defaults.optionsGroup('Every entry:')
		.option('--sendmail <program>', 'the sendmail-compatible program that sends e-mails (default: /usr/sbin/sendmail)')
		.option('--mail-from <address>', 'the sender address of the e-mails')
		.option('--no-mail-from', 'let the sendmail program choose the sender')
		.option('--status-title <text>', 'the name of this machine in status.json and on the status page (default: its host name)')
		.option('--no-status-title', 'name this machine by its host name again')
		.action(opts => set(defaultsCommand(kind, opts, io)));

	if (kind === 'system') program.command('hooks').description('check this host after each package installation or upgrade (systemd path unit)')
		.argument('[state]', 'on or off; without an argument, show whether it is on')
		.option('--print', 'print the units and the apt, dnf and apk hooks instead of installing')
		.addHelpText('after', '\nOnly the package databases are read again, a minute after the last change; binaries,\napplications and images keep their last full collection until the next scheduled check.')
		.action((state, opts) => set(hooksCommand(state, opts, io)));

	program.command('serve').description('serve the read-only status page of this machine (every project and system watched), or write it as files')
		.option('--host <address>', 'address to listen on (default: 127.0.0.1, this machine only)')
		.option('--port <port>', `port to listen on (default: ${require('./watch/serve').DEFAULT_PORT})`, v => { const n = Number(v); if (!Number.isInteger(n) || n < 0 || n > 65535) throw new Error('--port takes 0 to 65535'); return n; })
		.option('--write <dir>', 'write status.html, status.json and the fleet pages into this directory, then stop')
		.addOption(new Option('--lang <language>', 'language of the pages').choices(['en', 'fr']).default('en'))
		.option('--report-template <dir|name>', 'report template of the pages (tokens, logo, texts)')
		.option('--report-var <key=value...>', 'a variable of the template')
		.option('--title <text>', 'name of this machine on the page (default: watch defaults --status-title, else its host name)')
		.option('--refresh <seconds>', 'how often the page reads status.json again (15 to 3600, default 60)', v => { const n = Number(v); if (!Number.isInteger(n) || n < 15 || n > 3600) throw new Error('--refresh takes 15 to 3600 seconds'); return n; })
		.addHelpText('after', '\nPages: /status.html (also /), /status.json, /fleet.html (systems that share tags). GET and HEAD only:\nnothing can be changed from the page. On another address than the loopback, anyone who reaches it\nreads the names, sources and findings of the entries.')
		.action(async opts => {
			const { serve, writePages, isLoopback } = require('./watch/serve');
			const vars = Object.fromEntries((opts.reportVar || []).map(pair => { const i = pair.indexOf('='); if (i < 1) throw new Error('--report-var takes key=value'); return [pair.slice(0, i), pair.slice(i + 1)]; }));
			const options = { lang: opts.lang, template: opts.reportTemplate, vars, title: opts.title, refreshSeconds: opts.refresh, host: opts.host, port: opts.port };
			if (opts.write) { for (const file of writePages(path.resolve(opts.write), options)) io.log(`Written: ${file}`); return; }
			if (opts.host && !isLoopback(opts.host)) io.warn(`warning: listening on ${opts.host}: every machine that reaches it can read the status of the entries (names, sources, findings). There is no authentication; put it behind a proxy that has one, or keep the default 127.0.0.1.`);
			const running = await serve({ ...options, onError: error => io.warn(`status page: ${error.message}`) });
			io.log(`Status page: ${running.url}status.html (read-only; Ctrl+C stops it)`);
			await (io.untilStopped || (() => new Promise(resolve => { const stop = () => { process.off('SIGINT', stop); process.off('SIGTERM', stop); resolve(); }; process.on('SIGINT', stop); process.on('SIGTERM', stop); })))(running);
			await running.close();
		});

	for (const sub of program.commands) sub.configureOutput({ writeOut: s => io.out(s), writeErr: s => io.err(s) }).showHelpAfterError();
	// The aggregated status (lib/watch/status.js) follows every change of the entries.
	for (const sub of program.commands) if (['add', 'update', 'rm', 'schedule', 'hooks', 'defaults'].includes(sub.name())) sub.hook('postAction', () => require('./watch/status').writeStatus());
	program.exitOverride(); for (const sub of program.commands) sub.exitOverride();
	return { program, code: () => code };
}

/** → exit code. io: { log, warn, out, err, dependencies, injected } (defaults: the console). */
async function run(kind, args, io = {}) {
	io = { log: console.log, warn: console.error, out: s => process.stdout.write(s), err: s => process.stderr.write(s), ...io };
	const { program, code } = buildProgram(kind, io);
	if (!args.length) { program.outputHelp(); return 0; }
	// The form of 1.5 (`watch <dir> --name <n>`): a directory where a command is expected gets the new form.
	const first = args[0];
	if (first && !first.startsWith('-') && !program.commands.some(c => c.name() === first || c.aliases().includes(first)) && (/[/\\.]/.test(first) || require('node:fs').existsSync(first))) {
		const name = args.includes('--name') ? args[args.indexOf('--name') + 1] : '<name>';
		io.warn(`error: unknown command '${first}'. Watching takes a name now: vigievuln ${kind === 'system' ? 'system ' : ''}watch add ${name || '<name>'} ${first} (see vigievuln ${kind === 'system' ? 'system ' : ''}watch --help)`);
		return 2;
	}
	// What the state files said while being read (a damaged file set aside), when no check printed it.
	const said = () => { for (const warning of store.takeWarnings()) io.warn(`warning: ${warning}`); };
	try { await program.parseAsync(args, { from: 'user' }); }
	catch (error) {
		said();
		if (['commander.helpDisplayed', 'commander.help', 'commander.version'].includes(error.code)) return 0;
		if (error.code?.startsWith?.('commander.')) return 2;
		io.warn(`❌  ${error.message}`);
		return 2;
	}
	said();
	return code();
}

module.exports = { run, buildProgram, systemSource, projectSource, reportCheck, resolveProgram };
