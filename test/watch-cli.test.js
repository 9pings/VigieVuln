'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawnSync } = require('node:child_process');
const CLI = path.join(__dirname, '../vigievuln.js');
const { configDirOf } = require('./helpers/home-dirs');
// The programs some tests give the mail and command channels are /bin/sh scripts: Windows does not start
// them without a shell (and VigieVuln never uses one), so those tests run where a script is a program.
const shellPrograms = { skip: process.platform === 'win32' && 'the test programs are /bin/sh scripts, which Windows does not start without a shell' };

// An isolated home with a Debian root, its inventory, and an offline advisory cache that
// knows one vulnerability of the package "specimen" (lib/system-inventory import).
async function fixture(t) {
	const home = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-watch-cli-'));
	t.after(() => { require('../lib/cache/db').closeCacheDbs(); fs.rmSync(home, { recursive: true, force: true }); });
	const root = path.join(home, 'root'), cache = path.join(home, 'cache');
	fs.mkdirSync(path.join(root, 'etc'), { recursive: true }); fs.mkdirSync(path.join(root, 'var/lib/dpkg'), { recursive: true });
	fs.writeFileSync(path.join(root, 'etc/os-release'), 'ID=debian\nVERSION_ID=12\nVERSION_CODENAME=bookworm\n');
	const packages = version => fs.writeFileSync(path.join(root, 'var/lib/dpkg/status'), `Package: specimen\nStatus: install ok installed\nVersion: ${version}\nArchitecture: amd64\nSource: specimen-src (${version})\n\n`);
	packages('1.0-1');
	const env = { ...process.env, HOME: home, USERPROFILE: home, NO_COLOR: '1', FORCE_COLOR: '0', FAD_CHECKER_ENV: '',
		// Quoted: VIGIEVULN_ENV is split like a shell line, where a backslash escapes (a Windows path).
		VIGIEVULN_ENV: `--offline --no-distro-advisories --no-gcve --cache-dir '${cache}'`, HTTP_PROXY: 'http://127.0.0.1:9', HTTPS_PROXY: 'http://127.0.0.1:9' };
	const run = (args, extra = {}) => spawnSync(process.execPath, [CLI, ...args], { cwd: home, encoding: 'utf8', timeout: 120000, env: { ...env, ...extra } });
	const seed = async fixed => {
		const store = require('../lib/advisories/store').openAdvisoryStore({ cacheDir: cache });
		store.commit({ coverages: [{ source: 'cveproject', ecosystem: '*', complete: true, fetchedAt: Date.now() }] }); store.close();
		// A saved CISA KEV catalogue (empty): offline, the exploitation of the CVE found is checked (lib/freshness/requirements.js).
		require('../lib/cache/repository').createCacheRepository(cache).put('catalogue', 'kev', { _fetchedAt: Date.now(), body: require('../lib/providers/kev/enrich').indexKevCatalog({ vulnerabilities: [] }) });
		await require('../lib/system-inventory').importSystemAdvisories([{ id: 'DEBIAN-CVE-2026-0001', aliases: ['CVE-2026-0001'],
			severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' }],
			affected: [{ package: { ecosystem: 'Debian:12', name: 'specimen-src' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, ...(fixed ? [{ fixed: '1.0-2' }] : [])] }] }] }],
		{ cacheDir: cache, distribution: { id: 'debian', versionId: '12' }, complete: true });
		require('../lib/cache/db').closeCacheDbs();
	};
	const inventory = path.join(home, 'inventory.json');
	const collect = () => assert.equal(run(['system', 'collect', root, '-o', inventory]).status, 0);
	const program = (name, body) => { const file = path.join(home, name); fs.writeFileSync(file, `#!/bin/sh\n${body}\n`, { mode: 0o755 }); return file; };
	// The watch directory of this home: watch/ of the configuration directory of the platform (lib/cache/directory.js).
	const watchDir = path.join(configDirOf(home), 'watch');
	const entry = (kind, name) => path.join(watchDir, kind, name);
	await seed(false); collect();
	return { home, root, cache, run, seed, collect, packages, inventory, program, entry, watchDir };
}
const out = r => `${r.stdout}\n${r.stderr}`;

test('system watch: baseline, fix available, resolved; mail and command receive the alert; tags select', shellPrograms, async t => {
	const f = await fixture(t);
	const mail = path.join(f.home, 'mail.txt'), got = path.join(f.home, 'alert.json');
	const sendmail = f.program('sendmail', `printf '%s\\n' "$*" > ${mail}; cat >> ${mail}`);
	const command = f.program('hook', `echo "$VIGIEVULN_WATCH_NAME $VIGIEVULN_WATCH_ALERTS $VIGIEVULN_WATCH_MAX_SEVERITY" > ${got}.env; cat > ${got}`);
	assert.equal(f.run(['system', 'watch', 'defaults', '--sendmail', sendmail, '--mail-from', 'vigie@example.org']).status, 0);
	let r = f.run(['system', 'watch', 'add', 'db', f.inventory, '--mail', 'ops@example.org', '--command', command, '--tag', 'prod', 'db']);
	assert.equal(r.status, 0, out(r));
	assert.match(r.stdout, /db: baseline recorded, 1 open finding at high or above/);
	assert.match(r.stdout, /Inventory collected \d{4}-\d\d-\d\d \d\d:\d\d UTC, today/);
	assert.ok(!fs.existsSync(mail), 'the baseline alerts nobody');
	r = f.run(['system', 'watch', 'list']);
	assert.match(r.stdout, /^NAME\s+TAGS\s+SOURCE/); assert.match(r.stdout, /db\s+db,prod\s/);
	assert.match(f.run(['system', 'watch', 'list', '--tag', 'nope']).stdout, /No system has the tags nope/);
	assert.match(f.run(['system', 'watch', 'show', '--tag', 'prod']).stdout, /CRITICAL CVE-2026-0001\s+specimen\s+no published fix/);

	r = f.run(['system', 'watch', 'check']);
	assert.equal(r.status, 0, out(r)); assert.match(r.stdout, /nothing new at high or above/);

	await f.seed(true);
	r = f.run(['system', 'watch', 'check', '--tag', 'prod']);
	assert.equal(r.status, 1, out(r));
	assert.match(r.stdout, /Fix available: CVE-2026-0001 — (?:\u{1F4A3}|\[CRIT\]) Critical 9\.8\n\s+specimen 1\.0-1 \(deb · debian 12\)\n\s+Fixed in: 1\.0-2/u);
	const alert = JSON.parse(fs.readFileSync(got, 'utf8'));
	assert.equal(alert.schema, 'vigievuln-watch-alert/1');
	assert.deepEqual(alert.events.map(e => [e.entry, e.type, e.id, e.fixedIn, e.previous.fixedIn]), [['db', 'fix-available', 'CVE-2026-0001', '1.0-2', null]]);
	assert.deepEqual(alert.entry.tags, ['db', 'prod']); assert.ok(alert.collection.collectedAt);
	assert.equal(fs.readFileSync(`${got}.env`, 'utf8'), 'db 1 CRITICAL\n');
	const message = fs.readFileSync(mail, 'utf8');
	assert.match(message, /^-i -f vigie@example.org -- ops@example.org\n/);
	const subject = /\nSubject: ([^\r\n]+)\r\n/.exec(message)[1];
	assert.equal(require('../lib/reports/text').decodeHeader(subject), '[VigieVuln] db: 1 alert (\u{1F4A3} 1 critical)');

	f.packages('1.0-2'); f.collect();
	r = f.run(['system', 'watch', 'check', 'db', '--quiet']);
	assert.equal(r.status, 1, out(r));
	assert.match(r.stdout, /^db: 1 resolved\n  Inventory collected .*, today\.\n\s+- Resolved: CVE-2026-0001/);
	assert.doesNotMatch(r.stdout, /Report:/, '--quiet prints alerts only');
	const report = fs.readFileSync(path.join(f.entry('systems', 'db'), 'report/cve-report.html'), 'utf8');
	assert.match(report, /href="#\/changes"/);
	assert.equal(JSON.parse(fs.readFileSync(path.join(f.entry('systems', 'db'), 'report/findings.json'), 'utf8')).diff.summary.cve.removed, 1);

	r = f.run(['system', 'watch', 'update', 'db', '--level', 'critical', '--remove-tag', 'db', '--no-mail']);
	assert.equal(r.status, 0, out(r));
	const settings = JSON.parse(fs.readFileSync(path.join(f.entry('systems', 'db'), 'settings.json'), 'utf8'));
	assert.deepEqual([settings.level, settings.tags, settings.mail, settings.command], ['critical', ['prod'], [], command]);
	const status = () => JSON.parse(fs.readFileSync(path.join(f.watchDir, 'status.json'), 'utf8'));
	const db = status().entries[0];
	assert.equal(status().schema, 'vigievuln-watch-status/1');
	// The last check only resolved: not an "alerts" check (F16).
	assert.deepEqual([db.name, db.kind, db.tags, db.level, db.collect, db.lastCheck.result, db.open.total, db.collection.ageDays, db.lastAlerts.map(a => a.types[0])],
		['db', 'system', ['prod'], 'critical', 're-read', 'ok', 0, 0, ['resolved', 'fix-available']]);
	assert.equal(f.run(['system', 'watch', 'rm', '--tag', 'prod']).status, 0);
	assert.match(f.run(['system', 'watch', 'list']).stdout, /No system is watched/);
	assert.deepEqual(status().entries, []);
});

test('three failed checks alert once; an old inventory reminds once; a passive entry assesses its last collection', shellPrograms, async t => {
	const f = await fixture(t);
	const got = path.join(f.home, 'alerts.jsonl');
	const command = f.program('hook', `cat >> ${got}; echo >> ${got}`);
	assert.equal(f.run(['system', 'watch', 'add', 'db', f.inventory, '--command', command]).status, 0);
	fs.renameSync(f.inventory, f.inventory + '.away');
	for (let i = 1; i <= 4; i++) {
		const r = f.run(['system', 'watch', 'check', 'db']);
		assert.equal(r.status, 2, out(r)); assert.match(r.stderr, /check failed: the inventory file .* no longer exists/);
	}
	const alerts = () => fs.existsSync(got) ? fs.readFileSync(got, 'utf8').split('\n').filter(Boolean).map(l => JSON.parse(l)) : [];
	assert.deepEqual(alerts().map(a => a.events.map(e => e.type)), [['check-failing']]);
	assert.match(alerts()[0].events[0].message, /the last 3 checks failed/);
	assert.match(f.run(['system', 'watch', 'show', 'db']).stdout, /Failed checks in a row: 4/);

	// The inventory comes back, collected 40 days ago (its date is the snapshot's own).
	const doc = JSON.parse(fs.readFileSync(f.inventory + '.away', 'utf8'));
	const { integrity, ...content } = doc; void integrity;
	content.generatedAt = new Date(Date.now() - 40 * 86400000).toISOString();
	fs.writeFileSync(f.inventory, JSON.stringify({ ...content, integrity: { algorithm: 'sha256', digest: crypto.createHash('sha256').update(JSON.stringify(content)).digest('hex') } }));
	let r = f.run(['system', 'watch', 'check', 'db']);
	assert.equal(r.status, 1, out(r));
	assert.match(r.stderr, /the inventory assessed is 40 days old \(limit 30\)/);
	assert.match(r.stdout, /Inventory too old: the inventory assessed was collected 40 days ago/);
	r = f.run(['system', 'watch', 'check', 'db']);
	assert.equal(r.status, 0, out(r)); assert.doesNotMatch(r.stderr, /40 days old/, 'said once, with the reminder');
	assert.equal(alerts().length, 2, 'one reminder, not one per check');
	assert.match(f.run(['system', 'watch', 'show', 'db']).stdout, /Inventory:\s+collected .*, 40 days ago/);

	// A directory watched on request: checks assess the last collection; collect refreshes it.
	r = f.run(['system', 'watch', 'add', 'box', f.root, '--collect', 'on-request', '--tag', 'web']);
	assert.equal(r.status, 0, out(r)); assert.match(r.stdout, /collecting and checking/);
	r = f.run(['system', 'watch', 'check', 'box']);
	assert.equal(r.status, 0, out(r)); assert.match(r.stdout, /checking the last collected inventory of/);
	f.packages('1.0-2'); await f.seed(true);
	r = f.run(['system', 'watch', 'check', 'box']);
	assert.equal(r.status, 1, out(r)); assert.match(r.stdout, /Fix available/, 'the old inventory, today\'s advisories');
	r = f.run(['system', 'watch', 'collect', '--tag', 'web']);
	assert.equal(r.status, 1, out(r));
	assert.match(r.stdout, /Resolved: CVE-2026-0001/); assert.match(r.stdout, /Resolved: 1\. Still open at high or above: 0/);
	assert.equal(f.run(['system', 'watch', 'update', 'db', '--collect', 'on-request']).status, 2, 'an inventory file is read again');
});

test('a truncated findings file of the last check does not break the following checks', async t => {
	const f = await fixture(t);
	assert.equal(f.run(['system', 'watch', 'add', 'db', f.inventory]).status, 0);
	// The findings the next check compares with, cut in the middle of a write.
	const dir = f.entry('systems', 'db'), data = path.join(dir, 'data');
	const kept = [path.join(dir, 'findings.json'), ...(fs.existsSync(data) ? fs.readdirSync(data).map(g => path.join(data, g, 'findings.json')) : [])].filter(file => fs.existsSync(file));
	assert.equal(kept.length, 1);
	fs.writeFileSync(kept[0], fs.readFileSync(kept[0], 'utf8').slice(0, 200));
	let r = f.run(['system', 'watch', 'check', 'db']);
	assert.equal(r.status, 0, out(r));
	assert.match(r.stderr, /the findings of the last check could not be read/);
	assert.match(r.stdout, /nothing new at high or above/, 'compared with the alerts already recorded');
	r = f.run(['system', 'watch', 'check', 'db']);
	assert.equal(r.status, 0, out(r)); assert.doesNotMatch(r.stderr, /could not be read/, 'recovered');
	// Damaged again, then the package is upgraded: the complete check still establishes the resolution.
	for (const g of fs.readdirSync(data)) for (const file of ['findings.json', 'base.json'])
		if (fs.existsSync(path.join(data, g, file))) fs.writeFileSync(path.join(data, g, file), '{"schema":"fad-findings/1","cve":[');
	await f.seed(true); f.packages('1.0-2'); f.collect();
	r = f.run(['system', 'watch', 'check', 'db']);
	assert.equal(r.status, 1, out(r));
	assert.match(r.stderr, /could not be read/);
	assert.match(r.stdout, /Resolved: CVE-2026-0001/);
});

test('names, options and sources are validated; projects are added, updated and removed', async t => {
	const f = await fixture(t);
	const src = path.join(f.home, 'shop');
	fs.mkdirSync(src); fs.writeFileSync(path.join(src, 'package.json'), JSON.stringify({ name: 'shop', dependencies: { demo: '1.2.3' } }));
	for (const args of [['add', 'Bad Name', src], ['add', 'ok', path.join(f.home, 'missing')], ['add', 'ok', src, '--level', 'severe'],
		['add', 'ok', src, '--mail', 'not-an-address'], ['add', 'ok', src, '--webhook', 'http://hooks.example.org/x'], ['add', 'ok', src, '--tag', 'UPPER'],
		['add', 'ok', src, '--command', 'no-such-program-here']]) {
		const r = f.run(['watch', ...args, '--no-check']);
		assert.equal(r.status, 2, `${args.join(' ')}\n${out(r)}`);
	}
	let r = f.run(['watch', 'add', 'shop', src, '--no-check', '--webhook', 'https://hooks.example.org/secret/path', '--webhook-format', 'slack', '--ignore-test']);
	assert.equal(r.status, 0, out(r));
	assert.equal(f.run(['watch', 'add', 'shop', src, '--no-check']).status, 2, 'already watched');
	r = f.run(['watch', 'list']);
	assert.match(r.stdout, /shop\s+-\s+.*slack webhook https:\/\/hooks\.example\.org\/…\s+no\s+never\s+-/);
	assert.doesNotMatch(r.stdout, /secret/);
	r = f.run(['watch', 'update', 'shop', '--no-webhook', '--tag', 'team-a', '--exclude-path', 'vendor/**']);
	assert.equal(r.status, 0, out(r));
	const settings = JSON.parse(fs.readFileSync(path.join(f.entry('projects', 'shop'), 'settings.json'), 'utf8'));
	assert.deepEqual([settings.webhook, settings.tags, settings.watch], [null, ['team-a'], { excludePath: ['vendor/**'], ignoreTest: true }]);
	// Offline without a prepared cache the scan still writes its report, with no package checked: the check is not
	// a failure, it says what was not checked and why, announces nothing resolved, and exits 2.
	r = f.run(['watch', 'check', 'shop'], { VIGIEVULN_ENV: '--offline' });
	assert.equal(r.status, 2, out(r)); assert.doesNotMatch(out(r), /check failed/);
	assert.match(r.stderr, /shop: Not checked: 1 of 1 package \(npm\) — not in the saved data — nothing is announced resolved for them/);
	assert.equal(f.run(['watch', 'check', '--packages-only']).status, 2, 'package databases belong to systems');
	assert.equal(f.run(['system', 'watch', 'add', 'img', f.inventory, '--images']).status, 2, '--images is for this host');
	// A hosted project is attached only by its id, on request.
	assert.equal(f.run(['watch', 'update', 'shop', '--hosted-project', 'project shop']).status, 2);
	assert.equal(f.run(['watch', 'update', 'shop', '--hosted-project', '12345678-1234-1234-1234-123456789abc', '--no-hosted']).status, 2);
	r = f.run(['watch', 'update', 'shop', '--hosted-project', '12345678-1234-1234-1234-123456789ABC']);
	assert.equal(r.status, 0, out(r)); assert.match(r.stdout, /attached to the hosted project 12345678-1234-1234-1234-123456789abc/);
	assert.equal(JSON.parse(fs.readFileSync(path.join(f.entry('projects', 'shop'), 'settings.json'), 'utf8')).hosted, true);
	assert.match(JSON.parse(fs.readFileSync(path.join(f.entry('projects', 'shop'), 'settings.json'), 'utf8')).id, /^[0-9a-f]{16}$/);
	assert.match(f.run(['watch', 'show', 'shop']).stdout, /Hosted:\s+project 12345678-1234-1234-1234-123456789abc \(attached, not sent yet\)/);
	r = f.run(['watch', 'rm', 'shop']);
	assert.equal(r.status, 0, out(r)); assert.match(r.stdout, /shop is no longer watched/);
	assert.equal(f.run(['watch', 'rm']).status, 2);
	r = f.run(['watch', 'defaults', '--level', 'medium', '--mail', 'team@example.org']);
	assert.equal(r.status, 0, out(r)); assert.match(r.stdout, /Alert level:\s+medium/);
	r = f.run(['watch', 'add', 'shop2', src, '--no-check']);
	assert.match(r.stdout, /Alerts at medium or above: mail team@example.org/);
});

test('schedule and hooks print systemd units and crontab lines; the units pass systemd-analyze verify', async t => {
	const f = await fixture(t);
	let r;
	if (process.platform === 'win32') {
		// No systemd and no cron: nothing installed nor printed, the command for the Task Scheduler is given.
		for (const args of [['watch', 'schedule', '6h', '--print'], ['watch', 'schedule', '6h'], ['system', 'watch', 'schedule', '1d']]) {
			r = f.run(args);
			assert.equal(r.status, 2, out(r));
			assert.match(r.stderr, /Windows has neither: nothing installed\. Schedule this command with the Task Scheduler .*vigievuln\.js" (system )?watch check --quiet/);
			assert.doesNotMatch(r.stdout, /\[Unit\]/);
		}
		assert.match(f.run(['watch', 'schedule']).stdout, /No schedule installed/);
		return;
	}
	r = f.run(['watch', 'schedule', '6h', '--print']);
	assert.equal(r.status, 0, out(r));
	assert.match(r.stdout, /# vigievuln-watch\.service\n\[Unit\]/); assert.match(r.stdout, /OnUnitActiveSec=6h/);
	assert.match(r.stdout, /SuccessExitStatus=1/); assert.match(r.stdout, /ExecStart=.*vigievuln\.js watch check --quiet/);
	assert.match(r.stdout, /\n17 \*\/6 \* \* \* .*vigievuln\.js watch check --quiet\n/);
	assert.equal(f.run(['watch', 'schedule', '5m', '--print']).status, 2, 'at most every 15 minutes');
	r = f.run(['watch', 'schedule', '90m', '--print']);
	assert.equal(r.status, 0, out(r)); assert.match(r.stdout, /OnUnitActiveSec=90min/);
	assert.match(r.stdout, /\n# crontab: cron cannot run a check every 90m; the nearest intervals it keeps are 1h or 2h\n/);
	assert.doesNotMatch(r.stdout, /\*\/59/);
	assert.match(f.run(['watch', 'schedule']).stdout, /No schedule installed/);
	assert.equal(f.run(['system', 'watch', 'hooks', 'on', '--print']).status, 2, 'no watched host');

	const schedule = require('../lib/watch/schedule');
	const previous = process.env.HOME; process.env.HOME = f.home;
	t.after(() => { process.env.HOME = previous; });
	const system = schedule.units('system', '1d', { scope: 'system', home: f.home });
	const collect = system.files['vigievuln-system-watch-collect.service'];
	for (const line of ['PrivateNetwork=yes', 'NoNewPrivileges=yes', 'ProtectSystem=strict', `ReadWritePaths=${path.join(f.home, '.config/vigie-vuln/watch/systems')}`, 'CapabilityBoundingSet=CAP_DAC_READ_SEARCH'])
		assert.ok(collect.includes(line), line);
	assert.match(system.files['vigievuln-system-watch.service'], /Wants=vigievuln-system-watch-collect\.service/);
	assert.match(system.files['vigievuln-system-watch.service'], /system watch check --quiet --collected/);
	const hooks = schedule.hookUnits({ home: f.home, databases: ['/var/lib/dpkg/status', '/var/lib/rpm/rpmdb.sqlite'] });
	assert.match(hooks.files['vigievuln-system-watch-packages.path'], /PathChanged=\/var\/lib\/dpkg\/status\nPathChanged=\/var\/lib\/rpm\/rpmdb\.sqlite/);
	assert.match(hooks.files['vigievuln-system-watch-packages.service'], /--packages-only --settle 60 --quiet/);
	assert.match(schedule.packageManagerHooks(), /DPkg::Post-Invoke/);
	assert.equal(schedule.unitArg('/opt/my app/node'), '"/opt/my app/node"');
	assert.equal(schedule.unitArg('100%'), '100%%');

	const analyze = spawnSync('systemd-analyze', ['--version'], { encoding: 'utf8' });
	if (analyze.status !== 0) { t.diagnostic('systemd-analyze unavailable: units not verified'); return; }
	const dir = path.join(f.home, 'units'); fs.mkdirSync(dir);
	const files = { ...schedule.units('project', '6h', { scope: 'user' }).files, ...system.files, ...hooks.files };
	for (const [name, content] of Object.entries(files)) fs.writeFileSync(path.join(dir, name), content);
	const verified = spawnSync('systemd-analyze', ['verify', ...Object.keys(files).filter(n => !n.endsWith('.timer') && !n.endsWith('.path')).map(n => path.join(dir, n))], { encoding: 'utf8' });
	assert.equal(verified.status, 0, verified.stderr);
	assert.doesNotMatch(verified.stderr, /vigievuln/, verified.stderr);
});

test('one damaged entry never stops the checks of the others', async t => {
	const f = await fixture(t);
	for (const name of ['a', 'b', 'c']) assert.equal(f.run(['system', 'watch', 'add', name, f.inventory]).status, 0);
	const watch = f.watchDir;
	fs.writeFileSync(path.join(f.entry('systems', 'a'), 'settings.json'), '{"name": "a", "kind"');
	fs.writeFileSync(path.join(f.entry('systems', 'b'), 'state.json'), '{"alerted": {');
	fs.mkdirSync(path.join(f.entry('systems', 'c'), 'pending'), { recursive: true });
	fs.writeFileSync(path.join(f.entry('systems', 'c'), 'pending', '0'.repeat(32) + '.json'), '{"alert":');
	fs.writeFileSync(path.join(watch, 'defaults.json'), '{"system": {');
	fs.appendFileSync(path.join(f.entry('systems', 'c'), 'history.jsonl'), '{"id":"torn","summ');
	const r = f.run(['system', 'watch', 'check']);
	assert.equal(r.status, 2, out(r));
	assert.match(r.stderr, /a: not checked: cannot read .*settings\.json/);
	assert.match(r.stderr, /state\.json could not be read .* set aside as state\.json\.damaged-/);
	assert.match(r.stderr, /defaults\.json could not be read .* set aside/);
	assert.match(r.stderr, /pending[\\/]0{32}\.json could not be read .* set aside/);
	// V2: never a silent new baseline: the copy written with the state is read.
	assert.match(r.stderr, /b[\\/]state\.json could not be read; its copy state\.json\.bak .* is used/);
	assert.doesNotMatch(r.stdout, /b: baseline recorded/);
	assert.match(r.stdout, /b: nothing new at high or above/, 'b is compared with its last check');
	assert.match(r.stdout, /c: nothing new at high or above/, 'c, after the damaged ones, is checked');
	assert.match(f.run(['system', 'watch', 'list']).stdout, /^a\s+-\s+\(settings unreadable: /m, 'listed, not fatal');
	assert.match(f.run(['system', 'watch', 'list']).stdout, /^a\s+-\s+\(settings unreadable: /m, 'listed, not fatal');
	const shown = f.run(['system', 'watch', 'show', 'c']);
	assert.equal(shown.status, 0, out(shown));
	assert.match(shown.stderr, /history\.jsonl: 1 line that could not be read was skipped/);
});

test('an entry collected on request is never collected by a check; lowering the level says what became known', async t => {
	const f = await fixture(t);
	let r = f.run(['system', 'watch', 'add', 'box', f.root, '--collect', 'on-request', '--no-check', '--level', 'kev']);
	assert.equal(r.status, 0, out(r));
	r = f.run(['system', 'watch', 'check', 'box']);
	assert.equal(r.status, 2, out(r));
	assert.match(r.stdout, /checking the last collected inventory of/);
	assert.match(r.stderr, /no inventory collected yet: vigievuln system watch collect box/);
	r = f.run(['system', 'watch', 'collect', 'box']);
	assert.equal(r.status, 0, out(r)); assert.match(r.stdout, /baseline recorded, 0 open finding/);
	// The critical finding was under the kev level: lowering the level records it as known, and says so.
	r = f.run(['system', 'watch', 'update', 'box', '--level', 'high']);
	assert.equal(r.status, 0, out(r));
	assert.match(r.stdout, /1 open finding of the last check now at high or above was recorded as known: it does not alert as new/);
	r = f.run(['system', 'watch', 'check', 'box']);
	assert.equal(r.status, 0, out(r)); assert.match(r.stdout, /nothing new at high or above/);
	// A JSON file that is not an inventory: said from its first bytes.
	const other = path.join(f.home, 'other.json');
	fs.writeFileSync(other, JSON.stringify({ name: 'x', padding: 'y'.repeat(1 << 20), schema: 'vigievuln-artifact-inventory/1' }));
	r = f.run(['system', 'watch', 'add', 'other', other]);
	assert.equal(r.status, 2, out(r));
	assert.match(r.stderr, /other\.json is not an inventory written by system collect/);
});

test('language and report template of an entry: add, update, defaults; a refused template is not saved', async t => {
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-watch-texts-'));
	const store = require('../lib/watch/store');
	store.setRoot(path.join(dir, 'watch'));
	t.after(() => { store.setRoot(null); fs.rmSync(dir, { recursive: true, force: true }); });
	const project = path.join(dir, 'shop'); fs.mkdirSync(project);
	const logs = [], warns = [];
	const io = { log: s => logs.push(s), warn: s => warns.push(s), out: s => logs.push(s), err: s => warns.push(s) };
	const { run } = require('../lib/cli-watch');
	assert.equal(await run('project', ['defaults', '--lang', 'fr'], io), 0);
	assert.equal(await run('project', ['add', 'shop', project, '--no-check', '--report-template', 'atelier-exemple', '--report-var', 'client=ACME'], io), 0, warns.join('\n'));
	let s = store.readSettings('project', 'shop');
	assert.deepEqual([s.lang, s.reportTemplate, s.reportVars], ['fr', 'atelier-exemple', { client: 'ACME' }]);
	// The template requires its variable: refused without it, and nothing saved.
	assert.equal(await run('project', ['add', 'other', project, '--no-check', '--report-template', 'atelier-exemple'], io), 2);
	assert.match(warns.join('\n'), /variables\.client: required/);
	assert.ok(!store.exists('project', 'other'));
	assert.equal(await run('project', ['update', 'shop', '--lang', 'en', '--report-template', 'nope-nope'], io), 2);
	assert.match(warns.join('\n'), /report template not found: nope-nope/);
	assert.equal(store.readSettings('project', 'shop').lang, 'fr', 'a refused update changes nothing');
	assert.equal(await run('project', ['update', 'shop', '--lang', 'en', '--no-report-template'], io), 0);
	s = store.readSettings('project', 'shop');
	assert.deepEqual([s.lang, s.reportTemplate, s.reportVars], ['en', null, {}]);
	// A template directory is kept by its absolute path.
	const brand = require('../lib/reports/templates').initTemplate(path.join(dir, 'brand'));
	assert.equal(await run('project', ['update', 'shop', '--report-template', path.relative(process.cwd(), brand)], io), 0);
	assert.equal(store.readSettings('project', 'shop').reportTemplate, brand);
	logs.length = 0;
	assert.equal(await run('project', ['show', 'shop'], io), 0);
	assert.match(logs.join('\n'), new RegExp(`Texts:\\s+en, template ${brand.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}`));
	// The machine's title in status.json: watch defaults --status-title, until --no-status-title.
	assert.equal(await run('project', ['defaults', '--status-title', 'veille prod'], io), 0);
	assert.equal(JSON.parse(fs.readFileSync(path.join(store.root(), 'status.json'), 'utf8')).machine.title, 'veille prod');
	assert.equal(await run('project', ['defaults', '--status-title', 'bad\u0007'], io), 2);
	assert.equal(await run('project', ['defaults', '--no-status-title'], io), 0);
	assert.equal(JSON.parse(fs.readFileSync(path.join(store.root(), 'status.json'), 'utf8')).machine.title, os.hostname());
});

test('V4: watch update and rm wait for a running check: they never write beside it', async t => {
	const f = await fixture(t);
	assert.equal(f.run(['system', 'watch', 'add', 'db', f.inventory]).status, 0);
	const store = require('../lib/watch/store');
	store.setRoot(f.watchDir);
	t.after(() => store.setRoot(null));
	const release = store.lock('system', 'db');
	assert.equal(typeof release, 'function');
	try {
		let r = f.run(['system', 'watch', 'update', 'db', '--level', 'critical']);
		assert.equal(r.status, 2, out(r)); assert.match(r.stderr, /a check of db is running \(pid \d+\): try again when it ends/);
		r = f.run(['system', 'watch', 'rm', 'db']);
		assert.equal(r.status, 2, out(r)); assert.match(r.stderr, /a check of db is running/);
		assert.ok(store.exists('system', 'db'));
		assert.equal(store.readSettings('system', 'db').level, 'high');
	} finally { release(); }
	assert.equal(f.run(['system', 'watch', 'update', 'db', '--level', 'critical']).status, 0);
	assert.equal(f.run(['system', 'watch', 'rm', 'db']).status, 0);
	assert.ok(!store.exists('system', 'db'));
});

test('F16: the form of 1.5 (watch <dir> --name) is answered with the new one', async t => {
	const f = await fixture(t);
	const r = f.run(['watch', f.root, '--name', 'shop']);
	assert.equal(r.status, 2, out(r));
	assert.match(r.stderr, new RegExp(`Watching takes a name now: vigievuln watch add shop ${f.root.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}`));
});

test('F16: --quiet does not repeat at every check what the hosted copy leaves out', () => {
	const { reportCheck } = require('../lib/cli-watch');
	const said = [], io = { log: s => said.push(s), warn: s => said.push(s) };
	const r = { name: 'db', kind: 'system', status: 'checked', complete: true, events: [], incomplete: [], warnings: [], deliveries: { delivered: [], failed: [], deferred: [], dropped: 0 },
		hosted: { pushed: false, leftOut: [{ target: 'host', count: 3, reason: 'RPM versions with ^' }] } };
	reportCheck(r, { name: 'db', kind: 'system', level: 'high' }, { quiet: true }, io);
	assert.ok(!said.some(s => /not sent to the hosted service/.test(s)), said.join('\n'));
	said.length = 0;
	reportCheck(r, { name: 'db', kind: 'system', level: 'high' }, {}, io);
	assert.ok(said.some(s => /not sent to the hosted service: host: 3 packages, RPM versions with \^/.test(s)), said.join('\n'));
});

test('watch freshness options: the strategy and durations are stored and shown; --max-age inventory= sets the reminder in days', async t => {
	const f = await fixture(t);
	let r = f.run(['system', 'watch', 'add', 'db', f.inventory, '--no-check', '--freshness', 'strict', '--refresh-after', 'nvd=24h', '--max-age', 'inventory=60d,advisories=14d']);
	assert.equal(r.status, 0, out(r));
	const settings = () => JSON.parse(fs.readFileSync(path.join(f.entry('systems', 'db'), 'settings.json'), 'utf8')).watch;
	assert.deepEqual([settings().maxAgeDays, settings().freshness], [60, { preset: 'strict', refreshAfter: ['nvd=24h'], maxAge: ['advisories=14d'] }]);
	r = f.run(['system', 'watch', 'show', 'db']);
	assert.match(r.stdout, /Freshness:\s+strict --refresh-after nvd=24h --max-age advisories=14d/);
	assert.match(r.stdout, /reminder after 60 days/);
	// A unit is mandatory; the inventory reminder is for systems, in whole days.
	for (const args of [['--max-age', '60'], ['--max-age', 'inventory=12h'], ['--refresh-after', '6']]) {
		r = f.run(['system', 'watch', 'update', 'db', ...args]);
		assert.equal(r.status, 2, `${args.join(' ')}: ${out(r)}`);
	}
	assert.equal(settings().maxAgeDays, 60, 'a refused option changes nothing');
	const src = path.join(f.home, 'shop'); fs.mkdirSync(src); fs.writeFileSync(path.join(src, 'package.json'), JSON.stringify({ name: 'shop' }));
	r = f.run(['watch', 'add', 'shop', src, '--no-check', '--max-age', 'inventory=60d']);
	assert.equal(r.status, 2, out(r)); assert.match(out(r), /--max-age inventory=… concerns the inventory of a system watch/);
	// --no-freshness returns to the default strategy and durations.
	r = f.run(['system', 'watch', 'update', 'db', '--no-freshness']);
	assert.equal(r.status, 0, out(r)); assert.equal(settings().freshness, undefined); assert.equal(settings().maxAgeDays, 60);
	assert.match(f.run(['system', 'watch', 'show', 'db']).stdout, /Freshness:\s+online \(the default durations\)/);
});
