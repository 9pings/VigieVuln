'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const store = require('../lib/watch/store');
const { checkEntry } = require('../lib/watch/check');
// The programs some tests give the mail and command channels are /bin/sh scripts: Windows does not start
// them without a shell (and VigieVuln never uses one), so those tests run where a script is a program.
const shellPrograms = { skip: process.platform === 'win32' && 'the test programs are /bin/sh scripts, which Windows does not start without a shell' };

// A watched entry under its own root, checked with scans the test writes (lib/watch/runner.js is replaced).
function entry(t, extra = {}) {
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-watch-check-'));
	store.setRoot(path.join(dir, 'watch'));
	t.after(() => { store.setRoot(null); fs.rmSync(dir, { recursive: true, force: true }); });
	const settings = { name: 'db', kind: 'system', source: path.join(dir, 'inventory.json'), sourceType: 'inventory', tags: [], watch: {},
		level: 'high', mail: [], command: null, webhook: null, webhookFormat: 'json', hosted: false, ...extra };
	fs.writeFileSync(settings.source, '{}');
	store.writeSettings('system', 'db', settings);
	return { dir, settings };
}
const finding = (id, coord, severity = 'CRITICAL', extra = {}) => ({ id, severity, cvss: 9.8, kev: false, fixVersion: null, references: [], aliases: [], ...extra,
	dep: { ecosystem: 'npm', coord, version: '1', scope: 'runtime', isDev: false, provenance: 'lockfile' } });
const doc = (cve, extra = {}) => ({ schema: 'fad-findings/1', cve, summary: { scanReliable: true }, warnings: [], coverage: [], ...extra });
// A scan that "found" `findings`; `incomplete` lists what failed.
function scan(findings, incomplete = []) {
	return async (settings, { out }) => {
		const d = doc(findings);
		fs.mkdirSync(out, { recursive: true });
		fs.writeFileSync(path.join(out, 'findings.json'), JSON.stringify(d));
		return { doc: d, inventory: null, collectedAt: new Date().toISOString(), incomplete, failure: null, log: path.join(out, 'check.log') };
	};
}

test('an incomplete check never replaces the hosted copy', async t => {
	const { settings } = entry(t, { hosted: true });
	const pushes = [];
	const pushHosted = async (s, { inventory, hosted }) => { pushes.push(inventory); return { pushed: true, projectId: '12345678-1234-1234-1234-123456789abc', revision: (hosted.revision || 0) + 1, digest: `d${pushes.length}` }; };
	let r = await checkEntry(settings, { notify: false, injected: { runScan: scan([finding('CVE-1', 'a')]), pushHosted } });
	assert.equal(r.status, 'baseline'); assert.equal(pushes.length, 1); assert.equal(r.hosted.pushed, true);
	r = await checkEntry(settings, { notify: false, injected: { runScan: scan([], ['the Docker Engine did not answer']), pushHosted } });
	assert.equal(r.complete, false);
	assert.equal(pushes.length, 1, 'a partial inventory is not sent');
	assert.equal(r.hosted.pushed, false); assert.match(r.hosted.skipped, /could not be read whole/);
	const state = store.readState('system', 'db');
	assert.deepEqual([state.hosted.revision, state.hosted.digest], [1, 'd1'], 'the last hosted copy is kept');
	assert.ok(state.hosted.skippedAt);
	r = await checkEntry(settings, { notify: false, injected: { runScan: scan([finding('CVE-1', 'a')]), pushHosted } });
	assert.equal(pushes.length, 2, 'the next complete check sends it');
	assert.equal(store.readState('system', 'db').hosted.skippedAt, undefined);
});

test('an alert is queued before the check records it: a check stopped while delivering loses nothing', shellPrograms, async t => {
	const { dir, settings } = entry(t);
	const got = path.join(dir, 'got.json');
	// The program that receives the alert stops the check that runs it, as a reboot would.
	const killer = path.join(dir, 'kill-parent'), receiver = path.join(dir, 'receive');
	fs.writeFileSync(killer, '#!/bin/sh\ncat > /dev/null\nkill -9 $PPID\nsleep 5\n', { mode: 0o755 });
	fs.writeFileSync(receiver, `#!/bin/sh\ncat > ${got}\n`, { mode: 0o755 });
	await checkEntry(settings, { notify: false, injected: { runScan: scan([]) } });
	store.writeSettings('system', 'db', { ...settings, command: killer });
	const current = doc([finding('CVE-1', 'a')]);
	const script = `const fs = require('node:fs'), path = require('node:path');
		const store = require(${JSON.stringify(require.resolve('../lib/watch/store'))}); store.setRoot(${JSON.stringify(store.root())});
		const doc = ${JSON.stringify(current)};
		require(${JSON.stringify(require.resolve('../lib/watch/check'))}).checkEntry(store.readSettings('system', 'db'), { injected: { runScan: async (s, { out }) => {
			fs.mkdirSync(out, { recursive: true }); fs.writeFileSync(path.join(out, 'findings.json'), JSON.stringify(doc));
			return { doc, inventory: null, incomplete: [], failure: null };
		} } }).then(() => process.stdout.write('survived'));`;
	const child = require('node:child_process').spawnSync(process.execPath, ['-e', script], { encoding: 'utf8', timeout: 30000 });
	assert.equal(child.signal, 'SIGKILL', child.stdout + child.stderr);
	assert.ok(Object.values(store.readState('system', 'db').alerted).some(f => f.id === 'CVE-1'), 'the check recorded the finding as alerted');
	const notify = require('../lib/watch/notify');
	const pending = notify.readPending('system', 'db');
	assert.deepEqual(pending.map(p => [p.alert.events.map(e => `${e.type}:${e.id}`), p.channels]), [[['new:CVE-1'], ['command']]], 'and kept it to deliver');
	const delivered = await notify.deliver({ ...settings, command: receiver }, null);
	assert.equal(delivered.delivered.length, 1);
	assert.equal(JSON.parse(fs.readFileSync(got, 'utf8')).events[0].id, 'CVE-1');
	assert.equal(notify.readPending('system', 'db').length, 0);
});

test('each channel is acknowledged as soon as it accepted the alert', shellPrograms, async t => {
	const { dir, settings } = entry(t);
	const notify = require('../lib/watch/notify');
	const ok = path.join(dir, 'ok'), seen = path.join(dir, 'seen');
	fs.writeFileSync(ok, `#!/bin/sh\ncat > /dev/null\necho >> ${seen}\n`, { mode: 0o755 });
	const s = { ...settings, command: ok, webhook: 'https://hooks.example.org/x' };
	const alert = require('../lib/watch/alert').buildAlert({ settings: s, checkedAt: '2026-12-21T00:00:00.000Z', level: 'high', complete: true, events: [{ type: 'new', key: 'k', id: 'CVE-1', severity: 'HIGH' }] });
	notify.enqueue(s, alert);
	assert.deepEqual(notify.readPending('system', 'db').map(p => p.channels), [['command', 'webhook']]);
	// The webhook is down: the command is acknowledged, only the webhook stays pending.
	const r = await notify.deliver(s, null, { injected: { fetcher: async () => new Response('', { status: 503 }) } });
	assert.deepEqual([r.delivered.length, r.failed.length], [1, 1]);
	assert.deepEqual(notify.readPending('system', 'db').map(p => p.channels), [['webhook']]);
	await notify.deliver(s, null, { injected: { fetcher: async () => new Response('', { status: 200 }) } });
	assert.equal(fs.readFileSync(seen, 'utf8'), '\n', 'the command ran once');
	assert.equal(notify.readPending('system', 'db').length, 0);
});

test('a check interrupted before it records its state leaves the previous data in force', async t => {
	const { settings } = entry(t);
	await checkEntry(settings, { notify: false, injected: { runScan: scan([finding('CVE-1', 'a')]) } });
	const dir = store.entryDir('system', 'db'), state = store.readState('system', 'db');
	assert.match(state.generation, store.GENERATION);
	assert.equal(store.dataDir('system', 'db'), path.join(dir, 'data', state.generation));
	// What an interrupted check leaves: a half-written generation the state does not name.
	const orphan = path.join(dir, 'data', store.newGeneration());
	fs.mkdirSync(orphan); fs.writeFileSync(path.join(orphan, 'findings.json'), '{"schema":"fad-fin');
	let baseline = null;
	const r = await checkEntry(settings, { notify: false, injected: { runScan: async (s, options) => { baseline = options.baseline; return scan([finding('CVE-1', 'a'), finding('CVE-2', 'b')])(s, options); } } });
	assert.equal(baseline, path.join(dir, 'data', state.generation, 'findings.json'));
	assert.deepEqual(r.events.map(e => `${e.type}:${e.id}`), ['new:CVE-2']);
	assert.deepEqual(fs.readdirSync(path.join(dir, 'data')), [store.readState('system', 'db').generation], 'only the generation in force is kept');
});

test('a finding an incomplete check did not show is resolved by the next complete check that establishes it', async t => {
	const { settings } = entry(t);
	const run = (findings, incomplete) => checkEntry(settings, { notify: false, injected: { runScan: scan(findings, incomplete) } });
	const events = r => r.events.map(e => `${e.type}:${e.id}`);
	await run([finding('CVE-1', 'a'), finding('CVE-2', 'b')]);
	// A source failed: CVE-1 is missing, nothing is resolved.
	let r = await run([finding('CVE-2', 'b')], ['OSV did not answer']);
	assert.deepEqual(events(r), []);
	assert.ok(Object.values(store.readState('system', 'db').alerted).some(f => f.id === 'CVE-1'));
	// Complete again, still without CVE-1: resolved now, not followed forever.
	r = await run([finding('CVE-2', 'b')]);
	assert.deepEqual(events(r), ['resolved:CVE-1']);
	assert.deepEqual(Object.values(store.readState('system', 'db').alerted).map(f => f.id), ['CVE-2']);
	// The report's changes chapter still compares with the last check as it was.
	r = await checkEntry(settings, { notify: false, injected: { runScan: async (s, options) => {
		assert.deepEqual(JSON.parse(fs.readFileSync(options.baseline, 'utf8')).cve.map(f => f.id), ['CVE-2']);
		return scan([finding('CVE-2', 'b')])(s, options);
	} } });
	assert.deepEqual(events(r), []);
});

test('findings of the last check that cannot be read: the followed findings are rebuilt, and a complete check resolves', async t => {
	const { settings } = entry(t);
	const run = (findings, incomplete) => checkEntry(settings, { notify: false, injected: { runScan: scan(findings, incomplete) } });
	const events = r => r.events.map(e => `${e.type}:${e.id}`);
	await run([finding('CVE-1', 'a'), finding('CVE-2', 'b')]);
	const damage = () => { for (const file of ['findings.json', 'base.json']) if (fs.existsSync(path.join(store.dataDir('system', 'db'), file)) || file === 'findings.json') fs.writeFileSync(path.join(store.dataDir('system', 'db'), file), '{"schema":"fad-fin'); };
	damage();
	// An incomplete check settles nothing, recovered or not.
	let r = await run([finding('CVE-2', 'b')], ['OSV did not answer']);
	assert.match(r.recovered, /could not be read/);
	assert.deepEqual(events(r), []);
	damage();
	// A complete check establishes that CVE-1 is gone.
	r = await run([finding('CVE-2', 'b')]);
	assert.match(r.recovered, /could not be read/);
	assert.deepEqual(events(r), ['resolved:CVE-1']);
	assert.deepEqual(Object.values(store.readState('system', 'db').alerted).map(f => f.id), ['CVE-2']);
});

test('the scan\'s baseline is the comparison base: the report\'s changes and the alerts agree', async t => {
	const { settings } = entry(t);
	await checkEntry(settings, { notify: false, injected: { runScan: scan([finding('CVE-1', 'a'), finding('CVE-2', 'b')]) } });
	await checkEntry(settings, { notify: false, injected: { runScan: scan([finding('CVE-2', 'b')], ['OSV did not answer']) } });
	let baseline = null;
	const r = await checkEntry(settings, { notify: false, injected: { runScan: async (s, options) => { baseline = JSON.parse(fs.readFileSync(options.baseline, 'utf8')); return scan([finding('CVE-2', 'b')])(s, options); } } });
	assert.deepEqual(r.events.map(e => `${e.type}:${e.id}`), ['resolved:CVE-1']);
	assert.deepEqual(baseline.cve.map(f => f.id).sort(), ['CVE-1', 'CVE-2'], 'the report compares with what the alert resolved from');
});

test('a check that stops on an error is recorded as a failed check, and the third alerts', async t => {
	const { settings } = entry(t);
	await checkEntry(settings, { notify: false, injected: { runScan: scan([]) } });
	const broken = async () => { throw new Error('EACCES: permission denied, open next/findings.json'); };
	for (let i = 1; i <= 3; i++) {
		const r = await checkEntry(settings, { notify: false, injected: { runScan: broken } });
		assert.equal(r.status, 'failed');
		assert.match(r.failure, /^the check stopped: EACCES/);
		assert.equal(store.readState('system', 'db').failures, i);
		if (i === 3) assert.deepEqual(r.events.map(e => e.type), ['check-failing']);
	}
	assert.ok(!fs.existsSync(path.join(store.entryDir('system', 'db'), 'lock')), 'the lock is released');
	// A damaged state file: set aside, said, and its copy is read: the check compares, never a silent baseline.
	fs.writeFileSync(path.join(store.entryDir('system', 'db'), 'state.json'), '{"alerted":');
	const r = await checkEntry(settings, { notify: false, injected: { runScan: scan([finding('CVE-1', 'a')]) } });
	assert.equal(r.status, 'checked');
	assert.deepEqual(r.events.map(e => e.type), ['new']);
	assert.match(r.warnings.join('\n'), /state\.json could not be read .* set aside/);
	assert.match(r.warnings.join('\n'), /its copy state\.json\.bak .* is used/);
});

test('V2: state and copy both lost: the last findings kept on disk are the base, new ones alert, the loss is said', async t => {
	const { settings } = entry(t);
	await checkEntry(settings, { notify: false, injected: { runScan: scan([finding('CVE-1', 'a')]) } });
	await checkEntry(settings, { notify: false, injected: { runScan: scan([finding('CVE-1', 'a')]) } });
	const dir = store.entryDir('system', 'db');
	fs.writeFileSync(path.join(dir, 'state.json'), '');
	fs.writeFileSync(path.join(dir, 'state.json.bak'), '\0\0');
	let r = await checkEntry(settings, { notify: false, injected: { runScan: scan([finding('CVE-1', 'a'), finding('CVE-2', 'b')]) } });
	assert.equal(r.status, 'checked');
	assert.deepEqual(r.events.map(e => [e.type, e.id || e.key]), [['check-failing', 'state-lost'], ['new', 'CVE-2']]);
	assert.match(r.events[0].message, /could not be read \(state\.json and its copy\); this check was compared with the findings kept on disk/);
	// Recovered: the next check is an ordinary one.
	r = await checkEntry(settings, { notify: false, injected: { runScan: scan([finding('CVE-2', 'b')]) } });
	assert.deepEqual(r.events.map(e => [e.type, e.id]), [['resolved', 'CVE-1']]);
	// Nothing kept on disk either: every finding at the level is new, never a silent baseline.
	fs.rmSync(path.join(dir, 'data'), { recursive: true, force: true }); fs.rmSync(path.join(dir, 'state.json')); fs.rmSync(path.join(dir, 'state.json.bak'));
	fs.mkdirSync(path.join(dir, 'report'), { recursive: true }); fs.writeFileSync(path.join(dir, 'report', 'findings.json'), 'damaged');
	r = await checkEntry(settings, { notify: false, injected: { runScan: scan([finding('CVE-2', 'b')]) } });
	assert.deepEqual(r.events.map(e => [e.type, e.id || e.key]), [['check-failing', 'state-lost'], ['new', 'CVE-2']]);
	assert.match(r.events[0].message, /no earlier findings are kept; every finding at the level is alerted as new/);
	// A failed check before the recovery keeps the loss in mind.
	fs.rmSync(path.join(dir, 'state.json')); fs.rmSync(path.join(dir, 'state.json.bak'));
	await checkEntry(settings, { notify: false, injected: { runScan: async () => { throw new Error('boom'); } } });
	r = await checkEntry(settings, { notify: false, injected: { runScan: scan([finding('CVE-2', 'b'), finding('CVE-3', 'c')]) } });
	assert.equal(r.status, 'checked');
	assert.deepEqual(r.events.map(e => e.type), ['check-failing', 'new']);
	// A new entry still starts with its silent baseline.
	const fresh = { ...settings, name: 'fresh' };
	store.writeSettings('system', 'fresh', fresh);
	assert.equal((await checkEntry(fresh, { notify: false, injected: { runScan: scan([finding('CVE-9', 'z')]) } })).status, 'baseline');
});

test('V11: state, history and every watch file are flushed to the disk before and after the rename', t => {
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-watch-sync-'));
	t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
	const synced = [], original = fs.fsyncSync;
	fs.fsyncSync = fd => { synced.push(fs.fstatSync(fd).isDirectory() ? 'dir' : 'file'); return original(fd); };
	try { store.writeJson(path.join(dir, 'state.json'), { a: 1 }); } finally { fs.fsyncSync = original; }
	assert.deepEqual(synced, ['file', 'dir']);
	assert.deepEqual(JSON.parse(fs.readFileSync(path.join(dir, 'state.json'), 'utf8')), { a: 1 });
	assert.deepEqual(fs.readdirSync(dir), ['state.json'], 'no temporary file left');
});

test('C1: incomplete checks in a row raise one health alert, keep their findings, and only a complete check resets it', async t => {
	const { settings } = entry(t);
	await checkEntry(settings, { notify: false, injected: { runScan: scan([]) } });
	const lost = ['OSV: source unavailable (no saved data)'];
	for (let i = 1; i <= 4; i++) {
		const r = await checkEntry(settings, { notify: false, injected: { runScan: scan([finding(`CVE-${i}`, 'a')], lost) } });
		assert.equal(r.complete, false);
		const types = r.events.map(e => e.type);
		assert.ok(types.includes('new'), 'its usable findings still alert');
		assert.equal(types.includes('check-failing'), i === 3, `check ${i}: ${types}`);
		if (i === 3) assert.match(r.events.find(e => e.type === 'check-failing').message, /^the last 3 checks were incomplete; the last one: OSV: source unavailable/);
	}
	// A failed check in the run counts too, and does not alert twice.
	assert.equal((await checkEntry(settings, { notify: false, injected: { runScan: async () => { throw new Error('boom'); } } })).events.length, 0);
	assert.equal(store.readState('system', 'db').notComplete, 5);
	// A complete check ends the run; three more incomplete ones alert again.
	await checkEntry(settings, { notify: false, injected: { runScan: scan([]) } });
	assert.equal(store.readState('system', 'db').notComplete, 0);
	const again = [];
	for (let i = 0; i < 3; i++) again.push(...(await checkEntry(settings, { notify: false, injected: { runScan: scan([], lost) } })).events.map(e => e.type));
	assert.deepEqual(again, ['check-failing']);
});

test('a lock held longer than a check can last fails the check and counts toward the alert', async t => {
	const { settings } = entry(t);
	await checkEntry(settings, { notify: false, injected: { runScan: scan([]) } });
	const file = path.join(store.entryDir('system', 'db'), 'lock'), { BUSY_LIMIT_MS } = require('../lib/watch/check');
	// A live holder (this process stands for a stuck check).
	fs.writeFileSync(file, JSON.stringify({ pid: process.pid, boot: store.bootIdentity(), token: 'e'.repeat(32), at: new Date(Date.now() - 60000).toISOString() }));
	let r = await checkEntry(settings, { notify: false, injected: { runScan: scan([]) } });
	assert.equal(r.status, 'busy', 'an ordinary concurrent check');
	assert.equal(store.readState('system', 'db').failures || 0, 0);
	fs.writeFileSync(file, JSON.stringify({ pid: process.pid, boot: store.bootIdentity(), token: 'e'.repeat(32), at: new Date(Date.now() - BUSY_LIMIT_MS - 60000).toISOString() }));
	for (let i = 1; i <= 3; i++) {
		r = await checkEntry(settings, { notify: false, injected: { runScan: scan([]) } });
		assert.equal(r.status, 'failed');
		// V12: its holder lives: never advised away.
		assert.match(r.failure, /another check of this entry \(pid \d+\) has been running since .* longer than a check can last: it is stuck; stop it$/);
	}
	assert.deepEqual(r.events.map(e => e.type), ['check-failing']);
	assert.equal(store.readState('system', 'db').failures, 3);
	assert.ok(fs.existsSync(file), 'the holder\'s lock is not removed');
});

test('alerts are delivered outside the check\'s lock', async t => {
	const { settings } = entry(t);
	await checkEntry(settings, { notify: false, injected: { runScan: scan([]) } });
	store.writeSettings('system', 'db', { ...settings, webhook: 'https://hooks.example.org/x' });
	let free = null;
	const fetcher = async () => { const release = store.lock('system', 'db'); free = !!release; if (release) release(); return new Response('', { status: 200 }); };
	const r = await checkEntry(store.readSettings('system', 'db'), { injected: { runScan: scan([finding('CVE-1', 'a')]), fetcher } });
	assert.equal(r.deliveries.delivered.length, 1);
	assert.equal(free, true, 'another check could take the entry while the webhook answered');
});

test('a hosted copy refused for the service cap of system inventories: the local check is done, the push waits for Retry-After', async t => {
	const { settings } = entry(t, { hosted: true });
	let clock = Date.parse('2026-12-21T10:00:00Z'), pushes = 0;
	const now = () => new Date(clock);
	const capacity = () => Object.assign(new Error('the service is not accepting new system inventories for now; the local watch continues; the hosted copy is not sent again for 60 min'),
		{ code: 'SYSTEM_INVENTORY_CAPACITY', retryAfterSeconds: 3600 });
	const pushHosted = async () => { pushes++; if (pushes === 1) throw capacity(); return { pushed: true, projectId: '12345678-1234-1234-1234-123456789abc', revision: 1, digest: 'd' }; };
	let r = await checkEntry(settings, { notify: false, now, injected: { runScan: scan([finding('CVE-1', 'a')]), pushHosted } });
	assert.equal(r.status, 'baseline', 'the local check is not a failed check');
	assert.match(r.hosted.error, /not accepting new system inventories for now; the local watch continues/);
	assert.equal(r.hosted.code, 'SYSTEM_INVENTORY_CAPACITY');
	let state = store.readState('system', 'db');
	assert.equal(state.failures, 0);
	assert.equal(state.hosted.retryAt, '2026-12-21T11:00:00.000Z');
	clock += 30 * 60000;
	r = await checkEntry(settings, { notify: false, now, injected: { runScan: scan([finding('CVE-1', 'a')]), pushHosted } });
	assert.equal(pushes, 1, 'not tried again before its Retry-After');
	assert.equal(r.status, 'checked');
	assert.match(r.hosted.error, /local watch continues.*not tried again before 2026-12-21T11:00:00.000Z/);
	clock += 31 * 60000;
	r = await checkEntry(settings, { notify: false, now, injected: { runScan: scan([finding('CVE-1', 'a')]), pushHosted } });
	assert.equal(pushes, 2);
	assert.equal(r.hosted.pushed, true);
	state = store.readState('system', 'db');
	assert.equal(state.hosted.retryAt, undefined);
	assert.equal(state.hosted.error, undefined);
});

test('end of life: once when a component reaches it, once per date when it is within 90 days; the alert keeps its keys', async t => {
	const { settings } = entry(t);
	const eol = (product, cycle, date, extra = {}) => ({ product, cycle, eol: date, latest: '22', supportedCycle: '22', status: 'eol', ...extra,
		dep: { ecosystem: 'npm', coord: 'node', version: cycle, manifestPaths: ['web/package.json'] } });
	let eolList = [];
	const runScan = async (s, { out }) => {
		const d = doc([], { eol: eolList });
		fs.mkdirSync(out, { recursive: true }); fs.writeFileSync(path.join(out, 'findings.json'), JSON.stringify(d));
		return { doc: d, inventory: null, collectedAt: new Date().toISOString(), incomplete: [], failure: null };
	};
	const at = day => () => new Date(day + 'T08:00:00Z');
	const check = day => checkEntry(settings, { notify: false, now: at(day), injected: { runScan } });
	// The first check records what is already at its end of life, without alerting.
	eolList = [eol('nodejs', '16', '2023-09-11')];
	assert.deepEqual((await check('2026-01-10')).events, []);
	// Near: one alert per date, then nothing while the date holds.
	eolList = [eol('nodejs', '16', '2023-09-11'), eol('nodejs', '18', '2026-04-30')];
	let r = await check('2026-02-01');
	assert.deepEqual(r.events.map(e => [e.type, e.product, e.cycle, e.since, e.moveTo, e.target]), [['eol-soon', 'nodejs', '18', '2026-04-30', '22', 'web/package.json']]);
	assert.deepEqual((await check('2026-02-02')).events, []);
	// Outside the 90 days: nothing; the date moved later, within 90 days again: once more.
	eolList = [eol('nodejs', '16', '2023-09-11'), eol('nodejs', '18', '2026-09-30')];
	assert.deepEqual((await check('2026-02-03')).events, []);
	eolList = [eol('nodejs', '16', '2023-09-11'), eol('nodejs', '18', '2026-05-15')];
	assert.deepEqual((await check('2026-03-01')).events.map(e => [e.type, e.since]), [['eol-soon', '2026-05-15']]);
	// Reached: one alert.
	r = await check('2026-05-16');
	assert.deepEqual(r.events.map(e => [e.type, e.since]), [['eol', '2026-05-15']]);
	assert.deepEqual((await check('2026-05-17')).events, []);
	// The alert: new event types only, the keys of vigievuln-watch-alert/1 unchanged.
	const alert = r.alert;
	assert.deepEqual(Object.keys(alert), ['schema', 'id', 'generator', 'entry', 'checkedAt', 'level', 'check', 'collection', 'summary', 'events', 'report']);
	assert.deepEqual(Object.keys(alert.summary), ['alerts', 'maxSeverity', 'critical', 'high', 'medium', 'low', 'kev', 'resolved']);
	assert.equal(alert.summary.alerts, 1); assert.equal(alert.summary.maxSeverity, null);
	assert.deepEqual(alert.events[0], { entry: 'db', type: 'eol', product: 'nodejs', cycle: '18', since: '2026-05-15', moveTo: '22', package: 'node', version: '18', target: 'web/package.json',
		message: 'nodejs 18 reached its end of life on 2026-05-15; move to 22' });
	const A = require('../lib/watch/alert');
	assert.match(A.subject(alert), /db: (?:\u{1FAA6} )?nodejs 18: end of life/u);
	assert.match(A.subject(alert, { lang: 'fr' }), /nodejs 18\u00a0: fin de vie/);
	assert.match(A.text(alert), /nodejs 18: end of life since 2026-05-15 — move to 22/);
	assert.match(A.text(alert, { lang: 'fr' }), /nodejs 18/);
	assert.match(A.slack(alert).text, /\*nodejs 18\*: end of life since 2026-05-15/);
	assert.match(A.ntfy(alert).body, /nodejs 18/);
	assert.match(A.eventLine(alert.events[0]), /End of life: nodejs 18 reached its end of life on 2026-05-15/);
	// The delta of the check carries it as a delta of two audits does.
	const delta = require('../lib/reports/delta').deltaFromWatch({ settings, checkedAt: alert.checkedAt, level: 'high', complete: true, events: r.events });
	assert.deepEqual(delta.endOfLife.map(e => [e.type, e.product, e.cycle]), [['eol', 'nodejs', '18']]);
	assert.equal(delta.summary.new, 0);
});

test('end of life: an incomplete check forgets nothing, an entry from before these alerts starts silently', async t => {
	const { compareChecks: _unused, eolEvents } = require('../lib/watch/compare');
	const current = { eol: [{ product: 'debian', cycle: '11', eol: '2026-08-31', status: 'eol', dep: { coord: 'debian', manifestPaths: [] } }] };
	const first = eolEvents({ current, eolAlerted: {}, today: '2026-07-01' });
	assert.equal(first.events.length, 1);
	assert.deepEqual(eolEvents({ current: { eol: [] }, eolAlerted: first.eolAlerted, today: '2026-07-02', complete: false }).eolAlerted, first.eolAlerted);
	// V19: a complete check without end-of-life entries (the eol source excluded, no lifecycle data) forgets nothing:
	// the end of life is said once, not again when the source is back.
	const without = eolEvents({ current: { eol: [] }, eolAlerted: first.eolAlerted, today: '2026-07-02', complete: true });
	assert.deepEqual(without.eolAlerted, first.eolAlerted);
	assert.deepEqual(eolEvents({ current, eolAlerted: without.eolAlerted, today: '2026-07-03', complete: true }).events, []);
	// What a check settled is forgotten: the same scope assessed, the component no longer at its end of life.
	const other = { eol: [{ product: 'nodejs', cycle: '16', eol: '2023-09-11', status: 'eol', dep: { coord: 'nodejs', manifestPaths: [] } }] };
	assert.deepEqual(Object.keys(eolEvents({ current: other, eolAlerted: first.eolAlerted, today: '2026-07-02', complete: true }).eolAlerted).filter(k => k.includes('debian')), []);
	assert.deepEqual(eolEvents({ current, eolAlerted: {}, today: '2026-07-01', baseline: true }).events, []);
	// Unsupported (security fixes still given) is not an end of life; without a date, a declared end of life is.
	assert.deepEqual(eolEvents({ current: { eol: [{ product: 'x', eol: '2020-01-01', status: 'unsupported', dep: {} }, { product: 'y', eol: true, dep: {} }] }, today: '2026-07-01' }).events.map(e => [e.type, e.product, e.since]), [['eol', 'y', null]]);
});

test('the health and state notices read in French', () => {
	const { noticeText } = require('../lib/reports/text/view');
	assert.match(noticeText('the last 3 checks were incomplete; the last one: OSV down', 'fr'), /^les 3 dernières vérifications étaient incomplètes\u202F; la dernière\u00A0: OSV down$/);
	assert.match(noticeText('the last 4 checks were not complete; the last one failed: boom', 'fr'), /n’étaient pas complètes.*a échoué\u00A0: boom/);
	assert.match(noticeText('the saved state of this entry could not be read (state.json and its copy) and no earlier findings are kept; every finding at the level is alerted as new', 'fr'), /^l’état enregistré/);
});

test('V12: a lock held across a suspend is busy, not stuck: the time held is monotonic', async t => {
	const { settings } = entry(t);
	await checkEntry(settings, { notify: false, injected: { runScan: scan([]) } });
	const file = path.join(store.entryDir('system', 'db'), 'lock'), { BUSY_LIMIT_MS } = require('../lib/watch/check');
	const mono = Number(process.hrtime.bigint() / 1000000n);
	// Written 14 h ago by the wall clock (the machine slept), one minute ago by the monotonic clock.
	fs.writeFileSync(file, JSON.stringify({ pid: process.pid, boot: store.bootIdentity(), mono: mono - 60000, heartbeat: 60000, token: 'e'.repeat(32), at: new Date(Date.now() - BUSY_LIMIT_MS - 3600000).toISOString() }));
	const r = await checkEntry(settings, { notify: false, injected: { runScan: scan([]) } });
	assert.equal(r.status, 'busy');
	assert.equal(store.readState('system', 'db').failures || 0, 0);
});

test('F16: a check that only resolves is not an "alerts" check in status.json', async t => {
	const { settings } = entry(t);
	await checkEntry(settings, { notify: false, injected: { runScan: scan([finding('CVE-1', 'a')]) } });
	const r = await checkEntry(settings, { notify: false, injected: { runScan: scan([]) } });
	assert.deepEqual(r.events.map(e => e.type), ['resolved']);
	const state = store.readState('system', 'db');
	assert.equal(state.lastCheck.alerts, 0); assert.equal(state.lastCheck.resolved, 1);
	const entryStatus = require('../lib/watch/status').buildStatus().entries.find(e => e.name === 'db');
	assert.equal(entryStatus.lastCheck.result, 'ok');
});

test('a check whose target no covering source checked resolves nothing and is "not assessed" in status.json, never "ok"', async t => {
	const { settings } = entry(t);
	await checkEntry(settings, { notify: false, injected: { runScan: scan([finding('CVE-1', 'a')]) } });
	// Offline, the saved data held nothing covering the packages: the finding is gone, nothing was checked.
	const unassessed = async (s, { out }) => {
		const d = doc([], { freshness: { notAssessed: [{ artifactTargetId: null, group: 'application', packages: 1, ecosystems: ['npm'] }],
			uncheckedItems: [{ id: 'a@1', name: 'a', version: '1', ecosystem: 'npm' }] } });
		fs.mkdirSync(out, { recursive: true });
		fs.writeFileSync(path.join(out, 'findings.json'), JSON.stringify(d));
		return { doc: d, inventory: null, collectedAt: new Date().toISOString(), incomplete: [], failure: null, log: path.join(out, 'check.log') };
	};
	const r = await checkEntry(settings, { notify: false, injected: { runScan: unassessed } });
	assert.equal(r.complete, true, 'a limit, not incomplete');
	assert.deepEqual(r.events.map(e => e.type), [], 'not resolved');
	assert.deepEqual(r.notAssessed, ['project — 1 application package(s) (npm)']);
	assert.deepEqual(Object.values(store.readState('system', 'db').alerted).map(f => f.id), ['CVE-1'], 'still followed');
	const entryStatus = require('../lib/watch/status').buildStatus().entries.find(e => e.name === 'db');
	assert.equal(entryStatus.lastCheck.result, 'not-assessed');
	assert.match(entryStatus.lastCheck.reason, /^not assessed: project — 1 application package/);
	// The status page says it, not "up to date".
	const view = require('../lib/reports/status/view.js');
	const page = String(view.render({ schema: 'vigievuln-watch-status/1', generatedAt: new Date().toISOString(), entries: [entryStatus] }, { lang: 'en', now: Date.now() }));
	assert.match(page, /No package checked/);
	assert.doesNotMatch(page, /state ok/);
	// Checked again with the packages covered: now resolved.
	const back = await checkEntry(settings, { notify: false, injected: { runScan: scan([]) } });
	assert.deepEqual(back.events.map(e => e.type), ['resolved']);
});

test('V4: an offline check against saved data older than the last check resolves nothing; newer data does', async t => {
	const { settings } = entry(t);
	const at = day => `2026-12-${day}T08:00:00.000Z`;
	const withChecks = (findings, mode, checkedAt) => async (s, { out }) => {
		const d = doc(findings, { generatedAt: at(checkedAt), freshness: { mode, perSource: { osv: { checked: 1 } }, savedData: [],
			coordinates: [{ id: 'a@1', ecosystem: 'npm', checks: { osv: at(checkedAt) } }] } });
		fs.mkdirSync(out, { recursive: true });
		fs.writeFileSync(path.join(out, 'findings.json'), JSON.stringify(d));
		return { doc: d, inventory: null, collectedAt: new Date().toISOString(), incomplete: [], failure: null, log: path.join(out, 'check.log') };
	};
	await checkEntry(settings, { notify: false, injected: { runScan: withChecks([finding('CVE-1', 'a')], 'online', 20) } });
	// Offline, an older imported cache that predates the advisory: the finding is not resolved.
	const old = await checkEntry(settings, { notify: false, injected: { runScan: withChecks([], 'offline', 10) } });
	assert.deepEqual(old.events.map(e => e.type), []);
	assert.deepEqual(Object.values(store.readState('system', 'db').alerted).map(f => f.id), ['CVE-1'], 'still followed');
	// Offline with saved data newer than the first check: resolved.
	const newer = await checkEntry(settings, { notify: false, injected: { runScan: withChecks([], 'offline', 21) } });
	assert.deepEqual(newer.events.map(e => e.type), ['resolved']);
});

test('status: a check whose verification is complete but whose collection was partial is "incomplete", with its reason', async t => {
	entry(t);
	const at = new Date().toISOString();
	const verification = { state: 'complete', asOf: at, coordinates: { total: 1, verified: 1, unverified: 0, notCheckable: 0 }, unverified: [],
		units: [{ id: 'a@1', kind: 'npm', state: 'verified', checks: { osv: at }, by: 'osv', at }] };
	const runScan = async (settings, { out }) => {
		const d = doc([], { verification });
		fs.mkdirSync(out, { recursive: true });
		fs.writeFileSync(path.join(out, 'findings.json'), JSON.stringify(d));
		return { doc: d, inventory: null, collectedAt: at, incomplete: ['the collection was partial: cannot read /var/lib/dpkg/status.d'], failure: null, log: path.join(out, 'check.log') };
	};
	await checkEntry(store.readSettings('system', 'db'), { injected: { runScan } });
	await checkEntry(store.readSettings('system', 'db'), { injected: { runScan } });
	const s = require('../lib/watch/status').buildStatus({ nextRun: () => null }).entries.find(e => e.name === 'db');
	assert.equal(s.lastCheck.result, 'incomplete');
	assert.match(s.lastCheck.reason, /the collection was partial/);
});
