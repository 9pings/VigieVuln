'use strict';
// --timeout and --source-timeout accept up to 30 days. Node's setTimeout clamps any delay above
// 2^31−1 ms (about 24.8 days) to 1 ms: a budget of 25 to 30 days must still wait its whole length,
// never fire at once and stop every lookup as a spent time budget.
const {test} = require('node:test');
const assert = require('node:assert/strict');
const {createSourceCircuits, parseDuration} = require('../lib/providers/source-circuit');

const DAY = 86400000;
const tick = ms => new Promise(resolve => setTimeout(resolve, ms));

test('a scan time budget of 25 to 30 days does not fire after a millisecond', async () => {
	for (const raw of ['25d', '30d']) {
		const circuits = createSourceCircuits({deadlineMs: parseDuration(raw)});
		await tick(30);
		assert.equal(circuits.deadlineSignal().aborted, false, `--timeout ${raw} fired at once`);
		assert.equal(circuits.check('nvd'), null, `--timeout ${raw} blocks lookups at once`);
	}
});

test('a source time budget of 25 to 30 days does not fire after a millisecond', async () => {
	const circuits = createSourceCircuits({sourceBudgets: {nvd: parseDuration('30d')}});
	circuits.touch('nvd');
	await tick(30);
	assert.equal(circuits.budgetSignal('nvd').aborted, false, '--source-timeout nvd=30d fired at once');
	assert.equal(circuits.check('nvd'), null);
});

test('a long budget is waited in steps each within the range of a timer, and fires at its full length', () => {
	const timers = [];
	const setTimer = (fn, ms) => { timers.push({fn, ms}); return {unref() {}}; };
	const circuits = createSourceCircuits({deadlineMs: 30 * DAY, setTimer});
	let elapsed = 0;
	while (timers.length) {
		const {fn, ms} = timers.shift();
		assert.ok(ms >= 1 && ms <= 2 ** 31 - 1, `a step of ${ms} ms is outside the range of a timer`);
		assert.equal(circuits.deadlineSignal().aborted, false, `fired after ${elapsed} ms, before 30 days`);
		elapsed += ms; fn();
	}
	assert.equal(elapsed, 30 * DAY);
	assert.equal(circuits.deadlineSignal().aborted, true);
	assert.equal(circuits.check('nvd').reason, 'time-budget');
});

test('a short budget still fires on time', async () => {
	const circuits = createSourceCircuits({deadlineMs: 20});
	await tick(60);
	assert.equal(circuits.deadlineSignal().aborted, true);
});

test('--source-timeout refuses an unknown source name, as -d does', () => {
	const {parseSourceBudgets} = require('../lib/providers/source-circuit');
	assert.deepEqual(parseSourceBudgets('nvd=5m,nvd-mirror=2m,freexian=90s,osv=10m'), {nvd: 300000, 'nvd-mirror': 120000, freexian: 90000, osv: 600000});
	assert.throws(() => parseSourceBudgets('nvdd=5m'), /unknown source "nvdd".*nvd/);
});

test('a stopped network run clears its timers: no late time-budget notice in a long-lived process', async () => {
	const {startNetworkRun} = require('../lib/scan/network-run');
	const notices = [];
	const run = startNetworkRun({timeoutMs: 40, sourceBudgets: {nvd: 40}, noRefresh: false, maxAgeMs: 0}, {notify: m => notices.push(m)});
	run.circuits.touch('nvd');
	run.stop();
	await tick(100);
	assert.deepEqual(notices, []);
	assert.equal(run.circuits.deadlineSignal().aborted, false);
	assert.equal(run.circuits.check('nvd'), null);
	require('../lib/cache/policy').setRefreshPolicy({});
});
