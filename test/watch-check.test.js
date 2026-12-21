'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const store = require('../lib/watch/store');
const { checkEntry } = require('../lib/watch/check');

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
	assert.equal(r.hosted.pushed, false); assert.match(r.hosted.skipped, /incomplete/);
	const state = store.readState('system', 'db');
	assert.deepEqual([state.hosted.revision, state.hosted.digest], [1, 'd1'], 'the last hosted copy is kept');
	assert.ok(state.hosted.skippedAt);
	r = await checkEntry(settings, { notify: false, injected: { runScan: scan([finding('CVE-1', 'a')]), pushHosted } });
	assert.equal(pushes.length, 2, 'the next complete check sends it');
	assert.equal(store.readState('system', 'db').hosted.skippedAt, undefined);
});
