'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { pushHosted, deleteHosted } = require('../lib/watch/hosted');
const { createSnapshot } = require('../lib/artifacts/scan');

const ID = '12345678-1234-1234-1234-123456789abc';
function service({ projects = [], conflict = false } = {}) {
	const calls = [];
	const fetcher = async (url, init) => {
		const call = { path: url.replace('https://www.vigievuln.fr', ''), method: init.method, body: init.body ? JSON.parse(init.body) : null };
		calls.push(call);
		if (call.path === '/v1/projects' && call.method === 'GET') return Response.json({ projects });
		if (call.path === `/v1/projects/${ID}` && call.method === 'GET') return projects.length ? Response.json({ project: projects[0] }) : new Response('', { status: 404 });
		if (call.path === '/v1/projects' && call.method === 'POST') return Response.json({ project: { id: ID, name: call.body.name, revision: 1 } });
		if (call.path === `/v1/projects/${ID}` && call.method === 'PUT') return conflict ? new Response('', { status: 409 }) : Response.json({ project: { ...projects[0], revision: projects[0].revision + 1 } });
		if (call.path === `/v1/projects/${ID}` && call.method === 'DELETE') return Response.json({ deleted: true });
		throw new Error('unexpected ' + call.method + ' ' + call.path);
	};
	return { calls, fetcher, session: async () => ({ token: 'account_session' }) };
}
function project(t) {
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-watch-hosted-'));
	t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
	fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'shop', dependencies: { demo: '1.2.3' } }));
	return dir;
}

test('a project is created under its entry name, then updated with its revision only when its content changed', async t => {
	const dir = project(t), s = service();
	const settings = { kind: 'project', name: 'shop', source: dir, watch: { excludePath: [] } };
	const first = await pushHosted(settings, { session: s.session, fetcher: s.fetcher });
	assert.equal(first.pushed, true); assert.equal(first.projectId, ID);
	assert.deepEqual(s.calls.map(c => `${c.method} ${c.path}`), ['GET /v1/projects', 'POST /v1/projects']);
	assert.equal(s.calls[1].body.name, 'project shop');
	assert.deepEqual(s.calls[1].body.descriptor.deps.map(d => [d.name, d.version]), [['demo', '1.2.3']]);
	assert.ok(!JSON.stringify(s.calls[1].body).includes(dir), 'no path leaves the machine');
	const same = await pushHosted(settings, { hosted: { projectId: ID, digest: first.digest, pushedAt: new Date().toISOString() }, session: async () => { throw new Error('no session needed'); }, fetcher: s.fetcher });
	assert.equal(same.pushed, false);
	fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'shop', dependencies: { demo: '1.2.4' } }));
	const s2 = service({ projects: [{ id: ID, name: 'project shop', revision: 3 }] });
	const updated = await pushHosted(settings, { hosted: { projectId: ID, digest: first.digest }, session: s2.session, fetcher: s2.fetcher });
	assert.equal(updated.revision, 4);
	assert.deepEqual(s2.calls.map(c => `${c.method} ${c.path}`), [`GET /v1/projects/${ID}`, `PUT /v1/projects/${ID}`]);
	assert.equal(s2.calls[1].body.revision, 3);
	const s3 = service({ projects: [{ id: ID, name: 'project shop', revision: 3 }], conflict: true });
	await assert.rejects(pushHosted(settings, { hosted: { projectId: ID }, session: s3.session, fetcher: s3.fetcher }), /revision conflict/);
	const s5 = service(); await deleteHosted(ID, { session: s5.session, fetcher: s5.fetcher });
	assert.deepEqual(s5.calls.map(c => `${c.method} ${c.path}`), [`DELETE /v1/projects/${ID}`]);
});

test('a system sends fad-system/1 built from its inventory', async t => {
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-watch-hosted-'));
	t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
	const inventory = path.join(dir, 'inventory.json');
	fs.writeFileSync(inventory, JSON.stringify(createSnapshot([{ id: 'rootfs-inventory:sha256:x', kind: 'rootfs', metadata: { acquisition: { kind: 'rootfs-directory', source: '/' }, hostname: 'db-01' },
		distribution: { id: 'debian', versionId: '12', codename: 'bookworm', name: 'Debian GNU/Linux 12 (bookworm)' },
		packages: [{ name: 'openssl', version: '3.0.15-1~deb12u1', architecture: 'amd64', manager: 'dpkg', sourceName: 'openssl', sourceVersion: '3.0.15-1~deb12u1', ownedPaths: ['/usr/bin/openssl'] }],
		deps: [], coverage: [], warnings: [] }])));
	const s = service();
	const pushed = await pushHosted({ kind: 'system', name: 'db', source: '/' }, { inventory, session: s.session, fetcher: s.fetcher });
	assert.equal(pushed.pushed, true);
	const body = s.calls[1].body;
	assert.equal(body.name, 'system db');
	assert.deepEqual(body.descriptor.targets, [{ kind: 'host', label: null, distribution: { id: 'debian', versionId: '12', codename: 'bookworm', name: 'Debian GNU/Linux 12 (bookworm)' },
		manager: 'dpkg', packages: [['openssl', '3.0.15-1~deb12u1', 'amd64', null, null, null]] }]);
	assert.ok(!JSON.stringify(body).includes('db-01') && !JSON.stringify(body).includes('/usr/bin'));
});

test('--exclude keeps internal packages off the hosted service, for a project and for a system', async t => {
	const dir = project(t);
	fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'shop', dependencies: { demo: '1.2.3', '@acme/billing': '2.0.0' } }));
	const s = service();
	const pushed = await pushHosted({ kind: 'project', name: 'shop', source: dir, watch: { excludePath: [] }, hostedExclude: '^@acme' }, { session: s.session, fetcher: s.fetcher });
	assert.equal(pushed.pushed, true);
	const sent = JSON.stringify(s.calls[1].body);
	assert.ok(sent.includes('"demo"') && !sent.includes('acme') && !sent.includes('billing'), 'the internal package is not sent');

	const inventory = path.join(dir, 'inventory.json');
	fs.writeFileSync(inventory, JSON.stringify(createSnapshot([{ id: 'rootfs-inventory:sha256:x', kind: 'rootfs', metadata: { acquisition: { kind: 'rootfs-directory', source: '/' } },
		distribution: { id: 'debian', versionId: '12', codename: 'bookworm', name: 'Debian GNU/Linux 12 (bookworm)' },
		packages: [{ name: 'openssl', version: '3.0.15-1~deb12u1', architecture: 'amd64', manager: 'dpkg', sourceName: 'openssl', sourceVersion: '3.0.15-1~deb12u1' },
			{ name: 'acme-agent-common', version: '4.1', architecture: 'all', manager: 'dpkg', sourceName: 'acme-agent', sourceVersion: '4.1' }],
		deps: [], coverage: [], warnings: [] }])));
	const s2 = service();
	const system = await pushHosted({ kind: 'system', name: 'db', source: '/', hostedExclude: '^acme-agent$' }, { inventory, session: s2.session, fetcher: s2.fetcher });
	assert.deepEqual(s2.calls[1].body.descriptor.targets[0].packages.map(p => p[0]), ['openssl'], 'matched through its source package');
	assert.deepEqual(system.leftOut, [{ target: 'host', reason: 'excluded by --exclude', count: 1 }]);
});

test('a hosted project is never adopted by its name: each entry creates its own, or attaches by id when told', async t => {
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-watch-hosted-'));
	t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
	const inventory = path.join(dir, 'inventory.json');
	fs.writeFileSync(inventory, JSON.stringify(createSnapshot([{ id: 'rootfs-inventory:sha256:x', kind: 'rootfs', metadata: { acquisition: { kind: 'rootfs-directory', source: '/' } },
		distribution: { id: 'debian', versionId: '12' }, packages: [{ name: 'openssl', version: '3.0.15-1~deb12u1', architecture: 'amd64', manager: 'dpkg', sourceName: 'openssl', sourceVersion: '3.0.15-1~deb12u1' }],
		deps: [], coverage: [], warnings: [] }])));
	const OTHER = 'aaaaaaaa-1234-1234-1234-123456789abc';
	const settings = { kind: 'system', name: 'host', id: '3f9a1c0d2b7e4a51', source: '/' };
	// Another machine of the account already watches its own "system host".
	const s = service({ projects: [{ id: OTHER, name: 'system host', revision: 7 }] });
	const pushed = await pushHosted(settings, { inventory, session: s.session, fetcher: s.fetcher });
	assert.deepEqual(s.calls.map(c => `${c.method} ${c.path}`), ['GET /v1/projects', 'POST /v1/projects'], 'the other machine\'s project is not touched');
	assert.equal(s.calls[1].body.name, 'system host (3f9a1c)');
	assert.deepEqual([pushed.projectId, pushed.created, pushed.name], [ID, true, 'system host (3f9a1c)']);
	// The project it remembers was deleted on the service: a new one, said.
	const gone = service();
	const again = await pushHosted(settings, { inventory, hosted: { projectId: ID, digest: 'old', pushedAt: '2026-12-01T00:00:00.000Z' }, session: gone.session, fetcher: gone.fetcher });
	assert.deepEqual(gone.calls.map(c => `${c.method} ${c.path}`), [`GET /v1/projects/${ID}`, 'GET /v1/projects', 'POST /v1/projects']);
	assert.equal(again.created, true); assert.equal(gone.calls[2].body.name, 'system host');
	// Attached on purpose (watch update --hosted-project): updated with its revision.
	const attached = service({ projects: [{ id: ID, name: 'system host', revision: 3 }] });
	const updated = await pushHosted(settings, { inventory, hosted: { projectId: ID, attached: true }, session: attached.session, fetcher: attached.fetcher });
	assert.deepEqual(attached.calls.map(c => `${c.method} ${c.path}`), [`GET /v1/projects/${ID}`, `PUT /v1/projects/${ID}`]);
	assert.deepEqual([updated.revision, updated.created], [4, false]);
	// An id given that the service does not know is refused, never replaced by a new project.
	const unknown = service();
	await assert.rejects(pushHosted(settings, { inventory, hosted: { projectId: ID, attached: true }, session: unknown.session, fetcher: unknown.fetcher }), /no hosted project 12345678-.* --hosted-project/);
	assert.ok(!unknown.calls.some(c => c.method === 'POST'));
	// Attached, sent to, then deleted on the service: refused too, never created again.
	const deleted = service();
	await assert.rejects(pushHosted(settings, { inventory, hosted: { projectId: ID, attached: true, digest: 'old', pushedAt: '2026-12-01T00:00:00.000Z' }, session: deleted.session, fetcher: deleted.fetcher }),
		/the hosted project 12345678-.* this entry is attached to is no longer on this account/);
	assert.ok(!deleted.calls.some(c => c.method === 'POST'));
});

test('a check keeps the attachment of its hosted project after the first push', async t => {
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-watch-hosted-'));
	const store = require('../lib/watch/store');
	store.setRoot(path.join(dir, 'watch'));
	t.after(() => { store.setRoot(null); fs.rmSync(dir, { recursive: true, force: true }); });
	const settings = { name: 'db', kind: 'system', id: '3f9a1c0d2b7e4a51', source: path.join(dir, 'inventory.json'), sourceType: 'inventory', tags: [], watch: {},
		level: 'high', mail: [], command: null, webhook: null, webhookFormat: 'json', hosted: true };
	store.writeSettings('system', 'db', settings);
	store.writeState('system', 'db', { hosted: { projectId: ID, attached: true, attachedAt: '2026-12-01T00:00:00.000Z' } });
	const scan = async (s, { out }) => {
		const doc = { schema: 'fad-findings/1', cve: [], summary: { scanReliable: true }, warnings: [], coverage: [] };
		fs.mkdirSync(out, { recursive: true }); fs.writeFileSync(path.join(out, 'findings.json'), JSON.stringify(doc));
		return { doc, inventory: null, incomplete: [], failure: null };
	};
	const seen = [];
	const pushHosted = async (s, { hosted }) => { seen.push(hosted); return { pushed: true, projectId: ID, revision: (hosted.revision || 0) + 1, digest: `d${seen.length}`, name: 'system host' }; };
	const { checkEntry } = require('../lib/watch/check');
	await checkEntry(settings, { notify: false, injected: { runScan: scan, pushHosted } });
	assert.equal(store.readState('system', 'db').hosted.attached, true, 'still attached after the first push');
	await checkEntry(settings, { notify: false, injected: { runScan: scan, pushHosted } });
	assert.equal(seen[1].attached, true, 'the second push still knows it is attached');
});

test('the service cap of system inventories is said plainly, with its Retry-After, never as a project failure', async t => {
	const dir = project(t);
	const settings = { kind: 'project', name: 'shop', source: dir, watch: { excludePath: [] } };
	const capped = headers => async (url, init) => init.method === 'GET'
		? Response.json({ projects: [] })
		: Response.json({ error: 'the service is not accepting new system inventories right now; retry later', code: 'system_inventory_capacity' }, { status: 503, headers });
	const session = async () => ({ token: 'account_session' });
	await assert.rejects(pushHosted(settings, { session, fetcher: capped({ 'retry-after': '3600' }) }), error =>
		error.code === 'SYSTEM_INVENTORY_CAPACITY' && error.retryAfterSeconds === 3600 &&
		/^the service is not accepting new system inventories for now; the local watch continues; the hosted copy is not sent again for 60 min$/.test(error.message));
	await assert.rejects(pushHosted(settings, { session, fetcher: capped({}) }), /not accepting new system inventories for now; the local watch continues; the next check sends it again$/);
	// project push gets the same cause, with when to retry.
	const { createProject } = require('../lib/service/project-client');
	await assert.rejects(createProject({ session: 's', name: 'system db', descriptor: { schema: 'fad-deps/2', deps: [] }, fetcher: capped({ 'retry-after': '90' }) }),
		error => error.code === 'SYSTEM_INVENTORY_CAPACITY' && /not accepting new system inventories for now; retry after 90s$/.test(error.message));
});

test('F16: a hosted project deleted on the service is created again within a day though the content is unchanged', async t => {
	const dir = project(t), settings = { kind: 'project', name: 'shop', source: dir, watch: { excludePath: [] } };
	const first = await pushHosted(settings, { session: service().session, fetcher: service().fetcher });
	const day = 24 * 3600000, pushedAt = new Date(Date.now() - day - 60000).toISOString();
	// Still there: asked once a day, nothing sent.
	const there = service({ projects: [{ id: ID, name: 'project shop', revision: 2 }] });
	const kept = await pushHosted(settings, { hosted: { projectId: ID, digest: first.digest, pushedAt }, session: there.session, fetcher: there.fetcher });
	assert.deepEqual(there.calls.map(c => `${c.method} ${c.path}`), [`GET /v1/projects/${ID}`]);
	assert.equal(kept.pushed, false); assert.ok(kept.verifiedAt);
	// Deleted: created again.
	const gone = service();
	const again = await pushHosted(settings, { hosted: { projectId: ID, digest: first.digest, pushedAt }, session: gone.session, fetcher: gone.fetcher });
	assert.deepEqual(gone.calls.map(c => `${c.method} ${c.path}`), [`GET /v1/projects/${ID}`, 'GET /v1/projects', 'POST /v1/projects']);
	assert.equal(again.created, true);
});

test('F16: a creation whose answer was lost is found again, never created twice', async t => {
	const dir = project(t), settings = { kind: 'project', name: 'shop', source: dir, watch: { excludePath: [] } };
	const asked = [];
	const lost = service();
	const fetcher = async (url, init) => { const r = await lost.fetcher(url, init); if (init.method === 'POST') throw new Error('socket hang up'); return r; };
	await assert.rejects(pushHosted(settings, { session: lost.session, fetcher, onCreating: name => asked.push(name) }));
	assert.deepEqual(asked, ['project shop']);
	// The service did create it: the next check updates that one.
	const s = service({ projects: [{ id: ID, name: 'project shop', revision: 1, createdAt: Date.now() }] });
	const next = await pushHosted(settings, { hosted: { creating: { name: 'project shop', at: new Date().toISOString() } }, session: s.session, fetcher: s.fetcher });
	assert.deepEqual(s.calls.map(c => `${c.method} ${c.path}`), ['GET /v1/projects', `PUT /v1/projects/${ID}`]);
	assert.deepEqual([next.projectId, next.created, next.recovered], [ID, false, true]);
});

// Third review, finding 8: the name a creation asked for is not enough to adopt a project.
const OTHER = '87654321-4321-4321-4321-cba987654321';
function account({ projects = [], refuse = null, lose = false } = {}) {
	const calls = [];
	const fetcher = async (url, init) => {
		const call = { path: url.replace('https://www.vigievuln.fr', ''), method: init.method, body: init.body ? JSON.parse(init.body) : null };
		calls.push(call);
		if (call.path === '/v1/projects' && call.method === 'GET') return Response.json({ projects: projects.map(({ descriptor, ...meta }) => meta) });
		const one = projects.find(p => call.path === `/v1/projects/${p.id}`);
		if (one && call.method === 'GET') return Response.json({ project: one });
		if (one && call.method === 'PUT') return Response.json({ project: { ...one, descriptor: undefined, revision: one.revision + 1 } });
		if (call.path === '/v1/projects' && call.method === 'POST') {
			if (refuse) return Response.json({ error: 'project limit reached (1)', code: 'quota_exceeded' }, { status: refuse });
			const created = { id: ID, name: call.body.name, revision: 1, createdAt: Date.now(), descriptor: call.body.descriptor };
			projects.push(created);
			if (lose) throw new Error('socket hang up');
			return Response.json({ project: created });
		}
		throw new Error('unexpected ' + call.method + ' ' + call.path);
	};
	return { calls, projects, fetcher, session: async () => ({ token: 'account_session' }) };
}

test('R8: a definite refusal of the creation says so: the name asked for is not kept to adopt a project later', async t => {
	const dir = project(t), settings = { kind: 'project', name: 'shop', source: dir, watch: { excludePath: [] } };
	const s = account({ refuse: 403 });
	const error = await pushHosted(settings, { session: s.session, fetcher: s.fetcher, onCreating: () => {} }).catch(e => e);
	assert.equal(error.creationRefused, true);
	// A reply lost on the way is not a refusal.
	const lost = account({ lose: true });
	const unknown = await pushHosted(settings, { session: lost.session, fetcher: lost.fetcher, onCreating: () => {} }).catch(e => e);
	assert.ok(unknown instanceof Error);
	assert.equal(unknown.creationRefused, undefined);
});

test('R8: a project of the same name at revision 1 is adopted only when its creation time and content are the ones asked', async t => {
	const dir = project(t), settings = { kind: 'project', name: 'shop', source: dir, watch: { excludePath: [] } };
	let creating = null;
	const lost = account({ lose: true });
	await assert.rejects(pushHosted(settings, { session: lost.session, fetcher: lost.fetcher, onCreating: (name, extra) => { creating = { name, at: new Date().toISOString(), ...extra }; } }));
	assert.ok(creating.content, 'the content asked for is recorded with the name');
	const mine = lost.projects[0];
	// Another machine's project: same name, revision 1, other content.
	const theirs = { id: OTHER, name: 'project shop', revision: 1, createdAt: Date.now(), descriptor: { schema: 'fad-deps/2', deps: [{ ecosystem: 'npm', namespace: '', name: 'other', version: '9.9.9', versions: ['9.9.9'] }] } };
	const s = account({ projects: [theirs] });
	const next = await pushHosted(settings, { hosted: { creating }, session: s.session, fetcher: s.fetcher });
	assert.equal(next.created, true, 'not adopted: a new project is created');
	assert.ok(!s.calls.some(c => c.method === 'PUT' && c.path === `/v1/projects/${OTHER}`), 'the other machine\'s project is never overwritten');
	// Same content but created long before the creation asked for: not this one either.
	const old = account({ projects: [{ ...mine, id: OTHER, createdAt: Date.parse(creating.at) - 2 * 3600000 }] });
	const again = await pushHosted(settings, { hosted: { creating }, session: old.session, fetcher: old.fetcher });
	assert.ok(!old.calls.some(c => c.method === 'PUT'), 'not adopted');
	assert.equal(again.created, true);
	// The one this entry created: adopted.
	const found = account({ projects: [mine] });
	const adopted = await pushHosted(settings, { hosted: { creating }, session: found.session, fetcher: found.fetcher });
	assert.deepEqual([adopted.projectId, adopted.recovered], [ID, true]);
});

test('R8: in a check, a refused creation clears the name; a check stopped during the creation keeps its alert', async t => {
	const store = require('../lib/watch/store'), { checkEntry } = require('../lib/watch/check');
	const dir = project(t), root = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-watch-hosted-check-'));
	store.setRoot(path.join(root, 'watch'));
	t.after(() => { store.setRoot(null); fs.rmSync(root, { recursive: true, force: true }); });
	const settings = { name: 'shop', kind: 'project', source: dir, sourceType: 'directory', tags: [], watch: { excludePath: [] }, level: 'high', mail: [], command: null,
		webhook: null, webhookFormat: 'json', hosted: true };
	store.writeSettings('project', 'shop', settings);
	const finding = id => ({ id, severity: 'CRITICAL', cvss: 9.8, kev: false, fixVersion: null, references: [], aliases: [], dep: { ecosystem: 'npm', coord: 'demo', version: '1.2.3', scope: 'runtime', isDev: false, provenance: 'lockfile' } });
	const scan = findings => async (s, { out }) => {
		const d = { schema: 'fad-findings/1', cve: findings, summary: { scanReliable: true }, warnings: [], coverage: [] };
		fs.mkdirSync(out, { recursive: true }); fs.writeFileSync(path.join(out, 'findings.json'), JSON.stringify(d));
		return { doc: d, inventory: null, incomplete: [], failure: null };
	};
	const refused = account({ refuse: 403 });
	await checkEntry(settings, { notify: false, session: refused.session, injected: { runScan: scan([]), fetcher: refused.fetcher } });
	assert.equal(store.readState('project', 'shop').hosted.creating, undefined, 'a definite refusal leaves no name to adopt');
	// Stopped during the creation (a reboot): what is on disk at the moment of the request is all that would
	// remain. The new finding is either not yet recorded as alerted, or its alert is already queued.
	const sink = path.join(root, 'receive');
	fs.writeFileSync(sink, '#!/bin/sh\ncat > /dev/null\n', { mode: 0o755 });
	store.writeSettings('project', 'shop', { ...settings, command: sink });
	const notify = require('../lib/watch/notify'), atRequest = [];
	const service = account({ lose: true });
	const fetcher = async (url, init) => {
		if (init.method === 'POST') {
			const onDisk = store.readState('project', 'shop');
			atRequest.push({ alerted: Object.values(onDisk.alerted || {}).some(f => f.id === 'CVE-1'), creating: onDisk.hosted?.creating?.name || null,
				queued: notify.readPending('project', 'shop').some(p => p.alert.events.some(e => e.id === 'CVE-1')) });
		}
		return service.fetcher(url, init);
	};
	await checkEntry(store.readSettings('project', 'shop'), { session: service.session, injected: { runScan: scan([finding('CVE-1')]), fetcher } });
	assert.equal(atRequest.length, 1);
	assert.ok(!atRequest[0].alerted || atRequest[0].queued, `on disk during the creation: CVE-1 alerted ${atRequest[0].alerted}, its alert queued ${atRequest[0].queued}`);
	assert.equal(atRequest[0].creating, 'project shop', 'the name asked for is on disk before the request');
});
