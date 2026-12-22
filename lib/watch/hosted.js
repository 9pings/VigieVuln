'use strict';
/**
 * lib/watch/hosted.js — keep the hosted copy of a watched entry up to date.
 *
 * A project sends its fad-deps/2 descriptor (coordinates, versions, scopes: the private names
 * among them too, never source, paths or credentials); a system sends fad-system/1 (distribution
 * and packages per target, lib/inventory/system-descriptor.js). It is sent only when its content
 * changed since the last push, with the project's revision (compare-and-swap). The service then
 * watches it and e-mails by itself. Every exchange goes through pushHosted/deleteHosted, with the
 * service named per entry (settings.hostedService; default: the hosted VigieVuln service).
 */
const crypto = require('node:crypto');
const fs = require('node:fs');
const { projectRequest, createProject, updateProject } = require('../service/project-client');

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const validProject = p => p && UUID.test(p.id) && typeof p.name === 'string' && Number.isSafeInteger(p.revision) && p.revision > 0;

async function descriptorOf(settings, inventory, warn = () => {}) {
	if (settings.kind === 'project') {
		const descriptor = await require('../inventory/project-descriptor').collectDescriptor(settings.source,
			{ ecosystem: 'auto', excludePath: settings.watch?.excludePath || [], ignoreTest: !!settings.watch?.ignoreTest,
				...(settings.hostedExclude ? { exclude: settings.hostedExclude } : {}) }, warn);
		if (!descriptor.deps.length) throw new Error('no dependencies collected; nothing to send to the hosted service');
		return { descriptor, leftOut: [] };
	}
	if (!inventory) throw new Error('this check produced no inventory to send');
	const targets = require('../artifacts/scan').validateSnapshot(JSON.parse(fs.readFileSync(inventory, 'utf8')));
	return require('../inventory/system-descriptor').buildSystemDescriptor(targets, settings.hostedExclude ? { exclude: new RegExp(settings.hostedExclude) } : {});
}

function serviceError(error) {
	if (error.code === 'REVISION_CONFLICT') return new Error('the hosted project changed concurrently (revision conflict); the next check sends it again');
	if (error.code === 'UNAUTHORIZED') return new Error('the hosted service refused the session: run vigievuln login');
	// The service-wide cap of monitored system inventories (503 system_inventory_capacity): the hosted
	// part waits, the local watch does not. A Retry-After is kept: no push is tried before it.
	if (error.code === 'SYSTEM_INVENTORY_CAPACITY') {
		const wait = Number.isSafeInteger(error.retryAfterSeconds) && error.retryAfterSeconds > 0 ? error.retryAfterSeconds : null;
		return Object.assign(new Error(`${require('../service/project-client').SYSTEM_CAPACITY_TEXT}; the local watch continues${wait ? `; the hosted copy is not sent again for ${require('../providers/failure-cause').waitText(wait)}` : '; the next check sends it again'}`),
			{ code: error.code, ...(wait ? { retryAfterSeconds: wait } : {}) });
	}
	return error;
}

/**
 * → { pushed: bool, projectId, revision, digest, leftOut, created, name } ; throws on failure (the next check retries).
 * hosted: the entry's remembered { projectId, revision, digest, pushedAt, attached }.
 *
 * A hosted project is never adopted by its name: two machines of one account can watch entries of the
 * same name. The entry's project is the one it created, or the one attached on purpose (`watch update
 * <name> --hosted-project <id>`, hosted.attached). Created under "<kind> <name>", or with the start of
 * the entry's own id ("system host (3f9a1c)") when the account already has a project of that name.
 */
// Content unchanged, the project is not asked for more often than this: a project deleted on the service
// is created again within a day (it was never, while the content stayed the same).
const VERIFY_MS = 24 * 3600000;
// A project created by a request whose reply was lost was created around the time the request was recorded:
// within this margin (the clocks of the machine and of the service may differ by a few minutes).
const CREATION_MARGIN_MS = 15 * 60000;
// What a descriptor holds, whatever the order and the fields the service adds when it normalises it
// (lowercased ecosystems, sorted deps and packages, a summary): the identity of a creation's content.
function contentKey(descriptor) {
	const rows = [];
	for (const d of Array.isArray(descriptor?.deps) ? descriptor.deps : [])
		rows.push(['dep', String(d?.ecosystem || '').trim().toLowerCase(), d?.namespace || '', d?.name || '', d?.version || '']);
	for (const t of Array.isArray(descriptor?.targets) ? descriptor.targets : [])
		for (const p of Array.isArray(t?.packages) ? t.packages : [])
			rows.push(['package', t.kind || '', t.distribution?.id || '', t.distribution?.versionId || '', t.manager || '', ...(Array.isArray(p) ? p.slice(0, 3).map(x => x ?? '') : [])]);
	const lines = [...new Set(rows.map(r => JSON.stringify(r)))].sort();
	return crypto.createHash('sha256').update(String(descriptor?.schema || '') + '\n' + lines.join('\n')).digest('hex');
}
// The service answered the creation and refused it (a quota, a schema, the session, its capacity): no
// project was created, and the name asked for must not be used to adopt one later.
const definiteRefusal = error => (Number.isInteger(error?.status) && error.status >= 400 && error.status < 500) || error?.code === 'SYSTEM_INVENTORY_CAPACITY';
async function pushHosted(settings, { inventory, hosted = {}, session, warn = () => {}, fetcher, now = Date.now(), onCreating = null } = {}) {
	const origin = require('../service/project-client').serviceOrigin(settings.hostedService);
	const { descriptor, leftOut } = await descriptorOf(settings, inventory, warn);
	const digest = crypto.createHash('sha256').update(JSON.stringify(descriptor)).digest('hex');
	const unchanged = !!hosted.projectId && hosted.digest === digest;
	const verified = Date.parse(hosted.verifiedAt || hosted.pushedAt || '');
	if (unchanged && now - verified < VERIFY_MS) return { pushed: false, projectId: hosted.projectId, revision: hosted.revision, digest, leftOut, created: false, name: hosted.name || null };
	const token = (await session()).token;
	try {
		let current = null;
		if (hosted.projectId) {
			try {
				const data = await projectRequest(`/v1/projects/${hosted.projectId}`, { session: token, fetcher, origin });
				if (!validProject(data.project) || data.project.id.toLowerCase() !== hosted.projectId.toLowerCase()) throw new Error('invalid project service response');
				current = data.project;
				if (unchanged) return { pushed: false, projectId: current.id, revision: current.revision, digest, leftOut, created: false, name: current.name, verifiedAt: new Date(now).toISOString() };
			} catch (error) {
				if (error.status !== 404) throw error;
				// An id given by hand that the service does not know: a typo, or another account's project.
				if (hosted.attached && !hosted.pushedAt) throw new Error(`no hosted project ${hosted.projectId} on this account; check the id given with --hosted-project`);
				// Attached, sent to before, deleted since: an attached project is never replaced by a new one.
				if (hosted.attached) throw new Error(`the hosted project ${hosted.projectId} this entry is attached to is no longer on this account; attach another with --hosted-project <id>`);
			}
		}
		if (current) {
			const result = await updateProject({ session: token, id: current.id, revision: current.revision, descriptor, fetcher, origin });
			if (!validProject(result?.project) || result.project.id !== current.id) throw new Error('invalid project service response');
			return { pushed: true, projectId: result.project.id, revision: result.project.revision, digest, leftOut, created: false, name: result.project.name };
		}
		// A creation whose answer was lost (a timeout after the service created it): the project this entry
		// asked for is the one under the name it asked, never updated since (revision 1), created when it
		// asked, with the content it sent, and alone so. A name alone is not enough: another machine of the
		// account may watch an entry of the same name.
		if (hosted.creating?.name && !hosted.projectId) {
			const data = await projectRequest('/v1/projects', { session: token, fetcher, origin });
			const asked = Date.parse(hosted.creating.at || '');
			const candidates = (Array.isArray(data.projects) ? data.projects : []).filter(p => validProject(p) && p.name === hosted.creating.name && p.revision === 1 &&
				Number.isFinite(asked) && Number.isFinite(p.createdAt) && Math.abs(p.createdAt - asked) <= CREATION_MARGIN_MS);
			const mine = [];
			for (const p of candidates) {
				if (!hosted.creating.content) { mine.push(p); continue; }
				const one = await projectRequest(`/v1/projects/${p.id}`, { session: token, fetcher, origin });
				if (validProject(one?.project) && one.project.id === p.id && one.project.revision === 1 && contentKey(one.project.descriptor) === hosted.creating.content) mine.push(p);
			}
			if (mine.length === 1) {
				const result = await updateProject({ session: token, id: mine[0].id, revision: mine[0].revision, descriptor, fetcher, origin });
				if (!validProject(result?.project) || result.project.id !== mine[0].id) throw new Error('invalid project service response');
				return { pushed: true, projectId: result.project.id, revision: result.project.revision, digest, leftOut, created: false, recovered: true, name: result.project.name };
			}
		}
		const name = await projectName(settings, { token, fetcher, origin });
		let result;
		// Recorded before the request, with the content sent: a reply lost on the way is found again at the next check.
		const content = contentKey(descriptor);
		const create = async asked => {
			if (onCreating) await onCreating(asked, { content });
			try { return await createProject({ session: token, name: asked, descriptor, fetcher, origin }); }
			catch (error) { if (definiteRefusal(error)) error.creationRefused = true; throw error; }
		};
		try { result = await create(name); }
		catch (error) {
			// A service that refuses a second project of one name: the entry's own id makes it unique.
			if (error.status !== 409 || name !== baseName(settings)) throw error;
			result = await create(uniqueName(settings));
		}
		if (!validProject(result?.project)) throw new Error('invalid project service response');
		return { pushed: true, projectId: result.project.id, revision: result.project.revision, digest, leftOut, created: true, name: result.project.name };
	} catch (error) {
		const said = serviceError(error);
		if (error.creationRefused) said.creationRefused = true;
		throw said;
	}
}

const baseName = settings => `${settings.kind === 'system' ? 'system' : 'project'} ${settings.name}`;
const uniqueName = settings => `${baseName(settings)} (${String(settings.id || crypto.randomBytes(3).toString('hex')).slice(0, 6)})`;
// The account's projects are read only to keep two of them from sharing a name.
async function projectName(settings, { token, fetcher, origin }) {
	const data = await projectRequest('/v1/projects', { session: token, fetcher, origin });
	if (!Array.isArray(data.projects) || !data.projects.every(validProject)) throw new Error('invalid project service response');
	return data.projects.some(p => p.name === baseName(settings)) ? uniqueName(settings) : baseName(settings);
}

async function deleteHosted(projectId, { session, fetcher, service } = {}) {
	if (!UUID.test(projectId || '')) throw new Error('no hosted project is remembered for this entry');
	const origin = require('../service/project-client').serviceOrigin(service);
	try { await projectRequest(`/v1/projects/${projectId}`, { session: (await session()).token, method: 'DELETE', fetcher, origin }); }
	catch (error) { if (error.status === 404) return; throw serviceError(error); }
}

// The account session: prompts in a terminal, refuses otherwise (a scheduled check never prompts).
function sessionProvider(dependencies = {}) {
	return async () => {
		const { createAccountSessionStore } = require('../service/account-session');
		const { createAccountClient } = require('../service/account-client');
		const store = createAccountSessionStore(), account = createAccountClient({ sessionStore: store });
		return (await require('../cli-project-commands').ensureSignedIn({ account, store, ...dependencies })).session;
	};
}

module.exports = { pushHosted, deleteHosted, descriptorOf, sessionProvider, contentKey, UUID };
