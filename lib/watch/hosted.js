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
	return error;
}

/**
 * → { pushed: bool, projectId, revision, digest, leftOut } ; throws on failure (the next check retries).
 * hosted: the entry's remembered { projectId, digest }.
 */
async function pushHosted(settings, { inventory, hosted = {}, session, warn = () => {}, fetcher } = {}) {
	const origin = require('../service/project-client').serviceOrigin(settings.hostedService);
	const { descriptor, leftOut } = await descriptorOf(settings, inventory, warn);
	const digest = crypto.createHash('sha256').update(JSON.stringify(descriptor)).digest('hex');
	if (hosted.projectId && hosted.digest === digest) return { pushed: false, projectId: hosted.projectId, revision: hosted.revision, digest, leftOut };
	const token = (await session()).token;
	const name = `${settings.kind === 'system' ? 'system' : 'project'} ${settings.name}`;
	try {
		let current = null;
		if (hosted.projectId) {
			try {
				const data = await projectRequest(`/v1/projects/${hosted.projectId}`, { session: token, fetcher, origin });
				if (!validProject(data.project) || data.project.id.toLowerCase() !== hosted.projectId.toLowerCase()) throw new Error('invalid project service response');
				current = data.project;
			} catch (error) { if (error.status !== 404) throw error; }
		}
		if (!current) {
			// The entry's hosted project is found by its exact name; another project is never replaced.
			const data = await projectRequest('/v1/projects', { session: token, fetcher, origin });
			if (!Array.isArray(data.projects) || !data.projects.every(validProject)) throw new Error('invalid project service response');
			const matches = data.projects.filter(p => p.name === name);
			if (matches.length > 1) throw new Error(`several hosted projects are named "${name}"; remove the extra ones (vigievuln project status)`);
			current = matches[0] || null;
		}
		const result = current ? await updateProject({ session: token, id: current.id, revision: current.revision, descriptor, fetcher, origin })
			: await createProject({ session: token, name, descriptor, fetcher, origin });
		if (!validProject(result?.project) || (current && result.project.id !== current.id)) throw new Error('invalid project service response');
		return { pushed: true, projectId: result.project.id, revision: result.project.revision, digest, leftOut };
	} catch (error) { throw serviceError(error); }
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

module.exports = { pushHosted, deleteHosted, descriptorOf, sessionProvider };
