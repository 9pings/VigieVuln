'use strict';

function canonicalRepository(value) {
	if (typeof value !== 'string' || value.length > 2048 || !/^https:\/\//.test(value)
		|| /[\s\\%\x00-\x1f\x7f]/.test(value)) return null;
	try {
		const url = new URL(value);
		if (url.username || url.password || url.port || url.search || url.hash
			|| !url.hostname.includes('.') || !/^\/[A-Za-z0-9._~+/-]+$/.test(url.pathname)
			|| value.split('/').some(s => s === '.' || s === '..')) return null;
		const pathname = url.pathname.replace(/\/$/, '').replace(/\.git$/, '');
		if (!pathname || pathname === '/') return null;
		return `https://${url.hostname}${pathname}`;
	} catch { return null; }
}
const validCommit = value => typeof value === 'string' && /^[a-fA-F0-9]{40}$/.test(value) && !/^0+$/.test(value);
const validTag = value => typeof value === 'string' && value.length <= 256 && /^[A-Za-z0-9][A-Za-z0-9._+/-]*$/.test(value)
	&& !value.includes('..') && !value.includes('//') && !value.endsWith('/') && !value.endsWith('.lock');
function normalizeRepositoryQuery(kind, params) {
	if (!params || typeof params !== 'object' || Object.getPrototypeOf(params) !== Object.prototype) throw Error('invalid OSV repository query');
	const field = kind === 'repository-tag' ? 'tag' : kind === 'repository-commit' ? 'commit' : null;
	if (!field || Object.keys(params).some(k => !['repository', field, 'page_token'].includes(k))) throw Error('invalid OSV repository query');
	const repository = canonicalRepository(params.repository);
	if (!repository || !(field === 'tag' ? validTag(params.tag) : validCommit(params.commit))) throw Error('invalid OSV repository identity');
	if (params.page_token !== undefined && (typeof params.page_token !== 'string' || !/^[\x21-\x7e]{1,2048}$/.test(params.page_token))) throw Error('invalid OSV page token');
	return { repository, [field]: field === 'commit' ? params.commit.toLowerCase() : params.tag,
		...(params.page_token ? { page_token: params.page_token } : {}) };
}
module.exports = { canonicalRepository, validCommit, validTag, normalizeRepositoryQuery };
