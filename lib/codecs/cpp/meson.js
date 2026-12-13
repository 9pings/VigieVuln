'use strict';
const { sections, relativePath } = require('./read');
const { validCommit, canonicalRepository } = require('../../providers/osv/repository-identity');

function parseWrap(text, name) {
	const parsed = sections(text), wraps = parsed.filter(s => s.name.startsWith('wrap-'));
	if (wraps.length !== 1) throw Error('expected one wrap source section');
	const section = wraps[0], fields = Object.create(null);
	for (const line of section.lines) {
		const match = /^([a-z][a-z0-9_-]*)\s*=\s*(.*)$/.exec(line);
		if (!match || Object.hasOwn(fields, match[1])) throw Error('invalid or duplicate wrap field');
		fields[match[1]] = match[2];
	}
	for (const field of ['directory', 'source_filename', 'patch_filename', 'patch_directory', 'filename']) {
		if (fields[field] !== undefined && !relativePath(fields[field])) throw Error(`unsafe wrap ${field}`);
	}
	if (fields['diff_files'] && fields['diff_files'].split(',').some(p => !relativePath(p.trim()))) throw Error('unsafe wrap diff_files');
	// Redirects, patch files and archives are recorded but never opened/downloaded.
	const modifications = Object.fromEntries(Object.entries(fields).filter(([k]) => k.startsWith('patch_') || k === 'diff_files'));
	const base = { name, format: 'meson-wrap', observation: 'declared', relation: 'unknown',
		declaration: { type: section.name, ...fields }, evidence: [{ section: section.name, fields }],
		modifications: Object.keys(modifications).length ? modifications : null };
	if (section.name !== 'wrap-git') return { ...base, reason: section.name === 'wrap-file' ? 'archive-upstream-binding-unavailable' : 'unsupported-wrap-kind' };
	const repository = canonicalRepository(fields.url), revision = fields.revision;
	// A branch can look like a release. Only an explicit tag ref or full commit
	// establishes the selector kind without asking a remote repository.
	const commit = validCommit(revision) ? revision : null;
	const tag = revision?.startsWith('refs/tags/') ? revision.slice(10) : null;
	return { ...base, repository, commit, tag,
		reason: !repository ? 'upstream-repository-unknown' : !commit && !tag ? 'ambiguous-git-revision' : null };
}
module.exports = { parseWrap };
