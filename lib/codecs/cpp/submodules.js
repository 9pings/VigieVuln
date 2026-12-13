'use strict';
const { relativePath } = require('./read');
const { readGitlinks } = require('./git');

function parseModules(text) {
	const modules = [], names = new Set(), paths = new Set();
	let current, count = 0;
	for (const raw of text.split(/\r?\n/)) {
		const line = raw.trim();
		if (!line || /^[#;]/.test(line)) continue;
		if (++count > 10000) throw Error('submodule declaration limit');
		const header = /^\[submodule "([^"\\\x00-\x1f]+)"\]$/.exec(line);
		if (header) {
			if (names.has(header[1])) throw Error('duplicate submodule name');
			names.add(header[1]); current = { name: header[1], fields: Object.create(null) }; modules.push(current); continue;
		}
		const field = /^([a-zA-Z][a-zA-Z0-9-]*)\s*=\s*(.*?)\s*$/.exec(line);
		if (!current || !field || Object.hasOwn(current.fields, field[1].toLowerCase())) throw Error('unsupported or duplicate .gitmodules declaration');
		let value = field[2];
		if (value.startsWith('"') && value.endsWith('"')) value = value.slice(1, -1);
		if (/["\\\x00-\x1f]/.test(value)) throw Error('unsupported .gitmodules escaping');
		current.fields[field[1].toLowerCase()] = value;
	}
	for (const m of modules) {
		if (!relativePath(m.fields.path) || paths.has(m.fields.path)) throw Error('unsafe or duplicate submodule path');
		paths.add(m.fields.path);
	}
	return modules;
}
function collectModules(text, root) {
	const modules = parseModules(text);
	const links = readGitlinks(root, modules.map(m => m.fields.path), text);
	return modules.map(m => {
		const link = links.get(m.fields.path);
		return { name: m.name, format: 'git-submodule', repository: m.fields.url, commit: link.commit,
			observation: link.observation || 'declared', relation: 'direct', reason: link.reason || null,
			declaration: m.fields, evidence: [{ path: m.fields.path, ...link, branch: m.fields.branch || null }] };
	});
}
module.exports = { parseModules, collectModules };
