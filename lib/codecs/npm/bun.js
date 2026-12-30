'use strict';
/**
 * lib/codecs/npm/bun.js — bun.lock, the text lockfile of Bun 1.2 and later (lockfileVersion 0 to 2).
 *
 * JSON with trailing commas. `workspaces` holds what each package.json declares ("" is the root) and `packages`
 * the installed tree, keyed by where a package is found: "ms" for everybody, "debug/ms" for `debug` alone. A
 * dependency `d` of the package at `a/b` is the first of `a/b/d`, `a/d`, `d` that exists. The first item of a
 * value says what it is, under its real name even when the key is an alias:
 *   npm        ["ms@2.1.3", registry, info, integrity]
 *   git, URL   ["x@github:user/repo#hash", info, …]   no version of the registry
 *   file, link ["x@file:vendor/x", info]              the project's own code: what it declares is declared by the project
 *   workspace  ["x@workspace:packages/x"]             described in `workspaces`
 *   root       ["x@root:", …]
 * bun.lockb, the binary format of Bun 1.1 and earlier, is not read.
 */
const fs = require('fs');

/** JSON text without comments and trailing commas; strings are left as they are. */
function strictJson(text) {
	return text.replace(/^\uFEFF/, '')
		.replace(/("(?:[^"\\]|\\.)*")|\/\/[^\n]*|\/\*[\s\S]*?\*\//g, (_, string) => string || ' ')
		.replace(/("(?:[^"\\]|\\.)*")|,(?=\s*[}\]])/g, (_, string) => string || '');
}

/** "debug/ms" → ["debug", "ms"], "@a/b/@c/d" → ["@a/b", "@c/d"] */
const segments = key => key.match(/@[^/]+\/[^/]+|[^/]+/g) || [];
const LOCAL = /^(?:file|link|workspace|root):/;

function parseBunLock(filePath) {
	// Required here: parse.js exports this parser.
	const { classifyLockGraph, splitDescriptor, normaliseNpmVersion } = require('./parse');
	let doc;
	try { doc = JSON.parse(strictJson(fs.readFileSync(filePath, 'utf8'))); }
	catch (e) { throw new Error(`bun.lock parse failed (${filePath}): ${e.message}`); }
	if (!doc || typeof doc !== 'object' || !doc.workspaces || typeof doc.workspaces !== 'object') throw new Error(`bun.lock parse failed (${filePath}): no workspaces`);

	const nodes = new Map(), local = new Map(), infoOf = new Map();
	for (const [key, value] of Object.entries(doc.packages || {})) {
		const at = Array.isArray(value) ? splitDescriptor(value[0]) : null;
		if (!at) throw new Error(`bun.lock parse failed (${filePath}): unexpected package entry`);
		const info = value.find(item => item && typeof item === 'object') || {};
		infoOf.set(key, info);
		// A local archive is a package somebody else made: it stays in the inventory, without a version.
		if (LOCAL.test(at.range) && !/\.(?:tgz|tar\.gz|tar)$/i.test(at.range)) { local.set(key, at.range); continue; }
		const npm = /^\d/.test(at.range) && value.length > 2, installed = segments(key).at(-1);
		nodes.set(key, {
			name: at.name,
			version: npm ? at.range : /^https?:/i.test(at.range) ? normaliseNpmVersion(at.range) : null,
			children: new Set(),
			aliases: new Set(installed === at.name ? [] : [installed]),
			resolved: npm ? value[1] || null : at.range,
			integrity: [...value].reverse().find(item => typeof item === 'string' && /^sha\d+-/.test(item)) || null,
		});
	}

	const find = (base, name) => {
		for (let path = segments(base); ; path = path.slice(0, -1)) {
			const key = [...path, name].join('/');
			if (infoOf.has(key)) return key;
			if (!path.length) return null;
		}
	};
	// What a package.json asks for: [name, scope]. An optional peer counts when the lock has it: `bun install
	// --production` then installs it, even if only a development dependency had brought it.
	const declared = (info, development) => {
		const left = new Set(info.unresolved || []), out = [];
		const add = (section, scope, skip) => { for (const name of Object.keys(info[section] || {})) if (!skip?.has(name)) out.push([name, scope]); };
		add('dependencies', 'prod');
		add('optionalDependencies', 'optional', left);
		add('peerDependencies', 'peer');
		if (development) add('devDependencies', 'dev');
		return out;
	};
	// The packages reached from `base`, through the local folders on the way.
	const reach = (base, info, development, visit, seen = new Set()) => {
		for (const [name, scope] of declared(info, development)) {
			const key = find(base, name);
			if (key === null) continue;
			if (nodes.has(key)) visit(key, scope);
			else if (/^(?:file|link):/.test(local.get(key)) && !seen.has(key)) {
				seen.add(key);
				reach(key, infoOf.get(key), false, (id, inner) => visit(id, scope === 'prod' ? inner : scope), seen);
			}
		}
	};
	for (const [key, node] of nodes) reach(key, infoOf.get(key), false, id => { if (id !== key) node.children.add(id); });
	const roots = [];
	for (const [dir, info] of Object.entries(doc.workspaces)) reach(dir === '' ? '' : info.name || '', info, true, (id, scope) => roots.push({ id, scope }));

	return {
		manifestPath: filePath,
		manifestType: 'bun.lock',
		packageName: doc.workspaces['']?.name || null,
		lockfileVersion: doc.lockfileVersion ?? null,
		deps: classifyLockGraph(nodes, roots),
		// Workspace members this lockfile covers, as paths relative to it.
		importers: Object.keys(doc.workspaces).filter(Boolean),
	};
}

module.exports = { parseBunLock };
