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
const { readLockText, lockError, isObject, NOT_A_LOCK, missingProblem } = require('./lockfile');

/** JSON text without comments and trailing commas; strings are left as they are. One pass, whatever the text. */
function strictJson(text) {
	const out = [];
	let start = 0, comma = -1; // the last comma, while nothing but blanks and comments follows it
	for (let i = 0; i < text.length;) {
		const c = text[i];
		if (c === '"') {
			for (i++; i < text.length && text[i] !== '"'; i++) if (text[i] === '\\') i++;
			i++; comma = -1;
		} else if (c === '/' && (text[i + 1] === '/' || text[i + 1] === '*')) {
			const line = text[i + 1] === '/', end = text.indexOf(line ? '\n' : '*/', i + 2);
			if (!line && end === -1) break; // not closed: JSON.parse refuses it
			out.push(text.slice(start, i), ' ');
			start = i = end === -1 ? text.length : line ? end : end + 2;
		} else {
			if (c === ',') { out.push(text.slice(start, i), ','); comma = out.length - 1; start = i + 1; }
			else if (c === '}' || c === ']') { if (comma >= 0) out[comma] = ''; comma = -1; }
			else if (!/\s/.test(c)) comma = -1;
			i++;
		}
	}
	return out.join('') + text.slice(start);
}

/** "debug/ms" → ["debug", "ms"], "@a/b/@c/d" → ["@a/b", "@c/d"] */
const segments = key => key.match(/@[^/]+\/[^/]+|[^/]+/g) || [];
const LOCAL = /^(?:file|link|workspace|root):/;

function parseBunLock(filePath) {
	// Required here: parse.js exports this parser.
	const { classifyLockGraph, splitDescriptor, normaliseNpmVersion } = require('./parse');
	const text = readLockText(filePath);
	let doc;
	try { doc = JSON.parse(strictJson(text)); }
	catch (e) { throw lockError(filePath, 'invalid JSON', e.message); }
	if (!isObject(doc)) throw lockError(filePath, NOT_A_LOCK);
	if (!isObject(doc.workspaces)) throw lockError(filePath, 'no workspaces');
	if (doc.packages !== undefined && !isObject(doc.packages)) throw lockError(filePath, 'unexpected packages section');
	for (const info of Object.values(doc.workspaces)) if (!isObject(info)) throw lockError(filePath, 'unexpected workspace entry');

	const nodes = new Map(), local = new Map(), infoOf = new Map();
	for (const [key, value] of Object.entries(doc.packages || {})) {
		const at = Array.isArray(value) ? splitDescriptor(value[0]) : null;
		if (!at) throw lockError(filePath, 'unexpected package entry');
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

	// The keys as a tree: an ancestor is one step away, whatever the depth.
	const tree = { children: new Map(), parent: null, key: null };
	for (const key of infoOf.keys()) {
		let place = tree;
		for (const name of segments(key)) {
			if (!place.children.has(name)) place.children.set(name, { children: new Map(), parent: place, key: null });
			place = place.children.get(name);
		}
		place.key = key;
	}
	const find = (base, name) => {
		let place = tree;
		for (const step of segments(base)) { const next = place.children.get(step); if (!next) break; place = next; }
		for (; place; place = place.parent) {
			const key = place.children.get(name)?.key ?? null;
			if (key !== null) return key;
		}
		return null;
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

	const missing = new Set();
	for (const info of Object.values(doc.workspaces)) for (const [name, scope] of declared(info, true)) {
		if ((scope === 'prod' || scope === 'dev') && !info.unresolved?.includes?.(name) && !info.optionalDependencies?.[name] && find(info === doc.workspaces[''] ? '' : info.name || '', name) === null) missing.add(name);
	}

	return {
		manifestPath: filePath,
		manifestType: 'bun.lock',
		packageName: doc.workspaces['']?.name || null,
		lockfileVersion: doc.lockfileVersion ?? null,
		deps: classifyLockGraph(nodes, roots),
		parseError: missingProblem(missing.size),
		names: new Set([...infoOf.keys()].map(key => segments(key).at(-1))),
		find: (dir, name) => {
			const info = Object.hasOwn(doc.workspaces, dir === '.' ? '' : dir) ? doc.workspaces[dir === '.' ? '' : dir] : {}, key = find(dir === '.' ? '' : info.name || '', name), node = nodes.get(key);
			const spec = ['dependencies', 'devDependencies', 'optionalDependencies'].map(section => info[section]?.[name]).find(s => s !== undefined);
			if (key === null) return spec === undefined ? null : { spec, versions: [] };
			return { spec, link: !node, versions: node ? [{ name: node.name, version: node.version }] : [] };
		},
		// Workspace members this lockfile covers, as paths relative to it.
		importers: Object.keys(doc.workspaces).filter(Boolean),
	};
}

module.exports = { parseBunLock };
