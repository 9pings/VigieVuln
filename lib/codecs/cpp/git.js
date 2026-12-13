'use strict';
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const zlib = require('node:zlib');
const { readBounded, textFile, relativePath, within } = require('./read');
const { validCommit } = require('../../providers/osv/repository-identity');
const digest = bytes => crypto.createHash('sha1').update(bytes).digest();
const objectHash = (type, bytes) => digest(Buffer.concat([Buffer.from(`${type} ${bytes.length}\0`), bytes])).toString('hex');

function parseIndex(bytes) {
	if (bytes.length < 32 || bytes.toString('ascii', 0, 4) !== 'DIRC'
		|| !digest(bytes.subarray(0, -20)).equals(bytes.subarray(-20))) throw Error('corrupt Git index');
	const version = bytes.readUInt32BE(4), count = bytes.readUInt32BE(8);
	if (![2, 3].includes(version) || count > 100000) throw Error('unsupported Git index version or size');
	const entries = new Map(), end = bytes.length - 20;
	let offset = 12;
	for (let n = 0; n < count; n++) {
		const start = offset;
		if (offset + 62 > end) throw Error('truncated Git index entry');
		const mode = bytes.readUInt32BE(offset + 24), oid = bytes.subarray(offset + 40, offset + 60).toString('hex');
		const flags = bytes.readUInt16BE(offset + 60), stage = (flags >>> 12) & 3;
		offset += 62;
		if (flags & 0x4000) {
			if (version !== 3 || offset + 2 > end) throw Error('invalid extended Git index entry');
			offset += 2;
		}
		const zero = bytes.indexOf(0, offset);
		if (zero < offset || zero >= end || zero - offset > 4096) throw Error('invalid Git index path');
		const name = new TextDecoder('utf-8', { fatal: true }).decode(bytes.subarray(offset, zero));
		if (!relativePath(name) || ((flags & 0xfff) !== 0xfff && (flags & 0xfff) !== zero - offset)) throw Error('invalid Git index path length');
		offset = start + Math.ceil((zero + 1 - start) / 8) * 8;
		if (offset > end || bytes.subarray(zero, offset).some(b => b !== 0)) throw Error('invalid Git index padding');
		if (entries.has(name) || stage) entries.set(name, { conflict: true });
		else entries.set(name, { mode, oid, stage });
	}
	while (offset < end) {
		if (offset + 8 > end) throw Error('truncated Git index extension');
		const signature = bytes.toString('ascii', offset, offset + 4), size = bytes.readUInt32BE(offset + 4);
		if (!/^[A-Z]/.test(signature)) throw Error('unsupported mandatory Git index extension');
		offset += 8 + size;
		if (offset > end) throw Error('truncated Git index extension');
	}
	return entries;
}
function gitDirectory(root) {
	const file = path.join(root, '.git'), stat = fs.lstatSync(file);
	if (stat.isSymbolicLink()) throw Error('Git metadata symlink not read');
	if (stat.isDirectory()) return file;
	const m = /^gitdir: (.+)\s*$/.exec(textFile(file, root).trim());
	if (!m) throw Error('invalid gitdir pointer');
	const git = path.resolve(root, m[1]);
	if (!within(root, git)) throw Error('external gitdir unavailable in bounded source reader');
	return git;
}
function looseObject(git, oid, root, state) {
	if (state.cache?.has(oid)) return state.cache.get(oid);
	if (!validCommit(oid) || ++state.objects > 128) throw Error('Git object limit');
	const bytes = zlib.inflateSync(readBounded(path.join(git, 'objects', oid.slice(0, 2), oid.slice(2)), root), { maxOutputLength: 4 * 1024 * 1024 });
	state.bytes += bytes.length;
	if (state.bytes > 16 * 1024 * 1024 || digest(bytes).toString('hex') !== oid) throw Error('invalid or oversized Git object');
	const zero = bytes.indexOf(0), header = /^(commit|tree|blob|tag) ([0-9]+)$/.exec(bytes.toString('ascii', 0, zero));
	if (zero < 0 || !header || Number(header[2]) !== bytes.length - zero - 1) throw Error('invalid Git object header');
	const object = { type: header[1], bytes: bytes.subarray(zero + 1) };
	state.cache?.set(oid, object);
	return object;
}
function headTree(git, root, state) {
	let head = textFile(path.join(git, 'HEAD'), root).trim();
	if (head.startsWith('ref: ')) {
		const ref = head.slice(5);
		if (!ref.startsWith('refs/') || !relativePath(ref)) throw Error('invalid HEAD reference');
		try { head = textFile(path.join(git, ref), root).trim(); }
		catch (error) {
			if (error.code !== 'ENOENT') throw error;
			const line = textFile(path.join(git, 'packed-refs'), root).split('\n').find(line => line.endsWith(` ${ref}`));
			head = line?.split(' ')[0];
		}
	}
	const commit = looseObject(git, head, root, state);
	if (commit.type !== 'commit') throw Error('HEAD object is not a commit');
	const tree = /^tree ([a-f0-9]{40})\n/.exec(commit.bytes.toString('utf8'))?.[1];
	if (!tree) throw Error('commit tree unavailable');
	return tree;
}
function treeEntry(git, oid, parts, root, state) {
	if (parts.length > 64) throw Error('Git tree depth limit');
	const object = looseObject(git, oid, root, state);
	if (object.type !== 'tree') throw Error('expected Git tree object');
	let offset = 0, match = null;
	while (offset < object.bytes.length) {
		const space = object.bytes.indexOf(32, offset), zero = object.bytes.indexOf(0, space);
		if (space < offset || zero < space || zero + 21 > object.bytes.length) throw Error('truncated Git tree');
		const mode = object.bytes.toString('ascii', offset, space), name = new TextDecoder('utf-8', { fatal: true }).decode(object.bytes.subarray(space + 1, zero));
		if (!/^(40000|100644|100755|120000|160000)$/.test(mode) || !relativePath(name) || name.includes('/')) throw Error('invalid Git tree entry');
		const entry = { mode: parseInt(mode, 8), oid: object.bytes.subarray(zero + 1, zero + 21).toString('hex') };
		if (name === parts[0]) { if (match) throw Error('duplicate Git tree entry'); match = entry; }
		offset = zero + 21;
	}
	if (parts.length === 1 || !match) return match;
	if (match.mode !== 0o40000) return null;
	return treeEntry(git, match.oid, parts.slice(1), root, state);
}
function readGitlinks(root, paths, modulesText) {
	const result = new Map();
	try {
		const git = gitDirectory(root);
		const config = textFile(path.join(git, 'config'), root);
		if (/objectformat\s*=\s*sha256/i.test(config)) throw Error('SHA-256 Git repositories are not supported');
		let index = null;
		try { index = parseIndex(readBounded(path.join(git, 'index'), root, 16 * 1024 * 1024)); }
		catch (error) { if (error.code !== 'ENOENT') throw error; }
		const modules = index?.get('.gitmodules');
		if (index && (!modules || modules.conflict || ![0o100644, 0o100755].includes(modules.mode) || modules.oid !== objectHash('blob', Buffer.from(modulesText)))) throw Error('working .gitmodules differs from the index');
		const state = { objects: 0, bytes: 0, cache: new Map() };
		let tree = null, treeError = null;
		try { tree = headTree(git, root, state); } catch (error) { treeError = error.message; }
		if (!index && !tree) throw Error(`Git tree unavailable: ${treeError}`);
		if (tree) {
			const recorded = treeEntry(git, tree, ['.gitmodules'], root, state);
			if (!recorded || ![0o100644, 0o100755].includes(recorded.mode) || recorded.oid !== objectHash('blob', Buffer.from(modulesText)))
				throw Error('working .gitmodules differs from HEAD');
		}
		for (const name of paths) {
			let entry = index?.get(name), head = null;
			if (tree) {
				try { head = treeEntry(git, tree, name.split('/'), root, state); }
				catch (error) { result.set(name, { reason: `Git tree unavailable: ${error.message}` }); continue; }
			}
			if (index && tree && (entry?.oid !== head?.oid || entry?.mode !== head?.mode)) {
				result.set(name, { reason: 'Git index/HEAD disagreement' }); continue;
			}
			if (!index) entry = head;
			result.set(name, entry && !entry.conflict && entry.mode === 0o160000 && validCommit(entry.oid)
				? { commit: entry.oid, observation: index ? 'index' : 'tree', headComparison: tree ? 'agrees' : 'unavailable' }
				: { reason: 'Git commit unavailable (missing or conflicted gitlink)' });
		}
	} catch (error) {
		for (const name of paths) result.set(name, { reason: error.code === 'ENOENT' ? 'Git metadata unavailable (source archive or incomplete repository)' : error.message });
	}
	return result;
}
module.exports = { parseIndex, readGitlinks, objectHash };
