'use strict';
const fs = require('node:fs');
const path = require('node:path');
const MAX_BYTES = 2 * 1024 * 1024;

function within(root, file) {
	const rel = path.relative(root, file);
	return rel === '' || !rel.startsWith(`..${path.sep}`) && rel !== '..' && !path.isAbsolute(rel);
}
function readBounded(file, root, maxBytes = MAX_BYTES) {
	root = path.resolve(root); file = path.resolve(file);
	if (!within(root, file)) throw Error('path outside source root');
	// Refuse symlinks in every component, including Git metadata pointers.
	let current = root;
	for (const part of ['', ...path.relative(root, file).split(path.sep).filter(Boolean)]) {
		if (part) current = path.join(current, part);
		if (fs.lstatSync(current).isSymbolicLink()) throw Error('symlink not read');
	}
	const fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
	try {
		const stat = fs.fstatSync(fd);
		if (!stat.isFile() || stat.size > maxBytes) throw Error('not a bounded regular file');
		const buffer = Buffer.alloc(stat.size + 1);
		const size = fs.readSync(fd, buffer, 0, buffer.length, 0);
		if (size !== stat.size) throw Error('file changed while reading');
		return buffer.subarray(0, size);
	} finally { fs.closeSync(fd); }
}
function textFile(file, root) {
	const bytes = readBounded(file, root);
	const text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
	if (text.includes('\0')) throw Error('NUL in text declaration');
	return text;
}
function relativePath(value) {
	return typeof value === 'string' && value.length > 0 && value.length <= 1024
		&& !/^[A-Za-z]:|^[/\\]|[\\\x00-\x1f\x7f]/.test(value)
		&& value.split('/').every(p => p && p !== '.' && p !== '..');
}
function sections(text) {
	const result = [], seen = new Set();
	let section, count = 0;
	for (const raw of text.split(/\r?\n/)) {
		const line = raw.trim();
		if (!line || /^[#;]/.test(line)) continue;
		if (++count > 10000) throw Error('declaration line limit');
		const header = /^\[([^\]]+)\]$/.exec(line);
		if (header) {
			if (seen.has(header[1])) throw Error('duplicate section');
			seen.add(header[1]); section = { name: header[1], lines: [] }; result.push(section);
		} else {
			if (!section) throw Error('content outside a section');
			section.lines.push(line);
		}
	}
	return result;
}
module.exports = { readBounded, textFile, relativePath, sections, within };
