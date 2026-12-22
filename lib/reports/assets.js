'use strict';
/**
 * lib/reports/assets.js — the files the reports read at run time (the page scripts and styles, the bundled
 * templates and their alert texts), through one door.
 *
 * Node reads them from the installed package. The standalone executable (bun build --compile) cannot: its
 * __dirname is the build machine's path. There, every file under lib/reports/ is served from the copies
 * Bun embeds through assets-files.mjs (import … with { type: 'file' }, as hivex-wasm.mjs does for the WASM
 * file), and nothing under lib/reports/ is read from the disk. Paths outside lib/reports/ (a user's
 * template, an output directory) are always the real file system.
 *
 * Text assets are read with their line endings normalised to LF: a page hashes its script and styles for
 * its Content-Security-Policy, and the browser hashes the element's text after the HTML tokenizer has
 * turned CRLF and CR into LF. Normalised before hashing and embedding, the bytes written are the bytes
 * hashed, whatever line endings a checkout gave the files (.gitattributes keeps them LF too).
 *
 *   node lib/reports/assets.js --write   regenerate assets-files.mjs after adding or removing an asset
 */
const fs = require('node:fs');
const path = require('node:path');

const ROOT = __dirname;
// The directories whose files are read at run time, relative to lib/reports/.
const DIRS = ['html/app', 'status', 'fleet', 'templates/builtin'];
const TEXT = new Set(['.js', '.mjs', '.css', '.json', '.txt', '.svg', '.md']);
const isText = file => TEXT.has(path.extname(file).toLowerCase());
const normalize = text => text.replace(/\r\n?/g, '\n');

let embedded = process.versions.bun ? require('./assets-files.mjs').default : null;

/** The path relative to lib/reports/ ('/' separators) of a path inside it, else null. */
function inside(p) {
	const rel = path.relative(ROOT, path.resolve(String(p)));
	if (rel === '') return '';
	if (rel.startsWith('..') || path.isAbsolute(rel)) return null;
	return rel.split(path.sep).join('/');
}
const notFound = p => Object.assign(new Error(`ENOENT: no such file or directory, '${p}'`), { code: 'ENOENT', path: String(p) });
// Embedded mode: the file a relative path designates, and the directories the embedded files imply.
const embeddedFile = rel => embedded && Object.hasOwn(embedded, rel) ? embedded[rel] : null;
const embeddedDir = rel => embedded && Object.keys(embedded).some(k => rel === '' || k.startsWith(rel + '/'));
const where = p => { const rel = inside(p); return embedded && rel != null ? { rel } : null; };

function readFileSync(p, encoding) {
	const e = where(p);
	let bytes;
	if (e) { const file = embeddedFile(e.rel); if (!file) throw notFound(p); bytes = fs.readFileSync(file); }
	else bytes = fs.readFileSync(p);
	if (inside(p) != null && isText(String(p))) bytes = Buffer.from(normalize(bytes.toString('utf8')), 'utf8');
	return encoding ? bytes.toString(encoding) : bytes;
}
function existsSync(p) {
	const e = where(p);
	if (!e) return fs.existsSync(p);
	return !!embeddedFile(e.rel) || embeddedDir(e.rel);
}
function statSync(p, options) {
	const e = where(p);
	if (!e) return fs.statSync(p, options);
	const file = embeddedFile(e.rel);
	if (file) { const s = fs.statSync(file); return { isFile: () => true, isDirectory: () => false, size: s.size, mtimeMs: s.mtimeMs }; }
	if (embeddedDir(e.rel)) return { isFile: () => false, isDirectory: () => true, size: 0, mtimeMs: 0 };
	if (options && options.throwIfNoEntry === false) return undefined;
	throw notFound(p);
}
function readdirSync(p, options = {}) {
	const e = where(p);
	if (!e) return fs.readdirSync(p, options);
	if (!embeddedDir(e.rel)) throw notFound(p);
	const prefix = e.rel === '' ? '' : e.rel + '/', entries = new Map();
	for (const key of Object.keys(embedded)) {
		if (!key.startsWith(prefix)) continue;
		const [name, ...rest] = key.slice(prefix.length).split('/');
		entries.set(name, rest.length > 0 || entries.get(name) === true);
	}
	const names = [...entries.keys()].sort();
	return options.withFileTypes ? names.map(name => ({ name, isFile: () => !entries.get(name), isDirectory: () => entries.get(name), isSymbolicLink: () => false })) : names;
}
/** A directory copied to a real one (a template to start from): file by file, through this module. */
function copyDir(source, target) {
	fs.mkdirSync(target, { recursive: true });
	for (const entry of readdirSync(source, { withFileTypes: true })) {
		const from = path.join(source, entry.name), to = path.join(target, entry.name);
		if (entry.isDirectory()) copyDir(from, to); else fs.writeFileSync(to, readFileSync(from));
	}
}

/** Every asset file on disk, relative to lib/reports/, sorted. */
function listAssetFiles(root = ROOT) {
	const out = [];
	const walk = rel => {
		for (const entry of fs.readdirSync(path.join(root, rel), { withFileTypes: true })) {
			const child = rel + '/' + entry.name;
			if (entry.isDirectory()) walk(child); else if (entry.isFile()) out.push(child);
		}
	};
	for (const dir of DIRS) walk(dir);
	return out.sort();
}
/** The text of assets-files.mjs for a list of files. */
function assetsModule(files) {
	const lines = ['// Generated by `node lib/reports/assets.js --write`: the report assets Bun embeds in the standalone CLI', '// (lib/reports/assets.js). Do not edit; regenerate after adding or removing a file.'];
	files.forEach((f, i) => lines.push(`import f${i} from './${f}' with { type: 'file' };`));
	lines.push('export default {', ...files.map((f, i) => `\t${JSON.stringify(f)}: f${i},`), '};', '');
	return lines.join('\n');
}

/** Tests: serve lib/reports/ from a map { relative path: real file } as the executable does; null: the disk. */
function useEmbedded(map) { embedded = map || null; }

module.exports = { ROOT, DIRS, readFileSync, existsSync, statSync, readdirSync, copyDir, listAssetFiles, assetsModule, useEmbedded, inside, normalize, isText };

if (require.main === module) {
	if (process.argv[2] !== '--write') { console.error('usage: node lib/reports/assets.js --write'); process.exit(2); }
	fs.writeFileSync(path.join(ROOT, 'assets-files.mjs'), assetsModule(listAssetFiles()));
	console.log(`assets-files.mjs: ${listAssetFiles().length} files`);
}
