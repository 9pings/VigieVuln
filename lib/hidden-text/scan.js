/**
 * lib/hidden-text/scan.js — walk a source tree for runs of invisible characters.
 *
 * Reuses the shared prune policy (lib/inventory/path-filter), like the certificate and
 * binary walkers. Every regular file is read; binary content is left to the binary
 * codec. Local reads only — no network, ever.
 *
 * @author: N.BRAUN
 * @email: pp9ping@gmail.com
 */
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { findRunsInBuffer } = require("./detect");

// Same default-skip set the other file walkers use.
const SKIP = new Set([
	".git", ".idea", ".vscode", "node_modules", "dist", "build", "out",
	"target", "vendor", "testdata", ".svn", ".hg", ".gradle", ".cache",
]);

// A text file larger than this is not read; it is listed as not examined.
const MAX_FILE = 32 * 1024 * 1024;
const RUNS_KEPT = 20;

/**
 * Findings of one file: null, or
 * { path, sha256, runs, characters, longest, kinds, occurrences }
 *  runs        number of runs in the file; characters: invisible characters they hold
 *  longest     the longest run (detect.js shape); kinds: the kinds present
 *  occurrences the first RUNS_KEPT runs, in order of appearance
 */
function inspectHiddenText(file, evidencePath = file) {
	const buf = fs.readFileSync(file);
	const runs = findRunsInBuffer(buf);
	if (!runs.length) return null;
	return {
		path: evidencePath,
		sha256: crypto.createHash("sha256").update(buf).digest("hex"),
		runs: runs.length,
		characters: runs.reduce((n, r) => n + r.length, 0),
		longest: runs.reduce((a, r) => r.length > a.length ? r : a),
		kinds: [...new Set(runs.map(r => r.kind))].sort(),
		occurrences: runs.slice(0, RUNS_KEPT),
	};
}

/**
 * Walk `dir`. Returns { findings, examined, notExamined }:
 *  findings    one entry per file holding at least one run, longest run first
 *  examined    files read
 *  notExamined [{ path, reason }] — files that could not be read or exceed MAX_FILE
 * @param {string} dir
 * @param {{srcRoot?, excludePath?, defaultExcludes?, maxFileBytes?, onProgress?}} opts
 */
function scanHiddenText(dir, opts = {}) {
	const result = { findings: [], examined: 0, notExamined: [] };
	if (!dir) return result;
	const { makeDirFilter } = require("../inventory/path-filter");
	const skipDir = makeDirFilter({
		srcRoot: opts.srcRoot || dir, defaultSkip: SKIP,
		excludePath: opts.excludePath, useDefaults: opts.defaultExcludes !== false,
	});
	const limit = opts.maxFileBytes ?? MAX_FILE;
	const stack = [dir];
	while (stack.length) {
		const cur = stack.pop();
		let entries;
		try { entries = fs.readdirSync(cur, { withFileTypes: true }); }
		catch (error) { result.notExamined.push({ path: cur, reason: error.code || error.message }); continue; }
		for (const e of entries) {
			const fp = path.join(cur, e.name);
			if (e.isDirectory()) { if (!skipDir(fp, e.name)) stack.push(fp); continue; }
			if (!e.isFile()) continue;
			try {
				const size = fs.statSync(fp).size;
				if (!size) continue;
				if (size > limit) { if (looksLikeText(fp)) result.notExamined.push({ path: fp, reason: `larger than ${limit} bytes` }); continue; }
				result.examined++;
				opts.onProgress?.(fp);
				const finding = inspectHiddenText(fp);
				if (finding) result.findings.push(finding);
			} catch (error) { result.notExamined.push({ path: fp, reason: error.code || error.message }); }
		}
	}
	result.findings.sort((a, b) => b.longest.length - a.longest.length || String(a.path).localeCompare(String(b.path)));
	result.notExamined.sort((a, b) => String(a.path).localeCompare(String(b.path)));
	return result;
}

/** First 8 KiB without a NUL byte, or a UTF-16 byte-order mark: the file is text. */
function looksLikeText(fp) {
	let fd;
	try {
		fd = fs.openSync(fp, "r");
		const head = Buffer.alloc(8192);
		const n = fs.readSync(fd, head, 0, head.length, 0);
		if (n >= 2 && ((head[0] === 0xff && head[1] === 0xfe) || (head[0] === 0xfe && head[1] === 0xff))) return true;
		return !head.subarray(0, n).includes(0);
	} catch { return false; } finally { if (fd !== undefined) fs.closeSync(fd); }
}

module.exports = { scanHiddenText, inspectHiddenText, SKIP, MAX_FILE };
