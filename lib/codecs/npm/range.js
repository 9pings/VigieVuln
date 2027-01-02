'use strict';
/**
 * lib/codecs/npm/range.js — does a version satisfy a package.json range? satisfies(version, range) → true, false, or null
 * when one of them is not read (a tag, an address, a catalog). A prerelease within the bounds satisfies them: npm is
 * stricter, and the only use is to say that a lockfile cannot be up to date (./collect.js), never that it is.
 */
const compare = (a, b) => require('../../providers/osv/db').compareSemver(a, b);
const PARTIAL = /^([<>]=?|=|~>?|\^)?[v=]*(\d+|[xX*])(?:\.(\d+|[xX*]))?(?:\.(\d+|[xX*]))?(-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;

/** One comparator as bounds [[operator, version]], or null. */
function bounds(token) {
	const m = PARTIAL.exec(token);
	if (!m) return null;
	const [major, minor, patch] = [m[2], m[3], m[4]].map(n => n === undefined || /[xX*]/.test(n) ? null : n), op = m[1] || '=', next = n => String(BigInt(n) + 1n);
	if (major === null) return op === '<' || op === '>' ? [['<', '0.0.0-0']] : [];
	const from = `${major}.${minor ?? 0}.${minor === null ? 0 : patch ?? 0}${patch === null || minor === null ? '' : m[5] || ''}`;
	// The first version after everything a partial one covers: "1.2" → 1.3.0.
	const after = minor === null ? `${next(major)}.0.0` : `${major}.${next(minor)}.0`, whole = minor !== null && patch !== null;
	if (op === '^') return [['>=', from], ['<', major !== '0' || minor === null ? `${next(major)}.0.0` : minor !== '0' || patch === null ? `0.${next(minor)}.0` : `0.0.${next(patch)}`]];
	if (op[0] === '~') return [['>=', from], ['<', after]];
	if (whole) return [[op, from]];
	return { '=': [['>=', from], ['<', after]], '>': [['>=', after]], '>=': [['>=', from]], '<': [['<', from]], '<=': [['<', after]] }[op];
}
function satisfies(version, range) {
	const text = String(range ?? '').trim();
	if (text.length > 1024 || compare(String(version), String(version)) !== 0) return null;
	let found = false;
	for (const part of text.split('||')) {
		const hyphen = /^\s*(\S+)\s+-\s+(\S+)\s*$/.exec(part);
		const tokens = hyphen ? [`>=${hyphen[1]}`, `<=${hyphen[2]}`] : part.trim().replace(/([<>=~^])\s+/g, '$1').split(/\s+/).filter(Boolean);
		const all = tokens.map(bounds);
		if (all.includes(null)) return null;
		const holds = ([op, at]) => { const c = compare(String(version), at); return c === null ? null : op === '=' ? c === 0 : op === '<' ? c < 0 : op === '<=' ? c <= 0 : op === '>' ? c > 0 : c >= 0; };
		const results = all.flat().map(holds);
		if (results.includes(null)) return null;
		if (results.every(Boolean)) found = true;
	}
	return found;
}
module.exports = { satisfies };
