'use strict';
/**
 * lib/reports/html/minify.js — a whitespace and comment minifier for the report's own script and
 * stylesheet (embedded in every report: the size budget is ~250 KB for both).
 *
 * It only removes comments and the whitespace between tokens; strings, template literals (their
 * text is HTML or a copied hand-over text) and regular expressions are copied as written. A line
 * break that separated two tokens stays a line break, so that automatic semicolon insertion reads
 * the code as before. The result is checked by the caller (new Function): on any doubt the
 * original text is used.
 */
const ID = /[A-Za-z0-9_$\u0080-\uffff]/;
// After these, a slash starts a regular expression, not a division.
const REGEX_AFTER = new Set(['(', ',', '=', ':', '[', '!', '&', '|', '?', '{', '}', ';', '+', '-', '*', '%', '<', '>', '~', '^', '']);
const REGEX_KEYWORDS = new Set(['return', 'typeof', 'case', 'do', 'else', 'in', 'of', 'new', 'delete', 'void', 'throw', 'instanceof', 'yield', 'await']);

function minifyJs(src) {
	const n = src.length;
	let i = 0;
	// One stretch of code: the whole file, or the expression of a template's ${…} (stopAtBrace).
	function code(stopAtBrace) {
		let out = '', pendingSpace = false, pendingNewline = false, depth = 0;
		const last = () => { for (let k = out.length - 1; k >= 0; k--) if (!/\s/.test(out[k])) return out[k]; return ''; };
		const lastWord = () => { const m = /([A-Za-z_$][\w$]*)\s*$/.exec(out); return m ? m[1] : ''; };
		const emit = text => {
			if (pendingNewline) out += '\n';
			else if (pendingSpace && ID.test(last() || ' ') && ID.test(text[0])) out += ' ';
			else if (pendingSpace && ((last() === '+' && text[0] === '+') || (last() === '-' && text[0] === '-') || (last() === '/' && text[0] === '/'))) out += ' ';
			pendingSpace = pendingNewline = false;
			out += text;
		};
		while (i < n) {
			const ch = src[i], next = src[i + 1];
			if (ch === '\n' || ch === '\r') { pendingNewline = pendingNewline || out.length > 0; i++; continue; }
			if (/\s/.test(ch)) { pendingSpace = true; i++; continue; }
			if (ch === '/' && next === '/') { while (i < n && src[i] !== '\n') i++; continue; }
			if (ch === '/' && next === '*') { const end = src.indexOf('*/', i + 2); if (end < 0) throw new Error('unterminated comment'); if (src.slice(i, end).includes('\n')) pendingNewline = pendingNewline || out.length > 0; else pendingSpace = true; i = end + 2; continue; }
			if (ch === '\'' || ch === '"') { const j = skipString(src, i); emit(src.slice(i, j)); i = j; continue; }
			if (ch === '`') { emit(template()); continue; }
			if (ch === '/' && (REGEX_AFTER.has(last()) || REGEX_KEYWORDS.has(lastWord()))) {
				let j = i + 1, cls = false;
				for (; j < n; j++) { const c = src[j]; if (c === '\\') { j++; continue; } if (c === '[') cls = true; else if (c === ']') cls = false; else if (c === '/' && !cls) break; else if (c === '\n') throw new Error('regex across lines'); }
				j++; while (j < n && /[a-z]/i.test(src[j])) j++;
				emit(src.slice(i, j)); i = j; continue;
			}
			if (ID.test(ch)) { let j = i; while (j < n && ID.test(src[j])) j++; emit(src.slice(i, j)); i = j; continue; }
			if (ch === '{') depth++;
			if (ch === '}') { if (stopAtBrace && depth === 0) { i++; return out; } depth--; }
			emit(ch); i++;
		}
		if (stopAtBrace) throw new Error('unterminated template expression');
		return out;
	}
	// A template literal: its text copied as written, its ${…} parts minified.
	function template() {
		let s = '`'; i++;
		while (i < n) {
			const ch = src[i];
			if (ch === '\\') { s += ch + src[i + 1]; i += 2; continue; }
			if (ch === '`') { i++; return s + '`'; }
			if (ch === '$' && src[i + 1] === '{') { i += 2; s += '${' + code(true) + '}'; continue; }
			s += ch; i++;
		}
		throw new Error('unterminated template');
	}
	return code(false);
}
function skipString(src, i) { const q = src[i]; let j = i + 1; for (; j < src.length; j++) { if (src[j] === '\\') { j++; continue; } if (src[j] === q) return j + 1; if (src[j] === '\n') break; } const e = new Error('unterminated string'); e.at = i; throw e; }

function minifyCss(css) {
	// The space after a declaration's or a media feature's colon goes too ("{color: red" → "{color:red"): a selector's
	// colon (a:hover) is never followed by a space.
	return css.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\s+/g, ' ').replace(/\s*([{};,>])\s*/g, '$1').replace(/;}/g, '}').replace(/([{;(][-a-z]+): /g, '$1:').trim();
}

/** The minified script, or the original when the minified text does not parse. */
function safeMinifyJs(src) {
	try {
		const min = minifyJs(src);
		new Function(min); // eslint-disable-line no-new-func — a syntax check only, never run
		return min;
	} catch { return src; }
}

module.exports = { minifyJs, safeMinifyJs, minifyCss };
