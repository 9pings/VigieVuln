/**
 * lib/hidden-text/detect.js — runs of invisible Unicode characters in a text.
 *
 * A reader, a diff and a code review show nothing where these characters stand, yet a
 * program can read them back: a payload encoded in variation selectors (the GlassWorm
 * packages and repositories of 2025), instructions for an AI assistant written in tag
 * characters, or bits carried by zero-width characters. This module states a fact about
 * the file — where the run is, how long, which characters — and gives no verdict on intent.
 *
 * A run is reported when it holds at least MIN_RUN consecutive invisible characters and
 *  - at least two different ones (one repeated character carries no data), and
 *  - is not a plain ascending enumeration (U+FE00, U+FE01, U+FE02… as in a character table).
 * Ordinary uses stay far below the threshold: an emoji variation selector, a zero-width
 * joiner between two emoji, a zero-width non-joiner in Persian, a flag tag sequence (at
 * most 7 tag characters). Bidirectional controls are not covered: they are common in
 * right-to-left locale files.
 *
 * @author: N.BRAUN
 * @email: pp9ping@gmail.com
 */

const MIN_RUN = 8;

const RUN = /[​-‍⁠-⁤﻿︀-️\u{E0000}-\u{E007F}\u{E0100}-\u{E01EF}]{8,}/gu;

function classOf(cp) {
	if ((cp >= 0xfe00 && cp <= 0xfe0f) || (cp >= 0xe0100 && cp <= 0xe01ef)) return "variation-selectors";
	if (cp >= 0xe0000 && cp <= 0xe007f) return "tag-characters";
	return "zero-width";
}

const hex = cp => "U+" + cp.toString(16).toUpperCase().padStart(4, "0");

/** Printable text carried by the run under the two published encodings, or null. */
function decode(cps, kind) {
	let bytes;
	if (kind === "tag-characters") bytes = cps.map(cp => cp - 0xe0000);
	// One byte per selector: U+FE00–U+FE0F are 0–15, U+E0100–U+E01EF are 16–255.
	else if (kind === "variation-selectors") bytes = cps.map(cp => cp <= 0xfe0f ? cp - 0xfe00 : cp - 0xe0100 + 16);
	else return null;
	const printable = bytes.filter(b => (b >= 0x20 && b <= 0x7e) || b === 0x09 || b === 0x0a || b === 0x0d).length;
	if (printable < bytes.length * 0.9) return null;
	const text = Buffer.from(bytes).toString("latin1").replace(/[^\x20-\x7e]+/g, " ").trim();
	if (!text) return null;
	return text.length > 160 ? text.slice(0, 160) + "…" : text;
}

/** Decode a file's bytes as text, or null for binary content. UTF-8 unless a UTF-16 byte-order mark says otherwise. */
function decodeText(buf) {
	if (buf.length >= 2 && buf[0] === 0xff && buf[1] === 0xfe) return buf.toString("utf16le", 2);
	if (buf.length >= 2 && buf[0] === 0xfe && buf[1] === 0xff) return Buffer.from(buf.subarray(2, 2 + ((buf.length - 2) & ~1))).swap16().toString("utf16le");
	if (buf.subarray(0, 8192).includes(0)) return null;
	return buf.toString("utf8");
}

// UTF-8 lead bytes of every character of RUN: a file without any of them is not decoded.
const LEADS = [[0xe2, 0x80], [0xe2, 0x81], [0xef, 0xb8], [0xef, 0xbb, 0xbf], [0xf3, 0xa0]].map(b => Buffer.from(b));
function mayHold(buf) {
	if (buf.length >= 2 && ((buf[0] === 0xff && buf[1] === 0xfe) || (buf[0] === 0xfe && buf[1] === 0xff))) return true;
	return LEADS.some(lead => buf.includes(lead));
}

/**
 * Runs of invisible characters in `text`, in order of appearance:
 * [{ kind, length, line, column, codePoints, decoded }]
 *  kind       "variation-selectors" | "tag-characters" | "zero-width" | "mixed"
 *  length     characters in the run
 *  line       1-based line of its first character; column: 1-based, in characters
 *  codePoints the first eight, as "U+E0148"
 *  decoded    printable text the run carries (tag characters, variation selectors), else null
 */
function findRuns(text) {
	const out = [];
	if (!text) return out;
	RUN.lastIndex = 0;
	let m, line = 1, lineStart = 0, scanned = 0;
	while ((m = RUN.exec(text))) {
		const cps = Array.from(m[0], ch => ch.codePointAt(0));
		if (cps.length < MIN_RUN) continue;
		if (new Set(cps).size < 2) continue;
		if (cps.every((cp, i) => i === 0 || cp === cps[i - 1] + 1)) continue;
		for (let i = text.indexOf("\n", scanned); i !== -1 && i < m.index; i = text.indexOf("\n", i + 1)) { line++; lineStart = i + 1; }
		scanned = m.index;
		const kinds = new Set(cps.map(classOf));
		const kind = kinds.size === 1 ? [...kinds][0] : "mixed";
		out.push({
			kind, length: cps.length, line,
			column: Array.from(text.slice(lineStart, m.index)).length + 1,
			codePoints: cps.slice(0, 8).map(hex),
			decoded: decode(cps, kind),
		});
	}
	return out;
}

/** Runs of invisible characters in a file's bytes; [] for binary content. */
function findRunsInBuffer(buf) {
	if (!buf || !buf.length || !mayHold(buf)) return [];
	const text = decodeText(buf);
	return text === null ? [] : findRuns(text);
}

module.exports = { findRuns, findRunsInBuffer, decodeText, MIN_RUN };
