/**
 * lib/codecs/ruby/gemfile.js — read a Gemfile that has no Gemfile.lock beside it.
 *
 * A Gemfile is Ruby code: it is read as text, never executed or evaluated. Only a
 * one-line literal `gem "name", "x.y.z"` with a single exact version (no operator,
 * or `=`) gives a version. Every other gem declaration (range, several constraints,
 * no version, git/path/other source, anything this reader does not understand) is
 * returned without a version: a lockfile would resolve it, this reader does not guess.
 *
 * @author: N.BRAUN
 * @email: pp9ping@gmail.com
 */
const fs = require("fs");

const MAX_BYTES = 2 * 1024 * 1024;
const MAX_LINES = 20000;
const NAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/;
// The release part of Gem::Version's grammar; a "1.0-rc" form is left to the lockfile.
const EXACT = /^(?:=\s*)?([0-9]+(?:\.[0-9A-Za-z]+)*)$/;
// Options that leave the gem's registry identity and version requirement unchanged.
// git:, github:, path:, source: and any custom git source are deliberately absent.
const NEUTRAL_OPTIONS = new Set(["require", "group", "groups", "platform", "platforms", "force_ruby_platform"]);
const ATOM = String.raw`(?::[A-Za-z_]\w*|'[^'\\]*'|"[^"\\#]*"|true|false|nil)`;
const VALUE = new RegExp(String.raw`^(?:${ATOM}|\[\s*(?:${ATOM}(?:\s*,\s*${ATOM})*)?\s*\])$`);
const GEM_CALL_INSIDE = /(?<![\w.:'"-])gem\s*\(?\s*["']/;
const STRING = /^(?:'([^'\\]*)'|"([^"\\#]*)")$/;

/**
 * Split the text that follows the gem name into its top-level arguments. Returns null
 * when the text is not a plain argument list: unbalanced quotes or brackets, an
 * escape, a missing closing parenthesis, or an argument list that continues on
 * another line.
 */
function splitArguments(rest, parenthesised) {
	const args = [];
	let quote = "", depth = 0, current = "", closed = false;
	for (const c of rest) {
		if (quote) {
			if (c === "\\") return null;
			if (c === quote) quote = "";
			current += c;
			continue;
		}
		if (c === "#") break; // a comment ends the declaration
		if (closed) { if (/\s/.test(c)) continue; return null; } // code after the closing parenthesis
		if (c === "'" || c === '"') { quote = c; current += c; continue; }
		if (c === "[" || c === "{" || c === "(") depth++;
		else if (c === "]" || c === "}") { if (--depth < 0) return null; }
		else if (c === ")") {
			if (depth === 0 && parenthesised) { closed = true; continue; }
			if (--depth < 0) return null;
		}
		if (c === "," && depth === 0) { args.push(current.trim()); current = ""; continue; }
		current += c;
	}
	if (quote || depth !== 0 || closed !== parenthesised) return null;
	args.push(current.trim());
	return args;
}

/** One `gem` line → { name, version }; version is null unless a single exact version is proven. */
function readGemLine(line) {
	const m = /^\s*gem(\s*\(\s*|\s+)(["'])([^"'\\#]+)\2(.*)$/.exec(line);
	if (!m || !NAME.test(m[3])) return { name: null, version: null };
	const name = m[3];
	const args = splitArguments(m[4], m[1].includes("("));
	// args[0] is what stands between the name and the first comma: it must be empty.
	if (!args || args[0] !== "" || args.slice(1).some(a => a === "")) return { name, version: null };
	const versions = [];
	let options = false;
	for (const arg of args.slice(1)) {
		const literal = STRING.exec(arg);
		if (literal) {
			if (options) return { name, version: null }; // a string after the options is not a requirement
			versions.push((literal[1] ?? literal[2]).trim());
			continue;
		}
		const option = /^([a-z_]+):(?!:)\s*(.+)$/.exec(arg) || /^:([a-z_]+)\s*=>\s*(.+)$/.exec(arg);
		if (!option || !NEUTRAL_OPTIONS.has(option[1]) || !VALUE.test(option[2].trim())) return { name, version: null };
		options = true;
	}
	const exact = versions.length === 1 && versions[0].length <= 64 ? EXACT.exec(versions[0]) : null;
	return { name, version: exact ? exact[1] : null };
}

/**
 * Parse Gemfile text → { gems: [{ name, version }], unread }.
 * `version` is set only for an exact pin; `unread` counts the declarations that name no
 * literal gem (a computed name, `gemspec`). A gem declared more than once (branches of a
 * condition) keeps no version: the text does not say which declaration applies.
 */
function parseGemfile(text) {
	const lines = String(text || "").split(/\r?\n/);
	if (lines.length > MAX_LINES) throw new Error(`more than ${MAX_LINES} lines`);
	const gems = [];
	let unread = 0, comment = false;
	for (const line of lines) {
		if (/^=begin(?:\s|$)/.test(line)) { comment = true; continue; }
		if (/^=end(?:\s|$)/.test(line)) { comment = false; continue; }
		if (comment) continue;
		if (/^__END__\s*$/.test(line)) break;
		// `gemspec` takes its gems from a .gemspec file, which this reader does not open.
		if (/^\s*gemspec(?![\w?!])/.test(line)) { unread++; continue; }
		if (/^\s*gem(?:\s*\(|\s+[^\s=])/.test(line)) {
			const gem = readGemLine(line);
			if (gem.name) gems.push(gem); else unread++;
		}
		// A gem call that does not open its line (`platforms(:jruby) { gem "x" }`) is counted, not read.
		else if (GEM_CALL_INSIDE.test(line.replace(/#.*$/, ""))) unread++;
	}
	const declared = new Map();
	for (const g of gems) declared.set(g.name, (declared.get(g.name) || 0) + 1);
	for (const g of gems) if (declared.get(g.name) > 1) g.version = null;
	return { gems, unread };
}

/** Read at most MAX_BYTES of a regular file; a larger file is refused, not truncated. */
function parseGemfileFile(fp) {
	const fd = fs.openSync(fp, "r");
	try {
		const stat = fs.fstatSync(fd);
		if (!stat.isFile()) throw new Error("not a regular file");
		if (stat.size > MAX_BYTES) throw new Error(`file exceeds ${MAX_BYTES} bytes`);
		const buffer = Buffer.alloc(stat.size);
		const size = fs.readSync(fd, buffer, 0, buffer.length, 0);
		return parseGemfile(buffer.subarray(0, size).toString("utf8"));
	} finally { fs.closeSync(fd); }
}

// Bundler groups that only development and tests load (`bundle config set without development test`).
const DEV_GROUPS = new Set(["development", "test"]);
const symbols = text => [...String(text).matchAll(/:([A-Za-z_]\w*)|["']([A-Za-z_]\w*)["']/g)].map(m => m[1] || m[2]);

/**
 * The Bundler groups of each gem a Gemfile declares, read as text, never executed:
 * `group :development, :test do … end` blocks (closed by the `end` at the block's own
 * indentation) and `group:`/`groups:` options of a `gem` line. → Map(name → Set(groups)) where
 * an empty set means the default group, or null when the text is not understood (an unclosed
 * block, a computed group): then no gem is classed as development.
 */
function bundlerGroups(text) {
	const lines = String(text || "").split(/\r?\n/);
	if (lines.length > MAX_LINES) return null;
	const declared = new Map(), stack = [];
	let comment = false;
	for (const raw of lines) {
		if (/^=begin(?:\s|$)/.test(raw)) { comment = true; continue; }
		if (/^=end(?:\s|$)/.test(raw)) { comment = false; continue; }
		if (comment) continue;
		if (/^__END__\s*$/.test(raw)) break;
		const line = raw.replace(/\s+#.*$/, "");
		const indent = /^\s*/.exec(line)[0];
		const group = /^\s*group\s*\(?\s*((?:[:'"][A-Za-z_]\w*['"]?\s*,?\s*)+)\)?(?:\s*,\s*[a-z_]+:\s*[^,]+?)*\s*do\s*(?:\|\s*\|)?\s*$/.exec(line);
		if (group) { stack.push({ indent, groups: symbols(group[1]) }); continue; }
		if (/^\s*group\b/.test(line)) return null; // a group this reader does not understand
		// `end`, or `end if …`/`end unless …` (a conditional group): the block at this indentation is closed.
		if (stack.length && /^\s*end(?:\s|$|[.;])/.test(line) && indent === stack.at(-1).indent) { stack.pop(); continue; }
		const gem = /^\s*gem\s*\(?\s*["']([^"'\\#]+)["'](.*)$/.exec(line);
		if (!gem) continue;
		const inline = /\bgroups?:\s*(\[[^\]]*\]|:[A-Za-z_]\w*|["'][A-Za-z_]\w*["'])/.exec(gem[2]) || /:groups?\s*=>\s*(\[[^\]]*\]|:[A-Za-z_]\w*)/.exec(gem[2]);
		// A group option whose value is not only literal names (`groups: [:development, *extra]`,
		// `group: name`): a group this reader cannot know, so the gem is never classed as development.
		const literal = inline && (!inline[1].startsWith('[') || /^\[\s*(?:(?::[A-Za-z_]\w*|["'][A-Za-z_]\w*["'])\s*,?\s*)*\]$/.test(inline[1]));
		const computed = (inline && !literal) || (!inline && /(?:\bgroups?:|:groups?\s*=>)/.test(gem[2]));
		const groups = [...stack.flatMap(b => b.groups), ...(inline && literal ? symbols(inline[1]) : []), ...(computed ? ['?computed'] : [])];
		if (!declared.has(gem[1])) declared.set(gem[1], []);
		declared.get(gem[1]).push(new Set(groups));
	}
	if (stack.length) return null;
	return declared;
}

// A gem is a development gem only when every declaration of it is in development/test groups.
function developmentGems(groups) {
	if (!groups) return new Set();
	return new Set([...groups].filter(([, decls]) => decls.every(set => set.size && [...set].every(g => DEV_GROUPS.has(g)))).map(([name]) => name));
}

module.exports = { parseGemfile, parseGemfileFile, bundlerGroups, developmentGems, DEV_GROUPS, MAX_BYTES, MAX_LINES };
