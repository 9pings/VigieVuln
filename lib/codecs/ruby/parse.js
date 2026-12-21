/**
 * lib/codecs/ruby/parse.js — parse Gemfile.lock.
 *
 * The GEM section's `specs:` block lists resolved gems at 4-space indent
 * (`name (version)`); their transitive requirements sit at 6-space indent and
 * are read separately to classify the resolved gems and record their root chains.
 *
 * @author: N.BRAUN
 * @email: pp9ping@gmail.com
 */
const fs = require("fs");
const path = require("path");
const { gemfileRelations, applyGemfileRelations, applyBundlerGroups } = require("./relations");

/**
 * Parse Gemfile.lock text → { deps: [{ name, version, scope, isDev }] }. With the Gemfile's
 * text, gems reachable only from its development/test groups are development gems.
 */
function parseGemfileLock(text, gemfileText = null) {
	const deps = [];
	const seen = new Set();
	const lines = String(text || "").split(/\r?\n/);
	let inSpecs = false;
	for (const raw of lines) {
		const trimmed = raw.trim();
		if (/^(GEM|GIT|PATH|PLATFORMS|DEPENDENCIES|BUNDLED WITH|CHECKSUMS)\b/.test(trimmed) && !raw.startsWith(" ")) {
			inSpecs = false;
		}
		if (trimmed === "specs:") { inSpecs = true; continue; }
		if (!inSpecs) continue;
		// Exactly 4 leading spaces = a resolved gem; 6+ = its dependency (skip).
		const m = raw.match(/^ {4}([A-Za-z0-9._-]+) \(([^)]+)\)\s*$/);
		if (!m) continue;
		const name = m[1];
		// Version may carry a platform suffix ("1.2.3-x86_64-linux"); keep the version.
		const version = m[2].split(/[ -]/)[0];
		const key = `${name}@${version}`;
		if (seen.has(key)) continue;
		seen.add(key);
		deps.push({ name, version, scope: "compile", isDev: false });
	}
	const relations = gemfileRelations(text);
	for (const d of deps) d.managerRelations = [relations.get(`${d.name}@${d.version}`) || "unknown"];
	const warnings = applyGemfileRelations(deps, text);
	if (gemfileText != null) {
		const G = require("./gemfile");
		applyBundlerGroups(deps, text, G.developmentGems(G.bundlerGroups(gemfileText)));
	}
	return { deps, warnings };
}

// The Gemfile beside the lock gives the Bundler groups; an unreadable one gives none.
function parseGemfileLockFile(fp) {
	let gemfile = null;
	try {
		const g = path.join(path.dirname(fp), "Gemfile"), st = fs.statSync(g, { throwIfNoEntry: false });
		if (st?.isFile() && st.size <= require("./gemfile").MAX_BYTES) gemfile = fs.readFileSync(g, "utf8");
	} catch { gemfile = null; }
	return parseGemfileLock(fs.readFileSync(fp, "utf8"), gemfile);
}

module.exports = { parseGemfileLock, parseGemfileLockFile };
