/**
 * lib/findings/gate.js — CI gating: decide whether a finding set should fail the build.
 *
 * Levels: none | low | medium | high | critical | kev | eol. A severity level fails
 * when any (non-suppressed) match is at or above it; `kev` fails only on a CISA
 * known-exploited finding — the modern "patch what's actually attacked" gate.
 * Pure — the caller sets process.exitCode.
 *
 * @author: N.BRAUN
 * @email: pp9ping@gmail.com
 */

const SEV_RANK = { none: 0, low: 1, medium: 2, high: 3, critical: 4 };
const LEVELS = ["none", "low", "medium", "high", "critical", "kev", "eol"];

// "high,eol" → ["high", "eol"]; null when a part is not a level (a typo must never disable a gate).
function parseFailOn(value) {
	const parts = [...new Set(String(value ?? "none").toLowerCase().split(",").map(s => s.trim()).filter(Boolean))];
	if (!parts.length || parts.some(p => !LEVELS.includes(p))) return null;
	const real = parts.filter(p => p !== "none");
	return real.length ? real : ["none"];
}

/**
 * evaluateGate(matches, level, {eolResults}) → { failed, reason, count, level }.
 * `matches` should already exclude cpe-filtered/dev — typically the prodActive set.
 * `level` may combine levels with commas ("high,eol"): the gate fails when one of them fails.
 * `eol` fails on a component past its end of life (status "eol": no fixes at all) — the
 * distribution of a system, a runtime, a framework, a CMS — outside development dependencies;
 * "out of active support" (status "unsupported") does not fail it.
 */
function evaluateGate(matches, level, { eolResults = [], artifacts = [] } = {}) {
	const levels = parseFailOn(level);
	if (levels && levels.length > 1) {
		const parts = levels.map(l => evaluateGate(matches, l, { eolResults, artifacts }));
		const failed = parts.filter(p => p.failed);
		return { failed: failed.length > 0, count: failed.reduce((n, p) => n + p.count, 0), level: levels.join(","),
			reason: (failed.length ? failed : parts).map(p => p.reason).join("; ") };
	}
	const lvl = String(level || "none").toLowerCase();
	if (lvl === "eol") {
		// Development scope as the CVE gate reads it: isDev, else the scope (a test/provided dependency).
		const dev = d => d?.isDev ?? ["dev", "test", "provided", "development"].includes(d?.scope);
		const hits = (eolResults || []).filter(e => (e.status || "eol") === "eol" && !dev(e.dep));
		return { failed: hits.length > 0, count: hits.length, level: lvl,
			reason: hits.length ? `${hits.length} end-of-life component(s): ${[...new Set(hits.map(e => e.cycle && !String(e.product).includes(e.cycle) ? `${e.product} ${e.cycle}` : e.product))].slice(0, 5).join(", ")}` : "no end-of-life component" };
	}
	const active = (matches || []).filter(m => !m.suppressed);
	if (lvl === "none") return { failed: false, reason: "gating disabled", count: 0, level: lvl };
	// The findings count as the report counts them (lib/findings/summary.js): one per vulnerability and source
	// package of a system, the platforms of one image once (lib/findings/platforms.js).
	const P = require("./platforms"), groups = P.platformGroups(artifacts);
	const counted = list => { const keys = new Set(); let n = 0; for (const m of list) { const k = P.countingKey(m, groups); if (!k || !keys.has(k)) n++; if (k) keys.add(k); } return n; };

	if (lvl === "kev") {
		const hits = active.filter(m => m.cve?.kev);
		return {
			failed: hits.length > 0,
			count: counted(hits),
			level: lvl,
			reason: hits.length ? `${counted(hits)} known-exploited (CISA KEV) finding(s)` : "no known-exploited finding",
		};
	}

	const threshold = SEV_RANK[lvl];
	// The callers refuse an unknown level before scanning; here too it never passes a build (fail closed).
	if (threshold == null) return { failed: true, reason: `unknown level "${lvl}": the gate cannot pass`, count: 0, level: lvl };
	const hits = active.filter(m => (SEV_RANK[(m.cve?.severity || "none").toLowerCase()] ?? 0) >= threshold);
	return {
		failed: hits.length > 0,
		count: counted(hits),
		level: lvl,
		reason: hits.length ? `${counted(hits)} finding(s) at or above ${lvl}` : `no finding at or above ${lvl}`,
	};
}

module.exports = { evaluateGate, parseFailOn, SEV_RANK, LEVELS };
