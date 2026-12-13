/**
 * lib/python/parse.js — parse Python manifests / lockfiles.
 *
 *   poetry.lock / uv.lock / pdm.lock — TOML, [[package]] name/version arrays.
 *   Pipfile.lock                     — JSON, { default:{}, develop:{} }, version "==x".
 *   pyproject.toml                   — TOML, PEP 621 [project] + poetry table (fallback).
 *   requirements.txt                 — text; only "==" pins are queryable (fallback).
 *                                      -r/-c includes are followed recursively;
 *                                      a -c constraint pin upgrades a range to scannable.
 *
 * All names are PEP 503 normalized (lowercase, runs of -_. → single -) so they
 * match OSV / PyPI / the resolved-deps key.
 *
 * @author: N.BRAUN
 * @email: pp9ping@gmail.com
 */
const fs = require("fs");
const path = require("path");
const TOML = require("smol-toml");

function pep503(name) { return String(name || "").toLowerCase().replace(/[-_.]+/g, "-"); }

function stripOp(v) { return String(v || "").replace(/^[=~!<>]+/, "").trim(); }
function isPinned(spec) { return /^==\s*\d[\w.\-+!]*$/.test(String(spec || "").trim()); }
function isConcrete(v) { return /^\d+(\.\d+)*([.\-+]\S+)?$/.test(String(v || "")); }

// Split a PEP 508 requirement string ("requests[extra]==2.31.0 ; marker") into
// { name, spec } — env markers (after ";") and extras ("[...]") are dropped.
function splitPep508(req) {
	const s = String(req || "").split(";")[0].trim();
	const m = s.match(/^([A-Za-z0-9._-]+)\s*(\[[^\]]*\])?\s*(.*)$/);
	if (!m) return { name: null, spec: "" };
	return { name: m[1], spec: m[3].trim() };
}

// poetry.lock / uv.lock / pdm.lock all use [[package]] name/version arrays.
function parseTomlPackages(filePath, type, { relations = false } = {}) {
	const data = TOML.parse(fs.readFileSync(filePath, "utf8"));
	const pkgs = Array.isArray(data.package) ? data.package : [];
	const deps = [];
	for (const p of pkgs) {
		if (!p.name || !p.version) continue;
		// uv.lock lists the project ITSELF as a package (source.virtual/editable = ".");
		// it is not a registry dep and its name could shadow a real PyPI package.
		if (p.source && (p.source.virtual != null || p.source.editable != null)) continue;
		// pdm/poetry≥1.5 use `groups`; classic poetry.lock (≤1.4) uses `category = "dev"`.
		const groups = Array.isArray(p.groups) ? p.groups : null;
		const isDev = groups
			? groups.every(g => g === "dev")
			: (p.category ? String(p.category).toLowerCase() === "dev" : false);
		deps.push({ name: pep503(p.name), version: String(p.version), scope: isDev ? "dev" : "prod", isDev });
	}
	// Source collection opts into relations; portable inventory keeps its existing contract.
	return { manifestPath: filePath, manifestType: type, deps,
		...(relations ? require("./graph").lockRelations(filePath, type, deps, pkgs, splitPep508, parsePyprojectToml) : {}) };
}
const parsePoetryLock = (f, opts) => parseTomlPackages(f, "poetry.lock", opts);
const parseUvLock = (f, opts) => parseTomlPackages(f, "uv.lock", opts);
const parsePdmLock = (f, opts) => parseTomlPackages(f, "pdm.lock", opts);

function parsePipfileLock(filePath, { relations = false } = {}) {
	const json = JSON.parse(fs.readFileSync(filePath, "utf8"));
	const deps = [];
	const push = (obj, scope) => {
		for (const [name, meta] of Object.entries(obj || {})) {
			const v = stripOp(meta.version);
			if (!v) continue;
			deps.push({ name: pep503(name), version: v, scope, isDev: scope === "dev" });
		}
	};
	push(json.default, "prod");
	push(json.develop, "dev");
	return { manifestPath: filePath, manifestType: "Pipfile.lock", deps,
		...(relations ? require("./graph").lockRelations(filePath, "Pipfile.lock", deps, [], splitPep508, parsePyprojectToml) : {}) };
}

// pyproject.toml — fallback when no lockfile. Reads PEP 621 [project] and the
// poetry tool table. Only exact pins are scannable (PEP 621 "==x"; poetry exact
// "x"); ranges (^/~/>=/wildcards) are counted in `skipped` like requirements.txt.
// Declaration mode supplies lockfile roots, including ranges, without inventorying them.
function parsePyprojectToml(filePath, declarations = false) {
	const data = TOML.parse(fs.readFileSync(filePath, "utf8"));
	const deps = [];
	let skipped = 0;
	const warnings = [];
	const seen = new Set();
	const push = (rawName, version, scope) => {
		const name = pep503(rawName);
		if (!name || name === "python") return;
		const k = `${name}@${version}`;
		if (seen.has(k)) {
			if (scope !== "dev") { const prev = deps.find(d => d.name === name && d.version === version); prev.scope = scope; prev.isDev = false; }
			return;
		}
		seen.add(k);
		deps.push({ name, version, scope, isDev: scope === "dev", managerRelations: ["direct"] });
	};
	// PEP 508 specs ("requests==2.31.0") — exact "==" pins only.
	const addSpec = (req, scope) => {
		const { name, spec } = splitPep508(req);
		if (!name) return;
		if (declarations) deps.push({ name: pep503(name), spec, scope });
		else if (isPinned(spec)) push(name, stripOp(spec), scope);
		else skipped++;
	};
	// Poetry constraints ("^2.0" / "==4.2" / bare exact "4.2.0" / { version }).
	const addPoetry = (name, val, scope) => {
		if (pep503(name) === "python") return;            // the interpreter, not a dep
		if (declarations && Array.isArray(val)) { for (const entry of val) addPoetry(name, entry, scope); return; }
		const spec = typeof val === "string" ? val : (val && typeof val === "object" ? (val.version || "") : "");
		const s = String(spec || "").trim();
		if (declarations) deps.push({ name: pep503(name), spec: isConcrete(s) ? `==${s}` : s, scope });
		else if (isConcrete(s)) push(name, s, scope);          // poetry: bare version == exact
		else if (isPinned(s)) push(name, stripOp(s), scope);
		else skipped++;
	};

	// PEP 621 [project]
	const proj = data.project || {};
	for (const req of (Array.isArray(proj.dependencies) ? proj.dependencies : [])) addSpec(req, "prod");
	for (const [group, arr] of Object.entries(proj["optional-dependencies"] || {})) {
		const isDev = /^(dev|test|tests|lint|docs|typing|type|check)$/i.test(group);
		for (const req of (Array.isArray(arr) ? arr : [])) addSpec(req, isDev ? "dev" : "prod");
	}
	// PEP 735 groups may be the entire inventory of a scripts-only project.
	// Resolve includes by normalized name; preserve all variants without selecting
	// a local execution environment. Arbitrary group names are not proof of dev scope.
	const groups = new Map();
	for (const [name, entries] of Object.entries(data["dependency-groups"] || {})) {
		const key = pep503(name);
		if (groups.has(key)) warnings.push({ type: "parse-error", message: `duplicate dependency group: ${name}` });
		groups.set(key, [...(groups.get(key) || []), ...(Array.isArray(entries) ? entries : [])]);
		if (!Array.isArray(entries)) warnings.push({ type: "parse-error", message: `invalid dependency group: ${name}` });
	}
	const expanded = new Set();
	const visit = (name, scope, trail = new Set()) => {
		if (trail.has(name) || !groups.has(name)) {
			warnings.push({ type: "parse-error", message: `cyclic or missing dependency group: ${name}` }); return;
		}
		const key = `${name}:${scope}`;
		if (expanded.has(key)) return;
		expanded.add(key);
		const next = new Set([...trail, name]);
		for (const entry of groups.get(name)) {
			if (typeof entry === "string") addSpec(entry, scope);
			else if (entry && Object.keys(entry).length === 1 && typeof entry["include-group"] === "string") visit(pep503(entry["include-group"]), scope, next);
			else warnings.push({ type: "parse-error", message: `unsupported entry in dependency group: ${name}` });
		}
	};
	for (const name of groups.keys()) visit(name, /^(dev|test|tests|lint|docs|typing|type|check)$/.test(name) ? "dev" : "prod");
	// Poetry [tool.poetry]
	const poetry = (data.tool && data.tool.poetry) || {};
	for (const [name, v] of Object.entries(poetry.dependencies || {})) addPoetry(name, v, "prod");
	for (const [name, v] of Object.entries(poetry["dev-dependencies"] || {})) addPoetry(name, v, "dev");
	for (const grp of Object.values(poetry.group || {})) {
		for (const [name, v] of Object.entries((grp && grp.dependencies) || {})) addPoetry(name, v, "dev");
	}
	if (declarations) {
		for (const entries of Object.values(data.tool?.pdm?.["dev-dependencies"] || {})) {
			for (const req of Array.isArray(entries) ? entries : []) addSpec(req, "dev");
		}
		for (const req of data.tool?.uv?.["dev-dependencies"] || []) addSpec(req, "dev");
	}
	return { manifestPath: filePath, manifestType: "pyproject.toml", deps, skipped, warnings };
}

// Walk a requirements.txt graph, following -r/--requirement (deps) and
// -c/--constraint (version pins) includes recursively. `kind` is "req" for the
// dependency graph and "constraint" for files reached via -c.
function collectReqGraph(filePath, seen, kind, acc, root) {
	const real = path.resolve(filePath);
	let resolved;
	try { resolved = fs.realpathSync(real); }
	catch { acc.missing.push(real); return; }
	const relative = path.relative(root, resolved);
	if (relative === '..' || relative.startsWith('..' + path.sep) || path.isAbsolute(relative)) {
		acc.missing.push(`${real} (outside scan root; ignored)`); return;
	}
	const visitKey = `${kind}:${resolved}`;
	if (seen.has(visitKey)) return;          // same file may be both constraint and requirement
	seen.add(visitKey);
	if (seen.size > 200) return;         // sanity bound
	let lines;
	try { lines = fs.readFileSync(resolved, "utf8").split(/\r?\n/); }
	catch { acc.missing.push(real); return; }
	const dir = path.dirname(real);
	let current = null, viaBlock = false;
	for (const raw of lines) {
		const comment = raw.match(/#\s*(.*)$/)?.[1];
		if (current && /^\s*#/.test(raw)) {
			if (/^via(?:\s|$)/.test(comment)) {
				viaBlock = true;
				const value = comment.replace(/^via\s*/, "");
				if (value) current.via.push(...value.split(/,\s*/));
			} else if (viaBlock && /^\s+#\s+\S/.test(raw)) current.via.push(comment.trim());
			continue;
		}
		let line = raw.replace(/(^|\s)#.*$/, "").trim();
		if (!line) continue;
		// pip-compile --generate-hashes writes "pkg==1.0 \" + indented "--hash=…"
		// continuation lines. The trailing backslash made isPinned() reject the
		// spec, silently skipping EVERY dep of a hash-pinned file.
		line = line.replace(/\\$/, "").trim();
		if (!line) continue;
		const rMatch = line.match(/^(?:-r|--requirement)[=\s]+(.+)$/);
		if (rMatch) { collectReqGraph(path.resolve(dir, rMatch[1].trim()), seen, kind, acc, root); continue; }
		const cMatch = line.match(/^(?:-c|--constraint)[=\s]+(.+)$/);
		if (cMatch) { collectReqGraph(path.resolve(dir, cMatch[1].trim()), seen, "constraint", acc, root); continue; }
		if (line.startsWith("-")) continue;              // -e ., --hash, other flags
		// Per-requirement options ("pkg==1.0 --hash=sha256:…") come after the spec.
		const { name, spec } = splitPep508(line.split(/\s+--/)[0].trim());
		if (!name) continue;
		const n = pep503(name);
		if (kind === "constraint") {
			if (!acc.constraints.has(n)) acc.constraints.set(n, []);
			acc.constraints.get(n).push(spec);
			if (line.includes(";")) acc.conditional.add(n);
		}
		else {
			current = { name: n, spec, via: [] };
			viaBlock = false;
			if (comment?.startsWith("via ")) current.via.push(...comment.slice(4).split(/,\s*/));
			acc.reqs.push(current);
		}
	}
}

function parseRequirementsTxt(filePath, scanRoot = path.dirname(filePath)) {
	const acc = { reqs: [], constraints: new Map(), missing: [], conditional: new Set() };
	collectReqGraph(filePath, new Set(), "req", acc, fs.realpathSync(scanRoot));
	const deps = [];
	let skipped = 0;
	const seen = new Set();
	const warnings = [];
	const warned = new Set();
	for (const r of acc.reqs) {
		const constraints = acc.constraints.get(r.name) || [];
		const versions = isPinned(r.spec) ? [stripOp(r.spec)] : constraints.filter(isPinned).map(stripOp);
		if (!versions.length) { skipped++; continue; }
		if (!isPinned(r.spec) && (acc.conditional.has(r.name) || constraints.length > 1) && !warned.has(r.name)) {
			warned.add(r.name);
			warnings.push({ type: "dependency-coverage", reason: "conditional-versions", message: `${r.name}: all pinned constraint alternatives are scanned; environment markers and constraint intersection were not resolved.` });
		}
		for (const version of new Set(versions)) {
			const k = `${r.name}@${version}`;
			if (seen.has(k)) continue; seen.add(k);
			deps.push({ name: r.name, version, scope: "prod", isDev: false });
		}
	}
	require("./graph").requirementRelations(deps, acc.reqs, splitPep508, warnings);
	return { manifestPath: filePath, manifestType: "requirements.txt", deps, skipped, missing: acc.missing, warnings };
}

module.exports = { pep503, isConcrete, splitPep508, parsePoetryLock, parseUvLock, parsePdmLock, parsePipfileLock, parsePyprojectToml, parseRequirementsTxt };
