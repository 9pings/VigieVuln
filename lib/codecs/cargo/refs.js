'use strict';
const { parse } = require('smol-toml');
const { declarations, isPublicSource } = require('./parse');
const escape = s => String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
// Return only proven declarations. A transitive crate is not declared in its owner's manifest.
function findCargoDeclarations(text, dep, base) {
	const lines = String(text).split(/\r?\n/), out = [];
	const add = index => out.push({ line: index + 1, text: lines[index].trim().slice(0, 160) });
	if (base === 'cargo.lock') {
		const starts = lines.flatMap((line, i) => /^\s*\[\[package\]\]/.test(line) ? [i] : []);
		for (let n = 0; n < starts.length; n++) {
			const from = starts[n], to = starts[n + 1] ?? lines.length;
			try {
				const p = parse(lines.slice(from, to).join('\n')).package[0];
				if (p.name !== dep.name || (dep.version && p.version !== dep.version)) continue;
				if (dep.cargoSource && (isPublicSource(dep.cargoSource) ? !isPublicSource(p.source) : p.source !== dep.cargoSource)) continue;
				const i = lines.slice(from, to).findIndex(line => /^\s*name\s*=/.test(line));
				if (i >= 0) add(from + i);
			} catch { /* An incomplete block cannot prove a location. */ }
		}
		return out;
	}
	if (base !== 'cargo.toml') return [];
	let data; try { data = parse(text); } catch { return []; }
	const aliases = new Set(declarations(data, data.workspace).filter(d => d.name === dep.name).map(d => d.alias));
	// Member manifests need the collector's resolved workspace alias evidence.
	for (const d of dep.cargoDeclarations || []) if (d.package === dep.name) aliases.add(d.name);
	let dependencyTable = false;
	for (let i = 0; i < lines.length; i++) {
		const header = /^\s*\[(.+)\]\s*(?:#.*)?$/.exec(lines[i]);
		if (header) {
			dependencyTable = /(?:^|\.)(?:dependencies|dev-dependencies|build-dependencies)$/.test(header[1]);
			for (const alias of aliases) if (new RegExp(`(?:^|\\.)(?:dependencies|dev-dependencies|build-dependencies)\\.(?:${escape(alias)}|["']${escape(alias)}["'])$`).test(header[1])) add(i);
			continue;
		}
		if (dependencyTable && [...aliases].some(alias => new RegExp(`^\\s*(?:${escape(alias)}|["']${escape(alias)}["'])(?:\\.workspace)?\\s*=`).test(lines[i]))) add(i);
	}
	return out;
}
module.exports = { findCargoDeclarations };
