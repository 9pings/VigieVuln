'use strict';
// The registry of a Windows image as its containers see it: the base hive of the image
// and the differencing ("delta") hive of each later layer, merged by the layered-key
// rules of the regf format (version 1.6; specification by Maxim Suhanov, "Layered keys").
//
// For one key, the nodes of that path form a stack, the most recent layer first:
// - a tombstone node deletes the key: that node and every older one are left out;
// - a supersede-local node keeps its own values and hides the values of older nodes,
//   whose subkeys remain;
// - a supersede-tree node hides the older nodes entirely, values and subkeys;
// - otherwise the nodes merge: a value of a more recent layer replaces the value of the
//   same name, and a tombstone value deletes it.
const { createHiveReader, LAYER } = require('./hive');

/**
 * @param {string[]} files  the base hive, then the delta hives in layer order
 * @returns the merged view; close() it when done
 */
async function openRegistry(files, options = {}) {
	if (!Array.isArray(files) || !files.length) throw Error('no registry hive to read');
	const reader = await createHiveReader(options), hives = [], warnings = [];
	try {
		for (const [index, file] of files.entries()) {
			let hive;
			try { hive = reader.open(file); } catch (error) { throw Error(`${index ? `registry delta hive of layer entry ${index}` : 'registry base hive'}: ${error.message}`); }
			hives.push(hive);
			if (hive.dirty) warnings.push(`${index ? 'A registry delta hive' : 'The registry base hive'} has changes left in its transaction log; they are not read.`);
		}
	} catch (error) { for (const hive of hives) hive.close(); throw error; }
	const top = hives.length - 1;

	// One step down the tree. `nodes[i]` is the node of the current key in hive i (0: none)
	// and `floor` the oldest hive still visible below it. Returns the same for the subkey,
	// with `valuesFloor`, the oldest hive whose values count; null when the subkey does not exist.
	function step(state, name) {
		const nodes = hives.map((hive, i) => i >= state.floor && state.nodes[i] ? hive.child(state.nodes[i], name) : 0);
		let floor = state.floor, valuesFloor = state.floor, exists = false, local = false;
		for (let i = top; i >= state.floor; i--) {
			if (!nodes[i]) continue;
			const semantics = hives[i].layerSemantics(nodes[i]);
			if (semantics === LAYER.TOMBSTONE) { floor = i + 1; if (!local) valuesFloor = i + 1; break; }
			exists = true;
			if (semantics === LAYER.SUPERSEDE_TREE) { floor = i; if (!local) valuesFloor = i; break; }
			if (semantics === LAYER.SUPERSEDE_LOCAL && !local) { valuesFloor = i; local = true; }
		}
		if (!exists) return null;
		for (let i = 0; i < floor; i++) nodes[i] = 0;
		return { nodes, floor, valuesFloor };
	}
	const rootState = () => ({ nodes: hives.map(hive => hive.root()), floor: 0, valuesFloor: 0 });

	function view(state) {
		let values, subkeys;
		return {
			/** Values by lower-cased name: { name, type, value, data }. */
			get values() {
				if (values) return values;
				values = new Map(); const deleted = new Set();
				for (let i = top; i >= state.valuesFloor; i--) {
					if (!state.nodes[i]) continue;
					for (const value of hives[i].values(state.nodes[i])) {
						const key = value.name.toLowerCase();
						if (values.has(key) || deleted.has(key)) continue;
						if (value.tombstone) deleted.add(key); else values.set(key, value);
					}
				}
				return values;
			},
			value(name) { return this.values.get(String(name).toLowerCase())?.value; },
			/** Names of the existing subkeys, in the spelling of the most recent layer, sorted without regard to case. */
			subkeys() {
				if (subkeys) return subkeys;
				const names = new Map();
				for (let i = top; i >= state.floor; i--) {
					if (!state.nodes[i]) continue;
					for (const child of hives[i].children(state.nodes[i])) { const name = hives[i].name(child), key = name.toLowerCase(); if (!names.has(key)) names.set(key, name); }
				}
				subkeys = [...names].filter(([, name]) => step(state, name)).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0).map(([, name]) => name);
				return subkeys;
			},
			key(name) { const next = step(state, name); return next ? view(next) : null; },
		};
	}

	return {
		warnings,
		layers: hives.length,
		/** The key at a backslash-separated path from the hive root; null when it does not exist. */
		key(path) {
			let state = rootState();
			for (const part of String(path).split('\\').filter(Boolean)) { state = step(state, part); if (!state) return null; }
			return view(state);
		},
		close() { for (const hive of hives) hive.close(); },
	};
}

module.exports = { openRegistry };
