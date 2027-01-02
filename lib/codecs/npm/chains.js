'use strict';
/**
 * lib/codecs/npm/chains.js — what brings an installed npm package: for one node of a lockfile graph, the
 * shortest chain from every direct dependency that leads to it, ["npm:<direct>", …, "npm:<parent>"].
 *
 * One reversed walk from the package answers for all the direct dependencies at once, and only the packages
 * a report shows are walked: a chain is computed when it is read (lazyChains), never for the whole inventory.
 * Nothing is capped. The production chains are the ones to act on: the chains of development dependencies are
 * given only for a package no production dependency brings.
 */

/** @param nodes Map<id, { name, children: Iterable<id> }>  @param roots Map<id, isDev>  @returns ids => chains */
function chainFinder(nodes, roots) {
	let parents = null;
	const reversed = () => {
		if (parents) return parents;
		parents = new Map();
		for (const [id, node] of nodes) for (const child of node.children) {
			if (!parents.has(child)) parents.set(child, []);
			parents.get(child).push(id);
		}
		return parents;
	};
	return targets => {
		const up = reversed(), own = new Set(targets), next = new Map(), queue = [...own], found = [];
		for (let i = 0; i < queue.length; i++) for (const id of up.get(queue[i]) || []) {
			if (own.has(id) || next.has(id) || !nodes.has(id)) continue;
			next.set(id, queue[i]);
			queue.push(id);
			if (roots.has(id)) found.push(id);
		}
		const production = found.filter(id => !roots.get(id));
		const chains = new Map();
		for (const root of production.length ? production : found) {
			const chain = [];
			for (let id = root; next.has(id); id = next.get(id)) chain.push('npm:' + nodes.get(id).name);
			const key = chain.join('→');
			if (!chains.has(key)) chains.set(key, chain);
		}
		return [...chains.values()].sort((a, b) => a.length - b.length || (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
	};
}

/** An enumerable property computed when it is read; a plain assignment replaces it. */
function lazyProperty(object, key, compute) {
	Object.defineProperty(object, key, { enumerable: true, configurable: true, get: compute,
		set(value) { Object.defineProperty(object, key, { enumerable: true, configurable: true, writable: true, value }); } });
}

const computes = new WeakMap(); // getter of a container's key → the computations it joins
/** Adds the chains `compute` gives to container[key], computed at the first reading and joined to those already there. */
function lazyChains(container, key, compute) {
	const known = computes.get(Object.getOwnPropertyDescriptor(container, key)?.get);
	if (known) { known.list.push(compute); known.value = null; return; }
	const state = { list: [compute], value: null };
	const get = () => {
		if (state.value) return state.value;
		const joined = new Map();
		for (const one of state.list) for (const chain of one()) { const sig = chain.join('→'); if (!joined.has(sig)) joined.set(sig, chain); }
		return state.value = [...joined.values()];
	};
	computes.set(get, state);
	lazyProperty(container, key, get);
}

const shortest = new WeakMap(); // record → what addVia() gave it
/**
 * record.via, the chain shown first, and record.viaPaths, each distinct one, from the chain of every occurrence
 * of a coordinate. A chain is as long as its package is deep: stored for each package, they take the square of the
 * graph. `first`: this chain goes before those already there.
 */
function addVia(record, compute, first) {
	let state = shortest.get(record);
	if (!state) {
		shortest.set(record, state = { list: [], head: null });
		lazyProperty(record, 'via', () => state.head().slice());
		lazyProperty(record, 'viaPaths', () => {
			const before = [], after = [], seen = new Set();
			for (const one of state.list) {
				const chain = one.compute(), sig = chain.join('→');
				if (seen.has(sig)) continue;
				seen.add(sig);
				(one.first ? before : after).push(chain.slice());
			}
			return [...before.reverse(), ...after];
		});
	}
	state.list.push({ compute, first });
	if (first) state.head = compute;
}
const hasVia = record => shortest.has(record);
function dropVia(record) { shortest.delete(record); delete record.via; delete record.viaPaths; }

module.exports = { chainFinder, lazyProperty, lazyChains, addVia, hasVia, dropVia };
