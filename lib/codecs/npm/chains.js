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

/** Adds the chains `compute` gives to container[key], computed at the first reading and joined to those already there. */
function lazyChains(container, key, compute) {
	const before = Object.getOwnPropertyDescriptor(container, key)?.get;
	let value = null;
	Object.defineProperty(container, key, { enumerable: true, configurable: true, get() {
		if (value) return value;
		const joined = new Map();
		for (const chain of [...(before ? before() : []), ...compute()]) if (!joined.has(chain.join('→'))) joined.set(chain.join('→'), chain);
		return value = [...joined.values()];
	} });
}

module.exports = { chainFinder, lazyChains };
