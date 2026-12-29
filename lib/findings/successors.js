'use strict';
// A package without a fix whose project goes on under another name: org.codehaus.jackson:jackson-mapper-asl became
// com.fasterxml.jackson.core:jackson-databind, then tools.jackson.core:jackson-databind. Each name is followed, its
// last published version read, and that version put to OSV: "no fix" is not the last word when a successor has one.
// The names come from data/maven-relocations.json, data/known-obsolete.json, and what a registry states of a package
// it marks abandoned or deprecated (Packagist, NuGet, npm).
const { moved } = require('../../data/maven-relocations.json');
const KNOWN = require('../../data/known-obsolete.json');
const MAX_HOPS = 5; // a guard against a loop in the data, far above any real chain
const MORE = {
	'maven:org.jboss.netty:netty': 'io.netty:netty-all',
	'maven:software.amazon.ion:ion-java': 'com.amazon.ion:ion-java',
	'npm:babel-traverse': '@babel/traverse',
	'npm:hoek': '@hapi/hoek',
	'go:github.com/aws/aws-sdk-go': 'github.com/aws/aws-sdk-go-v2',
};

const isMaven = dep => ['maven', 'gradle'].includes(dep.ecosystem);
const nameOf = dep => isMaven(dep) ? `${dep.groupId}:${dep.artifactId}` : dep.ecosystem === 'go' || !(dep.namespace || dep.groupId) ? dep.name || dep.artifactId : `${dep.namespace || dep.groupId}/${dep.name || dep.artifactId}`;
const eco = dep => ({ gradle: 'maven', yarn: 'npm' })[dep.ecosystem] || dep.ecosystem;

/** The name that replaces a package, or null. `stated`: "ecosystem:name" → what its registry states. */
function nextName(dep, stated = new Map()) {
	const name = nameOf(dep), key = `${eco(dep)}:${name}`;
	let to = MORE[key];
	if (!to && isMaven(dep)) {
		to = Object.hasOwn(moved, name) ? moved[name] : Object.hasOwn(moved, dep.groupId) ? `${moved[dep.groupId]}:${dep.artifactId}`
			: Object.hasOwn(KNOWN, name) ? /^([\w.-]+:[\w.-]+)(?:\s*\([^)]*\))?$/.exec(KNOWN[name].replacement || '')?.[1] : null;
	}
	to ||= stated.get(key);
	const shape = isMaven(dep) ? /^[\w.-]+:[\w.-]+$/ : /^(?:@?[\w.-]+\/)*[\w.-]+$/;
	return typeof to === 'string' && shape.test(to) && to !== name ? to : null;
}
function depOf(ecosystem, name) {
	const { makeDepRecord } = require('../inventory/dep-record');
	const at = ecosystem === 'maven' || ecosystem === 'gradle' ? name.indexOf(':') : ecosystem === 'composer' ? name.indexOf('/') : -1; // an npm scope is part of the name
	return makeDepRecord({ ecosystem, namespace: at > 0 ? name.slice(0, at) : '', name: name.slice(at + 1), version: null });
}

/**
 * Set `cve.successor` on the findings without a fix: [{ name, version, fixed, known }], from the closest name to the last.
 * `fixed`: the vulnerability is not one of those OSV knows of that version (null: not consulted); `known`: how many it knows.
 * ctx: { lastVersion(dep) → version | null, obsolete, assess(deps) → Map(dep → [ids]) }.
 */
async function applySuccessors(matches, ctx) {
	const stated = new Map((ctx.obsolete || []).filter(o => o?.dep && typeof o.replacement === 'string').map(o => [`${eco(o.dep)}:${nameOf(o.dep)}`, o.replacement.replace(/\s*\([^)]*\)$/, '').trim()]));
	// Only when the last version under this name is known to be affected: otherwise its own fix may exist.
	const open = matches.filter(m => m.cve.latestRelease?.fixed === false && !m.cve.fixVersion && !m.cve.renamedPackageFix && !m.cve.laterBranchFix), chains = new Map();
	for (const m of open) chains.set(`${eco(m.dep)}:${nameOf(m.dep)}`, m.dep);
	const found = new Map();
	await Promise.all([...chains].map(async ([key, start]) => {
		const hops = [], seen = new Set([nameOf(start)]);
		for (let dep = start; hops.length < MAX_HOPS;) {
			const name = nextName(dep, stated);
			if (!name || seen.has(name)) break;
			seen.add(name); dep = depOf(start.ecosystem, name);
			const version = await ctx.lastVersion(dep);
			if (!version) break; // not published under that name: nothing to install
			hops.push({ ...dep, version, versions: [version], successorName: name });
		}
		if (hops.length) found.set(key, hops);
	}));
	const all = [...found.values()].flat();
	const ids = all.length ? await ctx.assess(all) : new Map();
	for (const m of open) {
		const hops = found.get(`${eco(m.dep)}:${nameOf(m.dep)}`);
		if (!hops) continue;
		const own = [m.cve.id, ...(m.cve.aliases || [])];
		m.cve = { ...m.cve, successor: hops.map(d => { const known = ids.get(d); return { name: d.successorName, version: d.version, fixed: known ? !known.some(id => own.includes(id)) : null, known: known ? ids.counts?.get(d) ?? known.length : null }; }) };
	}
}

/** The ids OSV knows of each dependency, for those it was consulted on: Map(dep → ids), with `.counts` (Map(dep → n)). */
async function assessWithOsv(deps, opts) {
	const out = new Map(), counts = new Map(); out.counts = counts;
	try {
		const consulted = new Set();
		const matches = await require('../providers/osv/query').queryBatch(deps, { ...opts, allowStaleFallback: true, onWarning() {}, onConsulted: dep => consulted.add(dep) });
		for (const dep of consulted) { out.set(dep, []); counts.set(dep, 0); }
		for (const m of matches) if (out.has(m.dep)) { out.get(m.dep).push(m.cve.id, ...(m.cve.aliases || [])); counts.set(m.dep, counts.get(m.dep) + 1); }
	} catch { /* not consulted: the versions are given without a verdict */ }
	return out;
}

/** The one to move to: the closest name whose version is not affected, else the last one. */
const successorTarget = chain => chain?.find(h => h.fixed === true && !h.known) || chain?.find(h => h.fixed === true) || chain?.at(-1) || null;

module.exports = { applySuccessors, assessWithOsv, nextName, successorTarget };
