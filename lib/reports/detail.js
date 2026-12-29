'use strict';
// One advisory of a source package concerns every package built from it (up to forty): it is written once.
//   - a system source package and every package built from it form one group, any other component is its own group;
//   - within a source group each advisory is detailed on its highest-priority package, the others being compact
//     entries (identity, component, rating and fix).
// No report and no export limits the advisories of a group. A `limit` serves only what is asked of a remote service one
// advisory at a time (lib/findings/enrichment.js).
const { sortByPriority } = require('../findings/priority');

function componentKey(dep = {}) {
	return dep.coordKey || [dep.artifactTargetId, dep.ecosystem, dep.groupId, dep.artifactId || dep.name, dep.version].join('\0');
}
function detailGroupKey(dep = {}) {
	return dep.ecosystem === 'system' && dep.sourceName
		? ['source', dep.artifactTargetId, dep.manager, dep.sourceName, dep.sourceVersion].join('\0')
		: componentKey(dep);
}

/**
 * Plan the detail of a list of matches.
 * → detailed: matches reported in full, highest priority first
 *   siblings: detailed match → the other occurrences of that advisory in its group
 *   compact:  every match that is not detailed
 *   groups:   { dep, source, packages, detailed, beyond: [first match of each advisory past the limit] }
 */
function planDetail(matches, limit = Infinity) {
	const groups = new Map(), detailed = [], siblings = new Map(), compact = new Set();
	for (const m of sortByPriority(matches || [])) {
		const dep = m.dep || {}, key = detailGroupKey(dep);
		let group = groups.get(key);
		if (!group) groups.set(key, group = { dep, source: key !== componentKey(dep), packages: new Set(), primaries: new Map(), beyond: new Map() });
		group.packages.add(componentKey(dep));
		// Only the packages of one source share an advisory. Two matches on another component
		// are distinct occurrences (physical copies in two manifests) and each keeps its row.
		const id = group.source ? (m.cve?.id || m) : m;
		if (group.primaries.has(id)) { siblings.get(group.primaries.get(id)).push(m); compact.add(m); continue; }
		if (group.beyond.has(id)) { compact.add(m); continue; }
		if (group.primaries.size < limit) { group.primaries.set(id, m); siblings.set(m, []); detailed.push(m); continue; }
		group.beyond.set(id, m); compact.add(m);
	}
	return { detailed, siblings, compact,
		groups: [...groups.values()].map(g => ({ dep: g.dep, source: g.source, packages: g.packages.size, detailed: g.primaries.size, beyond: [...g.beyond.values()] })) };
}

/** The matches reported without their advisory texts, which another entry carries (or, with a limit, past it). */
function beyondDetailLimit(matches, limit = Infinity) {
	return planDetail(matches, limit).compact;
}

module.exports = { componentKey, detailGroupKey, planDetail, beyondDetailLimit };
