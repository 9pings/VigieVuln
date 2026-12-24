'use strict';
/**
 * The platforms of one image reference. A multi-platform tag (nginx:1.24.0 for amd64, arm64, s390x…) is one
 * image built several times: every document-level count (summary, headline, charts, alerts) counts its
 * vulnerabilities once, a (CVE, source package) pair across its platforms, their union when they differ. Each
 * platform keeps its own target and its own counts. Different references, and images beside projects, still add up.
 */

/**
 * The reference an image artifact was resolved from, or null (a root filesystem, an inventory, a disk, an
 * untagged image of an archive: the archive's path names no image, two images of one `docker save` tar are
 * two images). The untagged platforms of one image index of an OCI layout are that index's.
 */
function imageReference(a) {
	if (!a?.metadata?.platform) return null;
	const m = a.metadata;
	return a.imageUpdate?.reference || m.reference || m.tags?.[0] || (m.format === 'oci-layout' && m.imageIndex && m.source ? `${m.source}@${m.imageIndex}` : null);
}

/**
 * artifacts → Map(artifact id → { key, reference, ids }) for the references that resolved to several distinct
 * platforms; an artifact alone under its reference is not in the map (it counts as itself), nor are targets of
 * one reference that share a platform (they are not the platforms of one image: each counts as itself).
 */
function platformGroups(artifacts = []) {
	const byRef = new Map();
	for (const a of artifacts || []) {
		const ref = imageReference(a);
		if (!ref) continue;
		if (!byRef.has(ref)) byRef.set(ref, new Map());
		if (!byRef.get(ref).has(a.id)) byRef.get(ref).set(a.id, JSON.stringify(a.metadata.platform));
	}
	const out = new Map();
	for (const [reference, members] of byRef) {
		const ids = [...members.keys()];
		if (ids.length < 2 || new Set(members.values()).size !== ids.length) continue;
		// name: what the reports show (an OCI layout's path, never its index).
		const name = reference.replace(/@index\.json$|@sha256:[0-9a-f]{64}$/, '');
		for (const id of ids) out.set(id, { key: 'image:' + reference, reference, name, ids });
	}
	return out;
}

/**
 * The key a finding is counted under: one per vulnerability and source package of a system (lib/findings/summary.js),
 * the target being the image reference for the platforms of one image. null for a finding counted as itself.
 */
function countingKey(m, groups) {
	const dep = m?.dep || {}, id = m?.cve?.id || m?.id || '';
	const group = dep.artifactTargetId ? groups?.get(dep.artifactTargetId) : null;
	const source = dep.ecosystem === 'system' ? dep.sourceName || m.sourcePackage?.name || m.cve?.sourcePackage?.name : null;
	if (source) return JSON.stringify([id, group ? group.key : dep.artifactTargetId || '', source]);
	// Any other component of a platform image: the same component, version and place on another platform is the same
	// finding; two copies at two places of one platform stay two, as in an image of one platform.
	if (group) return JSON.stringify([id, group.key, dep.name || dep.coord || '', dep.version || '', dep.artifactPath || (dep.manifestPaths || [])[0] || '']);
	return null;
}

module.exports = { imageReference, platformGroups, countingKey };
