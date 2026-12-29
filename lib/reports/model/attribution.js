'use strict';

const path = require('node:path').posix;

function localPath(value) {
	if (!value) return null;
	const normalized = path.normalize(String(value).replace(/\\/g, '/').split('!/')[0]).replace(/\/$/, '') || '/';
	if (/^(?:\/|[a-z]:|\[external\](?:\/|$)|\.\.(?:\/|$))/i.test(normalized)) return null;
	return normalized;
}

function containingRoot(candidates, file) {
	const loc = localPath(file);
	if (!loc) return null;
	let root = null, match = null;
	for (const candidate of candidates) {
		const dir = localPath(candidate.location);
		if (!dir || (dir !== '.' && loc !== dir && !loc.startsWith(dir + '/'))) continue;
		if (root === null || (dir !== '.' && (root === '.' || dir.length > root.length))) { root = dir; match = candidate; }
		else if (dir === root && match !== candidate) match = null;
	}
	return match;
}

function fileKind(dep = {}) {
	if (dep.scope === 'vendored' || dep.provenance === 'vendored' || dep.vendoredFile || dep.ecosystemType === 'retire') return 'javascript';
	if (dep.provenance === 'embedded') return 'archives';
	if (['binary', 'binary-module'].includes(dep.provenance) || dep.ecosystem === 'binary') return 'binaries';
	return '';
}

const COMPONENTS = new Set(['core', 'framework', 'framework-component', 'plugin', 'mu-plugin', 'drop-in', 'theme', 'module', 'bundle', 'component']);
const sameCoordinate = (dep, coordinate) => !!coordinate && (coordinate === dep.coord || coordinate === dep.ecosystem + ':' + dep.coord);

// What the package manager's own evidence says of this version: direct, transitive, unknown (the evidence is
// contradictory or says so), null without any. A collector writes one relation or a list of them. A declaration
// (`declaredDirect`: a <dependency> whose version comes from a BOM or a parent) is direct unless the resolver
// marked the record transitive.
function declaredRelation(dep) {
	// npm: direct where a project declares it. Lockfiles of one scan that differ are told apart by manifestChains.
	const own = dep.ecosystem === 'npm' && dep.versionManifestRelations?.[dep.version];
	if (own) { const by = new Set(Object.values(own)); return by.size === 1 ? [...by][0] : 'unknown'; }
	const occurrences = (dep.occurrences || []).filter(o => o.version === dep.version && dep.manifestPaths?.includes(o.manifestPath));
	const recorded = occurrences.some(o => o.managerRelations || o.managerRelation) ? occurrences.map(o => o.managerRelations || o.managerRelation || 'unknown')
		: dep.managerRelations || dep.managerRelation || dep.versionRelations?.[dep.version] || [];
	const relations = new Set([recorded].flat(2));
	if (relations.size) return relations.size === 1 ? [...relations][0] : 'unknown';
	return dep.declaredDirect && !dep.managedOnly && dep.scope !== 'transitive' ? 'direct' : null;
}

// `evidence`: the collector fields a direct HTML report keeps beside the export (a document older than 1.6.1 has
// no managerRelation).
function managerRelationOf(dep, evidence, location) {
	// A JavaScript file found in place: nothing says what brought it, whatever scope its inventory gives it.
	if (fileKind(dep) === 'javascript') return null;
	const own = location && dep.manifestChains?.find(x => x.manifestPath === location);
	return own?.relation || dep.managerRelation || declaredRelation({ ...evidence, version: dep.version, scope: dep.scope, manifestPaths: dep.manifestPaths })
		|| (dep.scope === 'transitive' || dep.imageRole === 'transitive' ? 'transitive' : null);
}

function findingRelation(f, application, components, manager) {
	const dep = f.dep || {};
	if (dep.ecosystem === 'system') return 'na';
	// A Go binary names its main module; every other module is linked into it, at a depth the build does not record.
	if (dep.provenance === 'binary-module' && !manager) return dep.binaryEvidence?.original?.kind === 'mod' ? 'self' : 'dependency';
	const exposure = (f.applicationExposures || []).find(e => e.applicationId === application);
	const inApplication = !!(exposure || (application && f.applicationIds?.includes(application)));
	const appRelation = exposure?.applicationRelation || (inApplication && f.applicationIds?.length === 1 ? f.applicationRelation : null);
	const owners = (exposure?.ownerComponentIds || (inApplication ? f.ownerComponentIds : []) || [])
		.map(id => components.get(id)).filter(c => c?.applicationId === application);
	const self = owners.some(c => COMPONENTS.has(c.kind) && sameCoordinate(dep, c.coord) && c.version === dep.version);
	const publisherComponent = dep.provenance === 'application' && inApplication && appRelation === 'direct' &&
		(COMPONENTS.has(dep.cmsComponent?.kind) || !owners.length || owners.some(c => COMPONENTS.has(c.kind) && c.version === dep.version));
	if (self || publisherComponent) return 'self';

	// Scope and ownership are independent. An application can own a directly
	// declared dependency without that advisory affecting the application itself.
	if (manager === 'direct' || manager === 'transitive') return manager;
	if (appRelation === 'indirect' || owners.some(c => c.coord && !sameCoordinate(dep, c.coord))) return 'dependency';
	return 'unknown';
}

function instanceVersion(app, inventory) {
	const versions = new Set(inventory.filter(c => c.applicationId === app.id && ['core', 'framework'].includes(c.kind)).map(c => c.version).filter(Boolean));
	return app.version || app.coreVersion || (versions.size === 1 ? [...versions][0] : null);
}

module.exports = { localPath, containingRoot, fileKind, declaredRelation, managerRelationOf, findingRelation, instanceVersion };
