'use strict';
// Small fad-findings/1 documents of system scans, for the status page, the fleet view and watch serve.
// host(name, { distro, packages: { source: version }, findings: [[source, id, severity, fixVersion, kev]] })
const DISTROS = {
	debian: { id: 'debian', versionId: '11', codename: 'bullseye', name: 'Debian GNU/Linux 11 (bullseye)', type: 'deb', manager: 'dpkg' },
	alpine: { id: 'alpine', versionId: '3.19.1', name: 'Alpine Linux v3.19', type: 'apk', manager: 'apk' },
};
function systemDoc({ distro = 'debian', packages = {}, findings = [], reliable = true, eol = null, generatedAt = '2026-12-20T10:00:00.000Z', failure = null } = {}) {
	const d = DISTROS[distro], target = `oci:sha256:${distro}`;
	const dep = source => ({ ecosystem: 'system', coord: source, version: packages[source], scope: 'runtime', isDev: false, artifactTargetId: target, packageType: d.type, manager: d.manager,
		distribution: { id: d.id, versionId: d.versionId, name: d.name }, sourceName: source, sourceVersion: packages[source], manifestPaths: ['/var/lib/dpkg/status'] });
	return {
		schema: 'fad-findings/1', tool: { name: 'VigieVuln', version: '1.6.0-test' }, generatedAt,
		project: { name: 'image', src: 'image' },
		artifacts: [{ id: target, kind: 'image', metadata: { source: 'image' }, distribution: { id: d.id, versionId: d.versionId, name: d.name }, inventoryAt: generatedAt, coverage: [] }],
		summary: { scanReliable: reliable, cve: {} },
		warnings: failure ? [{ type: 'source-unavailable', kind: 'failure', message: failure }] : [],
		cve: findings.map(([source, id, severity, fixVersion, kev]) => ({ id, severity, cvss: severity === 'CRITICAL' ? 9.8 : 7.5, kev: !!kev, fixVersion: fixVersion || null, published: '2026-01-01', dep: dep(source) })),
		eol: eol ? [{ product: d.name, cycle: d.versionId, eol: eol.date, latest: eol.moveTo || null, supportedCycle: eol.moveTo || null, status: 'eol', dep: { ecosystem: 'system' } }] : [],
	};
}
function inventory(distro, packages) {
	const d = DISTROS[distro];
	return { schema: 'vigievuln-artifact-inventory/1', targets: [{ id: 't', packages: Object.entries(packages).map(([name, version]) => ({ name, version, sourceName: name, sourceVersion: version, packageType: d.type, manager: d.manager })) }] };
}
module.exports = { systemDoc, inventory };
