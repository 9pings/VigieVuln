'use strict';
// The fleet view compares hosts of one distribution. A host's system scan can also carry the container
// images found on it: their packages, findings and lifecycle belong to their own targets and
// distributions, never to the host's, and the view says what it left out of the comparison.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { fleetFromDocs, deriveFleet } = require('../lib/reports/fleet');
const View = require('../lib/reports/fleet/view.js');

const NOW = Date.parse('2026-12-21T12:00:00Z');
const DEBIAN = { id: 'debian', versionId: '12', name: 'Debian GNU/Linux 12 (bookworm)' };
const ALPINE = { id: 'alpine', versionId: '3.19.1', name: 'Alpine Linux v3.19' };

function hostDoc(name, hostOpenssl, { containerFirst = false } = {}) {
	const host = { id: `host:${name}`, kind: 'rootfs', metadata: { source: '/', acquisition: { kind: 'rootfs-directory' } }, distribution: DEBIAN, inventoryAt: '2026-12-20T10:00:00.000Z', coverage: [] };
	const box = { id: `oci:sha256:${name}-app`, kind: 'image', metadata: { source: 'app:1', tags: ['app:1'], acquisition: { kind: 'docker' } }, distribution: ALPINE, inventoryAt: '2026-12-20T10:00:00.000Z', coverage: [] };
	const dep = (target, distribution, type, version) => ({ ecosystem: 'system', coord: 'openssl', version, scope: 'runtime', isDev: false, artifactTargetId: target.id, packageType: type,
		manager: type === 'deb' ? 'dpkg' : 'apk', distribution, sourceName: 'openssl', sourceVersion: version });
	const hostFinding = { id: 'CVE-2026-1000', severity: 'HIGH', cvss: 7.5, fixVersion: '3.0.15-1~deb12u1', published: '2026-01-01', dep: dep(host, DEBIAN, 'deb', hostOpenssl) };
	const boxFinding = { id: 'CVE-2026-2000', severity: 'CRITICAL', cvss: 9.8, kev: true, fixVersion: '3.1.7-r0', published: '2026-01-01', dep: dep(box, ALPINE, 'apk', '3.1.4-r5') };
	return {
		schema: 'fad-findings/1', tool: { name: 'VigieVuln', version: '1.6.0-test' }, generatedAt: '2026-12-20T10:00:00.000Z', project: { name, src: '/' },
		artifacts: containerFirst ? [box, host] : [host, box], summary: { scanReliable: true, cve: {} }, warnings: [],
		cve: containerFirst ? [boxFinding, hostFinding] : [hostFinding, boxFinding],
		eol: [{ product: 'Alpine Linux', cycle: '3.19', eol: '2025-11-01', status: 'eol', dep: { ecosystem: 'system', artifactTargetId: box.id } }],
	};
}
const inventoryOf = doc => ({ schema: 'vigievuln-artifact-inventory/1', targets: doc.artifacts.map(a => ({ id: a.id, metadata: a.metadata, distribution: a.distribution,
	packages: [{ name: 'openssl', version: a.distribution === DEBIAN ? doc.cve.find(f => f.dep.artifactTargetId === a.id).dep.version : '3.1.4-r5', sourceName: 'openssl',
		sourceVersion: a.distribution === DEBIAN ? doc.cve.find(f => f.dep.artifactTargetId === a.id).dep.version : '3.1.4-r5', packageType: a.distribution === DEBIAN ? 'deb' : 'apk' }] })) });

test('C3: a host is compared with its own target only; its containers are left out of the host comparison, and said so', () => {
	const docs = [hostDoc('web-01', '3.0.15-1~deb12u1'), hostDoc('web-02', '3.0.11-1~deb12u2', { containerFirst: true })];
	for (const inventories of [null, docs.map(inventoryOf)]) {
		const fleet = fleetFromDocs(docs, { names: ['web-01', 'web-02'], tags: [['prod'], ['prod']], inventories: inventories || undefined, now: NOW });
		assert.deepEqual(Object.keys(fleet.distros), ['debian-12'], 'the hosts\' distribution, whatever the order of the targets');
		assert.equal(fleet.distros['debian-12'].type, 'deb', 'the Debian comparator');
		assert.deepEqual(fleet.hosts.map(h => h.distro), ['debian-12', 'debian-12']);
		const openssl = fleet.packages.find(p => p.name === 'openssl');
		assert.deepEqual(openssl.ladder, ['3.0.11-1~deb12u2', '3.0.15-1~deb12u1'], 'only the host\'s versions, in Debian order');
		assert.deepEqual(fleet.vulns.map(v => v.id), ['CVE-2026-1000'], 'the container\'s vulnerability is not the host\'s');
		assert.equal(fleet.distros['debian-12'].eol, null, 'the container\'s end of life is not the host\'s');
		assert.deepEqual(fleet.hosts.map(h => h.excluded), [1, 1]);
		const d = deriveFleet(fleet);
		assert.equal(d.H[1].kev, 0);
		const en = View.render(fleet, { name: '', query: {} }, { lang: 'en' }).toString();
		assert.match(en, /2 container images or other targets found on these hosts are not compared here/);
		const fr = View.render(fleet, { name: '', query: {} }, { lang: 'fr' }).toString();
		assert.match(fr, /2 images de conteneur ou autres cibles trouvées sur ces hôtes ne sont pas comparées ici/);
	}
});

test('C3: an entry that is itself an image (no host target) is compared as itself', () => {
	const doc = hostDoc('img', '3.0.11-1~deb12u2');
	doc.artifacts = doc.artifacts.filter(a => a.distribution === ALPINE); doc.cve = doc.cve.filter(f => f.dep.packageType === 'apk');
	const fleet = fleetFromDocs([doc, doc], { names: ['a', 'b'], now: NOW });
	assert.deepEqual(Object.keys(fleet.distros), ['alpine-3.19.1']);
	assert.equal(fleet.distros['alpine-3.19.1'].type, 'apk');
	assert.deepEqual(fleet.vulns.map(v => v.id), ['CVE-2026-2000']);
	assert.deepEqual(fleet.hosts.map(h => h.excluded || 0), [0, 0]);
});

test('C3: a distribution out of active support is not listed among the end-of-life distributions', () => {
	const doc = hostDoc('web-01', '3.0.15-1~deb12u1');
	doc.eol = [{ product: 'Debian', cycle: '12', eol: '2028-06-30', support: '2026-06-10', status: 'unsupported', dep: { ecosystem: 'system', artifactTargetId: 'host:web-01' } }];
	const fleet = fleetFromDocs([doc, doc], { names: ['a', 'b'], now: NOW });
	assert.equal(fleet.distros['debian-12'].eol, null);
	assert.doesNotMatch(View.render(fleet, { name: '', query: {} }, { lang: 'en' }).toString(), /End-of-life distributions|End of life soon/);
	doc.eol[0].eol = '2027-01-31';
	const soon = fleetFromDocs([doc, doc], { names: ['a', 'b'], now: NOW });
	assert.equal(soon.distros['debian-12'].eolState, 'soon', 'its end of life within 90 days is soon');
});
