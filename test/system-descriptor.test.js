'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { collectSystemInventory, rpmHeader } = require('../lib/system-inventory/collect');
const { buildSystemDescriptor, sanitizeSystemDescriptor, imageLabel } = require('../lib/inventory/system-descriptor');

function root(t, files) {
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-system-descriptor-'));
	t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
	for (const [name, content] of Object.entries(files)) { fs.mkdirSync(path.dirname(path.join(dir, name)), { recursive: true }); fs.writeFileSync(path.join(dir, name), content); }
	return dir;
}
// An RPM header as the database holds it: name, version, release, source RPM, epoch, module label.
function rpm(name, version, release, source, { epoch, label } = {}) {
	const strings = [[1000, name], [1001, version], [1002, release], [1022, 'x86_64'], [1044, source], ...(label ? [[5096, label]] : [])];
	let size = 0; const chunks = [], index = [];
	for (const [tag, value] of strings) { const b = Buffer.from(value + '\0'); index.push([tag, 6, size]); chunks.push(b); size += b.length; }
	if (epoch !== undefined) { while (size % 4) { chunks.push(Buffer.alloc(1)); size++; } const b = Buffer.alloc(4); b.writeUInt32BE(epoch); index.push([1003, 4, size]); chunks.push(b); size += 4; }
	const blob = Buffer.alloc(8 + index.length * 16 + size); blob.writeUInt32BE(index.length); blob.writeUInt32BE(size, 4);
	index.forEach(([tag, type, offset], i) => { const p = 8 + i * 16; blob.writeUInt32BE(tag, p); blob.writeUInt32BE(type, p + 4); blob.writeUInt32BE(offset, p + 8); blob.writeUInt32BE(1, p + 12); });
	Buffer.concat(chunks).copy(blob, 8 + index.length * 16);
	const h = rpmHeader(blob);
	// As the RPM collector returns it (lib/system-inventory/collect.js, base()).
	return { name: h.name, version: h.version, architecture: h.architecture, manager: 'rpm', manifestPath: '/var/lib/rpm/rpmdb.sqlite', ecosystem: 'system', provenance: 'installed', ...h };
}

test('a host collected from dpkg keeps only distribution and packages; null means "the same", binNMU source versions are unknown', async t => {
	const dir = root(t, {
		'etc/os-release': 'ID=debian\nVERSION_ID=12\nVERSION_CODENAME=bookworm\nPRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\n',
		'var/lib/dpkg/status': 'Package: openssl\nStatus: install ok installed\nVersion: 3.0.15-1~deb12u1\nArchitecture: amd64\nMaintainer: Debian <x@example.org>\n\n' +
			'Package: libssl3\nStatus: install ok installed\nVersion: 3.0.15-1~deb12u1\nArchitecture: amd64\nSource: openssl\n\n' +
			'Package: libfoo1\nStatus: install ok installed\nVersion: 2.0-3+b1\nArchitecture: amd64\nSource: foo\n\n' +
			'Package: bad\\name\nStatus: install ok installed\nVersion: 1\nArchitecture: amd64\n\n',
		'var/lib/dpkg/info/openssl.list': '/usr/bin/openssl\n',
	});
	const system = await collectSystemInventory(dir);
	const target = { id: 'rootfs-inventory:sha256:x', kind: 'rootfs', metadata: { acquisition: { kind: 'rootfs-directory', source: '/' }, hostname: 'secret-host' },
		distribution: system.distribution, packages: system.packages };
	const { descriptor, leftOut } = buildSystemDescriptor([target], { version: '9.9.9' });
	assert.deepEqual(descriptor, { schema: 'fad-system/1', generator: 'vigievuln 9.9.9', targets: [{ kind: 'host', label: null,
		distribution: { id: 'debian', versionId: '12', codename: 'bookworm', name: 'Debian GNU/Linux 12 (bookworm)' }, manager: 'dpkg',
		packages: [['libfoo1', '2.0-3+b1', 'amd64', 'foo', null, { sourceVersionUnknown: true }], ['libssl3', '3.0.15-1~deb12u1', 'amd64', 'openssl', null, null],
			['openssl', '3.0.15-1~deb12u1', 'amd64', null, null, null]] }] });
	assert.deepEqual(leftOut, [{ target: 'host', reason: 'name or version outside the accepted characters', count: 1 }]);
	const text = JSON.stringify(descriptor);
	for (const secret of ['secret-host', '/usr/bin/openssl', 'x@example.org', '/var/lib/dpkg']) assert.ok(!text.includes(secret), secret);
	assert.deepEqual(sanitizeSystemDescriptor(descriptor), descriptor);
});

test('an image with APK and RPM packages becomes one target per manager, labelled repository:tag without the registry', async t => {
	const dir = root(t, { 'etc/os-release': 'ID=alpine\nVERSION_ID=3.20.3\nPRETTY_NAME="Alpine Linux v3.20"\n',
		'lib/apk/db/installed': 'P:musl\nV:1.2.5-r0\nA:x86_64\no:musl\nm:Someone <s@example.org>\n\nP:libcrypto3\nV:3.3.2-r0\nA:x86_64\no:openssl\n\n' });
	const system = await collectSystemInventory(dir);
	const packages = [...system.packages, rpm('php-cli', '7.2.24', '1.module+el8.4.0+413+c9202dda', 'php-7.2.24-1.module+el8.4.0+413+c9202dda.src.rpm', { label: 'php:7.2:8040020210421:76554e01' }),
		rpm('perl-Errno', '1.28', '421.el8', 'perl-5.26.3-421.el8.src.rpm', { epoch: 0 }), rpm('dbus-libs', '1.12.8', '18.el8', 'dbus-1.12.8-18.el8.src.rpm', { epoch: 1 })];
	const target = { id: 'docker:sha256:1', kind: 'image', metadata: { acquisition: { kind: 'archive', source: 'x.tar' }, tags: ['registry.example.org:5000/team/app:2.1'] },
		distribution: system.distribution, packages };
	const { descriptor } = buildSystemDescriptor([target], { version: '1' });
	assert.deepEqual(descriptor.targets.map(t => [t.kind, t.label, t.manager, t.packages.length]), [['image', 'team/app:2.1', 'apk', 2], ['image', 'team/app:2.1', 'rpm', 3]]);
	assert.deepEqual(descriptor.targets[0].packages, [['libcrypto3', '3.3.2-r0', 'x86_64', 'openssl', null, null], ['musl', '1.2.5-r0', 'x86_64', null, null, null]]);
	assert.deepEqual(descriptor.targets[1].packages, [
		['dbus-libs', '1:1.12.8-18.el8', 'x86_64', 'dbus', null, null],
		['perl-Errno', '1.28-421.el8', 'x86_64', 'perl', '5.26.3-421.el8', { sourceEpochUnknown: true }],
		['php-cli', '7.2.24-1.module+el8.4.0+413+c9202dda', 'x86_64', 'php', null, { modularityLabel: 'php:7.2:8040020210421:76554e01' }]]);
	assert.deepEqual(sanitizeSystemDescriptor(descriptor), descriptor);
	assert.equal(imageLabel({ metadata: { tags: ['nginx:1.27'] } }), 'nginx:1.27');
	assert.equal(imageLabel({ metadata: { acquisition: { kind: 'registry', reference: 'docker.io/library/nginx@sha256:' + 'a'.repeat(64) } } }), 'nginx');
});

test('targets without packages or distribution are left out and said; limits refuse rather than truncate', () => {
	const pkg = i => ({ name: `p${i}`, version: '1', architecture: 'amd64', manager: 'dpkg', sourceName: `p${i}`, sourceVersion: '1' });
	const host = packages => ({ id: 'h', kind: 'rootfs', metadata: { acquisition: { kind: 'rootfs-directory' } }, distribution: { id: 'debian', versionId: '12' }, packages });
	const { leftOut } = buildSystemDescriptor([host([pkg(1)]), { id: 'w', kind: 'image', metadata: { tags: ['mcr.microsoft.com/windows/servercore:ltsc2022'] }, distribution: null, packages: [] },
		{ id: 'n', kind: 'image', metadata: {}, distribution: { id: 'Bad ID' }, packages: [pkg(2)] }]);
	assert.deepEqual(leftOut, [{ target: 'windows/servercore:ltsc2022', reason: 'no dpkg, APK or RPM package', count: 0 },
		{ target: 'image', reason: 'no valid distribution identity (os-release)', count: 1 }]);
	assert.throws(() => buildSystemDescriptor([host(Array.from({ length: 10001 }, (_, i) => pkg(i)))]), /10001 packages; .* at most 10000/);
	assert.throws(() => buildSystemDescriptor([host([])]), /nothing to monitor/);
	assert.throws(() => buildSystemDescriptor(Array.from({ length: 51 }, () => host([pkg(1)]))), /at most 50/);
	assert.throws(() => sanitizeSystemDescriptor({ schema: 'fad-system/1', targets: [{ kind: 'host', label: 'x', manager: 'dpkg', distribution: { id: 'debian', versionId: '12' }, packages: [['a', '1', null, null, null, null]] }] }), /invalid system target/);
	assert.throws(() => sanitizeSystemDescriptor({ schema: 'fad-system/1', targets: [{ kind: 'host', label: null, manager: 'dpkg', distribution: { id: 'debian', versionId: '12' }, packages: [['a', '1', null, null, null, { modularityLabel: 'x' }]] }] }), /invalid package/);
	// The project client sends what the sanitizer rebuilds, nothing else.
	const sent = require('../lib/service/project-client').sanitizeDescriptor({ schema: 'fad-system/1', generator: 'vigievuln 1', extra: 'dropped',
		targets: [{ kind: 'host', label: null, manager: 'dpkg', hostname: 'dropped', distribution: { id: 'debian', versionId: '12', path: 'x' }, packages: [['a', '1', null, null, null, null]] }] });
	assert.ok(!JSON.stringify(sent).includes('dropped'));
});
