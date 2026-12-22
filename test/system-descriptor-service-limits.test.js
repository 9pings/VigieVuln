'use strict';
// The descriptor sent to the service follows the service's own limits (server lib/projects.js):
// an image label it would refuse (a dotted first path component reads as a registry host, more than
// 120 characters) is sent as null rather than having the whole system refused at every check;
// packages it cannot accept are left out and said, with their own reason.
const test = require('node:test');
const assert = require('node:assert/strict');
const { buildSystemDescriptor, sanitizeSystemDescriptor, imageLabel } = require('../lib/inventory/system-descriptor');

const image = tags => ({ kind: 'image', metadata: { acquisition: { kind: 'registry' }, tags } });
// The server's rule, copied from server-main/lib/projects.js (targetLabel).
function serverAccepts(label) {
	if (label === null) return true;
	if (!/^[A-Za-z0-9 ._:/@+-]{1,120}$/.test(label) || label !== label.trim()) return false;
	const first = label.split('/')[0];
	return !(label.includes('/') && (/[.:]/.test(first) || first === 'localhost'));
}

test('an image label the service would refuse is not sent', () => {
	for (const tags of [['ghcr.io/my.group/app:1.0'], [`ghcr.io/team/${'a'.repeat(130)}:1.0`], ['localhost:5000/localhost/app:1']]) {
		const label = imageLabel(image(tags));
		assert.ok(serverAccepts(label), `label ${label} would be refused by the service`);
	}
	assert.equal(imageLabel(image(['ghcr.io/team/app:2.1'])), 'team/app:2.1');
	assert.equal(imageLabel(image(['ghcr.io/my.group/app:1.0', 'ghcr.io/team/app:2.1'])), 'team/app:2.1', 'the next acceptable reference is used');
});

test('sanitizeSystemDescriptor applies the same label rule', () => {
	const target = label => ({ schema: 'fad-system/1', targets: [{ kind: 'image', label, manager: 'dpkg', distribution: { id: 'debian', versionId: '12' }, packages: [['a', '1', null, null, null, null]] }] });
	assert.throws(() => sanitizeSystemDescriptor(target('my.group/app:1.0')), /invalid system target/);
	assert.throws(() => sanitizeSystemDescriptor(target('a'.repeat(121))), /invalid system target/);
	assert.equal(sanitizeSystemDescriptor(target('team/app:1.0')).targets[0].label, 'team/app:1.0');
});

test('an RPM version with ^ (a snapshot version) is left out with its own reason', () => {
	const target = { kind: 'rootfs', metadata: { acquisition: { kind: 'rootfs-directory' } }, distribution: { id: 'fedora', versionId: '40' },
		packages: [{ manager: 'rpm', name: 'foo', version: '1.0^20240101git1-1.fc40', sourceName: 'foo', sourceVersion: '1.0^20240101git1-1.fc40', architecture: 'x86_64' },
			{ manager: 'rpm', name: 'bar', version: '2.0-1.fc40', sourceName: 'bar', sourceVersion: '2.0-1.fc40', architecture: 'x86_64' }] };
	const { descriptor, leftOut } = buildSystemDescriptor([target], { version: '9.9.9' });
	assert.equal(descriptor.targets[0].packages.length, 1);
	assert.deepEqual(leftOut.map(l => [l.count, /\^/.test(l.reason)]), [[1, true]], JSON.stringify(leftOut));
});
