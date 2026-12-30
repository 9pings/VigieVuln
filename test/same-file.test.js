'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { sameExistingFile } = require('../lib/artifacts/same-file');

test('the same file is recognised through a hard link; another or a missing one is not', t => {
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-same-'));
	t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
	const [a, b, link] = ['a', 'b', 'link'].map(name => path.join(dir, name));
	fs.writeFileSync(a, 'x'); fs.writeFileSync(b, 'x'); fs.linkSync(a, link);
	assert.equal(sameExistingFile(a, link), true);
	assert.equal(sameExistingFile(a, b), false);
	assert.equal(sameExistingFile(a, path.join(dir, 'none')), false);
});

test('two neighbouring NTFS files, whose 64-bit identifiers round to the same number, are different files', t => {
	const ids = { inventory: (40n << 48n) | 1000n, findings: (40n << 48n) | 1001n };
	assert.equal(Number(ids.inventory), Number(ids.findings));
	t.mock.method(fs, 'statSync', (file, options) => options?.bigint ? { dev: 1n, ino: ids[file] } : { dev: 1, ino: Number(ids[file]) });
	assert.equal(sameExistingFile('inventory', 'findings'), false);
	assert.equal(sameExistingFile('inventory', 'inventory'), true);
});
