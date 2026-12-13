'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs'), path = require('node:path'), crypto = require('node:crypto');
const yaml = require('js-yaml');
const root = path.join(__dirname, 'fixtures/conancenter');
const ledger = require('./fixtures/conancenter/measure.json');

test('recorded measurement retains unmodified responses and twenty declared controls', () => {
	assert.equal(ledger.rows.filter(r => r.sample === 'old').length, 12);
	assert.equal(ledger.rows.filter(r => r.sample === 'current-recipe').length, 8);
	for (const entry of ledger.files.filter(e => e.file)) {
		assert.equal(crypto.createHash('sha256').update(fs.readFileSync(path.join(root, entry.file))).digest('hex'), entry.sha256);
	}
	for (const row of ledger.rows) {
		if (row.outcome === 'recipe-missing') continue;
		const data = yaml.load(fs.readFileSync(path.join(root, 'recipes', row.name + '.yml'), 'utf8'));
		assert.equal(Object.hasOwn(data.sources, row.version), row.outcome !== 'version-missing');
		if (row.outcome === 'patched') assert.ok(data.patches[row.version].length);
		if (row.outcome === 'matchable') assert.equal(data.patches?.[row.version]?.length || 0, 0);
	}
});

test('real OSV controls separate old fixes, current vulnerabilities and unrelated products', () => {
	const old = require('./fixtures/conancenter/advisories/query-expat-2.4.8.json').vulns;
	const current = require('./fixtures/conancenter/advisories/query-expat-2.11.0.json').vulns;
	assert.equal(old.length, 47);
	assert.equal(current.length, 5);
	for (const id of ['CVE-2022-40674', 'CVE-2022-43680']) {
		assert.ok(old.some(v => v.id === id));
		assert.ok(!current.some(v => v.id === id));
	}
	const pcre = require('./fixtures/conancenter/advisories/CVE-2022-41409.json');
	assert.ok(pcre.affected.every(a => a.ranges.every(r => r.repo === 'https://github.com/pcre2project/pcre2')));
	assert.match(require('./fixtures/conancenter/advisories/CVE-2022-3171.json').details, /protobuf-java/);
});
