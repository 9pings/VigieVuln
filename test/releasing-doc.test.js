'use strict';
// V20: the release instructions name no version: followed literally for a later release, they tagged and
// published the previous one. They say where the version is set, as an explicit step.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

test('docs/RELEASING.md is version-agnostic and has an explicit version step', () => {
	const doc = fs.readFileSync(path.join(__dirname, '..', 'docs', 'RELEASING.md'), 'utf8');
	// Versions of other software (Alpine, musl) are not the release's.
	const own = doc.split('\n').filter(line => !/Alpine|musl/.test(line)).join('\n');
	assert.doesNotMatch(own, /\b\d+\.\d+\.\d+\b/, 'no concrete version number');
	assert.match(doc, /npm version <VERSION> --no-git-tag-version/);
	assert.match(doc, /## \[Unreleased\]` to `## \[<VERSION>\]/);
	assert.match(doc, /git tag -a <VERSION>/);
});
