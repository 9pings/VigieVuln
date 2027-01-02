'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { satisfies } = require('../lib/codecs/npm/range');

// As node-semver 7 answers (compared on 300,000 random pairs when this was written).
test('npm ranges', () => {
	for (const [range, inside, outside] of [
		['1.2.3', '1.2.3', '1.2.4'], ['=1.2.3', '1.2.3', '1.2.2'], ['v1.2.3', '1.2.3', '1.2.4'], ['1', '1.9.0', '2.0.0'], ['1.2', '1.2.9', '1.3.0'], ['1.2.x', '1.2.0', '1.3.0'], ['', '0.0.1', null], ['*', '9.9.9', null],
		['^1.2.3', '1.9.0', '2.0.0'], ['^0.2.3', '0.2.9', '0.3.0'], ['^0.0.3', '0.0.3', '0.0.4'], ['^0.0', '0.0.9', '0.1.0'], ['^0', '0.9.0', '1.0.0'], ['~1.2.3', '1.2.9', '1.3.0'], ['~1', '1.9.0', '2.0.0'], ['~> 1.2', '1.2.9', '1.3.0'],
		['>1.2', '1.3.0', '1.2.9'], ['<=1.2', '1.2.9', '1.3.0'], ['>= 1.0.0 < 2', '1.9.9', '2.0.0'], ['1.2 - 2.3', '2.3.9', '2.4.0'], ['1.2.3 - 2.3.4', '2.3.4', '2.3.5'], ['^1.0.0 || ^3.0.0', '3.1.0', '2.0.0'], ['^1.0.0-beta', '1.0.0-rc.1', '1.0.0-alpha'],
	]) { assert.equal(satisfies(inside, range), true, range); if (outside) assert.equal(satisfies(outside, range), false, range); }
	for (const range of ['latest', 'catalog:', 'npm:a@1', 'git+https://x/a.git', 'user/repo', '1.2.3.4', 'x'.repeat(5000)]) assert.equal(satisfies('1.0.0', range), null, range);
	assert.equal(satisfies('1.0', '^1.0.0'), null);
});
