'use strict';
// V16 (1.6.0 review): the saved OSV ecosystem database is bounded by --max-advisory-age offline and after a
// failed download, as every other saved answer (it was read whatever its age).
const root = require('./helpers/isolated-cache')('osv-db-max-age');
const {test, afterEach} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const policy = require('../lib/cache/policy');
const {ensureOsvDb, OSV_DB_DIR} = require('../lib/providers/osv/db');
afterEach(() => policy.setRefreshPolicy({}));

test('a saved OSV database older than --max-advisory-age is not used, offline or after a failed download', async () => {
	assert.ok(OSV_DB_DIR.startsWith(root));
	const index = {ecosystem: 'Maven', byPackage: {}, _builtAt: Date.now() - 30 * 86400000};
	fs.mkdirSync(OSV_DB_DIR, {recursive: true});
	fs.writeFileSync(path.join(OSV_DB_DIR, 'maven-index.json'), JSON.stringify(index));
	assert.ok(await ensureOsvDb({offline: true}), 'without a bound the saved database is read');
	policy.setRefreshPolicy({maxAgeMs: 86400000});
	assert.equal(await ensureOsvDb({offline: true}), null);
	assert.equal(await ensureOsvDb({fetcher: async () => new Response('', {status: 503})}), null);
});
