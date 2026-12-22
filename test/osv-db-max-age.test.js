'use strict';
// The saved OSV ecosystem database under --max-advisory-age (now an alias of --max-age): offline and after
// a failed download it is read whatever its age, with its build date (`_builtAt`) for the verification to
// judge; online, a database past the limit is downloaded again.
const root = require('./helpers/isolated-cache')('osv-db-max-age');
const {test, afterEach} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const policy = require('../lib/cache/policy');
const {ensureOsvDb, OSV_DB_DIR} = require('../lib/providers/osv/db');
afterEach(() => policy.setRefreshPolicy({}));

test('a saved OSV database older than --max-advisory-age is still used and dated, offline or after a failed download', async () => {
	assert.ok(OSV_DB_DIR.startsWith(root));
	const builtAt = Date.now() - 30 * 86400000, index = {ecosystem: 'Maven', byPackage: {}, _builtAt: builtAt};
	fs.mkdirSync(OSV_DB_DIR, {recursive: true});
	fs.writeFileSync(path.join(OSV_DB_DIR, 'maven-index.json'), JSON.stringify(index));
	assert.ok(await ensureOsvDb({offline: true}), 'without a bound the saved database is read');
	policy.setRefreshPolicy({maxAgeMs: 86400000});
	assert.equal((await ensureOsvDb({offline: true}))?._builtAt, builtAt, 'offline, the saved database is read whatever its age, with its date');
	let asked = 0;
	const failed = await ensureOsvDb({fetcher: async () => { asked++; return new Response('', {status: 503}); }});
	assert.equal(asked, 1, 'online, the database past the limit is downloaded again');
	assert.equal(failed?._builtAt, builtAt, 'and the saved one is the fallback of the failed download');
});
