'use strict';
// A public parent POM that manages no dependency (org.apache:apache, the parent of Apache projects) is resolved:
// the terminal no longer lists it as "not resolvable, likely private" (Dubbo 2.7.8 sample, 1.6.0).
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const PARENT = `<project><modelVersion>4.0.0</modelVersion><groupId>org.apache</groupId><artifactId>apache</artifactId>
<version>21</version><packaging>pom</packaging><build><pluginManagement><plugins><plugin>
<groupId>org.apache.maven.plugins</groupId><artifactId>maven-compiler-plugin</artifactId><version>3.7.0</version>
</plugin></plugins></pluginManagement></build></project>`;

test('CLI: a public parent POM without dependency management is resolved, not called likely private', t => {
	const root = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-public-parent-'));
	t.after(() => fs.rmSync(root, { recursive: true, force: true }));
	const src = path.join(root, 'project'), home = path.join(root, 'home'), calls = path.join(root, 'calls.jsonl');
	fs.mkdirSync(src, { recursive: true });
	fs.writeFileSync(path.join(src, 'pom.xml'), `<project><modelVersion>4.0.0</modelVersion>
<parent><groupId>org.apache</groupId><artifactId>apache</artifactId><version>21</version><relativePath/></parent>
<groupId>org.example</groupId><artifactId>app</artifactId><version>1.0.0</version></project>`);
	const hook = path.join(root, 'hook.cjs');
	fs.writeFileSync(hook, `
require('node:os').homedir = () => process.env.PARENT_TEST_HOME;
globalThis.fetch = async (url, init) => {
	const u = String(url);
	require('node:fs').appendFileSync(process.env.PARENT_TEST_CALLS, JSON.stringify({ url: u, method: init?.method || 'GET' }) + '\\n');
	if (u.endsWith('/org/apache/apache/21/apache-21.pom')) return new Response(${JSON.stringify(PARENT)}, { headers: { 'content-type': 'text/xml' } });
	return new Response('not found', { status: 404 });
};
`);
	const env = { ...process.env, PARENT_TEST_HOME: home, PARENT_TEST_CALLS: calls,
		XDG_CONFIG_HOME: path.join(home, '.config'), XDG_CACHE_HOME: path.join(home, '.cache') };
	delete env.VIGIEVULN_CACHE_DIR; delete env.VIGIEVULN_CONFIG_DIR;
	const proc = spawnSync(process.execPath, ['--require', hook, path.resolve(__dirname, '../vigievuln.js'),
		'scan', src, '-t', path.join(root, 'clean'), '--retries', '0'], { cwd: root, env, encoding: 'utf8', timeout: 30000 });
	assert.ifError(proc.error);
	const log = proc.stdout + proc.stderr;
	assert.equal(proc.status, 0, log);
	assert.ok(fs.readFileSync(calls, 'utf8').includes('/org/apache/apache/21/apache-21.pom'), 'the parent POM was asked for');
	assert.match(log, /1 external parent POM resolved from Maven Central/);
	assert.doesNotMatch(log, /managed versions backfilled/, 'it manages no dependency');
	assert.doesNotMatch(log, /likely private/);
});
