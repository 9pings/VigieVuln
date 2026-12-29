'use strict';
require('./helpers/isolated-cache')('successors');
const test = require('node:test'), assert = require('node:assert/strict');
const { applySuccessors, nextName, successorTarget } = require('../lib/findings/successors');
const { remediationPlan } = require('../lib/findings/remediation-plan');
const { buildFindings } = require('../lib/reports/json-export');
const maven = (groupId, artifactId, version = '1') => ({ ecosystem: 'maven', groupId, artifactId, coordKey: `${groupId}:${artifactId}`, version, scope: 'compile', manifestPaths: ['/p/pom.xml'] });
const mapper = maven('org.codehaus.jackson', 'jackson-mapper-asl', '1.9.13');
const finding = (dep, cve) => ({ dep, source: 'osv', cve: { id: 'CVE-2019-10202', severity: 'CRITICAL', fixVersion: null, latestRelease: { version: '1.9.13', fixed: false }, ...cve } });
const published = { 'com.fasterxml.jackson.core': '2.23.1', 'tools.jackson.core': '3.3.1' };
const run = (matches, known = {}, extra) => applySuccessors(matches, { lastVersion: async d => published[d.groupId] || null, assess: async deps => new Map(deps.map(d => [d, known[d.groupId] || []])), ...extra });

test('a renamed Maven package is followed name after name, each with its last version', async () => {
	const m = finding(mapper); await run([m]);
	assert.deepEqual(m.cve.successor, [{ name: 'com.fasterxml.jackson.core:jackson-databind', version: '2.23.1', fixed: true, known: 0 }, { name: 'tools.jackson.core:jackson-databind', version: '3.3.1', fixed: true, known: 0 }]);
	const [owner] = remediationPlan({ projectInfo: { src: '/p' }, cveMatches: [m] }).owners;
	assert.deepEqual(owner.changes.map(r => [r.target, r.targetStatus, r.successor.length]), [['com.fasterxml.jackson.core:jackson-databind 2.23.1', 'successor', 2]]);
	assert.deepEqual(owner.exceptions.map(r => r.reason), ['replaced-by-another-package']);
	assert.equal(buildFindings({ projectInfo: { src: '/p' }, cveMatches: [m] }).cve[0].successor.length, 2);
});

test('a successor still affected is said so and is not the target', async () => {
	const m = finding(mapper); await run([m], { 'com.fasterxml.jackson.core': ['CVE-2019-10202'] });
	assert.deepEqual(m.cve.successor.map(h => h.fixed), [false, true]);
	assert.equal(successorTarget(m.cve.successor).version, '3.3.1');
});

test('a fixed finding, an unpublished name and a source that was not consulted', async () => {
	const fixed = finding(mapper, { fixVersion: '2' }), gone = finding(maven('acegisecurity', 'x')), undecided = finding(mapper, { latestRelease: { version: '1.9.13', fixed: null } }), m = finding(mapper);
	await run([fixed, gone, undecided, m], {}, { assess: async () => new Map() });
	assert.equal(undecided.cve.successor, undefined);
	assert.deepEqual([fixed.cve.successor, gone.cve.successor, m.cve.successor[0].fixed, m.cve.successor[0].known], [undefined, undefined, null, null]);
});

test('a scoped npm package keeps its whole name', async () => {
	const asked = [], m = finding({ ecosystem: 'npm', name: 'babel-traverse', artifactId: 'babel-traverse', groupId: '', version: '6.26.0' });
	await run([m], {}, { lastVersion: async d => { asked.push(require('../lib/providers/osv/query').osvPkgName(d)); return '7.0.0'; } });
	assert.deepEqual([asked, m.cve.successor[0].name], [['@babel/traverse'], '@babel/traverse']);
});

test('names come from the exact package, then the group, then what the registry states', () => {
	assert.equal(nextName(maven('com.fasterxml.jackson.dataformat', 'jackson-dataformat-cbor')), 'tools.jackson.dataformat:jackson-dataformat-cbor');
	assert.equal(nextName(maven('log4j', 'log4j')), 'org.apache.logging.log4j:log4j-core');
	assert.equal(nextName(maven('log4j', 'log4j'), new Map([['maven:log4j:log4j', 'org.apache.logging.log4j:log4j-core']])), 'org.apache.logging.log4j:log4j-core');
	assert.equal(nextName(maven('xml-apis', 'none')), null);
	assert.equal(nextName({ ecosystem: 'composer', groupId: 'a', artifactId: 'b' }, new Map([['composer:a/b', 'c/d']])), 'c/d');
	assert.equal(nextName({ ecosystem: 'npm', name: 'a' }, new Map([['npm:a', 'use something else']])), null);
});
