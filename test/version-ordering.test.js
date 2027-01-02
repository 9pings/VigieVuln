'use strict';
// Orderings checked against the reference tools (dpkg, apk, Maven, packaging, composer/semver, RubyGems, npm's semver).
const test = require('node:test'), assert = require('node:assert/strict');
const { compareMavenVersions, isVersionAffected, isPrereleaseVersion } = require('../lib/codecs/maven/version');
const { comparatorFor, isLater } = require('../lib/findings/published-releases');
const versions = require('../lib/system-inventory/versions');

test('a Maven version with "_" or "+" is its number followed by a qualifier', () => {
	assert.equal(compareMavenVersions('1.2.72_noneautotype', '1.2.25'), 1);
	assert.equal(compareMavenVersions('10.0.6+7-e2ba6752', '10.0.1'), 1);
	const fixed = { status: 'affected', version: '0', lessThan: '1.2.83', versionType: 'maven' };
	assert.equal(isVersionAffected('1.2.83_noneautotype', fixed), false);
	assert.equal(isVersionAffected('1.2.72_noneautotype', fixed), true);
	assert.equal(compareMavenVersions('1.0-20230101123456789012', '1.0-20230101123456789013'), -1, 'no rounding');
	assert.equal(isPrereleaseVersion('2.10.0.pr1'), true);
});

test('a release is later than its installed prerelease, in every ecosystem', () => {
	for (const [ecosystem, installed, latest] of [['pypi', '2.0.0rc1', '2.0.0'], ['pypi', '1.0', '1.0.post1'], ['pypi', '2020.1', '1!1.0'],
		['composer', '2.0.0-RC1', '2.0.0'], ['nuget', '8.0.0-rc.1.23419.4', '8.0.0'], ['go', '1.2.4-0.20200101000000-abcdefabcdef', '1.2.4'],
		['ruby', '7.1.0.rc1', '7.1.0'], ['npm', '15.0.0-canary.5', '15.0.0'], ['cargo', '1.0.0-rc.1', '1.0.0']]) {
		assert.equal(isLater(ecosystem, latest, installed), true, `${ecosystem} ${installed} -> ${latest}`);
		assert.equal(isLater(ecosystem, installed, latest), false, `${ecosystem} ${latest} -> ${installed}`);
	}
	assert.equal(isLater('pypi', '2.1.0', '2.1.0+cu118'), false);
	assert.equal(isLater('npm', '1.3', '1.2'), true, 'unreadable for SemVer: the leading numbers');
	assert.equal(isLater('npm', 'latest', '1.2'), false);
	assert.equal(comparatorFor('nuget')('1.0.0-Beta', '1.0.0-alpha'), 1);
});

test('the registries report an installed prerelease as outdated', () => {
	const { pypiToFindings } = require('../lib/codecs/pypi/registry'), { packagistToFindings } = require('../lib/codecs/composer/registry'), { nugetRegistrationToFindings } = require('../lib/codecs/nuget/registry');
	assert.deepEqual(pypiToFindings({ info: { version: '2.0.0' }, releases: {} }, { version: '2.0.0rc1' }).outdated, { latest: '2.0.0' });
	assert.deepEqual(packagistToFindings({ versions: { '2.0.0': {}, 'v1.10.0': {}, '1.9.0': {} } }, { version: '2.0.0-beta2' }).outdated, { latest: '2.0.0' });
	assert.deepEqual(nugetRegistrationToFindings({ items: [{ items: ['1.9.0', '2.0.0', '1.10.0'].map(version => ({ catalogEntry: { version } })) }] }, { version: '2.0.0-rc.2' }).outdated, { latest: '2.0.0' });
});

test('go.sum: a release is kept over its prereleases', () => {
	const { parseGoSum } = require('../lib/codecs/go/parse');
	assert.equal(parseGoSum('example.org/m v1.2.4-0.20200101000000-abcdefabcdef h1:x=\nexample.org/m v1.2.4 h1:y=\nexample.org/m v1.2.4-rc.1 h1:z=\n').deps[0].version, '1.2.4');
});

test('NVD ranges follow the ecosystem of the package', () => {
	const { matchVersionRange } = require('../lib/providers/nvd/cpe'), leaf = { criteria: 'cpe:2.3:a:v:p:*:*:*:*:*:*:*:*', versionEndExcluding: '15.0.0' };
	assert.equal(matchVersionRange('15.0.0-canary.5', leaf, 'npm'), true);
	assert.equal(matchVersionRange('15.0.0', leaf, 'npm'), false);
	assert.equal(matchVersionRange('15.0.0-jre', leaf, 'maven'), false);
	assert.equal(matchVersionRange('14.2', leaf, 'npm'), true);
});

test('system versions: a letter followed by a number (apk), an empty revision (dpkg)', () => {
	assert.equal(versions.apk('1.9.5p2-r0', '1.9.5-r0'), 1);
	assert.equal(versions.apk('6.6.2p1-r0', '6.6.4p1-r1'), -1);
	assert.equal(versions.apk('6.6.4p1-r2', '6.6.2_p1-r0'), 1);
	assert.equal(versions.debian('1:0.23.0+dfsg-', '1:0.23.0+dfsg-1'), -1);
});

test('an ignore rule accepts an identifier in any case', () => {
	const { parseIgnoreFile, buildSuppressor } = require('../lib/findings/suppress'), match = { dep: { ecosystem: 'npm', name: 'a', version: '1.0.0' }, cve: { id: 'CVE-2021-44228', ghsa: 'GHSA-jfh8-c2jp-5v3q' } };
	assert.ok(buildSuppressor(parseIgnoreFile('cve-2021-44228'))(match));
	assert.ok(buildSuppressor(parseIgnoreFile('ghsa-JFH8-c2jp-5v3q'))(match));
	assert.equal(buildSuppressor(parseIgnoreFile('CVE-2021-4422'))(match), null);
});
