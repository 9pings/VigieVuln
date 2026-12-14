'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs'), path = require('node:path');
const nvd = require('../lib/providers/nvd');
const { catalog, conanProduct, schemes, upstreamVersion } = require('../lib/providers/conancenter/products');
const { evaluateConfiguration } = require('../lib/artifacts/product-advisories');

const fixtures = path.join(__dirname, 'fixtures/conancenter-cpe');
const ledger = require('./fixtures/conancenter-cpe/ledger.json');
// NVD answers recorded as returned (see ledger.json): the CVE records are unmodified.
const record = (pair, id) => JSON.parse(fs.readFileSync(path.join(fixtures, ledger.answers[pair].file), 'utf8')).vulnerabilities.find(v => v.cve.id === id).cve;
const nvdUrl = pair => 'https://services.nvd.nist.gov/rest/json/cves/2.0?' + new URLSearchParams({ virtualMatchString: 'cpe:2.3:a:' + pair, resultsPerPage: '2000', startIndex: '0' });

test('every entry of the table is a verified NVD product of an existing ConanCenter recipe', () => {
	const verified = require('./fixtures/conancenter-cpe/verification.json');
	assert.ok(catalog.size >= 60);
	for (const [name, entry] of catalog) {
		for (const pair of [entry.cpe, ...entry.cpeAliases]) {
			const proof = verified.pairs[pair];
			assert.ok(proof && proof.totalResults > 0, `${name}: ${pair} has CVE configurations in NVD`);
			assert.match(proof.url, /^https:\/\/services\.nvd\.nist\.gov\/rest\/json\/cves\/2\.0\?virtualMatchString=/);
			assert.match(proof.responseSha256, /^[0-9a-f]{64}$/);
		}
		assert.equal(verified.recipes[name].evidence, entry.evidence, `${name}: evidence is the homepage its recipe declares`);
		assert.match(verified.recipes[name].recipe, /^https:\/\/raw\.githubusercontent\.com\/conan-io\/conan-center-index\/master\/recipes\//);
	}
	// A name that could not be verified has no entry, whatever its fame.
	for (const name of ['gtest', 'ade', 'cpuinfo', 'tensorflow-lite', 'libpq', 'unknown-recipe', '__proto__', 'constructor']) assert.equal(conanProduct(name), null);
	assert.equal(conanProduct('openssl').cpe, 'openssl:openssl');
	assert.equal(conanProduct('openssl').scheme.id, 'letter-suffix');
	assert.equal(conanProduct('zlib').scheme.id, 'numeric');
});

test('letter-suffix versions order as OpenSSL releases and are read from unmodified NVD configurations', () => {
	const letters = schemes['letter-suffix'], numeric = schemes.numeric;
	const ordered = ['1.0.2', '1.0.2a', '1.0.2z', '1.0.2za', '1.0.2zk', '1.1.0', '1.1.1', '1.1.1a', '1.1.1t', '1.1.1u', '1.1.1zj', '3.0.0', '3.0.18'];
	for (let i = 1; i < ordered.length; i++) {
		assert.equal(letters.compare(ordered[i - 1], ordered[i]), -1, `${ordered[i - 1]} < ${ordered[i]}`);
		assert.equal(letters.compare(ordered[i], ordered[i - 1]), 1);
	}
	assert.equal(letters.compare('1.1.1t', '1.1.1t'), 0);
	for (const refused of ['1.1.1T', '1.1.1-pre1', '1.0.1e-25.el7', '1.1.1abc', 'cci.20231129', '1.2.3.4.5', '', null]) assert.equal(letters.valid(refused), false, String(refused));
	for (const refused of ['1.1.1t', '9f', '2021-04-07', '1.3.0.55.g101bc', '-', '']) assert.equal(numeric.valid(refused), false, refused);
	for (const read of ['9', '3.100', '2.15.05', '20260526.0', '1.2.0.6']) assert.equal(numeric.valid(read), true, read);
	const verdict = (id, version, scheme = letters) => evaluateConfiguration({ nodes: record('openssl:openssl', id).configurations }, 'openssl:openssl', version, scheme);
	// 1.1.1 <= version < 1.1.1zj, and the 3.x branches up to their own fixes.
	assert.equal(verdict('CVE-2026-77696', '1.1.1t'), true);
	assert.equal(verdict('CVE-2026-77696', '1.1.1zj'), false);
	assert.equal(verdict('CVE-2026-77696', '1.1.0l'), false);
	assert.equal(verdict('CVE-2026-77696', '3.6.4'), true);
	assert.equal(verdict('CVE-2026-77696', '3.6.5'), false);
	// 1.1.1 <= version <= 1.1.1c.
	assert.equal(verdict('CVE-2019-1549', '1.1.1c'), true);
	assert.equal(verdict('CVE-2019-1549', '1.1.1'), true);
	assert.equal(verdict('CVE-2019-1549', '1.1.1t'), false);
	// 3.0.0 <= version <= 3.0.7.
	assert.equal(verdict('CVE-2023-0217', '3.0.5'), true);
	assert.equal(verdict('CVE-2023-0217', '1.1.1t'), false);
	// A criterion that pins another release does not apply, whatever its update field;
	// the same release with an update field stays undetermined.
	assert.equal(verdict('CVE-2002-1568', '0.9.6e'), true);
	assert.equal(verdict('CVE-2002-1568', '1.1.1t'), false);
	assert.equal(verdict('CVE-2002-0657', '1.1.1t'), false);
	assert.equal(verdict('CVE-2002-0657', '0.9.7'), null);
	// NVD pins the bare release 1.1.1 for this record: 1.1.1t is not what it names.
	assert.equal(verdict('CVE-2023-3446', '1.1.1'), true);
	assert.equal(verdict('CVE-2023-3446', '1.1.1t'), false);
	// A distribution build number is not a version this scheme understands.
	assert.equal(verdict('CVE-2015-3216', '1.1.1t'), null);
	// A bound or a pin written as one number is read by this lane (FFmpeg: 0.5 <= version < 9).
	const ffmpeg = (id, version) => evaluateConfiguration({ nodes: record('ffmpeg:ffmpeg', id).configurations }, 'ffmpeg:ffmpeg', version, numeric);
	assert.equal(ffmpeg('CVE-2026-70628', '7.1.5'), true);
	assert.equal(ffmpeg('CVE-2026-70628', '9.0'), false);
	assert.equal(ffmpeg('CVE-2026-70628', '0.4.9'), false);
	assert.equal(ffmpeg('CVE-2025-63757', '7.1.5'), false);
	assert.equal(ffmpeg('CVE-2025-63757', '8.0'), true);
	assert.equal(evaluateConfiguration({ nodes: record('ffmpeg:ffmpeg', 'CVE-2026-70628').configurations }, 'ffmpeg:ffmpeg', '7.1.5'), null);
	// The image product lane keeps its dotted numeric rule: a letter bound or an update
	// field is not understood there, whatever the version.
	const image = (id, version) => evaluateConfiguration({ nodes: record('openssl:openssl', id).configurations }, 'openssl:openssl', version);
	assert.equal(image('CVE-2026-77696', '3.6.4'), true);
	assert.equal(image('CVE-2026-77696', '2.0.0'), null);
	assert.equal(verdict('CVE-2026-77696', '2.0.0'), false);
	assert.equal(image('CVE-2002-0657', '3.6.4'), null);
	assert.equal(image('CVE-2023-0217', '3.0.5'), true);
});

test('a Conan version that is not an upstream release is recognised', () => {
	for (const version of ['cci.20231129', '0.0.0.cci20250710', 'cci.latest', 'system', 'SYSTEM']) assert.equal(upstreamVersion(version), false, version);
	for (const version of ['1.1.1t', '3.6.5', '9f', '2.15.05', '20260526.0']) assert.equal(upstreamVersion(version), true, version);
});

test('the NVD operation only builds requests for pairs of a shipped catalog', () => {
	const built = nvd.build('image-product', { catalog: 'conancenter', product: 'yasm', cpe: 'tortall:yasm' });
	assert.equal(built.url, nvdUrl('tortall:yasm'));
	assert.equal(nvd.build('image-product', { catalog: 'conancenter', product: 'openssl', cpe: 'openssl:openssl' }).url, nvdUrl('openssl:openssl'));
	for (const params of [
		{ catalog: 'conancenter', product: 'zlib', cpe: 'openssl:openssl' },
		{ catalog: 'conancenter', product: 'zlib', cpe: 'gnu:zlib' },
		{ catalog: 'conancenter', product: 'cmake', cpe: 'cmake_project:cmake' },
		{ catalog: 'conancenter', product: 'gtest', cpe: 'google:googletest' },
		{ catalog: 'conancenter', product: 'zlib', cpe: 'zlib:zlib', version: '1.2.11' },
		{ catalog: 'conancenter', product: 'zlib', cpe: 'zlib:zlib&cveId=CVE-2020-0001' },
		{ catalog: 'conancenter', product: '__proto__', cpe: 'zlib:zlib' },
		{ catalog: 'conancenter', product: 'zlib' },
		{ catalog: 'other', product: 'zlib', cpe: 'zlib:zlib' },
		{ catalog: null, product: 'php', cpe: 'php:php', version: '8.3.1' },
	]) assert.throws(() => nvd.build('image-product', params), /Unknown ConanCenter product CPE/, JSON.stringify(params));
	// The image catalog asks every record of one of its products, without a version.
	assert.equal(nvd.build('image-product', { catalog: 'image', product: 'php', cpe: 'php:php' }).url, nvdUrl('php:php'));
	for (const params of [{ catalog: 'image', product: 'php', cpe: 'php:php', version: '8.3.1' }, { catalog: 'image', product: 'zlib', cpe: 'zlib:zlib' },
		{ catalog: 'image', product: 'php', cpe: 'python:python' }])
		assert.throws(() => nvd.build('image-product', params), /Unknown image product CPE/, JSON.stringify(params));
	// The versioned form of earlier clients is still built: its products, its versions, its key.
	assert.match(nvd.build('image-product', { product: 'php', cpe: 'php:php', version: '8.3.1' }).url, /virtualMatchString=cpe%3A2\.3%3Aa%3Aphp%3Aphp%3A8\.3\.1&/);
	assert.throws(() => nvd.build('image-product', { product: 'zlib', cpe: 'zlib:zlib', version: '1.2.11' }), /Unknown image product CPE/);
	assert.throws(() => nvd.build('image-product', { product: 'php', cpe: 'php:php', version: '8.3.1t' }), /Invalid image product version/);
	assert.equal(nvd.key('image-product', { product: 'php', cpe: 'php:php', version: '8.3.1' }), JSON.stringify(['nvd', 'image-product', { product: 'php', version: '8.3.1', cpe: 'php:php' }, '']));
	assert.notEqual(nvd.key('image-product', { catalog: 'conancenter', product: 'yasm', cpe: 'yasm_project:yasm' }), nvd.key('image-product', { catalog: 'conancenter', product: 'yasm', cpe: 'tortall:yasm' }));
});
