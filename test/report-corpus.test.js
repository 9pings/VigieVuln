'use strict';
// The parity corpus of the report redesign (test/helpers/report-corpus.js): every entry builds offline,
// both renderers accept it, and it carries the facts its type of scan is in the corpus for.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { buildCorpus, findingsPayload, BUILDERS } = require('./helpers/report-corpus');
const { buildFindings } = require('../lib/reports/json-export');
const { generateHtmlReport } = require('../lib/reports/cve-report');

let corpus;
const entry = name => corpus.entries.find(e => e.name === name);
const docOf = name => buildFindings(findingsPayload(entry(name).payload));
const ids = doc => doc.cve.map(f => f.id);

test('the corpus builds every scan type, offline, and both renderers accept each payload', async t => {
	const started = Date.now();
	corpus = await buildCorpus();
	t.after(() => corpus.cleanup());
	assert.deepEqual(corpus.entries.map(e => e.name), BUILDERS.map(b => b.name));
	assert.ok(Date.now() - started < 15000, 'the corpus builds in well under 15 s');
	for (const e of corpus.entries) {
		assert.ok(e.kind && e.describe, e.name);
		for (const payload of [e.payload, e.baselinePayload].filter(Boolean)) {
			const html = generateHtmlReport(payload);
			assert.match(html, /^<!doctype html>/i, e.name);
			const doc = buildFindings(findingsPayload(payload));
			assert.equal(doc.schema, 'fad-findings/1', e.name);
		}
	}

	await t.test('multi-ecosystem source scan', () => {
		const doc = docOf('source-multi'), p = entry('source-multi').payload;
		assert.deepEqual([...new Set(doc.cve.map(f => f.dep.ecosystem))].sort(), ['composer', 'maven', 'npm', 'nuget', 'pypi']);
		assert.ok(doc.cve.some(f => f.dep.isDev) && doc.cve.some(f => f.dep.provenance === 'embedded') && doc.cve.some(f => f.cpeFiltered) && doc.cve.some(f => f.malicious));
		assert.ok(doc.cve.some(f => f.dep.scope === 'transitive') && p.cveMatches.some(m => m.dep.viaPaths?.length > 1));
		assert.ok(doc.cve.some(f => f.dep.versionSource?.bom));
		assert.ok(doc.cve.some(f => f.kev && f.kevDueDate) && doc.cve.some(f => f.epssPercentile != null) && doc.cve.some(f => f.euvd) && doc.cve.some(f => f.gcve) && doc.cve.some(f => f.certfr.length));
		assert.ok(doc.cve.some(f => f.references.length > 1));
		assert.ok(doc.licenses.length >= 3 && doc.summary.licensesFlagged >= 1);
		assert.ok(doc.eol.some(e => e.status === 'eol') && doc.eol.some(e => e.status === 'unsupported'));
		assert.ok(doc.obsolete.length && doc.outdated.length);
		assert.ok(doc.unmanaged.length >= 2 && doc.unmanaged.some(u => u.contentMismatch));
		assert.ok(doc.vendored.length && doc.vendoredJs.length && doc.certificates.length && doc.embedded.length);
		assert.equal(doc.hiddenText.findings.length, 1);
		assert.ok(doc.excludedDirs.length);
		assert.ok(doc.warnings.some(w => w.kind === 'failure') && doc.warnings.some(w => w.kind === 'limit'));
		assert.ok(doc.provenance.dataSources.length && doc.provenance.notices.length && doc.provenance.freshnessNotices.length && doc.provenance.sourceLimitations.length);
		assert.ok(p.parsedManifests.length >= 5 && doc.diff);
	});

	await t.test('CMS instances', () => {
		const doc = docOf('cms-sites');
		assert.deepEqual(doc.applications.map(a => a.type).sort(), ['drupal', 'wordpress']);
		assert.ok(doc.applicationInventory.some(c => c.visibility === 'private') && doc.applicationInventory.some(c => c.kind === 'theme'));
		assert.ok(doc.applicationRelations.length && doc.coverage.length);
		for (const app of doc.applications) assert.ok(doc.cve.some(f => f.applicationIds.includes(app.id) && f.applicationRelation === 'direct'), app.id);
		assert.ok(doc.cve.some(f => f.applicationRelation === 'indirect' && f.applicationExposures.length));
	});

	await t.test('Debian image', () => {
		const doc = docOf('debian-image'), image = doc.artifacts[0];
		assert.equal(image.distribution.id, 'debian');
		assert.ok(image.metadata.digest && image.metadata.configDigest && image.metadata.layers.length && image.metadata.platform);
		assert.equal(image.imageUpdate.status, 'available');
		assert.ok(image.productInventory.entries.length && image.advisoryObservations.length && image.components.length);
		assert.ok(doc.cve.some(f => f.distributionUrgency) && doc.cve.some(f => f.distributionStatus) && doc.cve.some(f => f.historicalEvidence));
		assert.ok(doc.cve.some(f => f.dep.sourceName && f.dep.sourceName !== f.dep.coord) && doc.cve.some(f => f.upstream.length > 1));
		assert.ok(doc.cve.some(f => f.dep.ecosystem === 'npm'));
		assert.ok(doc.imageReferences.length);
		assert.equal(doc.summary.scanReliable, true);
	});

	await t.test('Alpine image with a Go binary', () => {
		const doc = docOf('alpine-go-image');
		assert.equal(doc.artifacts[0].distribution.id, 'alpine');
		assert.ok(doc.cve.some(f => f.dep.coord === 'stdlib' && f.dep.binaryEvidence) && doc.cve.some(f => f.dep.packageType === 'apk' || f.dep.manager === 'apk'));
	});

	await t.test('RPM image', () => {
		const doc = docOf('rpm-image');
		assert.ok(doc.cve.every(f => f.dep.manager === 'rpm'));
		assert.ok(doc.cve.some(f => f.source === 'azurelinux-oval') && doc.cve.some(f => f.distributionStatus?.state === 'No patch available'));
	});

	await t.test('Linux host', () => {
		const doc = docOf('linux-host'), host = doc.artifacts[0];
		assert.ok(host.metadata.systemApplications.applications.length >= 1);
		assert.ok(doc.cve.some(f => f.dep.ecosystem === 'system') && doc.cve.some(f => f.dep.ecosystem === 'npm'));
		assert.equal(doc.summary.scanReliable, true);
	});

	await t.test('Windows system', () => {
		const doc = docOf('windows'), system = doc.artifacts[0];
		assert.equal(system.windowsUpdates.status, 'missing-updates');
		assert.equal(system.windowsUpdates.missingUpdates.length, 2);
		assert.ok(doc.cve.some(f => f.dep.installEvidence?.source === 'windows-registry'));
		assert.match(generateHtmlReport(entry('windows').payload), /windows-update-table/);
	});

	await t.test('Android system', () => {
		const doc = docOf('android'), system = doc.artifacts[0];
		assert.ok(system.androidUpdates.missingUpdates.length >= 1);
		assert.equal(doc.cve.length, 14);
		assert.ok(entry('android').payload.projectInfo.artifacts[0].components.some(d => d.manager === 'android-apk'));
	});

	await t.test('SBOM input', () => {
		const doc = docOf('sbom');
		assert.equal(doc.artifacts[0].kind, 'sbom');
		assert.ok(doc.cve.length && doc.cve.every(f => f.dep.sbomEvidence));
	});

	await t.test('offline scan', () => {
		const doc = docOf('offline');
		assert.equal(doc.provenance.mode, 'offline');
		assert.ok(doc.provenance.freshnessNotices.length >= 2);
		assert.ok(doc.provenance.dataSources.every(s => s.asOf));
	});

	await t.test('incomplete scan', () => {
		const doc = docOf('incomplete');
		assert.equal(doc.summary.scanReliable, false);
		// The verification says it (lib/freshness/verification.js): the Alpine image's package, absent from the saved data, is not checked;
		// the Debian image stands, with its finding.
		assert.equal(doc.verification.state, 'partial');
		assert.deepEqual(doc.verification.coordinates, { total: 2, verified: 1, unverified: 1, notCheckable: 0 });
		assert.deepEqual(doc.verification.unverified.map(g => [g.unit, g.cause, g.items]), [['package', 'not-saved', ['zlib@1.3.1-r0']]]);
		assert.deepEqual(doc.verification.targets.map(t => t.state), ['complete', 'none']);
		assert.ok(doc.cve.length >= 1);
	});

	await t.test('baseline and changes', () => {
		const { payload, baselinePayload } = entry('changes');
		assert.ok(baselinePayload);
		assert.equal(payload.diff.summary.cve.added, 1);
		assert.equal(payload.diff.summary.cve.removed, 1);
		assert.equal(payload.diff.summary.eol.added, 1);
	});

	await t.test('watch delta pair', () => {
		const { payload, baselinePayload } = entry('watch-delta');
		const before = buildFindings(findingsPayload(baselinePayload)), after = buildFindings(findingsPayload(payload));
		assert.ok(ids(after).some(id => !ids(before).includes(id)), 'a new finding');
		assert.ok(ids(before).some(id => !ids(after).includes(id)), 'a resolved finding');
		const worse = after.cve.find(f => f.id === 'CVE-2021-44228'), was = before.cve.find(f => f.id === 'CVE-2021-44228');
		assert.equal([was.severity, worse.severity].join('>'), 'HIGH>CRITICAL');
		assert.ok(after.eol.length && !before.eol.length);
	});
});
