'use strict';
// Without NVD (--no-nvd, `--enrich` without nvd, or NVD unreachable), a finding's rating comes
// from what the scan already holds: the advisory's own rating, EUVD, then the CVE record's
// CNA metric and the ADP metrics (CISA-ADP…) of the local CVE list. The report says which
// container and which provider rated it. A distribution urgency is never a CVSS rating: it
// stays a labelled distribution field.
const cacheRoot = require('./helpers/isolated-cache')('severity-without-nvd');
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { completeCveDescriptions } = require('../lib/findings/cve-descriptions');
const { projectImageCves } = require('../lib/artifacts/cve-view');
const { renderRiskAttribution } = require('../lib/artifacts/risk-report');
const { generateHtmlReport } = require('../lib/reports/cve-report');
const { buildFindings } = require('../lib/reports/json-export');
const { makeDepRecord } = require('../lib/inventory/dep-record');

const CNA_ONLY = 'CVE-2099-10001', ADP_ONLY = 'CVE-2099-10002', BOTH = 'CVE-2099-10003', NONE = 'CVE-2099-10004';
const v31 = (score, severity, vector) => ({ cvssV3_1: { version: '3.1', baseScore: score, baseSeverity: severity, vectorString: vector } });
function record(id, { cna = [], adp = [] } = {}) {
	return { source: 'cveproject', fetchedAt: Date.now(), document: { dataType: 'CVE_RECORD',
		cveMetadata: { cveId: id, state: 'PUBLISHED', assignerShortName: 'Linux' },
		containers: {
			cna: { providerMetadata: { shortName: 'Linux' }, descriptions: [{ lang: 'en', value: `Record ${id}.` }], ...(cna.length ? { metrics: cna } : {}) },
			...(adp.length ? { adp: [{ providerMetadata: { shortName: 'CVE' }, title: 'CVE Program Container' },
				{ providerMetadata: { shortName: 'CISA-ADP' }, title: 'CISA ADP Vulnrichment', metrics: adp }] } : {}),
		} } };
}
const store = require('../lib/advisories/store').openAdvisoryStore({ cacheDir: cacheRoot });
store.commit({ records: [
	record(CNA_ONLY, { cna: [v31(7.8, 'HIGH', 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H')] }),
	record(ADP_ONLY, { adp: [v31(5.5, 'MEDIUM', 'CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H')] }),
	record(BOTH, { cna: [v31(9.8, 'CRITICAL', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H')], adp: [v31(4.4, 'MEDIUM', 'CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:N/I:N/A:H')] }),
	record(NONE),
] });
store.close();

const debian = { id: 'debian', versionId: '13', codename: 'trixie' };
const dep = (name = 'linux') => ({ ecosystem: 'system', manager: 'dpkg', name, version: '6.12.1-1', sourceName: name, sourceVersion: '6.12.1-1',
	architecture: 'amd64', artifactTargetId: 'host', coordKey: `system:${name}`, distribution: debian });
// The system lane's shape: a per-CVE Debian record without CVSS, its urgency kept apart.
const debianFinding = (id, urgency) => ({ dep: dep(), source: 'osv', advisoryId: 'DEBIAN-' + id, cve: { id, severity: 'UNKNOWN', score: null,
	sourceAdvisoryId: 'DEBIAN-' + id, aliases: [], upstream: [id], description: 'Distribution text.',
	distributionAdvisory: { source: 'Debian', release: 'Debian:13' },
	...(urgency ? { distributionUrgency: { source: 'Debian', release: 'Debian:13', value: urgency } } : {}) } });
const withoutNvd = { cacheDir: cacheRoot, offline: true, nvd: false, enrich: ['kev', 'epss', 'euvd'] };

test('without NVD, the CNA metric of the CVE record rates the finding and says it is the CNA\'s', async () => {
	const m = debianFinding(CNA_ONLY);
	await completeCveDescriptions([m], withoutNvd);
	assert.equal(m.cve.severity, 'HIGH'); assert.equal(m.cve.score, 7.8);
	assert.equal(m.cve.severitySource, 'cveproject'); assert.equal(m.cve.scoreSource, 'cveproject');
	assert.deepEqual(m.cve.riskEvidence, { source: 'cveproject', id: CNA_ONLY, relationship: 'identity', container: 'cna', provider: 'Linux' });
});

test('an ADP metric (CISA-ADP) rates a record whose CNA gave none, and is named as such', async () => {
	const m = debianFinding(ADP_ONLY);
	await completeCveDescriptions([m], withoutNvd);
	assert.equal(m.cve.severity, 'MEDIUM'); assert.equal(m.cve.score, 5.5);
	assert.deepEqual(m.cve.riskEvidence, { source: 'cveproject', id: ADP_ONLY, relationship: 'identity', container: 'adp', provider: 'CISA-ADP' });
	const view = projectImageCves([m])[0];
	assert.equal(view.cve.severity, 'MEDIUM');
	assert.match(renderRiskAttribution(view.cve, 'en'), /CVEProject \(ADP CISA-ADP\)/);
});

test('the CNA metric wins over an ADP metric of the same record', async () => {
	const m = debianFinding(BOTH);
	await completeCveDescriptions([m], withoutNvd);
	assert.equal(m.cve.score, 9.8); assert.equal(m.cve.riskEvidence.container, 'cna');
});

test('a distribution advisory naming several CVEs: each CVE row carries its own record\'s rating and container', async () => {
	const m = { dep: dep('openssl'), source: 'osv', advisoryId: 'DSA-9999-1', cve: { id: 'DSA-9999-1', severity: 'UNKNOWN', score: null,
		aliases: [], upstream: [CNA_ONLY, ADP_ONLY, NONE], description: 'openssl security update', distributionAdvisory: { source: 'Debian', release: 'Debian:13' } } };
	await completeCveDescriptions([m], withoutNvd);
	const rows = new Map(projectImageCves([m]).map(row => [row.cve.id, row.cve]));
	assert.equal(rows.get(CNA_ONLY).severity, 'HIGH'); assert.equal(rows.get(CNA_ONLY).riskEvidence.container, 'cna');
	assert.equal(rows.get(ADP_ONLY).severity, 'MEDIUM'); assert.equal(rows.get(ADP_ONLY).riskEvidence.provider, 'CISA-ADP');
	assert.equal(rows.get(NONE).severity, 'UNKNOWN', 'no CVSS anywhere: the row stays unrated');
	assert.equal(rows.get(NONE).score ?? null, null);
});

test('a Debian urgency is never turned into a CVSS rating: it stays a labelled distribution field', async () => {
	const m = debianFinding(NONE, 'high');
	await completeCveDescriptions([m], withoutNvd);
	const [view] = projectImageCves([m]);
	for (const cve of [m.cve, view.cve]) {
		assert.equal(cve.severity, 'UNKNOWN'); assert.equal(cve.score ?? null, null);
		assert.equal(cve.severitySource ?? null, null); assert.equal(cve.riskEvidence ?? null, null);
		assert.deepEqual(cve.distributionUrgency, { source: 'Debian', release: 'Debian:13', value: 'high' });
	}
	const doc = buildFindings({ cveMatches: [view], resolvedDeps: new Map(), projectInfo: { src: '/' }, toolVersion: '0.0.0' });
	const [finding] = doc.cve;
	assert.equal(finding.severity, 'UNKNOWN'); assert.equal(finding.cvss, null);
	assert.deepEqual(finding.distributionUrgency, { source: 'Debian', release: 'Debian:13', value: 'high' });
});

test('the project report names the CVE record container that rated a finding', async () => {
	const go = makeDepRecord({ ecosystem: 'go', name: 'example.org/mod', version: '1.0.0', manifestPath: '/p/go.mod' });
	const m = { dep: go, source: 'osv', confidence: 'exact', cve: { id: ADP_ONLY, aliases: ['GO-2099-0001'], sourceAdvisoryId: 'GO-2099-0001', severity: 'UNKNOWN', score: null, description: 'Text.' } };
	await completeCveDescriptions([m], withoutNvd);
	const html = generateHtmlReport({ cveMatches: [m], eolResults: [], obsoleteResults: [], outdatedResults: [],
		projectInfo: { name: 'demo', src: '/p', generatedAt: '2099-12-04' }, locale: 'en' });
	assert.match(html, /<label>Severity source<\/label><span>CVE record \(CVEProject\) · CVE-2099-10002 \(ADP CISA-ADP\)/);
});

test('measure: unrated findings of a Debian host without NVD, before and after the CVE record', async () => {
	// 4 CVEs: one CNA-rated, one ADP-rated, one with both, one unrated anywhere.
	const matches = [CNA_ONLY, ADP_ONLY, BOTH, NONE].map(id => debianFinding(id, 'not yet assigned'));
	const before = matches.filter(m => m.cve.severity === 'UNKNOWN').length;
	await completeCveDescriptions(matches, withoutNvd);
	const after = projectImageCves(matches).filter(m => m.cve.severity === 'UNKNOWN').length;
	assert.equal(before, 4); assert.equal(after, 1);
});
