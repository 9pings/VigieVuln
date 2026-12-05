'use strict';
// Where a rating, an exploitation flag and a description come from. One CVE can cover
// several products with different consequences (CVE-2026-111497: Google's C Brotli decoder
// and its Go port): the report states the origin of each element and never chooses.
require('./helpers/isolated-cache')('finding-provenance');
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { enrichKev, indexKevCatalog, applyKevEntry, kevProductLabel, CACHE_PATH } = require('../lib/providers/kev/enrich');
const N = require('../lib/providers/nvd/enrich');
const { vulnToMatch } = require('../lib/providers/osv/query');
const { generateHtmlReport } = require('../lib/reports/cve-report');
const { buildFindings } = require('../lib/reports/json-export');
const { makeDepRecord } = require('../lib/inventory/dep-record');

const CATALOGUE = { vulnerabilities: [
	{ cveID: 'CVE-2099-111497', vendorProject: 'Google', product: 'Brotli', vulnerabilityName: 'Google Brotli Unchecked Return Value Vulnerability', dateAdded: '2099-10-27', dueDate: '2099-11-10', knownRansomwareCampaignUse: 'Unknown' },
	{ cveID: 'CVE-2099-0002', vendorProject: 'JQuery', product: 'JQuery', dateAdded: '2099-01-01', dueDate: '2099-02-01', knownRansomwareCampaignUse: 'Known' },
	{ cveID: 'CVE-2099-0003', dateAdded: '2099-01-01', dueDate: '2099-02-01' },
] };
const kevCache = () => require('../lib/cache/repository').createCacheRepository(require('node:path').dirname(CACHE_PATH));

test('the KEV index keeps what CISA names as exploited', () => {
	const index = indexKevCatalog(CATALOGUE);
	assert.deepEqual(index.byId['CVE-2099-111497'], { dateAdded: '2099-10-27', dueDate: '2099-11-10', ransomware: false,
		vendor: 'Google', product: 'Brotli', name: 'Google Brotli Unchecked Return Value Vulnerability' });
	assert.deepEqual(Object.keys(index.byId['CVE-2099-0003']), ['dateAdded', 'dueDate', 'ransomware'], 'an entry without a product gains no empty field');
});

test('the product label puts the vendor first unless the product already starts with it', () => {
	assert.equal(kevProductLabel({ kevVendor: 'Google', kevProduct: 'Brotli' }), 'Google Brotli');
	assert.equal(kevProductLabel({ kevVendor: 'JQuery', kevProduct: 'JQuery' }), 'JQuery');
	assert.equal(kevProductLabel({ kevVendor: 'Apache', kevProduct: 'Apache Struts' }), 'Apache Struts');
	assert.equal(kevProductLabel({ kevProduct: 'HTTP/2' }), 'HTTP/2');
	assert.equal(kevProductLabel({ kevVendor: 'IETF' }), 'IETF');
	assert.equal(kevProductLabel({}), '');
	assert.equal(kevProductLabel(null), '');
});

test('a catalogue entry is copied whole, and a later entry without a product clears the earlier one', () => {
	const cve = { id: 'CVE-2099-111497' };
	applyKevEntry(cve, indexKevCatalog(CATALOGUE).byId['CVE-2099-111497']);
	assert.deepEqual(cve, { id: 'CVE-2099-111497', kev: true, kevDateAdded: '2099-10-27', kevDueDate: '2099-11-10', kevRansomware: false,
		kevVendor: 'Google', kevProduct: 'Brotli', kevName: 'Google Brotli Unchecked Return Value Vulnerability' });
	applyKevEntry(cve, { dateAdded: '2099-01-01', dueDate: null, ransomware: true });
	assert.deepEqual([cve.kev, cve.kevRansomware, cve.kevVendor, cve.kevProduct, cve.kevName], [true, true, undefined, undefined, undefined]);
});

test('an index cached before the product names were kept still flags its CVEs, without a refetch', async () => {
	const repository = kevCache();
	const old = { byId: { 'CVE-2099-111497': { dateAdded: '2099-10-27', dueDate: '2099-11-10', ransomware: false } } };
	repository.put('catalogue', 'kev', { _fetchedAt: Date.now(), body: old });
	let calls = 0;
	const fetcher = async () => { calls++; return { ok: true, status: 200, headers: new Headers(), json: async () => CATALOGUE }; };
	for (const offline of [true, false]) {
		const matches = [{ cve: { id: 'CVE-2099-111497' } }];
		await enrichKev(matches, { fetcher, offline });
		assert.deepEqual([matches[0].cve.kev, matches[0].cve.kevDueDate, matches[0].cve.kevProduct], [true, '2099-11-10', undefined]);
	}
	assert.equal(calls, 0, 'a fresh index is not fetched again for the names alone');

	repository.delete('catalogue', 'kev');
	const refreshed = [{ cve: { id: 'CVE-2099-111497' } }, { cve: { id: 'CVE-2099-9999' } }];
	await enrichKev(refreshed, { fetcher });
	assert.equal(calls, 1);
	assert.deepEqual([refreshed[0].cve.kevVendor, refreshed[0].cve.kevProduct], ['Google', 'Brotli'], 'the next ordinary refresh brings the names');
	assert.equal(refreshed[1].cve.kev, undefined);
	repository.delete('catalogue', 'kev');
});

const nvdRecord = id => ({ id, descriptions: [{ lang: 'en', value: 'A buffer overflow in the C decoder allows remote code execution.' }],
	metrics: { cvssMetricV31: [{ type: 'Primary', cvssData: { baseScore: 9.8, baseSeverity: 'CRITICAL', vectorString: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' } }] },
	weaknesses: [], references: [], configurations: [] });

test('NVD says so when it supplies the rating the package advisory did not carry', async () => {
	const ids = ['CVE-2099-0000201', 'CVE-2099-0000202', 'CVE-2099-0000203', 'CVE-2099-0000204'];
	for (const id of ids.slice(0, 3)) N.writeCache(id, N.extractFromNvdRecord(nvdRecord(id)));
	N.writeCache(ids[3], N.extractFromNvdRecord({ ...nvdRecord(ids[3]), metrics: {} }));
	const matches = [
		{ source: 'osv', cve: { id: ids[0], severity: 'UNKNOWN', score: null, sourceAdvisoryId: 'GO-2099-0001' } },   // Go advisory: no rating
		{ source: 'osv', cve: { id: ids[1], severity: 'MEDIUM', score: 5.3, sourceAdvisoryId: 'GHSA-aaaa-bbbb-cccc' } },   // rated by its advisory
		{ source: 'osv', cve: { id: ids[2], severity: 'HIGH', score: null, sourceAdvisoryId: 'GHSA-dddd-eeee-ffff' } },    // label without a score
		{ source: 'osv', cve: { id: ids[3], severity: 'UNKNOWN', score: null } },                                         // NVD has no rating either
	];
	await N.enrichMatches(matches, { offline: true, onProgress: () => {} });
	const [unrated, rated, labelled, nobody] = matches.map(m => m.cve);
	assert.deepEqual([unrated.severity, unrated.score, unrated.severitySource, unrated.scoreSource], ['CRITICAL', 9.8, 'nvd', 'nvd']);
	assert.deepEqual(unrated.riskEvidence, { source: 'nvd', id: ids[0], relationship: 'identity' });
	assert.deepEqual([rated.severity, rated.score, rated.severitySource, rated.scoreSource, rated.riskEvidence], ['MEDIUM', 5.3, undefined, undefined, undefined],
		'a rating the advisory carries is left alone and nothing claims NVD supplied it');
	assert.deepEqual([labelled.severity, labelled.score, labelled.severitySource, labelled.scoreSource], ['HIGH', 9.8, undefined, 'nvd']);
	assert.deepEqual([nobody.severitySource, nobody.scoreSource, nobody.riskEvidence], [undefined, undefined, undefined]);
	assert.deepEqual(matches.map(m => m.cve.descriptionSource), ['nvd', 'nvd', 'nvd', 'nvd'], 'the description shown is NVD\'s from here on');
	for (const id of ids) require('node:fs').rmSync(require('node:path').join(N.NVD_CACHE_DIR, `${id}.json`), { force: true });
});

test('an OSV advisory keeps its summary with the id of the advisory it comes from', () => {
	const dep = makeDepRecord({ ecosystem: 'go', name: 'github.com/andybalholm/brotli', version: '1.1.1', manifestPath: '/p/go.mod' });
	const { cve } = vulnToMatch(dep, { id: 'GO-2099-6888', aliases: ['CVE-2099-111497'], summary: 'Excessive memory allocation when decompressing crafted streams', details: 'The decompressor allocates memory without a bound.', affected: [] });
	assert.equal(cve.summary, 'Excessive memory allocation when decompressing crafted streams');
	assert.equal(cve.summarySource, 'GO-2099-6888');
	assert.equal(vulnToMatch(dep, { id: 'GO-2099-0001', details: 'Only details.', affected: [] }).cve.summarySource, undefined);
});

test('a merged finding credits its description to the source that wrote the one kept', () => {
	const { mergeBySource: mergeCveMatches } = require('../lib/findings/merge');
	const d = makeDepRecord({ ecosystem: 'go', name: 'example.com/m', version: '1.0.0', manifestPath: '/p/go.mod' });
	const nvdText = { dep: d, source: 'nvd+osv', cve: { id: 'CVE-2099-0000301', severity: 'HIGH', description: 'Short NVD text.', descriptionSource: 'nvd' } };
	const advisory = { dep: d, source: 'packagist', cve: { id: 'CVE-2099-0000301', severity: 'HIGH', description: 'A much longer text written by the advisory that matched the package.' } };
	const [longerWins] = mergeCveMatches([nvdText], [advisory]);
	assert.equal(longerWins.cve.description, advisory.cve.description);
	assert.equal(longerWins.cve.descriptionSource, null, 'the advisory text is not credited to NVD');
	const [nvdKept] = mergeCveMatches([{ ...nvdText, cve: { ...nvdText.cve, description: 'An NVD text longer than the advisory one, kept by the merge as the description.' } }],
		[{ ...advisory, cve: { ...advisory.cve, description: 'Short.' } }]);
	assert.equal(nvdKept.cve.descriptionSource, 'nvd');
});

// ---- the report ----
const dep = makeDepRecord({ ecosystem: 'go', name: 'github.com/andybalholm/brotli', version: '1.1.1', manifestPath: '/p/go.mod' });
const brotli = (extra = {}) => ({
	id: 'CVE-2099-111497', aliases: ['GO-2099-6888'], sourceAdvisoryId: 'GO-2099-6888',
	severity: 'CRITICAL', score: 9.2, descriptionSource: 'nvd', severitySource: 'nvd', scoreSource: 'nvd', riskEvidence: { source: 'nvd', id: 'CVE-2099-111497', relationship: 'identity' },
	description: 'A buffer overflow vulnerability in the Brotli decoder (c/dec/decode.c) allows remote code execution.',
	summary: 'Excessive memory allocation when decompressing <b>crafted</b> streams in github.com/andybalholm/brotli', summarySource: 'GO-2099-6888',
	kev: true, kevDateAdded: '2099-10-27', kevDueDate: '2099-11-10', kevVendor: 'Google', kevProduct: 'Brotli', kevName: 'Google Brotli Unchecked Return Value Vulnerability',
	published: '2099-11-05', fixVersion: '1.2.7', ...extra,
});
const report = (cve, locale = 'en') => generateHtmlReport({
	cveMatches: [{ dep, cve, source: 'nvd+osv', confidence: 'exact' }], eolResults: [], obsoleteResults: [], outdatedResults: [],
	projectInfo: { name: 'demo', src: '/p', generatedAt: '2099-12-04' }, locale,
});

test('the report shows the KEV product, who rated the finding and the advisory in its own words', () => {
	const html = report(brotli());
	assert.match(html, /<span class="prio-k">KEV:<\/span> Google Brotli/);
	assert.match(html, /CISA Known Exploited Vulnerability — product named by CISA: Google Brotli — remediate by 2099-11-10/);
	assert.match(html, /Known exploited · product named by CISA: Google Brotli \(Google Brotli Unchecked Return Value Vulnerability\)/);
	assert.match(html, /<label>Severity source<\/label><span>NVD record · CVE-2099-111497 — the advisory GO-2099-6888 gives no severity of its own<\/span>/);
	assert.match(html, /Summary of the advisory GO-2099-6888/);
	assert.match(html, /Excessive memory allocation when decompressing &lt;b&gt;crafted&lt;\/b&gt; streams/, 'advisory text is escaped');
	assert.match(html, /Advisory that matched the package\. The description above is the text of the CVE record, which can cover other products\./);
	assert.match(html, /A buffer overflow vulnerability in the Brotli decoder/, 'the CVE description stays');
	// Nothing is decided for the reader: the finding keeps its rating and its exploited band.
	assert.match(html, /EXPLOITED/);
	assert.match(html, /9\.2/);
});

test('nothing is added when there is nothing to tell apart', () => {
	const own = report(brotli({ severitySource: undefined, scoreSource: undefined, riskEvidence: undefined,
		description: 'Excessive memory allocation when decompressing <b>crafted</b> streams in github.com/andybalholm/brotli\n\nThe decompressor allocates memory without a bound.',
		kevVendor: undefined, kevProduct: undefined, kevName: undefined }));
	assert.doesNotMatch(own, /Severity source/, 'the rating is the advisory\'s own');
	assert.doesNotMatch(own, /Summary of the advisory/, 'the description already opens with the summary');
	assert.doesNotMatch(own, /class="prio-line prio-meta kev-product"/, 'an index without product names shows the flag alone');
	assert.doesNotMatch(own, /product named by CISA/);
	assert.match(own, /🛑 KEV/);

	// Image scans keep the advisory text (here the longer GHSA wording, merged with the Go
	// record): the Go summary is that title again, not another account of the vulnerability.
	const advisoryText = report(brotli({ descriptionSource: undefined,
		description: 'gRPC-Go has an authorization bypass via missing leading slash in :path\n\n### Impact\nIt is an authorization bypass.',
		summary: 'Authorization bypass in gRPC-Go via missing leading slash in :path in google.golang.org/grpc' }));
	assert.doesNotMatch(advisoryText, /Summary of the advisory/, 'no second title when the description is an advisory\'s own text');

	// The advisory rated the finding and NVD only supplied the number (a CVSS 4.0 vector
	// without a score): the report must not say the advisory gave no severity.
	const scoreOnly = report(brotli({ severitySource: undefined, sourceAdvisoryId: 'GHSA-fjxv-7rqg-78g4', summarySource: 'GHSA-fjxv-7rqg-78g4' }));
	assert.match(scoreOnly, /<label>Score source<\/label><span>NVD record · CVE-2099-111497 — the severity is that of the advisory GHSA-fjxv-7rqg-78g4<\/span>/);
	assert.doesNotMatch(scoreOnly, /gives no severity of its own/);
	assert.doesNotMatch(scoreOnly, /<label>Severity source<\/label>/);

	const upstream = report(brotli({ riskEvidence: { source: 'nvd', id: 'CVE-2099-0000777', relationship: 'upstream' } }));
	assert.doesNotMatch(upstream, /<label>Severity source<\/label>/, 'a rating borrowed from another CVE has its own line');
	assert.match(upstream, /Risk evidence/);

	const noKev = report(brotli({ kev: false }));
	assert.doesNotMatch(noKev, /class="prio-line prio-meta kev-product"/, 'a product name without the flag is not shown');
});

test('a rating from the CVE itself names no advisory; the French report translates the chrome', () => {
	const cveOnly = report(brotli({ sourceAdvisoryId: 'CVE-2099-111497', summary: undefined, summarySource: undefined, aliases: [] }));
	assert.match(cveOnly, /<label>Severity source<\/label><span>NVD record · CVE-2099-111497<\/span>/);
	const fr = report(brotli(), 'fr');
	assert.match(fr, /Origine de la sévérité<\/label><span>Fiche NVD · CVE-2099-111497 — l'avis GO-2099-6888 ne donne pas de sévérité propre/);
	assert.match(fr, /Résumé de l'avis GO-2099-6888/);
	assert.match(fr, /produit nommé par la CISA : Google Brotli/);
	assert.match(fr, /Excessive memory allocation when decompressing/, 'the advisory text is evidence and stays as published');
});

test('the JSON export and the workbook carry the same three facts', () => {
	const doc = buildFindings({ cveMatches: [{ dep, cve: brotli(), source: 'nvd+osv', confidence: 'exact' }], resolvedDeps: new Map(), projectInfo: { src: '/p' }, toolVersion: '0.0.0' });
	const [finding] = doc.cve;
	assert.deepEqual([finding.kev, finding.kevVendor, finding.kevProduct, finding.kevName], [true, 'Google', 'Brotli', 'Google Brotli Unchecked Return Value Vulnerability']);
	assert.deepEqual([finding.severitySource, finding.scoreSource], ['nvd', 'nvd']);
	assert.match(finding.summary, /^Excessive memory allocation/);
	const [, header, rows] = require('../lib/reports/xlsx-export').sheets(doc).find(([name]) => name === 'CVE');
	assert.deepEqual(header.slice(-4), ['KEV product', 'Severity source', 'Score source', 'Advisory summary']);
	assert.deepEqual(rows[0].slice(-4), ['Google Brotli', 'nvd', 'nvd', finding.summary]);
});
