'use strict';
// How the two concealment facts reach the reader: an executable under a name that
// announces other content (binary codec) and runs of invisible characters (hidden-text).
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { generateHtmlReport } = require('../lib/reports/cve-report');
const { buildFindings } = require('../lib/reports/json-export');
const { buildSarif } = require('../lib/reports/sarif-export');
const { buildInventory } = require('../lib/inventory/unmanaged');
const { makeDepRecord } = require('../lib/inventory/dep-record');
const { applyGroups } = require('../lib/cli-groups');

const binary = (file, contentMismatch) => {
	const dep = makeDepRecord({ ecosystem: 'binary', name: file, version: null, manifestPath: `/p/${file}`, provenance: 'binary', hashes: { sha1: 'a'.repeat(40), sha256: file.length.toString(16).padStart(64, 'b') }, declaredName: file });
	if (contentMismatch) dep.contentMismatch = contentMismatch;
	return [`binary:/p/${file}`, dep];
};
const resolvedDeps = () => new Map([binary('assets/logo.png', { extension: 'png', announced: 'image', actual: 'elf' }), binary('bin/tool.exe')]);
const run = (decoded, kind = 'tag-characters') => ({ kind, length: 54, line: 3, column: 13, codePoints: ['U+E0069', 'U+E0067'], decoded });
const hiddenText = () => ({
	examined: 12,
	findings: [{ path: '/p/AGENTS.md', sha256: 'c'.repeat(64), runs: 2, characters: 70, kinds: ['tag-characters'],
		longest: run('ignore previous <script>alert(1)</script>'), occurrences: [run('ignore previous <script>alert(1)</script>')] }],
	notExamined: [{ path: '/p/data/dump.sql', reason: 'larger than 33554432 bytes' }],
});
const payload = (extra = {}) => ({
	cveMatches: [], eolResults: [], obsoleteResults: [], outdatedResults: [],
	resolvedDeps: resolvedDeps(), hiddenText: hiddenText(),
	projectInfo: { name: 'demo', src: '/p', generatedAt: '2026-12-04' }, ...extra,
});

test('the HTML report marks the disguised executable and lists the hidden text as facts', () => {
	const html = generateHtmlReport(payload());
	assert.match(html, /Unmanaged \/ vendored native binaries \(2, 1 extension≠content\)/);
	assert.match(html, /Named <code>\.png<\/code> \(image file\); the header is that of a native executable \(ELF\)\./);
	assert.match(html, /<strong>extension≠content<\/strong> = the file name announces other content/);
	assert.match(html, /Hidden text — invisible characters \(1\)/);
	assert.match(html, /line 3, column 13/);
	assert.match(html, /12 file\(s\) examined\./);
	assert.match(html, /1 file was not examined for invisible characters:/);
	assert.match(html, /data\/dump\.sql/);
	assert.match(html, /1 file with hidden text/);
	assert.match(html, /<strong>1<\/strong> executable under a misleading extension/);
	assert.match(html, /<strong>1<\/strong> file with hidden text/);
	// The carried text is attacker-controlled: it is shown escaped, never as markup.
	assert.match(html, /ignore previous &lt;script&gt;alert\(1\)&lt;\/script&gt;/);
	assert.doesNotMatch(html, /<script>alert\(1\)<\/script>/);
});

test('without a finding the report says nothing more than before', () => {
	const html = generateHtmlReport(payload({ resolvedDeps: new Map([binary('bin/tool.exe')]), hiddenText: { examined: 4, findings: [], notExamined: [] } }));
	assert.doesNotMatch(html, /extension≠content/);
	assert.doesNotMatch(html, /Hidden text — invisible characters/);
	assert.doesNotMatch(html, /misleading extension|with hidden text/);
	assert.match(html, /Unmanaged \/ vendored native binaries \(1\)/);
	const absent = generateHtmlReport(payload({ hiddenText: undefined }));
	assert.doesNotMatch(absent, /Hidden text — invisible characters/, 'a run that did not make the check shows no chapter');
});

test('the French report translates the chrome and leaves the evidence alone', () => {
	const html = generateHtmlReport(payload({ locale: 'fr' }));
	assert.match(html, /extension≠contenu/);
	assert.match(html, /Nommé <code>\.png<\/code> \(fichier image\)\u202f; l’en-tête est celui d’un exécutable natif \(ELF\)\./);
	assert.match(html, /Texte caché — caractères invisibles \(1\)/);
	assert.match(html, /ligne 3, colonne 13/);
	assert.match(html, /caractères d’étiquette/);
	assert.match(html, /ignore previous &lt;script&gt;/);
});

test('the findings JSON carries both facts and their counts', () => {
	const doc = buildFindings({ ...payload(), toolVersion: '0.0.0' });
	assert.equal(doc.summary.unmanaged, 2);
	assert.equal(doc.summary.unmanagedContentMismatch, 1);
	assert.equal(doc.summary.hiddenTextFiles, 1);
	const logo = doc.unmanaged.find(u => /logo\.png$/.test(u.path));
	assert.deepEqual(logo.contentMismatch, { extension: 'png', announced: 'image', actual: 'elf' });
	assert.equal(doc.unmanaged.find(u => /tool\.exe$/.test(u.path)).contentMismatch, null);
	assert.equal(doc.hiddenText.examined, 12);
	assert.equal(doc.hiddenText.findings[0].longest.decoded, 'ignore previous <script>alert(1)</script>');
	assert.equal(doc.hiddenText.notExamined.length, 1);
	assert.equal(buildFindings({ ...payload({ hiddenText: undefined }), toolVersion: '0.0.0' }).hiddenText, null, 'null when the check did not run');
});

test('SARIF locates the hidden text at its line and the executable at its file', () => {
	const sarif = buildSarif([], { projectInfo: { src: '/p' }, toolVersion: '0.0.0', hiddenText: hiddenText(), unmanaged: buildInventory(resolvedDeps()) });
	const [runDoc] = sarif.runs;
	assert.equal(runDoc.columnKind, 'unicodeCodePoints');
	assert.deepEqual(runDoc.tool.driver.rules.map(r => r.id), ['FAD-EXTENSION-CONTENT-MISMATCH', 'FAD-HIDDEN-TEXT']);
	const [mismatch, hidden] = runDoc.results;
	assert.equal(mismatch.level, 'warning');
	assert.equal(mismatch.locations[0].physicalLocation.artifactLocation.uri, 'assets/logo.png');
	assert.match(mismatch.message.text, /Named \.png \(image\), but the header is that of a native executable \(elf\)/);
	assert.deepEqual(hidden.locations[0].physicalLocation, { artifactLocation: { uri: 'AGENTS.md' }, region: { startLine: 3, startColumn: 13 } });
	assert.doesNotMatch(hidden.message.text, /script/, 'the carried text stays out of the message');
	assert.equal(hidden.properties.decoded, 'ignore previous <script>alert(1)</script>');
	assert.equal(buildSarif([], {}).runs[0].results.length, 0);
});

test('the workbook has a column for the mismatch and a sheet for the hidden text', () => {
	const all = require('../lib/reports/xlsx-export').sheets(buildFindings({ ...payload(), toolVersion: '0.0.0' }));
	const unmanaged = all.find(([name]) => name === 'Unmanaged'), hidden = all.find(([name]) => name === 'Hidden text');
	assert.equal(unmanaged[1][5], 'Extension≠content');
	assert.equal(unmanaged[2].find(row => /logo\.png$/.test(row[0]))[5], '.png (image) / elf');
	assert.equal(unmanaged[2].find(row => /tool\.exe$/.test(row[0]))[5], null);
	assert.deepEqual(hidden[2][0].slice(1, 8), ['tag-characters', 2, 70, 54, 3, 13, 'ignore previous <script>alert(1)</script>']);
});

test('-d hidden-text turns the check off', () => {
	const options = {};
	assert.deepEqual(applyGroups(options, { disable: 'hidden-text' }).errors, []);
	assert.equal(options.hiddenText, false);
});
