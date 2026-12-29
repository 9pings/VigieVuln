'use strict';
/**
 * test/helpers/report-corpus.js — the parity corpus of the report redesign.
 *
 * One report payload per type of scan, each exactly what `generateHtmlReport(payload)`
 * (lib/reports/cve-report.js) and `buildFindings(payload)` (lib/reports/json-export.js) accept,
 * built offline from the repository's fixtures with seeded caches and fetchers that refuse the
 * network. The system entries run the real inventory and assessment pipeline
 * (lib/artifacts/scan.js, lib/cli-collect.js); what that pipeline only produces online (registry
 * digests, image updates, distribution tracker evidence) is added to its result the way the
 * report tests do, and said so next to the line that adds it.
 *
 *   const { entries, cleanup } = await buildCorpus({ only: ['windows'] });
 *   entries: [{ name, kind, describe, payload, baselinePayload? }]
 *
 * The caller removes the temporary directories with `cleanup()` (t.after). Nothing is written
 * under HOME; every fetcher fails the build if it is called.
 */
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const LIB = path.join(__dirname, '..', '..', 'lib');
const FIXTURES = path.join(__dirname, '..', 'fixtures');
const req = name => require(path.join(LIB, name));
const noNetwork = () => { throw Error('report corpus: network access refused'); };
const GENERATED = '2026-12-21T09:00:00.000Z';

// ---------------------------------------------------------------- shared helpers

const write = (root, p, body) => { const file = path.join(root, p); fs.mkdirSync(path.dirname(file), { recursive: true }); fs.writeFileSync(file, body); };
function elf(text = '') {
	const buf = Buffer.alloc(1024);
	buf.set([127, 69, 76, 70, 2, 1, 1]); buf.writeUInt16LE(3, 16); buf.writeUInt16LE(62, 18);
	buf.writeBigUInt64LE(64n, 32); buf.writeUInt16LE(56, 54); buf.writeUInt16LE(1, 56); buf.writeUInt32LE(1, 64); buf.writeUInt32LE(4, 68);
	buf.writeBigUInt64LE(960n, 96); buf.write(text, 321, 'latin1');
	return buf;
}
// The CVE record of a source finding, with every enrichment field the report shows (as full.js).
const cveRecord = (id, o = {}) => ({
	id, severity: 'HIGH', score: 7.5, description: `EVIDENCE_DESCRIPTION ${id}`, summary: `EVIDENCE_SUMMARY ${id}`,
	fixVersion: '9.9.9', published: '2025-03-04', modified: '2025-06-07', cwes: ['CWE-79'],
	cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N', cvssVersion: 'CVSS 3.1', epssScore: 0.12, epssPercentile: 0.91,
	kev: false, nvdRefs: [{ url: `https://nvd.example/${id}/patch`, tags: ['Patch'] }, { url: `https://exploit.example/${id}`, tags: ['Exploit', 'Third Party Advisory'] }],
	osvRefs: [{ url: `https://osv.example/${id}`, type: 'ADVISORY' }], references: [`https://nvd.example/${id}/patch`, `https://exploit.example/${id}`, `https://vendor.example/advisory/${id}`],
	aliases: [], ...o,
});
const sourceMatch = (dep, id, o = {}, m = {}) => ({ dep, cve: cveRecord(id, o), confidence: 'exact', source: 'osv', ...m });
// The advisory store of an offline scan: records and complete consultations, as the tests seed them.
function seedOsv(cacheDir, records, queries) {
	const store = req('advisories/store').openAdvisoryStore({ cacheDir }), now = Date.parse('2026-12-20T10:00:00Z');
	try { store.commit({ records: records.map(document => ({ source: 'osv', document, fetchedAt: now })), queries: queries.map(q => ({ source: 'osv', fetchedAt: now, complete: true, ...q })) }); }
	finally { store.close(); }
}
const osvRecord = (id, cve, ecosystem, name, fixed, o = {}) => ({ schema_version: '1.7.5', id, aliases: [cve], published: '2025-01-15T00:00:00Z', modified: '2025-02-01T00:00:00Z',
	summary: `EVIDENCE_OSV_SUMMARY ${cve}`, details: `EVIDENCE_OSV_DETAILS ${cve} in ${name}.`,
	severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' }],
	references: [{ type: 'ADVISORY', url: `https://advisories.example/${id}` }, { type: 'FIX', url: `https://fix.example/${id}` }],
	affected: [{ package: { ecosystem, name }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, ...(fixed ? [{ fixed }] : [])] }], ...(o.affected || {}) }],
	...o.record });
// A system scan's payload, as lib/cli-image.js builds it.
function systemPayload(result, name, { offline = true, extra = {} } = {}) {
	// The verification and the settled warnings, as lib/cli-image.js builds them from the same scan.
	const coverage = [...result.artifacts.flatMap(a => a.coverage || []), ...(result.coverage || [])], fromScan = req('freshness/from-scan');
	const policy = req('freshness/policy').resolve({ preset: offline ? 'offline' : 'online' });
	const verification = req('freshness/verification').buildVerification({ ...fromScan.fromScan({ units: result.verificationUnits || [], warnings: result.warnings, coverage,
		matches: result.cveMatches, records: result.recordSummary, options: { enrich: [] }, offline }), policy, offline });
	result = { ...result, verification, warnings: fromScan.settleWarnings(result.warnings, { offline, coverage }) };
	return { ...result, toolVersion: '1.6.0', locale: 'en',
		projectInfo: { name, src: '(artifact inventory)', toolVersion: '1.6.0', generatedAt: GENERATED, artifacts: result.artifacts, verification: result.verification,
			provenance: { mode: offline ? 'offline' : 'online', notices: result.notices || [],
				configuration: { licenses: false, osv: true, nvd: true, epss: true, kev: true, gcve: false, failOn: 'high' },
				dataSources: inventoryDataSources(result.artifacts) }, ...extra } };
}
// lib/cli-image.js inventoryDataSources, read from the same coverage records.
function inventoryDataSources(artifacts) {
	const groups = new Map();
	for (const artifact of artifacts) for (const check of artifact.coverage || []) {
		if (!['advisories', 'sources'].includes(check.capability)) continue;
		const label = check.sourceId || check.source || check.collector || check.ecosystem;
		if (!label) continue;
		if (!groups.has(label)) groups.set(label, []);
		groups.get(label).push(check);
	}
	return [...groups].map(([label, checks]) => {
		const counts = {};
		for (const { execution } of checks) counts[execution] = (counts[execution] || 0) + 1;
		const applicable = checks.length - (counts['not-applicable'] || 0);
		const status = !applicable ? 'disabled' : counts.completed === applicable ? 'completed' : counts.completed || counts.partial ? 'partial' : 'missing';
		const detail = checks.length === 1 ? checks[0].reason || checks[0].execution : Object.entries(counts).map(([e, n]) => e + ' (' + n + ')').join(', ');
		return { label, status, asOf: null, detail };
	});
}
// What the registry and the image manifest would have told an online scan of an OCI image; the
// target keeps the identifier its acquisition gave it (the dependency keys carry it).
function asImage(target, { reference, digit, platform = { os: 'linux', architecture: 'amd64' } }) {
	const hex = c => c.repeat(64);
	target.inventoryAt = '2026-12-20T08:00:00.000Z';
	target.metadata = { ...target.metadata, format: 'oci-layout', source: reference, reference, tags: [reference.split(':').pop()],
		digest: 'sha256:' + hex(digit), configDigest: 'sha256:' + hex('c'), layers: ['sha256:' + hex('1'), 'sha256:' + hex('2')], platform,
		definitions: [{ path: 'deploy/compose.yml', line: 12, declared: reference, role: 'deployment', match: 'tag' }] };
	return target;
}

// An ELF Go executable with build information and a function table, as test/go-binary-functions.test.js builds it.
const MAGIC = { 'go1.16': 0xfffffffa, 'go1.18': 0xfffffff0, 'go1.20': 0xfffffff1, 'go1.2': 0xfffffffb };
function goElf({ functions, inlined = [], format = 'go1.20', bits = 64, le = true, section = '.gopclntab', goVersion = 'go1.21.12',
	settings = { GOOS: 'linux', GOARCH: 'amd64' }, corruptName = false } = {}) {
	const ptr = bits / 8, buf = Buffer.alloc(1 << 16);
	const u16 = (v, p) => le ? buf.writeUInt16LE(v, p) : buf.writeUInt16BE(v, p);
	const u32 = (v, p) => le ? buf.writeUInt32LE(v >>> 0, p) : buf.writeUInt32BE(v >>> 0, p);
	const i32 = (v, p) => le ? buf.writeInt32LE(v, p) : buf.writeInt32BE(v, p);
	const word = (v, p) => ptr === 4 ? u32(v, p) : le ? buf.writeBigUInt64LE(BigInt(v), p) : buf.writeBigUInt64BE(BigInt(v), p);
	// Build information (inline strings, as from Go 1.18).
	const info = 0x100;
	buf.write('\xff Go buildinf:', info, 'latin1'); buf[info + 14] = ptr; buf[info + 15] = 2;
	const text = Buffer.from(['path\texample.org/app', 'mod\texample.org/app\tv1.0.0\t', ...Object.entries(settings).map(([k, v]) => `build\t${k}=${v}`), ''].join('\n'));
	const mod = Buffer.concat([Buffer.alloc(16, 0xff), text, Buffer.alloc(16, 0xfe)]);
	let at = info + 32;
	buf[at++] = goVersion.length; at += buf.write(goVersion, at, 'latin1');
	buf[at++] = (mod.length & 127) | 128; buf[at++] = mod.length >> 7; mod.copy(buf, at);
	// pclntab
	const base = 0x1000, fields = format === 'go1.16' ? 7 : 8, header = 8 + fields * ptr;
	const names = [...functions, ...inlined], offsets = [];
	let names_ = header;
	for (const name of names) { offsets.push(names_ - header); names_ += buf.write(name + '\0', base + names_, 'utf8'); }
	const cu = Math.ceil(names_ / 4) * 4, filetab = cu + 4, pctab = filetab + 4, pcln = Math.ceil((pctab + 4) / 8) * 8;
	const entry = format === 'go1.16' ? 2 * ptr : 8, records = (functions.length + 1) * entry;
	u32(MAGIC[format], base); buf[base + 4] = 0; buf[base + 5] = 0; buf[base + 6] = 1; buf[base + 7] = ptr;
	const values = [functions.length, 1, ...(format === 'go1.16' ? [] : [0x401000]), header, cu, filetab, pctab, pcln];
	values.forEach((v, i) => word(v, base + 8 + i * ptr));
	functions.forEach((_, i) => {
		const funcoff = records + i * 16, e = base + pcln + i * entry, r = base + pcln + funcoff;
		if (format === 'go1.16') { word(0x401000 + i * 16, e); word(funcoff, e + ptr); word(0x401000 + i * 16, r); i32(corruptName ? 1 : offsets[i], r + ptr); }
		else { u32(i * 16, e); u32(funcoff, e + 4); u32(i * 16, r); i32(corruptName ? 1 : offsets[i], r + 4); }
	});
	const pclntabEnd = base + pcln + records + functions.length * 16;
	// Section headers: null, .shstrtab, the table's own section.
	const strtab = Buffer.from(`\0.shstrtab\0${section || ''}\0`), strAt = Math.ceil(pclntabEnd / 16) * 16;
	strtab.copy(buf, strAt);
	const shentsize = bits === 32 ? 40 : 64, shoff = Math.ceil((strAt + strtab.length) / 16) * 16, end = shoff + 3 * shentsize;
	const sh = (i, name, type, offset, size) => {
		const p = shoff + i * shentsize; u32(name, p); u32(type, p + 4);
		if (bits === 32) { u32(offset, p + 16); u32(size, p + 20); } else { word(offset, p + 24); word(size, p + 32); }
	};
	sh(1, 1, 3, strAt, strtab.length); sh(2, 11, 1, base, pclntabEnd - base);
	// ELF header and one loadable, writable segment holding the whole file.
	buf.set([0x7f, 0x45, 0x4c, 0x46, bits === 32 ? 1 : 2, le ? 1 : 2, 1], 0);
	u16(2, 16); u16(bits === 32 ? 3 : 62, 18); u32(1, 20);
	const phoff = bits === 32 ? 52 : 64;
	if (bits === 32) { u32(phoff, 28); u32(section ? shoff : 0, 32); u16(52, 40); u16(32, 42); u16(1, 44); u16(40, 46); u16(section ? 3 : 0, 48); u16(1, 50);
		u32(1, phoff); u32(0, phoff + 4); u32(0, phoff + 8); u32(end, phoff + 16); u32(end, phoff + 20); u32(6, phoff + 24); }
	else { word(phoff, 32); word(section ? shoff : 0, 40); u16(64, 52); u16(56, 54); u16(1, 56); u16(64, 58); u16(section ? 3 : 0, 60); u16(1, 62);
		u32(1, phoff); u32(6, phoff + 4); word(0, phoff + 8); word(0, phoff + 16); word(end, phoff + 32); word(end, phoff + 40); }
	return buf.subarray(0, end);
}

// Complete consultations for every package of the targets: the CVE list for each identity (the second
// source of a package), OSV for the application packages, with the records that answer them.
function seedCoverage(cacheDir, targets, osvRecords = [], { osv = true } = {}) {
	const { systemDep } = req('artifacts/scan');
	const { depIdentity } = req('advisories/native-package-match');
	const { osvEcosystemFor, osvPkgName } = req('providers/osv/query');
	const queries = [], seen = new Set();
	const add = q => { const k = JSON.stringify([q.source, q.ecosystem, q.name, q.version]); if (!seen.has(k)) { seen.add(k); queries.push(q); } };
	for (const target of targets) {
		const deps = [...(target.packages || []).map(p => systemDep(p, target.id, target.distribution)), ...(target.deps || []).filter(d => d.ecosystem !== 'system')];
		for (const dep of deps) {
			const id = depIdentity(dep);
			if (id) for (const name of id.names) {
				add({ source: 'cveproject', ecosystem: id.ecosystem, name, version: '*', ids: [] });
				if (id.ecosystem.startsWith('system:')) add({ source: 'cveproject', ecosystem: id.ecosystem.replace(/:[^:]+$/, ':*'), name, version: '*', ids: [] });
			}
			if (!osv || dep.ecosystem === 'system' || !dep.version) continue;
			const ecosystem = osvEcosystemFor(dep), name = osvPkgName(dep);
			if (!ecosystem || !name) continue;
			add({ source: 'osv', ecosystem, name, version: dep.version,
				ids: osvRecords.filter(r => r.affected.some(a => a.package.ecosystem === ecosystem && a.package.name === name)).map(r => r.id) });
		}
	}
	seedOsv(cacheDir, osvRecords, queries);
}
const SYSTEM_OPTIONS = cacheDir => ({ cacheDir, offline: true, enrich: [], disableGcve: true, distroAdvisories: false, publisherAdvisories: false, fetcher: noNetwork });
const dpkg = (name, version, source = name, sourceVersion = version) =>
	`Package: ${name}\nStatus: install ok installed\nVersion: ${version}\nArchitecture: amd64\nSource: ${source} (${sourceVersion})\n`;
const systemRecord = (id, cve, ecosystem, name, fixed, extra = {}) => ({ id, aliases: [cve], summary: `EVIDENCE_DISTRIBUTION_SUMMARY ${cve}`, details: `EVIDENCE_DISTRIBUTION_DETAILS ${cve} (${name}).`,
	published: '2024-05-06T00:00:00Z', modified: '2024-07-08T00:00:00Z', references: [{ type: 'ADVISORY', url: `https://security.example/${cve}` }],
	affected: [{ package: { ecosystem, name, ...(extra.purl ? { purl: extra.purl } : {}) }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, ...(fixed ? [{ fixed }] : []), ...(extra.lastAffected ? [{ last_affected: extra.lastAffected }] : [])] }],
		...(extra.urgency ? { ecosystem_specific: { urgency: extra.urgency } } : {}), database_specific: { source: `https://tracker.example/${id}` } }],
	...(extra.severity ? { severity: [{ type: 'CVSS_V3', score: extra.severity }] } : {}), ...(extra.upstream ? { upstream: extra.upstream } : {}) });

// ---------------------------------------------------------------- 1. multi-ecosystem source scan

function sourcePayload() {
	const full = require('../fixtures/report-payload/full');
	const { makeDepRecord } = req('inventory/dep-record');
	const { assessLicenses } = req('inventory/license-policy');
	const p = structuredClone(full('en'));
	const SRC = '/proj', resolved = p.resolvedDeps;
	const byKey = key => resolved.get(key);
	const composer = makeDepRecord({ ecosystem: 'composer', namespace: 'symfony', name: 'http-kernel', version: '5.4.0', manifestPath: `${SRC}/php/composer.lock` });
	const pypi = makeDepRecord({ ecosystem: 'pypi', name: 'django', version: '3.2.0', manifestPath: `${SRC}/py/requirements.txt` });
	const nuget = makeDepRecord({ ecosystem: 'nuget', name: 'Newtonsoft.Json', version: '12.0.1', manifestPath: `${SRC}/net/packages.lock.json` });
	const evil = makeDepRecord({ ecosystem: 'npm', name: 'evil-pkg', version: '1.0.0', manifestPath: `${SRC}/web/package.json` });
	const disguised = { ...makeDepRecord({ ecosystem: 'binary', name: 'assets/logo.png', version: null, manifestPath: `${SRC}/assets/logo.png`, provenance: 'binary',
		hashes: { sha1: 'e'.repeat(40), sha256: '7'.repeat(64) }, declaredName: 'logo.png' }), contentMismatch: { extension: 'png', announced: 'image', actual: 'elf' } };
	for (const d of [composer, pypi, nuget, evil]) resolved.set(d.coordKey, d);
	resolved.set(`binary:${SRC}/assets/logo.png`, disguised);
	p.cveMatches.push(
		sourceMatch(composer, 'CVE-2022-24894', { severity: 'MEDIUM', score: 5.9, cwes: ['CWE-200'], gcve: 'GCVE-0-2022-24894', euvd: { id: 'EUVD-2022-0001' },
			certfr: [{ ref: 'CERTFR-2023-AVI-0001', kind: 'avis', title: 'EVIDENCE_CERTFR_SYMFONY' }], aliases: ['GHSA-h7vf-5wrv-9fhv'] }),
		sourceMatch(pypi, 'CVE-2023-31047', { severity: 'CRITICAL', score: 9.8, cwes: ['CWE-20'], kev: true, kevDateAdded: '2024-01-02', kevDueDate: '2024-01-23',
			kevVendor: 'Django', kevProduct: 'Django', kevName: 'EVIDENCE_KEV_DJANGO', kevRansomware: false, fixVersion: '3.2.19' }),
		sourceMatch(nuget, 'CVE-2024-21907', { severity: 'HIGH', score: 7.5, fixVersion: '13.0.1', cwes: ['CWE-755'] }),
		{ ...sourceMatch(evil, 'MAL-2025-1234', { severity: 'CRITICAL', score: null, fixVersion: null, description: 'EVIDENCE_MALICIOUS_PACKAGE' }), malicious: true });
	// A second finding on the same direct component, from another source.
	p.cveMatches.push(sourceMatch(byKey('org.apache.logging.log4j:log4j-core'), 'CVE-2021-45046', { severity: 'CRITICAL', score: 9.0, fixVersion: '2.16.0', source: 'nvd' }));
	p.licenseResults = assessLicenses([
		{ dep: byKey('org.apache.logging.log4j:log4j-core'), licenses: 'Apache-2.0', source: 'pom' },
		{ dep: byKey('npm:lodash'), licenses: 'MIT', source: 'registry' },
		{ dep: composer, licenses: 'GPL-3.0-only', source: 'registry' },
		{ dep: pypi, licenses: 'EVIDENCE-Custom-License', source: 'registry' }]);
	p.hiddenText = { examined: 12, notExamined: [{ path: `${SRC}/data/dump.sql`, reason: 'larger than 33554432 bytes' }],
		findings: [{ path: `${SRC}/AGENTS.md`, sha256: 'a1'.repeat(32), runs: 2, characters: 70, kinds: ['tag-characters'],
			longest: { kind: 'tag-characters', length: 54, line: 3, column: 13, codePoints: ['U+E0069', 'U+E0067'], decoded: 'EVIDENCE_HIDDEN_TEXT' },
			occurrences: [{ kind: 'tag-characters', length: 54, line: 3, column: 13, codePoints: ['U+E0069', 'U+E0067'], decoded: 'EVIDENCE_HIDDEN_TEXT' }] }] };
	p.typosquats = [];
	p.warnings.push(
		{ type: 'source-unavailable', source: 'osv', kind: 'failure', message: 'EVIDENCE_FAILURE osv: request failed (HTTP 503).' },
		{ type: 'source-stale', message: 'osv: cached data from 2026-09-18T10:00:00Z was used.' });
	p.projectInfo.provenance.notices = [{ type: 'private-coordinates', severity: 'info', message: 'EVIDENCE_NOTICE private coordinates were not sent to public sources.' }];
	p.projectInfo.provenance.freshnessNotices = [{ source: 'nvd', at: '2026-09-17T08:00:00Z', message: 'nvd: cached data from 2026-09-17T08:00:00Z was used.' }];
	p.projectInfo.provenance.sourceLimitations = [{ source: 'NVD', message: 'EVIDENCE_SOURCE_LIMITATION NVD answers by CPE only.' }];
	p.parsedManifests.push({ path: `${SRC}/php/composer.lock`, ecosystemType: 'composer' }, { path: `${SRC}/py/requirements.txt`, ecosystemType: 'pypi' },
		{ path: `${SRC}/net/packages.lock.json`, ecosystemType: 'nuget' }, { path: `${SRC}/empty/package.json`, ecosystemType: 'npm' });
	p.toolVersion = '1.6.0';
	return p;
}

// ---------------------------------------------------------------- 2. CMS and framework instances

async function cmsPayload(work) {
	const root = path.join(work, 'cms');
	fs.cpSync(path.join(FIXTURES, 'wordpress-custom', 'site'), path.join(root, 'news'), { recursive: true });
	fs.cpSync(path.join(FIXTURES, 'drupal-custom', 'site'), path.join(root, 'portal'), { recursive: true });
	const { deps } = await req('codecs/composer.codec').collect(root);
	const result = await req('applications/plugins/runner').runApplicationPlugins(root, {
		plugins: [req('applications/plugins/wordpress'), req('applications/plugins/drupal')], selection: 'auto', offline: true, resolvedDeps: deps, activeCodecIds: ['composer'] });
	const { buildApplicationRelations, expandComposerFindings } = req('applications/inventory');
	const relations = buildApplicationRelations(root, result.applications, result.inventory, deps);
	// The installations and their ownership are read from the fixtures; the advisories are local test inputs.
	const matches = [];
	const sev = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];
	[...deps.values()].forEach((dep, i) => matches.push(...expandComposerFindings([sourceMatch(dep, `CVE-2099-12${String(i).padStart(2, '0')}`, { severity: sev[i % 4], score: 9 - i, fixVersion: null })], root, relations)));
	result.inventory.forEach((c, i) => matches.push({ ...sourceMatch({ ecosystem: c.applicationId.split(':')[0], coordKey: c.id, name: c.name, version: c.version, scope: 'prod', provenance: 'application',
		manifestPaths: [path.join(root, c.path)] }, `CVE-2099-13${String(i).padStart(2, '0')}`, { severity: sev[(i + 1) % 4], score: 8 - i, fixVersion: c.version ? c.version + '.1' : null, cwes: [] }),
	source: c.applicationId.startsWith('drupal') ? 'drupal-security-advisories' : 'wpvulnerability', applicationIds: [c.applicationId], ownerComponentIds: [c.id], applicationRelation: 'direct' }));
	return { cveMatches: matches, resolvedDeps: deps, applications: result.applications, applicationInventory: result.inventory, applicationRelations: relations,
		coverage: result.coverage, warnings: [...(result.diagnostics || [])].filter(d => d && d.message), eolResults: [], obsoleteResults: [], outdatedResults: [],
		parsedManifests: [...new Set([...deps.values()].flatMap(d => d.manifestPaths || []))].map(p => ({ path: p, ecosystemType: 'composer' })),
		projectInfo: { name: 'cms-sites', src: root, generatedAt: GENERATED, toolVersion: '1.6.0', provenance: { mode: 'offline', dataSources: [] } }, toolVersion: '1.6.0', locale: 'en' };
}

// ---------------------------------------------------------------- 3. Debian image

async function debianImagePayload(work) {
	const root = path.join(work, 'debian-root'), cacheDir = path.join(work, 'debian-cache');
	write(root, 'etc/os-release', 'ID=debian\nVERSION_ID=12\nVERSION_CODENAME=bookworm\nPRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\n');
	write(root, 'var/lib/dpkg/status', [dpkg('libssl3', '3.0.11-1~deb12u2', 'openssl'), dpkg('openssl', '3.0.11-1~deb12u2'), dpkg('curl', '7.88.1-10+deb12u5'),
		dpkg('libc6', '2.36-9+deb12u4', 'glibc'), dpkg('tar', '1.34+dfsg-1.2'), dpkg('php8.2-cli', '8.2.7-1~deb12u1', 'php8.2')].join('\n'));
	write(root, 'var/lib/dpkg/info/php8.2-cli.list', '/usr/bin/php8.2\n');
	write(root, 'usr/bin/php8.2', elf('\0X-Powered-By: PHP/8.2.7\0'));
	write(root, 'usr/sbin/nginx', elf('nginx version: nginx/1.24.0\0'));
	write(root, 'usr/lib/node_modules/express/package.json', JSON.stringify({ name: 'express', version: '4.17.1' }));
	const deb = 'Debian:12', src = name => `pkg:deb/debian/${name}?arch=source`;
	const records = [
		systemRecord('DEBIAN-CVE-2024-0727', 'CVE-2024-0727', deb, 'openssl', '3.0.13-1~deb12u1', { purl: src('openssl'), urgency: 'low', severity: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H' }),
		systemRecord('DEBIAN-CVE-2023-38545', 'CVE-2023-38545', deb, 'curl', '7.88.1-10+deb12u6', { purl: src('curl'), urgency: 'high', severity: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' }),
		systemRecord('DEBIAN-CVE-2025-4802', 'CVE-2025-4802', deb, 'glibc', null, { purl: src('glibc'), urgency: 'unimportant' }),
		systemRecord('DSA-5700-1', 'CVE-2022-48303', deb, 'tar', '1.34+dfsg-1.2+deb12u1', { purl: src('tar'), upstream: ['CVE-2022-48303', 'CVE-2023-39804'] }),
	];
	await req('system-inventory').importSystemAdvisories(records, { distribution: { id: 'debian', versionId: '12' }, cacheDir, complete: true });
	const npm = [osvRecord('GHSA-rv95-896h-c2vc', 'CVE-2024-29041', 'npm', 'express', '4.19.2')];
	const scan = req('artifacts/scan');
	const targets = await scan.acquireInventories(root, { offline: true });
	asImage(targets[0], { reference: 'registry.example/web:1.0', digit: 'd' });
	seedCoverage(cacheDir, targets, npm);
	const result = await scan.assessInventories(targets, SYSTEM_OPTIONS(cacheDir));
	const image = result.artifacts[0];
	// What an online scan adds and an offline fixture cannot produce: the registry's newer tag, the Debian
	// tracker's historical evidence and current candidates (shapes of test/image-report.test.js and
	// lib/providers/debian/historical.js).
	image.imageUpdate = { status: 'available', currentTag: '1.0', targetTag: '1.1', targetReference: 'registry.example/web:1.1', targetDigest: 'sha256:' + 'f'.repeat(64), verifiedFix: false, reason: 'EVIDENCE_IMAGE_UPDATE newer tag on the same branch' };
	image.advisoryObservations = [...(image.advisoryObservations || []),
		{ source: 'debian-security-tracker-current-candidates', cveId: 'CVE-2099-9999', status: 'possible', dep: { name: 'libc6', sourceName: 'glibc', sourceVersion: '2.36-9+deb12u4' },
			evidence: { releaseApplicability: 'unknown', comparison: { operator: '<', installedVersion: '2.36-9+deb12u4', threshold: '2.36-9+deb12u7' }, contextReleases: [{ releases: ['trixie'], note: 'EVIDENCE_TRACKER_NOTE' }] } },
		{ source: 'freexian-tracker', cveId: 'CVE-2099-1111', status: 'possible', reason: 'The tracker release status applies to a different archive source version; applicability to the installed version is undetermined.', dep: { name: 'tar' }, evidence: { releaseStatus: 'open' } }];
	const tar = result.cveMatches.find(m => m.dep.name === 'tar');
	if (tar) tar.cve.historicalEvidence = { source: 'debian-security-tracker-history', sourceURL: 'https://salsa.debian.org/security-tracker-team/security-tracker/-/raw/' + 'a'.repeat(40) + '/data/DSA/list',
		commit: 'a'.repeat(40), cutoff: '2026-06-10', advisory: 'DSA-5700-1', fixedVersion: '1.34+dfsg-1.2+deb12u1', originStatus: 'corroborated' };
	const glibc = result.cveMatches.find(m => m.dep.name === 'libc6');
	if (glibc) glibc.cve.distributionStatus = { source: 'Debian', release: 'Debian:12', state: 'no-dsa' };
	return systemPayload(result, 'registry.example/web:1.0', { extra: { imageReferences: [{ reference: 'registry.example/web:1.0', path: 'deploy/compose.yml', line: 12, classification: 'registry' }] } });
}

// ---------------------------------------------------------------- 4. Alpine image with a Go binary

async function alpineGoImagePayload(work) {
	const root = path.join(work, 'alpine-root'), cacheDir = path.join(work, 'alpine-cache');
	write(root, 'etc/os-release', 'ID=alpine\nVERSION_ID=3.19.1\nPRETTY_NAME="Alpine Linux v3.19"\n');
	const apk = (name, version, origin = name) => `P:${name}\nV:${version}\nA:x86_64\no:${origin}\n`;
	write(root, 'lib/apk/db/installed', [apk('musl', '1.2.4_git20230717-r4'), apk('libcrypto3', '3.1.4-r5', 'openssl'), apk('busybox', '1.36.1-r15')].join('\n'));
	write(root, 'usr/local/bin/traefik', goElf({ functions: ['runtime.main', 'main.main', 'net/http.(*Server).Serve', 'crypto/tls.(*Conn).Handshake'], goVersion: 'go1.21.6' }));
	const records = [
		systemRecord('ALPINE-CVE-2024-2511', 'CVE-2024-2511', 'Alpine:v3.19', 'openssl', '3.1.4-r6'),
		systemRecord('ALPINE-CVE-2023-42363', 'CVE-2023-42363', 'Alpine:v3.19', 'busybox', '1.36.1-r16', { severity: 'CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H' }),
	];
	await req('system-inventory').importSystemAdvisories(records, { distribution: { id: 'alpine', versionId: '3.19' }, cacheDir, complete: true });
	const go = [osvRecord('GO-2024-2687', 'CVE-2023-45288', 'Go', 'stdlib', '1.21.9', { record: { database_specific: { url: 'https://pkg.go.dev/vuln/GO-2024-2687' } } }),
		osvRecord('GO-2024-2598', 'CVE-2024-24783', 'Go', 'stdlib', '1.21.8')];
	const scan = req('artifacts/scan');
	const targets = await scan.acquireInventories(root, { cacheDir, offline: true });
	asImage(targets[0], { reference: 'traefik:v2.11.0', digit: 'e', platform: { os: 'linux', architecture: 'amd64' } });
	seedCoverage(cacheDir, targets, go);
	const result = await scan.assessInventories(targets, SYSTEM_OPTIONS(cacheDir));
	result.artifacts[0].imageUpdate = { status: 'current', currentTag: 'v2.11.0', reason: 'EVIDENCE_IMAGE_CURRENT no newer tag on the branch' };
	return systemPayload(result, 'traefik:v2.11.0');
}

// ---------------------------------------------------------------- 5. RPM image (CBL-Mariner, OSV and Microsoft's OVAL)

async function rpmImagePayload(work) {
	const cacheDir = path.join(work, 'rpm-cache');
	const DISTRIBUTION = { id: 'mariner', versionId: '2.0', name: 'CBL-Mariner/Linux' };
	const rpm = (name, version, extra = {}) => ({ name, version, manager: 'rpm', ecosystem: 'system', provenance: 'installed', sourceName: name, sourceVersion: version, architecture: 'x86_64', manifestPath: '/var/lib/rpm/rpmdb.sqlite', ...extra });
	// The records of test/azurelinux-oval.test.js, and a stated-unfixed one (last_affected).
	const osv = (id, published, cve, name, fixed, last) => ({ schema_version: '1.7.5', id, published, modified: '2026-04-21T04:24:25.423393Z', upstream: [cve],
		summary: `${cve} affecting package ${name}`, details: `EVIDENCE_AZL_DETAILS ${cve}`,
		affected: [{ package: { name, ecosystem: 'Azure Linux:2', purl: `pkg:rpm/azure-linux/${name}` }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, last ? { last_affected: last } : { fixed }] }],
			database_specific: { source: `https://github.com/microsoft/AzureLinuxVulnerabilityData/blob/main/osv/${id}.json` } }] });
	const records = [osv('AZL-27632', '2023-07-18T14:15:11Z', 'CVE-2021-32256', 'gcc', '11.2.0-9'), osv('AZL-63851', '2025-06-09T20:15:27Z', 'CVE-2025-5918', 'libarchive', '3.6.1-7'),
		osv('AZL-31332', '2023-10-10T14:15:10Z', 'CVE-2023-44487', 'nghttp2', '1.57.0-1'), osv('AZL-40001', '2024-02-02T00:00:00Z', 'CVE-2024-28182', 'nghttp2', null, '1.57.0-3')];
	await req('system-inventory').importSystemAdvisories(records, { cacheDir, distribution: DISTRIBUTION, complete: true });
	const packages = [rpm('libarchive', '3.6.1-7.cm2'), rpm('libgcc', '11.2.0-8.cm2', { sourceName: 'gcc' }), rpm('nghttp2', '1.52.0-2.cm2')];
	const MARINER2 = fs.readFileSync(path.join(FIXTURES, 'azurelinux', 'cbl-mariner-2.0-excerpt.oval.xml'));
	await req('providers/azurelinux/assess').assessAzureLinuxOval({ distribution: DISTRIBUTION, packages }, { cacheDir, fetcher: async () => new Response(MARINER2) });
	const { systemDep, assessInventories } = req('artifacts/scan');
	const target = { id: 'oci:sha256:' + 'a'.repeat(64), kind: 'image', inventoryAt: '2026-12-20T08:00:00.000Z',
		metadata: { format: 'oci-layout', source: 'mcr.microsoft.com/cbl-mariner/base/core:2.0', reference: 'mcr.microsoft.com/cbl-mariner/base/core:2.0', digest: 'sha256:' + 'a'.repeat(64),
			configDigest: 'sha256:' + 'b'.repeat(64), layers: ['sha256:' + '3'.repeat(64)], platform: { os: 'linux', architecture: 'amd64' } },
		distribution: DISTRIBUTION, packages, deps: packages.map(p => systemDep(p, 'oci:sha256:' + 'a'.repeat(64), DISTRIBUTION)), coverage: [], warnings: [] };
	seedCoverage(cacheDir, [target]);
	const result = await assessInventories([target], { ...SYSTEM_OPTIONS(cacheDir), distroAdvisories: true, fetcher: async () => new Response(MARINER2) });
	return systemPayload(result, 'mcr.microsoft.com/cbl-mariner/base/core:2.0');
}

// ---------------------------------------------------------------- 6. host inventory with applications

async function hostPayload(work) {
	const root = path.join(work, 'host-root'), cacheDir = path.join(work, 'host-cache');
	write(root, 'etc/os-release', 'ID=debian\nVERSION_ID=12\nPRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\n');
	write(root, 'var/lib/dpkg/status', [dpkg('openssh-server', '1:9.2p1-2+deb12u2', 'openssh'), dpkg('libxml2', '2.9.14+dfsg-1.3~deb12u1'), dpkg('php8.2-cli', '8.2.7-1~deb12u1', 'php8.2')].join('\n'));
	write(root, 'var/lib/dpkg/info/php8.2-cli.list', '/usr/bin/php\n');
	write(root, 'srv/web/package.json', JSON.stringify({ name: 'web', version: '1.0.0', dependencies: { lodash: '4.17.11', express: '4.17.1' } }));
	write(root, 'srv/web/package-lock.json', JSON.stringify({ name: 'web', lockfileVersion: 3, packages: { '': { name: 'web', version: '1.0.0', dependencies: { lodash: '4.17.11', express: '4.17.1' } },
		'node_modules/lodash': { version: '4.17.11' }, 'node_modules/express': { version: '4.17.1', dependencies: { qs: '6.7.0' } }, 'node_modules/qs': { version: '6.7.0' } } }));
	write(root, 'srv/news/wp-includes/version.php', "<?php $wp_version = '6.6.2';");
	write(root, 'srv/news/wp-admin/index.php', '<?php'); write(root, 'srv/news/wp-load.php', '<?php');
	write(root, 'usr/bin/php', elf('\0X-Powered-By: PHP/8.2.7\0'));
	const deb = 'Debian:12', src = name => `pkg:deb/debian/${name}?arch=source`;
	await req('system-inventory').importSystemAdvisories([
		systemRecord('DEBIAN-CVE-2024-6387', 'CVE-2024-6387', deb, 'openssh', '1:9.2p1-2+deb12u3', { purl: src('openssh'), urgency: 'high', severity: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H' }),
		systemRecord('DEBIAN-CVE-2024-25062', 'CVE-2024-25062', deb, 'libxml2', '2.9.14+dfsg-1.3~deb12u2', { purl: src('libxml2') })],
	{ distribution: { id: 'debian', versionId: '12' }, cacheDir, complete: true });
	const npm = [osvRecord('GHSA-jf85-cpcp-j695', 'CVE-2019-10744', 'npm', 'lodash', '4.17.12'), osvRecord('GHSA-hrpp-h998-j3pp', 'CVE-2022-24999', 'npm', 'qs', '6.7.3')];
	const target = await require(path.join(LIB, 'cli-collect')).collectSystemTarget({ root, kind: 'rootfs', metadata: { format: 'directory', source: '/srv/disks/web-01.vhdx', diskFormat: 'vhdx' } }, { cacheDir, offline: true, eol: false, fetcher: noNetwork });
	target.inventoryAt = '2026-12-20T07:00:00.000Z';
	seedCoverage(cacheDir, [target], npm);
	const result = await req('artifacts/scan').assessInventories([target], SYSTEM_OPTIONS(cacheDir));
	return systemPayload(result, 'web-01');
}

// ---------------------------------------------------------------- 7. Windows system (registry hives and Microsoft's guides)

function memoryRepository() { const data = new Map(); return { data, get: (ns, key) => data.get(ns + ':' + key), put(ns, key, value) { data.set(ns + ':' + key, { value: structuredClone(value) }); }, delete: (ns, key) => data.delete(ns + ':' + key) }; }
async function windowsPayload(work) {
	const root = path.join(work, 'windows-root'), cacheDir = path.join(work, 'windows-cache');
	write(root, 'Program Files/App/app.exe', elf());
	const msrc = id => JSON.parse(fs.readFileSync(path.join(FIXTURES, 'msrc', id + '.json'), 'utf8'));
	const entries = msrc('updates').value.filter(e => ['Dec-2026', '2026-Nov', '2026-Oct'].includes(e.ID));
	const documents = new Map(entries.map(e => [e.CvrfUrl, msrc(e.ID)]));
	const options = { cacheDir, cacheRepository: memoryRepository(), offline: false, eol: false, enrich: [], publisherAdvisories: false, disableCveProject: true, disableGcve: true,
		fetcher: noNetwork, fetchResource: async (type, params) => Response.json(type === 'index' ? { value: entries } : documents.get(params.url)) };
	// The image layout of test/windows-software.test.js: the base hive and a layer delta holding the registry programs.
	const hive = name => path.join(FIXTURES, 'windows-registry', name);
	const target = await req('artifacts/scan').inventoryTarget({ root, kind: 'rootfs', metadata: { format: 'directory', source: 'D:\\images\\srv-win.vhdx', platform: { os: 'windows' } },
		windowsRegistry: { layers: [{ layer: 0, fullHives: { SOFTWARE: hive('base.hive') } }, { layer: 1, hives: { Software_Delta: hive('software.hive') } }] } }, {});
	await req('artifacts/system-apps').inventoryApplications(root, target, []);
	target.inventoryAt = '2026-12-13T00:00:00.000Z';
	// The fixture's build (10.0.17763.100) is three guides behind; the guides name the CVEs it misses.
	target.distribution = { ...target.distribution, versionId: '10.0.17763.9300', installationType: target.distribution.installationType || 'Server' };
	const result = await req('artifacts/scan').assessInventories([target], options);
	// A registry program with a finding from a lane that identifies it (as an NVD product match would).
	const program = (result.artifacts[0].components || []).find(d => d.installEvidence?.source === 'windows-registry' && d.installEvidence.kind === 'program');
	if (program) result.cveMatches.push({ dep: program, source: 'nvd', confidence: 'exact', cve: cveRecord('CVE-2026-77001', { severity: 'HIGH', score: 8.8, fixVersion: null, description: `EVIDENCE_PROGRAM_FINDING ${program.name}` }) });
	return systemPayload(result, 'srv-win', { offline: false });
}

// ---------------------------------------------------------------- 8. Android (build properties, bulletins, APK)

async function androidPayload(work) {
	const root = path.join(work, 'android-root'), cacheDir = path.join(work, 'android-cache');
	const { apk } = require('../fixtures/android/synthetic');
	write(root, 'system/build.prop', 'ro.build.version.release=14\nro.build.version.sdk=34\nro.build.version.codename=REL\nro.build.version.security_patch=2025-05-05\n');
	write(root, 'system/app/Example/base.apk', apk());
	write(root, 'data/app/Other/base.apk', apk({ packageName: 'org.example.other', versionName: '2.0', versionCode: 2 }));
	const options = { cacheDir, offline: true, eol: false, enrich: [], publisherAdvisories: false, disableCveProject: true, disableGcve: true, fetcher: noNetwork };
	const target = await require(path.join(LIB, 'cli-collect')).collectSystemTarget({ root, kind: 'rootfs', metadata: { format: 'directory', source: 'pixel-fixture' } }, options);
	await req('providers/android').assessAndroidUpdates(target.distribution, { cacheDir, fetcher: async () => new Response(fs.readFileSync(path.join(FIXTURES, 'android', 'sdk34-june2025.json'))) });
	const result = await req('artifacts/scan').assessInventories([target], options);
	return systemPayload(result, 'pixel-fixture');
}

// ---------------------------------------------------------------- 9. publisher SBOM

async function sbomPayload(work) {
	const cacheDir = path.join(work, 'sbom-cache'), dir = path.join(FIXTURES, 'sbom-go-purl-subpath');
	const RECORD = JSON.parse(fs.readFileSync(path.join(dir, 'GHSA-8wmf-6v46-5gfg.osv.json'), 'utf8'));
	const OTEL = 'go.opentelemetry.io/otel/';
	const names = ['sdk', 'exporters', 'exporters/otlp', 'exporters/otlp/otlptrace', 'exporters/otlp/otlptrace/otlptracegrpc'].map(n => OTEL + n);
	seedOsv(cacheDir, [RECORD], names.map(name => ({ source: 'osv', ecosystem: 'Go', name, version: 'v1.37.0', ids: RECORD.affected.some(a => a.package.name === name) ? [RECORD.id] : [] })));
	const cache = req('cache/repository').createCacheRepository(cacheDir);
	for (const [name, known] of [['exporters/otlp/otlptrace/otlptracegrpc', true], ['exporters/otlp/otlptrace', true], ['exporters/otlp', false], ['exporters', false]])
		cache.put('go-module-path', JSON.stringify([OTEL + name, 'v1.37.0']), { known });
	const { sbomTarget, assessInventories } = req('artifacts/scan');
	const target = sbomTarget(path.join(dir, 'caddy-reduced.cdx.json'));
	seedCoverage(cacheDir, [target], [], { osv: false });
	const result = await assessInventories([target], { cacheDir, offline: true, enrich: [], fetcher: noNetwork });
	return systemPayload(result, 'caddy-reduced.cdx.json');
}

// ---------------------------------------------------------------- small source projects (offline, changes, watch delta)

function smallProject(findings, { name = 'shop', mode = 'online', eol = false } = {}) {
	const { makeDepRecord } = req('inventory/dep-record');
	const SRC = '/shop';
	const deps = {
		log4j: makeDepRecord({ ecosystem: 'maven', namespace: 'org.apache.logging.log4j', name: 'log4j-core', version: '2.14.1', manifestPath: `${SRC}/pom.xml` }),
		jackson: { ...makeDepRecord({ ecosystem: 'maven', namespace: 'com.fasterxml.jackson.core', name: 'jackson-databind', version: '2.9.0', manifestPath: `${SRC}/pom.xml` }), scope: 'transitive', depth: 2, via: ['org.acme:svc'], viaPaths: [['org.acme:svc']] },
		lodash: makeDepRecord({ ecosystem: 'npm', name: 'lodash', version: '4.17.11', manifestPath: `${SRC}/web/package.json` }),
		minimist: makeDepRecord({ ecosystem: 'npm', name: 'minimist', version: '1.2.5', manifestPath: `${SRC}/web/package.json` }),
	};
	const cveMatches = findings.map(([dep, id, severity, extra = {}]) => sourceMatch(deps[dep], id, { severity, score: { CRITICAL: 9.8, HIGH: 7.5, MEDIUM: 5.3, LOW: 3.1 }[severity], ...extra }));
	const eolResults = eol ? [{ dep: deps.log4j, product: 'Log4j', productSlug: 'log4j', cycle: '2.14', status: 'eol', eol: '2021-12-01', latest: '2.24.3', via: 'group-artifact', viaKey: 'org.apache.logging.log4j:log4j-core' }] : [];
	return { cveMatches, devCveMatches: [], embeddedMatches: [], retireMatches: [], eolResults, obsoleteResults: [], outdatedResults: [], licenseResults: null, excludedDirs: [],
		resolvedDeps: new Map(Object.values(deps).map(d => [d.coordKey, d])), warnings: [],
		parsedManifests: [{ path: `${SRC}/pom.xml`, ecosystemType: 'maven' }, { path: `${SRC}/web/package.json`, ecosystemType: 'npm' }],
		projectInfo: { name, src: SRC, generatedAt: GENERATED, toolVersion: '1.6.0', provenance: { mode, dataSources: [{ label: 'OSV', status: mode === 'offline' ? 'cached' : 'completed', asOf: '2026-12-20T06:00:00Z', detail: '4 queries' }] } },
		toolVersion: '1.6.0', locale: 'en' };
}

// ---------------------------------------------------------------- 10. offline scan

function offlinePayload() {
	const p = smallProject([['log4j', 'CVE-2021-44228', 'CRITICAL', { kev: true, kevDueDate: '2021-12-24', kevName: 'EVIDENCE_KEV_LOG4J' }], ['lodash', 'CVE-2019-10744', 'MEDIUM']], { name: 'shop-offline', mode: 'offline' });
	p.projectInfo.provenance.dataSources.push({ label: 'NIST NVD', status: 'cached', asOf: '2026-12-01T00:00:00Z', detail: 'EVIDENCE_OFFLINE_NVD 12 cached records' }, { label: 'CISA KEV', status: 'cached', asOf: '2026-12-02T00:00:00Z', detail: 'catalog 2026.12.02' });
	p.projectInfo.provenance.freshnessNotices = [{ source: 'osv', at: '2026-12-20T06:00:00Z', message: 'osv: cached data from 2026-12-20T06:00:00Z was used.' }];
	p.warnings.push({ type: 'source-stale', message: 'nvd: cached data from 2026-12-01T00:00:00Z was used.' });
	p.projectInfo.cveDataDate = '2026-12-01';
	return p;
}

// ---------------------------------------------------------------- 11. incomplete scan

async function incompletePayload(work) {
	const scan = req('artifacts/scan'), cacheDir = path.join(work, 'incomplete-cache');
	const good = path.join(work, 'incomplete-a'), missing = path.join(work, 'incomplete-b');
	write(good, 'etc/os-release', 'ID=debian\nVERSION_ID=12\n');
	write(good, 'var/lib/dpkg/status', dpkg('zlib1g', '1:1.2.13.dfsg-1', 'zlib', '1:1.2.13.dfsg-1'));
	write(missing, 'etc/os-release', 'ID=alpine\nVERSION_ID=3.20.0\n');
	write(missing, 'lib/apk/db/installed', 'P:zlib\nV:1.3.1-r0\nA:x86_64\no:zlib\n');
	await req('system-inventory').importSystemAdvisories([systemRecord('DEBIAN-CVE-2023-45853', 'CVE-2023-45853', 'Debian:12', 'zlib', null, { purl: 'pkg:deb/debian/zlib?arch=source', severity: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' })],
		{ distribution: { id: 'debian', versionId: '12' }, cacheDir, complete: true });
	const targets = [...await scan.acquireInventories(good, { offline: true }), ...await scan.acquireInventories(missing, { offline: true })];
	asImage(targets[0], { reference: 'registry.example/base:12', digit: '4' });
	asImage(targets[1], { reference: 'registry.example/edge:3.20', digit: '5' });
	seedCoverage(cacheDir, [targets[0]]);
	// No advisory snapshot for Alpine 3.20: the assessment of the second image fails, the report is incomplete.
	const result = await scan.assessInventories(targets, SYSTEM_OPTIONS(cacheDir));
	return systemPayload(result, 'two images, one unassessed');
}

// ---------------------------------------------------------------- 12. baseline and changes; 13. watch delta

function withDiff(baseline, current) {
	const { buildFindings } = req('reports/json-export');
	const { diffFindings, summarizeDiff } = req('findings/diff');
	const dd = diffFindings(buildFindings(baseline), buildFindings(current));
	return { ...current, diff: { ...dd, summary: summarizeDiff(dd) } };
}
function changesPair() {
	const baselinePayload = smallProject([['log4j', 'CVE-2021-44228', 'CRITICAL'], ['lodash', 'CVE-2019-10744', 'MEDIUM'], ['jackson', 'CVE-2020-36518', 'HIGH']], { name: 'shop' });
	baselinePayload.projectInfo.generatedAt = '2026-11-21T09:00:00.000Z';
	const current = smallProject([['log4j', 'CVE-2021-44228', 'CRITICAL'], ['lodash', 'CVE-2019-10744', 'MEDIUM'], ['minimist', 'CVE-2021-44906', 'CRITICAL', { fixVersion: '1.2.6' }]], { name: 'shop', eol: true });
	return { baselinePayload, payload: withDiff(baselinePayload, current) };
}
function watchDeltaPair() {
	// Same project, two checks: one finding new, one rated higher, one resolved, one unchanged.
	const baselinePayload = smallProject([['log4j', 'CVE-2021-44228', 'HIGH', { fixVersion: null }], ['lodash', 'CVE-2019-10744', 'MEDIUM'], ['jackson', 'CVE-2020-36518', 'HIGH']], { name: 'shop-watch' });
	baselinePayload.projectInfo.generatedAt = '2026-12-20T09:00:00.000Z';
	const payload = smallProject([['log4j', 'CVE-2021-44228', 'CRITICAL', { fixVersion: '2.17.1', kev: true }], ['lodash', 'CVE-2019-10744', 'MEDIUM'], ['minimist', 'CVE-2021-44906', 'CRITICAL', { fixVersion: '1.2.6' }]], { name: 'shop-watch', eol: true });
	return { baselinePayload, payload };
}

// ---------------------------------------------------------------- the corpus

const BUILDERS = [
	{ name: 'source-multi', kind: 'source', describe: 'Multi-ecosystem source scan: Maven (BOM, parent, transitive chains, embedded JAR), npm, Composer, PyPI, NuGet; prod, dev, CPE-filtered, malicious; licences, EOL, obsolete, outdated, binaries, vendored JS, certificates, hidden text, failures and limits, provenance', build: () => sourcePayload() },
	{ name: 'cms-sites', kind: 'cms', describe: 'WordPress and Drupal instances of the fixtures: core, private plugin and module, theme, composer libraries by owner, CMS source coverage', build: cmsPayload },
	{ name: 'debian-image', kind: 'image', describe: 'Debian 12 image: dpkg packages with source packages, urgency, upstream, a no-DSA status, historical evidence, observations, PHP product, global npm, image update', build: debianImagePayload },
	{ name: 'alpine-go-image', kind: 'image', describe: 'Alpine 3.19 image with a Go binary: APK packages and Go standard library findings', build: alpineGoImagePayload },
	{ name: 'rpm-image', kind: 'image', describe: 'CBL-Mariner 2.0 image: RPM packages, OSV records and Microsoft OVAL statements, a stated-unfixed finding', build: rpmImagePayload },
	{ name: 'linux-host', kind: 'host', describe: 'Linux host inventory (system collect): packages, an npm application, a WordPress instance, a PHP runtime', build: hostPayload },
	{ name: 'windows', kind: 'windows', describe: 'Windows Server 2019 from registry hives: missing cumulative updates from MSRC guides, registry programs', build: windowsPayload },
	{ name: 'android', kind: 'android', describe: 'Android 14 root: security patch level against the bulletins, APK applications', build: androidPayload },
	{ name: 'sbom', kind: 'sbom', describe: 'Publisher CycloneDX SBOM with Go PURL subpaths', build: sbomPayload },
	{ name: 'offline', kind: 'offline', describe: 'Offline source scan: saved data, freshness notices, cached sources', build: () => offlinePayload() },
	{ name: 'incomplete', kind: 'incomplete', describe: 'Two images, the second without any advisory snapshot: a failure, report incomplete', build: incompletePayload },
	{ name: 'changes', kind: 'changes', describe: 'Source scan against a baseline: one new, one resolved, unchanged (payload.diff)', build: () => changesPair() },
	{ name: 'watch-delta', kind: 'delta', describe: 'Two checks of a watched project: new, worse, resolved, unchanged findings', build: () => watchDeltaPair() },
];

async function buildCorpus({ only } = {}) {
	const work = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-report-corpus-'));
	const cleanup = () => { try { require(path.join(LIB, 'cache/db')).closeCacheDbs(); } catch { /* nothing open */ } fs.rmSync(work, { recursive: true, force: true }); };
	const entries = [];
	try {
		for (const b of BUILDERS) {
			if (only && !only.includes(b.name) && !only.includes(b.kind)) continue;
			const built = await b.build(work);
			const pair = built && built.payload && built.baselinePayload;
			entries.push({ name: b.name, kind: b.kind, describe: b.describe, payload: pair ? built.payload : built, ...(pair ? { baselinePayload: built.baselinePayload } : {}) });
		}
	} catch (error) { cleanup(); throw error; }
	return { entries, cleanup };
}

/**
 * The payload of findings.json for a corpus entry. The CLI hands the HTML report its findings split
 * (production `cveMatches`, `devCveMatches`, `embeddedMatches`) and the JSON export all of them in
 * `cveMatches` (vigievuln.js, writeReports and writeFindings); a system scan gives both the same.
 */
function findingsPayload(payload) {
	return { ...payload, cveMatches: [...(payload.cveMatches || []), ...(payload.devCveMatches || []), ...(payload.embeddedMatches || [])] };
}

module.exports = { buildCorpus, findingsPayload, BUILDERS: BUILDERS.map(({ name, kind, describe }) => ({ name, kind, describe })) };
