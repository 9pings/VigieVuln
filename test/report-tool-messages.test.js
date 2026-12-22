'use strict';
// The tool's own sentences recorded in English in the scan data are shown in the report's
// language; one incomplete check is one chapter-0 entry; counts decide the wording.
const test = require('node:test'), assert = require('node:assert/strict');
const {MESSAGES, localizeMessage, coverageLabel, clause} = require('../lib/reports/tool-messages');
const {CATALOG} = require('../lib/reports/i18n');
const {foldCheckWarnings, groupReportWarnings} = require('../lib/reports/notices');
const {generateHtmlReport} = require('../lib/reports/cve-report');

test('every tool sentence has a French wording that keeps its placeholders', () => {
	for (const key of MESSAGES) {
		const fr = CATALOG.fr[key];
		assert.ok(fr, `no French wording: ${key}`);
		for (const form of Array.isArray(fr) ? fr : [fr]) {
			for (const [name] of key.matchAll(/\{\w+\}/g)) assert.ok(form.includes(name), `${name} lost in: ${form}`);
			assert.notEqual(form, key);
		}
	}
});

test('recorded sentences, alone or combined, are translated; anything else is left as written', () => {
	const fr = text => localizeMessage(text, 'fr');
	assert.equal(fr('Feed freshness is not established'), 'La fraîcheur du flux n’est pas établie');
	assert.equal(fr('Observed feed interval 2020-07-01 through 2026-11-05; bulletin reconciliation and current completeness are not established.'),
		'Intervalle du flux observé du 2020-07-01 au 2026-11-05\u202f; le rapprochement avec les bulletins et l’exhaustivité actuelle du flux ne sont pas établis.');
	// A head the producer already localised stays; the clause after the colon reads as one.
	assert.equal(fr('Les mises à jour de sécurité Windows sont évaluées incomplètement : MSRC assessment reached the requested maximum of 36 documents while still finding missing fixes; the missing-update list is a lower bound.'),
		'Les mises à jour de sécurité Windows sont évaluées incomplètement\u00a0: l’évaluation MSRC a atteint la limite demandée de 36 documents alors qu’elle trouvait encore des correctifs manquants\u202f; la liste des mises à jour manquantes est un minimum.');
	// Counts pick the French number, and a loose placeholder never swallows a neighbour.
	assert.equal(fr('468 of 468 CVEs consulted; 449 enriched; 38 stale'), '468 CVE consultées sur 468\u202f; 449 enrichies\u202f; 38 périmées');
	assert.equal(fr('1 of 1 CVEs consulted; 1 enriched'), '1 CVE consultée sur 1\u202f; 1 enrichie');
	assert.equal(fr('26 EUVD detail request(s) failed: EUVD detail: source request failed (HTTP 403); ENISA EUVD already unreachable this run (HTTP 403) (--no-euvd to scan without it)'),
		'26 requêtes de détail EUVD ont échoué\u00a0: EUVD detail\u00a0: échec de la requête à la source (HTTP 403)\u202f; ENISA EUVD déjà injoignable pendant cette exécution (HTTP 403) (--no-euvd pour analyser sans cette source)');
	// Two reasons recorded as sentences joined by "; " read as two sentences in both languages.
	const joined = 'MSRC assessment reached the requested maximum of 2 documents; the missing-update list is a lower bound.; Some guides or servicing branches could not be assessed completely.';
	assert.equal(localizeMessage(joined, 'en'), 'MSRC assessment reached the requested maximum of 2 documents; the missing-update list is a lower bound. Some guides or servicing branches could not be assessed completely.');
	assert.equal(fr(joined), 'L’évaluation MSRC a atteint la limite demandée de 2 documents\u202f; la liste des mises à jour manquantes est un minimum. Certains guides ou branches de maintenance n’ont pas pu être évalués entièrement.');
	// A part nobody wrote here stays as written; the rest is still translated.
	assert.equal(fr('proxy said no; Feed freshness is not established'), 'proxy said no\u202f; La fraîcheur du flux n’est pas établie');
	// Advisory text and English reports are untouched.
	const advisory = 'In Foo, there is a possible out of bounds write. Feed freshness is not established';
	assert.equal(fr(advisory), advisory);
	assert.equal(localizeMessage('Feed freshness is not established', 'en'), 'Feed freshness is not established');
	assert.equal(localizeMessage('Note: Declared system patch level 2025-05-05 is below the fixing level 2025-06-01.', 'fr', {wholeOnly: true}),
		'Note: Declared system patch level 2025-05-05 is below the fixing level 2025-06-01.', 'a description is translated only when VigieVuln wrote all of it');
	assert.equal(localizeMessage('Declared system patch level 2025-05-05 is below the fixing level 2025-06-01.', 'fr', {wholeOnly: true}),
		'Le niveau de correctif système déclaré, 2025-05-05, est antérieur au niveau de correction 2025-06-01.');
	assert.equal(coverageLabel('result', 'no-candidate', 'fr'), 'aucun candidat');
	assert.equal(coverageLabel('result', 'no-candidate', 'en'), 'no candidate');
	assert.equal(coverageLabel('result', 'something-new', 'fr'), 'something-new');
	assert.equal(clause('La fraîcheur du flux n’est pas établie'), 'la fraîcheur du flux n’est pas établie.');
	assert.equal(clause('MSRC lists a security update without a comparable fixed build.'), 'MSRC lists a security update without a comparable fixed build.');
});

// The warnings an Android image scan recorded (system target, see the scan reports of 2026-12-15).
const target = 'rootfs-inventory:sha256:ef6f';
const assessor = (reason, message) => ({artifactTargetId: target, type: 'dependency-coverage', capability: 'advisories', reason, source: 'android-security-updates', message, reliabilityFailure: true});
const generic = (collector, reason, capability) => ({artifactTargetId: target, type: 'scan-reliability', reliabilityFailure: true, message: `${collector}: ${reason} (${capability}).`});
const ANDROID = [
	assessor('android-security-updates', 'Feed freshness is not established'),
	assessor('android-vendor', 'Vendor and SoC applicability and vendor bulletin fixes are not assessed.'),
	{artifactTargetId: target, type: 'dependency-coverage', capability: 'inventory', message: 'android-partitions: Only supplied files are observed; partition completeness, slot coherence and active device state are not established.; coverage is incomplete.'},
	generic('android-partitions', 'Only supplied files are observed; partition completeness, slot coherence and active device state are not established.', 'inventory'),
	generic('android-app-state', 'APK files are observed software; installation, enabled/active state, users, split/signature coherence and embedded libraries are not established.', 'inventory'),
	generic('android-security-updates', 'Feed freshness is not established', 'advisories'),
	generic('android-vendor', 'Vendor and SoC applicability and vendor bulletin fixes are not assessed.', 'advisories'),
	generic('android-applications', 'APK identities are inventoried; application vulnerabilities and embedded libraries are not assessed by the Android feed.', 'advisories'),
];

test('one incomplete check is one entry that names the check and its capability and keeps every detail', () => {
	const folded = foldCheckWarnings(ANDROID);
	assert.deepEqual(folded.map(w => [w.collector, w.capability]), [
		['android-security-updates', 'advisories'], ['android-vendor', 'advisories'], ['android-partitions', 'inventory'],
		['android-app-state', 'inventory'], ['android-applications', 'advisories']]);
	assert.ok(folded.every(w => w.reliabilityFailure === true), 'a blocking gap stays blocking');
	assert.equal(folded[0].type, 'dependency-coverage', 'the assessor’s own warning is the one kept');
	assert.equal(folded[0].message, 'Feed freshness is not established');
	assert.equal(folded[2].message, 'Only supplied files are observed; partition completeness, slot coherence and active device state are not established.');
	assert.deepEqual(foldCheckWarnings(folded), folded, 'folding twice changes nothing');
	assert.deepEqual(groupReportWarnings(groupReportWarnings(ANDROID)), groupReportWarnings(ANDROID));
	// Two different details of one check are both kept; another target's check stays apart.
	const other = foldCheckWarnings([assessor('android-kernel', 'First detail.'), generic('android-kernel', 'Second detail', 'advisories'),
		{...generic('android-kernel', 'First detail.', 'advisories'), artifactTargetId: 'other'}]);
	assert.equal(other.length, 2);
	assert.deepEqual(other[0].details, ['First detail.', 'Second detail']);
	assert.equal(other[0].message, 'First detail. Second detail.');
	// Warnings that name no check are left alone.
	const plain = {type: 'source-unavailable', source: 'osv', message: 'HTTP 503'};
	assert.deepEqual(foldCheckWarnings([plain]), [plain]);
});

test('chapter 0 counts folded failures only; the limits an older scan recorded read as what was assessed, under words, not a type code', () => {
	const artifacts = [{id: target, kind: 'rootfs', distribution: {id: 'android', name: 'Android'}, metadata: {source: 'system.img', systemApplications: {applications: [], inventory: [], relations: []}}, coverage: [], components: []}];
	for (const locale of ['en', 'fr']) {
		const html = generateHtmlReport({cveMatches: [], projectInfo: {name: 'fixture', artifacts}, warnings: [...ANDROID, {type: 'go-coverage', message: 'Go module graph incomplete.'}], locale});
		const chapter = html.slice(html.indexOf('id="ch0"'), html.indexOf('</details>', html.indexOf('class="warnings warnings-chapter"')));
		// The feed whose freshness is not established is the one failure; the partitions, the
		// applications, the vendor scope and the Go graph are limits (lib/scan/reliability.js).
		assert.match(chapter, locale === "en" ? /Warnings & scan-completeness \(1\)/ : /Avertissements et complétude du scan \(1\)/);
		assert.match(html, locale === 'en' ? /<strong>1<\/strong> scan alert\b/ : /<strong>1<\/strong> alerte du scan\b/);
		const heads = [...html.matchAll(/<div class="warn-head">([\s\S]*?)<\/div>/g)].map(m => m[1].replace(/<[^>]+>/g, '').trim());
		assert.equal(heads.length, 6);
		assert.ok(heads.every(h => !/dependency-coverage|scan-reliability|go-coverage/.test(h)), heads.join(' | '));
		assert.deepEqual(heads.filter(h => h.startsWith('⚠️')), [locale === 'en' ? '⚠️ Incomplete advisory coverage · android-security-updates' : '⚠️ Couverture des avis incomplète · android-security-updates']);
		assert.equal(heads.filter(h => h === (locale === 'en' ? 'ℹ️ Inventory scope' : 'ℹ️ Périmètre de l’inventaire')).length, 2);
		assert.equal(heads.filter(h => h === (locale === 'en' ? 'ℹ️ Advisory scope' : 'ℹ️ Périmètre des avis')).length, 2);
	}
});

test('the summary says one component, one finding, without "1 … plural"', () => {
	const dep = {ecosystem: 'maven', groupId: 'g', artifactId: 'a', version: '1.0', scope: 'compile', manifestPaths: ['/p/pom.xml']};
	const match = (id, artifactId = 'a') => ({dep: {...dep, artifactId}, cve: {id, severity: 'CRITICAL', score: 9.8, description: 'd', cwes: ['CWE-502']}});
	const render = (matches, locale) => generateHtmlReport({cveMatches: matches, eolResults: [], obsoleteResults: [], outdatedResults: [],
		resolvedDeps: new Map(matches.map(m => [m.dep.artifactId, m.dep])), projectInfo: {name: 'demo', src: '/p'}, locale});
	const one = {en: render([match('CVE-2099-1')], 'en'), fr: render([match('CVE-2099-1')], 'fr')};
	assert.match(one.en, /<div class="exec-meta">1 dependency scanned<\/div>/);
	assert.match(one.en, /Most critical · direct production dependency/);
	assert.match(one.fr, /<div class="exec-meta">1 dépendance analysée<\/div>/);
	assert.match(one.fr, /La plus critique · dépendance de production directe/);
	assert.match(one.fr, /Version candidate pour cet avis|CWE-502/);
	for (const html of Object.values(one)) assert.doesNotMatch(html, /Top 1 |Les 1 |1 dependencies|1 dépendances/);
	const two = {en: render([match('CVE-2099-1'), match('CVE-2099-2', 'b')], 'en'), fr: render([match('CVE-2099-1'), match('CVE-2099-2', 'b')], 'fr')};
	assert.match(two.en, /2 dependencies scanned/); assert.match(two.en, /Top 2 most critical · direct production dependencies/);
	assert.match(two.fr, /2 dépendances analysées/); assert.match(two.fr, /Les 2 plus critiques · dépendances de production directes/);
	// The copied sentence: no padded parentheses, and French spacing only in French.
	assert.match(one.en, /is vulnerable to &quot;CWE-502: Deserialization of Untrusted Data&quot; \(CRITICAL\)/);
	assert.match(one.fr, /est vulnérable à «\u00a0CWE-502\u00a0: Désérialisation de données non fiables\u00a0» \(CRITICAL\)/);
});

test('the HTML report carries its icon inline, so it stays a single self-contained file', () => {
	const html = generateHtmlReport({cveMatches: [], projectInfo: {name: 'demo'}, locale: 'en'});
	const m = /<link rel="icon" type="image\/png" href="data:image\/png;base64,([A-Za-z0-9+/=]+)">/.exec(html);
	assert.ok(m, 'an inline icon');
	const png = Buffer.from(m[1], 'base64');
	assert.equal(png.subarray(1, 4).toString(), 'PNG');
	assert.ok(png.length < 4096, 'small enough to inline');
});

// Sentences recorded by real scans (the report design study, December 2026) that French reports showed in
// English: each now has its French template; the values (counts, names, paths, dates) are kept as written.
const RECORDED = [
	['GCVE index is older than the advisory query TTL or lacks a source timestamp; advisory coverage may be outdated.',
		'L’index GCVE est plus ancien que la durée de validité des requêtes d’avis, ou n’indique pas la date de sa source\u202f; la couverture des avis peut être dépassée.'],
	['NVD: some native affected entries have unverified package identities or version applicability; those candidates were not reported and coverage is incomplete.',
		'NVD\u00a0: certaines entrées natives concernées ont une identité de paquet ou une applicabilité de version non vérifiée\u202f; ces candidats n’ont pas été signalés et la couverture est incomplète.'],
	['Some advisory candidates have insufficient product identity or version evidence to establish applicability; they were not reported as findings.',
		'Certains avis candidats n’établissent pas assez l’identité du produit ou la version pour juger de leur applicabilité\u202f; ils n’ont pas été signalés comme vulnérabilités.'],
	['3 coordinate(s) absent from all configured registries (maven, npm) — possibly private/internal, removed, or incorrect coordinates. This does not exclude them from CVE matching against available data; coverage is not guaranteed. Audit internal packages against your internal feed. Only definitive 404/410 answers from every configured registry count; timeouts and errors leave presence unknown.',
		'3 coordonnées absentes de tous les registres configurés (maven, npm) — peut-être privées ou internes, retirées ou erronées. Elles restent rapprochées des CVE avec les données disponibles\u202f; la couverture n’est pas garantie. Vérifiez les paquets internes avec votre propre source d’avis. Seules comptent les réponses 404/410 définitives de chaque registre configuré\u202f; un délai dépassé ou une erreur laisse la présence inconnue.'],
	['EUVD-DETAILS: 85 of 89 CVEs consulted; 85 enriched; 4 unavailable', 'EUVD-DETAILS\u00a0: 85 CVE consultées sur 89\u202f; 85 enrichies\u202f; 4 indisponibles'],
	['Debian GNU/Linux 11 (bullseye) reached end of life on 2026-08-31: its security tracker no longer records fixes, so vulnerabilities published since then are not reported for its packages.',
		'Debian GNU/Linux 11 (bullseye) est en fin de vie depuis le 2026-08-31\u00a0: son suivi de sécurité n’enregistre plus de correctifs, les vulnérabilités publiées depuis ne sont donc pas signalées pour ses paquets.'],
	['Partial source coverage: 6 GNA source(s) not collected; 490 source records lack explicit package coordinates. These records are not necessarily relevant to this project.', null],
	['5 advisory package/version comparison(s) remain undecidable with the available data; no affected or unaffected verdict is inferred.',
		'5 comparaisons paquet/version d’avis restent indécidables avec les données disponibles\u202f; aucun verdict «\u00a0concerné\u00a0» ou «\u00a0non concerné\u00a0» n’en est déduit.'],
	['1 advisory package/version comparison(s) remain undecidable with the available data; no affected or unaffected verdict is inferred.',
		'1 comparaison paquet/version d’un avis reste indécidable avec les données disponibles\u202f; aucun verdict «\u00a0concerné\u00a0» ou «\u00a0non concerné\u00a0» n’en est déduit.'],
	['freexian-tracker: partial; coverage is incomplete.', 'freexian-tracker\u00a0: partiel\u202f; la couverture est incomplète.'],
	['cveproject: The offline auditor cache contains no cveproject snapshot or verified lookup for the selected packages..',
		'cveproject\u00a0: le cache hors ligne de l’auditeur ne contient ni instantané cveproject ni consultation vérifiée pour les paquets sélectionnés.'],
	['wordpress:site: wp-admin/index.php differs from the official WordPress 6.6.2 distribution reference', null],
	['wordpress:site: 3005 file(s) are listed in the official WordPress 6.6.2 distribution reference but absent from the scanned tree; the report lists the first 100',
		'wordpress:site\u00a0: 3005 fichiers figurent dans la référence officielle de la distribution WordPress 6.6.2 mais sont absents de l’arborescence analysée\u202f; le rapport liste les 100 premiers'],
	['1 software folder (3 native files, including 2 declaring Microsoft Windows Operating System outside system directories) has no supported package/version identity for advisory queries.',
		'1 dossier de logiciel (3 fichiers natifs, dont 2 déclarant Microsoft Windows Operating System hors des répertoires système) n’a pas d’identité paquet/version exploitable pour interroger les avis.'],
	['shared store: partial; stale', 'base partagée\u00a0: partielle\u202f; périmée'],
	['4572 cached records', '4572 fiches en cache'],
	['323 cached packages', '323 paquets en cache'],
	['No registry image reference is available; update the image or its affected package or binary.', null],
	['Registry tag ordering does not establish that any vulnerability is fixed.', null],
	['package.json without lockfile — best-effort: 1 pinned dep(s) scanned, 2 range(s) skipped (run "npm install" or "yarn install" for full coverage)', null],
	['Composer dependency chains unavailable for 1 package(s): composer.json is missing or unreadable; existing scopes are retained, not evidence of direct dependencies.', null],
	['1 package(s): direct/transitive relation or root chain unavailable; existing scopes retained.', null],
	['No cached Packagist advisory data was available for 1 Composer package(s): vendor/vulnerable-lib. Their Packagist advisory coverage is unknown.',
		'Aucune donnée d’avis Packagist en cache pour 1 paquet Composer\u00a0: vendor/vulnerable-lib. Sa couverture d’avis Packagist est inconnue.'],
	['OSV: offline coverage is incomplete for 1 Packagist package/version(s) without a verified consultation (vendor/vulnerable-lib@1.0.0). Available advisory ranges were still matched; no finding does not prove those versions clean.', null],
	['FIRST EPSS queries for 1 distinct CVE(s) are absent from the auditor cache.', 'La requête FIRST EPSS de 1 CVE distincte est absente du cache de l’auditeur.'],
	['The advisories used for this assessment contain no description for 48 CVE(s).', 'Les avis utilisés pour cette évaluation ne contiennent aucune description pour 48 CVE.'],
	['/usr/share/java/libintl-0.21.jar is covered by its installed OS package gettext-base@0.21-4; no independent Maven identity is declared.',
		'/usr/share/java/libintl-0.21.jar est couvert par son paquet système installé gettext-base@0.21-4\u202f; aucune identité Maven indépendante n’est déclarée.'],
	...['Available native npm records were assessed; this dataset does not certify an exhaustive catalogue.', 'Available advisory data does not establish whether this version is affected.',
		'Consulted Alpine tracker rules for the installed source versions.', 'Current unqualified tracker notes are observations; their applicability to an unsupported release is not established.',
		'Derived locally from CVE identifiers', 'Distribution OSV ranges do not establish applicability for packages declaring another vendor.',
		'Historical release evidence ends at the snapshot; later vulnerabilities remain unassessed.', 'Historical release snapshot is unavailable or outdated.',
		'No comparable tag with verified image platform is available in the registry observation.', 'No matching indeterminate release assessments.',
		'Only published ELA fixes are covered; absence of an ELA is not a clean verdict.', 'Prepared advisory records checked', 'Selected package identities checked',
		'Release has not reached its historical cutoff.', 'Release has not reached its support cutoff.', 'Some CPE configuration conditions could not be established.',
		'Some CVE record version statements could not be evaluated for this version.', 'Using the prepared image digest and inventory offline; the registry tag is not re-resolved in this mode.',
		'Version applicability is assessed from vendor declarations; runtime configuration and package signature remain unverified.', 'No usable source record for 1 CVE(s).',
		'contradictory affected statuses', 'version semantics unknown'].map(s => [s, null]),
];
// English words of the tool's sentences; the data values of RECORDED hold none of them.
const ENGLISH = /\b(?:the|is|are|was|were|not|no|of|for|with|from|has|have|could|available|unavailable|records?|coverage|established?|checked|cached|consulted|stale)\b/;

test('the sentences real scans recorded in English read in French in a French report, values as written', () => {
	for (const [en, expected] of RECORDED) {
		const fr = localizeMessage(en, 'fr');
		if (expected) assert.equal(fr, expected);
		assert.notEqual(fr, en, en);
		assert.doesNotMatch(fr.replace(/WordPress|Microsoft Windows Operating System|EUVD-DETAILS|freexian-tracker|cveproject|wordpress:site|vendor\/vulnerable-lib@1\.0\.0/g, ''), ENGLISH, `${en}\n→ ${fr}`);
		assert.equal(localizeMessage(en, 'en'), en, 'the English report shows what was recorded');
	}
});

test('both reports show those sentences in French: the new report through its table, the previous one through its catalogue', () => {
	const {frenchTexts} = require('../lib/reports/html/messages');
	const sentences = RECORDED.map(([en]) => en);
	const table = frenchTexts({ scans: [{ limits: sentences.map(message => ({ message })) }] });
	for (const en of sentences) assert.ok(table[en] && table[en] !== en, `new report: ${en}`);
	const warnings = sentences.map(message => ({type: 'source-stale', severity: 'info', message}));
	const provenance = {dataSources: [{id: 'nvd', label: 'NVD', status: 'cached', asOf: null, detail: '4572 cached records'}, {id: 'osv', label: 'OSV', status: 'cached', asOf: null, detail: 'shared store: partial; stale'}],
		sourceLimitations: [{source: 'GCVE', message: 'Partial source coverage: 6 GNA source(s) not collected; 490 source records lack explicit package coordinates. These records are not necessarily relevant to this project.'},
			{source: 'CVEProject', message: 'Some advisory candidates have insufficient product identity or version evidence to establish applicability; they were not reported as findings.'}],
		notices: [{type: 'source-stale', message: 'GCVE index is older than the advisory query TTL or lacks a source timestamp; advisory coverage may be outdated.'}]};
	const fr = generateHtmlReport({cveMatches: [], projectInfo: {name: 'fixture', provenance}, warnings, locale: 'fr'});
	for (const english of ['GCVE index is older', 'coordinate(s) absent from all configured', 'Partial source coverage', 'insufficient product identity', 'cached records', 'shared store', 'reached end of life'])
		assert.ok(!fr.includes(english), `previous report shows "${english}" in French`);
	assert.ok(fr.includes('Couverture partielle') || fr.includes('couverture partielle'), 'the GCVE source note');
	assert.ok(fr.includes('4572 fiches en cache'));
	const en = generateHtmlReport({cveMatches: [], projectInfo: {name: 'fixture', provenance}, warnings, locale: 'en'});
	assert.ok(en.includes('GCVE index is older than the advisory query TTL'), 'the English report is unchanged');
});
