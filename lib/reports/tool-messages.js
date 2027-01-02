'use strict';
/**
 * lib/reports/tool-messages.js — the tool's own sentences that scan data records in English
 * (coverage reasons, provider diagnostics, the description VigieVuln writes for an Android
 * patch-level finding), translated where a report displays them.
 *
 * Scan data is export data: findings.json and the coverage records keep the sentence the
 * scanner wrote, whatever --lang. The report is chrome, and a French report must not show an
 * English sentence the tool wrote itself. Advisory texts never pass through here: only the
 * sentences listed below, which VigieVuln writes, are recognised; anything else comes back
 * unchanged.
 *
 * A sentence carrying a value is listed as a template ({placeholders}, the same keys as the
 * catalogue in i18n.js). A {reason} or {reasons} value is itself a tool message and is
 * translated in turn. A message built from several of these ("a; b", "Prefix: a") is
 * translated part by part.
 */
const {makeT, normaliseLocale} = require('./i18n');

// Every entry needs a French wording in i18n.js (test/i18n.test.js checks both directions).
const MESSAGES = [
	// What an end-of-life entry says of its branch (lib/maintenance/outdated.js).
	"The {cycle} branch ended at {latest}.",
	// What the exposure rules set aside (lib/findings/exposure.js) and the optional EUVD details (lib/reports/model).
	"{kernels} older kernel image(s) installed, not running, and {companions} package(s) of their releases (headers, modules, kbuild): none of their vulnerabilities is counted ({n} occurrence(s)). Remove them: {names}.",
	"{kernels} older kernel image(s) installed, not running: none of their vulnerabilities is counted ({n} occurrence(s)). Remove them: {names}.",
	"{n} package(s) from another origin (backports, third-party repositories): the distribution's records do not decide their versions; upstream ranges checked where available ({m} occurrence(s) set aside).",
	"{n} CVE(s) the distribution rates without security impact (\"unimportant\", \"negligible\") are not counted ({m} occurrence(s)); --include-minor shows them. A CVE with a published fix, or known to be exploited (KEV), is always counted.",
	"{n} CVE(s) the distribution rates without security impact (\"unimportant\", \"negligible\") are not counted ({m} occurrence(s)); --include-minor shows them. A CVE with a published fix is always counted; known exploitation (KEV) was not checked in this run.",
	"Kernel image installed beside the one that runs: no exposure while it does not run (remove it).",
	"{n} kernel image(s) newer than the running one installed ({names}): the next reboot loads the newest; their vulnerabilities are counted.",
	"From another archive ({origin}): the upstream ranges of the CVE do not include version {version}.",
	"From another archive ({origin}): the distribution's record does not decide this version and no upstream range does.",
	"{source} rates it \"{rating}\": no security impact for the distribution (shown with --include-minor).",
	"Rated \"{rating}\": no security impact for the distribution (shown with --include-minor).",
	"EUVD details are an optional enrichment: {n} of the {total} counted CVEs have them; completeness does not depend on them.",
	"EUVD details are an optional enrichment, added where saved or available; completeness does not depend on them.",
	// Android security bulletins (lib/providers/android, lib/system-inventory/android, lib/codecs/android)
	'Feed freshness is not established',
	'No Android SDK feed available',
	'{n} feed record(s) rejected',
	'Relay feed is stale or its retrieval time is unavailable',
	'Vendor and SoC applicability and vendor bulletin fixes are not assessed.',
	"{n} package/version(s) could not be assessed: no advisory source can be asked about them (unknown version or identity)",
	"{n} package/version(s) were assessed against one source because the scan options exclude the other",
	"each is listed with the reason.",
	"Version not established by the input: no advisory source can be asked about it.",
	"OSV is excluded by the scan options or the source profile; assessed against the other advisory source.",
	"Packaged by another vendor than the distribution: the distribution's advisories do not apply to it.",
	"No identity an advisory source knows (see the C/C++ notice for this component).",
	"No identity an advisory source knows.",
	"No advisory source covers this ecosystem.",
	"Inventory read from the supplied partitions ({partitions}); partitions not supplied, slots and the device's active state are not established.",
	"{n} module(s) (APEX): the applications inside them are not listed.",
	"Partitions not read (no installed software, or user data): {names}.",
	"Images not read, because another image holds the same partition: {names}.",
	"ZIP archives of the input not read: {names}.",
	"{n} link(s) to application files were not followed.",
	"Both slots hold a system: each one is assessed. Which one is active is not established.",
	"Partition {name} was not read: {reason}",
	"{name} filesystem is not supported",
	"no known filesystem",
	"EROFS with unknown features ({name}) is not supported",
	"EROFS with {name} is not supported",
	"Damaged OTA payload.bin: {reason}",
	"Image data out of bounds (truncated or damaged image)",
	'Inventory read from the device properties; partition contents, patch bytes and active Mainline fixes are not read.',
	'Android security bulletins read up to {last} (SDK {n} feed of {date}, read from saved data).',
	'Android security bulletins read up to {last} (SDK {n} feed of {date}).',
	'Android security bulletins read up to {last} (SDK {n} feed, read from saved data).',
	'Android security bulletins read up to {last} (SDK {n} feed).',
	'Not covered by the Android security bulletins: vendor and SoC fixes; the kernel and its drivers beyond the system patch level; the active state of Mainline modules.',
	// Applications of an Android device (lib/artifacts/android-application-advisories.js)
	'Android applications: {n} of {total} checked against the CVE records of their publishers ({names}); the libraries embedded in applications are not assessed.',
	'Android applications: {n} of {total} checked against the CVE records of their publishers ({names}); the other {rest} and the libraries embedded in applications are not assessed.',
	'Android applications ({n} inventoried): none was checked against CVE records; their vulnerabilities and the libraries embedded in applications are not assessed.',
	"{names}: recognised by package name, no official store being established; the CVE records apply if the program is the publisher's.",
	'{names}: the CVE records of the publisher are read; those of the {engine} engine inside are not.',
	'{name}: {n} other CVE record(s) do not establish whether this version is affected; they are not counted.',
	'{name}: the version name "{version}" is not one its CVE records can be compared with; not assessed.',
	'{name}: the inventory holds no version name, only a version code; not assessed.',
	'Kernel/driver applicability and backports are not established by the system patch level.',
	'Active Mainline state and independent fixes are not assessed.',
	'Unsupported or uncertain Android release/SDK branch; stable Android 9 to 17 (SDK 28 to 37) are assessed.',
	'Missing, invalid, future or conflicting Android identity/patch evidence.',
	'Observed feed interval {first} through {last}; bulletin reconciliation and current completeness are not established.',
	'Comparison is limited to declared system patch coverage in the observed feed.',
	'Missing security-update coverage in the declared system patch level; this does not prove that the CVEs are exploitable or that individual backports are absent.',
	'Declared system patch level {declared} is below the fixing level {fixing}.',
	'Only supplied files are observed; partition completeness, slot coherence and active device state are not established.',
	'Device properties do not establish partition completeness, patch bytes or active Mainline fixes.',
	'Some APKs or directories could not be inventoried within the bounded scan.',
	'Factory module metadata only; payload, signatures and active versions are not verified.',
	'APK files are observed software; installation, enabled/active state, users, split/signature coherence and embedded libraries are not established.',
	'Compared by the exact SHA-256 of each file; no match means absent from the lists consulted, not harmless.',
	'Lists of known malicious applications not read: {lists}.',
	'The proxy in use does not serve these lists of known malicious applications yet: {lists}.',
	'{n} application(s) without a SHA-256 were not compared with the lists of known malicious applications.',
	'Applications outside the table of known products, and the libraries embedded in applications, are not assessed.',
	// Microsoft MSRC security update guides (lib/providers/msrc)
	'An exact Windows version including its update revision is required.',
	'MSRC lists a security update without a comparable fixed build.',
	'Consulted MSRC guides disagree about whether the fixing builds are installed.',
	'The installed version lies between fixes on different servicing branches.',
	'MSRC assessment reached the requested maximum of {maximum} documents while still finding missing fixes; the missing-update list is a lower bound.',
	'MSRC assessment reached the requested maximum of {maximum} documents; the missing-update list is a lower bound.',
	'MSRC knows Windows build family {family}, but the installation type or architecture does not identify one unambiguous product.',
	'No fixes for Windows build family {family} were found in the guides read; this may be an old or unsupported Windows version.',
	'Microsoft publishes no updates for {product} in the newest guides read; the last observed update is {build} ({date}).',
	'MSRC servicing branches or missing fixed builds leave {n} CVE assessment(s) indeterminate.',
	'Some guides or servicing branches could not be assessed completely.',
	// CVE record enrichment and source health (lib/findings/enrichment.js, lib/artifacts/enrichment.js,
	// lib/providers/request-failure.js, lib/scan/source-health.js)
	'NVD metadata unavailable for some eligible CVEs.',
	'NVD lookup failed: {reasons} ({n} CVE(s)).',
	'{n} of {total} CVEs consulted',
	'{n} enriched',
	'{n} unavailable',
	'{n} stale',
	'{n} EUVD detail request(s) failed: {reasons}',
	'{label} is not asked again during this scan: {reason}',
	'{label} refused the request (HTTP 403)',
	'source request failed (HTTP {status})',
	'proxy request failed (HTTP {status})',
	'proxy request budget exhausted (HTTP {status})',
	'{source} already unreachable this run ({cause}) ({flag} to scan without it)',
	'{source} already unreachable this run ({flag} to scan without it)',
	// Native files without a package identity (lib/artifacts/scan.js)
	'These files expose no supported package/version identity for advisory queries.',
	// Go standard library advisories and the functions of the binary (lib/providers/osv/go-functions.js)
	'Go standard library advisories matched by version but not reported, as the binary contains none of the functions they name (read from its Go function table): {n}.',
	// Source and inventory notes recorded by the scan (lib/artifacts, lib/advisories, lib/scan, lib/providers/osv,
	// lib/providers/wpvulnerability, lib/applications, lib/system-inventory)
	"Publisher advisory source excluded by configuration.",
	"NVD excluded by configuration.",
	"CVE list excluded by configuration.",
	"The offline auditor cache contains no {source} snapshot or verified lookup for the selected packages.",
	"Publisher inventory; component completeness and signature not verified.",
	"SBOM has no artifact subject digest; its association with this artifact is unverified.",
	"SBOM publisher identity and signatures were not verified.",
	"{n} native binary has no authenticated package/version identity.",
	"{n} native binaries have no authenticated package/version identity.",
	"Advisory discovery is incomplete for {n} package/version(s). Each requires OSV and another package advisory source.",
	"No offline system advisory snapshot for {ecosystem}",
	"{component} is private; public catalogues cannot establish its advisory coverage",
	"No cached WPVulnerability response for {query}",
	"saved consultations were used offline; oldest known collection {date}.",
	"saved consultations were used; oldest known collection {date}.",
	"saved consultations were used offline.",
	"saved consultations were used.",
	"cached data from {date} was used because the source could not refresh it.",
	"cached data from {date} was used (--reuse-cache).",
	"cached data from {date} was used.",
	"a second advisory source",
	"OSV + a second advisory source",
	// Scan warnings, source notes, coverage reasons and image update reasons the reports show (vigievuln.js,
	// lib/artifacts, lib/advisories, lib/codecs, lib/findings/cve-record-coverage.js, lib/images/update.js,
	// lib/providers/{alpine,debian,freexian,nginx,osv,wordpress}, lib/scan, lib/system-inventory)
	"GCVE index is older than the advisory query TTL or lacks a source timestamp; advisory coverage may be outdated.",
	"NVD: some native affected entries have unverified package identities or version applicability; those candidates were not reported and coverage is incomplete.",
	"Some advisory candidates have insufficient product identity or version evidence to establish applicability; they were not reported as findings.",
	"Available native npm records were assessed; this dataset does not certify an exhaustive catalogue.",
	"Available npm proxy records were assessed; the response does not certify an exhaustive, current catalogue.",
	"Partial source coverage: {missing} GNA source(s) not collected; {unindexed} source records lack explicit package coordinates. These records are not necessarily relevant to this project.",
	"NVD returned no record for {n} package-linked CVE(s) at the last consultation.",
	"{cve} designates the registry package {name}; this project resolves {name} from {resolved}, another artifact of the same name. The malicious-package advisory was not applied.",
	"{n} coordinate(s) absent from all configured registries ({registries}) — possibly private/internal, removed, or incorrect coordinates. This does not exclude them from CVE matching against available data; coverage is not guaranteed. Audit internal packages against your internal feed. Only definitive 404/410 answers from every configured registry count; timeouts and errors leave presence unknown.",
	"No cached Packagist advisory data was available for {n} Composer package(s): {packages}. Their Packagist advisory coverage is unknown.",
	"No Packagist advisory data was available for {n} Composer package(s): {packages}. Their Packagist advisory coverage is unknown.",
	"{n} Composer package(s) from another registry were not queried against Packagist: {packages}. Their application advisory coverage remains incomplete.",
	"OSV: offline coverage is incomplete for {n} {ecosystem} package/version(s) without a verified consultation ({examples}). Available advisory ranges were still matched; no finding does not prove those versions clean.",
	"OSV: coverage is incomplete for {n} {ecosystem} package/version(s) without a verified consultation ({examples}). Available advisory ranges were still matched; no finding does not prove those versions clean.",
	"{file} is behind package.json: {n} declared package(s) not in it, or in another version ({names}) — best-effort: {pins} pinned dep(s) scanned, {ranges} range(s) skipped (run \"{command}\" to update it)",
	"{file}: {n} declared package(s) not assessed ({names}): they can be members of the workspace, in a directory that was not read",
	"package.json without lockfile — best-effort: {n} pinned dep(s) scanned, {ranges} range(s) skipped (run \"npm install\" or \"yarn install\" for full coverage)",
	"package.json without a readable lockfile — best-effort: {n} pinned dep(s) scanned, {ranges} range(s) skipped (run \"npm install\" or \"yarn install\" for full coverage)",
	"package.json without lockfile — best-effort: {n} pinned dep(s) scanned, {ranges} range(s) skipped (its bun.lockb is not read)",
	"package.json without a readable lockfile — best-effort: {n} pinned dep(s) scanned, {ranges} range(s) skipped (its bun.lockb is not read)",
	"bun.lockb is not read: run \"bun install --save-text-lockfile --frozen-lockfile --lockfile-only\" to get a bun.lock",
	"{file} could not be read ({reason}): the versions it locks are not in this report",
	"{file} could be read in part only ({reason}): versions it locks can be missing from this report",
	"not a lockfile",
	"merge conflict markers",
	"invalid JSON",
	"invalid YAML",
	"no workspaces",
	"unexpected {section} section",
	"unexpected {section} entry",
	"unexpected contents",
	"permission denied",
	"read error",
	"{n} unreadable entry",
	"{n} unreadable entries",
	"{n} declared package without an entry",
	"{n} declared packages without an entry",
	"file exceeds {n} MiB",
	"Composer dependency chains unavailable for {n} package(s): {reason}; existing scopes are retained, not evidence of direct dependencies.",
	"composer.json is missing or unreadable",
	"no unambiguous require chain from composer.json roots in composer.lock (missing graph, unreachable packages or virtual/duplicate names)",
	"{n} package(s): direct/transitive relation or root chain unavailable; existing scopes retained.",
	"{path} is covered by its installed OS package {package}; no independent Maven identity is declared.",
	"{product} reached end of life on {date}: its security tracker no longer records fixes, so vulnerabilities published since then are not reported for its packages.",
	"{product} reached end of life: its security tracker no longer records fixes, so vulnerabilities published since then are not reported for its packages.",
	"{n} advisory package/version comparison(s) remain undecidable with the available data; no affected or unaffected verdict is inferred.",
	"Available advisory data does not establish whether this version is affected.",
	"Microsoft OVAL definition {def} does not establish whether this version is affected.",
	"contradictory affected statuses",
	"version semantics unknown",
	"FIRST EPSS queries for {n} distinct CVE(s) are absent from the auditor cache.",
	"CISA KEV membership could not be checked for {n} distinct CVE(s) using the offline cache.",
	"CISA KEV membership could not be checked for {n} distinct CVE(s).",
	"The advisories used for this assessment contain no description for {n} CVE(s).",
	"No usable source record for {n} CVE(s).",
	"{n} CVE identifier(s) cited by advisories are not published yet: the CVE record sources hold no entry for them.",
	"Using the prepared image digest and inventory offline; the registry tag is not re-resolved in this mode.",
	"Distribution OSV ranges do not establish applicability for packages declaring another vendor.",
	"Derived locally from CVE identifiers",
	"{n} cached",
	"{n} CVEs",
	"{n} entries",
	"catalog {v}",
	"{n} cached records",
	"{n} cached records; {m} from the NVD mirror release of {date}",
	"{n} cached records; {m} from the NVD mirror releases of {from} to {to}",
	"{n} cached packages",
	"{n} advisories",
	"shared store: complete",
	"shared store: partial",
	"shared store: complete; stale",
	"shared store: partial; stale",
	"shared store: {n} queried versions; {stale} stale",
	"shared store: {n} ecosystems",
	"Prepared advisory records checked",
	"Selected package identities checked",
	"Prepared source snapshot used offline",
	"Source snapshot consulted",
	"Source collection timestamp is in the future",
	"The provider marked its source data stale",
	"Source evidence could not be refreshed",
	"{source} returned no verifiable package consultation.",
	"Consulted Alpine tracker rules for the installed source versions.",
	"Alpine release identity is unavailable.",
	"Alpine tracker candidate limit {n} reached.",
	"No entry published by the Alpine tracker (HTTP 404); this does not establish absence of vulnerabilities.",
	"Current unqualified tracker notes are observations; their applicability to an unsupported release is not established.",
	"Historical release evidence ends at the snapshot; later vulnerabilities remain unassessed.",
	"Historical release snapshot is unavailable or outdated.",
	"Historical cache predates inherited source notes; refresh for complete historical assessment.",
	"Exact Debian distribution identity unavailable.",
	"Exact Debian release identity unavailable.",
	"Exact Debian release codename is unavailable.",
	"No compatible current Debian candidate snapshot is cached.",
	"No source package identities.",
	"Source package identities are unavailable.",
	"No matching indeterminate release assessments.",
	"Release has not reached its historical cutoff.",
	"Release has not reached its support cutoff.",
	"Verified release support cutoff unavailable.",
	"Source operator is outside the selected region or its region is not established.",
	"Additional release evidence considered for {n} of {total} candidate CVEs.",
	"Excluded with -d {source}.",
	"Freexian ELA observation unavailable.",
	"Only published ELA fixes are covered; absence of an ELA is not a clean verdict.",
	"Invalid source package or distribution identity.",
	"Multiple matching release rows.",
	"The tracker release status applies to a different archive source version; applicability to the installed version is undetermined.",
	"NGINX vendor advisory snapshot unavailable.",
	"Version applicability is assessed from vendor declarations; runtime configuration and package signature remain unverified.",
	"Some CPE configuration conditions could not be established.",
	"Some CVE record version statements could not be evaluated for this version.",
	"coverage is incomplete.",
	"No registry image reference is available; update the image or its affected package or binary.",
	"The image reference cannot be parsed; update the image or affected package or binary.",
	"The image tag does not identify a comparable patch-release branch; update the image or affected package or binary.",
	"The image platform is unavailable; update the image or affected package or binary.",
	"No registry tag observation is available offline; update the image or affected package or binary.",
	"Registry observation has an invalid collection date.",
	"No comparable tag with verified image platform is available in the registry observation.",
	"Registry tag ordering does not establish that any vulnerability is fixed.",
	"Registry manifest lookup failed: {reason}",
	"{file} differs from the official WordPress {version} distribution reference",
	"{file} is listed in the official WordPress {version} distribution reference but absent from the scanned tree",
	"{file} is not listed in the official WordPress {version} distribution reference",
	"{file} could not be hashed (unreadable or above the size limit); its integrity is unverified",
	"{n} file(s) differ from the official WordPress {version} distribution reference; the report lists the first {max}",
	"{n} file(s) are listed in the official WordPress {version} distribution reference but absent from the scanned tree; the report lists the first {max}",
	"{n} file(s) are not listed in the official WordPress {version} distribution reference; the report lists the first {max}",
	"{n} file(s) could not be hashed; the report lists the first {max}",
	"{n} native-file folder ({files}) has no supported package/version identity for advisory queries.",
	"{n} native-file folders ({files}) have no supported package/version identity for advisory queries.",
	"{n} software folder ({files}) has no supported package/version identity for advisory queries.",
	"{n} software folders ({files}) have no supported package/version identity for advisory queries.",
	"{n} native file",
	"{n} native files",
	"{n} native file, including {m} declaring Microsoft Windows Operating System outside system directories",
	"{n} native files, including {m} declaring Microsoft Windows Operating System outside system directories",
	"{n} native file, including {m} declaring Microsoft Windows Operating System (system directories not identified)",
	"{n} native files, including {m} declaring Microsoft Windows Operating System (system directories not identified)",
	"{n} native file declaring Microsoft Windows Operating System outside system directories has no supported package/version identity for advisory queries.",
	"{n} native files declaring Microsoft Windows Operating System outside system directories have no supported package/version identity for advisory queries.",
	"{n} native file declaring Microsoft Windows Operating System (system directories not identified) has no supported package/version identity for advisory queries.",
	"{n} native files declaring Microsoft Windows Operating System (system directories not identified) have no supported package/version identity for advisory queries.",
];

// The stable coverage vocabulary of the coverage records. The codes stay data everywhere
// (JSON, diagnostics); these are the words a report shows for them.
const VOCABULARY = {
	capability: { inventory: 'inventory', advisories: 'advisories', sources: 'sources', maintenance: 'maintenance',
		lifecycle: 'lifecycle', recipes: 'recipes', integrity: 'integrity' },
	execution: { completed: 'completed', partial: 'partial', 'not-run': 'not-run', failed: 'failed', 'not-applicable': 'not-applicable' },
	result: { affected: 'affected', 'no-match': 'no-match', indeterminate: 'indeterminate', 'not-applicable': 'not-applicable',
		inventoried: 'inventoried', available: 'available', unavailable: 'unavailable', enriched: 'enriched', consulted: 'consulted',
		'not-consulted': 'not consulted', 'no-candidate': 'no candidate', 'derived-alias': 'derived alias',
		'missing-updates': 'missing updates', 'up-to-date': 'up to date' },
};

const escape = s => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
// What each placeholder may hold. A loose one would swallow a neighbouring sentence: "{n} enriched"
// must not read "468 of 468 CVEs consulted; 449" as its count.
const VALUE = { n: '(\\d+)', total: '(\\d+)', maximum: '(\\d+)', status: '(\\d+|unknown)', m: '(\\d+)', max: '(\\d+)', ranges: '(\\d+)', stale: '(\\d+)',
	unindexed: '(\\d+)', kernels: '(\\d+)', companions: '(\\d+)', missing: '(\\d+|unknown)', version: '(\\S+)', from: '(\\S+)', to: '(\\S+)',
	first: '(\\S+)', last: '(\\S+)', declared: '(\\S+)', fixing: '(\\S+)', family: '(\\S+)', build: '(\\S+)', date: '(\\S+)', flag: '(\\S+)',
	reason: '(.+?)', reasons: '(.+?)' };
const TEMPLATES = MESSAGES.filter(m => m.includes('{')).map(key => {
	const names = [];
	const pattern = key.split(/(\{\w+\})/).map(part => {
		const name = /^\{(\w+)\}$/.exec(part);
		if (!name) return escape(part);
		names.push(name[1]);
		return VALUE[name[1]] || '([^;]+?)';
	}).join('');
	return { key, names, re: new RegExp('^' + pattern + '$', 's') };
});
const EXACT = new Set(MESSAGES.filter(m => !m.includes('{')));
const NESTED = new Set(['reason', 'reasons', 'files']);

/** Whole-message translation, or null when the sentence is not one of the tool's. */
function whole(text, t, locale) {
	if (EXACT.has(text)) return t(text);
	// An execution code recorded where a reason goes ("freexian-tracker: partial; coverage is incomplete.").
	if (Object.hasOwn(VOCABULARY.execution, text)) return coverageLabel('execution', text, locale);
	for (const {key, names, re} of TEMPLATES) {
		const match = re.exec(text);
		if (!match) continue;
		const vars = {};
		names.forEach((name, i) => { vars[name] = NESTED.has(name) ? localizeMessage(match[i + 1], locale) : match[i + 1]; });
		return t(key, vars);
	}
	return null;
}

// "Prefix: tool message": a collector name, a source label or a sentence head the producer
// already localised. The head stays as written.
const HEAD = /^(.+?)( ?: )(.+)$/s;
const joinParts = (parts, locale) =>
	// Reasons recorded as whole sentences ("a.; b.") read as sentences, not as "a. ; b.".
	parts.reduce((text, part) => /[.!?]$/.test(text) ? text + ' ' + part.charAt(0).toUpperCase() + part.slice(1) : text + (locale === 'fr' ? '\u202f; ' : '; ') + part);
/** "a; b": the longest run of parts that is one complete known sentence wins (a sentence may
 *  itself hold a semicolon); a part nothing covers stays as written. */
function segments(text, t, locale) {
	if (!text.includes('; ')) return null;
	const parts = text.split('; '), out = [];
	if (parts.length > 64) return null;
	let translated = 0, raw = 0;
	for (let i = 0; i < parts.length;) {
		let j = parts.length, found = null;
		for (; j > i; j--) {
			if (i === 0 && j === parts.length) continue;
			found = complete(parts.slice(i, j).join('; '), t, locale);
			if (found != null) break;
		}
		if (found != null) { out.push(found); translated++; i = j; }
		else { out.push(parts[i]); raw++; i++; }
	}
	return translated ? { text: joinParts(out, locale), complete: raw === 0 } : null;
}
/** The translation of the whole text, or null when any part of it is not a tool sentence. */
function complete(text, t, locale) {
	// Sub-runs are tried from several starting points: remember each answer for this call.
	const memo = t.memo || (t.memo = new Map());
	if (memo.has(text)) return memo.get(text);
	const result = completeOnce(text, t, locale);
	memo.set(text, result);
	return result;
}
function completeOnce(text, t, locale) {
	const found = whole(text, t, locale);
	if (found != null) return found;
	// A head never spans two parts of a "a; b" text: those are translated part by part (segments).
	const head = HEAD.exec(text);
	if (head && !head[1].includes('; ')) {
		const rest = complete(head[3], t, locale);
		if (rest != null) return head[1] + (locale === 'fr' ? '\u00a0: ' : ': ') + lowerOrdinary(rest);
	}
	const parts = segments(text, t, locale);
	return parts?.complete ? parts.text : null;
}
/** As much of the text as is made of tool sentences, translated; null when none is. */
function translate(text, t, locale) {
	const found = complete(text, t, locale);
	if (found != null) return found;
	const parts = segments(text, t, locale);
	if (parts) return parts.text;
	const head = HEAD.exec(text);
	if (head && !head[1].includes('; ')) {
		const rest = translate(head[3], t, locale);
		if (rest != null) return head[1] + (locale === 'fr' ? '\u00a0: ' : ': ') + lowerOrdinary(rest);
	}
	return null;
}

/** A tool message in the report's language; any other text comes back unchanged. */
function localizeMessage(text, locale, { wholeOnly = false } = {}) {
	if (typeof text !== 'string' || !text) return text;
	const loc = normaliseLocale(locale);
	if (wholeOnly) return loc === 'en' ? text : whole(text, makeT(loc), loc) ?? text;
	// Reasons recorded as whole sentences are joined with "; " by their producers: "bound.; Next".
	const joined = text.replace(/([.!?]); (?=\S)/g, '$1 ');
	if (loc === 'en') return joined;
	// A reason recorded with its period, then closed by its producer: "packages.." reads as one sentence.
	const once = text.replace(/([^.])\.\.$/, '$1.');
	return translate(once, makeT(loc), loc) ?? joined;
}

/** The word a report shows for a coverage code (capability, execution or result). */
function coverageLabel(kind, code, locale) {
	const key = VOCABULARY[kind]?.[code];
	return key ? makeT(locale)(key) : code;
}

/** A clause shown after a colon in running text: ends as a sentence, starts lower-case when
 *  its first word is an ordinary article or determiner (never a name such as Android or MSRC). */
const ORDINARY_START = /^(?:L[’']|(?:Le|La|Les|Un|Une|Des|Du|Aucun|Aucune|Certains|Certaines|Seuls|Seules|Ce|Cette|Ces|The|A|An|No|Some|Only|This|These)\s)/;
const lowerOrdinary = s => ORDINARY_START.test(s) ? s[0].toLowerCase() + s.slice(1) : s;
function clause(text) {
	const s = String(text || '').trim();
	return s ? sentence(lowerOrdinary(s)) : s;
}
/** Ends a sentence once: no "bound.." when a recorded reason already carries its period. */
function sentence(text) {
	const s = String(text || '').trim();
	return !s || /[.!?…]$/.test(s) ? s : s + '.';
}

module.exports = { MESSAGES, VOCABULARY, localizeMessage, coverageLabel, clause, sentence };
