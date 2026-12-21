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
	'Inventory read from the device properties; partition contents, patch bytes and active Mainline fixes are not read.',
	'Android security bulletins read up to {last} (SDK {n} feed of {date}, read from saved data).',
	'Android security bulletins read up to {last} (SDK {n} feed of {date}).',
	'Android security bulletins read up to {last} (SDK {n} feed, read from saved data).',
	'Android security bulletins read up to {last} (SDK {n} feed).',
	'Not covered by the Android security bulletins: vendor and SoC fixes; the kernel and its drivers beyond the system patch level; the active state of Mainline modules.',
	'Not covered by the Android security bulletins: vendor and SoC fixes; the kernel and its drivers beyond the system patch level; the active state of Mainline modules; the application (APK) inventoried, their vulnerabilities and embedded libraries.',
	'Not covered by the Android security bulletins: vendor and SoC fixes; the kernel and its drivers beyond the system patch level; the active state of Mainline modules; the {n} applications (APK) inventoried, their vulnerabilities and embedded libraries.',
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
	'APK identities are inventoried; application vulnerabilities and embedded libraries are not assessed by the Android feed.',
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
const VALUE = { n: '(\\d+)', total: '(\\d+)', maximum: '(\\d+)', status: '(\\d+|unknown)',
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
const NESTED = new Set(['reason', 'reasons']);

/** Whole-message translation, or null when the sentence is not one of the tool's. */
function whole(text, t, locale) {
	if (EXACT.has(text)) return t(text);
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
	parts.reduce((text, part) => text + (/[.!?]$/.test(text) ? ' ' : locale === 'fr' ? '\u202f; ' : '; ') + part);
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
	const head = HEAD.exec(text);
	if (head) {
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
	if (head) {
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
	return translate(text, makeT(loc), loc) ?? joined;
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
