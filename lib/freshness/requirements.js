'use strict';
/**
 * What must be checked for each kind of unit, and by which source: the requirement matrix of the
 * freshness study (ADDENDUM §2). A unit is checked when ANY of its required sources answered for it —
 * "nothing known" included — and that answer still counts (lib/freshness/policy.js). Equivalent forms
 * of a source (OSV by API, by an ecosystem archive, by the hosted mirror, by a saved consultation) are
 * one source. Complementary sources add recall: their absence never leaves a unit unchecked and never
 * moves the date; `note: true` says it once when they have no counting data at all.
 */

// The names the lanes record a check under (lib/scan/reliability.js consulted()) → the source of the matrix.
const SOURCE_NAMES = Object.freeze({
	'github-publisher': 'github', 'system-osv': 'osv', 'system-osv-targeted': 'osv', 'osv-application': 'osv',
	'azurelinux-oval': 'azurelinux', 'nginx-vendor-advisories': 'nginx', 'freexian-tracker': 'freexian', 'freexian-ela': 'freexian',
	'debian-security-tracker-history': 'debian', 'debian-security-tracker-current-candidates': 'debian',
	'redhat-errata': 'redhat', 'redhat-oval': 'redhat', 'alpine-secdb': 'alpine', 'chainguard-osv': 'chainguard', 'cve': 'cveproject', 'cve-list': 'cveproject', 'android-known-malicious': 'app-indicators',
});
const sourceOf = name => SOURCE_NAMES[String(name || '').toLowerCase()] || String(name || '').toLowerCase();

const LANGUAGE = (complementary = []) => ({ anyOf: ['osv'], complementary: [{ source: 'cveproject', note: true }, ...complementary] });
// kind → requirement. `none`: no source can check such a unit (not checkable, with this reason).
const MATRIX = Object.freeze({
	npm: LANGUAGE([{ source: 'vigievuln' }, { source: 'gcve' }]),
	maven: LANGUAGE([{ source: 'vigievuln' }, { source: 'gcve' }]),
	pypi: LANGUAGE([{ source: 'gcve' }]),
	go: LANGUAGE([{ source: 'github' }]),
	cargo: LANGUAGE([{ source: 'gcve' }]),
	nuget: LANGUAGE([{ source: 'gcve' }]),
	// Two catalogues of the same nature: either suffices (decision F).
	ruby: { anyOf: ['osv', 'rubysec'], complementary: [{ source: 'cveproject' }] },
	composer: { anyOf: ['osv', 'packagist'], complementary: [{ source: 'cveproject' }, { source: 'drupal' }] },
	// C/C++ ConanCenter components: the CVE records' own affected entries, or OSV by repository; NVD complementary.
	cpp: { anyOf: ['cveproject', 'osv'], complementary: [{ source: 'nvd', note: true }] },
	// Runtimes and services catalogued outside the package manager: the CVE records (decision B).
	product: { anyOf: ['cveproject'], complementary: [{ source: 'nvd', note: true }] },
	// Distribution packages: the distribution's advisory data (its OSV archive or per-package consultation,
	// Wolfi's secdb and the Red Hat errata are imported into it), Azure Linux's OVAL, a vendor's own feed.
	system: { anyOf: ['osv', 'azurelinux', 'nginx'], complementary: [{ source: 'debian' }, { source: 'freexian' }, { source: 'redhat' }, { source: 'alpine' }, { source: 'chainguard' }] },
	// A CVE found: its rating (one origin suffices) and its exploitation (KEV; EPSS complementary, decision C).
	rating: { anyOf: ['nvd', 'euvd', 'cve-record', 'advisory'] },
	exploitation: { anyOf: ['kev'], complementary: [{ source: 'epss', note: true }, { source: 'euvd' }, { source: 'certfr' }] },
	// CMS: two catalogues of WordPress, either suffices; Windows builds, Android patch levels.
	wordpress: { anyOf: ['wpvulnerability', 'wordfence'] },
	windows: { anyOf: ['msrc'] },
	android: { anyOf: ['android'] },
	javascript: { anyOf: ['retire'] },
});
// The ecosystem of a dependency → its kind.
const ECOSYSTEM_KIND = Object.freeze({ npm: 'npm', yarn: 'npm', maven: 'maven', gradle: 'maven', pypi: 'pypi', go: 'go', cargo: 'cargo',
	nuget: 'nuget', ruby: 'ruby', composer: 'composer', cpp: 'cpp', system: 'system' });
const kindOf = ecosystem => ECOSYSTEM_KIND[ecosystem] || null;
function requirement(kind) { return MATRIX[kind] || null; }
/** Is `source` (as a lane records it) one of the sources that satisfy `kind`? */
const satisfies = (kind, source) => !!MATRIX[kind]?.anyOf.includes(sourceOf(source));
/** The role a source plays for a kind: 'required', 'complementary', or null. */
function roleOf(kind, source) {
	const r = MATRIX[kind], s = sourceOf(source);
	if (!r) return null;
	return r.anyOf.includes(s) ? 'required' : 'complementary';
}
// What a reason of "not checkable" is called in the data (lib/scan/reliability.js discoveryLimit reasons → the closed list).
const NOT_CHECKABLE = Object.freeze({ 'version-unknown': 'version-unknown', 'other-vendor': 'no-source', 'no-source-identity': 'no-identity',
	'no-identity': 'no-identity', 'source-excluded': 'excluded', excluded: 'excluded', private: 'private', 'not-found': 'not-found', 'no-source': 'no-source' });
const notCheckableReason = reason => NOT_CHECKABLE[reason] || 'no-source';

module.exports = { MATRIX, SOURCE_NAMES, sourceOf, kindOf, requirement, satisfies, roleOf, notCheckableReason };
