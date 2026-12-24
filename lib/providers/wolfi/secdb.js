'use strict';
// Turns a Wolfi or Chainguard security database into advisory records the distribution lane
// already knows how to store and assess: one record per (package, vulnerability, fixed version).
const NAME = /^[a-z0-9][a-z0-9+_.-]{0,199}$/i, VERSION = /^[0-9][A-Za-z0-9._+~-]{0,199}$/, ID = /^(?:CVE-\d{4}-\d{4,}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}|GO-\d{4}-\d+)$/i;
const MAX_PACKAGES = 100000, MAX_BYTES = 256 * 1024 * 1024;

/**
 * A fix lists the identifiers of one vulnerability side by side (its CVE, its GitHub and Go
 * ids) without saying which belong together. The CVE ids are reported; the other identifiers
 * only when the fix names no CVE at all, so that one vulnerability is not reported three times.
 */
function identifiers(list) {
	const ids = [...new Set((Array.isArray(list) ? list : []).filter(id => typeof id === 'string' && ID.test(id)).map(id => id.toUpperCase().startsWith('GHSA-') ? 'GHSA-' + id.slice(5).toLowerCase() : id.toUpperCase()))];
	const cves = ids.filter(id => id.startsWith('CVE-'));
	return cves.length ? cves : ids;
}
function recordsFromSecdb(document, ecosystem) {
	if (!document || typeof document !== 'object' || !Array.isArray(document.packages) || document.packages.length > MAX_PACKAGES) throw Error('invalid security database');
	const records = [];
	let fixed = 0;
	for (const entry of document.packages) {
		const name = entry?.pkg?.name, fixes = entry?.pkg?.secfixes;
		if (typeof name !== 'string' || !NAME.test(name) || !fixes || typeof fixes !== 'object') continue;
		for (const [version, list] of Object.entries(fixes)) {
			// "0" records that the package was never affected: kept as an empty range (fixed "0", as Chainguard's
			// OSV feed writes a false positive), which never matches, so that the lanes reading the package's
			// statements (lib/providers/wolfi/streams.js) know Wolfi decided it.
			const notAffected = version === '0';
			if (!notAffected && !VERSION.test(version)) continue;
			if (!notAffected) fixed++;
			// A finding is shown under the vulnerability's own identifier.
			for (const id of identifiers(list)) records.push({ id, aliases: [id],
				...(notAffected ? { database_specific: { secfixes: 'not-affected' } } : {}),
				affected: [{ package: { ecosystem, name }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: version }] }] }] });
		}
	}
	if (!fixed) throw Error('security database holds no fix');
	return records;
}
// A package Wolfi publishes for one release line of a software, beside or instead of the package named after it:
// openssl-4.0 and openssl, glibc-2.43 / glibc-2.44 and glibc. Its fixes concern the same upstream software.
const STREAM = /^([a-z0-9][a-z0-9+_.-]*?)-(\d+(?:\.\d+)*)$/i;
/** The streams of each base name among package names: { glibc: ['glibc-2.43', 'glibc-2.44'], … }. */
function streamsOf(names) {
	const out = {};
	for (const name of names) {
		const m = STREAM.exec(name);
		if (m) (out[m[1]] ||= []).push(name);
	}
	for (const list of Object.values(out)) list.sort();
	return out;
}
/** Download the repositories of a scope and return their records. */
async function fetchRecords(scope, opts = {}) {
	const records = [];
	for (const repository of scope.secdb) {
		const response = await require('..').getResource('wolfi', 'secdb', { repository }, { fetcher: opts.fetcher, streaming: true, noStore: true, signal: opts.signal });
		if (!response.ok) throw Error(`${repository} security database HTTP ${response.status}`);
		const bytes = Buffer.from(await response.arrayBuffer());
		if (!bytes.length || bytes.length > MAX_BYTES) throw Error(`${repository} security database is empty or exceeds its size limit`);
		for (const record of recordsFromSecdb(JSON.parse(bytes.toString('utf8')), scope.ecosystem)) records.push(record);
	}
	return records;
}

module.exports = { recordsFromSecdb, fetchRecords, identifiers, streamsOf, SECDB_FORMAT: 2 };
