'use strict';
/**
 * A synthetic findings document of n occurrences, for the size and speed budgets of the HTML report
 * (test/report-budgets.test.js, tools/report/budgets.js). The occurrences are the full report fixture's,
 * repeated under distinct identifiers, components and manifests: their figures mean nothing, only their
 * volume does. Advisory texts repeat every `advisories` occurrences, as a real large scan repeats them.
 */
function syntheticDoc(n = 10000, { targets = 70, advisories = 3000 } = {}) {
	const { buildFindings } = require('../../lib/reports/json-export');
	const { allMatches } = require('../../lib/reports/model/extras');
	const payload = require('../fixtures/report-payload/full')('en');
	payload.licenseResults = null;
	const base = buildFindings({ ...payload, cveMatches: allMatches(payload) });
	const seeds = base.cve.filter(f => !f.suppressed);
	const cve = [];
	for (let k = 0; k < n; k++) {
		const f = seeds[k % seeds.length], a = k % advisories, lib = k % 900, target = k % targets;
		cve.push({ ...f, id: `CVE-2099-${String(10000 + a)}`, aliases: [], description: `${f.description || ''} Synthetic advisory ${a}: ${'detail '.repeat(20 + (a % 30))}`,
			references: [`https://example.org/advisory/${a}`, `https://example.org/patch/${a}`], cvss: 1 + (k % 90) / 10,
			severity: ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'][k % 5], kev: k % 97 === 0, fixVersion: k % 3 ? `${1 + (lib % 9)}.${k % 7}.0` : null,
			dep: { ...f.dep, coord: `org.synthetic:lib-${lib}`, version: `${lib % 9}.${lib % 5}.${k % 3}`, manifestPaths: [`service-${String(target).padStart(2, '0')}/pom.xml`], artifactTargetId: null } });
	}
	return { ...base, cve, remediation: { schema: 'remediation/1', owners: [], summary: {} }, project: { name: `synthetic ×${n}`, src: 'synthetic' } };
}

module.exports = { syntheticDoc };
