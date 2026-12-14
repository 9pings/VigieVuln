'use strict';
// Reads a CBL-Mariner / Azure Linux OVAL file. Each definition states, for one CVE, the
// versions of one package that are affected: "earlier than" the version that fixes it
// (patchable "true"), or "up to" the current version when no fix exists (patchable
// "false"). Definitions Microsoft marks "Not Applicable" state the opposite and are left out.
// A definition whose shape is not one of these is kept without criteria: the versions it
// describes cannot be established, and the assessment says so instead of guessing.

const MAX_BYTES = 128 * 1024 * 1024;
const OPERATIONS = { 'less than': '<', 'less than or equal': '<=', 'greater than': '>', 'greater than or equal': '>=', 'equals': '=' };
const SEVERITY = { low: 'LOW', medium: 'MEDIUM', moderate: 'MEDIUM', high: 'HIGH', important: 'HIGH', critical: 'CRITICAL' };
const ENTITIES = { '&amp;': '&', '&lt;': '<', '&gt;': '>', '&quot;': '"', '&apos;': "'" };
const unescape = text => text.replace(/&(?:amp|lt|gt|quot|apos);/g, entity => ENTITIES[entity]);
const attribute = (attributes, name) => { const m = new RegExp(`\\b${name}="([^"]*)"`).exec(attributes); return m ? unescape(m[1]) : null; };
const element = (xml, name) => { const m = new RegExp(`<${name}>([^<]*)</${name}>`).exec(xml); return m ? unescape(m[1]).trim() : null; };
const PACKAGE = /^[A-Za-z0-9][A-Za-z0-9._+-]*$/;

/**
 * → { timestamp, count, notApplicable, packages: { name: [{ def, cve, patchable, criteria, severity, date, title }] } }
 * `criteria` is a list of [operator, epoch:version-release] that all hold for an affected
 * version, or null when the definition cannot be evaluated.
 */
function readOval(input) {
	const text = Buffer.isBuffer(input) ? (input.length > MAX_BYTES ? null : input.toString('utf8')) : String(input);
	if (text === null || text.length > MAX_BYTES) throw Error('Azure Linux OVAL file exceeds its size limit');
	if (!/<oval_definitions\b/.test(text)) throw Error('not an OVAL file');
	const timestamp = element(text, 'oval:timestamp');
	const objects = new Map(), states = new Map(), tests = new Map();
	for (const m of text.matchAll(/<linux-def:rpminfo_object\b([^>]*)>([\s\S]*?)<\/linux-def:rpminfo_object>/g)) {
		const name = /^\s*<linux-def:name>([^<]+)<\/linux-def:name>\s*$/.exec(m[2]);
		objects.set(attribute(m[1], 'id'), name ? unescape(name[1]).trim() : null);
	}
	for (const m of text.matchAll(/<linux-def:rpminfo_state\b([^>]*)>([\s\S]*?)<\/linux-def:rpminfo_state>/g)) {
		const evr = /^\s*<linux-def:evr\b([^>]*)>([^<]+)<\/linux-def:evr>\s*$/.exec(m[2]);
		const operation = evr && attribute(evr[1], 'datatype') === 'evr_string' ? OPERATIONS[attribute(evr[1], 'operation')] : null;
		// Some bounds carry stray spaces ("0: 1.57.0-1.cm2"): an EVR has none, the version is the rest.
		states.set(attribute(m[1], 'id'), operation ? [operation, unescape(evr[2]).replace(/\s+/g, '')] : null);
	}
	for (const m of text.matchAll(/<linux-def:rpminfo_test\b([^>]*)>([\s\S]*?)<\/linux-def:rpminfo_test>/g)) {
		const object = /<linux-def:object\b[^>]*\bobject_ref="([^"]+)"/.exec(m[2]), state = [...m[2].matchAll(/<linux-def:state\b[^>]*\bstate_ref="([^"]+)"/g)];
		const check = attribute(m[1], 'check');
		tests.set(attribute(m[1], 'id'), object && state.length === 1 && (check === null || ['at least one', 'all'].includes(check)) ? [object[1], state[0][1]] : null);
	}
	const packages = Object.create(null);
	let count = 0, notApplicable = 0;
	for (const m of text.matchAll(/<definition\b([^>]*)>([\s\S]*?)<\/definition>/g)) {
		const body = m[2], id = attribute(m[1], 'id') || '';
		if (attribute(m[1], 'class') !== 'vulnerability') continue;
		const patchable = element(body, 'patchable');
		if (patchable === 'Not Applicable') { notApplicable++; continue; }
		const cves = [...body.matchAll(/<reference\b([^>]*)\/?>/g)].map(r => attribute(r[1], 'ref_id')).filter(ref => /^CVE-\d{4}-\d{4,}$/.test(ref || ''));
		const references = [...body.matchAll(/test_ref="([^"]+)"/g)].map(r => r[1]);
		const criteria = [], names = new Set();
		let readable = cves.length === 1 && ['true', 'false'].includes(patchable) && references.length > 0
			&& (body.match(/<criteria\b/g) || []).length === 1 && /<criteria operator="AND">/.test(body) && !/\bnegate="true"/.test(body);
		for (const reference of references) {
			const test = tests.get(reference), name = test && objects.get(test[0]), state = test && states.get(test[1]);
			if (name && PACKAGE.test(name)) names.add(name);
			if (!name || !state) { readable = false; continue; }
			criteria.push(state);
		}
		if (names.size !== 1) readable = false;
		if (!cves.length || !names.size) continue;
		count++;
		const number = /:def:(\d+)$/.exec(id)?.[1] || id;
		const date = /^(\d{4}-\d{2}-\d{2})/.exec(element(body, 'advisory_date') || '')?.[1] || null;
		const severity = SEVERITY[String(element(body, 'severity') || '').toLowerCase()] || 'UNKNOWN', title = (element(body, 'title') || '').slice(0, 300);
		for (const name of names) for (const cve of new Set(cves))
			(packages[name] ||= []).push({ def: number, cve, patchable: patchable === 'true', criteria: readable ? criteria : null, severity, date, title });
	}
	if (!count) throw Error('Azure Linux OVAL file holds no vulnerability definition');
	return { timestamp, count, notApplicable, packages };
}

/** Whether every criterion holds for an installed version: true, false, or null when a version cannot be compared. */
function affected(version, criteria, compare) {
	if (!criteria) return null;
	for (const [operator, bound] of criteria) {
		const c = compare(version, bound);
		if (c === null || c === undefined) return null;
		const holds = operator === '<' ? c < 0 : operator === '<=' ? c <= 0 : operator === '>' ? c > 0 : operator === '>=' ? c >= 0 : c === 0;
		if (!holds) return false;
	}
	return true;
}

module.exports = { readOval, affected, OPERATIONS };
