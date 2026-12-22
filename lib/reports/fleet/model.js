'use strict';
/**
 * lib/reports/fleet/model.js — the factorised fleet model (vigievuln-fleet-model/1), built from the
 * real system findings of several hosts (fad-findings/1, one document per host).
 *
 * With tens or hundreds of hosts, "hosts × findings" explodes. The model stores:
 *   - one package per distribution, with its version ladder (installed versions met on the hosts and
 *     the fixed versions the advisories give, in the distribution's own version order);
 *   - one vulnerability per package, with the rung of the ladder that fixes it;
 *   - per package, one small integer per host of the distribution: the rung it is on (-1: the host
 *     is not known to have the package).
 * Which hosts a vulnerability affects is what their scans said. When that set is exactly "the hosts
 * below the fixing rung", it is not stored; otherwise (no fix published, a version order the ladder
 * cannot settle) the vulnerability keeps the list of its hosts. Size follows distinct packages, not
 * hosts.
 *
 * Each document is compared through its own target: the host (a root file system or a VM disk) when the scan has
 * one, else its only system target (an entry that is itself an image). The other targets of a host's scan (the
 * container images found on it) have their own distribution, packages, findings and lifecycle: they are left out
 * of the host comparison, counted per host (hosts[i].excluded) and named in the view, never mixed into the host's.
 *
 * A host whose collection failed or is incomplete is named so: nothing is reported resolved for it.
 * An inventory too old is flagged (staleAfterDays). Nothing here is invented: a host without a
 * readable result appears with what is known (its name, its tags, the failure).
 */
const crypto = require('node:crypto');
const versions = require('../../system-inventory/versions');

const SEV = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'];
const rank = s => { const i = SEV.indexOf(String(s || 'UNKNOWN').toUpperCase()); return i < 0 ? 4 : i; };
// Order of version strings no comparator parses: numbers as numbers.
const natural = (a, b) => { const x = String(a).split(/(\d+)/), y = String(b).split(/(\d+)/); for (let i = 0; i < Math.max(x.length, y.length); i++) { const p = x[i] ?? '', q = y[i] ?? ''; if (p === q) continue; return i % 2 ? Number(p) - Number(q) || (p < q ? -1 : 1) : p < q ? -1 : 1; } return 0; };
const COMPARE = { deb: versions.debian, rpm: versions.rpm, apk: versions.apk };
const comparator = type => { const c = COMPARE[type]; return c ? (a, b) => { const r = c(a, b); return r == null ? natural(a, b) : r; } : natural; };
const TYPE_OF_DISTRO = { debian: 'deb', ubuntu: 'deb', alpine: 'apk', wolfi: 'apk', rhel: 'rpm', centos: 'rpm', rocky: 'rpm', almalinux: 'rpm', fedora: 'rpm', amzn: 'rpm', ol: 'rpm', sles: 'rpm', opensuse: 'rpm', 'opensuse-leap': 'rpm', azurelinux: 'rpm', mariner: 'rpm' };

const { targetKind } = require('../../inventory/system-descriptor');
const { eolFact } = require('../status/eol');
// The target a document is compared through: its host, else its first target with a distribution.
function systemTarget(doc) {
	const withDistro = (doc?.artifacts || []).filter(a => a && a.distribution && a.distribution.id);
	return withDistro.find(a => targetKind(a) === 'host') || withDistro[0] || null;
}
// A finding or an end-of-life entry of the compared target (an entry without a target belongs to the document's own).
const ofTarget = (dep, target) => !dep?.artifactTargetId || !target || dep.artifactTargetId === target.id;
// The other targets of the document that carry a system: left out of the comparison.
const excludedTargets = doc => { const own = systemTarget(doc); return (doc?.artifacts || []).filter(a => a && a !== own && (a.distribution?.id || (a.packages || []).length)).length; };
function distroOf(doc) {
	const a = systemTarget(doc), d = a?.distribution || (doc?.cve || []).find(f => f.dep?.distribution && ofTarget(f.dep, a))?.dep.distribution;
	if (!d || !d.id) return null;
	return { key: `${d.id}-${d.versionId || '?'}`, id: d.id, label: d.name || `${d.id} ${d.versionId || ''}`.trim() };
}
const active = f => f && !f.suppressed && !f.cpeFiltered && !f.dep?.isDev && f.dep?.ecosystem === 'system';
const pkgName = dep => dep.sourceName || dep.coord || dep.name;
const pkgVersion = dep => dep.sourceVersion || dep.version;

/**
 * docs[i]: the findings of host i (null when none can be read). options:
 *   names[i] (required), tags[i] (array), meta[i] { check: 'complete'|'incomplete'|'failed', failure, collectedAt, maxAgeDays },
 *   inventories[i] (vigievuln-artifact-inventory/1, optional: the full package list of the host, so that a
 *   host already at the fixed version is known to have the package), title, now (ms), staleAfterDays (30).
 */
function fleetFromDocs(docs, options = {}) {
	const now = options.now ?? Date.now(), today = new Date(now).toISOString().slice(0, 10);
	const staleAfterDays = options.staleAfterDays || 30;
	const hosts = docs.map((doc, i) => {
		const meta = options.meta?.[i] || {}, d = distroOf(doc);
		const reliable = doc ? doc.summary?.scanReliable !== false : false;
		const check = meta.check || (!doc ? 'failed' : reliable ? 'complete' : 'incomplete');
		const collectedAt = meta.collectedAt || systemTarget(doc)?.inventoryAt || doc?.generatedAt || null;
		const failures = doc ? (doc.warnings || []).filter(w => w.kind === 'failure').map(w => w.message).filter(Boolean) : [];
		const excluded = doc ? excludedTargets(doc) : 0;
		// Complete, yet its packages were never checked by a source covering them (lib/scan/freshness.js): never shown clean.
		const notAssessed = (doc?.summary?.systems || []).some(s => s.state === 'not-assessed');
		return { name: String(options.names?.[i] ?? `host-${i + 1}`), tags: [...(options.tags?.[i] || [])].map(String).sort(), distro: d ? d.key : null,
			check, failure: meta.failure || (check !== 'complete' ? failures[0] || null : null), collectedAt, readable: !!doc, ...(excluded ? { excluded } : {}),
			...(meta.maxAgeDays ? { maxAgeDays: meta.maxAgeDays } : {}), ...(notAssessed ? { notAssessed: true } : {}) };
	});
	const distros = {};
	docs.forEach((doc, i) => {
		const d = distroOf(doc);
		if (!d) return;
		const entry = distros[d.key] || (distros[d.key] = { label: d.label, type: null, hosts: [], eol: null, eolState: null, moveTo: null });
		entry.hosts.push(i);
		const own = systemTarget(doc);
		const type = (doc.cve || []).find(f => f.dep?.ecosystem === 'system' && f.dep.packageType && ofTarget(f.dep, own))?.dep.packageType
			|| (options.inventories?.[i] && systemPackages(options.inventories[i], own)[0]?.packageType) || TYPE_OF_DISTRO[d.id] || null;
		if (!entry.type && type) entry.type = type;
		// The end of life of the compared target; out of active support (security fixes still published) is not one,
		// unless its end-of-life date is within the window (lib/reports/status/eol.js).
		const eol = (doc.eol || []).find(e => e.dep?.ecosystem === 'system' && ofTarget(e.dep, own));
		if (eol && !entry.eol) {
			const fact = eolFact(eol, today), declared = eol.eol === true || eol.eol === 'true';
			if (fact.state !== 'unsupported' && (fact.date || declared)) { entry.eol = fact.date || 'unknown'; entry.eolState = fact.state; entry.moveTo = eol.supportedCycle || eol.latest || null; }
		}
	});

	// Per distribution and package: the version each host has, the advisories met.
	const packages = [], vulns = [];
	for (const [key, info] of Object.entries(distros)) {
		const compare = comparator(info.type), byName = new Map();
		const pkg = name => { if (!byName.has(name)) byName.set(name, { name, installed: new Map(), binaries: new Set(), vulns: new Map() }); return byName.get(name); };
		info.hosts.forEach((h, k) => {
			const inventory = options.inventories?.[h], own = systemTarget(docs[h]);
			if (inventory) for (const p of systemPackages(inventory, own)) {
				const entry = pkg(p.sourceName || p.name), v = p.sourceVersion || p.version;
				if (!v) continue;
				const prior = entry.installed.get(k);
				if (prior == null || compare(v, prior) > 0) entry.installed.set(k, v);
				entry.binaries.add(p.name);
			}
			for (const f of docs[h].cve || []) {
				if (!active(f) || !ofTarget(f.dep, own)) continue;
				const entry = pkg(pkgName(f.dep)), v = pkgVersion(f.dep);
				if (v && !inventory) { const prior = entry.installed.get(k); if (prior == null || compare(v, prior) > 0) entry.installed.set(k, v); }
				entry.binaries.add(f.dep.coord);
				const x = entry.vulns.get(f.id) || { id: f.id, sev: 4, cvss: null, epss: null, kev: false, fixedIn: null, pub: null, on: new Set() };
				x.sev = Math.min(x.sev, rank(f.severity));
				if (typeof f.cvss === 'number') x.cvss = Math.max(x.cvss ?? 0, f.cvss);
				if (typeof f.epss === 'number') x.epss = Math.max(x.epss ?? 0, Math.round(f.epss * 1000));
				x.kev = x.kev || !!f.kev;
				if (f.fixVersion && !x.fixedIn) x.fixedIn = f.fixVersion;
				if (f.published && !x.pub) x.pub = String(f.published).slice(0, 10);
				x.on.add(h);
				entry.vulns.set(f.id, x);
			}
		});
		for (const p of [...byName.values()].sort((a, b) => a.name.localeCompare(b.name))) {
			if (!p.vulns.size && new Set(p.installed.values()).size < 2) continue; // nothing to say: no advisory, no drift
			const ladder = [...new Set([...p.installed.values(), ...[...p.vulns.values()].map(v => v.fixedIn).filter(Boolean)])].sort(compare);
			const rung = info.hosts.map((h, k) => p.installed.has(k) ? ladder.indexOf(p.installed.get(k)) : -1);
			const index = packages.length;
			packages.push({ name: p.name, distro: key, ladder, rung, binaries: p.binaries.size });
			for (const x of p.vulns.values()) {
				const fix = x.fixedIn ? ladder.indexOf(x.fixedIn) : -1;
				const reported = [...x.on].sort((a, b) => a - b);
				const derived = fix < 0 ? null : info.hosts.filter((h, k) => rung[k] >= 0 && rung[k] < fix);
				const v = { id: x.id, sev: x.sev, cvss: x.cvss, epss: x.epss, kev: x.kev, pkg: index, fix, pub: x.pub };
				if (!derived || derived.length !== reported.length || derived.some((h, i) => h !== reported[i])) v.on = reported;
				vulns.push(v);
			}
		}
	}
	vulns.sort((a, b) => (b.kev - a.kev) || a.sev - b.sev || (b.cvss ?? 0) - (a.cvss ?? 0) || a.id.localeCompare(b.id));
	const generatedAt = docs.map(d => d?.generatedAt).filter(Boolean).sort().at(-1) || new Date(now).toISOString();
	const title = options.title || [...new Set(hosts.map(h => h.tags.join('/')).filter(Boolean))].join(', ') || 'fleet';
	return { schema: 'vigievuln-fleet-model/1', id: crypto.createHash('sha256').update(JSON.stringify([title, hosts.map(h => h.name)])).digest('hex').slice(0, 12),
		title, generatedAt, tool: docs.find(Boolean)?.tool?.version || null, staleAfterDays, now: new Date(now).toISOString(), distros, hosts, packages, vulns };
}
/** The packages of the compared target in an inventory: the target of the same id, else the only one, else its hosts. */
function systemPackages(inventory, own = null) {
	const targets = (inventory?.targets || []).filter(Boolean);
	const same = own ? targets.filter(t => t.id === own.id) : [];
	const chosen = same.length ? same : targets.length === 1 ? targets : own && targetKind(own) === 'host' ? targets.filter(t => targetKind(t) === 'host') : !own ? targets : [];
	return chosen.flatMap(t => t.packages || []).filter(p => p && p.name);
}

const { deriveFleet, affectedHosts, workOf } = require('./derive.js');

module.exports = { fleetFromDocs, deriveFleet, affectedHosts, workOf, natural, comparator, rank, SEV };
