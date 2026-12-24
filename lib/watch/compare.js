'use strict';
/**
 * lib/watch/compare.js — what changed since the last check, as alerts.
 *
 * A finding is followed per target, advisory and package, not per version: an upgrade that
 * leaves the same advisory open is not a new alert. Events:
 *   new            a finding at or above the level that was never alerted
 *   worse          its severity rose to or within the level, or it became known exploited (KEV)
 *   fix-available  an alerted finding that had no fixed version now has one
 *   resolved       an alerted finding is gone, the diff machinery (lib/findings/diff.js) counting it
 *                  as removed, not unassessed: unit by unit (unitGap), its package checked this time,
 *                  at any version it now has, by each source that detected it, against data at least
 *                  as recent; never while its key is still in the check. Compared with the comparison
 *                  base: the last check, with the alerted findings it did not show carried forward
 *                  (carryForward), or rebuilt from the followed state (followedBase)
 * A known exploited (KEV) or malicious finding is at every level. Pure.
 *
 * End of life (eolEvents), at every level, each once:
 *   eol            a component or target of the entry reached its end of life
 *   eol-soon       its end-of-life date is within the next 90 days (once per date: a date moved later warns again)
 */
const { diffFindings, isProductionCve } = require('../findings/diff');
const { targetKind, imageLabel, imageIdentity } = require('../inventory/system-descriptor');

const RANK = { LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4 };
const LEVEL_RANK = { low: 1, medium: 2, high: 3, critical: 4, kev: Infinity };
const rank = severity => RANK[String(severity || '').toUpperCase()] || 0;

// Artifact ids derive from content (a host's id changes with its packages): pair them by role. An
// image's role is its full identity (registry, repository, tag, platform: imageIdentity); its label,
// without registry, is only shown. Targets sharing a role are told apart by their own id, never by order.
function targetKeys(doc) {
	const roles = new Map(), count = new Map();
	for (const artifact of doc?.artifacts || []) {
		const kind = targetKind(artifact), identity = kind === 'image' ? imageIdentity(artifact) : null;
		const platform = artifact.metadata?.platform ? JSON.stringify(artifact.metadata.platform) : '';
		const role = kind === 'host' ? `host:${artifact.metadata?.acquisition?.source || ''}`
			: identity ? `image:${identity}` : `${artifact.kind || 'target'}:${artifact.metadata?.acquisition?.source || artifact.metadata?.source || artifact.id}:${platform}`;
		roles.set(artifact, role); count.set(role, (count.get(role) || 0) + 1);
	}
	// Targets sharing a role told apart by what stays (a host's name, a disk's partition) before their
	// content-derived id, which changes with their packages.
	const refined = new Map(), refinedCount = new Map();
	for (const [artifact, role] of roles) {
		const meta = artifact.metadata || {};
		const own = count.get(role) > 1 && (meta.hostname || meta.partition != null) ? `${role}|${JSON.stringify([meta.hostname || null, meta.partition ?? null])}` : role;
		refined.set(artifact, own); refinedCount.set(own, (refinedCount.get(own) || 0) + 1);
	}
	roles.clear();
	for (const [artifact, role] of refined) { roles.set(artifact, role); count.set(role, refinedCount.get(role)); }
	const keys = new Map();
	for (const [artifact, role] of roles) {
		const label = targetKind(artifact) === 'host' ? 'host' : imageLabel(artifact) || artifact.metadata?.source || null;
		keys.set(artifact.id, { key: count.get(role) > 1 ? `${role}@${artifact.id}` : role, label });
	}
	return keys;
}

function findingKey(f, targets) {
	const target = f.dep?.artifactTargetId ? targets.get(f.dep.artifactTargetId)?.key || `id:${f.dep.artifactTargetId}` : '';
	// A distribution package's finding is followed per (vulnerability, source package): its binary packages are one alert.
	const source = f.dep?.ecosystem === 'system' ? f.sourcePackage?.name || f.dep?.sourceName || null : null;
	return JSON.stringify([target, f.id, f.dep?.ecosystem || '', source ? `src:${source}` : f.dep?.coord || '']);
}

function link(f) {
	const id = String(f.id || '');
	if (/^CVE-\d{4}-\d{4,}$/.test(id)) return `https://www.cve.org/CVERecord?id=${id}`;
	if (/^GHSA(-[23456789cfghjmpqrvwx]{4}){3}$/.test(id)) return `https://github.com/advisories/${id}`;
	if (/^[A-Z][A-Za-z0-9]*-[A-Za-z0-9:._-]+$/.test(id) && !/^VV:/.test(id)) return `https://osv.dev/vulnerability/${encodeURIComponent(id)}`;
	return (f.references || [])[0] || null;
}

function distributionText(dep) {
	const d = dep?.distribution;
	return d?.id ? [d.id, d.versionId].filter(Boolean).join(' ') : null;
}

// One record per key; several versions of one package (two manifests) stay listed together.
function openFindings(doc) {
	const targets = targetKeys(doc), groups = new Map(), present = new Set();
	for (const f of doc?.cve || []) {
		const key = findingKey(f, targets);
		present.add(key);
		if (!isProductionCve(f)) continue;
		if (!groups.has(key)) groups.set(key, []);
		groups.get(key).push(f);
	}
	const open = new Map();
	for (const [key, list] of groups) {
		const worst = [...list].sort((a, b) => (Number(!!b.kev) - Number(!!a.kev)) || (rank(b.severity) - rank(a.severity)) || ((b.cvss ?? 0) - (a.cvss ?? 0)))[0];
		const fixes = [...new Set(list.map(f => f.fixVersion).filter(Boolean))].sort();
		const target = worst.dep?.artifactTargetId ? targets.get(worst.dep.artifactTargetId)?.label || null : null;
		open.set(key, {
			key, id: worst.id, aliases: (worst.aliases || []).filter(a => a !== worst.id).slice(0, 10),
			package: worst.dep?.coord || null, version: [...new Set(list.map(f => f.dep?.version).filter(Boolean))].sort().join(', ') || null,
			ecosystem: worst.dep?.ecosystem === 'system' ? (worst.dep.packageType || worst.dep.manager || 'system') : worst.dep?.ecosystem || null,
			distribution: distributionText(worst.dep), target,
			severity: String(worst.severity || 'UNKNOWN').toUpperCase(), score: typeof worst.cvss === 'number' ? worst.cvss : null,
			kev: list.some(f => f.kev), malicious: list.some(f => f.malicious),
			// A group has a fix only when every version listed has one.
			fixedIn: list.every(f => f.fixVersion) ? fixes.join(', ') : null,
			link: link(worst),
		});
	}
	return { open, present, targets };
}

/**
 * The platforms of one image reference are one image (lib/findings/platforms.js): the role key of each platform
 * target → { reference, platform }, from the documents compared. Empty without a multi-platform image.
 */
function platformRoles(...docs) {
	const out = new Map(), { platformGroups } = require('../findings/platforms'), { formatPlatform } = require('../images/registry');
	for (const doc of docs) {
		if (!doc?.artifacts?.length) continue;
		const keys = targetKeys(doc), groups = platformGroups(doc.artifacts);
		for (const a of doc.artifacts) { const g = groups.get(a.id), key = keys.get(a.id)?.key; if (g && key) out.set(key, { reference: g.reference, name: g.name, platform: formatPlatform(a.metadata.platform) }); }
	}
	return out;
}
/** A finding key with the platform target replaced by its image reference: the same finding on every platform. */
function platformKey(key, roles) {
	if (!roles.size) return key;
	let parts; try { parts = JSON.parse(key); } catch { return key; }
	const role = Array.isArray(parts) ? roles.get(parts[0]) : null;
	return role ? JSON.stringify(['ref:' + role.reference, ...parts.slice(1)]) : key;
}
/**
 * The same event on several platforms of one image is one event that names them ("nginx:1.24.0 (linux/amd64,
 * linux/arm64/v8)"): one alert per vulnerability of the image, never one per platform. The followed state stays
 * per platform (a platform resolved alone is still followed on the others). keyOf: an event's finding key.
 */
function foldPlatforms(events, roles, keyOf = e => e.key) {
	if (!roles.size) return events;
	const out = [], folded = new Map();
	for (const e of events) {
		const key = keyOf(e);
		let parts = null; try { parts = key ? JSON.parse(key) : null; } catch { parts = null; }
		const role = Array.isArray(parts) ? roles.get(parts[0]) : null;
		if (!role) { out.push(e); continue; }
		const k = JSON.stringify([e.type, platformKey(key, roles), e.severity, !!e.kev, e.fixedIn || null, e.previous?.severity || null, !!e.previous?.kev]);
		if (!folded.has(k)) { const first = { ...e, platforms: [], reference: role.name || role.reference }; folded.set(k, first); out.push(first); }
		folded.get(k).platforms.push(role.platform);
	}
	for (const e of folded.values()) e.target = `${e.reference} (${e.platforms.join(', ')})`;
	return out;
}

// At `low`, every finding: an unrated one (no score from any source) is not taken for harmless.
const atLevel = (f, level) => f.kev || f.malicious || rank(f.severity) >= LEVEL_RANK[level] || level === 'low';
const snapshot = f => ({ id: f.id, ...(f.aliases?.length ? { aliases: f.aliases } : {}), package: f.package, severity: f.severity, score: f.score, kev: f.kev, malicious: f.malicious, fixedIn: f.fixedIn });
// An incomplete check may have lost what a source it could not reach gives (KEV, a rating, a fixed
// version): what was known stays known, so that the next complete check does not report it as news.
function merged(f, known) {
	if (!known) return snapshot(f);
	const higher = rank(known.severity) > rank(f.severity);
	return { ...snapshot(f), severity: higher ? known.severity : f.severity, score: higher ? known.score ?? null : f.score,
		kev: !!(f.kev || known.kev), malicious: !!(f.malicious || known.malicious), fixedIn: f.fixedIn || known.fixedIn || null };
}
// The key of a followed finding whose advisory now goes by another id (a GHSA, then the CVE that has it
// as alias): one unique followed finding of the same target and package sharing an id. → key or null.
function renamedKey(f, alerted, prev, taken) {
	let target, ecosystem, coord;
	try { [target, , ecosystem, coord] = JSON.parse(f.key); } catch { return null; }
	const ids = new Set([f.id, ...(f.aliases || [])]), hits = [];
	for (const [key, known] of Object.entries(alerted)) {
		if (key === f.key || taken.has(key)) continue;
		let parts;
		try { parts = JSON.parse(key); } catch { continue; }
		if (parts[0] !== target || parts[2] !== ecosystem || parts[3] !== coord) continue;
		const theirs = new Set([parts[1], ...(known.aliases || []), ...(prev.open.get(key)?.aliases || [])]);
		if ([...ids].some(id => theirs.has(id))) hits.push(key);
	}
	return hits.length === 1 ? hits[0] : null;
}

// Rewrite content-derived artifact ids to their role keys, so that the diff pairs them.
function normalized(doc) {
	if (!doc?.artifacts?.length) return doc;
	const keys = targetKeys(doc), map = id => keys.get(id)?.key || id;
	const copy = JSON.parse(JSON.stringify({ ...doc, diff: null }));
	for (const a of copy.artifacts) {
		a.id = map(a.id);
		for (const c of a.coverage || []) if (c.artifactTargetId) c.artifactTargetId = a.id;
	}
	for (const f of [...copy.cve || [], ...copy.eol || [], ...copy.obsolete || [], ...copy.outdated || [], ...copy.licenses || []])
		if (f.dep?.artifactTargetId) f.dep.artifactTargetId = map(f.dep.artifactTargetId);
	// The notes too, and the items of an undecidable-comparison note: they say which target they concern (lib/findings/diff.js).
	for (const w of [...copy.warnings || [], ...copy.coverage || [], ...copy.provenance?.notices || []]) {
		if (w.artifactTargetId) w.artifactTargetId = map(w.artifactTargetId);
		for (const item of Array.isArray(w.items) ? w.items : []) if (item && typeof item === 'object' && item.artifactTargetId) item.artifactTargetId = map(item.artifactTargetId);
	}
	// The packages no covering source checked (lib/scan/freshness.js): what they held is not resolved.
	for (const x of [...copy.freshness?.notAssessed || [], ...copy.freshness?.uncheckedItems || [], ...copy.freshness?.partialItems || [],
		...copy.freshness?.coordinates || [], ...copy.freshness?.savedData || []]) if (x.artifactTargetId) x.artifactTargetId = map(x.artifactTargetId);
	for (const s of copy.summary?.systems || []) if (s.artifactTargetId) s.artifactTargetId = map(s.artifactTargetId);
	// The verification: its units, what it could not check or do, its targets (lib/freshness/verification.js).
	const v = copy.verification;
	if (v) {
		for (const x of [...v.units || [], ...v.unverified || []]) if (x?.artifactTargetId) x.artifactTargetId = map(x.artifactTargetId);
		for (const t of v.targets || []) if (t?.id) t.id = map(t.id);
	}
	return copy;
}

/**
 * previous: findings document of the last check with a result (null on the first check);
 * current: this check's document; alerted: { key: snapshot } of findings already alerted or baselined.
 * → { events, alerted, counts }
 */
function compareChecks({ previous, current, alerted = {}, level = 'high', complete, baseline = false }) {
	if (!LEVEL_RANK[level]) throw new Error('invalid alert level');
	const cur = openFindings(current);
	const next = {}, events = [];
	if (baseline || !previous) {
		for (const f of cur.open.values()) if (atLevel(f, level)) next[f.key] = snapshot(f);
		return { events, alerted: next, counts: openCounts(next, platformRoles(current)) };
	}
	const prev = openFindings(previous);
	const renamed = new Set();
	// The platforms of one image are one image: a platform added to a followed image is followed without an alert,
	// compared with what is followed of the same finding on the image's other platforms.
	const roles = platformRoles(previous, current), sibling = new Map();
	if (roles.size) for (const [key, known] of Object.entries(alerted)) { const k = platformKey(key, roles); if (k !== key && !sibling.has(k)) sibling.set(k, known); }
	// With a verification (lib/freshness/verification.js) a check settles what it checked, unit by unit: a
	// removal is judged by diffFindings' unit rule, and what was known of a CVE stays known only where its
	// exploitation or rating could not be checked this time.
	const perUnit = !!current?.verification;
	const unsure = new Set((current?.verification?.unverified || []).filter(g => g.unit === 'cve').flatMap(g => g.items || []).map(id => String(id).toUpperCase()));
	// The CVEs whose exploitation this check could not establish: KEV not read, or excluded (--no-kev).
	const kevUnknown = new Set([...(current?.verification?.unverified || []), ...(current?.verification?.notCheckable || [])]
		.filter(g => g.aspect === 'exploitation').flatMap(g => g.items || []).map(id => String(id).toUpperCase()));
	for (const f of cur.open.values()) {
		// The followed finding first, under its key or the one of its former id (a renamed advisory), then
		// the level: an incomplete check reads what was known (a rating, KEV) merged, so that a source it
		// could not reach does not drop the finding under the level (and the next complete check call it
		// worse); a renamed advisory under the level is the followed one, never resolved.
		let known = alerted[f.key];
		if (!known) {
			const old = renamedKey(f, alerted, prev, new Set([...renamed, ...cur.open.keys()]));
			if (old) { known = alerted[old]; renamed.add(old); }
		}
		if (!known && roles.size) known = sibling.get(platformKey(f.key, roles));
		const kept = perUnit ? ([f.id, ...(f.aliases || [])].some(id => unsure.has(String(id).toUpperCase())) ? merged(f, known) : snapshot(f))
			: complete ? snapshot(f) : merged(f, known);
		if (!atLevel(kept, level)) continue;
		next[f.key] = kept;
		if (!known) {
			const before = prev.open.get(f.key);
			// Known before but under the level: it rose to the level. Known at the level in the last
			// report although never recorded as alerted: followed from now on, without an alert.
			if (!before) events.push({ type: 'new', ...f });
			else if (!atLevel(before, level)) events.push({ type: 'worse', ...f, previous: snapshot(before) });
			continue;
		}
		if (rank(f.severity) > rank(known.severity) || (f.kev && !known.kev) || (f.malicious && !known.malicious))
			events.push({ type: 'worse', ...f, previous: known });
		else if (f.fixedIn && !known.fixedIn) events.push({ type: 'fix-available', ...f, previous: known });
	}
	let removed = null, unassessed = null;
	for (const [key, known] of Object.entries(alerted)) {
		if (next[key] || renamed.has(key)) continue;
		// Still reported, under the level, suppressed or in development scope: not resolved, no longer followed;
		// unless its exploitation was not checked this time (no KEV data): what was known of it (KEV) stays, and
		// the check where KEV is back does not alert it as new.
		if (cur.present.has(key)) { if (known.kev && kevUnknown.has(String(known.id).toUpperCase())) next[key] = known; continue; }
		// An incomplete check settles nothing. The base holds the finding as last observed: its
		// removal is judged by what this complete check establishes, however complete that observation was.
		if (!complete && !perUnit) { next[key] = known; continue; }
		if (!removed) {
			// normalized() has replaced every artifact id by its key: a finding's key is read from its
			// target id as it is (targetKeys of the normalized document would prefix role@ a second time).
			const before = normalized(previous), after = normalized(current);
			const keys = new Map((before.artifacts || []).map(a => [a.id, { key: a.id }]));
			const d = diffFindings(before, after), keyOf = f => findingKey(f, keys);
			removed = new Set(d.cve.removed.map(keyOf)); unassessed = new Set(d.cve.unassessed.map(keyOf));
		}
		if (removed.has(key) && !unassessed.has(key)) {
			const before = prev.open.get(key);
			events.push({ type: 'resolved', ...(before || { key, ...known }), previous: known });
		} else next[key] = known;
	}
	return { events: foldPlatforms(events, roles), alerted: next, counts: openCounts(next, roles) };
}
/**
 * The open findings followed, as the status page and the alerts count them: the platforms of one image once,
 * at the worst severity seen, known exploited if one is, with a fix when every platform has one.
 * → { open, bySeverity: {CRITICAL…UNKNOWN}, kev, fixAvailable }
 */
function openCounts(alerted = {}, roles = new Map()) {
	const once = new Map();
	for (const [key, f] of Object.entries(alerted)) {
		const k = platformKey(key, roles), o = once.get(k);
		if (!o) once.set(k, { severity: f.severity, kev: !!f.kev, fixedIn: !!f.fixedIn });
		else { if (rank(f.severity) > rank(o.severity)) o.severity = f.severity; o.kev ||= !!f.kev; o.fixedIn &&= !!f.fixedIn; }
	}
	const bySeverity = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, UNKNOWN: 0 };
	for (const f of once.values()) bySeverity[Object.hasOwn(bySeverity, f.severity) ? f.severity : 'UNKNOWN']++;
	const list = [...once.values()];
	return { open: list.length, bySeverity, kev: list.filter(f => f.kev).length, fixAvailable: list.filter(f => f.fixedIn).length };
}

/**
 * The comparison base of the next check: `current`, plus the findings still followed (`alerted`)
 * that it does not show, as `previous` (the last base) held them. An incomplete check, or a target
 * this check could not assess, then never makes a followed finding unresolvable: a later complete
 * check compares with its last observation. Their target is this check's target of the same role,
 * or the previous one, carried with them.
 */
function carryForward(previous, current, alerted) {
	if (!previous?.cve?.length) return current;
	const before = targetKeys(previous), now = targetKeys(current), present = openFindings(current).present;
	const missing = previous.cve.filter(f => { const key = findingKey(f, before); return alerted[key] && !present.has(key); });
	if (!missing.length) return current;
	const byRole = new Map([...now].map(([id, target]) => [target.key, id]));
	const out = { ...current, cve: [...current.cve], artifacts: [...current.artifacts || []] };
	for (const f of missing) {
		const id = f.dep?.artifactTargetId, role = id ? before.get(id)?.key : null;
		if (role && byRole.has(role)) { out.cve.push({ ...f, dep: { ...f.dep, artifactTargetId: byRole.get(role) } }); continue; }
		const artifact = id ? (previous.artifacts || []).find(a => a.id === id) : null;
		if (artifact && !out.artifacts.some(a => a.id === id)) { out.artifacts.push(artifact); if (role) byRole.set(role, id); }
		out.cve.push(f);
	}
	return out;
}

/**
 * The comparison base, with every followed finding (`alerted`) it does not hold rebuilt from its
 * snapshot and key: the findings of the last check could not be read (`previous` null), or a
 * followed finding fell out of the base. The finding is placed on the base's target of its role,
 * else on the current check's (added to the base when the base has no target of that role); a
 * finding whose target the current check does not have stays out, and so stays followed. The diff
 * then judges its removal as any other's: only a complete check that assessed its target resolves it.
 */
function followedBase(previous, current, alerted = {}) {
	const base = previous || { schema: 'fad-findings/1', cve: [], warnings: [], coverage: [] };
	const present = openFindings(base).present;
	const missing = Object.entries(alerted).filter(([key]) => !present.has(key));
	if (!missing.length) return base;
	const roles = doc => new Map([...targetKeys(doc)].map(([id, target]) => [target.key, id]));
	const own = roles(base), now = roles(current);
	const out = { ...base, cve: [...base.cve || []], artifacts: [...base.artifacts || []] };
	for (const [key, known] of missing) {
		let parts;
		try { parts = JSON.parse(key); } catch { continue; }
		if (!Array.isArray(parts) || parts.length !== 4 || !parts.every(p => typeof p === 'string')) continue;
		const [role, id, ecosystem, coord] = parts;
		let target = null;
		if (role.startsWith('id:')) target = role.slice(3);
		else if (role && own.has(role)) target = own.get(role);
		else if (role) {
			// A role shared by several targets (role@id) names one the base cannot hold alone.
			const artifact = now.has(role) && !role.includes('@') ? (current.artifacts || []).find(a => a.id === now.get(role)) : null;
			if (!artifact) continue;
			out.artifacts.push(artifact); own.set(role, artifact.id); target = artifact.id;
		}
		// A distribution package is followed by its source package (src:<name>): the rebuilt finding is on the
		// binary package the followed snapshot names, so that the diff finds its units (at any version).
		const source = ecosystem === 'system' && coord.startsWith('src:') ? coord.slice(4) : null;
		out.cve.push({ id, severity: known.severity, cvss: known.score ?? null, kev: !!known.kev, malicious: !!known.malicious, fixVersion: known.fixedIn || null,
			references: [], aliases: known.aliases || [], ...(source ? { sourcePackage: { name: source } } : {}),
			dep: { ecosystem, coord: source ? known.package || source : coord, ...(source ? { sourceName: source } : {}), ...(target ? { artifactTargetId: target } : {}) } });
	}
	return out;
}

/**
 * A watch state written before distribution packages were followed by their source package (one key per
 * binary package, 1.6 pre-releases): its keys are rewritten to the source package the documents at hand
 * name for that binary package on that target, the binary packages of one source merged (the worst kept),
 * so that the first check after the upgrade does not announce them resolved and then new. A key no document
 * explains is kept as it is. → { alerted, migrated: count of keys rewritten }
 */
function migrateFollowedKeys(alerted = {}, docs = []) {
	const sources = new Map();
	for (const doc of docs) {
		if (!doc?.cve?.length) continue;
		const targets = targetKeys(doc);
		for (const f of doc.cve) {
			const source = f.dep?.ecosystem === 'system' ? f.sourcePackage?.name || f.dep?.sourceName || null : null;
			if (!source || !f.dep?.coord) continue;
			const target = f.dep.artifactTargetId ? targets.get(f.dep.artifactTargetId)?.key || `id:${f.dep.artifactTargetId}` : '';
			sources.set(JSON.stringify([target, f.dep.coord]), source);
		}
	}
	const out = {};
	let migrated = 0;
	const worse = (a, b) => (Number(!!a.kev) - Number(!!b.kev)) || (rank(a.severity) - rank(b.severity)) || ((a.score ?? 0) - (b.score ?? 0));
	for (const [key, known] of Object.entries(alerted)) {
		let parts = null;
		try { parts = JSON.parse(key); } catch { parts = null; }
		const source = Array.isArray(parts) && parts.length === 4 && parts[2] === 'system' && typeof parts[3] === 'string' && !parts[3].startsWith('src:')
			? sources.get(JSON.stringify([parts[0], parts[3]])) : null;
		const next = source ? JSON.stringify([parts[0], parts[1], 'system', `src:${source}`]) : key;
		if (source) migrated++;
		const prior = out[next];
		out[next] = !prior || worse(known, prior) > 0 ? known : prior;
	}
	return { alerted: out, migrated };
}

const EOL_SOON_DAYS = 90;
const isoDay = value => typeof value === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(value) ? value : null;
const addDays = (day, n) => new Date(Date.parse(day) + n * 86400000).toISOString().slice(0, 10);

/**
 * The end-of-life events of a check. current: this check's findings document (its `eol` entries);
 * eolAlerted: { key: date|true } of what was already said (or recorded by the baseline); today: YYYY-MM-DD.
 * A component past its date (or declared end of life without one) is "eol"; one whose date falls within
 * `soonDays` is "eol-soon", once per date. The first check records without alerting. An incomplete check
 * forgets nothing it did not see. → { events, eolAlerted }
 */
function eolEvents({ current, eolAlerted = {}, today, complete = true, baseline = false, soonDays = EOL_SOON_DAYS }) {
	// What was said stays said (V19): a complete check forgets only what it settled, a component of a
	// target (or manifest) whose end of life this check assessed and no longer finds; a check that did
	// not assess end of life (an excluded source, no lifecycle data) forgets nothing.
	const targets = targetKeys(current), next = { ...eolAlerted }, events = [], assessed = new Set(), seen = new Set();
	const limit = addDays(today, soonDays);
	// eolUpcoming: dates near of components not reported at end of life (lib/maintenance/outdated.js upcomingEnd).
	for (const e of [...current?.eol || [], ...current?.eolUpcoming || []]) {
		if (!e || !e.product) continue;
		const date = isoDay(e.eol), declared = e.eol === true || e.eol === 'true';
		const target = e.dep?.artifactTargetId ? targets.get(e.dep.artifactTargetId) : null;
		const scope = target?.key || (e.dep?.manifestPaths || [])[0] || '';
		const id = JSON.stringify([scope, String(e.product), e.cycle || '', e.dep?.coord || '']);
		assessed.add(scope);
		const reached = e.status !== 'unsupported' && (date ? date <= today : declared);
		const soon = !reached && date && date > today && date <= limit;
		if (!reached && !soon) continue;
		const key = reached ? `eol:${id}` : `eol-soon:${id}:${date}`;
		next[key] = date || true; seen.add(key);
		if (baseline || eolAlerted[key] !== undefined) continue;
		const name = String(e.product) + (e.cycle && !String(e.product).includes(e.cycle) ? ' ' + e.cycle : '');
		const moveTo = e.supportedCycle || e.latest || null;
		events.push({ type: reached ? 'eol' : 'eol-soon', key, product: String(e.product), cycle: e.cycle || null, since: date, moveTo,
			package: e.dep?.coord || null, version: e.dep?.version || null,
			target: target ? target.label : (e.dep?.manifestPaths || [])[0] || null,
			message: `${name} ${reached ? (date ? `reached its end of life on ${date}` : 'is at its end of life') : `reaches its end of life on ${date}`}${moveTo ? `; move to ${moveTo}` : ''}` });
	}
	if (complete) for (const key of Object.keys(next)) {
		if (seen.has(key)) continue;
		let scope = null;
		try { scope = JSON.parse(key.slice(key.indexOf(':') + 1).replace(/:\d{4}-\d{2}-\d{2}$/, ''))[0]; } catch { continue; }
		if (assessed.has(scope)) delete next[key];
	}
	return { events, eolAlerted: next };
}

/**
 * The targets of a check whose package groups no source covering them checked (lib/scan/freshness.js
 * notAssessed: offline, saved data without their advisories), as lines: "name — 158 distribution
 * package(s) (rpm almalinux 9)". Such a check is no clean result, and resolves nothing it does not show.
 */
function notAssessedTargets(doc) {
	const named = (doc?.warnings || []).find(w => w?.code === 'saved-data-freshness' && Array.isArray(w.notAssessed))?.notAssessed;
	const list = named || doc?.freshness?.notAssessed || [];
	return list.map(t => `${t.name || t.artifactTargetId || 'project'} — ${t.packages} ${t.group} package(s)${(t.ecosystems || []).length ? ` (${t.ecosystems.join(', ')})` : ''}`);
}

module.exports = { openCounts, migrateFollowedKeys, platformRoles, platformKey, foldPlatforms, notAssessedTargets, eolEvents, EOL_SOON_DAYS, compareChecks, carryForward, followedBase, openFindings, targetKeys, findingKey, atLevel, rank, LEVEL_RANK, normalized };
