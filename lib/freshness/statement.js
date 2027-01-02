'use strict';
/**
 * The one statement of a verification (lib/freshness/verification.js), in every output: the end of a
 * scan, the report's badge and banner, a watch alert, the status page. Same words in French and
 * English, chosen at rendering.
 *
 *   complete  "Complete as of <date> · N packages checked": neutral, online as offline; the date is the
 *             oldest counting check, its source named only when the others are more recent.
 *   partial   one statement of how many units were not checked, where, why, and the remedy; the rest stands.
 *   a limit the user asked for (--max-age, strict): said as such, with the date the results are from.
 * At most three lines: the checked line, the not-checked line, one note.
 */
// Singular for one (a formatted number: "1"), plural otherwise.
const pl = (n, one, many) => String(n).replace(/\D/g, '') === '1' ? one : many;
const T = {
	en: {
		complete: (d, src, n) => `Complete as of ${d}${src ? ` (${src})` : ''} · ${n} ${n === '1' ? 'package' : 'packages'} checked`,
		checked: (d, src, v, t) => `Checked as of ${d}${src ? ` (${src})` : ''}: ${v} of ${t} ${pl(t, 'package', 'packages')}`,
		allPackages: (d, src, n) => `Checked as of ${d}${src ? ` (${src})` : ''} · ${n} ${n === '1' ? 'package' : 'packages'} checked`,
		noPackage: 'no package to check',
		archive: d => `archive of ${d}`, inventory: d => `inventory of ${d}`, inventoryOld: (d, limit) => `inventory of ${d}, older than ${limit}: collect it again`,
		unverified: (c, t) => `Not checked: ${c} of ${t} ${pl(t, 'package', 'packages')}`,
		exploitation: c => `exploitation not checked for ${c} CVE`,
		rating: c => `rating not checked for ${c} CVE`,
		checks: c => `${c} ${c === '1' ? 'check' : 'checks'} not done`,
		beyond: (c, t, d, limit) => `Beyond the limit asked for (${limit}): ${c} of ${t} ${pl(t, 'package', 'packages')} — results given from the data of ${d}`,
		nothing: 'an absence of findings proves nothing for them',
		rest: 'the rest stands',
		resolved: 'nothing is announced resolved for them',
		complementary: list => `Complementary check not done: ${list}`,
		notCheckable: c => `Not checkable: ${c}`,
		cause: { 'not-saved': () => 'not in the saved data', 'source-unreachable': s => `${s} did not answer`, 'source-refused': s => `${s} refused the request`,
			'time-budget': () => 'time budget spent', expired: (s, d, l) => `last checked on ${d}, more than ${l} ago`, unreadable: () => 'could not be read', error: () => 'internal error' },
		remedy: { 'not-saved': '`vigievuln cache prepare` on a connected machine, then `cache import`', 'source-refused': '`vigievuln login`',
			'time-budget': 'run again: what was fetched is saved', 'source-unreachable': 'run again later', expired: 'run online' },
		reason: { 'version-unknown': 'version unknown', 'no-source': 'no source covers them', 'no-identity': 'no identity a source knows', private: 'private',
			'not-found': 'not in the public registry', excluded: 'source excluded by option' },
		label: { complete: d => `Complete as of ${d}`, partial: n => `Partly checked · ${n} not checked`, none: 'Not checked', beyond: d => `Beyond the limit asked for · data of ${d}` },
		banner: (c, t, where, why, d) => `${c} of ${t} ${pl(t, 'package', 'packages')} could not be checked${where ? ` (${where})` : ''}: ${why}.${d ? ` The rest of the report stands as of ${d}.` : ''}`,
		bannerOther: (what, why, d) => `${what}: ${why}.${d ? ` The rest of the report stands as of ${d}.` : ''}`,
		unit: { d: 'd', h: 'h', m: 'min', s: 's' }, todo: 'to do', sep: ': ',
	},
	fr: {
		complete: (d, src, n) => `Complet au ${d}${src ? ` (${src})` : ''} · ${n} ${n === '1' ? 'paquet vérifié' : 'paquets vérifiés'}`,
		checked: (d, src, v, t) => `Vérifié au ${d}${src ? ` (${src})` : ''} : ${v} ${pl(v, 'paquet', 'paquets')} sur ${t}`,
		allPackages: (d, src, n) => `Vérifié au ${d}${src ? ` (${src})` : ''} · ${n} ${n === '1' ? 'paquet vérifié' : 'paquets vérifiés'}`,
		noPackage: 'aucun paquet à vérifier',
		archive: d => `archive du ${d}`, inventory: d => `inventaire du ${d}`, inventoryOld: (d, limit) => `inventaire du ${d}, plus ancien que ${limit} : à collecter de nouveau`,
		unverified: (c, t) => `${pl(c, 'Non vérifié', 'Non vérifiés')} : ${c} ${pl(c, 'paquet', 'paquets')} sur ${t}`,
		exploitation: c => `exploitation non vérifiée pour ${c} CVE`,
		rating: c => `gravité non vérifiée pour ${c} CVE`,
		checks: c => `${c} ${c === '1' ? 'contrôle non fait' : 'contrôles non faits'}`,
		beyond: (c, t, d, limit) => `Au-delà de la limite demandée (${limit}) : ${c} ${pl(c, 'paquet', 'paquets')} sur ${t} — résultats donnés d\u2019après les données du ${d}`,
		nothing: 'l\u2019absence de résultat ne prouve rien pour eux',
		rest: 'le reste est établi',
		resolved: 'rien n\u2019est annoncé résolu pour eux',
		complementary: list => `Contrôle complémentaire non fait : ${list}`,
		notCheckable: c => `Non vérifiables : ${c}`,
		cause: { 'not-saved': () => 'absents des données enregistrées', 'source-unreachable': s => `${s} n\u2019a pas répondu`, 'source-refused': s => `${s} a refusé la requête`,
			'time-budget': () => 'budget de temps épuisé', expired: (s, d, l) => `dernière vérification le ${d}, il y a plus de ${l}`, unreadable: () => 'lecture impossible', error: () => 'erreur interne' },
		remedy: { 'not-saved': '`vigievuln cache prepare` sur une machine connectée, puis `cache import`', 'source-refused': '`vigievuln login`',
			'time-budget': 'relancer : ce qui a été obtenu est enregistré', 'source-unreachable': 'relancer plus tard', expired: 'relancer en ligne' },
		reason: { 'version-unknown': 'version inconnue', 'no-source': 'aucune source ne les couvre', 'no-identity': 'sans identité connue d\u2019une source', private: 'privés',
			'not-found': 'introuvables sur le registre public', excluded: 'source exclue par option' },
		label: { complete: d => `Complet au ${d}`, partial: n => `Vérifié en partie · ${n} ${pl(n, 'non vérifié', 'non vérifiés')}`, none: 'Non vérifié', beyond: d => `Au-delà de la limite demandée · données du ${d}` },
		banner: (c, t, where, why, d) => `${c} ${pl(c, 'paquet', 'paquets')} sur ${t} ${pl(c, 'n\u2019a pas pu être vérifié', 'n\u2019ont pas pu être vérifiés')}${where ? ` (${where})` : ''} : ${why}.${d ? ` Le reste du rapport est établi au ${d}.` : ''}`,
		bannerOther: (what, why, d) => `${what} : ${why}.${d ? ` Le reste du rapport est établi au ${d}.` : ''}`,
		unit: { d: 'j', h: 'h', m: 'min', s: 's' }, todo: 'à faire', sep: ' : ',
	},
};
const SOURCE_LABELS = {
	en: { osv: 'OSV', nvd: 'NVD', kev: 'KEV', epss: 'EPSS', euvd: 'EUVD', certfr: 'CERT-FR', gcve: 'GCVE', cveproject: 'CVE list', vigievuln: 'VigieVuln advisories',
		rubysec: 'RubySec', packagist: 'Packagist advisories', github: 'GitHub advisories', retire: 'retire.js', debian: 'Debian tracker', freexian: 'Freexian',
		redhat: 'Red Hat', alpine: 'Alpine tracker', chainguard: 'Chainguard OSV', azurelinux: 'Azure Linux OVAL', nginx: 'nginx advisories', msrc: 'MSRC', android: 'Android bulletins', 'app-indicators': 'lists of malicious applications',
		wordfence: 'Wordfence', wpvulnerability: 'WPVulnerability', drupal: 'Drupal advisories', eol: 'endoflife.date' },
	fr: { cveproject: 'liste CVE', vigievuln: 'avis VigieVuln', packagist: 'avis Packagist', github: 'avis GitHub', debian: 'suivi Debian', alpine: 'suivi Alpine', chainguard: 'OSV Chainguard',
		android: 'bulletins Android', 'app-indicators': 'listes d’applications malveillantes', drupal: 'avis Drupal', nginx: 'avis nginx', azurelinux: 'OVAL Azure Linux', redhat: 'Red Hat' },
};
const sourceLabel = (id, lang = 'en') => SOURCE_LABELS[lang]?.[id] || SOURCE_LABELS.en[id] || id || (lang === 'fr' ? 'la source' : 'the source');
const num = (x, lang) => String(x).replace(/\B(?=(\d{3})+(?!\d))/g, lang === 'fr' ? '\u202f' : ',');
const day = at => at ? String(at).slice(0, 10) : '?';
const localDay = (at, lang) => { if (!at) return '?'; const [y, m, d] = String(at).slice(0, 10).split('-'); return lang === 'fr' ? `${d}/${m}/${y}` : `${y}-${m}-${d}`; };
const cap = (list, max) => list.length > max ? [...list.slice(0, max), `+${list.length - max}`] : list;
function duration(text, t) {
	const m = /^(\d+(?:\.\d+)?)(d|h|m|s)$/.exec(String(text || ''));
	return m ? `${m[1]} ${t.unit[m[2]]}` : String(text || '?');
}

/**
 * → {state, label, banner, lines: [{level: 'ok'|'note'|'warn', text}], short}
 *   context 'scan' (end of a scan, report) or 'alert' (a watch alert: "nothing is announced resolved").
 *   dates   'iso' (terminal, alerts, JSON) or 'local' (HTML report).
 */
function statement(v, { lang = 'en', context = 'scan', dates = 'iso' } = {}) {
	const t = T[lang] || T.en, L = lang in T ? lang : 'en';
	const d = at => dates === 'local' ? localDay(at, L) : day(at);
	if (!v) return { state: null, label: null, banner: null, lines: [], short: null };
	const c = v.coordinates || { total: 0, verified: 0, unverified: 0, notCheckable: 0 };
	const groups = v.unverified || [];
	// A watch says the date of its inventory, and reminds once of an old one, on its own lines (lib/watch/check.js).
	const tail = [v.archive?.createdAt && t.archive(d(v.archive.createdAt)), context !== 'alert' && v.inventory?.collectedAt && (v.inventory.older
		? t.inventoryOld(d(v.inventory.collectedAt), duration(v.inventory.maxAge, t)) : t.inventory(d(v.inventory.collectedAt)))].filter(Boolean);
	const src = v.asOfSource ? sourceLabel(v.asOfSource, L) : null;
	const lines = [];
	const pkgGroups = groups.filter(g => g.unit === 'package'), otherGroups = groups.filter(g => g.unit !== 'package');
	if (v.state === 'complete') {
		lines.push({ level: 'ok', text: [c.total ? t.complete(d(v.asOf), src, num(c.total, L)) : `${t.label.complete(d(v.asOf || v.checkedAt))} · ${t.noPackage}`, ...tail].join(' · ') });
	} else {
		if (c.verified) lines.push({ level: 'ok', text: [c.unverified ? t.checked(d(v.asOf), src, num(c.verified, L), num(c.total, L)) : t.allPackages(d(v.asOf), src, num(c.verified, L)), ...tail].join(' · ') });
		// The user's own limit (--max-age, strict) is said as such, with the date the results are from.
		const beyond = pkgGroups.length && groups.every(g => g.cause === 'expired' && g.explicit);
		if (beyond) {
			const since = groups.map(g => g.since).filter(Boolean).sort()[0];
			const cves = otherGroups.filter(g => g.aspect === 'exploitation').reduce((n, g) => n + g.count, 0);
			lines.push({ level: 'warn', text: t.beyond(num(c.unverified, L), num(c.total, L), d(since), duration(pkgGroups[0].limit, t)) + (cves ? ` · ${t.exploitation(num(cves, L))}` : '') });
		} else {
			const why = g => {
				const f = t.cause[g.cause] || t.cause.error;
				return f(sourceLabel(g.source, L), g.since ? d(g.since) : '?', duration(g.limit, t));
			};
			const parts = [];
			if (pkgGroups.length) {
				const where = cap([...new Set(pkgGroups.flatMap(g => [g.scope, ...(g.targets || [])]).filter(Boolean))], 3);
				parts.push(`${t.unverified(num(c.unverified, L), num(c.total, L))}${where.length ? ` (${where.join(', ')})` : ''} — ${cap([...new Set(pkgGroups.map(why))], 2).join(lang === 'fr' ? ' ; ' : '; ')}`);
			}
			for (const g of otherGroups) {
				const what = g.aspect === 'exploitation' ? t.exploitation(num(g.count, L)) : g.aspect === 'rating' ? t.rating(num(g.count, L))
					: `${t.checks(num(g.count, L))}${g.targets?.length ? ` (${g.targets.join(', ')})` : ''}`;
				parts.push(`${parts.length ? what : what.charAt(0).toUpperCase() + what.slice(1)} — ${why(g)}`);
			}
			const remedies = [...new Set(groups.map(g => t.remedy[g.cause]).filter(Boolean))];
			const end = context === 'alert' ? t.resolved : c.verified || !pkgGroups.length ? t.rest : t.nothing;
			lines.push({ level: 'warn', text: `${parts.join(' · ')} — ${end}${remedies.length === 1 ? ` · ${t.todo}${t.sep}${remedies[0]}` : ''}` });
		}
	}
	const notes = [];
	if ((v.complementaryNotDone || []).length) notes.push(t.complementary(cap(v.complementaryNotDone.map(x => sourceLabel(x.source, L)), 2).join(', ')));
	const nc = (v.notCheckable || []).filter(n => n.unit !== 'cve');
	if (c.notCheckable) notes.push(`${t.notCheckable(num(c.notCheckable, L))} (${cap(nc.map(r => `${t.reason[r.reason] || r.reason} ${num(r.count, L)}`), 3).join(' · ')})`);
	if (notes.length) lines.push({ level: 'note', text: notes.join(' · ') });
	const unchecked = c.unverified + otherGroups.reduce((n, g) => n + (g.unit === 'cve' ? 0 : g.count), 0);
	// Nothing counts but every package's results are given (past the user's own limit): never "not checked".
	const beyondAll = !c.verified && !v.nothingChecked && pkgGroups.length && pkgGroups.every(g => g.cause === 'expired');
	const label = v.state === 'complete' ? t.label.complete(d(v.asOf || v.checkedAt)) : c.verified ? t.label.partial(num(unchecked || groups.reduce((n, g) => n + g.count, 0), L))
		: beyondAll ? t.label.beyond(d(pkgGroups.map(g => g.since).filter(Boolean).sort()[0])) : t.label.none;
	let banner = null;
	if (v.state !== 'complete') {
		const first = lines.find(l => l.level === 'warn')?.text || '';
		if (pkgGroups.length && !otherGroups.length) {
			const where = cap([...new Set(pkgGroups.flatMap(g => [g.scope, ...(g.targets || [])]).filter(Boolean))], 3).join(', ');
			const why = [...new Set(pkgGroups.map(g => (t.cause[g.cause] || t.cause.error)(sourceLabel(g.source, L), g.since ? d(g.since) : '?', duration(g.limit, t))))].join(lang === 'fr' ? ' ; ' : '; ');
			banner = t.banner(num(c.unverified, L), num(c.total, L), where, why, c.verified ? d(v.asOf) : null);
		} else banner = first.replace(/ · (to do|à faire)\s?:.*$/, '');
	}
	return { state: v.state, label, banner, lines, short: lines.find(l => l.level !== 'note')?.text || null };
}
const MARK = { ok: '✔', note: '·', warn: '⚠' };
/** The lines as the terminal prints them. */
const render = s => (s?.lines || []).map(l => `${MARK[l.level]} ${l.text}`);

module.exports = { statement, render, sourceLabel, T };
