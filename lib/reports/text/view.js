'use strict';
/**
 * lib/reports/text/view.js — what a text template sees: prepared values only, translated, counted and
 * truncated per channel, so that a template holds no logic. Built from a vigievuln-watch-alert/1 alert
 * or from a vigievuln-delta/1 delta (lib/reports/delta). Marks come from the severity scale
 * (lib/reports/html/app/severity.js): 💣 🚨 ⚠️ 🔔 ℹ️, ☠️ KEV, ☣️ contaminated, 🪦 EOL, or their ASCII fallbacks
 * ([CRIT] … [INFO], [KEV], [MAL], [EOL]). A sign is never followed by aligned columns: emoji widths vary.
 */
const S = require('../html/app/severity.js');
const { alertCounts } = require('../delta');

const SEV = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'];
const rank = s => { const i = SEV.indexOf(String(s || 'UNKNOWN').toUpperCase()); return i < 0 ? 4 : i; };
const plural = (lang, n, one, many) => (lang === 'fr' ? n < 2 : n === 1) ? one : many;

const WORDS = {
	en: {
		types: { new: 'New', worse: 'Worse', 'fix-available': 'Fix now available', resolved: 'Resolved', 'check-failing': 'Check failing', 'stale-inventory': 'Inventory too old', eol: 'End of life', 'eol-soon': 'End of life soon' },
		event: { new: 'New', worse: 'Worse', 'fix-available': 'Fix available', resolved: 'Resolved', 'check-failing': 'Check failing', 'stale-inventory': 'Inventory too old', eol: 'End of life', 'eol-soon': 'End of life soon' },
		kind: { project: 'Project', system: 'System', fleet: 'Fleet' },
		line: { new: ['new', 'new'], worse: ['worse', 'worse'], fixAvailable: ['fix available', 'fixes available'], eol: ['end of life', 'ends of life'], eolSoon: ['end of life soon', 'ends of life soon'],
			failing: ['check failing', 'checks failing'], stale: ['inventory too old', 'inventories too old'], resolved: ['resolved', 'resolved'] },
		none: 'no change at the level followed',
		incompleteHead: 'partly checked',
		alerts: n => `${n} alert${n === 1 ? '' : 's'}`, resolvedN: n => `${n} resolved`, crit: n => `${n} critical`,
		failing: 'checks are failing', stale: 'its inventory is too old', kevWas: 'not known exploited before',
		eolHead: (reached, names) => `${names}: ${reached ? 'end of life' : 'end of life soon'}`,
		levelWord: { kev: 'known exploited only', critical: 'critical', high: 'high and above', medium: 'medium and above', low: 'all' },
		kevLine: n => `${n} known exploited`,
		noDate: 'collection date unknown', today: 'today', dayAgo: '1 day ago', daysAgo: n => `${n} days ago`,
		collected: (at, ago) => `collected ${at}, ${ago}`, packagesAgain: at => `; packages read again ${at}`,
		other: { eol: 'End of life', obsolete: 'Obsolete components', outdated: 'Outdated versions', licenses: 'Licenses' },
		side: { baseline: 'in the baseline, absent from the current audit', current: 'absent from the baseline, in the current audit' },
	},
	fr: {
		types: { new: 'Nouvelles', worse: 'Aggravées', 'fix-available': 'Correctif désormais disponible', resolved: 'Résolues', 'check-failing': 'Vérification en échec', 'stale-inventory': 'Inventaire trop ancien', eol: 'Fin de vie', 'eol-soon': 'Fin de vie proche' },
		event: { new: 'Nouvelle', worse: 'Aggravée', 'fix-available': 'Correctif disponible', resolved: 'Résolue', 'check-failing': 'Vérification en échec', 'stale-inventory': 'Inventaire trop ancien', eol: 'Fin de vie', 'eol-soon': 'Fin de vie proche' },
		kind: { project: 'Projet', system: 'Système', fleet: 'Parc' },
		line: { new: ['nouvelle', 'nouvelles'], worse: ['aggravée', 'aggravées'], fixAvailable: ['correctif disponible', 'correctifs disponibles'], eol: ['fin de vie', 'fins de vie'], eolSoon: ['fin de vie proche', 'fins de vie proches'],
			failing: ['vérification en échec', 'vérifications en échec'], stale: ['inventaire trop ancien', 'inventaires trop anciens'], resolved: ['résolue', 'résolues'] },
		none: 'aucun changement au niveau suivi',
		incompleteHead: 'vérifié en partie',
		alerts: n => `${n} alerte${n > 1 ? 's' : ''}`, resolvedN: n => `${n} résolue${n > 1 ? 's' : ''}`, crit: n => `${n} critique${n > 1 ? 's' : ''}`,
		failing: 'les vérifications échouent', stale: 'son inventaire est trop ancien', kevWas: 'pas connue comme exploitée auparavant',
		eolHead: (reached, names) => `${names}\u00A0: ${reached ? 'fin de vie' : 'fin de vie proche'}`,
		levelWord: { kev: 'exploitées connues seulement', critical: 'critiques', high: 'majeures et plus', medium: 'modérées et plus', low: 'toutes' },
		kevLine: n => n > 1 ? `${n} connues comme exploitées` : `${n} connue comme exploitée`,
		noDate: 'date de collecte inconnue', today: "aujourd'hui", dayAgo: 'il y a 1 jour', daysAgo: n => `il y a ${n} jours`,
		collected: (at, ago) => `collecté le ${at}, ${ago}`, packagesAgain: at => `\u202F; paquets relus le ${at}`,
		other: { eol: 'Fins de vie', obsolete: 'Composants obsolètes', outdated: 'Versions en retard', licenses: 'Licences' },
		side: { baseline: 'présente dans la référence, absente de l’audit actuel', current: 'absente de la référence, présente dans l’audit actuel' },
	},
};
const words = lang => WORDS[lang] || WORDS.en;

// The watch writes its own notices in English (lib/watch/check.js); a French alert says them in French.
// The values inside (a count, a command, the failure recorded) stay as written.
const NOTICE_FR = [
	[/^the inventory assessed was collected (\d+) days ago \(more than (\d+)\); collect it again: (.+)$/s, (n, max, cmd) => `l’inventaire évalué a été collecté il y a ${n} jours (plus de ${max}) ; le collecter à nouveau : ${cmd}`],
	[/^the last (\d+) checks failed; the last one: (.+)$/s, (n, failure) => `les ${n} dernières vérifications ont échoué ; la dernière : ${failure}`],
	[/^the last (\d+) checks were incomplete; the last one: (.+)$/s, (n, reasons) => `les ${n} dernières vérifications étaient incomplètes ; la dernière : ${reasons}`],
	[/^the last (\d+) checks were not complete; the last one failed: (.+)$/s, (n, failure) => `les ${n} dernières vérifications n’étaient pas complètes ; la dernière a échoué : ${failure}`],
	[/^the saved state of this entry could not be read \(state\.json and its copy\); this check was compared with the findings kept on disk; the alerts and failures it recorded are lost$/, () => 'l’état enregistré de cette entrée était illisible (state.json et sa copie) ; cette vérification a été comparée aux résultats conservés sur le disque ; les alertes et échecs qu’il consignait sont perdus'],
	[/^the saved state of this entry could not be read \(state\.json and its copy\) and no earlier findings are kept; every finding at the level is alerted as new$/, () => 'l’état enregistré de cette entrée était illisible (state.json et sa copie) et aucun résultat antérieur n’est conservé ; chaque vulnérabilité au niveau choisi est signalée comme nouvelle'],
];
function noticeText(message, lang) {
	if (lang !== 'fr' || typeof message !== 'string') return message || '';
	for (const [re, fr] of NOTICE_FR) { const m = re.exec(message); if (m) return fr(...m.slice(1)).replace(/ ([:;])/g, (_, p) => (p === ':' ? '\u00A0' : '\u202F') + p); }
	return message;
}

// "2026-12-21T08:00:00.000Z" → "2026-12-21 08:00 UTC"; a date alone stays a date.
function when(iso) {
	if (!iso) return '';
	const s = String(iso);
	return /T\d\d:\d\d/.test(s) ? s.replace('T', ' ').replace(/:\d\d(?:\.\d+)?(?:Z|[+-]00:?00)$/, ' UTC') : s;
}

/** "collected 2026-12-21 08:14 UTC, 3 days ago" (and a later package refresh). */
function collectionText(collection, now = new Date().toISOString(), lang = 'en') {
	const w = words(lang);
	if (!collection?.collectedAt) return w.noDate;
	const days = Math.floor((Date.parse(now) - Date.parse(collection.collectedAt)) / 86400000);
	const ago = days <= 0 ? w.today : days === 1 ? w.dayAgo : w.daysAgo(days);
	return w.collected(when(collection.collectedAt), ago) + (collection.packagesAt ? w.packagesAgain(when(collection.packagesAt)) : '');
}

const eolName = e => String(e.product || '?') + (e.cycle && !String(e.product || '').includes(e.cycle) ? ' ' + e.cycle : '');

/**
 * The view of an alert (or of a delta: every event, at every level).
 * options: lang, perGroup (events listed per group, the rest counted), ascii (ASCII marks), brand { name },
 * now (reference date of ages), extra (merged into the view: what one caller alone knows).
 */
function alertView(source, { lang = 'en', perGroup = 20, ascii = false, brand = {}, now = null, extra = {} } = {}) {
	const w = words(lang);
	const isDelta = source.schema === 'vigievuln-delta/1';
	const checkedAt = isDelta ? source.current?.generatedAt : source.checkedAt;
	// The check's verification (lib/freshness/verification.js), said with the one statement in the alert's language.
	const verification = isDelta ? source.current?.verification : source.check?.verification;
	const said = verification ? require('../../freshness/statement').statement(verification, { lang, context: 'alert' }) : null;
	const complete = verification ? verification.state === 'complete' : isDelta ? source.current?.complete !== false : source.check?.complete !== false;
	const reasons = said ? said.lines.filter(l => l.level === 'warn').map(l => l.text) : isDelta ? source.current?.incomplete || [] : source.check?.incomplete || [];
	const checkedLine = said ? said.lines.filter(l => l.level !== 'warn').map(l => l.text).join(' · ') : '';
	const events = source.events || [];
	const isEol = e => e.type === 'eol' || e.type === 'eol-soon';
	const findings = events.filter(e => !['check-failing', 'stale-inventory'].includes(e.type) && !isEol(e));
	const active = findings.filter(e => e.type !== 'resolved');
	const nSev = level => active.filter(e => rank(e.severity) === level).length;
	const kev = active.filter(e => e.kev).length, critical = nSev(0);
	// One count for every channel and the JSON summary (lib/reports/delta alertCounts): the events that call
	// for attention, then what was resolved, apart.
	const { alerts: alertCount, resolved } = alertCounts(events);
	const countLine = [alertCount ? w.alerts(alertCount) : null, resolved ? w.resolvedN(resolved) : null].filter(Boolean).join(', ');
	// A delta of two audits carries its end of life apart; an alert of a watch check, as events.
	const eolList = (source.endOfLife || events.filter(isEol)).filter(e => e.type !== 'eol-unchanged');
	const mark = level => S.mark(level, { ascii, lang });
	const tag = level => S.text(level, lang, { ascii });

	// Subject: what happened, then what is worst. Only notices: say so in words.
	const only = events.length === 1 ? events[0].type : null;
	const eolEvents = events.filter(isEol);
	const eolOnly = eolEvents.length && eolEvents.length === events.length;
	const what = only === 'check-failing' ? w.failing : only === 'stale-inventory' ? w.stale
		: eolOnly ? `${mark('eol')} ${w.eolHead(eolEvents.some(e => e.type === 'eol'), [...new Set(eolEvents.map(eolName))].join(', '))}`
		: countLine || (eolList.length ? '' : w.none);
	const parts = [critical ? `${mark(0)} ${w.crit(critical)}` : null, kev ? `${mark('kev')} ${kev} KEV` : null, eolList.length && !eolOnly ? `${mark('eol')} ${eolList.length} EOL` : null].filter(Boolean);
	// An incomplete check never reads as a clean one in a subject or a title: its state comes first.
	const headlineState = complete ? '' : w.incompleteHead + (lang === 'fr' ? '\u00A0: ' : ': ');
	const headline = headlineState + (what ? what + (parts.length ? ` (${parts.join(', ')})` : '') : parts.join(', '));

	const counts = { new: 0, worse: 0, fixAvailable: 0, resolved: 0 };
	const key = { new: 'new', worse: 'worse', 'fix-available': 'fixAvailable', resolved: 'resolved' };
	for (const e of findings) if (key[e.type]) counts[key[e.type]]++;
	// The alerts by kind, then the resolved: the parts add up to the count of the subject.
	const byKind = { new: counts.new, worse: counts.worse, fixAvailable: counts.fixAvailable, eol: events.filter(e => e.type === 'eol').length, eolSoon: events.filter(e => e.type === 'eol-soon').length,
		failing: events.filter(e => e.type === 'check-failing').length, stale: events.filter(e => e.type === 'stale-inventory').length, resolved };
	const summaryLine = Object.entries(byKind).filter(([, n]) => n).map(([k, n]) => `${n} ${w.line[k][plural(lang, n, 0, 1)]}`).join(', ') || w.none;

	const eventView = e => {
		const resolvedType = e.type === 'resolved', i = rank(e.severity);
		return {
			type: e.type, typeLabel: w.event[e.type] || e.type, id: e.id || '', kev: !!e.kev, kevTag: tag('kev'), malicious: !!e.malicious, malTag: tag('mal'),
			mark: mark(i), severity: S.word(i, lang), severityText: tag(i), score: typeof e.score === 'number' ? e.score.toFixed(1) : '',
			package: e.package || '?', version: e.version || '', where: [e.ecosystem, e.distribution].filter(Boolean).join(' · '),
			target: e.target && e.target !== 'host' ? e.target : '',
			fixedIn: resolvedType ? '' : e.fixedIn || '', noFix: !resolvedType && !e.fixedIn, resolved: resolvedType,
			before: e.type === 'worse' && e.previous ? tag(rank(e.previous.severity)) + (e.kev && !e.previous.kev ? ', ' + w.kevWas : '') : '',
			link: e.link || '', side: e.side ? w.side[e.side] || e.side : '',
		};
	};
	const groups = ['new', 'worse', 'fix-available', 'resolved'].map(type => {
		const list = findings.filter(e => e.type === type);
		return { type, label: w.types[type], count: list.length, more: Math.max(0, list.length - perGroup), events: list.slice(0, perGroup).map(eventView) };
	}).filter(g => g.count);
	const notices = events.filter(e => ['check-failing', 'stale-inventory'].includes(e.type)).map(e => ({ type: e.type, label: w.event[e.type], message: noticeText(e.message, lang) }));
	const kind = source.entry?.kind || 'project';
	const collection = !isDelta || source.collection ? source.collection : null;
	return {
		brand: { name: brand.name || 'VigieVuln', footer: brand.footer || '' },
		entry: { name: source.entry?.name || '', kind, kindLabel: w.kind[kind] || kind, source: source.entry?.source || '', tags: (source.entry?.tags || []).join(', ') },
		watchCommand: `vigievuln ${kind === 'system' ? 'system ' : ''}watch update ${source.entry?.name || ''}`,
		checkedAt: when(checkedAt), baselineAt: isDelta ? when(source.baseline?.generatedAt) : '',
		level: source.level || '', levelLabel: w.levelWord[source.level] || source.level || '',
		// The alerts and the resolved, as the subject and the JSON summary count them (alertsLine: "6 alerts, 1 resolved");
		// findingAlerts: something to count. The end of life is also listed apart (eol).
		alerts: alertCount, resolvedCount: resolved, findingAlerts: alertCount + resolved, alertsLine: countLine, kev, kevLine: w.kevLine(kev), kevTag: tag('kev'), critical, headline, headlineState, summaryLine,
		incomplete: complete ? false : { reasons: reasons.join('; ') || (lang === 'fr' ? 'voir le rapport' : 'see the report'),
			// The sentence every channel shows: the verification's own, or the reasons of a document without one.
			text: said ? reasons.join(' · ') : lang === 'fr' ? `Vérifié en partie : ${reasons.join(' ; ') || 'voir le rapport'} ; rien n’est annoncé résolu pour ce qui n’a pas été vérifié.`
				: `Partly checked: ${reasons.join('; ') || 'see the report'}; nothing is announced resolved for what was not checked.` },
		checked: checkedLine ? { line: checkedLine } : false,
		baselineIncomplete: isDelta && source.baseline ? source.baseline.complete === false : false,
		collection: kind === 'system' && collection?.collectedAt ? { text: collectionText(collection, now || checkedAt || new Date().toISOString(), lang) } : false,
		counts: { new: counts.new, worse: counts.worse, fixAvailable: counts.fixAvailable, resolved: counts.resolved,
			unchanged: source.summary?.unchanged ?? '', unassessed: isDelta ? (source.unassessed || []).length : 0,
			unassessedBaseline: isDelta ? (source.unassessed || []).filter(e => e.side === 'baseline').length : 0, unassessedCurrent: isDelta ? (source.unassessed || []).filter(e => e.side === 'current').length : 0 },
		notices, groups,
		eol: eolList.map(e => ({ eolTag: tag('eol'), product: eolName(e), since: e.since || '?', moveTo: e.moveTo || '', target: e.target || '', soon: e.type === 'eol-soon' })),
		unassessed: isDelta ? (source.unassessed || []).length : 0,
		unassessedList: isDelta ? (source.unassessed || []).slice(0, perGroup).map(eventView) : [],
		other: isDelta && source.other ? Object.entries(source.other).map(([k, v]) => ({ label: w.other[k] || k, added: v.added, removed: v.removed, unchanged: v.unchanged, unassessed: v.unassessed || 0 })) : [],
		report: source.report || '',
		...extra,
	};
}

module.exports = { alertView, collectionText, noticeText, when, WORDS, rank };
