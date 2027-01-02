/* lib/reports/html/app/dispatch.js — hand-over texts built from the remediation plan: AI-agent prompt, ticket (Markdown),
   JSON work items, CSV, and a text summary. Pure: (context, actions) → text. Runs in Node and in
   the browser.

   The prompt is short on purpose: a goal, the target, and the facts an agent cannot know (what to
   fix, current and target versions where known, what is exploited, how to check with VigieVuln).
   The method and the responsibility for the result are the agent's.

   Package names and paths come from scanned content: they are neutralised for the format they are
   written into. */
(function (root, factory) {
	if (typeof module === 'object' && module.exports) module.exports = factory(require('./render.js'), require('./severity.js'), require('./typography.js'));
	else root.VVDispatch = factory(root.VVRender, root.VVSeverity, root.VVTypo);
})(typeof self !== 'undefined' ? self : this, function (R, S, TYPO) {
	'use strict';
	const SEV = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'];
	const code = s => '`' + String(s ?? '').replace(/`/g, "'").replace(/[\r\n]+/g, ' ') + '`';
	// Text from scanned content (names, paths, target names) in a Markdown ticket: its Markdown is inert (a link,
	// an image, HTML read as text); a URL is quoted as code (an autolink is not escaped by a backslash).
	const URL_LIKE = /:\/\/|\bwww\./i;
	const md = s => { const t = String(s ?? '').replace(/[\r\n]+/g, ' '); return /^`[^`]*`$/.test(t) ? t : URL_LIKE.test(t) ? code(t) : t.replace(/[\\`*_[\]()<>!#~]/g, '\\$&'); };
	const cell = s => md(s).replace(/\|/g, '\\|');
	const line = s => md(s);
	// An advisory id or a version comes from a feed: written as is only when it has the shape of one, else
	// quoted as code (an id carrying a sentence never reads as an instruction in a prompt; a URL is no version).
	const tok = s => /^[A-Za-z0-9][A-Za-z0-9._:+~^@\/-]{0,79}$/.test(String(s ?? '')) && !URL_LIKE.test(String(s)) ? String(s) : code(String(s ?? '').slice(0, 80));
	const fill = (text, vars) => text.replace(/\{(\w+)\}/g, (_, k) => vars[k] ?? '');

	const L = {
		fr: {
			sec: 'Sécurité', target: 'Cible', priority: 'Priorité', change: 'Changement', where: 'Où', addresses: 'Traite', status: 'Statut de la version cible',
			xpWord: 'exploitée|exploitées', notfixed: 'Non traité par ce changement', verify: 'Vérification', source: 'Source',
			chains: 'Chemins de dépendance', hint: 'Indice de migration', assignee: 'Responsable',
			fixcol: 'Correctif indiqué par l’avis', exploitedcol: 'Exploitée', none: 'aucun', tbd: 'à établir',
			goal: 'Objectif : mettre à jour {kind} {name} pour faire disparaître les vulnérabilités ci-dessous. La méthode est la tienne et tu es responsable du résultat : ça doit construire, les tests doivent passer et la vérification finale doit être propre.',
			goalSystem: 'Objectif : mettre à jour {kind} {name} pour faire disparaître les vulnérabilités ci-dessous. La méthode est la tienne et tu es responsable du résultat : le service doit tourner comme avant et la vérification finale doit être propre.',
			facts: 'Faits (scan VigieVuln {v} du {d}), le plus urgent d’abord :',
			noTarget: 'pas de version cible établie : à toi de la choisir', candidate: 'dernière version publiée', verified: 'corrigée d’après les avis',
			inFile: 'dans', cves: 'vulnérabilité|vulnérabilités', kevFixed: 'corrigée en',
			migrate: 'quitter {p}, en fin de vie depuis le {d} : passer à {to}', eolWord: 'Fin de vie',
			image: 'reconstruire ou réétiqueter l’image (actuelle : {from})', imageEnded: '{p} est en fin de vie : passer l’image {from} à une branche maintenue ({to})', packages: 'appliquer les mises à jour des paquets système', windows: 'installer la mise à jour cumulative Windows', android: 'installer la mise à jour de sécurité Android', androidApp: 'mettre à jour depuis son magasin d’applications', reboot: 'redémarrer sur le noyau déjà installé',
			checkSource: 'Vérifier avec VigieVuln : `vigievuln scan <racine> --report-json apres.json`, puis `vigievuln diff findings.json apres.json`. Ces identifiants doivent sortir résolus, sans nouvelle entrée. Pour un projet sous veille : `vigievuln watch check`.',
			checkSystem: 'Vérifier avec VigieVuln : `vigievuln system scan <référence ou chemin> --report-json apres.json`, puis `vigievuln diff findings.json apres.json`. Pour un système sous veille : `vigievuln system watch collect <nom>`, qui confirme ce qui est résolu.',
			report: 'Rends compte : ce que tu as changé, ce qui reste ouvert et pourquoi.',
			kinds: { project: 'le projet', application: 'l’instance', image: 'l’image', system: 'le système', unresolved: 'la cible' },
			ticketTitle: 'Mettre à jour {name} — {changes}, {cves}', changes: '{n} changement|{n} changements', cveCount: '{n} vulnérabilité|{n} vulnérabilités', cols: ['Composant', 'Actuel', 'Cible', 'Où', 'Vulnérabilités', 'Pire', 'Exploitées'],
			verifySource: ['Relancer le scan : `vigievuln scan <racine> --report-json apres.json`', 'Comparer : `vigievuln diff findings.json apres.json` — les identifiants traités doivent apparaître résolus, sans nouvelle entrée.', 'Construction et tests du projet au vert.'],
			verifySystem: ['Relancer le scan : `vigievuln system scan <référence ou chemin> --report-json apres.json` (sous veille : `vigievuln system watch collect <nom>`)', 'Comparer : `vigievuln diff findings.json apres.json` — les identifiants traités doivent apparaître résolus.'],
			sumReport: 'rapport VigieVuln {v} du {d}', sumIncomplete: 'RAPPORT INCOMPLET : {n} vérification a échoué ({names}). Des vulnérabilités peuvent manquer.|RAPPORT INCOMPLET : {n} vérifications ont échoué ({names}). Des vulnérabilités peuvent manquer.',
			sumVulns: 'vulnérabilité en production|vulnérabilités en production', sumFirst: 'À faire en premier :', sumFix: 'avec version corrigée', sumNoFix: 'sans version corrigée connue', sumXp: 'exploitée (KEV/EUVD)|exploitées (KEV/EUVD)', sumNone: 'Aucune vulnérabilité connue dans les sources consultées.',
			sumActions: 'Actions directes :', sumLimits: '{n} limite des entrées ou des sources : voir « Ce qui a été évalué ».|{n} limites des entrées ou des sources : voir « Ce qui a été évalué ».', sumEol: 'En fin de vie : {p}.',
		},
		en: {
			sec: 'Security', target: 'Target', priority: 'Priority', change: 'Change', where: 'Where', addresses: 'Addresses', status: 'Target version status',
			xpWord: 'exploited|exploited', notfixed: 'Not addressed by this change', verify: 'Verification', source: 'Source',
			chains: 'Dependency paths', hint: 'Migration hint', assignee: 'Owner',
			fixcol: 'Fix named by the advisory', exploitedcol: 'Exploited', none: 'none', tbd: 'to establish',
			goal: 'Goal: update {kind} {name} so that the vulnerabilities below disappear. The method is yours and you own the result: it must build, tests must pass and the final check must be clean.',
			goalSystem: 'Goal: update {kind} {name} so that the vulnerabilities below disappear. The method is yours and you own the result: the service must run as before and the final check must be clean.',
			facts: 'Facts (VigieVuln {v} scan, {d}), most urgent first:',
			noTarget: 'no target version established: yours to choose', candidate: 'latest published version', verified: 'fixed according to the advisories',
			inFile: 'in', cves: 'vulnerability|vulnerabilities', kevFixed: 'fixed in',
			migrate: 'leave {p}, end of life since {d}: move to {to}', eolWord: 'End of life',
			image: 'rebuild or retag the image (current: {from})', imageEnded: '{p} is end of life: move the image {from} to a supported branch ({to})', packages: 'apply the system package updates', windows: 'install the Windows cumulative update', android: 'install the Android security update', androidApp: 'update from its app store', reboot: 'reboot onto the kernel already installed',
			checkSource: 'Check with VigieVuln: `vigievuln scan <root> --report-json after.json`, then `vigievuln diff findings.json after.json`. These identifiers must come out resolved, with no new entry. For a watched project: `vigievuln watch check`.',
			checkSystem: 'Check with VigieVuln: `vigievuln system scan <reference or path> --report-json after.json`, then `vigievuln diff findings.json after.json`. For a watched system: `vigievuln system watch collect <name>`, which confirms what is resolved.',
			report: 'Report back: what you changed, what stays open and why.',
			kinds: { project: 'the project', application: 'the instance', image: 'the image', system: 'the system', unresolved: 'the target' },
			ticketTitle: 'Update {name} — {changes}, {cves}', changes: '{n} change|{n} changes', cveCount: '{n} vulnerability|{n} vulnerabilities', cols: ['Component', 'Current', 'Target', 'Where', 'Vulnerabilities', 'Worst', 'Exploited'],
			verifySource: ['Scan again: `vigievuln scan <root> --report-json after.json`', 'Compare: `vigievuln diff findings.json after.json` — the identifiers addressed must be reported resolved, with no new entry.', 'Project build and tests green.'],
			verifySystem: ['Scan again: `vigievuln system scan <reference or path> --report-json after.json` (watched: `vigievuln system watch collect <name>`)', 'Compare: `vigievuln diff findings.json after.json` — the identifiers addressed must be reported resolved.'],
			sumReport: 'VigieVuln {v} report dated {d}', sumIncomplete: 'INCOMPLETE REPORT: {n} check failed ({names}). Vulnerabilities may be missing.|INCOMPLETE REPORT: {n} checks failed ({names}). Vulnerabilities may be missing.',
			sumVulns: 'production vulnerability|production vulnerabilities', sumFirst: 'Do first:', sumFix: 'with a fixed version', sumNoFix: 'without a known fixed version', sumXp: 'exploited (KEV/EUVD)|exploited (KEV/EUVD)', sumNone: 'No known vulnerability in the sources consulted.',
			sumActions: 'Direct actions:', sumLimits: '{n} limit of the inputs or sources: see “What was assessed”.|{n} limits of the inputs or sources: see “What was assessed”.', sumEol: 'End of life: {p}.',
		},
	};
	// The wordings in the language's typography (typography.js), before any value is filled in.
	const typed = {};
	const words = c => { const lang = L[c.lang] ? c.lang : 'en'; if (!typed[lang]) { const ty = v => typeof v === 'string' ? TYPO.apply(lang, v) : Array.isArray(v) ? v.map(ty) : v && typeof v === 'object' ? Object.fromEntries(Object.entries(v).map(([k, x]) => [k, ty(x)])) : v; typed[lang] = ty(L[lang]); } return typed[lang]; };
	// "a|b": the singular or the plural form for n, then the values.
	const nfill = (c, text, n, vars = {}) => fill(c.plural(text, n), { n: c.n(n), ...vars });
	// The signs of the scale as Unicode characters (💣 … ☠️ 🪦, with their variation selectors), or their ASCII forms.
	const mark = (c, level) => S.mark(level, { ascii: !!c.asciiMarks, lang: c.lang });
	const EOL_MARK = c => mark(c, 'eol');
	// Known exploitation is named with its sources: "KEV" only when CISA KEV lists the vulnerability, EUVD for
	// ENISA's reports. The mark is the exploitation mark, never the word KEV (whose ASCII form it is).
	const XP_SOURCES = [[1, 'KEV'], [2, 'EUVD']];
	const xpBy = bits => XP_SOURCES.filter(([b]) => bits & b).map(([, name]) => name);
	const XP_MARK = c => c.asciiMarks ? '[!]' : mark(c, 'kev');
	const unionBy = lists => XP_SOURCES.map(([, name]) => name).filter(name => lists.some(by => (by || []).includes(name)));
	const xpWord = (c, n) => c.plural(words(c).xpWord, n);
	const xpSources = by => by && by.length ? ` (${by.join('/')})` : '';
	/** "☠️ exploitée (EUVD) : CVE-1 ; ☠️ exploitées (KEV/EUVD) : CVE-2, CVE-3" — one phrase per set of sources. */
	function xpPhrase(c, entries) {
		const groups = new Map();
		for (const e of entries) { const k = (e.by || []).join(','); if (!groups.has(k)) groups.set(k, { by: e.by || [], ids: [] }); groups.get(k).ids.push(e.id); }
		return [...groups.values()].map(g => `${XP_MARK(c)} ${xpWord(c, g.ids.length)}${xpSources(g.by)}${c.colon}${g.ids.join(', ')}`).join(c.semi);
	}
	/** "☠️ 2 exploitées (KEV/EUVD)" */
	const xpCount = (c, n, by) => `${XP_MARK(c)} ${n} ${xpWord(c, n)}${xpSources(by)}`;
	// The sources of each exploited identifier of a plan action, read from its occurrences.
	function actionXp(c, action) {
		const f = c.m.F, by = new Map();
		for (const i of action.f) { const id = c.m.dict.adv[f.a[i]]; by.set(id, unionBy([by.get(id), xpBy(f.xp[i])])); }
		return action.xp.map(id => ({ id, by: by.get(id) || [] }));
	}
	// A link is written only when the report says where it is published (--report-url): a file:// path helps nobody else.
	const linkTo = (c, hash) => c.reportUrl ? c.reportUrl + hash : null;

	// One work item: the facts, independent of any wording.
	function workItem(c, action) {
		const m = c.m, f = m.F, t = m.targets[action.t];
		const vulns = action.f.map(i => ({
			id: m.dict.adv[f.a[i]], severity: SEV[f.sev[i]], cvss: f.cvss[i], epss: f.epss[i] == null ? null : f.epss[i] / 1000,
			exploited: !!(f.xp[i] & 3), exploitedBy: xpBy(f.xp[i]), component: m.dict.comp[f.c[i]], version: f.v[i] < 0 ? null : m.dict.ver[f.v[i]], fixedIn: f.fx[i] < 0 ? null : m.dict.fix[f.fx[i]],
			key: f.k[i], relation: f.rel[i], managerRelation: f.manager[i], path: m.dict.loc[f.loc[i]] || null,
		})).sort((a, b) => b.exploited - a.exploited || SEV.indexOf(a.severity) - SEV.indexOf(b.severity) || (b.cvss ?? 0) - (a.cvss ?? 0));
		const whole = ['image', 'system-packages', 'windows-update', 'android-update'].includes(action.kind);
		const related = m.actions.filter(x => x.exception && x.t === action.t && (whole || action.comps.some(k => k.c === x.comp || action.comp === x.comp)));
		return {
			id: action.id, link: linkTo(c, '#/plan/' + action.id),
			target: { id: t.id, kind: t.kind, name: t.name, location: t.location, lane: t.lane, scan: m.scans[t.scan].name },
			assignee: c.state.assign['t:' + t.id] || null, status: c.state.status[action.id] || 'todo',
			change: { kind: action.kind, title: R.actionTitle(c, action), component: action.comp, label: R.compLabel(c, action), from: action.from, to: action.to, toStatus: action.toStatus, location: action.loc, ...(action.kind === 'image' && t.meta?.update?.ended ? { branchEnded: t.meta.update.ended } : {}),
				ecosystem: action.f.length ? m.dict.eco[f.e[action.f[0]]] : null, dependencyPaths: action.chains, components: action.comps.map(x => ({ component: x.c, version: x.v, relation: x.rel, vulnerabilities: x.n })) },
			vulnerabilities: { count: action.n, cves: action.cves ?? action.n, occurrences: vulns.length, worstSeverity: SEV[action.sev], exploited: action.xp, relations: action.relations || {}, list: vulns },
			withoutFix: related.map(x => ({ reason: x.exception, component: x.comp, ids: [...new Set(x.f.map(i => m.dict.adv[f.a[i]]))], ...(x.later?.length ? { fixedElsewhere: x.later } : {}) })),
			hint: R.versionJump(c, action) || (action.kind === 'image' && t.meta?.update?.sentences?.[c.lang].join(' ')) || null,
			...(action.eol ? { endOfLife: { product: action.eol.product, cycle: action.eol.cycle, date: action.eol.date, state: action.eol.state, supportedCycle: action.eol.supported, latest: action.eol.latest } } : {}),
			generator: 'VigieVuln ' + m.tool, scanDate: m.generatedAt,
		};
	}
	const byTarget = items => { const groups = new Map(); for (const x of items) { if (!groups.has(x.target.id)) groups.set(x.target.id, []); groups.get(x.target.id).push(x); } return [...groups.values()]; };

	/** What the changes leave open: [reason, [[component, ids, each with the branch or package that fixes it]]]. */
	function leftOpen(c, items) {
		const reasons = new Map();
		for (const x of items) for (const w of x.withoutFix) {
			if (!reasons.has(w.reason)) reasons.set(w.reason, new Map());
			const comps = reasons.get(w.reason);
			if (!comps.has(w.component)) comps.set(w.component, new Map());
			// The first branch or package that has the fix: the closest to what is installed.
			for (const id of w.ids) { const moved = (w.fixedElsewhere || []).find(y => y.id === id && y.successor), fix = (w.fixedElsewhere || []).find(y => y.id === id && (y.where || y.version)); comps.get(w.component).set(id, tok(id) + (moved ? ` (${R.successorText(c, moved.successor, tok)})` : fix ? ` (${c.t('ex.from', { v: [fix.where, fix.version].filter(Boolean).map(tok).join(' ') })})` : '')); }
		}
		return [...reasons].map(([reason, comps]) => [reason, [...comps].map(([comp, ids]) => [comp, [...ids.values()].join(', ')])]);
	}

	// ---------- AI-agent prompt: goal, target, facts, how to check. Nothing about the method.
	function promptLine(c, item, n) {
		const l = words(c), ch = item.change, v = item.vulnerabilities, sys = ['image', 'system-packages', 'windows-update', 'android-update'].includes(ch.kind);
		if (ch.kind === 'migration') { const e = item.endOfLife; return `${n}. ${EOL_MARK(c)} ${fill(l.migrate, { p: R.eolName(e), d: e.date || '?', to: e.supportedCycle || e.latest || '?' })}${ch.location ? `, ${l.inFile} ${code(ch.location)}` : ''}${ch.components.length ? ` — ${ch.components.map(x => code(x.component + ' ' + (x.version || ''))).join(', ')}` : ''}`; }
		const what = ch.kind === 'image' ? ch.branchEnded ? fill(l.imageEnded, { p: ch.branchEnded.product + ' ' + ch.branchEnded.cycle, from: code(ch.from), to: code(ch.to || ch.branchEnded.supported) }) : fill(l.image, { from: code(ch.from) }) + (ch.to ? ' → ' + code(ch.to) : '') : sys ? ({ 'windows-update': l.windows, 'android-update': l.android }[ch.kind] || l.packages) + (ch.to ? ' → ' + code(ch.to) : '')
			: `${ch.kind === 'android-app-update' ? l.androidApp + ' ' : ''}${code(ch.component)} ${code(ch.from || '?')} → ${ch.to ? code(ch.to) + ' (' + (/^verified/.test(ch.toStatus) ? l.verified : l.candidate) + ')' : '(' + l.noTarget + ')'}`;
		const where = !sys && ch.kind !== 'android-app-update' && ch.location && ch.location !== item.target.name ? `, ${l.inFile} ${code(ch.location)}` : '';
		const seen = new Set(), unique = v.list.filter(x => !seen.has(x.id) && seen.add(x.id));
		const byId = new Map();
		for (const x of v.list) byId.set(x.id, unionBy([byId.get(x.id), x.exploitedBy]));
		const kev = unique.filter(x => x.exploited), crit = unique.filter(x => !x.exploited && x.severity === 'CRITICAL');
		const named = x => tok(x.id) + (x.fixedIn ? ` (${l.kevFixed} ${tok(x.fixedIn)})` : '');
		const parts = [];
		if (kev.length) parts.push(xpPhrase(c, kev.map(x => ({ id: named(x), by: byId.get(x.id) }))));
		if (crit.length) parts.push(`${mark(c, 0)} ${crit.map(named).join(', ')}`);
		for (const [i, s] of [[1, 'HIGH'], [2, 'MEDIUM'], [3, 'LOW'], [4, 'UNKNOWN']]) { const k = unique.filter(x => !x.exploited && x.severity === s).length; if (k) parts.push(`${mark(c, i)} ${k} ${c.plural(c.t('sev.' + i + '.p', { n: k }), k)}`); }
		return `${n}. ${what}${where} — ${c.n(v.count)} ${c.plural(l.cves, v.count)}${parts.length ? c.colon + parts.join(c.semi) : ''}${R.relationCounts(c, v.relations) ? ' · ' + R.relationCounts(c, v.relations) : ''}`;
	}
	function prompt(c, items) {
		const l = words(c);
		return byTarget(items).map(group => {
			const t = group[0].target, rank = x => x.endOfLife ? 0.5 : SEV.indexOf(x.vulnerabilities.worstSeverity), sorted = [...group].sort((a, b) => (b.vulnerabilities.exploited.length > 0) - (a.vulnerabilities.exploited.length > 0) || rank(a) - rank(b) || b.vulnerabilities.count - a.vulnerabilities.count);
			return [
				fill(t.lane === 'system' ? l.goalSystem : l.goal, { kind: l.kinds[t.kind] || l.kinds.unresolved, name: code(t.name) + (t.location && t.location !== t.name ? ' (' + code(t.location) + ')' : '') }),
				'',
				fill(l.facts, { v: c.m.tool, d: c.date(group[0].scanDate) }),
				...sorted.map((x, i) => promptLine(c, x, i + 1)),
				...leftOpen(c, group).map(([reason, comps], i) => `${i ? '' : '\n'}${`${c.t('ex.' + reason)} (${c.t('ex.todo.' + reason).replace(/\.$/, '')})${c.colon}`.trimEnd()} ${comps.map(([comp, ids]) => `${code(comp)} ${ids}`).join(c.semi)}`),
				'',
				t.lane === 'system' ? l.checkSystem : l.checkSource,
				l.report,
				linkTo(c, '#/t/' + t.id) ? `\n${l.source}${c.colon}${linkTo(c, '#/t/' + t.id)}` : null,
			].filter(x => x !== null).join('\n');
		}).join('\n\n---\n\n');
	}

	// ---------- tickets: one detailed ticket for one action, one table for a whole target
	function ticketOne(c, item) {
		const l = words(c), ch = item.change, v = item.vulnerabilities;
		const sevWord = s => `${mark(c, SEV.indexOf(s))} ${c.t('sev.' + SEV.indexOf(s))}`;
		const byId = new Map();
		for (const x of v.list) byId.set(x.id, unionBy([byId.get(x.id), x.exploitedBy]));
		const lines = [
			`## [${l.sec}] ${line(ch.title)}${ch.from ? ' ' + tok(ch.from) + (ch.to ? ' → ' + tok(ch.to) : ch.toStatus === 'own-module' ? '' : ' → ' + l.tbd) : ''}`,
			'',
			`- **${l.target}**${c.colon}${c.t('kind.' + item.target.kind)} ${code(item.target.name)} (${c.t('lane.' + item.target.lane)})`,
			`- **${l.priority}**${c.colon}${sevWord(v.worstSeverity)}${v.exploited.length ? ` — ${xpPhrase(c, v.exploited.map(id => ({ id: tok(id), by: byId.get(id) })))}` : ''}`,
			`- **${l.change}**${c.colon}${code(ch.label)} ${ch.from ? code(ch.from) : ''}${ch.to ? ' → ' + code(ch.to) : ch.toStatus === 'own-module' ? '' : ' → ' + l.tbd}`,
			`- **${l.status}**${c.colon}${c.t('to.' + ch.toStatus + '.long')}`,
			`- **${l.where}**${c.colon}${code(ch.location || item.target.location || item.target.name)}`,
			item.assignee ? `- **${l.assignee}**${c.colon}${line(item.assignee)}` : null,
			item.hint ? `- **${l.hint}**${c.colon}${item.hint}` : null,
			'',
			`### ${l.addresses}${c.colon}${nfill(c, l.cveCount, v.count)}`,
			'',
			`| ID | ${c.t('f.col.sev')} | CVSS | EPSS | ${l.exploitedcol} | ${c.t('f.col.comp')} | ${c.t('f.relation')} | ${l.fixcol} |`,
			'| --- | --- | --- | --- | --- | --- | --- | --- |',
			// Ids and versions come from feeds: as is only when shaped like one, else quoted (tok), as in the prompts.
			...v.list.map(x => `| ${cell(tok(x.id))} | ${sevWord(x.severity)} | ${x.cvss == null ? '' : Number(x.cvss).toFixed(1)} | ${x.epss == null ? '' : c.pct(x.epss * 100, 1)} | ${x.exploited ? `${XP_MARK(c)} ${x.exploitedBy.join('/') || xpWord(c, 1)}` : ''} | ${cell(x.component)} ${x.version ? cell(tok(x.version)) : ''} | ${cell(R.relationLabel(c, x.relation))} | ${x.fixedIn ? cell(tok(x.fixedIn)) : l.none} |`),
			'',
			ch.dependencyPaths.some(p => p.length > 1) ? `### ${l.chains}\n\n${ch.dependencyPaths.map(p => '- ' + p.map(code).join(' › ')).join('\n')}\n` : null,
			item.withoutFix.length ? `### ${l.notfixed}\n\n${leftOpen(c, [item]).map(([reason, comps]) => `**${c.t('ex.' + reason)}.** ${c.t('ex.todo.' + reason)}\n\n${comps.map(([comp, ids]) => `- ${code(comp)}${c.colon}${ids}`).join('\n')}\n`).join('\n')}` : null,
			`### ${l.verify}`,
			'',
			...(item.target.lane === 'system' ? l.verifySystem : l.verifySource).map((s, i) => `${i + 1}. ${s}`),
			'',
			`_${l.source}${c.colon}${item.generator}, ${c.day(item.scanDate)}${item.link ? ' — ' + item.link : ''}_`,
		];
		return lines.filter(x => x !== null).join('\n');
	}
	function ticketTarget(c, group) {
		const l = words(c), t = group[0].target;
		const cves = new Set(group.flatMap(x => x.vulnerabilities.list.map(v => v.id))), kev = new Set(group.flatMap(x => x.vulnerabilities.exploited));
		const byId = new Map();
		for (const x of group) for (const v of x.vulnerabilities.list) byId.set(v.id, unionBy([byId.get(v.id), v.exploitedBy]));
		const kevBy = unionBy([...kev].map(id => byId.get(id)));
		const open = leftOpen(c, group);
		const sevWord = s => `${mark(c, SEV.indexOf(s))} ${c.t('sev.' + SEV.indexOf(s))}`;
		return [
			`## [${l.sec}] ${fill(l.ticketTitle, { name: line(t.name), changes: nfill(c, l.changes, group.length), cves: nfill(c, l.cveCount, cves.size) })}${kev.size ? ` — ${xpCount(c, kev.size, kevBy)}` : ''}`,
			'',
			`- **${l.target}**${c.colon}${c.t('kind.' + t.kind)} ${code(t.name)} (${c.t('lane.' + t.lane)})`,
			group[0].assignee ? `- **${l.assignee}**${c.colon}${line(group[0].assignee)}` : null,
			kev.size ? `- **${XP_MARK(c)} ${l.cols[6]}**${c.colon}${[...kev].map(id => tok(id) + xpSources(byId.get(id))).join(', ')}` : null,
			'',
			'| ' + l.cols.join(' | ') + ' |',
			'|' + l.cols.map(() => ' --- ').join('|') + '|',
			// The current and target versions come from inventories and feeds: quoted unless shaped like one (tok).
			...group.map(x => x.endOfLife ? `| ${cell(x.change.component)} | ${x.change.from ? cell(tok(x.change.from)) : ''} | ${x.change.to ? cell(tok(x.change.to)) : l.tbd} | ${cell(x.change.location || '')} | — | ${EOL_MARK(c)} ${l.eolWord} (${x.endOfLife.date || '?'}) | |`
				: `| ${cell(x.change.label)} | ${x.change.from ? cell(tok(x.change.from)) : ''} | ${x.change.to ? cell(tok(x.change.to)) : l.tbd} | ${cell(x.change.location || '')} | ${x.vulnerabilities.count}${R.relationCounts(c, x.vulnerabilities.relations) ? ' (' + cell(R.relationCounts(c, x.vulnerabilities.relations)) + ')' : ''} | ${sevWord(x.vulnerabilities.worstSeverity)} | ${cell(x.vulnerabilities.exploited.map(tok).join(', '))} |`),
			'',
			open.length ? `### ${l.notfixed}\n\n${open.map(([reason, comps]) => `- **${c.t('ex.' + reason)}**${c.colon}${comps.map(([comp, ids]) => `${code(comp)}${c.colon}${ids}`).join(c.semi)}`).join('\n')}\n` : null,
			`### ${l.verify}`,
			'',
			...(t.lane === 'system' ? l.verifySystem : l.verifySource).map((s, i) => `${i + 1}. ${s}`),
			'',
			`_${l.source}${c.colon}${group[0].generator}, ${c.day(group[0].scanDate)}${linkTo(c, '#/t/' + t.id) ? ' — ' + linkTo(c, '#/t/' + t.id) : ''}_`,
		].filter(x => x !== null).join('\n');
	}

	const csvCell = v => { let s = String(v ?? ''); if (/^[=+\-@\t\r]/.test(s)) s = "'" + s; return /[",\n;]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s; };
	function csv(c, items) {
		const head = ['id', 'assignee', 'status', 'target_kind', 'target', 'component', 'from', 'to', 'to_status', 'location', 'cve_count', 'worst_severity', 'exploited', 'link', 'finding_relationships', 'vulnerability_count'];
		const rows = items.map(x => [x.id, x.assignee, x.status, x.target.kind, x.target.name, x.change.component, x.change.from, x.change.to, x.change.toStatus, x.change.location, x.vulnerabilities.cves, x.vulnerabilities.worstSeverity, x.vulnerabilities.exploited.join(' '), x.link, JSON.stringify(x.vulnerabilities.relations), x.vulnerabilities.count]);
		return [head, ...rows].map(r => r.map(csvCell).join(',')).join('\r\n') + '\r\n';
	}
	function json(c, items) {
		return JSON.stringify({ schema: 'vigievuln-work-items/1', generator: 'VigieVuln ' + c.m.tool, report: c.m.id, generatedAt: c.m.generatedAt,
			targets: byTarget(items).map(g => ({ ...g[0].target, link: linkTo(c, '#/t/' + g[0].target.id), items: g.length, cves: new Set(g.flatMap(x => x.vulnerabilities.list.map(v => v.id))).size })), items }, null, 2);
	}

	/** actions → text. One action: a detailed ticket; several: one table per target. The prompt is always one brief per target. */
	function render(c, actions, format) {
		const items = actions.map(a => workItem(c, a));
		if (format === 'json') return json(c, items);
		if (format === 'csv') return csv(c, items);
		if (format === 'prompt') return prompt(c, items);
		if (items.length === 1 && !items[0].endOfLife) return ticketOne(c, items[0]);
		return byTarget(items).map(g => ticketTarget(c, g)).join('\n\n---\n\n');
	}

	// ---------- text summary, global or for one target
	function counts(c, sev) { return sev.map((n, i) => n ? `${mark(c, i)} ${c.n(n)} ${c.plural(c.t('sev.' + i + '.p', { n }), n)}` : null).filter(Boolean).join(' · '); }
	function summary(c, target) {
		const l = words(c), m = c.m, out = [];
		const actionLine = (a, i) => `  ${i + 1}. ${a.kind === 'migration' ? EOL_MARK(c) + ' ' : ''}${R.actionTitle(c, a)}${a.from ? ' ' + R.fromLabel(c, a) + ' → ' + (a.to || l.tbd) : ''} — ${R.actionOwner(c, a)}${a.kind === 'migration' ? '' : ` — ${nfill(c, l.cveCount, a.n)}`}${a.xp.length ? `, ${xpCount(c, a.xp.length, unionBy(actionXp(c, a).map(x => x.by)))}` : ''}`;
		if (target) {
			const t = target, scan = m.scans[t.scan];
			out.push(`${t.name} — ${c.t('kind.' + t.kind)}, ${c.t('lane.' + t.lane)} — ${fill(l.sumReport, { v: m.tool, d: c.date(m.generatedAt) })}`);
			if (!scan.complete) out.push(nfill(c, l.sumIncomplete, scan.failures.length, { names: scan.name }));
			if (t.findings || t.notAssessed || (!t.dev && !t.fileFindings?.javascript)) out.push(t.findings ? `${c.n(t.findings)} ${c.plural(l.sumVulns, t.findings)}${c.colon}${counts(c, t.sev)}` : t.notAssessed ? c.t('g.state.not-assessed') : t.sharedFiles ? c.t('files.shared.lede') : l.sumNone);
			if (t.dev) out.push(c.t('home.dev', { n: t.dev }));
			if (t.fileFindings?.javascript) out.push(c.t('files.retire', { n: t.fileFindings.javascript }));
			if (t.relations) out.push(R.relationCounts(c, t.relations));
			if (t.notAssessed) out.push(c.t('t.notassessed.title', { p: R.notAssessedText(c, t) }));
			if (t.findings) out.push(`${t.xp ? `${mark(c, 'kev')} ${c.n(t.xp)} ${c.plural(l.sumXp, t.xp)} · ` : ''}${c.n(t.fix)} ${l.sumFix} · ${c.n(t.nofix)} ${l.sumNoFix}`);
			const acts = m.actions.filter(a => a.t === t.index && R.isMain(a)).sort(R.actionUrgency);
			if (acts.length) out.push(l.sumActions, ...acts.map(actionLine));
			for (const x of t.eol) out.push(`${EOL_MARK(c)} ${R.eolName(x)}${c.colon}${R.eolWhen(c, x)}${x.supported || x.latest ? ' → ' + (x.supported || x.latest) : ''}`);
			for (const x of t.support) out.push(`${EOL_MARK(c)} ${R.eolName(x)}${c.colon}${R.eolWhen(c, x)}`);
			if (t.limits) out.push(nfill(c, l.sumLimits, t.limits));
			return out.join('\n');
		}
		out.push(`${c.reportTitle} — ${fill(l.sumReport, { v: m.tool, d: c.date(m.generatedAt) })}`);
		const failed = m.scans.filter(s => !s.complete);
		if (failed.length) out.push(nfill(c, l.sumIncomplete, failed.reduce((k, s) => k + s.failures.length, 0), { names: failed.map(s => s.name).join(', ') }));
		for (const name of ['source', 'system']) {
			const lane = m.lanes[name];
			if (!lane.targets) continue;
			out.push('', `${c.t('lane.' + name)} — ${R.laneSub(c, name, lane)}${c.colon}${c.n(lane.findings)} ${c.plural(l.sumVulns, lane.findings)}`);
			if (lane.dev) out.push('  ' + c.t('home.dev', { n: lane.dev }));
			if (lane.retire) out.push('  ' + c.t('files.retire', { n: lane.retire }));
			if (lane.relations) out.push('  ' + R.relationCounts(c, lane.relations));
			if (lane.notAssessed) out.push('  ' + c.t('lane.notassessed', { n: lane.notAssessed }));
			if (lane.findings) out.push(`  ${counts(c, lane.sev)}`, `  ${lane.xp ? `${mark(c, 'kev')} ${c.n(lane.xp)} ${c.plural(l.sumXp, lane.xp)} · ` : ''}${c.n(lane.fix)} ${l.sumFix} · ${c.n(lane.nofix)} ${l.sumNoFix}`);
			for (const x of lane.eol) out.push(`  ${EOL_MARK(c)} ${R.eolName(x)}${c.colon}${R.eolWhen(c, x)}${x.supported || x.latest ? ' → ' + (x.supported || x.latest) : ''} (${R.targetsLabel(c, x.targets)})`);
			const top = R.mergedActions(c, m.actions.filter(a => R.isMain(a) && m.targets[a.t].lane === name).sort(R.actionUrgency)).slice(0, 3);
			if (top.length) out.push(`  ${l.sumFirst}`, ...top.map(actionLine).map(s => '  ' + s));
			else if (lane.findings && !lane.fix) out.push(`  ${c.t('home.noupdate')}`);
		}
		return out.join('\n');
	}

	return { render, xpPhrase, workItem, ticketOne, ticketTarget, prompt, csv, json, csvCell, summary };
});
