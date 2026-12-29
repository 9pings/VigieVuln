/* lib/reports/html/app/evidence.js — the full detail of one finding, in its side panel.

   The panel first answers the reader's questions (what, where, how to fix) from the model's
   columns (render.js drawer); this module adds every fact the scan recorded for the occurrence:
   the advisory's texts and their sources, the weaknesses with their names, the scores and their
   provenance, exploitation, European references, CERT-FR notices with their titles, every
   reference grouped by nature, CPE configurations, aliases, every dependency chain, where the
   version is declared and managed, distribution and historical evidence, and finally the
   complete record, so that nothing the scan knows is out of reach.

   Pure functions (context, finding index) → HTML, run in Node (tests, print) and in the browser. */
(function (root, factory) {
	if (typeof module === 'object' && module.exports) module.exports = factory(require('./render.js'), require('./i18n.js'));
	else root.VVEvidence = factory(root.VVRender, root.VVI18n);
})(typeof self !== 'undefined' ? self : this, function (R, DICT) {
	'use strict';
	const { html, Raw, safeUrl } = R;
	const STRINGS = {
		fr: {
			'e.desc.source': 'Texte de {s}', 'e.summary': 'Résumé de l’avis {id}', 'e.summary.pkg': 'Résumé de l’avis du paquet',
			'e.summary.why': 'Avis qui a fait correspondre le paquet. La description est le texte de la fiche CVE, qui peut couvrir d’autres produits.',
			'e.bulletin': 'Bulletin d’éditeur couvrant {n} CVE|Bulletin d’éditeur couvrant {n} CVE', 'e.cwe': 'Faiblesses (CWE)', 'e.meta': 'Métadonnées', 'e.score': 'Score de base',
			'e.rating': 'Source de la note', 'e.priority': 'Priorité', 'e.priority.band.exploited': 'exploitée', 'e.priority.band.critical': 'critique', 'e.priority.band.high': 'majeure',
			'e.priority.band.medium': 'modérée', 'e.priority.band.low': 'mineure', 'e.priority.band.unknown': 'non notée', 'e.epss': 'probabilité de {p} · {n}e centile', 'e.epss.pct': '{n}e centile',
			'e.kev': 'Exploitation connue (CISA KEV)', 'e.kev.product': 'produit nommé par la CISA : {p}', 'e.kev.added': 'ajoutée le {d}', 'e.kev.due': 'échéance {d}', 'e.kev.ransomware': 'utilisée par des rançongiciels',
			'e.candidate': 'Version corrigée', 'e.candidate.first': 'Première version publiée que les avis ne disent plus affectée.', 'e.candidate.exact': 'Cette version exacte est vérifiée non affectée par cet avis ; les autres restent inconnues.',
			'e.candidate.note': 'La sûreté du paquet dans son ensemble n’est pas vérifiée.', 'e.euvd': 'ENISA EUVD', 'e.euvd.since': 'exploitée depuis le {d}', 'e.euvd.yes': 'exploitée',
			'e.confidence': 'Confiance de la correspondance', 'e.sources': 'Sources', 'e.original': 'Sévérité d’origine', 'e.risk': 'Note reprise de', 'e.copyright': 'Droits',
			'e.distribution': 'Distribution', 'e.advisory': 'Avis de la distribution', 'e.status': 'Statut dans la distribution', 'e.urgency': 'Urgence', 'e.upstream': 'CVE amont',
			'e.upstream.omitted': 'CVE d’un erratum non confirmées pour ce paquet', 'e.historical': 'Preuve historique', 'e.vendor': 'Avis de l’éditeur', 'e.publisher': 'Avis de l’éditeur du logiciel',
			'e.applicability': 'Applicabilité', 'e.related': 'Avis associés (références)', 'e.links': 'Liens externes', 'e.links.n': '{n} lien|{n} liens',
			'e.ref.patch': 'Correctif / commit', 'e.ref.exploit': 'Exploit / preuve de concept', 'e.ref.advisory': 'Avis de sécurité', 'e.ref.vendor': 'Avis de l’éditeur',
			'e.ref.third-party': 'Avis tiers', 'e.ref.fix': 'Correctif amont', 'e.ref.mailing': 'Liste de diffusion', 'e.ref.web': 'Autre', 'e.ref.other': 'Autre',
			'e.certfr': 'Avis du CERT-FR', 'e.cpes': 'Configurations CPE touchées', 'e.aliases': 'Alias', 'e.chains': 'Toutes les chaînes de dépendance',
			'e.declared': 'Déclarée dans', 'e.evidence.image': 'Trace dans l’image', 'e.managed': 'Version fixée par', 'e.managed.parent': 'POM parent', 'e.managed.bom': 'BOM',
			'e.occurrence': 'Occurrence', 'e.scope': 'Portée', 'e.depth': 'Profondeur', 'e.provenance': 'Provenance', 'e.purl': 'PURL', 'e.module': 'Module',
			'e.exposures': 'Exposition dans les applications', 'e.suppressed': 'Écartée', 'e.cpefiltered': 'Écartée par la configuration CPE (faux positif probable)',
			'e.record': 'Fiche complète', 'e.record.hint': 'Tout ce que le scan a enregistré pour cette occurrence, tel quel.', 'e.nvd': 'Fiche NVD', 'e.euvd.details': 'Détails EUVD',
			'e.cve.evidence': 'Preuves par CVE liée', 'e.fix.evidence': 'Preuve du correctif', 'e.fix.conflict': 'Correctifs en conflit', 'e.gcve': 'GCVE', 'e.ghsa': 'GHSA',
			'e.note.rule': 'La version source inventoriée est évaluée avec la règle propre à cette distribution.',
			'e.note.inherited': 'La règle générale du paquet source est appliquée selon la priorité des règles du tracker Debian. Son seuil de comparaison ne constitue pas une proposition de mise à jour pour cette version de la distribution.',
			'e.note.cutoff': 'Ces données historiques ne couvrent pas les vulnérabilités publiées après leur date limite.',
			'e.note.origin': 'Origine déduite du contexte de distribution et de l’identité déclarée par le paquet ; contenu du paquet non authentifié.',
			'e.note.ela': 'Comparaison au seuil correctif publié pour le paquet source de cette distribution ; aucune borne d’introduction n’est déclarée. Le correctif est publié dans le dépôt Extended LTS : vérifiez sa disponibilité pour l’image ou migrez vers une distribution maintenue.',
			'e.note.vendor': 'Correspondance de version fondée sur l’origine déclarée du paquet. L’applicabilité à la configuration effective et la signature du paquet ne sont pas vérifiées.',
			'e.yes': 'oui', 'e.no': 'non', 'e.more': '+{n} autre|+{n} autres',
		},
		en: {
			'e.desc.source': 'Text of {s}', 'e.summary': 'Summary of advisory {id}', 'e.summary.pkg': 'Summary of the package advisory',
			'e.summary.why': 'Advisory that matched the package. The description is the text of the CVE record, which can cover other products.',
			'e.bulletin': 'Publisher bulletin covering {n} CVE|Publisher bulletin covering {n} CVEs', 'e.cwe': 'Weaknesses (CWE)', 'e.meta': 'Metadata', 'e.score': 'Base score',
			'e.rating': 'Rating source', 'e.priority': 'Priority', 'e.priority.band.exploited': 'exploited', 'e.priority.band.critical': 'critical', 'e.priority.band.high': 'high',
			'e.priority.band.medium': 'medium', 'e.priority.band.low': 'low', 'e.priority.band.unknown': 'unrated', 'e.epss': '{p} probability · percentile {n}', 'e.epss.pct': 'percentile {n}',
			'e.kev': 'Known exploited (CISA KEV)', 'e.kev.product': 'product named by CISA: {p}', 'e.kev.added': 'added {d}', 'e.kev.due': 'due {d}', 'e.kev.ransomware': 'used by ransomware',
			'e.candidate': 'Fixed version', 'e.candidate.first': 'First published version the advisories no longer call affected.', 'e.candidate.exact': 'This exact version was verified unaffected by this advisory; other versions remain unknown.',
			'e.candidate.note': 'Package-wide safety has not been verified.', 'e.euvd': 'ENISA EUVD', 'e.euvd.since': 'exploited since {d}', 'e.euvd.yes': 'exploited',
			'e.confidence': 'Match confidence', 'e.sources': 'Sources', 'e.original': 'Original severity', 'e.risk': 'Rating taken from', 'e.copyright': 'Copyright',
			'e.distribution': 'Distribution', 'e.advisory': 'Distribution advisory', 'e.status': 'Status in the distribution', 'e.urgency': 'Urgency', 'e.upstream': 'Upstream CVEs',
			'e.upstream.omitted': 'Erratum CVEs not confirmed for this package', 'e.historical': 'Historical evidence', 'e.vendor': 'Vendor advisory', 'e.publisher': 'Software publisher advisory',
			'e.applicability': 'Applicability', 'e.related': 'Related advisories (references)', 'e.links': 'External links', 'e.links.n': '{n} link|{n} links',
			'e.ref.patch': 'Patch / commit', 'e.ref.exploit': 'Exploit / PoC', 'e.ref.advisory': 'Security advisory', 'e.ref.vendor': 'Vendor advisory',
			'e.ref.third-party': 'Third-party advisory', 'e.ref.fix': 'Upstream fix', 'e.ref.mailing': 'Mailing list', 'e.ref.web': 'Other', 'e.ref.other': 'Other',
			'e.certfr': 'CERT-FR advisories', 'e.cpes': 'Affected CPE configurations', 'e.aliases': 'Aliases', 'e.chains': 'All dependency chains',
			'e.declared': 'Declared in', 'e.evidence.image': 'Evidence in image', 'e.managed': 'Version managed by', 'e.managed.parent': 'parent POM', 'e.managed.bom': 'BOM',
			'e.occurrence': 'Occurrence', 'e.scope': 'Scope', 'e.depth': 'Depth', 'e.provenance': 'Provenance', 'e.purl': 'PURL', 'e.module': 'Module',
			'e.exposures': 'Exposure in applications', 'e.suppressed': 'Set aside', 'e.cpefiltered': 'Set aside by the CPE configuration (likely false positive)',
			'e.record': 'Complete record', 'e.record.hint': 'Everything the scan recorded for this occurrence, as recorded.', 'e.nvd': 'NVD record', 'e.euvd.details': 'EUVD details',
			'e.cve.evidence': 'Evidence per linked CVE', 'e.fix.evidence': 'Fix evidence', 'e.fix.conflict': 'Conflicting fixes', 'e.gcve': 'GCVE', 'e.ghsa': 'GHSA',
			'e.note.rule': 'The inventoried source version is evaluated against the rule specific to this distribution.',
			'e.note.inherited': 'The source package’s general rule is applied with Debian tracker precedence. Its comparison threshold is not an update recommendation for this release.',
			'e.note.cutoff': 'This historical data does not cover vulnerabilities published after its cutoff.',
			'e.note.origin': 'Origin follows the distribution context and declared package identity; package contents are not authenticated.',
			'e.note.ela': 'Comparison with the published fixed threshold for this release’s source package; no introduction bound is declared. The fix is published in the Extended LTS repository: check its availability for the image or migrate to a supported distribution.',
			'e.note.vendor': 'Version match based on the declared package origin. Applicability to the runtime configuration and package signature are not verified.',
			'e.yes': 'yes', 'e.no': 'no', 'e.more': '+{n} more',
		},
	};
	for (const lang of ['fr', 'en']) Object.assign(DICT[lang], STRINGS[lang]);

	const link = (url, label) => { const u = safeUrl(url); return u ? html`<a href="${u}" target="_blank" rel="noopener noreferrer">${label ?? u}</a>` : html`${label ?? url}`; };
	const advLink = id => /^CVE-\d{4}-\d{4,}$/i.test(id) ? 'https://www.vigievuln.fr/cve/' + encodeURIComponent(id.toUpperCase()) : /^GHSA-[a-z0-9-]+$/i.test(id) ? 'https://github.com/advisories/' + encodeURIComponent(id)
		: /^VV:CVE-\d{4}-\d{4,}$/i.test(id) ? 'https://www.vigievuln.fr/advisory/vigievuln/' + encodeURIComponent(id.slice(3).toUpperCase()) : /^GCVE-\d+-/i.test(id) ? 'https://db.gcve.eu/vuln/' + encodeURIComponent(id)
		: /^EUVD-\d{4}-\d+$/i.test(id) ? 'https://euvd.enisa.europa.eu/vulnerability/' + encodeURIComponent(id) : null;
	const idLink = id => { const u = advLink(String(id)); return u ? link(u, id) : html`${id}`; };
	const section = (title, body, count) => body ? html`<section class="ev"><h3>${title}${count != null ? html` <span class="muted">(${count})</span>` : ''}</h3>${body}</section>` : '';
	const day = v => typeof v === 'string' ? v.replace(/T00:00:00(\.000)?Z$/, '') : v;

	// ---------- references grouped by nature (the rules of the previous report)
	function classifyByUrl(url) {
		const u = String(url || '').toLowerCase();
		if (/commit|\/pull\/|github\.com\/.+\/(commit|compare|pull|releases)/.test(u)) return 'patch';
		if (/exploit|poc|metasploit|packetstorm/.test(u)) return 'exploit';
		if (/(security|advisory|advisories|ghsa|cve-\d{4})/i.test(u) && /github\.com\/.+\/(security|advisories)/.test(u)) return 'advisory';
		if (/snyk\.io|tenable\.com|github\.com\/advisories/.test(u)) return 'advisory';
		if (/lists\.|mailman|mailing/.test(u)) return 'mailing';
		if (/oracle\.com|apache\.org\/security|redhat\.com\/security|cisco\.com|debian\.org|ubuntu\.com|suse\.com/.test(u)) return 'vendor';
		return 'web';
	}
	function classifyNvd(r) {
		const tags = (r.tags || []).map(t => String(t).toLowerCase());
		if (tags.includes('patch')) return 'patch';
		if (tags.includes('exploit')) return 'exploit';
		if (tags.includes('vendor advisory')) return 'vendor';
		if (tags.includes('third party advisory')) return 'third-party';
		if (tags.includes('mailing list')) return 'mailing';
		if (tags.some(t => t.includes('advisory'))) return 'advisory';
		return classifyByUrl(r.url);
	}
	function classifyOsv(r) {
		const t = String(r.type || '').toUpperCase();
		return t === 'FIX' ? 'fix' : t === 'ADVISORY' ? 'advisory' : t === 'REPORT' ? 'exploit' : t === 'PACKAGE' ? 'web' : classifyByUrl(r.url);
	}
	const REF_ORDER = ['patch', 'exploit', 'advisory', 'vendor', 'third-party', 'fix', 'mailing', 'web', 'other'];
	function groupedReferences(adv) {
		const x = adv.x || {}, seen = new Set(), groups = {};
		const push = (url, cat) => { if (typeof url !== 'string' || !/^https?:\/\//i.test(url) || seen.has(url)) return; seen.add(url); (groups[cat] = groups[cat] || []).push(url); };
		for (const r of x.nvdRefs || []) if (r && r.url) push(r.url, classifyNvd(r));
		for (const r of adv.references || []) push(typeof r === 'string' ? r : r?.url, typeof r === 'string' ? classifyByUrl(r) : classifyOsv(r || {}));
		for (const r of x.osvRefs || []) if (r && r.url) push(r.url, classifyOsv(r));
		return { groups, total: seen.size };
	}

	// ---------- a generic, complete rendering of a recorded object
	const humanize = k => String(k).replace(/([a-z0-9])([A-Z])/g, '$1 $2').replace(/[_-]+/g, ' ').replace(/^./, x => x.toUpperCase());
	function value(v, depth = 0) {
		if (v == null || v === '') return html`<span class="muted">—</span>`;
		if (typeof v === 'boolean') return html`${v ? '✓' : '✗'}`;
		if (typeof v === 'number') return html`${String(v)}`;
		if (typeof v === 'string') return /^https?:\/\/\S+$/.test(v) ? link(v) : idLink(v);
		if (Array.isArray(v)) {
			if (!v.length) return html`<span class="muted">—</span>`;
			if (v.every(x => x == null || typeof x !== 'object')) return html`<span class="mono">${R.join(v.map(x => typeof x === 'string' && /^https?:\/\/\S+$/.test(x) ? link(x) : idLink(x)), ', ')}</span>`;
			// Several records with the same few plain fields read as a table.
			const flat = v.every(x => x && typeof x === 'object' && !Array.isArray(x) && Object.values(x).every(y => y == null || typeof y !== 'object' || (Array.isArray(y) && y.every(z => z == null || typeof z !== 'object')))), keys = flat ? [...new Set(v.flatMap(x => Object.keys(x).filter(k => x[k] != null && x[k] !== '' && x[k].length !== 0)))] : [];
			if (v.length > 1 && keys.length && keys.length <= 6) return html`<table class="t mini"><thead><tr>${keys.map(k => html`<th>${humanize(k)}</th>`)}</tr></thead><tbody>${v.map(x => html`<tr>${keys.map(k => html`<td>${value(x[k], depth + 1)}</td>`)}</tr>`)}</tbody></table>`;
			return html`<ol class="ev-list">${v.map(x => html`<li>${value(x, depth + 1)}</li>`)}</ol>`;
		}
		if (typeof v === 'object') return tree(v, depth + 1);
		return html`${String(v)}`;
	}
	function tree(obj, depth = 0, skip) {
		const entries = Object.entries(obj || {}).filter(([k, v]) => !(skip && skip.has(k)) && v != null && v !== '' && !(Array.isArray(v) && !v.length));
		if (!entries.length) return '';
		if (depth > 8) return html`<span class="mono">${JSON.stringify(obj)}</span>`;
		return html`<dl class="kv ev-kv">${entries.map(([k, v]) => html`<dt>${humanize(k)}</dt><dd>${k === 'commit' && /^[a-f0-9]{40}$/.test(v) && 'cutoff' in obj ? link('https://salsa.debian.org/security-tracker-team/security-tracker/-/tree/' + v, v) : value(v, depth)}</dd>`)}</dl>`;
	}

	function cweLine(c, id) {
		const names = c.m.cweNames?.[String(id).toUpperCase()];
		const name = names ? (c.lang === 'fr' ? names[1] || names[0] : names[0] || names[1]) : null;
		const num = /^CWE-(\d+)$/i.exec(id);
		return html`<li>${num ? link('https://cwe.mitre.org/data/definitions/' + num[1] + '.html', id) : id}${name ? html` — ${name}` : ''}</li>`;
	}
	function sourcesLine(occ, adv) {
		const out = [];
		for (const s of String(occ.source || '').split('+').filter(Boolean)) {
			const id = adv.id || '';
			const url = /^nvd$/i.test(s) && /^CVE-/i.test(id) ? 'https://nvd.nist.gov/vuln/detail/' + encodeURIComponent(id)
				: /^cveproject$/i.test(s) && /^CVE-/i.test(id) ? 'https://www.cve.org/CVERecord?id=' + encodeURIComponent(id)
				: s === 'debian-security-tracker-history' && /^CVE-/i.test(id) ? 'https://security-tracker.debian.org/tracker/' + encodeURIComponent(id)
				: s === 'freexian-ela' ? 'https://www.freexian.com/lts/extended/updates/' : s === 'nginx-vendor-advisories' ? 'https://nginx.org/en/security_advisories.html' : null;
			out.push(url ? link(url, s) : html`${s}`);
		}
		return out.length ? R.join(out, ' · ') : '';
	}

	/** What a proof establishes and what it does not, in the words of the previous report. */
	function proofNotes(c, occ) {
		const notes = new Set();
		for (const { kind, evidence: e } of [...(occ.applicabilityEvidence || []), ...['historical', 'vendor'].map(kind => ({ kind, evidence: occ[kind + 'Evidence'] }))]) {
			if (!e || typeof e !== 'object') continue;
			if (kind === 'vendor') notes.add('vendor');
			if (kind !== 'historical') continue;
			if (e.scope === 'release-specific-ela') { notes.add('ela'); continue; }
			notes.add(e.scope === 'inherited-source-note' ? 'inherited' : 'rule'); notes.add('cutoff');
			if (e.originStatus === 'distribution-context') notes.add('origin');
		}
		return notes.size ? html`<ul class="ev-ul">${[...notes].map(k => html`<li>${c.t('e.note.' + k)}</li>`)}</ul>` : '';
	}

	/** The extended detail of finding i: everything after the panel's first answers. */
	function detail(c, i) {
		const F = c.m.F, det = c.details;
		if (!det || !det.adv) return '';
		const adv = det.adv[F.da[i]] || {}, occ = det.occ[F.do[i]] || {}, x = adv.x || {}, ox = occ.x || {}, dep = occ.dep || {};
		const t = c.t, scanAnnex = det.scans?.[c.m.targets[F.t[i]].scan] || {};
		const parts = [];
		// Description, the advisory's summary, and each source's own text.
		const desc = adv.description || (adv.nvdEvidence?.records || []).find(r => String(r.id || '').toUpperCase() === String(adv.id || '').toUpperCase())?.description || adv.euvdDetails?.description;
		parts.push(section(t('d.desc'), desc ? html`<p class="desc">${desc}</p>${adv.descriptionSource ? html`<p class="muted">${t('e.desc.source', { s: adv.descriptionSource })}</p>` : ''}` : ''));
		if (adv.summary && adv.summary !== desc) {
			const from = x.summarySource || (occ.sourceAdvisoryId && occ.sourceAdvisoryId !== adv.id ? occ.sourceAdvisoryId : '');
			parts.push(section(from ? t('e.summary', { id: from }) : t('e.summary.pkg'), html`<p class="desc">${adv.summary}</p><p class="muted">${t('e.summary.why')}</p>`));
		}
		for (const e of adv.cveEvidence || x.cveEvidence || []) {
			const proof = e && e.descriptionEvidence;
			if (!proof || !proof.description || !proof.source) continue;
			parts.push(html`<p class="muted">${link(proof.url, proof.source + ' · ' + e.id)}${proof.kind === 'grouped-advisory' && proof.linkedIds?.length ? html` · ${t('e.bulletin', { n: proof.linkedIds.length })}` : ''}</p>${proof.description !== desc ? html`<p class="desc">${proof.description}</p>` : ''}`);
		}
		if (adv.cwes?.length) parts.push(section(t('e.cwe'), html`<ul class="ev-ul">${adv.cwes.map(id => cweLine(c, id))}</ul>`, adv.cwes.length));
		// Metadata
		const kv = [];
		const row = (k, v) => { if (v !== '' && v != null) kv.push(html`<dt>${k}</dt><dd>${v}</dd>`); };
		if (adv.cvssVector) row(x.cvssVersion || 'CVSS', html`<span class="mono">${adv.cvssVector}</span>`);
		if (adv.cvss != null) row(t('e.score'), html`${Number(adv.cvss).toFixed(1)} (${adv.severity || '?'})`);
		if (adv.scoreSource || adv.severitySource) row(t('e.rating'), html`${[adv.scoreSource, adv.severitySource].filter(Boolean).filter((v, k, a) => a.indexOf(v) === k).join(' · ')}`);
		if (adv.priority) row(t('e.priority'), html`<span title="${adv.priority.band || 'unknown'}">${t('e.priority.band.' + (adv.priority.band || 'unknown'))}</span>${adv.priority.score != null ? ` · ${adv.priority.score}/100` : ''}`);
		if (adv.epssPercentile != null) row('EPSS', html`${adv.epss != null ? t('e.epss', { p: c.pct(adv.epss * 100, 1), n: Math.round(adv.epssPercentile * 100) }) : t('e.epss.pct', { n: Math.round(adv.epssPercentile * 100) })}`);
		else if (adv.epss != null) row('EPSS', html`${c.pct(adv.epss * 100, 1)}`);
		if (adv.kev) row(t('e.kev'), html`${R.join([adv.kevVendor || adv.kevProduct ? t('e.kev.product', { p: [adv.kevVendor, adv.kevProduct].filter(Boolean).join(' ') }) + (adv.kevName ? ` (${adv.kevName})` : '') : adv.kevName,
			x.kevDateAdded ? t('e.kev.added', { d: day(x.kevDateAdded) }) : null, adv.kevDueDate ? t('e.kev.due', { d: day(adv.kevDueDate) }) : null, x.kevRansomware ? t('e.kev.ransomware') : null].filter(Boolean), ' · ')}`);
		if (occ.fixVersion) row(t('e.candidate'), html`<span class="mono">${occ.fixVersion}</span> — ${occ.fixEvidence === 'explicit-unaffected-version' ? t('e.candidate.exact') + ' ' : occ.fixEvidence === 'first-unaffected-release' ? t('e.candidate.first') + ' ' : ''}${t('e.candidate.note')}`);
		if (x.ghsa) row(t('e.ghsa'), idLink(x.ghsa));
		if (adv.euvd || adv.euvdExploited) row(t('e.euvd'), html`${adv.euvd ? idLink(adv.euvd) : ''}${adv.euvdExploited ? html` · ${adv.euvdExploitedSince ? t('e.euvd.since', { d: day(adv.euvdExploitedSince) }) : t('e.euvd.yes')}` : ''}`);
		if (adv.gcve) row(t('e.gcve'), html`${idLink(adv.gcve)}${adv.gcveSource ? html` · ${adv.gcveSource}` : ''}${adv.gcveRecordType ? html` · ${adv.gcveRecordType}` : ''}`);
		for (const id of x.sourceGcveIds || []) if (id !== adv.gcve) row(t('e.gcve'), idLink(id));
		if (occ.confidence) row(t('e.confidence'), html`${occ.confidence}`);
		if (occ.source) row(t('e.sources'), sourcesLine(occ, adv));
		if (adv.severityOriginal) row(t('e.original'), html`${adv.severityOriginal}${adv.severityScheme ? ` (${adv.severityScheme})` : ''}`);
		if (adv.copyrightNotice) row(t('e.copyright'), html`${adv.copyrightNotice}`);
		if (adv.riskEvidence && adv.riskEvidence.id !== adv.id) row(t('e.risk'), tree(adv.riskEvidence));
		if (kv.length) parts.push(section(t('e.meta'), html`<dl class="kv">${kv}</dl>`));
		// Distribution, historical, vendor and applicability evidence
		const dist = [];
		const drow = (k, v) => { if (v !== '' && v != null) dist.push(html`<dt>${k}</dt><dd>${v}</dd>`); };
		const own = String(occ.source || '').split('+').includes('osv') && occ.sourceAdvisoryId || adv.id;
		if (/^(?!CVE-|GHSA-)[\w.:-]+$/.test(own || '') && String(occ.source || '').split('+').includes('osv')) drow('OSV', link('https://www.vigievuln.fr/advisory/osv/' + encodeURIComponent(own), own));
		if (occ.advisorySource) drow(t('e.advisory'), html`${link(occ.advisorySource)}${occ.sourceAdvisoryId ? html` · ${occ.sourceAdvisoryId}` : ''}`);
		if (occ.distributionStatus) drow(t('e.status'), tree(occ.distributionStatus));
		if (occ.distributionUrgency) drow(t('e.urgency'), tree(occ.distributionUrgency));
		if (adv.upstream?.length) drow(t('e.upstream'), html`${R.join(adv.upstream.map(idLink), ', ')}`);
		if (adv.upstreamOmitted?.length) drow(t('e.upstream.omitted'), html`${R.join(adv.upstreamOmitted.map(idLink), ', ')}`);
		if (x.distributionAdvisories?.length) drow(t('e.advisory'), value(x.distributionAdvisories));
		if (dist.length) parts.push(section(t('e.distribution'), html`<dl class="kv">${dist}</dl>`));
		if (!occ.applicabilityEvidence?.length && proofNotes(c, occ)) parts.push(section(t('e.applicability'), proofNotes(c, occ)));
		if (occ.historicalEvidence) parts.push(section(t('e.historical'), tree(occ.historicalEvidence)));
		if (occ.vendorEvidence) parts.push(section(t('e.vendor'), tree(occ.vendorEvidence)));
		if (occ.publisherEvidence) parts.push(section(t('e.publisher'), tree(occ.publisherEvidence)));
		if (occ.applicabilityEvidence?.length) parts.push(section(t('e.applicability'), html`${proofNotes(c, occ)}${value(occ.applicabilityEvidence)}`));
		if (occ.fixConflict) parts.push(section(t('e.fix.conflict'), value(occ.fixCandidates?.length ? occ.fixCandidates : occ.fixConflict)));
		const related = (adv.relatedAdvisories || []).filter(a => a && a.id);
		if (related.length) parts.push(section(t('e.related'), html`<ul class="ev-ul">${related.map(a => html`<li>${a.url ? link(a.url, a.id) : idLink(a.id)}${a.source ? html` · ${a.source}` : ''}${a.relationship ? html` · ${a.relationship}` : ''}</li>`)}</ul>`));
		// Every reference, grouped by nature
		const refs = groupedReferences(adv);
		if (refs.total) parts.push(section(t('e.links'), html`${REF_ORDER.filter(k => refs.groups[k]).map(k => html`<div class="ref-group"><b>${t('e.ref.' + k)}</b> <span class="muted">${t('e.links.n', { n: refs.groups[k].length })}</span><ul class="refs">${refs.groups[k].map(u => html`<li>${link(u)}</li>`)}</ul></div>`)}`, refs.total));
		// CERT-FR notices, with their titles
		const notices = [...new Set([...(adv.certfr || []), ...(x.certfr || []).map(n => n && (n.ref || n))])].filter(Boolean);
		if (notices.length) {
			const titles = scanAnnex.certfrAdvisories || {};
			parts.push(section(t('e.certfr'), html`<ul class="ev-ul">${notices.map(ref => { const n = titles[ref] || (x.certfr || []).find(y => y && y.ref === ref) || {};
				const url = n.url || (/^CERT(FR|A)-\d{4}-(ALE|AVI)-\d+$/i.test(ref) ? `https://www.cert.ssi.gouv.fr/${/-ALE-/i.test(ref) ? 'alerte' : 'avis'}/${ref}/` : null);
				return html`<li>${url ? link(url, ref) : ref}${n.title ? html` — ${n.title}` : ''}${n.kind ? html` <span class="muted">(${n.kind})</span>` : ''}</li>`; })}</ul>`, notices.length));
		}
		if (x.cpes?.length) parts.push(section(t('e.cpes'), html`<ul class="ev-ul mono">${x.cpes.map(p => html`<li>${p}</li>`)}</ul>`, x.cpes.length));
		if (adv.aliases?.length) parts.push(section(t('e.aliases'), html`<ul class="ev-ul">${adv.aliases.map(a => html`<li>${idLink(a)}</li>`)}</ul>`, adv.aliases.length));
		// Where: every chain, every declaring descriptor, who manages the version
		const target = c.m.targets[F.t[i]];
		const exposure = (occ.applicationExposures || []).find(e => e.applicationId === target.application);
		const lockChains = dep.manifestChains?.find(x => x.manifestPath === target.location);
		const chains = exposure?.dependencyPaths?.length ? exposure.dependencyPaths : lockChains ? lockChains.viaPaths
			: ox.viaPaths?.length ? ox.viaPaths : (occ.dependencyPaths || []).length ? occ.dependencyPaths : dep.viaPaths || [];
		const name = c.m.dict.comp[F.c[i]];
		if (chains.length) parts.push(section(t('e.chains'), html`<ol class="ev-list mono">${chains.map(p => {
			const chain = Array.isArray(p) ? p : [p];
			const last = chain.at(-1);
			return html`<li>${R.join((last === name || last === dep.ecosystem + ':' + name ? chain : [...chain, name]).map(String), ' → ')}</li>`;
		})}</ol>`, chains.length));
		const declared = dep.manifestPaths?.length ? dep.manifestPaths : ox.pomPaths || [];
		if (declared.length) {
			const modules = new Map(scanAnnex.extras?.modules || []);
			const heading = F.kind[i] ? t('d.location') : dep.artifactTargetId ? t('e.evidence.image') : t('e.declared');
			parts.push(section(heading, html`<ul class="ev-ul mono">${declared.map(p => html`<li>${p}${modules.get(p) ? html` <span class="muted">· ${t('e.module')} ${modules.get(p)}</span>` : ''}</li>`)}</ul>`, declared.length));
		}
		const vs = dep.versionSource;
		if (vs && (vs.bom || vs.via)) parts.push(section(t('e.managed'), html`<p><span class="mono">${vs.bom || ''}</span> ${vs.via === 'parent' ? `(${t('e.managed.parent')})` : vs.via === 'bom' ? `(${t('e.managed.bom')})` : vs.via ? `(${vs.via})` : ''}</p>${tree(vs, 0, new Set(['bom', 'via']))}`));
		// The occurrence itself
		const o = [];
		const orow = (k, v) => { if (v !== '' && v != null) o.push(html`<dt>${k}</dt><dd>${v}</dd>`); };
		orow(t('e.scope'), dep.scope ? html`${dep.scope}${dep.isDev ? ' (' + t('f.dev') + ')' : ''}` : '');
		if (ox.depth != null) orow(t('e.depth'), html`${ox.depth}`);
		if (dep.provenance) orow(t('e.provenance'), html`${dep.provenance}`);
		if (dep.purl) orow(t('e.purl'), html`<span class="mono">${dep.purl}</span>`);
		if (occ.suppressed) orow(t('e.suppressed'), html`${c.msg(occ.suppressedReason) || occ.suppressionStatus || t('e.yes')}`);
		if (occ.cpeFiltered) orow(t('e.cpefiltered'), html`${t('e.yes')}`);
		if (occ.applicationExposures?.length) orow(t('e.exposures'), value(occ.applicationExposures));
		if (o.length) parts.push(section(t('e.occurrence'), html`<dl class="kv">${o}</dl>`));
		// Everything else, as recorded
		const shownAdv = new Set(['id', 'description', 'summary', 'cwes', 'cvssVector', 'cvss', 'severity', 'scoreSource', 'severitySource', 'priority', 'epss', 'epssPercentile', 'kev', 'kevVendor', 'kevProduct',
			'kevName', 'kevDueDate', 'euvd', 'euvdExploited', 'euvdExploitedSince', 'gcve', 'gcveSource', 'gcveRecordType', 'severityOriginal', 'severityScheme', 'copyrightNotice', 'upstream', 'upstreamOmitted',
			'relatedAdvisories', 'references', 'certfr', 'aliases', 'descriptionSource', 'published', 'modified']);
		const restAdv = Object.fromEntries(Object.entries(adv).filter(([k]) => !shownAdv.has(k)));
		const restOcc = Object.fromEntries(Object.entries(occ).filter(([k]) => !['source', 'confidence', 'fixVersion', 'advisorySource', 'sourceAdvisoryId', 'distributionStatus', 'distributionUrgency',
			'historicalEvidence', 'vendorEvidence', 'publisherEvidence', 'applicabilityEvidence', 'fixConflict', 'fixCandidates', 'branchRelease', 'latestRelease', 'affectedThrough', 'suppressed', 'cpeFiltered', 'applicationExposures'].includes(k)));
		const record = tree({ ...restAdv, ...restOcc });
		if (record) parts.push(html`<details class="ev ev-record"><summary><h3>${t('e.record')}</h3></summary><p class="muted">${t('e.record.hint')}</p>${record}</details>`);
		return html`${parts}`;
	}

	return { detail, tree, value, humanize, groupedReferences, idLink, link, STRINGS };
});
