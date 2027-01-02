/* lib/reports/html/app/annex.js — the annexes of the report: every inventory and chapter of the
   scan that is not a finding. Descriptors parsed, directories ignored, licences, unmanaged
   components (embedded archives, native binaries, vendored JavaScript, certificates and keys,
   invisible text, look-alike names), application instances, images and systems (identity,
   components, detected products, advisory observations, checks, update candidates, Windows and
   Android updates), end-of-life details with their declaration lines, the scan context
   (configuration, data sources, notices, warnings) and the baseline difference.

   The data sit in the details block (read on demand); each section is a table of the useful
   columns, and each row keeps its complete record one click away: nothing recorded is out of
   reach. Pure functions (context, route) → HTML, in Node and in the browser. */
(function (root, factory) {
	if (typeof module === 'object' && module.exports) module.exports = factory(require('./render.js'), require('./i18n.js'), require('./evidence.js'));
	else root.VVAnnex = factory(root.VVRender, root.VVI18n, root.VVEvidence);
})(typeof self !== 'undefined' ? self : this, function (R, DICT, EV) {
	'use strict';
	const { html, icon } = R;
	const STRINGS = {
		fr: {
			'ax.title': 'Annexes : inventaires et contexte', 'ax.lede': 'Tout ce que le scan a inventorié ou noté en dehors des vulnérabilités. Chaque ligne garde sa fiche complète.',
			'ax.loading': 'Lecture des données détaillées…', 'ax.unavailable': 'Ce navigateur ne sait pas lire le bloc compressé des détails. Les exports JSON et XLSX les contiennent.',
			'ax.record': 'Fiche complète', 'ax.filter': 'Filtrer ces {n} lignes', 'ax.open': 'Ouvrir la fiche', 'ax.y.identity': 'Identité', 'ax.y.metadata': 'Métadonnées et acquisition', 'ax.y.layers': 'Couches', 'ax.y.platform': 'Plateforme', 'ax.y.source': 'Origine',
			'ax.cert.certificate': '{n} certificat|{n} certificats', 'ax.cert.private-key': '{n} clé privée|{n} clés privées', 'ax.cert.public-key': '{n} clé publique|{n} clés publiques', 'ax.cert.keystore': '{n} magasin de clés|{n} magasins de clés',
			'ax.ck.certificate': 'Certificat', 'ax.ck.private-key': 'Clé privée', 'ax.ck.public-key': 'Clé publique', 'ax.ck.keystore': 'Magasin de clés',
			'ax.ci.cert-expired': 'expiré|expirés', 'ax.ci.cert-expiring': 'expire bientôt|expirent bientôt', 'ax.ci.cert-weak-key': 'clé faible|clés faibles', 'ax.ci.cert-weak-signature': 'signature faible|signatures faibles', 'ax.ci.cert-self-signed': 'auto-signé', 'ax.ci.key-material': 'contenu de clé',
			'ax.e.k.eol': 'Fin de vie', 'ax.e.k.support': 'Fin du support actif', 'ax.e.k.securitySupportUntil': 'Correctifs de sécurité jusqu’au', 'ax.e.k.extendedSupport': 'Support étendu', 'ax.e.k.supportPhase': 'Phase', 'ax.e.k.status': 'État', 'ax.e.k.cycleLatest': 'Dernière version de la branche', 'ax.e.k.branchFix': 'Correctif sur la branche', 'ax.e.k.supportedCycle': 'Branche maintenue', 'ax.e.k.latest': 'Dernière version', 'ax.e.k.latestCommercial': 'Dernière version commerciale', 'ax.e.k.anchor': 'Composant repère',
			 'ax.none': 'Rien dans ce scan.', 'ax.back': 'Toutes les annexes',
			'ax.s.descriptors': 'Descripteurs analysés', 'ax.s.excluded': 'Répertoires exclus', 'ax.s.licenses': 'Licences', 'ax.s.unmanaged': 'Composants non gérés',
			'ax.s.applications': 'Instances d’applications', 'ax.s.systems': 'Images et systèmes : inventaire', 'ax.s.eol': 'Fins de vie : détail', 'ax.s.context': 'Contexte, méthode et sources',
			'ax.s.changes': 'Différence avec la référence : détail',
			'ax.d.path': 'Descripteur', 'ax.d.eco': 'Écosystème', 'ax.d.count': 'Dépendances directes', 'ax.d.zero': '0 — plages seulement ou sans fichier de verrouillage', 'ax.d.module': 'Module',
			'ax.d.intro': 'Chaque manifeste ou fichier de verrouillage analysé, chemins relatifs à la racine du scan, y compris ceux qui n’ont apporté aucune dépendance. Les dépendances transitives résolues depuis les registres et les binaires ne sont pas des descripteurs.',
			'ax.x.dir': 'Répertoire', 'ax.x.rule': 'Règle', 'ax.x.reason': 'Raison',
			'ax.l.category': 'Catégorie', 'ax.l.licenses': 'Licences', 'ax.l.component': 'Composant', 'ax.l.source': 'Source', 'ax.l.flagged': 'À revoir', 'ax.l.policy': 'Politique',
			'ax.u.embedded': 'Archives embarquées (JAR)', 'ax.u.binaries': 'Binaires natifs', 'ax.u.vendored': 'JavaScript embarqué', 'ax.u.retire': 'Vulnérabilités du JavaScript embarqué',
			'ax.u.certs': 'Certificats et clés', 'ax.u.hidden': 'Texte invisible', 'ax.u.typosquat': 'Noms ressemblants',
			'ax.c.archive': 'Archive', 'ax.c.component': 'Composant', 'ax.c.version': 'Version', 'ax.c.path': 'Chemin', 'ax.c.vulns': 'Vulnérabilités', 'ax.c.worst': 'Pire sévérité',
			'ax.c.identity': 'Identité', 'ax.c.integrity': 'Intégrité', 'ax.c.sha256': 'SHA-256', 'ax.c.detection': 'Détection', 'ax.c.kind': 'Nature', 'ax.c.algo': 'Algorithme',
			'ax.c.subject': 'Sujet', 'ax.c.expiry': 'Expiration', 'ax.c.issues': 'Problèmes', 'ax.c.id': 'Avis', 'ax.c.sev': 'Sévérité', 'ax.c.file': 'Fichier', 'ax.c.runs': 'Séquences',
			'ax.c.examined': 'Fichiers examinés', 'ax.c.notexamined': 'Non examinés', 'ax.c.type': 'Type', 'ax.c.root': 'Racine', 'ax.c.name': 'Nom', 'ax.c.status': 'État',
			'ax.a.instances': 'Instances', 'ax.a.inventory': 'Composants des instances', 'ax.a.relations': 'Relations', 'ax.a.coverage': 'Couverture',
			'ax.y.identity': 'Identité', 'ax.y.components': 'Composants inventoriés', 'ax.y.products': 'Produits détectés', 'ax.y.observations': 'Observations des avis', 'ax.y.checks': 'Contrôles',
			'ax.y.update': 'Candidat de mise à jour', 'ax.y.windows': 'Mises à jour Windows', 'ax.y.android': 'Mises à jour Android', 'ax.y.more': 'Autres faits de la cible', 'ax.y.unobserved': 'Produits recherchés et non trouvés', 'ax.y.references': 'Références d’images déclarées',
			'ax.k.capability': 'Capacité', 'ax.k.collector': 'Collecteur', 'ax.k.execution': 'Exécution', 'ax.k.result': 'Résultat', 'ax.k.reason': 'Motif', 'ax.k.count': 'Nombre', 'ax.k.kindcol': 'Nature',
			'ax.e.declared': 'Déclarée dans', 'ax.e.line': 'Ligne', 'ax.e.decl': 'Déclaration', 'ax.e.inherited': 'aucune déclaration dans ce POM : héritée d’un parent ou d’un module', 'ax.e.notfound': 'ligne de déclaration non trouvée',
			'ax.e.chains': 'Tirée par', 'ax.e.roots': 'Dépendance directe à mettre à jour, déclarée dans', 'ax.e.components': 'Composants à ce cycle', 'ax.e.source': 'Source et règle',
			'ax.ctx.config': 'Configuration du scan', 'ax.ctx.sources': 'Sources de données', 'ax.ctx.notices': 'Notes de contexte', 'ax.ctx.freshness': 'Fraîcheur des données', 'ax.ctx.limits': 'Limites des sources',
			'ax.ctx.warnings': 'Avertissements du scan', 'ax.ctx.runtime': 'Environnement', 'ax.ctx.cvedata': 'Date des données CVE', 'ax.ctx.summary': 'Totaux du document', 'ax.ctx.method': 'Méthode',
			'ax.ctx.method.body': 'VigieVuln inventorie les composants déclarés (manifestes, fichiers de verrouillage), installés (paquets du système, applications) et embarqués (archives, binaires, JavaScript), puis les confronte aux avis des sources listées. Une version inconnue n’est jamais déclarée sûre : elle reste indéterminée. L’enrichissement (NVD, EUVD, EPSS, KEV, GCVE, CERT-FR) ne rend jamais un paquet affecté. Un échec de VigieVuln ou d’une source attendue rend le rapport incomplet ; une limite des entrées ou des sources est dite sous « Ce qui a été évalué ».',
			'ax.ctx.limits.fixed': 'Limites permanentes', 'ax.ctx.limit.1': 'Sans fichier de verrouillage, les versions sont lues au mieux dans les manifestes ; aucun gestionnaire de paquets n’est exécuté.',
			'ax.ctx.limit.2': 'Une version corrigée indiquée par un avis est un candidat : la sûreté du paquet entier n’est pas vérifiée.', 'ax.ctx.limit.3': 'Les composants privés ou absents des sources ne peuvent pas être évalués.',
			'ax.ctx.limit.4': 'Un binaire est identifié par son empreinte ou ses métadonnées, qui sont des indices et non une preuve d’identité.', 'ax.ctx.limit.5': 'Rien de ce qui est inspecté n’est exécuté.',
			'ax.ctx.limit.6': 'Les avis sont lus tels que publiés à la date des données ; un avis publié depuis n’est pas connu de ce rapport.', 'ax.ctx.limit.7': 'Une fin de vie vient des calendriers publics (endoflife.date, éditeurs).',
			'ax.ctx.limit.8': 'Les notes de sévérité sont celles des sources ; VigieVuln ne les recalcule pas.',
			'ax.w.type': 'Type', 'ax.w.kind': 'Nature', 'ax.w.message': 'Message', 'ax.w.items': 'Éléments', 'ax.kind.failure': 'échec', 'ax.kind.limit': 'limite', 'ax.kind.note': 'note',
			'ax.ctx.mode': 'Mode',
		},
		en: {
			'ax.title': 'Annexes: inventories and context', 'ax.lede': 'Everything the scan inventoried or recorded besides vulnerabilities. Each row keeps its complete record.',
			'ax.loading': 'Reading the detailed data…', 'ax.unavailable': 'This browser cannot read the compressed details block. The JSON and XLSX exports contain them.',
			'ax.record': 'Complete record', 'ax.filter': 'Filter these {n} rows', 'ax.open': 'Open the record', 'ax.y.identity': 'Identity', 'ax.y.metadata': 'Metadata and acquisition', 'ax.y.layers': 'Layers', 'ax.y.platform': 'Platform', 'ax.y.source': 'Origin',
			'ax.cert.certificate': '{n} certificate|{n} certificates', 'ax.cert.private-key': '{n} private key|{n} private keys', 'ax.cert.public-key': '{n} public key|{n} public keys', 'ax.cert.keystore': '{n} keystore|{n} keystores',
			'ax.ck.certificate': 'Certificate', 'ax.ck.private-key': 'Private key', 'ax.ck.public-key': 'Public key', 'ax.ck.keystore': 'Keystore',
			'ax.ci.cert-expired': 'expired', 'ax.ci.cert-expiring': 'expiring soon', 'ax.ci.cert-weak-key': 'weak key|weak keys', 'ax.ci.cert-weak-signature': 'weak signature|weak signatures', 'ax.ci.cert-self-signed': 'self-signed', 'ax.ci.key-material': 'key material',
			'ax.e.k.eol': 'End of life', 'ax.e.k.support': 'Active support ends', 'ax.e.k.securitySupportUntil': 'Security fixes until', 'ax.e.k.extendedSupport': 'Extended support', 'ax.e.k.supportPhase': 'Phase', 'ax.e.k.status': 'Status', 'ax.e.k.cycleLatest': 'Latest of the branch', 'ax.e.k.branchFix': 'Fix on the branch', 'ax.e.k.supportedCycle': 'Supported branch', 'ax.e.k.latest': 'Latest version', 'ax.e.k.latestCommercial': 'Latest commercial version', 'ax.e.k.anchor': 'Reference component',
			 'ax.none': 'Nothing in this scan.', 'ax.back': 'All annexes',
			'ax.s.descriptors': 'Dependency descriptors scanned', 'ax.s.excluded': 'Excluded directories', 'ax.s.licenses': 'Licenses', 'ax.s.unmanaged': 'Unmanaged components',
			'ax.s.applications': 'Application instances', 'ax.s.systems': 'Images and systems: inventory', 'ax.s.eol': 'End of life: details', 'ax.s.context': 'Context, method and sources',
			'ax.s.changes': 'Difference with the baseline: details',
			'ax.d.path': 'Descriptor', 'ax.d.eco': 'Ecosystem', 'ax.d.count': 'Direct dependencies', 'ax.d.zero': '0 — ranges only or no lockfile', 'ax.d.module': 'Module',
			'ax.d.intro': 'Every manifest or lockfile parsed, paths relative to the scan root, including those that contributed no dependency. Transitive dependencies resolved from registries and binaries are not descriptors.',
			'ax.x.dir': 'Directory', 'ax.x.rule': 'Rule', 'ax.x.reason': 'Reason',
			'ax.l.category': 'Category', 'ax.l.licenses': 'Licenses', 'ax.l.component': 'Component', 'ax.l.source': 'Source', 'ax.l.flagged': 'To review', 'ax.l.policy': 'Policy',
			'ax.u.embedded': 'Embedded archives (JAR)', 'ax.u.binaries': 'Native binaries', 'ax.u.vendored': 'Vendored JavaScript', 'ax.u.retire': 'Vendored JavaScript vulnerabilities',
			'ax.u.certs': 'Certificates and keys', 'ax.u.hidden': 'Invisible text', 'ax.u.typosquat': 'Look-alike names',
			'ax.c.archive': 'Archive', 'ax.c.component': 'Component', 'ax.c.version': 'Version', 'ax.c.path': 'Path', 'ax.c.vulns': 'Vulnerabilities', 'ax.c.worst': 'Worst severity',
			'ax.c.identity': 'Identity', 'ax.c.integrity': 'Integrity', 'ax.c.sha256': 'SHA-256', 'ax.c.detection': 'Detection', 'ax.c.kind': 'Kind', 'ax.c.algo': 'Algorithm',
			'ax.c.subject': 'Subject', 'ax.c.expiry': 'Expiry', 'ax.c.issues': 'Issues', 'ax.c.id': 'Advisory', 'ax.c.sev': 'Severity', 'ax.c.file': 'File', 'ax.c.runs': 'Runs',
			'ax.c.examined': 'Files examined', 'ax.c.notexamined': 'Not examined', 'ax.c.type': 'Type', 'ax.c.root': 'Root', 'ax.c.name': 'Name', 'ax.c.status': 'Status',
			'ax.a.instances': 'Instances', 'ax.a.inventory': 'Components of the instances', 'ax.a.relations': 'Relations', 'ax.a.coverage': 'Coverage',
			'ax.y.identity': 'Identity', 'ax.y.components': 'Inventoried components', 'ax.y.products': 'Detected products', 'ax.y.observations': 'Advisory observations', 'ax.y.checks': 'Checks',
			'ax.y.update': 'Update candidate', 'ax.y.windows': 'Windows updates', 'ax.y.android': 'Android updates', 'ax.y.more': 'Other facts of the target', 'ax.y.unobserved': 'Products looked for and not found', 'ax.y.references': 'Declared image references',
			'ax.k.capability': 'Capability', 'ax.k.collector': 'Collector', 'ax.k.execution': 'Execution', 'ax.k.result': 'Result', 'ax.k.reason': 'Reason', 'ax.k.count': 'Count', 'ax.k.kindcol': 'Kind',
			'ax.e.declared': 'Declared in', 'ax.e.line': 'Line', 'ax.e.decl': 'Declaration', 'ax.e.inherited': 'no declaration in this POM — inherited from a parent or a reactor module', 'ax.e.notfound': 'declaration line not located',
			'ax.e.chains': 'Pulled in by', 'ax.e.roots': 'Direct dependency to update, declared in', 'ax.e.components': 'Components at this cycle', 'ax.e.source': 'Source and rule',
			'ax.ctx.config': 'Scan configuration', 'ax.ctx.sources': 'Data sources', 'ax.ctx.notices': 'Context notes', 'ax.ctx.freshness': 'Data freshness', 'ax.ctx.limits': 'Source limits',
			'ax.ctx.warnings': 'Scan warnings', 'ax.ctx.runtime': 'Environment', 'ax.ctx.cvedata': 'CVE data date', 'ax.ctx.summary': 'Document totals', 'ax.ctx.method': 'Method',
			'ax.ctx.method.body': 'VigieVuln inventories the declared components (manifests, lockfiles), the installed ones (system packages, applications) and the embedded ones (archives, binaries, JavaScript), then checks them against the advisories of the sources listed. An unknown version is never declared safe: it stays undetermined. Enrichment (NVD, EUVD, EPSS, KEV, GCVE, CERT-FR) never makes a package affected. A failure of VigieVuln or of a source it needed makes the report incomplete; a limit of the input or of the sources is stated under "What was assessed".',
			'ax.ctx.limits.fixed': 'Permanent limits', 'ax.ctx.limit.1': 'Without a lockfile, versions are read best-effort from the manifests; no package manager is run.',
			'ax.ctx.limit.2': 'A fixed version given by an advisory is a candidate: package-wide safety is not verified.', 'ax.ctx.limit.3': 'Private components, or components absent from the sources, cannot be assessed.',
			'ax.ctx.limit.4': 'A binary is identified by its hash or its metadata, which are evidence, not a proof of identity.', 'ax.ctx.limit.5': 'Nothing inspected is executed.',
			'ax.ctx.limit.6': 'Advisories are read as published at the data date; an advisory published since is not known to this report.', 'ax.ctx.limit.7': 'End of life comes from public calendars (endoflife.date, publishers).',
			'ax.ctx.limit.8': 'Severity ratings are those of the sources; VigieVuln does not recompute them.',
			'ax.w.type': 'Type', 'ax.w.kind': 'Kind', 'ax.w.message': 'Message', 'ax.w.items': 'Items', 'ax.kind.failure': 'failure', 'ax.kind.limit': 'limit', 'ax.kind.note': 'note',
			'ax.ctx.mode': 'Mode',
		},
	};
	for (const lang of ['fr', 'en']) Object.assign(DICT[lang], STRINGS[lang]);

	const SECTIONS = ['descriptors', 'excluded', 'licenses', 'unmanaged', 'applications', 'systems', 'eol', 'changes', 'context'];
	const rec = (c, obj) => c.printing ? '' : html`<details class="rec"><summary>${c.t('ax.record')}</summary>${EV.tree(obj)}</details>`;
	const cell = v => v == null || v === '' ? html`<span class="muted">—</span>` : v instanceof R.Raw ? v : EV.value(v);
	/** A table of the useful columns; a row opens on its complete record, in a block under it (app.js: row-toggle). A long one has a filter. */
	function table(c, rows, cols, opts = {}) {
		if (!rows || !rows.length) return html`<p class="muted">${c.t('ax.none')}</p>`;
		// A column no row has a value for says nothing of these rows: it is left out.
		const cells = rows.map(r => cols.map(([, get]) => get(r))), blank = v => v == null || v === '' || (Array.isArray(v) && !v.length);
		const used = cols.map((_, i) => i).filter(i => i === 0 || cells.some(row => !blank(row[i])));
		const open = !opts.noRecord && !c.printing, tds = k => used.map(i => html`<td class="${cols[i][2] || ''}">${cell(cells[k][i])}</td>`);
		return html`<div class="card ax-table">${rows.length > 25 && !c.printing ? html`<div class="ax-filter no-print"><input type="search" data-row-filter placeholder="${c.t('ax.filter', { n: rows.length })}" aria-label="${c.t('ax.filter', { n: rows.length })}"></div>` : ''}<table class="t"><thead><tr>${open ? html`<th class="tog"></th>` : ''}${used.map(i => cols[i]).map(([label]) => html`<th>${c.t(label)}</th>`)}</tr></thead><tbody>
			${rows.map((r, k) => open ? html`<tr class="opens" data-act="row-toggle"><td class="tog"><button type="button" aria-expanded="false" aria-label="${c.t('ax.open')}">${icon('chevron', 14)}</button></td>${tds(k)}</tr><tr class="opened" hidden><td colspan="${used.length + 1}">${EV.tree(r)}</td></tr>`
				: html`<tr>${tds(k)}</tr>`)}</tbody></table></div>`;
	}
	/** One folded part of a page: its title, what it holds, its content. */
	const part = (title, hint, body, open) => body ? html`<div class="card ax-part">${block(title, hint ? html`<span class="muted">${hint}</span>` : '', '', body, open)}</div>` : '';
	const h2 = (text, n) => html`<h2 class="section-head">${text}${n != null ? html` <span class="hint">${n}</span>` : ''}</h2>`;
	const scansOf = c => (c.details?.scans || []).map((s, i) => ({ s, scan: c.m.scans[i] })).filter(x => x.s);
	const perScan = (c, fn) => scansOf(c).map(({ s, scan }) => { const body = fn(s, scan); return body ? html`${c.m.scans.length > 1 ? html`<h2 class="section-head">${icon(scan.kind === 'system' ? 'image' : 'project', 17)} ${scan.name}</h2>` : ''}${body}` : ''; });
	const sev = (c, s) => s ? R.pill(c, ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].indexOf(String(s).toUpperCase()) < 0 ? 4 : ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].indexOf(String(s).toUpperCase())) : '';

	function descriptors(c) {
		return perScan(c, s => {
			const list = s.extras?.descriptors || s.descriptors || [];
			const modules = new Map(s.extras?.modules || []);
			if (!list.length && !modules.size) return '';
			return html`<p class="lede">${c.t('ax.d.intro')}</p>${table(c, list, [['ax.d.path', r => r.path, 'mono'], ['ax.d.eco', r => r.ecosystems.join(', ')], ['ax.d.count', r => r.count || c.t('ax.d.zero')], ['ax.d.module', r => modules.get(r.path) || null]], { noRecord: true })}`;
		});
	}
	function excluded(c) {
		return perScan(c, s => (s.excludedDirs || []).length ? table(c, s.excludedDirs, [['ax.x.dir', r => r.dir || r.path || r.name, 'mono'], ['ax.x.rule', r => r.type], ['ax.x.reason', r => c.msg(r.reason)]]) : '');
	}
	function licenses(c) {
		return perScan(c, s => {
			const list = s.licenses || [], x = s.extras?.licenses;
			if (!list.length && !x) return '';
			return html`${table(c, list, [['ax.l.component', r => r.dep ? `${r.dep.coord} ${r.dep.version || ''}` : null, 'mono'], ['ax.l.licenses', r => r.licenses], ['ax.l.category', r => r.category], ['ax.l.source', r => r.source]])}
				${x && (x.flagged || []).length ? html`${h2(c.t('ax.l.flagged'), x.flagged.length)}${table(c, x.flagged, [['ax.l.component', r => r.dep ? [r.dep.groupId || r.dep.namespace, r.dep.artifactId || r.dep.name].filter(Boolean).join(':') + ' ' + (r.dep.version || '') : r.name, 'mono'], ['ax.l.licenses', r => [...(r.ids || []), ...(r.raw || [])]], ['ax.l.category', r => r.category]])}` : ''}
				${x && x.policy ? html`${h2(c.t('ax.l.policy'))}<div class="card card-pad">${EV.tree(x.policy)}</div>` : ''}`;
		});
	}
	// One record per library/version, with a separate list of files and one row per advisory.
	function javascript(c, s, rows, target) {
		const groups = new Map(), get = (name, version, file) => {
			const key = JSON.stringify([name?.toLowerCase(), version, name && version ? null : file]);
			if (!groups.has(key)) groups.set(key, { name, version, files: new Map(), findings: new Map() });
			return groups.get(key);
		};
		for (const r of rows('vendoredJs')) get(r.component, r.version, r.file).files.set(r.file, r);
		for (const [k, r] of (s.vendored || []).entries()) {
			const index = (s.retireRows?.[k] || []).find(i => !target || c.m.F.t[i] === target.index);
			if (target && index == null) continue;
			const file = r.dep?.manifestPaths?.[0];
			const group = get(r.dep?.coord, r.dep?.version, file);
			if (file && !group.files.has(file)) group.files.set(file, { file });
			const key = JSON.stringify([r.id, r.source, r.severity, r.fixVersion]);
			if (!group.findings.has(key)) group.findings.set(key, { ...r, extra: s.extras?.retire?.[k], files: [] });
			group.findings.get(key).files.push({ file, i: index });
		}
		const LEVELS = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'], level = r => { const i = LEVELS.indexOf(String(r.severity).toUpperCase()); return i < 0 ? 4 : i; };
		const libraries = [...groups.values()].map(g => {
			const worst = new Map();
			for (const r of g.findings.values()) worst.set(r.id, Math.min(level(r), worst.get(r.id) ?? 4));
			const counts = [0, 0, 0, 0, 0];
			for (const i of worst.values()) counts[i]++;
			return { ...g, counts, ids: [...worst.keys()], occurrences: [...g.findings.values()].reduce((n, r) => n + r.files.length, 0) };
		}).sort((a, b) => a.counts.reduce((d, n, i) => d || b.counts[i] - n, 0) || String(a.name).localeCompare(String(b.name)));
		if (!libraries.length) return '';
		const count = (unit, n) => c.plural(c.t('files.n.' + unit, { n }), n);
		const tile = (unit, n) => html`<div class="fact"><div class="v num">${c.n(n)}</div><div class="k">${count(unit, n).replace(/^\S+\s/, '')}</div></div>`;
		const sum = of => libraries.reduce((n, g) => n + of(g), 0);
		return html`<div class="facts js-facts" data-cols="4">${tile('libraries', libraries.length)}${tile('files', sum(g => g.files.size))}${tile('advisories', new Set(libraries.flatMap(g => g.ids)).size)}${tile('occurrences', sum(g => g.occurrences))}</div>
			<div class="card">${libraries.map(g => block(html`${g.name || [...g.files.keys()][0]} <span class="mono">${g.version || ''}</span>`,
		html`<span class="chip info">${count('files', g.files.size)}</span>${g.ids.length ? html`<span class="chip">${count('advisories', g.ids.length)}</span><span class="chip info">${count('occurrences', g.occurrences)}</span>` : ''}`,
		g.ids.length ? R.sevCounts(c, g.counts, { compact: true }) : html`<span class="chip ok">${c.t('files.clean')}</span>`,
		html`${[...g.findings.values()].sort((a, b) => level(a) - level(b)).map(r => html`<div class="js-adv"><div class="line2">${sev(c, r.severity)} <b class="mono">${r.id}</b>${r.fixVersion ? html` → <span class="mono">${r.fixVersion}</span>` : ''} <span class="tag">${r.source}</span></div>
				<ul>${r.files.map(({ file, i }) => html`<li class="mono">${i == null ? file : html`<a href="${R.findingHref(c, i)}">${file || r.id}</a>`}</li>`)}</ul>${rec(c, r)}</div>`)}
			${table(c, [...g.files.values()], [['ax.c.file', r => r.file, 'mono'], ['ax.c.detection', r => r.detection], ['ax.c.vulns', r => r.vulnCount], ['ax.c.worst', r => r.maxSeverity]])}`))}</div>`;
	}
	// One line to open: what it is, its counts, its severities or state.
	const block = (title, chips, state, body, open) => html`<details class="item inv"${open ? new R.Raw(' open') : ''}><summary><span class="caret">${icon('chevron', 14)}</span><span class="line1">${title}</span><span class="line2">${chips}</span><span class="state">${state}</span></summary><div class="body">${body}</div></details>`;
	function fileInventory(c, s, target, kind) {
		const select = key => (s[key] || []).filter((_, i) => !target || s.fileOwners?.[key]?.[i] === target.index);
		const render = (field, tab, title, draw) => {
			const rows = select(field);
			return (kind && kind !== tab) || !rows.length ? '' : html`${h2(c.t(title), rows.length)}${draw(rows)}`;
		};
		const certificates = rows => {
			const groups = new Map(), kinds = ['certificate', 'private-key', 'public-key', 'keystore'], of = (list, kind) => list.filter(r => r.kind === kind).length;
			for (const row of rows) {
				if (!groups.has(row.path)) groups.set(row.path, []);
				groups.get(row.path).push(row);
			}
			const issues = ['cert-expired', 'cert-expiring', 'cert-weak-key', 'cert-weak-signature'], has = (r, type) => (r.issues || []).some(i => i.type === type);
			const issue = i => html`<span class="chip ${i.severity === 'high' || i.severity === 'critical' ? 'fail' : 'info'}" title="${i.message || ''}">${STRINGS.en['ax.ci.' + i.type] ? c.t('ax.ci.' + i.type, { n: 1 }) : i.type}</span>`;
			const word = text => text.replace(/^\S+\s/, ''), tile = (n, label, alert) => html`<div class="fact ${alert && n ? 'alert' : ''}"><div class="v num">${c.n(n)}</div><div class="k">${label}</div></div>`;
			const rank = r => Math.min(9, ...(r.issues || []).map(i => issues.indexOf(i.type)).filter(i => i >= 0));
			return html`<div class="facts js-facts" data-cols="4">${kinds.filter(k => of(rows, k)).map(k => tile(of(rows, k), word(c.t('ax.cert.' + k, { n: of(rows, k) }))))}${issues.map(type => [type, rows.filter(r => has(r, type)).length]).filter(([, n]) => n).map(([type, n]) => tile(n, c.t('ax.ci.' + type, { n }), true))}</div>
				<div class="card">${[...groups].map(([file, group]) => block(html`<span class="mono">${file}</span>`,
					kinds.filter(k => of(group, k)).map(k => html`<span class="chip ${k === 'private-key' ? 'fail' : 'info'}">${c.t('ax.cert.' + k, { n: of(group, k) })}</span>`),
					html`<span class="line2">${issues.map(type => [type, group.filter(r => has(r, type)).length]).filter(([, n]) => n).map(([type, n]) => html`<span class="chip">${c.n(n)} ${c.t('ax.ci.' + type, { n })}</span>`)}</span>`,
					table(c, [...group].sort((a, b) => rank(a) - rank(b) || String(a.notAfter || '').localeCompare(String(b.notAfter || ''))), [['ax.c.subject', r => r.subject || r.file], ['ax.c.kind', r => STRINGS.en['ax.ck.' + r.kind] ? c.t('ax.ck.' + r.kind) : r.kind],
						['ax.c.algo', r => [r.algorithm, r.bits].filter(Boolean).join(' ')], ['ax.c.expiry', r => r.notAfter && String(r.notAfter).slice(0, 10), 'date'],
						['ax.c.issues', r => (r.issues || []).length ? html`<span class="chips">${r.issues.map(issue)}</span>` : null]]), groups.size === 1))}</div>`;
		};
		return html`
			${render('embedded', 'archives', 'ax.u.embedded', rows => table(c, rows, [['ax.c.archive', r => r.archive, 'mono'], ['ax.c.component', r => [r.groupId, r.artifactId].filter(Boolean).join(':'), 'mono'], ['ax.c.version', r => r.version, 'mono'], ['ax.c.vulns', r => r.vulnCount], ['ax.c.worst', r => r.maxSeverity]]))}
			${render('unmanaged', 'binaries', 'ax.u.binaries', rows => table(c, rows, [['ax.c.path', r => r.path, 'mono'], ['ax.c.name', r => r.declaredName], ['ax.c.identity', r => r.identity ? [r.identity.ecosystem, r.identity.name, r.identity.version].filter(Boolean).join(' ') : null], ['ax.c.integrity', r => r.integrity], ['ax.c.sha256', r => r.hashes?.sha256, 'mono']]))}
			${!kind || kind === 'javascript' ? javascript(c, s, select, target) : ''}
			${render('certificates', 'certificates', 'ax.u.certs', certificates)}`;
	}
	function filePage(c, target, kind) {
		if (!c.details) return html`<p data-wait="details">${c.t('ax.loading')}</p>`;
		if (c.details.unavailable) return html`<p class="banner">${c.t('ax.unavailable')}</p>`;
		const s = c.details.scans[target.scan];
		if (!s) return '';
		const findings = !target.fileFindings?.[kind] ? '' : kind === 'javascript'
			? html`<p><a href="#/t/${target.id}/findings?kind=${kind}&amp;scope=all">${c.t('files.findings')}</a></p>`
			: R.findingsShell(c, { t: target.index, embedded: true, kind, group: 'relation' });
		return html`${findings}
			${fileInventory(c, s, target, kind)}`;
	}
	function unmanaged(c, showAll = false) {
		const kinds = ['javascript', 'archives', 'binaries', 'certificates'];
		return perScan(c, (s, scan) => {
			const targets = scan.targets.map(i => c.m.targets[i]).filter(t => kinds.some(k => t.inventory?.[k] || t.fileFindings?.[k]));
			const parts = showAll ? [fileInventory(c, s)] : [targets.length ? html`<ul class="notice-list">
				${targets.map(t => html`<li><b>${R.targetName(c, t)}</b> ${kinds.filter(k => t.inventory?.[k] || t.fileFindings?.[k]).map(k => html`<a href="#/t/${t.id}/${k}">${c.t('files.' + k)}</a>`)}</li>`)}</ul>
				<p><a href="#/annex/unmanaged?all=1">${c.t('files.all')}</a></p>` : ''];
			if (s.hiddenText) parts.push(html`${h2(c.t('ax.u.hidden'), (s.hiddenText.findings || []).length)}<p>${c.t('ax.c.examined')}${c.colon}${EV.value(s.hiddenText.examined)}</p>${table(c, s.hiddenText.findings || [], [['ax.c.file', r => r.path || r.file, 'mono'], ['ax.c.runs', r => r.runs ? r.runs.length : r.count]])}${(s.hiddenText.notExamined || []).length ? html`<p class="muted">${c.t('ax.c.notexamined')}</p>${EV.value(s.hiddenText.notExamined)}` : ''}`);
			if ((s.typosquat || []).length) parts.push(html`${h2(c.t('ax.u.typosquat'), s.typosquat.length)}${table(c, s.typosquat, [['ax.c.component', r => r.name || r.dep?.coord || r.coord], ['ax.c.type', r => r.ecosystem || r.dep?.ecosystem]])}`);
			return parts.length ? html`${parts}` : '';
		});
	}
	function applications(c) {
		return perScan(c, s => {
			const parts = [];
			if ((s.applications || []).length) parts.push(html`${h2(c.t('ax.a.instances'), s.applications.length)}${table(c, s.applications, [['ax.c.type', r => r.type], ['ax.c.root', r => r.root, 'mono'], ['ax.c.version', r => { const versions = new Set((s.applicationInventory || []).filter(x => x.applicationId === r.id && ['core', 'framework'].includes(x.kind)).map(x => x.version).filter(Boolean)); return r.version || r.coreVersion || (versions.size === 1 ? [...versions][0] : null); }]])}`);
			if ((s.applicationInventory || []).length) parts.push(html`${h2(c.t('ax.a.inventory'), s.applicationInventory.length)}${table(c, s.applicationInventory, [['ax.c.kind', r => r.kind], ['ax.c.name', r => r.name || r.coord], ['ax.c.version', r => r.version, 'mono'], ['ax.a.relations', r => r.managerRelation && c.t('rel.' + r.managerRelation)], ['ax.c.path', r => r.path || (r.evidence || []).map(e => e && e.path).filter((v, i, a) => v && a.indexOf(v) === i), 'mono'], ['ax.c.status', r => r.status || r.integrity]])}`);
			if ((s.applicationRelations || []).length) parts.push(html`${h2(c.t('ax.a.relations'), s.applicationRelations.length)}${table(c, s.applicationRelations, [['ax.c.type', r => r.applicationRelation || r.relation || r.type], ['ax.c.name', r => r.applicationId || r.from], ['ax.c.component', r => r.depCoordKey || r.to || r.componentId], ['ax.c.version', r => r.version], ['ax.c.path', r => r.manifestPath, 'mono']])}`);
			if ((s.coverage || []).length) parts.push(html`${h2(c.t('ax.a.coverage'), s.coverage.length)}${checks(c, s.coverage)}`);
			return parts.length ? html`${parts}` : '';
		});
	}
	const checks = (c, list) => table(c, list, [['ax.k.capability', r => c.code(r.capability)], ['ax.k.collector', r => r.collector || r.sourceId || r.source], ['ax.k.execution', r => c.code(r.execution)], ['ax.k.result', r => c.code(r.result) || r.diagnostic], ['ax.k.count', r => r.count], ['ax.k.kindcol', r => r.kind], ['ax.k.reason', r => c.msg(r.reason)]]);
	/** The production vulnerabilities of an installed component, by its target, name and version. */
	function counter(c) {
		const F = c.m.F, by = new Map();
		for (let i = 0; i < F.n; i++) if (F.st[i] === 0) { const k = [F.t[i], c.m.dict.comp[F.c[i]], F.v[i] >= 0 ? c.m.dict.ver[F.v[i]] : ''].join('\u0000'); by.set(k, (by.get(k) || 0) + 1); }
		return (target, r) => { if (!target) return null; const names = [r.name, r.coord, r.namespace && r.namespace + '/' + r.name, r.namespace && r.namespace + ':' + r.name].filter((v, i, a) => v && a.indexOf(v) === i);
			for (const name of names) { const n = by.get([target.index, name, r.version || ''].join('\u0000')); if (n) return n; } return 0; };
	}
	const SHOWN_ARTIFACT = new Set(['components', 'productInventory', 'advisoryObservations', 'coverage', 'imageUpdate', 'windowsUpdates', 'androidUpdates', 'androidApplications', 'metadata', 'distribution']);
	// What identifies a system, first; its whole record is in the parts under it.
	function identity(c, a) {
		const m = a.metadata || {}, d = a.distribution || {}, p = m.platform;
		const rows = [['ax.c.type', a.kind], ['OS', d.name || [d.id, d.versionId].filter(Boolean).join(' ')], ['ax.y.platform', p && typeof p === 'object' ? [p.os, p.architecture, p.variant].filter(Boolean).join('/') : p],
			['ax.y.source', m.source || m.reference], ['Digest', m.digest], ['ax.y.layers', m.layers?.length]].filter(([, v]) => v);
		return html`<div class="card card-pad"><dl class="kv">${rows.map(([k, v]) => html`<dt>${k.startsWith('ax.') ? c.t(k) : k}</dt><dd>${EV.value(v)}</dd>`)}</dl></div>`;
	}
	function systems(c) {
		const found = counter(c);
		return perScan(c, s => {
			const parts = [];
			for (const a of s.artifacts || []) {
				const target = c.m.targets.find(t => t.artifact === a.id);
				parts.push(html`<section class="section ax-artifact" id="ax-${a.id}">${h2(target ? target.name : (a.metadata?.source || a.metadata?.reference || a.id))}
					${identity(c, a)}
					${part(c.t('ax.y.metadata'), '', EV.tree({ id: a.id, kind: a.kind, distribution: a.distribution, ...(a.metadata || {}) }))}
					${a.imageUpdate ? part(c.t('ax.y.update'), '', EV.tree(a.imageUpdate)) : ''}
					${a.windowsUpdates ? part(c.t('ax.y.windows'), '', EV.tree(a.windowsUpdates), true) : ''}
					${a.androidUpdates ? part(c.t('ax.y.android'), '', EV.tree(a.androidUpdates), true) : ''}
					${a.androidApplications ? part(c.t('ap.title'), '', EV.tree(a.androidApplications)) : ''}
					${(a.components || []).length ? html`<h3>${c.t('ax.y.components')} <span class="hint">${a.components.length}</span></h3>${table(c, a.components, [['ax.c.name', r => r.name], ['ax.c.version', r => r.version, 'mono'], ['ax.c.type', r => r.type || r.packageType || r.ecosystem], ['ax.c.path', r => r.path || r.artifactPath, 'mono'], ['ax.c.vulns', r => found(target, r)]])}` : ''}
					${(a.productInventory?.entries || []).length ? html`<h3>${c.t('ax.y.products')} <span class="hint">${a.productInventory.entries.length}</span></h3>${table(c, a.productInventory.entries, [['ax.c.name', r => r.product || r.name], ['ax.c.version', r => r.version, 'mono'], ['ax.c.path', r => r.path, 'mono'], ['ax.c.vulns', r => found(target, r) || null], ['ax.c.status', r => c.code(r.status || r.advisoryCheck || r.cveCheck)]])}` : ''}
					${(a.productInventory?.unobserved || []).length ? html`<p class="muted">${c.t('ax.y.unobserved')}${c.colon}${a.productInventory.unobserved.join(', ')}</p>` : ''}
					${(() => { const rest = Object.fromEntries(Object.entries(a.productInventory || {}).filter(([k]) => !['entries', 'unobserved'].includes(k))); return Object.keys(rest).length ? EV.tree(rest) : ''; })()}
					${(a.advisoryObservations || []).length ? html`<h3>${c.t('ax.y.observations')} <span class="hint">${a.advisoryObservations.length}</span></h3>${table(c, a.advisoryObservations, [['ax.c.id', r => r.sourceUrl ? EV.link(r.sourceUrl, r.cveId || r.id) : EV.idLink(r.cveId || r.id), 'mono'], ['ax.c.component', r => [r.dep?.sourceName || r.sourceName, r.dep?.name || r.package || r.name, ...(r.packages || [])].filter((v, i, a) => v && a.indexOf(v) === i).join(' · '), 'mono'], ['ax.c.version', r => r.dep?.sourceVersion || r.dep?.version || r.sourceVersion || r.version, 'mono'], ['ax.c.status', r => c.code(r.status || r.state)], ['ax.k.reason', r => c.msg(r.reason) || (r.states || []).map(s => typeof s === 'object' ? [s.repo, s.fixed, s.version].filter(v => v != null).join(' ') : s)], ['ax.l.source', r => r.source]])}` : ''}
					${(a.coverage || []).length ? html`<h3>${c.t('ax.y.checks')} <span class="hint">${a.coverage.length}</span></h3>${checks(c, a.coverage)}` : ''}
					${(() => { const rest = Object.fromEntries(Object.entries(a).filter(([k]) => !SHOWN_ARTIFACT.has(k) && !['id', 'kind'].includes(k))); return Object.keys(rest).length ? part(c.t('ax.y.more'), '', EV.tree(rest)) : ''; })()}
				</section>`);
			}
			if ((s.imageReferences || []).length) parts.push(html`${h2(c.t('ax.y.references'), s.imageReferences.length)}${table(c, s.imageReferences, [['ax.c.name', r => r.reference || r.image || r.name, 'mono'], ['ax.c.path', r => r.file || r.path, 'mono'], ['ax.e.line', r => r.line]])}`);
			return parts.length ? html`${parts}` : '';
		});
	}
	function eol(c) {
		return perScan(c, s => {
			if (!(s.eol || []).length) return '';
			return html`${s.eol.map((e, k) => { const d = s.extras?.eol?.[k] || null;
				const facts = ['eol', 'support', 'securitySupportUntil', 'extendedSupport', 'supportPhase', 'status', 'cycleLatest', 'branchFix', 'supportedCycle', 'latest', 'latestCommercial', 'anchor'].filter(key => e[key] != null && e[key] !== '');
				return html`<section class="card card-pad section ax-eol"><h3>${R.eolPill(c, { state: e.status === 'unsupported' ? 'unsupported' : 'eol', date: e.eol })} ${e.product} ${e.cycle || ''} <span class="mono muted">${e.dep?.coord || ''} ${e.dep?.version || ''}</span></h3>
					<dl class="kv kv-grid">${facts.map(key => html`<div><dt>${c.t('ax.e.k.' + key)}</dt><dd>${EV.value(e[key])}</dd></div>`)}</dl>
					<p class="muted">${c.t('ax.e.source')}${c.colon}endoflife.date ${e.productSlug ? html`<span class="mono">${e.productSlug}</span>` : ''} · ${e.via || ''} ${e.viaKey ? html`<span class="mono">${e.viaKey}</span>` : ''}</p>
					${e.notes ? html`<p>${c.msg(e.notes)}</p>` : ''}
					${d && d.rows.length ? html`<h4>${c.t('ax.e.declared')}</h4>${declTable(c, d.rows)}` : ''}
					${d && d.chains.length ? html`<h4>${c.t('ax.e.chains')}</h4><ol class="ev-list mono">${d.chains.map(ch => html`<li>${ch.join(' → ')} → ${e.dep?.coord || ''}</li>`)}</ol>` : ''}
					${d && d.roots.length ? html`<h4>${c.t('ax.e.roots')}</h4>${declTable(c, d.roots)}` : ''}
					${(e.components || []).length ? html`<h4>${c.t('ax.e.components')} <span class="hint">${e.components.length}</span></h4>${EV.value(e.components)}` : ''}
					${e.dep?.versionSource ? html`<h4>${c.t('e.managed')}</h4>${EV.tree(e.dep.versionSource)}` : ''}
					${rec(c, e)}</section>`; })}`;
		});
	}
	const declTable = (c, rows) => html`<table class="t"><thead><tr><th>${c.t('ax.c.component')}</th><th>${c.t('ax.c.version')}</th><th>${c.t('ax.d.path')}</th><th>${c.t('ax.e.decl')}</th></tr></thead><tbody>${rows.map(r => html`<tr><td class="mono">${r.label}</td><td class="mono">${r.version || '?'}</td><td class="mono">${r.path}${r.line ? ':' + r.line : ''}</td><td>${r.line ? html`<span class="mono">${r.text || ''}</span>` : html`<span class="muted">${c.t(r.inherited ? 'ax.e.inherited' : 'ax.e.notfound')}</span>`}</td></tr>`)}</tbody></table>`;
	function changes(c) {
		return perScan(c, s => { const d = s.extras?.diff || s.diff; return d ? html`<div class="card card-pad">${EV.tree(d)}</div>` : ''; });
	}
	function context(c) {
		const method = html`<section class="card card-pad section"><h2>${c.t('ax.ctx.method')}</h2><p class="lede">${c.t('ax.ctx.method.body')}</p><h3>${c.t('ax.ctx.limits.fixed')}</h3><ol class="ev-list">${[1, 2, 3, 4, 5, 6, 7, 8].map(n => html`<li>${c.t('ax.ctx.limit.' + n)}</li>`)}</ol></section>`;
		return html`${perScan(c, s => {
			const p = s.provenance || {};
			const notice = list => table(c, list, [['ax.w.type', r => r.type], ['ax.w.kind', r => r.kind ? c.t('ax.kind.' + r.kind) : null], ['ax.w.message', r => c.msg(r.message)], ['ax.w.items', r => (r.items || []).map(i => typeof i === 'object' ? [i.id || i.path, i.detail && c.msg(i.detail)].filter(Boolean).join(' — ') : i)], ['ax.l.source', r => r.source]]);
			return html`<section class="section"><div class="card card-pad"><dl class="kv"><dt>VigieVuln</dt><dd>${s.tool?.version || ''}</dd><dt>${c.t('a.asof')}</dt><dd>${s.generatedAt || ''}</dd>${s.extras?.cveDataDate ? html`<dt>${c.t('ax.ctx.cvedata')}</dt><dd>${s.extras.cveDataDate}</dd>` : ''}${p.mode ? html`<dt>${c.t('ax.ctx.mode')}</dt><dd>${['offline', 'online'].includes(p.mode) ? html`${c.t('a.mode.' + p.mode)} <span class="mono muted">(${p.mode})</span>` : p.mode}</dd>` : ''}</dl></div>
												${(p.dataSources || []).length ? html`${h2(c.t('ax.ctx.sources'), p.dataSources.length)}${table(c, p.dataSources, [['a.source', r => r.label || r.id], ['a.status', r => c.code(r.status)], ['a.asof', r => r.asOf], ['ax.k.reason', r => c.msg(r.detail)]])}` : ''}
				${(p.notices || []).length ? html`${h2(c.t('ax.ctx.notices'), p.notices.length)}${notice(p.notices)}` : ''}
				${(p.freshnessNotices || []).length ? html`${h2(c.t('ax.ctx.freshness'), p.freshnessNotices.length)}${notice(p.freshnessNotices)}` : ''}
				${(p.sourceLimitations || []).length ? html`${h2(c.t('ax.ctx.limits'), p.sourceLimitations.length)}${notice(p.sourceLimitations)}` : ''}
				${(s.warnings || []).length ? html`${h2(c.t('ax.ctx.warnings'), s.warnings.length)}${table(c, s.warnings, [['ax.w.type', r => r.type], ['ax.w.kind', r => r.kind ? c.t('ax.kind.' + r.kind) : null], ['ax.w.message', r => c.msg(r.message)], ['ax.w.items', r => (r.items || []).map(i => typeof i === 'object' ? i.id || i.reference || i.path || JSON.stringify(i) : i)]])}` : ''}
				${(() => { const rest = Object.fromEntries(Object.entries(p).filter(([k]) => !['configuration', 'runtime', 'dataSources', 'notices', 'freshnessNotices', 'sourceLimitations', 'mode'].includes(k))); return html`<div class="mt">${p.configuration ? part(c.t('ax.ctx.config'), '', EV.tree(p.configuration)) : ''}${p.runtime ? part(c.t('ax.ctx.runtime'), '', EV.tree(p.runtime)) : ''}${Object.keys(rest).length ? part(c.t('ax.y.more'), '', EV.tree(rest)) : ''}</div>`; })()}
				${part(c.t('ax.ctx.summary'), '', EV.tree({ summary: s.summary, findingSummary: s.findingSummary, project: s.project, disclaimer: s.disclaimer }))}</section>`;
		})}${method}`;
	}
	const RENDER = { descriptors, excluded, licenses, unmanaged, applications, systems, eol, changes, context };

	/** Sections that have content, from the counts the model carries (available before the details are read). */
	const available = c => SECTIONS.filter(id => id === 'context' || (c.m.annex && c.m.annex[id]));
	function page(c, route) {
		const id = route.parts?.[1] || null;
		const head = html`<header class="page-head"><div><h1>${id && RENDER[id] ? c.t('ax.s.' + id) : c.t('ax.title')}</h1><p class="lede">${id ? html`<a href="#/annex">← ${c.t('ax.back')}</a>` : c.t('ax.lede')}</p></div></header>`;
		const list = html`<nav class="ax-index" aria-label="${c.t('ax.title')}">${available(c).map(s => html`<a class="card" href="#/annex/${s}"><span class="lbl">${c.t('ax.s.' + s)}</span>${s !== 'unmanaged' && c.m.annex?.[s] ? html`<span class="num">${c.n(c.m.annex[s])}</span>` : ''}${icon('chevron', 14)}</a>`)}</nav>`;
		if (!id || !RENDER[id]) return html`${head}${list}`;
		if (!c.details || !c.details.adv) return html`${head}<p class="muted" data-wait="details">${c.t('ax.loading')}</p>`;
		if (c.details.unavailable) return html`${head}<p class="banner">${c.t('ax.unavailable')}</p>`;
		return html`${head}${id === 'unmanaged' ? unmanaged(c, route.query?.all === '1') : RENDER[id](c)}`;
	}
	const files = c => unmanaged(c, true);
	return { page, filePage, files, available, SECTIONS, RENDER, STRINGS };
});
