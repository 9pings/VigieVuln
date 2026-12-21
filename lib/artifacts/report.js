'use strict';
const crypto = require('node:crypto');
const {targetPath} = require('./report-path');
const {renderTime}=require('../reports/time');
const { projectImageCves } = require('./cve-view');
const esc = value => String(value ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
const tr = locale => (en, fr) => locale === 'fr' ? fr : en;
// Coverage records and provider reasons are English data; the report shows them in its language.
const {localizeMessage,coverageLabel,clause} = require('../reports/tool-messages');
// French sets a space before a colon; English does not.
const colon = locale => locale === 'fr' ? '\u00a0: ' : ': ';
function windowsIdentity(distribution,locale) {
 const t=tr(locale),d=distribution;
 const identity=[d.name || d.productName || 'Windows',d.installationType ? `(${d.installationType})` : null,d.versionId].filter(Boolean).join(' ');
 return identity+(d.configuredVersion && d.configuredVersion!==d.versionId ? ' · '+t('image configuration: ','configuration de l’image\u00a0: ')+d.configuredVersion : '');
}
function windowsUpdatesNotice(locale,artifact) {
 const t=tr(locale),a=artifact?.windowsUpdates;
 if(!a || a.status==='not-assessed')return t('Windows security updates are not assessed: ','Les mises à jour de sécurité Windows ne sont pas évaluées\u00a0: ')+(a?.reason ? clause(localizeMessage(a.reason,locale)) : t('No consultation recorded.','Aucune consultation enregistrée.'));
 const month=value=>value ? new Date(value).toLocaleDateString(locale==='fr'?'fr-FR':'en-GB',{month:'long',year:'numeric',timeZone:'UTC'}) : '—';
 const read=a.consulted.documents.filter(d=>d.status!=='unavailable').length;
 const period=t(`Microsoft's guides from ${month(a.consulted.from)} to ${month(a.consulted.to)} (${read} guides read)`,`les guides Microsoft publiés entre ${month(a.consulted.from)} et ${month(a.consulted.to)} (${read} guides lus)`);
 if(a.status==='up-to-date'){
  const lifecycle=artifact.coverage?.find(c=>c.windowsLifecycle)?.windowsLifecycle;
  const notice=lifecycle ? require('../system-inventory/windows/lifecycle').windowsLifecycleNotice(lifecycle,locale) : '';
  return t('No missing security update in ','Aucune mise à jour de sécurité manquante dans ')+period+'.'+(notice ? ' '+notice : '');
 }
 const gap=a.status!=='missing-updates' || a.coverage.some(c=>c.execution!=='completed');
 // With findings in hand the assessment took place, with holes: saying it "could not" be done would be false.
 const partial=a.status==='missing-updates';
 return (gap ? (partial ? t('Windows security updates are assessed incompletely: ','Les mises à jour de sécurité Windows sont évaluées incomplètement\u00a0: ') : t('Windows security updates could not be assessed: ','Les mises à jour de sécurité Windows n’ont pas pu être évaluées\u00a0: '))+
   // The recorded reason already ends its sentence ("…a lower bound."): one period, not two.
   (a.reason ? clause(localizeMessage(a.reason,locale)) : t('No reason recorded.','Aucune raison enregistrée.'))+' ' : '')+
   (read ? t('Assessment covers ','L’évaluation porte sur ')+period+'.' : '');
}
function renderWindowsUpdates(artifact,locale='en') {
 if(!require('./component-scope').isWindowsTarget(artifact))return '';
 const t=tr(locale),a=artifact.windowsUpdates,updates=a?.missingUpdates || [];
 const rows=updates.map(u=>`<tr><td>${safeUrl(u.url)?`<a href="${esc(u.url)}">${esc(u.kb?'KB'+u.kb:t('Update','Mise à jour'))}</a>`:esc(u.kb?'KB'+u.kb:'—')}</td><td><code>${esc(u.fixedBuild)}</code></td><td>${renderTime(u.released || '—',locale)}</td><td>${u.cves}</td><td>${esc(u.maxSeverity || t('Unrated','Non notée'))}</td><td>${u.exploited}</td></tr>`).join('');
 const nano=a?.product?.approximation==='nano-server' ? `<p>${esc(t(`Microsoft publishes no list for Nano Server; the fixes of "${a.product.name}" at the same build are used. A fix may concern a component Nano Server does not contain.`,`Microsoft ne publie pas de liste pour Nano Server\u202f; les correctifs de «\u00a0${a.product.name}\u00a0» à la même build sont utilisés. Un correctif peut concerner un composant absent de Nano Server.`))}</p>` : '';
 return `<div class="windows-security-updates"><h4>${t('Windows security updates','Mises à jour de sécurité Windows')}</h4><p>${t('System build','Build du système')}${colon(locale)}<code>${esc(artifact.distribution?.versionId || artifact.metadata?.platform?.['os.version'] || '—')}</code> · ${t('Newest build in the guides read','Build la plus récente des guides lus')}${colon(locale)}<code>${esc(a?.newestBuild || t('Not established','Non établie'))}</code></p><p>${esc(windowsUpdatesNotice(locale,artifact))}</p>${nano}${rows?`<table class="windows-update-table"><thead><tr>${[t('Update','Mise à jour'),t('Fixed build','Build corrigée'),t('Date','Date'),'CVE',t('Worst severity (Microsoft)','Sévérité maximale (Microsoft)'),t('Exploited (Microsoft)','Exploitées (Microsoft)')].map(h=>`<th>${h}</th>`).join('')}</tr></thead><tbody>${rows}</tbody></table><p>${require('./remediation-report').windowsUpdateAction(artifact,locale)}</p>`:''}</div>`;
}
function renderAndroidUpdates(artifact,locale='en') {
 if(artifact.distribution?.id!=='android')return '';
 const t=tr(locale),a=artifact.androidUpdates,check=a?.coverage?.find(c=>c.collector==='android-security-updates');
 const groups=new Map(),bands=['critical','high','moderate','low'];
 for(const update of a?.missingUpdates || []){
  if(!groups.has(update.fixingLevel))groups.set(update.fixingLevel,{cves:new Set(),severities:[],bulletin:update.bulletin});
  const row=groups.get(update.fixingLevel);for(const id of update.cves)row.cves.add(id);row.severities.push(update.severity);
 }
 const reason=check?.reason ? clause(localizeMessage(check.reason,locale)) : t('No consultation recorded.','Aucune consultation enregistrée.');
 let notice;
 if(!a)notice=t('Android security updates are not assessed: ','Les mises à jour de sécurité Android ne sont pas évaluées\u00a0: ')+reason;
 else if(a.status==='unavailable')notice=t('Assessment unavailable: ','Évaluation indisponible\u00a0: ')+reason;
 else if(!a.horizon){
  notice=String(check?.reason||'').startsWith('Unsupported or uncertain') ? t('Unsupported or uncertain Android release/SDK branch; stable Android 9 to 17 (SDK 28 to 37) are assessed.','Branche Android/SDK non prise en charge ou incertaine\u202f; Android 9 à 17 stables (SDK 28 à 37) sont évalués.') :
   t('Assessment indeterminate: missing, invalid, future or conflicting Android identity or patch evidence.','Évaluation indéterminée\u00a0: identité Android ou niveau de correctif manquant, invalide, futur ou contradictoire.');
 }else{
  const unknown=a.indeterminate?.length || 0;
  if(groups.size)notice=t('Missing system security-update coverage: ','Couverture de mises à jour de sécurité système manquante\u00a0: ')+
   (n=>n+' '+(n===1 ? 'CVE' : t('CVEs','CVE')))([...groups.values()].reduce((n,g)=>n+g.cves.size,0))+' · '+groups.size+' '+(groups.size===1 ? t('patch level.','niveau de correctif.') : t('patch levels.','niveaux de correctif.'));
  else if(check?.execution==='completed' && !unknown && a.covered?.length)notice=t('No missing system security update in the feed interval read.','Aucune mise à jour de sécurité système manquante dans l’intervalle du flux lu.');
  else notice=t('Assessment incomplete; an up-to-date system cannot be established.','Évaluation incomplète\u202f; un système à jour ne peut pas être établi.');
  if(unknown){
   const reasons={
    'unsupported-feed-record':t('unsupported feed records','enregistrements du flux non pris en charge'),
    'conflicting-fixing-levels':t('conflicting fixing levels','niveaux de correction contradictoires'),
    'future-fixing-level':t('future fixing levels','niveaux de correction futurs'),
    'component-applicability-unknown':t('component applicability unknown','applicabilité aux composants inconnue'),
   };
   notice+=' '+(unknown===1 ? t('1 CVE remains indeterminate: ','1 CVE reste indéterminée\u00a0: ') : t(`${unknown} CVEs remain indeterminate: `,`${unknown} CVE restent indéterminées\u00a0: `))+
    [...new Set(a.indeterminate.map(i=>reasons[i.reason] || i.reason))].join(locale==='fr' ? '\u202f; ' : '; ')+'.';
  }
  if(check?.execution!=='completed')notice+=' '+t('Partial feed assessment: ','Évaluation partielle du flux\u00a0: ')+reason;
  // Notes on saved data read offline (an earlier refresh failure) are information; the feed date is shown below.
  const notes=(check?.notes || []).filter(n=>n!=='Feed freshness is not established');
  if(notes.length)notice+=' '+t('Saved feed: ','Flux enregistré\u00a0: ')+notes.join('; ')+'.';
 }
 const rows=[...groups].sort(([a],[b])=>a.localeCompare(b)).map(([level,g])=>`<tr><td><code>${esc(level)}</code></td><td>${g.cves.size}</td><td>${esc(({critical:'CRITICAL',high:'HIGH',moderate:'MEDIUM',low:'LOW'})[bands.find(b=>g.severities.includes(b))] || t('Unrated','Non notée'))}</td><td>${safeUrl(g.bulletin)?`<a href="${esc(g.bulletin)}">${esc(level.slice(0,7))}</a>`:'—'}</td></tr>`).join('');
 const feedAt=a?.consulted?.[0]?.fetchedAt>0 ? new Date(a.consulted[0].fetchedAt).toISOString().slice(0,16).replace('T',' ')+' UTC' : null;
 // The date of the feed read is stated; saved data is information, not a gap (lib/scan/reliability.js).
 const interval=(a?.horizon ? `${a.horizon.first} — ${a.horizon.last}` : t('Not established','Non établi'))+
  (feedAt ? ' · '+t('feed of ','flux du ')+feedAt+(a.savedData ? t(', read from saved data',', lu depuis les données enregistrées') : '') : '');
 const limits=t('Vendor and SoC fixes and the kernel are not assessed. The active state of Mainline modules is unknown. Missing patch coverage does not prove exploitability or the absence of individual backports. Bulletin reconciliation and the completeness of the feed are not established.',
  'Les correctifs du constructeur et du SoC, ainsi que le noyau, ne sont pas évalués. L’état actif des modules Mainline est inconnu. Une couverture de correctifs manquante ne prouve ni l’exploitabilité ni l’absence de rétroportages individuels. Le rapprochement avec les bulletins et l’exhaustivité du flux ne sont pas établis.');
 return `<div class="android-security-updates"><h4>${t('Android security updates','Mises à jour de sécurité Android')}</h4><p>${t('Declared system patch level','Niveau de correctif système déclaré')}${colon(locale)}<code>${esc(a?.declared?.securityPatch || artifact.distribution.android?.securityPatch || '—')}</code> · ${t('Newest patch level in the feed read','Niveau de correctif le plus récent du flux lu')}${colon(locale)}<code>${esc(a?.horizon?.last || t('Not established','Non établi'))}</code></p><p>${t('Bulletin interval read','Intervalle des bulletins lus')}${colon(locale)}${esc(interval)}</p><p>${esc(notice)}</p>${rows?`<table class="android-update-table"><thead><tr>${[t('Fixing level','Niveau de correction'),'CVE',t('Worst severity (bulletin)','Sévérité maximale (bulletin)'),t('Bulletin','Bulletin')].map(h=>`<th>${h}</th>`).join('')}</tr></thead><tbody>${rows}</tbody></table>`:''}<p>${esc(limits)}</p></div>`;
}
const artifactAnchor = id => 'image-' + crypto.createHash('sha256').update(String(id)).digest('hex').slice(0, 12);
const title = a => a?.imageUpdate?.reference || a?.metadata?.reference || a?.metadata?.acquisition?.reference || a?.metadata?.source || a?.id || '';
const location = r => `${(r?.declaredInTargetId ? targetPath(r.path) : r?.path) || ''}${r?.line != null ? ':' + r.line : ''}`;
const {formatPlatform: platform} = require('../images/registry');
function artifactTitle(artifact, artifacts = []) {
 const label=title(artifact);
 // Always expose content identity, including archive names reused across scans.
 const meta=artifact.metadata||{}, p=platform(meta.platform), digest=meta.digest||meta.acquisition?.resolvedDigest||meta.configDigest||'';
 const short=digest ? String(digest).slice(0,19) : String(artifact.id||'').slice(-12);
 return [p,short].filter(Boolean).join(' · ')+' — '+[label,meta.partition].filter(Boolean).join(' · ');
}
const visible = matches => (matches || []).filter(m => !m.suppressed && !m.cpeFiltered);
const linkedCves = cve => [...new Set([cve?.id,...(cve?.aliases||[]),...(cve?.upstream||[])].filter(id=>typeof id==='string' && /^CVE-\d{4}-\d{4,}$/i.test(id)).map(id=>id.toUpperCase()))];
// Native sources retain their own public record route; a GCVE is not an OSV advisory.
const advisoryUrl = id => `https://www.vigievuln.fr/${/^CVE-\d{4}-\d{4,}$/i.test(id)?'cve':/^GCVE-[0-9]+-/i.test(id)?'advisory/gcve':'advisory/osv'}/${encodeURIComponent(id)}`;
const safeUrl = value => typeof value==='string' && /^https?:\/\/[^\s<>"']+$/i.test(value) ? value : null;
function artifactGroups(projectInfo = {}, matches = []) {
 const groups = new Map();
 for (const artifact of projectInfo.artifacts || []) if (artifact?.id && !groups.has(artifact.id)) groups.set(artifact.id, {artifact, matches: []});
 for (const match of matches || []) {
  const id = match?.dep?.artifactTargetId || match?.artifactTargetId;
  if (!id) continue;
  if (!groups.has(id)) groups.set(id, {artifact: {id, metadata: {}, coverage: [], components: []}, matches: []});
  groups.get(id).matches.push(match);
 }
 return [...groups.values()];
}
function definitionText(artifact, locale) {
 const t=tr(locale),definitions=artifact.metadata?.definitions || [],discovery=artifact.metadata?.definitionDiscovery || {};
 if (definitions.length) return definitions.map(d => `<code>${esc(location(d))}</code>${d.role ? ` (${esc(d.role)})` : ''}${d.declared ? ` — <code>${esc(d.declared)}</code>` : ''}${d.binding==='registry-reference-resolution' ? ` — ${esc(t('registry reference resolved to the scanned digest','référence de registre résolue vers l’empreinte analysée'))}` : ''}`).join('<br>');
 if (discovery.status === 'not-supplied' || !discovery.status) return esc(t('Source definitions not provided.', 'Définitions source non fournies.'));
 if (discovery.status === 'no-match' || discovery.status === 'none' || discovery.status === 'completed') return esc(t('No source definition was matched to this image.', 'Aucune définition source associée à cette image.'));
 return esc(t('Source definition match is unavailable.', 'Association aux définitions source indisponible.'));
}
function renderImageSummary(a, locale) {
 const t=tr(locale),meta=a.metadata||{},acq=meta.acquisition||{};
 const cached=a.evidence==='cached-inventory',origin=cached?a.originalEvidence:a.evidence;
 const collectors=(a.coverage||[]).filter(c=>c.capability==='inventory' && ['completed','complete'].includes(c.execution||c.status)).map(c=>c.collector).filter(Boolean);
 const details=[...new Set(collectors)].map(c=>({apk:'APK',dpkg:'dpkg',rpm:'RPM','installed-applications':t('installed application metadata','métadonnées des applications installées'),'native-binaries':t('native binary metadata','métadonnées des binaires natifs')}[c]||c));
 const evidence=origin==='sbom'?t('SBOM inventory; signature not verified','Inventaire issu du SBOM\u202f; signature non vérifiée'):origin==='content-inventory'?t('Inventory extracted from image filesystem','Inventaire extrait du système de fichiers de l’image')+(details.length?` (${details.join(', ')})`:''):t('Inventory origin unavailable','Origine de l’inventaire indisponible');
 const evidenceText=cached?evidence+' — '+(origin==='content-inventory'?t('saved inventory reused without rereading the image','inventaire enregistré réutilisé sans relire l’image'):t('saved inventory reused','inventaire enregistré réutilisé')):evidence;
 const rows=[
  [acq.kind?t('Acquisition','Acquisition'):t('Original format','Format d’origine'),`${esc(acq.kind||meta.format||a.kind||'—')} · <code>${esc(acq.reference||acq.source||meta.reference||meta.source||'—')}</code>`],
  ...(meta.registryReference?.reference && a.imageUpdate?.reference===meta.registryReference.reference ? [[t('Associated registry reference','Référence de registre associée'),`<code>${esc(a.imageUpdate.reference)}</code> — ${t('linked by platform manifest digest','liée par l’empreinte du manifeste de plateforme')}${meta.registryReference.verifiedAt?` · ${renderTime(meta.registryReference.verifiedAt,locale)}`:''}`]] : []),
  [t('Current manifest digest','Empreinte du manifeste actuel'),`<code>${esc(meta.digest||acq.resolvedDigest||meta.resolvedDigest||'—')}</code>`],
  ...(meta.configDigest?[[t('Configuration digest','Empreinte de configuration'),`<code>${esc(meta.configDigest)}</code>`]]:[]),
  [t('Platform','Plateforme'),esc(platform(meta.platform)||'—')],
  [t('Distribution','Distribution'),esc(a.distribution?.id==='windows' ? windowsIdentity(a.distribution,locale) : [a.distribution?.id,a.distribution?.versionId].filter(Boolean).join(' ')||'—')],
  ...(meta.systemDirectories?.length ? [[t('Directories attributed to the operating system (excluded from application inventory)','Répertoires attribués au système d’exploitation (exclus de l’inventaire applicatif)'),esc(meta.systemDirectories.join(', ')+(meta.systemFiles?.componentStoreLinks ? t(` and ${meta.systemFiles.componentStoreLinks} files of its component store elsewhere on the drive`,` et ${meta.systemFiles.componentStoreLinks} fichiers de son magasin de composants ailleurs sur le disque`) : ''))]] : []),
  [t('Evidence','Preuve'),esc(evidenceText)],
  [t('Inventory date','Date de l’inventaire'),renderTime(a.inventoryAt||'—',locale)],
  ...(a.imageUpdate ? [[t('Image update','Mise à jour de l’image'),require('./remediation-report').renderImageUpdateSummary(a,locale)]] : []),
  [t('Source definitions','Définitions source'),definitionText(a,locale)]
 ];
 return `<table class="image-summary"><tbody>${rows.map(([label,value])=>`<tr><th scope="row">${label}</th><td>${value}</td></tr>`).join('')}</tbody></table>`;
}
const {componentIdentity,reportedComponents} = require('./report-inventory');
// A distribution kernel finding withdrawn by the kernel CNA's own record (lib/system-inventory/package-applicability.js).
function kernelRecordText(evidence,t){
 const range=s=>s.lessThan!=null ? (s.version==='0' ? t(`before ${s.lessThan}`,`avant ${s.lessThan}`) : t(`${s.version} to before ${s.lessThan}`,`de ${s.version} à ${s.lessThan} exclue`))
  : s.lessThanOrEqual==='*' ? t(`${s.version} and later`,`${s.version} et suivantes`)
  : /\.\*$/.test(s.lessThanOrEqual||'') ? t(`${s.version} and later ${s.lessThanOrEqual.slice(0,-2)} releases`,`${s.version} et suivantes de la branche ${s.lessThanOrEqual.slice(0,-2)}`) : String(s.version);
 const v=String(evidence.upstreamVersion),branch=v.split('.').slice(0,2).join('.');
 const parts=[...(evidence.statements||[]).length ? [t('not affected: ','non affectées\u00a0: ')+evidence.statements.map(range).join(', ')] : [],
  ...(evidence.branchRanges||[]).length ? [t(`affected in ${branch} only: `,`affectées dans la branche ${branch} seulement\u00a0: `)+evidence.branchRanges.map(range).join(', ')]
   : evidence.byDefaultStatus ? [t(`no affected range in ${branch}`,`aucune plage affectée dans la branche ${branch}`)] : []];
 return t(`The Linux kernel CNA's CVE record states upstream release ${v} not affected`,`La fiche CVE de la CNA du noyau Linux indique la version amont ${v} non affectée`)+
  (parts.length ? ` (${parts.join(t('; ','\u202f; '))})` : '')+'.'+(evidence.recordUpdated ? ' '+t('Record updated ','Fiche mise à jour le ')+String(evidence.recordUpdated).slice(0,10)+'.' : '');
}
function statusLabel(item,t){
 return item.status==='source-package-only'?t('Source package association only','Association au paquet source uniquement'):item.status==='possible'?t('Possibly affected','Potentiellement affecté'):item.status==='not-affected'?t('Not affected according to source','Non affecté selon la source'):item.status==='fixed'?t('Fixed according to source','Corrigé selon la source'):t('Not established','Non établi');
}
function renderAdvisoryObservations(artifact,locale){
 const t=tr(locale),groups=new Map();
 for(const item of artifact.advisoryObservations||[]){
  const id=item.id||item.cveId,name=item.sourceName||item.dep?.sourceName||item.dep?.name,version=item.sourceVersion||item.dep?.sourceVersion||item.dep?.version;
  const key=JSON.stringify([item.source||'',id,name,version,item.status]);
  if(!groups.has(key))groups.set(key,{...item,id,name,version,packages:new Set()});
  const group=groups.get(key);if(item.evidence?.conflictingFinding)group.evidence={...group.evidence,conflictingFinding:true};for(const pkg of item.packages||[item.dep?.name])if(pkg)group.packages.add(pkg);
 }
 if(!groups.size)return '';
 // What the sources settle (not affected, fixed, a kernel advisory attached to a headers package) is counted per
 // package, not listed: a Linux image holds thousands of them. findings.json keeps each one with its evidence.
 const SETTLED=new Set(['source-package-only','not-affected','fixed']),all=[...groups.values()];
 // One that another source reports as a finding stays listed, with that conflict, and so does a kernel CVE the
 // kernel CNA's record rules out against the distribution's own verdict: each is a decision to be traceable.
 const isSettled=g=>SETTLED.has(g.status)&&!g.evidence?.conflictingFinding&&g.evidence?.code!=='kernel-cna-upstream-version';
 const open=all.filter(g=>!isSettled(g)),settled=new Map();
 for(const g of all.filter(isSettled)){
  const key=JSON.stringify([g.status,g.evidence?.code||g.source||'',g.name,g.version]);
  if(!settled.has(key))settled.set(key,{...g,count:0,packages:new Set()});
  const entry=settled.get(key);entry.count++;for(const pkg of g.packages)entry.packages.add(pkg);
 }
 const OPEN_LIMIT=100;
 const settledRows=[...settled.values()].map(item=>{
  const code=item.evidence?.code;
  const why=code==='kernel-headers-source-association' ? t('Kernel advisories of the source package: this package supplies kernel development headers, not executable kernel code.','Avis du noyau sur le paquet source\u00a0: ce paquet fournit les en-têtes de développement du noyau, pas de code noyau exécutable.')
   : item.status==='fixed' ? t('The source states these advisories fixed in the installed version.','La source indique ces avis corrigés dans la version installée.')
   : t('The source states the installed version not affected.','La source indique la version installée non affectée.');
  return `<tr><td>${item.count} CVE</td><td><code>${esc(item.name)}@${esc(item.version)}</code><br><small>${esc([...item.packages].join(', '))}</small></td><td>${statusLabel(item,t)}</td><td>${esc(why)} ${esc(t('Each advisory and its evidence are in findings.json.','Chaque avis et sa preuve figurent dans findings.json.'))}</td></tr>`;
 }).join('');
 const rows=open.slice(0,OPEN_LIMIT).map(item=>{
  const url=safeUrl(item.sourceUrl||item.evidence?.advisoryURL)||(/^CVE-\d{4}-\d{4,}$/.test(item.id||'')?`https://www.vigievuln.fr/cve/${encodeURIComponent(item.id)}`:null);
  const status=statusLabel(item,t);
  const evidence=item.evidence||{},comparison=evidence.comparison;
  const reason=evidence.code==='kernel-cna-upstream-version' ? kernelRecordText(evidence,t) : item.source==='osv-upstream' ? t('The installed upstream version matches this advisory. Verify downstream patches for the distribution package.','La version amont installée correspond à cet avis. Vérifier les correctifs rétroportés du paquet de la distribution.') : item.source==='freexian-tracker' && evidence.releaseStatus ? t('The tracker release status applies to a different archive source version; applicability to the installed version is undetermined.','Le statut du suivi concerne une autre version source de l’archive\u202f; son applicabilité à la version installée reste indéterminée.') : evidence.versionRange ? t('Upstream version range cannot be evaluated.','La plage de versions amont ne peut pas être évaluée.') : evidence.statuses ? t('No usable tracker package/version verdict.','Le suivi ne fournit pas de verdict exploitable pour ce paquet et cette version.') : evidence.origin ? t('Package vendor provenance does not establish Debian origin.','La provenance du paquet ne permet pas d’établir une origine Debian.') : item.reason==='release status lacks an installed-version bound'?t('No version bound for this release.','Pas de borne de version pour cette distribution.'):item.reason==='package has explicitly different vendor provenance'?t('Package supplied by another vendor.','Paquet fourni par un autre éditeur.'):item.reason==='unrecognized or conflicting release status'?t('Unrecognised or conflicting distribution status.','Statut de distribution non reconnu ou contradictoire.'):item.reason||'';
  const states=(item.states||[]).map(s=>`${s.repo}${colon(locale)}${s.fixed?t('fixed','corrigé'):t('possibly vulnerable','potentiellement vulnérable')}`).join('; ');
  let detail=esc(states||reason||t('The source does not establish the status of this exact version.','La source ne permet pas de conclure pour cette version exacte.'));
  if(item.source==='osv-upstream' && evidence.upstreamFixVersion)
   detail+=' '+t('Upstream fixed version','Version corrigée en amont')+' : <code>'+esc(evidence.upstreamFixVersion)+'</code>.';
  if(comparison && evidence.releaseApplicability==='unknown'){
   const rule=comparison.operator==='<'?`${esc(comparison.installedVersion)} &lt; ${esc(comparison.threshold)}`:t('No fixed version in the current source package rule.','Aucune version corrective dans la règle actuelle du paquet source.');
   const context=(evidence.contextReleases||[]).map(c=>`${esc((c.releases||[]).join(', '))}${colon(locale)}${esc(c.note||'')}`).join('<br>');
   detail=`${t('Current source package rule','Règle actuelle du paquet source')}${colon(locale)}<code>${rule}</code><br>${evidence.reconciliation?t('This rule alone does not establish applicability to the unsupported release.','Cette règle seule ne détermine pas l’applicabilité à la distribution hors support.'):t('Applicability to this unsupported distribution is not established.','Applicabilité à cette distribution hors support non établie.')}${context?`<br><small>${t('Other releases marked not affected','Autres distributions déclarées non affectées')}${colon(locale)}${context}</small>`:''}`;
  }
  if(evidence.reconciliation?.assessments?.length){const notes=evidence.reconciliation.assessments.map(a=>{const proof=a.evidence?.releaseEvidence,link=safeUrl(proof?.sourceURL||a.evidence?.sourceURL);const label=esc(a.source||'');const ref=link?`<a href="${esc(link)}">${label}</a>`:label;const row=proof?.row;return row?`${ref} — ${esc(row.release)}: ${esc(row.fixedVersion)}`:ref;}).join(', ');detail+=`<br><small>${t('Release assessment','Évaluation de la distribution')} : ${notes}</small>`;}
  if(evidence.conflictingFinding)detail+=`<br><strong>${t('Another source reports this package as affected; the finding remains visible.','Une autre source signale ce paquet comme affecté\u202f; le résultat reste visible.')}</strong>`;
  return `<tr><td>${url?`<a href="${esc(url)}">${esc(item.id)}</a>`:esc(item.id)}</td><td><code>${esc(item.name)}@${esc(item.version)}</code><br><small>${esc([...item.packages].join(', '))}</small></td><td>${status}</td><td>${detail}${item.observedAt?`<br>${renderTime(item.observedAt,locale)}`:''}</td></tr>`;
 }).join('');
 return `<details class="report-subsection"><summary><h4>${t('Additional advisory evidence','Vérifications complémentaires')} (${groups.size})</h4></summary><p>${t('These source observations are excluded from confirmed finding counts and remediation claims; check their individual evidence and any conflicting findings.','Ces observations des sources sont exclues des compteurs de vulnérabilités et des conclusions de correction\u202f; consultez leurs preuves et les éventuels résultats contradictoires.')}</p><table><thead><tr><th>CVE</th><th>${t('Source package / installed packages','Paquet source / paquets installés')}</th><th>${t('Status','Statut')}</th><th>${t('Evidence','Preuve')}</th></tr></thead><tbody>${rows}${settledRows}</tbody></table>${open.length>OPEN_LIMIT?`<p>${t(`And ${open.length-OPEN_LIMIT} more, in findings.json.`,`Et ${open.length-OPEN_LIMIT} de plus, dans findings.json.`)}</p>`:''}</details>`;
}
// The report's severity words (CVSS levels and the no-score level), plural: they label counts.
function severityLabel(band, locale) {
 const t=tr(locale),labels={critical:t('Critical','Critiques'),high:t('High','Majeures'),medium:t('Medium','Modérées'),low:t('Low','Mineures'),unknown:t('Unrated','Non notées')};
 return labels[band] || band;
}
function renderSeverityCounts(severity, locale) {
 return Object.entries(severity).filter(([,count])=>count>0).map(([band,count])=>`<span class="image-severity ${band}">${severityLabel(band,locale)} <strong>${count}</strong></span>`).join(' ') || '—';
}
function renderImageCves(projectInfo = {}, matches = [], locale = 'en', helpers = {}) {
 const t=tr(locale),render=helpers.renderCveTable,minor=helpers.minorSection,groups=artifactGroups(projectInfo,matches),artifacts=groups.map(g=>g.artifact);
 const explanation=`<p>${t('The CVE section shows linked CVE identifiers per image. Distribution advisories without linked CVEs remain in the image inventory section.','La section CVE présente les identifiants CVE liés à chaque image. Les avis de distribution sans CVE liée restent dans la section d’inventaire de l’image.')}</p>`;
 const noFindings=t('No findings recorded; consult scan coverage before drawing conclusions.', 'Aucun résultat enregistré\u202f; consultez la couverture de l’analyse avant de conclure.');
 if(!groups.length)return explanation+`<p>${noFindings} ${t('Reference-only images have not been scanned.','Les images uniquement déclarées n’ont pas été analysées.')}</p>`;
 return (helpers.merged ? '' : explanation)+groups.map(group=>{
  const artifact=group.artifact;
  // The component inventory uses the original advisories and their fix versions.
  const rows=helpers.merged ? projectImageCves(group.matches) : group.matches;
  const anchor=artifactAnchor(artifact.id),heading=`${esc(artifactTitle(artifact,artifacts))} (${rows.length})`;
  const id=helpers.merged ? anchor : anchor+'-cves';
  const inventoryLink=helpers.merged ? '' : `<p class="image-section-nav"><a class="report-section-link" href="#${anchor}">${t('Image inventory and coverage','Inventaire et couverture de l’image')}<span aria-hidden="true">→</span></a></p>`;
  const detail=rows.length && typeof render==='function' ? groupImageSources(rows,m=>m.dep,locale).map(group=>
   `<details class="report-subsection" open data-image-source="${esc(group.category)}"><summary><h4>${esc(group.label)} (${group.items.length})</h4></summary><div>${render(group.items,{image:artifact})}</div></details>`).join('') : require('./component-scope').isWindowsTarget(artifact) ? '' : `<p>${noFindings}</p>`;
  const appendix=helpers.merged ? renderComponentInventory(group,locale,stats(group).updates) : '';
  const cves=`<div id="${anchor}-cves">${detail}</div>`,products=helpers.merged ? renderProductCoverage(artifact,locale) : '';
  const body=helpers.merged ? (require('./component-scope').isWindowsTarget(artifact) ? cves+products : products+cves)+appendix : inventoryLink+detail;
  const content=renderWindowsUpdates(artifact,locale)+renderAndroidUpdates(artifact,locale)+renderImageSummary(artifact,locale)+body;
  return typeof minor==='function' ? minor(heading,content,{id}) : `<details class="report-subsection" open id="${id}"><summary><h3>${heading}</h3></summary><div>${content}</div></details>`;
 }).join('');
}
function productCheckLabel(state,locale) {
 const t=tr(locale);
 return {'known-vulnerability':t('Known vulnerability','Vulnérabilité connue'),
  'no-known-vulnerability':t('No known vulnerability in the consulted sources','Aucune vulnérabilité connue dans les sources consultées'),
  'unknown-to-sources':t('Unknown to the consulted sources','Inconnu des sources consultées'),
  'not-assessed':t('Not assessed','Non évalué'),'assessment-incomplete':t('Assessment incomplete','Évaluation incomplète'),affected:t('Advisory found','Avis trouvé'),'no-match':t('No matching NVD CPE or CVE record','Aucune correspondance CPE dans NVD ni dans les enregistrements CVE'),
  'distribution-no-match':t('No matching distribution advisory','Aucun avis correspondant dans la distribution'),'distribution-incomplete':t('Package version could not be checked against distribution advisories','Version du paquet non vérifiée dans les avis de la distribution'), 'distribution-cache-missing':t('Distribution advisory catalogue absent from the offline cache','Catalogue des avis de la distribution absent du cache hors ligne'),disabled:t('Source disabled','Source désactivée'),
  'go-module':t('See Go module coverage','Voir la couverture du module Go'),indeterminate:t('Not established','Non établi')}[state] || t('Not established','Non établi');
}
function productAssessmentLabel(entry,locale) {
 const t=tr(locale);
 if(entry.assessmentVia==='windows-security-updates')return (entry.advisoryCheck
  ? productCheckLabel(entry.advisoryCheck,locale)+' — '+t('System’s Windows security-update assessment','Évaluation des mises à jour de sécurité Windows du système')+(entry.reason?colon(locale)+entry.reason:'')
  : t('Covered by the system’s Windows security-update assessment','Couvert par l’évaluation des mises à jour de sécurité Windows du système'))+' — msrc-security-updates';
 const reason=entry.reason==='no source identifies this program by its registry name' ? t(entry.reason,'aucune source n’identifie ce programme par son nom dans le registre')
  : entry.reason==='its security updates are separate from the Windows cumulative updates and are not compared' ? t(entry.reason,'ses mises à jour de sécurité sont distinctes des mises à jour cumulatives de Windows et ne sont pas comparées') : entry.reason;
 return productCheckLabel(entry.advisoryCheck,locale)+(reason?colon(locale)+reason:'')+
  (entry.advisories?.length?' — '+entry.advisories.join(', '):'')+' — '+t('Sources','Sources')+colon(locale)+(entry.sources?.join(', ') || t('none consulted','aucune consultée'));
}
function registryEvidenceLabel(evidence) {
 return evidence ? `SOFTWARE\\${evidence.key} (${evidence.view})` : '';
}
function renderLatestVersions(versions,locale) {
 const t=tr(locale);
 return [['distribution',t('Distribution','Distribution')],['upstream',t('Upstream','Amont')]].flatMap(([key,label])=>{
  const release=versions?.[key];
  if(!release?.version || !release.source)return [];
  const url=safeUrl(release.url);
  const source=url ? `<a href="${esc(url)}">${esc(release.source)}</a>` : esc(release.source);
  const stamp=new Date(release.asOf);
  const date=Number.isFinite(release.asOf) && Number.isFinite(stamp.getTime()) ? stamp.toISOString().slice(0,10) : '';
  const scope=release.sourcePackage ? t('Source package','Paquet source')+' '+esc(release.sourcePackage)+' · ' : '';
  return [`<div class="release-version"><strong>${label}</strong> ${esc(release.version)}<small>${scope}${source}${date?' · '+date:''}</small></div>`];
 }).join('') || '—';
}
function renderWindowsSoftwareFolders(folders,locale) {
 if(!folders.length)return '';
 const t=tr(locale);
 const rows=folders.map(f=>`<tr data-software-folder><td><code>${esc(f.windowsOperatingSystem ? (f.systemDirectoriesUnknown ? t('Files declaring Microsoft Windows Operating System (system directories not identified)','Fichiers déclarant Microsoft Windows Operating System (répertoires système non identifiés)') : t('Files declaring Microsoft Windows Operating System outside system directories','Fichiers déclarant Microsoft Windows Operating System hors des répertoires système')) : f.folder)}</code></td><td>${f.fileCount}${f.contentMismatchCount?'<br>'+f.contentMismatchCount+' '+t('extension≠content','extension≠contenu'):''}</td><td>${f.products.map(p=>esc(p.name || t('Unknown product','Produit inconnu'))+' — '+esc(p.version || t('Version unknown','Version inconnue'))).join('<br>') || '—'}${f.productsTruncated?'<br>'+t('Declaration data truncated; see JSON.','Données déclarées tronquées\u202f; voir le JSON.'):''}${f.metadataUnavailable?'<br>'+esc(f.metadataUnavailable)+' '+t('files with unavailable or partial metadata','fichiers aux métadonnées indisponibles ou partielles'):''}</td><td>${f.registryPrograms.map(p=>esc(p.name)+(p.version?' — '+esc(p.version):'')+'<br><small>'+esc(registryEvidenceLabel(p))+'</small>').join('<br>') || '—'}</td></tr>`).join('');
 const directoriesUnknown=folders.some(f=>f.systemDirectoriesUnknown);
 return `<p>${directoriesUnknown ? t('System directories not identified.','Répertoires système non identifiés.')+' ' : ''}${t('Windows native files grouped by folder. Product/version pairs are version-resource declarations, not authenticated advisory identities. Hash lookups were not performed for these image/system files; per-file facts are retained in JSON.','Fichiers natifs Windows regroupés par dossier. Les couples produit/version sont des déclarations des ressources de version, pas des identités authentifiées pour les avis. Aucune recherche par empreinte n’a été effectuée pour ces fichiers d’image/système\u202f; les faits par fichier sont conservés dans le JSON.')}</p><table><thead><tr>${[directoriesUnknown ? t('Native-file folder','Dossier des fichiers natifs') : t('Software folder','Dossier logiciel'),t('Executables','Exécutables'),t('Declared products and versions','Produits et versions déclarés'),t('Registry program','Programme du registre')].map(v=>'<th>'+v+'</th>').join('')}</tr></thead><tbody>${rows}</tbody></table>`;
}
// What the CVE records said about a catalogued product (collector cve-record-image-product).
function productRecordsLine(artifact,entry,locale) {
 const t=tr(locale),check=(artifact.coverage||[]).find(c=>c.collector==='cve-record-image-product' && c.product===entry.id && c.version===entry.version);
 if(!check)return '';
 if(!['completed','partial'].includes(check.execution))return '<br>'+esc(t('CVE records not read','Enregistrements CVE non lus')+(check.reason?': '+check.reason:''));
 return '<br>'+esc(t(`CVE records read: ${check.concerned} concerning this product, ${check.count} affected, ${check.undetermined} undetermined`,
  `Enregistrements CVE lus\u00a0: ${check.concerned} concernant ce produit, dont affectés\u00a0: ${check.count}, indéterminés\u00a0: ${check.undetermined}`)+
  (check.execution==='partial' && check.reason?' — '+check.reason:''));
}
function renderProductCoverage(artifact,locale) {
 const inventory=artifact.productInventory;
 if (!inventory) return '';
 const t=tr(locale);
 const reasons={'version-unknown':t('Version unknown','Version inconnue'),'no-upstream-check':t('No applicable upstream check','Aucun contrôle amont applicable')};
 const methods={'jsc-build-markers':t('JavaScriptCore build markers','Marqueurs de compilation JavaScriptCore'),'embedded-version-banner':t('Compiled version banner','Bannière de version compilée'),'bun-module-graph':t('Bun module graph','Graphe de modules Bun'),
  'node-release-and-inspector':t('Node.js release and inspector','Version de distribution et inspecteur Node.js'),
  'pe-version-info':'PE VERSIONINFO','pe-rcdata-version-info':'PE RCDATA / VERSIONINFO','system-package':t('Installed OS package','Paquet système installé'),
  'jdk-release':t('JDK release file','Fichier de version du JDK'),'tcl-build-config':'tclConfig.sh'};
 const rows=inventory.entries.map(e=>`<tr><td>${esc(e.label)}</td><td>${esc(e.registryEvidence ? e.registryEvidence.installLocation || '—' : (artifact.kind==='sbom' ? e.path : targetPath(e.path)) || e.name)}${e.resourceOffset!=null?' · PE @'+esc(e.resourceOffset):''}</td><td>${esc(e.version || t('Unknown','Inconnue'))}</td><td>${renderLatestVersions(e.releaseVersions,locale)}</td><td>${esc(e.registryEvidence ? registryEvidenceLabel(e.registryEvidence) : methods[e.versionSource] || e.versionSource || t('Name only','Nom seul'))}${e.evidencePath&&e.evidencePath!==e.path?' · '+esc(artifact.kind==='sbom' ? e.evidencePath : targetPath(e.evidencePath)):''}</td><td>${e.sources ? esc(productAssessmentLabel(e,locale)) : esc(productCheckLabel(e.advisoryCheck,locale))+(e.reason?'<br>'+esc(reasons[e.reason]||e.reason):'')}${productRecordsLine(artifact,e,locale)}</td></tr>`).join('');
 const table=rows?`<table><thead><tr>${[t('Product','Produit'),t('Location','Emplacement'),t('Installed','Installé'),t('Latest version','Dernière version'),t('Evidence','Preuve'),t('CVE check','Contrôle CVE')].map(v=>'<th>'+v+'</th>').join('')}</tr></thead><tbody>${rows}</tbody></table>`:t('No catalogued product identified.','Aucun produit du catalogue identifié.');
 const links=inventory.links?.length?`<details><summary>${t('Runtime library references','Bibliothèques de runtime référencées')} (${inventory.links.length})</summary><ul>${inventory.links.map(l=>`<li><code>${esc(targetPath(l.requiredBy))}</code> → <code>${esc(l.library)}</code> · ${l.fileObserved?t('library inventoried','bibliothèque inventoriée'):t('referenced only, file not observed','référence seule, fichier non observé')}</li>`).join('')}</ul></details>`:'';
 const unknown=inventory.unidentified||[];
 const windowsFolders=require('./component-scope').isWindowsTarget(artifact) ? require('./report-inventory').windowsSoftwareFolders(artifact,unknown) : null;
 const unknownFiles=windowsFolders ? `<details><summary>${t('Unidentified native software','Logiciels natifs non identifiés')} (${windowsFolders.length} ${windowsFolders.length===1 ? t('row','ligne') : locale==='fr' && windowsFolders.length===0 ? 'ligne' : t('rows','lignes')}, ${unknown.length} ${unknown.length===1 ? t('file','fichier') : locale==='fr' && unknown.length===0 ? 'fichier' : t('files','fichiers')})</summary>${renderWindowsSoftwareFolders(windowsFolders,locale)}</details>` : unknown.length?`<details><summary>${t('Unidentified native files','Fichiers natifs non identifiés')} (${unknown.length})</summary><ul>${unknown.slice(0,100).map(f=>`<li><code>${esc(targetPath(f.path))}</code> · ${esc(f.format)}</li>`).join('')}</ul>${unknown.length>100?t('First 100 shown. The JSON report contains the full list.','Les 100 premiers sont affichés. Le rapport JSON contient la liste complète.'):''}</details>`:'';
 const scope=inventory.scope==='older-inventory'?t('Older inventory. Reacquire the image to inspect executable fingerprints.','Inventaire ancien. Réanalyser le contenu de l’image pour lire les empreintes.'):
  inventory.scope==='publisher-sbom'?t('Based on publisher SBOM declarations. Executables were not inspected.','Selon les déclarations du SBOM éditeur. Les exécutables n’ont pas été inspectés.'):'';
 return `<details open><summary>${require('./component-scope').isWindowsTarget(artifact) ? t('Installed software and product detection','Logiciels installés et détection de produits') : t('Interpreter and service detection','Détection des interpréteurs et des services')}</summary>${scope?'<p>'+scope+'</p>':''}${table}${links}${unknownFiles}<details><summary>${t('Catalogued products without observed evidence','Produits du catalogue sans preuve observée')} (${inventory.unobserved.length})</summary>${esc(inventory.unobserved.join(', '))}</details><p>${t('Static inventory. Network exposure and execution are unknown. An unobserved product may still be present.','Inventaire statique. L’exécution et l’exposition réseau restent inconnues. Un produit sans preuve observée peut être présent.')}</p></details>`;
}
function groupImageSources(items,depOf,locale) {
 const t=tr(locale),groups=new Map(),order=['interpreter','service','system','global','project','vendored','other'];
 const labels={interpreter:t('Interpreters and runtime engines','Interpréteurs et moteurs d’exécution'),service:t('Network services','Services réseau'),system:t('System packages','Paquets système'),global:t('Global installations','Installations globales'),project:t('Applications with a root descriptor','Applications avec un descripteur racine'),vendored:t('Bundled JavaScript (RetireJS)','JavaScript embarqué (RetireJS)'),other:t('Other components and sub-dependencies','Autres composants et sous-dépendances')};
 const managers={dpkg:'APT / dpkg',deb:'APT / dpkg',apk:'APK',rpm:'RPM',npm:'npm -g',python:'Python',ruby:'RubyGems',composer:'Composer'};
 for(const item of items){
  const dep=depOf(item),source=dep.imageSource || require('./component-scope').imageComponentSource(dep);
  const product=require('./product-catalog').imageProduct(dep);
  const category=product?.category || (order.includes(source.category)?source.category:'other');
  const suffix=['system','global'].includes(category)?managers[source.manager] || source.manager:category==='project'?targetPath(source.root):'';
  const key=JSON.stringify([category,suffix]);
  if(!groups.has(key))groups.set(key,{category,label:labels[category]+(suffix?' — '+suffix:''),items:[]});
  groups.get(key).items.push(item);
 }
 return [...groups.values()].sort((a,b)=>order.indexOf(a.category)-order.indexOf(b.category)||a.label.localeCompare(b.label));
}
function stats(group) {
 const matches=visible(group.matches),components=new Set(),advisories=new Set(),cves=new Set(),severity={critical:0,high:0,medium:0,low:0,unknown:0},updates=new Map();
 for(const m of matches) {
  const dep=m.dep||{},key=dep.coordKey || [dep.ecosystem,dep.namespace,dep.name,dep.version,dep.architecture,dep.manifestPaths?.[0]].join(':');
  components.add(key);advisories.add(m.advisoryId || m.cve?.id || '');
  for(const id of linkedCves(m.cve))cves.add(id);

  const fix=m.cve?.fixVersion || m.fixVersion;if(fix){const k=`${key}\0${fix}`, item=updates.get(k)||{dep,fix,advisories:new Set()};const advisory=m.advisoryId||m.cve?.id;if(advisory)item.advisories.add(advisory);updates.set(k,item);}
 }
 const cveRows=projectImageCves(matches);
 for(const m of cveRows){const band=String(m.cve?.severity||'unknown').toLowerCase();severity[Object.hasOwn(severity,band)?band:'unknown']++;}
 advisories.delete('');return {cveFindings:cveRows.length,findings:matches.length,components:components.size,advisories:advisories.size,cves:cves.size,severity,updates:[...updates.values()]};
}
function renderReferences(projectInfo, artifacts, locale) {
 const t=tr(locale),all=projectInfo.imageReferences?.length ? projectInfo.imageReferences : artifacts.flatMap(a=>a.metadata?.declarations || []),groups=new Map();
 for(const r of all){
  const label=r.reference||r.declared||'',key=JSON.stringify([label,r.platform||null]);
  if(!groups.has(key))groups.set(key,{label,platform:platform(r.platform),refs:[]});groups.get(key).refs.push(r);
 }
 if(!groups.size)return '';
 const rows=[...groups.values()].map(group=>{
  const locations=[...new Set(group.refs.map(location).filter(Boolean))],roles=[...new Set(group.refs.map(r=>r.role).filter(Boolean))],details=[];
  for(const r of group.refs){
   const ids=[...new Set([...(r.boundArtifactIds||[]),...(r.imageScan?.artifactIds||[])])].filter(id=>artifacts.some(a=>a.id===id));
   const status=r.imageScan?.status||r.scanStatus,reason=r.imageScan?.reasonCode||r.blockReason||r.classification;
   let value;
   if(status==='assessment-failed')value=esc(t('Inventory acquired; advisory assessment failed','Inventaire obtenu\u202f; échec de l’analyse des avis'))+(r.imageScan?.message?`: ${esc(r.imageScan.message)}`:'');
   else if(ids.length){const text=status==='scanned'?t('Scanned image inventory','Inventaire de l’image analysée'):t('Image inventory acquired','Inventaire de l’image obtenu');value=ids.map(id=>`<a href="#${artifactAnchor(id)}">${esc(text)}</a>`).join(', ');}
   else if(status==='failed')value=esc(t('Image acquisition failed','Échec de la récupération de l’image'))+(r.imageScan?.message||r.scanReason?`: ${esc(r.imageScan?.message||r.scanReason)}`:'');
   else if(reason==='local-build'||r.localBuild)value=esc(t('Local build; image cannot be acquired from a registry from this declaration.','Construction locale\u202f; cette déclaration ne permet pas de récupérer l’image depuis un registre.'));
   else if(reason==='unresolved'||reason==='unresolved-variables'||r.unresolved?.length)value=esc(t('Unresolved variable','Variable non résolue'))+(r.unresolved?.length?`: ${esc(r.unresolved.join(', '))}`:'');
   else if(status==='not-scannable'||r.scanEligible===false)value=esc(t('Image cannot be scanned from this declaration','Cette déclaration ne permet pas d’analyser l’image'))+(reason?`: ${esc(reason)}`:'');
   else value=esc(t('Image scan status unavailable.','État de l’analyse de l’image indisponible.'));
   if(!details.includes(value))details.push(value);
  }
  return `<tr><td>${locations.length?locations.map(x=>`<code>${esc(x)}</code>`).join('<br>'):'—'}</td><td><code>${esc(group.label)}</code></td><td>${esc(group.platform||'—')}</td><td>${esc(roles.join(', ')||'—')}</td><td>${details.join('<br>')}</td></tr>`;
 }).join('');
 return `<details class="report-subsection" open><summary><h3>${t('Declared image references','Références d’images déclarées')}</h3></summary><table><thead><tr><th>${t('File','Fichier')}</th><th>${t('Declaration','Déclaration')}</th><th>${t('Platform','Plateforme')}</th><th>${t('Role','Rôle')}</th><th>${t('Status','État')}</th></tr></thead><tbody>${rows}</tbody></table></details>`;
}
function renderComponentInventory(group,locale,updates) {
 const a=group.artifact,meta=a.metadata||{},anchor=artifactAnchor(a.id),t=tr(locale);
  const updateIndex=new Map();
  for(const update of updates){const key=componentIdentity(update.dep),list=updateIndex.get(key)||[];list.push(update);updateIndex.set(key,list);}
  const findingIndex=new Map();
  for(const match of visible(group.matches)){const key=componentIdentity(match.dep||{}),list=findingIndex.get(key)||[];list.push(match);findingIndex.set(key,list);}
  const affectedKeys=new Set(findingIndex.keys());
  const inventory=reportedComponents(a,group.matches).filter(c=>!meta.systemApplications || c.systemSection !== 'dependency'),inventoryKeys=new Set(inventory.map(componentIdentity));
  // Older or partial inventories can omit a component that is still supported
  // by a finding. Keep its correction, and identify the source of this row.
  for(const [key,findings] of findingIndex)if(!inventoryKeys.has(key) && !(meta.systemApplications && findings[0].dep?.systemSection === 'dependency')){inventory.push({...findings[0].dep,_fromFinding:true});inventoryKeys.add(key);}
  inventory.sort((left,right)=>Number(affectedKeys.has(componentIdentity(right)))-Number(affectedKeys.has(componentIdentity(left))));
  const componentRows=items=>items.map(c=>{
   const key=componentIdentity(c),updates=updateIndex.get(key)||[],findings=findingIndex.get(key)||[];
   const fixes=[...new Set(updates.map(u=>u.fix))];
   const advisories=[...new Set(findings.flatMap(m=>[m.advisoryId||m.cve?.id,...linkedCves(m.cve)]).filter(Boolean))];
   const links=advisories.map(id=>/^CVE-\d{4}-\d{4,}$/i.test(id)
    ? `<a href="#${anchor}-cves">${esc(id)}</a>`
    : `<a href="${advisoryUrl(id)}">${esc(id)}</a>`).join(', ');
   const registryCheck=c.installEvidence?.source==='windows-registry' && a.productInventory?.entries.find(e=>e.componentKey===c.coordKey);
   return `<tr><td><code>${esc(c.namespace?c.namespace+'/'+c.name:c.name||c.artifactId||c.coord||'')}</code><br>${esc(c.packageType||c.ecosystem||'')}${c._fromFinding?`<br><small>${t('From finding; not present in inventory','Issu d’un résultat\u202f; absent de l’inventaire')}</small>`:''}</td><td>${esc(c.version||'—')}</td><td>${renderLatestVersions(c.releaseVersions,locale)}</td><td>${fixes.map(esc).join('<br>')||'—'}</td><td>${registryCheck ? esc(productAssessmentLabel(registryCheck,locale)) : links||'—'}</td><td>${esc(c.architecture||'—')}</td><td>${esc(c.installEvidence?.source==='windows-registry' ? registryEvidenceLabel(c.installEvidence) : (a.kind==='sbom' || c.provenance==='sbom' ? c.artifactPath : targetPath(c.artifactPath)) || '—')}</td><td>${esc((c.osPackageOwners||[]).map(o=>`${o.name}@${o.version}`).join(', ')||'—')}</td></tr>`;
  }).join('');
  const table=items=>items.length?`<table class="image-inventory"><thead><tr><th>${t('Component','Composant')}</th><th>${t('Installed','Installé')}</th><th>${t('Latest version','Dernière version')}</th><th>${t('Candidate corrections','Corrections proposées')}</th><th>${t('Advisories','Avis')}</th><th>Arch</th><th>${t('Location','Emplacement')}</th><th>${t('OS package owner','Paquet système propriétaire')}</th></tr></thead><tbody>${componentRows(items)}</tbody></table>`:`<p>${t('No components observed.','Aucun composant observé.')}</p>`;
  const componentSections=groupImageSources(inventory,c=>c,locale).map(group=>`<details class="report-subsection"><summary><h4>${esc(group.label)} (${group.items.length})</h4></summary>${table(group.items)}</details>`).join('');
 return `<details class="report-subsection"><summary><h4>${t('Component inventory and candidate corrections','Inventaire des composants et corrections proposées')} (${inventory.length})</h4></summary><p>${meta.systemApplications ? t('Other inventoried components appear in System dependencies.', 'Les autres composants inventoriés figurent dans le chapitre Dépendances du système.') : t('Catalogued interpreters, services and direct applications remain visible without findings. Other system packages and native binaries are detailed when associated with an advisory. Roles describe the image inventory, not project dependency scope.','Les interpréteurs et services du catalogue ainsi que les applications directes restent visibles sans CVE. Les autres paquets système et binaires natifs sont détaillés lorsqu’un avis leur est associé. Les rôles décrivent l’inventaire de l’image et non la portée des dépendances du projet.')}</p><p>${t('Candidate versions come from individual advisories. Verify them in the replacement image; they do not establish that a particular image tag or digest is corrected.','Les versions proposées proviennent d’avis individuels. Vérifiez-les dans l’image de remplacement\u202f; elles ne prouvent pas qu’un tag ou une empreinte d’image est corrigé.')}</p>${componentSections}</details>`;
}
function renderArtifactEvidence(projectInfo = {}, locale = 'en', matches = []) {
 const t=tr(locale),groups=artifactGroups(projectInfo,matches),artifacts=groups.map(g=>g.artifact);
 if(!groups.length && !(projectInfo.imageReferences||[]).length)return '';
 const referenceNotice=projectInfo.provenance?.mode==='offline' && projectInfo.imageReferences?.length ? `<p>${t('Air-gap mode: Dockerfiles remain in the isolated environment and are not transferred; images they define cannot therefore be built during online preparation.','Mode air gap\u00a0: les Dockerfiles restent dans l’environnement isolé et ne sont pas transférés\u202f; les images qu’ils définissent ne peuvent donc pas être construites pendant la préparation en ligne.')}</p>`:'';
 const overviewRows=groups.map(group=>{const a=group.artifact,s=stats(group),sev=Object.entries(s.severity).filter(([,v])=>v>0).map(([k,v])=>`${esc(severityLabel(k,locale))}${colon(locale)}${v}`).join(' · ');return `<tr><td><a href="#${artifactAnchor(a.id)}">${esc(artifactTitle(a,artifacts))}</a></td><td>${Number(a.componentCount??a.components?.length??0)}</td><td>${s.components}</td><td>${s.findings}</td><td>${s.cveFindings}</td><td>${s.advisories}</td><td>${s.cves}</td><td>${sev}</td><td>${s.updates.length}</td></tr>`;}).join('');
 const overview=overviewRows?`<table><thead><tr><th>${t('Image','Image')}</th><th>${t('Components','Composants')}</th><th>${t('Affected packages','Paquets affectés')}</th><th>${t('Raw findings','Résultats bruts')}</th><th>${t('CVE rows','Lignes CVE')}</th><th>${t('Advisories','Avis')}</th><th>${t('Unique CVEs','CVE distinctes')}</th><th>${t('CVE row severities','Sévérités des lignes CVE')}</th><th>${t('Update candidates','Corrections proposées')}</th></tr></thead><tbody>${overviewRows}</tbody></table>`:'';
 const cards=groups.map(group=>{
  const a=group.artifact,meta=a.metadata||{},acq=meta.acquisition||{},s=stats(group),anchor=artifactAnchor(a.id);
  const definitions=(meta.definitions||[]).filter(d=>d.path && (['manifest-digest','index-digest','registry-reference-resolution'].includes(d.binding) || d.match==='exact-digest'));
  const sourceAction=definitions.length ? t('If applicable, update these verified source declarations:', 'Si nécessaire, mettez à jour ces déclarations source vérifiées\u00a0:')+' '+definitions.map(d=>`<code>${esc(location(d))}</code>`).join(', ') : t('No matching source declaration is available; identify the build or deployment definition before changing it.', 'Aucune déclaration source associée n’est disponible\u202f; identifiez la définition de build ou de déploiement avant de la modifier.');
  const imageAction=visible(group.matches).length ? `<p><strong>${t('Recommended image action','Action recommandée sur l’image')}${colon(locale).trimEnd()}</strong> ${t('For a publisher-provided image, obtain and deploy a corrected image from its publisher. If you build the image, rebuild it from a corrected base and packages, republish it and deploy the replacement.','Pour une image fournie par un éditeur, procurez-vous et déployez une image corrigée auprès de cet éditeur. Si vous construisez l’image, reconstruisez-la à partir d’une base et de paquets corrigés, publiez-la de nouveau et déployez son remplacement.')} ${sourceAction} ${t('Scan the replacement image to verify the fixes and its coverage.','Analysez l’image de remplacement pour vérifier les corrections et la couverture.')} ${['available','current'].includes(a.imageUpdate?.status)?'':t('No replacement tag or digest has been verified from this evidence.','Aucun tag ni empreinte de remplacement n’a été vérifié à partir de ces éléments.')}</p>` : `<p><strong>${t('Recommended image action','Action recommandée sur l’image')}${colon(locale).trimEnd()}</strong> ${t('No correction is proposed from the recorded findings; consult scan coverage before deciding the image is safe.','Aucune correction n’est proposée à partir des résultats enregistrés\u202f; consultez la couverture avant de considérer l’image comme sûre.')}</p>`;
  const rows=(a.coverage||[]).map(c=>`<tr><td>${esc(coverageLabel('capability',c.capability||'',locale))}</td><td>${esc(c.collector||c.source||'')}</td><td>${esc(c.execution ? coverageLabel('execution',c.execution,locale) : c.status||t('unknown','inconnue'))}</td><td>${esc(c.reason||c.message ? localizeMessage(c.reason||c.message,locale) : coverageLabel('result',c.result||'',locale))}</td></tr>`).join('');
  const totals=[[t('Components','Composants'),Number(a.componentCount ?? a.components?.length ?? 0)],[t('Affected packages','Paquets affectés'),s.components],[t('Advisories','Avis'),s.advisories],[t('Unique CVEs','CVE distinctes'),s.cves]];
  const totalsTable=`<table class="image-totals"><thead><tr>${totals.map(([label])=>`<th scope="col">${label}</th>`).join('')}</tr></thead><tbody><tr>${totals.map(([,value])=>`<td class="image-total-value">${value}</td>`).join('')}</tr><tr><td colspan="4"><span class="image-severity-label">${t('CVE row severities','Sévérités des lignes CVE')}</span>${renderSeverityCounts(s.severity,locale)}</td></tr></tbody>${group.matches.length?`<tfoot><tr><td colspan="4"><a class="report-section-link" href="#${anchor}-cves">${t('View vulnerability details','Voir les vulnérabilités')}<span aria-hidden="true">→</span></a></td></tr></tfoot>`:''}</table>`;
  const noCve=visible(group.matches).filter(m=>m.dep?.ecosystem==='system' && !linkedCves(m.cve).length);
  const noCveRows=noCve.map(m=>{
   const dep=m.dep||{},c=m.cve||{},id=m.advisoryId||c.id||'—',url=safeUrl(c.advisorySource)||safeUrl(c.gcveSource)||safeUrl((c.osvRefs||[]).find(r=>safeUrl(r?.url))?.url);
   const name=dep.namespace?`${dep.namespace}/${dep.name||dep.artifactId||''}`:dep.name||dep.artifactId||'—';
   return `<tr><td><a href="${advisoryUrl(id)}"><code>${esc(id)}</code></a>${url?`<br><a href="${esc(url)}">${t("Original source","Source originale")}</a>`:""}</td><td>${esc(c.summary||c.description||'—')}</td><td>${renderTime(c.published||'—',locale)}</td><td><code>${esc(name)}</code> ${esc(dep.version||'')}</td><td>${esc(c.fixVersion||m.fixVersion||'—')}</td></tr>`;
  }).join('');
  const nonCveAdvisories=noCveRows?`<details open><summary>${t('Distribution advisories without linked CVEs','Avis de distribution sans CVE liée')} (${noCve.length})</summary><p>${t('No linked CVE or CVE severity is supplied for these advisory records. They may include security or maintenance updates.','Aucune CVE liée ni sévérité CVE n’est fournie pour ces avis. Ils peuvent concerner la sécurité ou la maintenance.')}</p><table><thead><tr><th>${t('Advisory','Avis')}</th><th>${t('Summary','Résumé')}</th><th>${t('Published','Publié')}</th><th>${t('Package','Paquet')}</th><th>${t('Candidate','Version proposée')}</th></tr></thead><tbody>${noCveRows}</tbody></table></details>`:'';
  return `<details class="report-subsection" open id="${anchor}"><summary><h3>${esc(artifactTitle(a,artifacts))}</h3></summary><div>`+
   renderImageSummary(a,locale)+
   totalsTable+
   renderProductCoverage(a,locale)+
   imageAction+
   (rows?`<details open><summary>${t('Coverage checks','Contrôles de couverture')}</summary><table><thead><tr><th>${t('Capability','Capacité')}</th><th>${t('Source','Source')}</th><th>${t('Execution','Exécution')}</th><th>${t('Result / limitation','Résultat / limite')}</th></tr></thead><tbody>${rows}</tbody></table></details>`:`<p>${t('Coverage information unavailable.','Informations de couverture indisponibles.')}</p>`)+
   renderAdvisoryObservations(a,locale)+nonCveAdvisories+renderComponentInventory(group,locale,s.updates)+'</div></details>';
 }).join('');
 return renderReferences(projectInfo,artifacts,locale)+referenceNotice+overview+(groups.length?`<p>${t('A raw finding is an advisory affecting a component. An advisory can link several CVEs; the CVE section groups linked CVE identifiers while advisories without linked CVEs remain below.','Un résultat brut correspond à un avis affectant un composant. Un avis peut être lié à plusieurs CVE\u202f; la section CVE regroupe les identifiants liés et les avis sans CVE liée restent ci-dessous.')}</p>`:'')+cards;
}
module.exports={renderAndroidUpdates,renderWindowsSoftwareFolders,productAssessmentLabel,registryEvidenceLabel,windowsIdentity,windowsUpdatesNotice,renderWindowsUpdates,renderLatestVersions,renderSeverityCounts,linkedCves,productCheckLabel,renderReferences,renderAdvisoryObservations,artifactAnchor,artifactTitle,artifactGroups,renderImageCves,renderArtifactEvidence};
