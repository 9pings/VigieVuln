'use strict';

const {renderTime}=require('../reports/time');
const esc=value=>String(value??'').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;');
const tr=locale=>(en,fr)=>locale==='fr'?fr:en;
function windowsUpdateAction(artifact,locale='en') {
 const t=tr(locale),update=artifact?.windowsUpdates?.missingUpdates?.[0];
 if(!update)return '';
 const label=esc(update.kb?'KB'+update.kb:update.fixedBuild);
 const kb=/^https?:\/\/[^\s<>"']+$/i.test(update.url||'')?`<a href="${esc(update.url)}">${label}</a>`:label;
 return t(`Install the newest cumulative update ${kb} (build <code>${esc(update.fixedBuild)}</code>), or rebuild the image on a base image at that build. Updates are cumulative: the newest one includes the earlier fixes.`,
   `Installez la dernière mise à jour cumulative ${kb} (build <code>${esc(update.fixedBuild)}</code>), ou reconstruisez l’image sur une image de base à cette build. Les mises à jour sont cumulatives : la plus récente inclut les correctifs précédents.`);
}
function renderWindowsUpdateActions(artifacts,matches,locale='en') {
 const plan=require('../findings/remediation-plan').remediationPlan({cveMatches:matches,projectInfo:{artifacts}});
 const owners=plan.owners.map(o=>({...o,changes:o.changes.filter(r=>r.kind==='windows-update'),exceptions:[]})).filter(o=>o.changes.length);
 return owners.length?renderRemediationPlan({...plan,owners},locale):'';
}

// Keep ticket rows self-contained. Evidence is folded outside the table so the
// existing HTML/TSV copy controls copy exactly one row per dispatch action.
function renderRemediationPlan(plan,locale='en',options={}) {
 const t=tr(locale),badge=options.badge || (severity=>`<span style="border-radius:3px;background:#666;color:#fff">${esc(severity)}</span>`);
 const status={verified:t('Fixed according to the advisories','Corrigée d’après les avis'),'verified-component':t('Fixed for this component','Corrigée pour ce composant'),'latest-known':t('Latest published version','Dernière version publiée'),successor:t('Package that replaces it','Paquet qui le remplace'),'own-module':t('Module of the project: change its own manifest','Module du projet : à corriger dans son propre manifeste'),unknown:t('Target unknown','Cible inconnue')};
 const reasons={
  'ownership-unresolved':t('Ownership unresolved','Responsable non déterminé'),
  'no-direct-root':t('No direct root known','Aucune racine directe connue'),
  'direct-relation-unknown':t('Direct relationship unknown','Relation directe inconnue'),
  'no-published-fix-in-evidence':t('No fix to date','Sans correctif à ce jour'),
  'fix-version-not-named':t('Fixed version not named by the advisories','Version corrigée non indiquée par les avis'),
  'replaced-by-another-package':t('Replaced by another package','Remplacé par un autre paquet'),
  'fixed-in-renamed-package':t('Fixed only in a renamed package of the same software','Corrigé seulement dans un paquet renommé du même logiciel'),
  'fixed-in-later-branch-only':t('No fix in this branch; fixed in later branches','Aucun correctif dans cette branche ; corrigé dans les branches suivantes'),
  'known-malicious-application':t('Known malicious application: uninstall it','Application malveillante connue : la désinstaller'),
  'target-unknown':t('Target unknown','Cible inconnue'),
 };
 const kind={project:t('Project / module','Projet / module'),application:t('CMS / framework instance','Instance CMS / framework'),image:t('Container image','Image de conteneur'),host:t('Host system','Système hôte'),unresolved:t('Unresolved ownership','Responsable non déterminé')};
 const componentKinds={core:t('Core','Cœur'),framework:t('Framework','Framework'),plugin:t('Plugin','Plugin'),theme:t('Theme','Thème'),module:t('Module','Module')};
 const component=r=>r.kind==='android-update'?t('Android system update','Mise à jour du système Android'):r.kind==='windows-update'?t('Windows cumulative update','Mise à jour cumulative Windows'):r.kind==='system-packages'?t('System package updates','Mises à jour des paquets système'):r.kind==='image'?(r.imageUpdate?.status==='current' || r.imageUpdate?.branchEnded?t('Change branch or rebuild the image','Changer de branche ou reconstruire l’image'):t('Rebuild or retag image','Reconstruire ou changer le tag de l’image')):componentKinds[r.kind]?componentKinds[r.kind]+' · '+r.component:r.component;
 const installed=r=>r.kind==='system-packages'?r.components.length+' '+t('packages','paquets'):r.installed || '—';
 const headers=[t('Owner','Responsable'),t('Location','Emplacement'),t('Component','Composant'),t('Installed','Installée'),t('Target','Cible'),t('Target status','État de la cible'),t('Distinct vulnerabilities concerned','Vulnérabilités distinctes concernées'),t('Worst severity','Sévérité maximale'),t('Known exploitation','Exploitation connue')];
 const cells=(o,r)=>[esc(o.name==='Unresolved ownership'?kind.unresolved:o.name),esc(r.location || o.location || '—'),`<a href="#${esc(r.id)}-evidence">${esc(component(r))}</a>`,esc(installed(r)),esc([r.kb?'KB'+r.kb:null,r.target].filter(Boolean).join(' · ') || '—'),esc(status[r.targetStatus]),r.vulnerabilityCount ?? r.cveCount,
  badge(r.worstSeverity),r.exploited?esc(t('Yes','Oui'))+(r.exploitedCveIds.length?' ('+r.exploitedCveIds.length+')':'')+(r.kev?' <span class="kev-chip">KEV</span>':''):esc(t('Not known','Non connue'))];
 function table(o,rows,exceptions=false) {
  if(!rows.length)return '';
  const cls=!exceptions && rows.every(r=>r.kind==='windows-update')?'windows-update-actions':'remediation-actions';
  const widths=exceptions?[10,14,14,8,9,12,6,8,7,12]:[12,17,15,8,11,14,7,8,8];
  return `<table class="${cls}" width="100%" style="width:100%;border-collapse:collapse;table-layout:fixed"><colgroup>${widths.map(w=>`<col style="width:${w}%">`).join('')}</colgroup><thead><tr>${[...headers,...(exceptions?[t('Exception','Exception')]:[])].map(h=>`<th>${h}</th>`).join('')}</tr></thead><tbody>${rows.map(r=>`<tr data-remediation-id="${esc(r.id)}">${[...cells(o,r),...(exceptions?[esc(reasons[r.reason] || r.reason)]:[])].map(v=>`<td>${v}</td>`).join('')}</tr>`).join('')}</tbody></table>`;
 }
 function detail(r) {
  const parts=[];
  if(r.kind==='windows-update') {
   parts.push(windowsUpdateAction({windowsUpdates:{missingUpdates:[{kb:r.kb,fixedBuild:r.target,url:r.updateUrl}]}},locale));
   if(r.assessmentIncomplete)parts.push('<p>'+t('Partial assessment; these counts are a lower bound.','Évaluation partielle ; ces nombres sont un minimum.')+'</p>');
  }
  if(r.kind==='android-update') {
   parts.push(t(`Install the system update that brings the security patch level to <code>${esc(r.target)}</code> (or later).`,
    `Installez la mise à jour système qui porte le niveau de correctif de sécurité à <code>${esc(r.target)}</code> (ou ultérieur).`));
   if(r.assessmentIncomplete)parts.push('<p>'+t('Partial assessment; these counts are a lower bound.','Évaluation partielle ; ces nombres sont un minimum.')+'</p>');
  }
  if(r.kind==='android-app-update')parts.push(`<p>${t(`Update the application from its store to <code>${esc(r.target)}</code> or later.`,
   `Mettez à jour l’application depuis son magasin vers <code>${esc(r.target)}</code> ou une version ultérieure.`)}</p>`);
  if(r.kind==='image')parts.push(renderImageUpdateSummary({imageUpdate:r.imageUpdate},locale));
  // A cumulative update answers every missing CVE at once: they are listed with their update in the CVE
  // chapter, and are not repeated here one by one with the build that fixed each.
  if(['windows-update','android-update'].includes(r.kind))parts.push(`<p>${t('The CVEs concerned are listed by update in the CVE chapter.','Les CVE concernées sont listées par mise à jour dans le chapitre CVE.')}</p>`);
  else for(const c of r.components) parts.push(`<p><code>${esc(c.component)}</code> · ${esc(c.installed || '—')} · ${esc(c.location || '—')} — ${esc(c.cveIds.join(', ') || c.advisoryIds.join(', '))}${c.advisoryCandidates.some(a=>a.target)?`<br>${t('Advisory-specific candidates','Cibles propres à chaque avis')}${t(': ','\u00a0: ')}${c.advisoryCandidates.filter(a=>a.target).map(a=>esc(a.advisoryId)+' · '+esc(c.installed || '—')+' → '+esc(a.target)).join('; ')}`:''}</p>`);
  for(const c of r.components)for(const candidate of c.advisoryCandidates)if(candidate.historicalEvidence)parts.push(require('./risk-report').renderHistoricalEvidence(candidate,locale));
  for(const chain of r.dependencyPaths || [])parts.push(`<p>${esc(chain.join(' → '))}</p>`);
  return `<details class="remediation-evidence" id="${esc(r.id)}-evidence"><summary>${esc(component(r))} · ${esc(installed(r))} — ${t('Components and evidence','Composants et éléments de preuve')}</summary>${parts.join('')}</details>`;
 }
 function renderOwner(o) {
  const children=plan.owners.filter(child=>child.parentId===o.id);
  const declarations=(o.declarations || []).map(d=>[d.path || d.file,d.line,d.location,d.declared || d.reference].filter(Boolean).join(' · '));
  return `<details class="report-subsection remediation-owner" open><summary><h3>${esc(kind[o.kind] || o.kind)} · ${esc(o.name==='Unresolved ownership'?kind.unresolved:o.name)}${o.location && o.location!==o.name?' · '+esc(o.location):''}</h3></summary>${declarations.length?`<p>${t('Declarations','Déclarations')}${t(': ','\u00a0: ')}${esc(declarations.join('; '))}</p>`:''}${table(o,o.changes)}${o.changes.map(detail).join('')}${o.exceptions.length?`<h4>${t('Exceptions to resolve','Exceptions à résoudre')}</h4>${table(o,o.exceptions,true)}${o.exceptions.map(detail).join('')}`:''}${children.map(renderOwner).join('')}</details>`;
 }
 const intro=t('Dispatch updates by owner. Counts describe exposure, not confirmed fixes. Latest known targets require a new scan and compatibility checks. Missing evidence is not a clean result.',
  'Répartissez les mises à jour par responsable. Les nombres décrivent l’exposition, pas des corrections confirmées. Les dernières cibles connues nécessitent une nouvelle analyse et des contrôles de compatibilité. L’absence de preuve ne signifie pas l’absence de vulnérabilité.');
 return `<p>${intro}</p>`+(plan.owners.length?plan.owners.filter(o=>!o.parentId).map(renderOwner).join(''):`<p>${t('No production update actions identified in the available evidence. Consult coverage for assessment gaps.','Aucune action de mise à jour en production identifiée dans les éléments disponibles. Consultez la couverture pour les limites de l’évaluation.')}</p>`);
}
function observation(artifact) {
 const value=artifact?.imageUpdate;
 return value && ['available','current'].includes(value.status) && value.targetTag && value.targetReference ? value : null;
}

// Registry observations identify a release candidate, not a vulnerability verdict.
// The row names the action; the evidence panel explains its limits and provenance.
function renderImageCveAction(match,artifact,locale='en') {
 const t=tr(locale),update=observation(artifact);
 if(match.dep?.manager==='windows')return `${t('Fixed build','Build corrigée')}${t(': ','\u00a0: ')}<code>${esc(match.cve?.fixVersion || '—')}</code>`;
 if(match.dep?.manager==='android-apk')return match.cve?.fixVersion?`${t('Update from the app store','Mettre à jour depuis le magasin d’applications')}${t(': ','\u00a0: ')}<code>${esc(match.cve.fixVersion)}</code>`:t('No fixed version named by the record','Aucune version corrigée indiquée par l’enregistrement');
 if(match.dep?.manager==='android-os')return `${t('Fixing patch level','Niveau de correctif de sécurité')}${t(': ','\u00a0: ')}<code>${esc(match.cve?.fixVersion || '—')}</code>`;
 let action;
 if(update?.status==='available') {
  action=`<strong>${update.newestBranch&&update.targetTag===update.newestBranch.tag?t('Move the image to the newest branch','Passer l’image à la branche la plus récente'):update.reasonCode==='rebuilt-tag'?t('Update rebuilt image','Actualiser l’image reconstruite'):t('Update image','Mettre à jour l’image')}</strong><br><code>${esc(update.targetReference)}</code>`;
 } else if(update?.status==='current' || artifact?.imageUpdate?.branchEnded) {
  action=`<strong>${t('Change branch or rebuild the image','Changer de branche ou reconstruire l’image')}</strong>`;
 } else {
  action=`<strong>${t('Update or rebuild the image','Mettre à jour ou reconstruire l’image')}</strong>`;
 }
 const fix=match.cve?.fixVersion||match.fixVersion;
 if(fix) {
  action+=`<small>${t('Component:','Composant :')} <code>${esc(fix)}</code></small>`;
 }
 return action;
}

const SEVERITY = {CRITICAL:['critical','critique'],HIGH:['high','élevée'],MEDIUM:['medium','moyenne'],LOW:['low','faible']};
// What is known of the program itself at one of the two versions; the rest of that image has not been read.
function versionState(candidate,program,t) {
 const v=candidate.vulnerabilities,n=v?.ids.length;
 if(!v)return t(`vulnerabilities of ${program} not checked`,`vulnérabilités de ${program} non vérifiées`);
 if(!n)return v.undetermined?t(`no established vulnerability of ${program}, ${v.undetermined} undetermined`,`aucune vulnérabilité établie de ${program}, ${v.undetermined} indéterminée${v.undetermined>1?'s':''}`):t(`no known vulnerability of ${program}`,`aucune vulnérabilité connue de ${program}`);
 const worst=SEVERITY[v.worst],shown=v.ids.slice(0,5).join(', ')+(n>5?'…':'');
 return `⚠ ${t(`${n} known vulnerabilit${n===1?'y':'ies'} of ${program}`,`${n} vulnérabilité${n===1?'':'s'} connue${n===1?'':'s'} de ${program}`)}${worst?t(`, up to ${worst[0]}`,`, jusqu’à ${worst[1]}`):''} (${shown})`;
}
/** The last version of the image's branch and the last one of the newest branch, as plain sentences. */
function branchSentences(update,locale='en') {
 const t=tr(locale),out=[],program=update?.program,last=update?.branchLatest,newest=update?.newestBranch,ended=update?.branchEnded;
 if(!program)return out;
 if(ended)out.push(t(`${program} ${ended.cycle} reached its end of life${ended.eol?' on '+ended.eol:''}.`,`${program} ${ended.cycle} est en fin de vie${ended.eol?' depuis le '+ended.eol:''}.`));
 if(last){
  const state=versionState(last,program,t);
  out.push(last.advised===false?t(`Last version of branch ${last.cycle}, not advised: ${last.tag}, ${state}.`,`Dernière version de la branche ${last.cycle}, déconseillée\u00a0: ${last.tag}, ${state}.`):t(`Last version of branch ${last.cycle}: ${last.tag}, ${state}.`,`Dernière version de la branche ${last.cycle}\u00a0: ${last.tag}, ${state}.`));
 }
 if(newest)out.push(t(`Last version of the newest branch, ${newest.cycle}: ${newest.tag}, ${versionState(newest,program,t)}. The major or minor version changes: read the migration notes.`,`Dernière version de la branche la plus récente, ${newest.cycle}\u00a0: ${newest.tag}, ${versionState(newest,program,t)}. La version majeure ou mineure change\u00a0: lisez les notes de migration.`));
 return out;
}
function renderImageUpdateSummary(artifact,locale='en') {
 const t=tr(locale),update=observation(artifact),raw=artifact?.imageUpdate;
 let text='';
 for(const sentence of branchSentences(raw,locale))text+=esc(sentence)+' ';
 if(update) {
  if(!raw.program)text+=`${t('Latest image observed in branch','Dernière image observée de la branche')} <code>${esc(update.branch)}</code> : <code>${esc(update.targetReference)}</code>. `;
  if(update.status==='current')text+=t('No newer comparable version was observed. Use a maintained branch or rebuild with updated packages and binaries.','Aucune version comparable plus récente n’a été observée. Choisissez une branche maintenue ou reconstruisez avec les paquets et binaires mis à jour.')+' ';
  if(update.reasonCode==='rebuilt-tag')text+=t('The tag is unchanged but its platform manifest digest differs from the scanned image.','Le tag est inchangé, mais l’empreinte de son manifeste de plateforme diffère de l’image analysée.')+' ';
  text+=t('The registry tag does not establish that the vulnerabilities are fixed; scan the replacement image.','Le tag du registre ne prouve pas que les vulnérabilités sont corrigées ; analysez l’image de remplacement.');
  if(update.observedAt)text+=`<br>${t('Registry consulted on','Registre consulté le')} ${renderTime(update.observedAt,locale)}.`;
  if(update.targetDigest)text+=`<br>${t('Candidate manifest digest','Empreinte du manifeste proposé')}${t(': ','\u00a0: ')}<code>${esc(update.targetDigest)}</code>`;
  if(update.platformDigest && update.platformDigest!==update.targetDigest)text+=`<br>${t('Candidate platform manifest digest','Empreinte du manifeste de plateforme proposé')}${t(': ','\u00a0: ')}<code>${esc(update.platformDigest)}</code>`;
 } else {
  text+=t('No replacement tag or digest has been verified. Update the publisher image, or update the affected packages and binaries and rebuild the image.','Aucun tag ni empreinte de remplacement n’a été vérifié. Mettez à jour l’image de l’éditeur, ou mettez à jour les paquets et binaires concernés puis reconstruisez l’image.');
  if(raw?.reason && raw.reasonCode!=='no-reference')text+=`<br>${esc(require('../reports/tool-messages').localizeMessage(raw.reason,locale))}`;
 }
 return `<div class="image-update-evidence">${text}</div>`;
}

module.exports={branchSentences,renderRemediationPlan,renderImageCveAction,renderImageUpdateSummary,windowsUpdateAction,renderWindowsUpdateActions};
