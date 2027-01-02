'use strict';

const {makeDepRecord} = require('../inventory/dep-record');
const {getCodec} = require('../codecs');
const {findEolProduct, getEolCycles, findCycleForVersion, checkEolDeps, lifecycleStatus} = require('../maintenance/outdated');
const {catalog, imageProduct} = require('./product-catalog');
const {windowsLifecycleProduct, findWindowsCycle, windowsLifecycleNotice} = require('../system-inventory/windows/lifecycle');

// Only product identities established by a versioned fingerprint, or by the main module of a Go program, enter
// upstream lifecycle checks (`lifecycle` in data/fingerprints). A package of the distribution can receive its
// backports, whatever the state of the upstream branch; a package of the publisher's own repository cannot.
function upstreamLifecycle(dep,packages) {
  const module = dep.ecosystem === 'go' ? imageProduct(dep) : null;
  if ((dep.systemSection !== 'runtime' && !module) || !dep.version || (dep.osPackageOwners || []).some(o =>
    !packages.some(p => p.name === o.name && p.version === o.version && p.manager === o.manager && p.packageOrigin?.status === 'third-party'))) return null;
  const product = dep.binaryEvidence?.product ? catalog.get(dep.binaryEvidence.product) : module;
  return product?.lifecycle ? product : null;
}
const distributions = new Set(['debian','ubuntu','alpine','fedora','rocky-linux','almalinux','rhel']);
const cmsSlugs = new Set(['wordpress','drupal','typo3','prestashop']);

async function assessSystemMaintenance(targets, opts = {}) {
  const eolResults = [], eolUpcoming = [], obsoleteResults = [], updates = [], licensed = [], warnings = [];
  const cycles = new Map(Object.entries(opts.cycles || {}));
  // Lifecycle data older than --max-advisory-age is not used (outdated.js): the coverage says why.
  const refusedEol = new Map(), eolOpts = {...opts, onTooOld:(product,reason,at)=>refusedEol.set(product,{reason,at})};
  for (const target of targets) {
    const deps = new Map(), products = new Map();
    const addProduct = (dep,slug,label,via) => {
      products.set(dep,{product:slug,label,via,viaKey:dep.manifestPaths?.[0]});
    };
    const {applications,inventory} = target.metadata.systemApplications, packages = target.deps.filter(d => d.ecosystem === 'system');
    for (const dep of target.deps) {
      if (!dep.version) continue;
      if (dep.registryIdentity!=='cms-theme' && dep.systemApplicationIds?.length && getCodec(dep.ecosystem)?.checkRegistry &&
          !['binary','image-product','system'].includes(dep.ecosystem)) {
        const d = dep.imageRole === 'transitive' ? {...dep,scope:'transitive'} : dep;
        deps.set(d.coordKey,d);
        const product = findEolProduct(d);
        if (product) products.set(d,product);
      }
      const upstream = upstreamLifecycle(dep,packages);
      if (upstream) {
        addProduct(dep,upstream.lifecycle,upstream.label,'binary-version');
        products.get(dep).version = dep.version.replace(/^v(?=\d)/,'');
      }
    }
    const distro = target.distribution;
    if (distributions.has(distro?.id) && distro.versionId) {
      const dep = makeDepRecord({ecosystem:'system',name:distro.id,version:distro.versionId,manifestPath:'etc/os-release'});
      addProduct({...dep,artifactTargetId:target.id},distro.id,distro.name || distro.id,'os-release');
    }
    const byApp = new Map(applications.map(a=>[a.id,a]));
    for (const c of inventory) {
      const app = byApp.get(c.applicationId);
      if (c.kind !== 'core' || !c.version || !cmsSlugs.has(app?.type)) continue;
      const dep = makeDepRecord({ecosystem:'application',name:app.type,version:c.version,manifestPath:c.evidence?.[0]?.path || app.root});
      addProduct({...dep,artifactTargetId:target.id},app.type,c.name,'cms-version');
    }

    if (opts.eol !== false) {
      const missing = new Set();
      let windowsLifecycle;
      if (distro?.id === 'windows') {
        const product = windowsLifecycleProduct(distro);
        if (product && distro.installationType !== 'Nano Server' && !cycles.has(product)) cycles.set(product,await getEolCycles(product,eolOpts));
        const resolved = findWindowsCycle(distro,cycles.get(product));
        windowsLifecycle = {productSlug:product,status:'indeterminate',reason:resolved.reason,vars:resolved.vars};
        if (resolved.cycle) {
          const cycle = resolved.cycle;
          const label = cycle.releaseLabel ? (product === 'windows' ? 'Windows ' : '') + cycle.releaseLabel : (product === 'windows' ? 'Windows ' : 'Windows Server ')+cycle.cycle;
          windowsLifecycle = {productSlug:product,cycle:cycle.cycle,label,eol:cycle.eol,status:lifecycleStatus(cycle,opts.now)};
          const dep = {...makeDepRecord({ecosystem:'system',name:product,version:distro.versionId,manifestPath:'Windows/System32/config/SOFTWARE'}),artifactTargetId:target.id};
          addProduct(dep,product,label,'windows-registry');
          products.get(dep).cycle = String(cycle.cycle);
        }
      }
      for (const [dep,p] of products) {
        if (!cycles.has(p.product)) cycles.set(p.product,await getEolCycles(p.product,eolOpts));
        if (p.cycle == null && !findCycleForVersion(cycles.get(p.product),p.version || dep.version)) missing.add(p.product+' '+dep.version);
      }
      const hits = await checkEolDeps([...products.keys()],{...opts,cycles:Object.fromEntries(cycles),productFor:dep=>products.get(dep),upcoming:eolUpcoming});
      for (const hit of hits) if (hit.via === 'windows-registry') {
        windowsLifecycle.extendedSupport = hit.extendedSupport;
        // Feed latest is a build family, not a patch or an established migration path.
        hit.latest = null; hit.supportedCycle = null;
        hit.notes = windowsLifecycleNotice(windowsLifecycle,opts.lang);
      }
      eolResults.push(...hits);
      // Out of support, Microsoft's guides no longer carry its fixes, as for an end-of-life distribution: a limit
      // of the source, stated with what was assessed, never a failure of the scan (lib/scan/reliability.js). An end
      // of support that could not be established is said too.
      if (windowsLifecycle?.status === 'eol')
        warnings.push(require('../scan/reliability').coverageWarning(windowsLifecycleNotice(windowsLifecycle,opts.lang),
          {type:'lifecycle',artifactTargetId:target.id,code:'windows-eol',capability:'advisories',kind:'limit'}));
      else if (windowsLifecycle?.reason)
        warnings.push({...require('../scan/reliability').coverageWarning(windowsLifecycleNotice(windowsLifecycle,opts.lang),
          {type:'lifecycle',artifactTargetId:target.id,code:'windows-lifecycle-unknown',capability:'maintenance'}),reliabilityFailure:false,severity:'info',affectsCompleteness:false});
      // An end-of-life distribution's security tracker is frozen: vulnerabilities
      // published after that date are not recorded for its packages.
      for (const hit of hits) if (hit.via === 'os-release' && hit.status === 'eol')
        warnings.push(require('../scan/reliability').coverageWarning(
          `${hit.product} reached end of life${hit.eol ? ' on '+hit.eol : ''}: its security tracker no longer records fixes, so vulnerabilities published since then are not reported for its packages.`,
          {type:'lifecycle',artifactTargetId:target.id,code:'distribution-eol',capability:'advisories',kind:'limit'}));
      // Offline, lifecycle data not saved or refused for its age is a limit folded into the scan's freshness warning.
      const asked = [...new Set([...products.values()].map(p=>p.product).concat(windowsLifecycle?.productSlug || []))];
      const refused = asked.filter(p=>refusedEol.has(p)).map(p=>refusedEol.get(p)), unsaved = asked.filter(p=>!refusedEol.has(p) && !cycles.get(p));
      const savedData = refused.length ? require('../cache/policy').savedDataNote(!!opts.offline,'eol','too-old',Math.min(...refused.map(r=>r.at || Infinity)))
        : unsaved.length ? require('../cache/policy').savedDataNote(!!opts.offline,'eol','missing') : {};
      target.coverage.push({artifactTargetId:target.id,collector:'endoflife.date',capability:'maintenance',
        execution:missing.size || windowsLifecycle?.reason ? 'partial' : products.size ? 'completed' : 'not-applicable',result:windowsLifecycle?.reason ? 'indeterminate' : 'consulted',
        // Lifecycle data that does not list a release is a limit of the source (lib/scan/reliability.js).
        ...(missing.size || windowsLifecycle?.reason ? {kind:'limit'} : {}),
        ...(windowsLifecycle ? {windowsLifecycle} : {}),
        ...(missing.size || windowsLifecycle?.reason ? {reason:[
          windowsLifecycle?.reason ? windowsLifecycleNotice(windowsLifecycle,opts.lang) : null,
          missing.size ? 'Lifecycle data unavailable for '+[...missing].join(', ') : null,
          ...refused.map(r=>r.reason+'.'),
        ].filter(Boolean).join(' '), ...savedData} : {})});
    }
    const checks = opts.allLibs !== false && require('./system-module-updates').moduleChecks(target);
    if (checks) {
      for (const [id,dep] of deps) if (checks.replaces(dep,true)) deps.delete(id);
      for (const [id,dep] of checks.composer) deps.set(id,dep);
    }
    for (const id of new Set([...deps.values()].map(d=>d.ecosystem))) {
      const packages = new Map([...deps].filter(([,d])=>d.ecosystem===id));
      try {
        const data = await getCodec(id).checkRegistry(packages,{...opts,systemMaintenance:true,allLibs:opts.allLibs !== false,
          onVersionChecked:dep=>{ if (checks && dep.cmsComponent) checks.checked.add(dep.coordKey); }});
        obsoleteResults.push(...data.deprecated || []);
        updates.push(...(data.outdated || []).filter(o=>!checks || !checks.replaces(o.dep)));
        licensed.push(...data.licensed || []);
        if (opts.licenses && id==='maven') licensed.push(...require('../codecs/maven/license').collectMavenLicenses(packages));
      } catch (error) {
        warnings.push({type:'source-unavailable',artifactTargetId:target.id,message:id+' maintenance: '+error.message});
      }
    }
    if (checks && checks.components.length) {
      updates.push(...await require('./system-module-updates').checkModuleCatalogues(checks,opts));
      const expected = checks.components.length, executed = checks.checked.size;
      target.coverage.push({artifactTargetId:target.id,collector:'cms-extension-versions',capability:'maintenance',
        execution:executed===expected ? 'completed' : 'partial',result:executed===expected ? 'consulted' : 'indeterminate',
        expected,executed,reason:`${executed}/${expected} installed extensions have a comparable catalogue version.`});
    }

  }
  const superseded = new Set([...eolResults,...obsoleteResults].map(r=>r.dep.coordKey));
  return {eolResults,eolUpcoming,obsoleteResults,outdatedResults:updates.filter(r=>r.dep.scope!=='transitive' && !superseded.has(r.dep.coordKey)),
    licenseResults:opts.licenses ? require('../inventory/license-policy').assessLicenses(licensed) : null,warnings};
}

module.exports = {upstreamLifecycle, assessSystemMaintenance};
