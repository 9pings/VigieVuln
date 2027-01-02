'use strict';
// The two versions an image can move to, when its tag is the version of a program whose release branches endoflife.date
// lists (traefik:v2.11.0 runs Traefik 2.11.0): the last one of its own branch, advised only when the program has no known
// vulnerability there, and the last one of the newest supported branch, with a warning when it has some.
const {numericTag,verifiedTag} = require('./update');
const {findCycleForVersion,getEolCycles,latestSupportedCycle,lifecycleStatus} = require('../maintenance/outdated');
const {makeDepRecord} = require('../inventory/dep-record');

const ORDER = ['UNKNOWN','LOW','MEDIUM','HIGH','CRITICAL'];
const plain = version => String(version || '').replace(/^v(?=\d)/,'');
const tagVersion = tag => { const v = numericTag(tag); return v && [v.major,v.minor,...(v.patch === null ? [] : [String(v.patch)])].join('.'); };
const parts = version => String(version).split('.').length;
function later(a,b) {
  const x = a.split('.').map(BigInt), y = b.split('.').map(BigInt);
  for (let i = 0; i < Math.max(x.length,y.length); i++) { const d = (x[i] || 0n) - (y[i] || 0n); if (d) return d > 0n ? 1 : -1; }
  return 0;
}

/** The program whose version is the image's tag: {dep, product}, or null. */
function taggedProgram(update,deps) {
  const tag = tagVersion(update?.currentTag), {upstreamLifecycle} = require('../artifacts/system-maintenance');
  if (!tag) return null;
  const packages = deps.filter(d => d.ecosystem === 'system');
  for (const dep of deps) {
    const version = plain(dep.version), product = version && upstreamLifecycle(dep,packages);
    if (product && (version === tag || version.startsWith(tag + '.'))) return {dep,product};
  }
  return null;
}

/**
 * The known vulnerabilities of the program itself at another version, from the sources that assess the installed one:
 * {ids, worst, undetermined}, or null when they could not all be read. The rest of the image is not known.
 */
async function programVulnerabilities({dep,product},version,options) {
  const path = 'program/' + version, found = new Map();
  let undetermined = 0, unread = false;
  const probe = (ecosystem,name,written,binaryEvidence) => Object.assign(makeDepRecord({ecosystem,name,version:written,manifestPath:path,provenance:'binary-module',scope:'runtime'}),
    {coordKey:'branch:' + ecosystem + ':' + written,artifactPath:path,artifactTargetId:'branch',systemSection:'runtime',binaryEvidence});
  const keep = matches => { for (const m of matches) if (!m.suppressed && !m.cve?.withdrawn) found.set(m.cve.id,ORDER.indexOf(m.cve.severity) > 0 ? m.cve.severity : options.severities?.get(m.cve.id)); };
  try {
    if (dep.ecosystem === 'go') {
      if (options.osv === false) return null;
      const major = Number(version.split('.')[0]), module = String(dep.name).replace(/\/v\d+$/,'') + (major > 1 ? '/v' + major : '');
      const go = probe('go',module,'v' + version,{original:{kind:'mod'}}), diagnostics = require('../scan/diagnostics'), reliability = require('../scan/reliability');
      keep(await require('../providers/osv/query').queryOsvForDeps(new Map([[go.coordKey,go]]),{...options,allowStaleFallback:true,onConsulted:undefined,
        onWarning:w => { const warning = typeof w === 'string' ? {message:w} : w; if (!diagnostics.isInformational(warning) && reliability.warningKind(warning) !== 'limit') unread = true; }}));
    }
    // nginx.org states each vulnerability's fixed release per branch; the CVE records of NGINX are less exact.
    if (product.id === 'nginx') {
      const assessed = await require('../providers/nginx/advisories').assessNginxAdvisories([{manager:'dpkg',name:'nginx',sourceName:'nginx',version,sourceVersion:version,packageMetadata:{origin:'nginx'}}],options);
      keep(assessed.matches);
      if (assessed.coverage.some(c => !['completed','partial'].includes(c.execution))) unread = true;
      undetermined = assessed.observations.filter(o => o.status === 'unknown').length;
    } else if (dep.ecosystem !== 'go' || product.cpe) {
      const assessed = await require('../artifacts/product-advisories').assessProductAdvisories({id:'branch',kind:'rootfs',deps:[probe('binary',product.id,version,{product:product.id})],packages:[],metadata:{}},options);
      keep(assessed.matches);
      const checks = assessed.coverage.filter(c => c.expected !== false);
      if (!checks.length || checks.some(c => !['completed','partial'].includes(c.execution))) unread = true;
      undetermined = new Set(checks.flatMap(c => c.undecidableIds || [])).size;
    }
  } catch { return null; }
  if (unread && !found.size) return null;
  const worst = [...found.values()].map(s => ORDER.includes(s) ? s : 'UNKNOWN').sort((a,b) => ORDER.indexOf(b) - ORDER.indexOf(a))[0] || null;
  return {ids:[...found.keys()].sort(),worst,undetermined};
}

async function lastOfCycle(update,cycle,cycles,metadata,options) {
  const current = numericTag(update.currentTag), size = Math.max(parts(cycle.latest || ''),2);
  const found = await verifiedTag(update,metadata,options,tags => tags.filter(tag => {
    const v = numericTag(tag), version = v && tagVersion(tag);
    return v && v.prefix === current.prefix && v.suffix === current.suffix && parts(version) === size && findCycleForVersion(cycles,version) === cycle;
  }).sort((a,b) => later(tagVersion(b),tagVersion(a))));
  return found && {...found,cycle:String(cycle.cycle),version:tagVersion(found.targetTag)};
}

async function adviseBranches(update,deps,metadata,options = {}) {
  const program = taggedProgram(update,deps);
  if (!program) return update;
  const slug = program.product.lifecycle, cycles = options.cycles ? options.cycles[slug] : await getEolCycles(slug,options);
  const own = findCycleForVersion(cycles,plain(program.dep.version)), newestCycle = latestSupportedCycle(cycles,new Date(options.now || Date.now()));
  if (!own) return update;
  const ended = lifecycleStatus(own,options.now || Date.now()) === 'eol';
  const last = await lastOfCycle(update,own,cycles,metadata,options);
  const newest = newestCycle && newestCycle !== own ? await lastOfCycle(update,newestCycle,cycles,metadata,options) : null;
  const describe = async candidate => candidate && {cycle:candidate.cycle,tag:candidate.targetTag,reference:candidate.targetReference,version:candidate.version,
    vulnerabilities:await programVulnerabilities(program,candidate.version,options)};
  const branchLatest = await describe(last), newestBranch = await describe(newest), out = {...update,program:program.product.label,branchLatest,newestBranch};
  if (ended) out.branchEnded = {product:program.product.label,cycle:String(own.cycle),eol:/^\d{4}-/.test(own.eol || '') ? own.eol : null,
    supported:newestCycle ? String(newestCycle.cycle) : null,lastTag:last?.targetTag || null};
  const target = ({cycle,version,...found},reasonCode) => Object.assign(out,found,{status:'available',reasonCode});
  // What no branch fixes (CVE-2009-4487, "all" versions of NGINX) is no reason to leave this one.
  const everywhere = new Set(newestBranch?.vulnerabilities?.ids || []);
  const vulnerable = !!branchLatest?.vulnerabilities?.ids.some(id => !everywhere.has(id));
  if (branchLatest) branchLatest.advised = !vulnerable && (!ended || !!branchLatest.vulnerabilities) || !newest;
  if (newest && (ended || vulnerable)) target(newest,ended ? 'branch-ended' : 'branch-vulnerable');
  else if (ended) Object.assign(out,{status:'unknown',reasonCode:'branch-ended',targetTag:null,targetReference:null,targetDigest:null,platformDigest:null,
    reason:'The registry has no verified tag of a supported branch in the same variant.'});
  else if (last && last.targetTag !== update.targetTag && later(last.version,tagVersion(update.currentTag)) > 0) target(last);
  return out;
}
module.exports = {adviseBranches,taggedProgram,programVulnerabilities};
