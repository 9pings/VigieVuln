'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { Command, InvalidArgumentError } = require('commander');
const { acquireInventories, assessInventories, writeSnapshot, incompleteCapabilities } = require('./artifacts/scan');

const REPORTS = Object.freeze({
  json: { name: 'findings.json', write: (p, f) => require('./reports/json-export').writeFindings(p, f) },
  // The HTML report (lib/reports/html); the previous renderer under --report-html-legacy.
  html: { name: 'cve-report.html', write: (p, f, o = {}) => require('./reports/html/options').writeHtml(p, f, o) },
  doc: { name: 'cve-report.doc', write: (p, f) => fs.writeFileSync(f, require('./reports/cve-report').generateWordReport(p)) },
  sbom: { name: 'sbom.cdx.json', write: (p, f) => require('./reports/sbom-export').writeCycloneDx(p.resolvedDeps, p.cveMatches, f, { projectInfo: p.projectInfo, toolVersion: p.toolVersion, applications: p.applications, applicationInventory: p.applicationInventory }) },
  csaf: { name: 'vex.csaf.json', write: (p, f) => require('./reports/csaf-export').writeCsaf(p.resolvedDeps, p.cveMatches, f, { projectInfo: p.projectInfo, toolVersion: p.toolVersion }) },
  sarif: { name: 'findings.sarif.json', write: (p, f) => require('./reports/sarif-export').writeSarif(p.cveMatches, f, { projectInfo: p.projectInfo, toolVersion: p.toolVersion }) },
  xlsx: { name: 'report.xlsx', write: (p, f) => require('./reports/xlsx-export').writeXlsx(p, f) },
});

function jsonFile(file, maxBytes = 1024 * 1024) {
  if (fs.statSync(file).size > maxBytes) throw Error('configuration file is too large');
  const value = JSON.parse(fs.readFileSync(file, 'utf8'));
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw Error('configuration must be a JSON object');
  return value;
}
function distribution(value) {
  const match = /^([a-z][a-z0-9_-]*):([^\s:]+)$/.exec(value);
  if (!match) throw new InvalidArgumentError('expected distribution-id:release, e.g. debian:12');
  return { id: match[1], versionId: match[2] };
}
// Compare existing files by inode and resolve parent symlinks for new outputs.
function canonicalFile(file) {
  const absolute = path.resolve(file); let current = absolute, suffix = [];
  while (!fs.existsSync(current)) { const parent = path.dirname(current); if (parent === current) break; suffix.unshift(path.basename(current)); current = parent; }
  try { current = fs.realpathSync(current); } catch { /* unresolved path */ }
  return path.join(current, ...suffix);
}
function sameFile(a,b) {
  if (canonicalFile(a) === canonicalFile(b)) return true;
  try { return require('./artifacts/same-file').sameExistingFile(a,b); } catch { return false; }
}
function reportFiles(opts) {
  if (opts.report === false) return [];
  const explicit=Object.keys(REPORTS).filter(format=>opts['report'+format[0].toUpperCase()+format.slice(1)]!==undefined);
  const selected=opts.reports?opts.reports.split(',').map(s=>s.trim()):explicit.length?explicit:['html','json'];
  const formats=[...new Set([...selected,...explicit])];
  if(formats.some(format=>!REPORTS[format]))throw Error('unknown report format');
  return formats.map(format=>{const specified=opts['report'+format[0].toUpperCase()+format.slice(1)];return {format,file:path.resolve(typeof specified==='string'?specified:path.join(opts.reportOutput,REPORTS[format].name))};});
}
// Coverage describes individual checks. The provenance table describes each source once.
function inventoryDataSources(artifacts) {
  const groups = new Map();
  for (const artifact of artifacts) for (const check of artifact.coverage) {
    if (!['advisories','sources'].includes(check.capability)) continue;
    const label = check.sourceId || check.source || check.collector || check.ecosystem;
    if (!label) continue;
    if (!groups.has(label)) groups.set(label,[]);
    groups.get(label).push(check);
  }
  return [...groups].map(([label,checks])=>{
    const counts = {};
    for (const {execution} of checks) counts[execution]=(counts[execution] || 0)+1;
    const applicable=checks.length-(counts['not-applicable'] || 0);
    const status = !applicable ? 'disabled' : counts.completed===applicable ? 'completed'
      : counts.completed || counts.partial ? 'partial' : 'missing';
    // The date of the source: the oldest data any of its checks read (a check that reads nothing dated adds none).
    const dates=checks.map(c=>typeof c.fetchedAt==='number' ? c.fetchedAt : Date.parse(c.fetchedAt || '')).filter(at=>Number.isFinite(at) && at>1);
    const detail=checks.length===1 ? checks[0].reason || checks[0].execution
      : Object.entries(counts).map(([execution,count])=>execution+' ('+count+')').join(', ');
    return {label,status,asOf:dates.length ? new Date(Math.min(...dates)).toISOString() : null,detail,...(checks.length>1 && {checks:counts})};
  });
}

// What the header says is scanned, before acquisition tells more (each target's kind and platform).
function describeInput(input, opts) {
  if (!input) return null;
  if (opts.inventory) return { kind: 'inventory file', label: path.resolve(input) };
  if (opts.sbom) return { kind: 'SBOM', label: path.resolve(input) };
  if (opts.registry) return { kind: 'registry image', label: input };
  if (opts.localDockerReference) return { kind: 'image reference', label: input + (opts.offline ? '' : ' (local Docker Engine, else its registry)') };
  return require('./reports/terminal').describeLocalInput(path.resolve(input));
}

const REPORT_OPTION_LABELS = { html: 'HTML report', doc: 'Word-compatible .doc report', json: 'findings JSON', sbom: 'CycloneDX SBOM', csaf: 'CSAF VEX document', sarif: 'SARIF log', xlsx: 'Excel workbook' };
const REPORT_LABELS = { html: 'HTML report', doc: 'Word .doc', json: 'Findings JSON', sbom: 'CycloneDX SBOM', csaf: 'CSAF 2.0 VEX', sarif: 'SARIF', xlsx: 'Excel workbook' };

function makeCommand(name = 'system scan') {
  const command = new Command('vigievuln ' + name)
    .description('Assess a system inventory, root filesystem, image archive, VM disk or Docker image. An image missing locally is downloaded.')
    .argument('[input]', 'Docker/OCI/rootfs archive, directory, image reference or inventory')
    .option('--config <file>', 'read scan configuration from a JSON file')
    .option('--source-profile <profile>', 'operators of the data sources to use: all (default), us, eu or proxy')
    .option('--proxy <url>', 'corporate forward proxy for outbound connections')
    .option('--proxy-cache <url|vigievuln|default>', 'shared data-source cache or official VigieVuln proxy')
    .option('--retries <n>', 'retries before a data source is marked unavailable (default: 5; 0 for none)')
    .option('--proxy-rate-limit-wait-ms <milliseconds>', 'maximum proxy retry wait per request (default: 45000)', Number)
    .addOption(new (require('commander').Option)('--reuse-stable-advisories', 'ignored: a record unchanged for a year is reused by the freshness policy').default(true).hideHelp())
    .addOption(new (require('commander').Option)('--no-reuse-stable-advisories', 'ignored').hideHelp())
    .addOption(new (require('commander').Option)('--stable-advisory-age-days <days>', 'ignored').argParser(Number).hideHelp())
    .addOption(new (require('commander').Option)('--force-update', 'former name of --refresh-after 0').hideHelp())
    .option('--include-minor', 'also count the CVEs the distribution rates without security impact (Debian "unimportant", Ubuntu "negligible")')
    .option('--freshness <strategy>', 'online (default), cached, offline or strict: how saved data is used and when a report is complete (table below)')
    .option('--refresh-after <[family|source=]duration>', 'ask a source again past this age: 90s, 30m, 6h, 7d, 0 (always) or never; e.g. nvd=24h (repeatable)', (v, p) => [...(p || []), v])
    .option('--max-age <[family|source=]duration>', 'a saved check older than this no longer counts (its results stay, dated); e.g. 30d, kev=72h (repeatable)', (v, p) => [...(p || []), v])
    .option('--proxy-cache-token <token>', 'key of the shared proxy (or set VIGIEVULN_PROXY_CACHE_TOKEN)')
    .option('--vigievuln-proxy [domain]', 'legacy hosted cache option: fr or com')
    .option('--allow-insecure-http', 'allow unencrypted HTTP to the selected proxy for this invocation')
    .option('--docker-socket <path>', 'local Docker Engine socket', '/var/run/docker.sock')
    .option('--exclude-path <path...>', 'directories to leave out of a scanned filesystem root, absolute or relative to it')
    .option('--registry', 'read the input from an OCI registry; offline, a prepared cached inventory is used')
    .option('--platform <os[(osversion)]/arch[/variant]>', 'select a platform, e.g. windows(10.0.17763)/amd64 (a dotted prefix; a full version matches exactly); without a version, every matching OS version is inspected; without this option, every platform', value => { require('./images/registry').parsePlatform(value); return value; })
    .option('--no-image-retire', 'disable RetireJS inspection of image contents')
    .option('--image-retire', 'scan bundled JavaScript in image contents with RetireJS (excludes package stores)', false)
    .option('--prefer-sbom', 'prefer the publisher SBOMs attached to the selected images; their signatures are not verified')
    .option('--registry-auth <file>', 'JSON credentials {registry,username,password,token,authOrigins}; credential helpers are never run')
    .option('--insecure', 'allow registry endpoints over plain HTTP')
    .option('--inventory', 'the input is an inventory written by system collect or --export-inventory')
    .option('--sbom', 'the input is a CycloneDX, SPDX or attestation JSON document')
    .option('--expected-digest <digest>', 'require a supplied SBOM subject to agree with this image digest')
    .option('--advisory-config <file>', 'JSON file: custom distribution advisory scope and optional source URL')
    .option('--distribution <id:release>', 'distribution of the imported advisories or of the SBOM, e.g. debian:12', distribution)
    .option('--offline', 'no network: the saved data and imported archives, as they are (= --freshness offline)')
    .option('--timeout <duration>', 'stop network lookups after this running time (90s, 15m, 2h); the report is still written and says what was not checked')
    .option('--source-timeout <source=duration,...>', 'time budget per source, e.g. nvd=5m,freexian=2m; a spent budget stops that source only')
    .addOption(new (require('commander').Option)('--max-advisory-age <duration>', 'former name of --max-age').hideHelp())
    .option('-d, --disable <sources>', 'sources to leave out, comma-separated: ' + require('./system-inventory/source-switches').SYSTEM_SOURCE_TOKENS.join(','))
    .addOption(new (require('commander').Option)('--enrich <sources>', 'enrichment sources: nvd,kev,epss,gcve,euvd,certfr or none').argParser(value => value === 'none' ? [] : value.split(',').map(s => s.trim())).default(['nvd', 'kev', 'epss', 'gcve', 'euvd', 'certfr'], 'all six'))
    .option('--no-osv', 'skip OSV advisory matching')
    .option('--no-distro-advisories', 'skip the independent distribution security trackers')
    .option('--no-publisher-advisories', 'skip the publisher advisory feeds')
    .option('--no-nvd', 'skip NVD enrichment and the CVE checks of runtimes and services')
    .option('--no-kev', 'skip CISA KEV enrichment')
    .option('--no-epss', 'skip EPSS enrichment')
    .option('--no-gcve', 'skip GCVE advisory matching and the aliases it derives')
    .option('--no-euvd', 'skip ENISA EUVD enrichment')
    .option('--no-certfr', 'skip CERT-FR enrichment')
    .option('--cache-dir <directory>', 'cache directory holding prepared vulnerability data')
    .option('--no-all-libs', 'skip the checks for newer versions')
    .option('--prepare-cache <file>', 'warm the advisory cache for an inventory and export it to this file')
    .option('--definitions <directory>', 'find image declarations in these sources; only an explicit matching digest binds one to a scanned image')
    .option('--export-inventory <file>', 'save the portable inventory, without the image contents')
    .option('--import-advisories <file>', 'import a native OSV JSON/JSONL/ZIP dataset for --distribution')
    .option('--snapshot-complete', 'declare the imported dataset complete for the stated distribution release')
    .option('--sync-advisories', 'prepare a distribution advisory snapshot online; requires --distribution when no image is supplied')
    .option('--limits <file>', 'JSON resource policy {artifactLimits,registryLimits,maxMetadataBytes,...}')
    .option('-o, --report-output <directory>', 'report output directory', './vigievuln-report')
    .option('-r, --reports <formats>', 'outputs to write, comma-separated: ' + Object.keys(REPORTS).join(',') + ' (default: html,json)')
    .option('--no-report', 'write no report; the inventory export and the CI gates still run')
    .option('--fail-on <level>', 'exit 1 for a finding at low, medium, high or critical, a known exploited one (kev), or an end-of-life system or component (eol); combine with commas', 'none')
    .option('--fail-on-incomplete [capabilities]', 'exit 2 when the report is partly checked for these capabilities: inventory, advisories, sources (default: all three); the report is written')
    .option('--baseline <file>', 'compare with a previous findings.json of the same system (adds the changes chapter)')
    .option('--lang <language>', 'report language: en or fr', 'en');
  for (const format of Object.keys(REPORTS)) command.option(`--report-${format} [file]`, `write the ${REPORT_OPTION_LABELS[format]} (default: <report-output>/${REPORTS[format].name})`);
  require('./reports/html/options').addReportOptions(command);
  {
    command.option('--no-eol', 'skip end-of-life checks');
    command.option('--eol-support', 'also report versions out of active support', true);
    command.option('--no-eol-support', 'report only fully end-of-life versions');
    command.option('--licenses', 'assess dependency licenses', false);
    command.option('--wordfence-feed <file>', 'local Wordfence v3 advisory snapshot (WordPress)');
    for (const [cms, label] of [['drupal','Drupal'],['prestashop','PrestaShop'],['typo3','TYPO3'],['spip','SPIP']])
      command.option('--' + cms + '-advisories <file>', 'local ' + label + ' advisory snapshot');

  }
  command.addHelpText('after', '\n' + require('./freshness/options').HELP);
  return command;
}

async function run(args, injected = {}, name = 'system scan') {
  const command = makeCommand(name);
  command.parse(args, { from: 'user' });
  const inputName=command.args[0], explicit=command.opts();
  // An inventory or SBOM is recognised by its content as well as its extension:
  // `system collect -o <file>` accepts any name. An explicit --inventory/--sbom wins.
  const startsAsJson=file=>{const fd=fs.openSync(file,'r');try{const b=Buffer.alloc(64);return /^\uFEFF?\s*\{/.test(b.subarray(0,fs.readSync(fd,b,0,64,0)).toString('utf8'))}finally{fs.closeSync(fd)}};
  if(inputName && !explicit.inventory && !explicit.sbom && fs.existsSync(inputName) && fs.statSync(inputName).isFile() && (/\.json$/i.test(inputName) || startsAsJson(inputName))){
    const doc=jsonFile(inputName,128*1024*1024);
    if(doc.schema===require('./artifacts/scan').SNAPSHOT_SCHEMA)command.setOptionValueWithSource('inventory',true,'cli');
    else if(doc.bomFormat==='CycloneDX'||/^SPDX-/.test(doc.spdxVersion||''))command.setOptionValueWithSource('sbom',true,'cli');
    else throw Error('Unknown system inventory or SBOM schema. Dependency descriptors use vigievuln scan <input>.');
  }
  const setup = require('./images/network').configureImageNetwork(command, injected);
  try {
  const opts = setup.options, input = command.args[0];
  require('./system-inventory/source-switches').applySystemDisable(opts);
  opts.system=true;
  if(input && !fs.existsSync(input) && !opts.registry && !opts.inventory && !opts.sbom){
    if(path.isAbsolute(input)||input.startsWith('.')||/\.(?:json|tar|tgz|gz|zip|vhdx?|vmdk|qcow2|img)$/i.test(input))throw Error('System scan input does not exist: '+input);
    opts.localDockerReference=input;
  }
  if (![opts.registry, opts.inventory, opts.sbom].filter(Boolean).length) opts.mode = 'artifact';
  if ([opts.registry, opts.inventory, opts.sbom].filter(Boolean).length > 1) throw Error('--registry, --inventory and --sbom are mutually exclusive');
  if (opts.preferSbom && !opts.registry) throw Error('--prefer-sbom requires --registry');
  if (opts.prepareCache && (!opts.inventory || opts.offline)) throw Error('--prepare-cache requires an inventory and online mode');
  if (!['en', 'fr'].includes(opts.lang)) throw Error('--lang must be en or fr');
  const failOn = require('./findings/gate').parseFailOn(opts.failOn);
  if (!failOn) throw Error(String(opts.failOn ?? '').trim() === '' ? '--fail-on is empty (an unset variable?): give low, medium, high, critical, kev, eol or none, or leave the option out' : 'invalid --fail-on level: expected low, medium, high, critical, kev or eol (comma-separated)');
  if (failOn.includes('eol') && opts.eol === false) throw Error('--fail-on eol needs the end-of-life check: remove --no-eol');
  if (failOn.includes('kev') && (opts.kev === false || (Array.isArray(opts.enrich) && !opts.enrich.includes('kev')))) throw Error('--fail-on kev needs the exploitation check: remove --no-kev, or add kev to --enrich');
  opts.failOn = failOn.join(',');
  const required = require('./freshness/outcome').requiredCapabilities(opts.failOnIncomplete);
  // A report template that does not validate stops the run before the scan (exit 2).
  if (opts.report !== false) require('./reports/html/options').checkReportOptions(opts);
  // Read before the assessment: a baseline that cannot be used must not cost a whole scan.
  let baselineDoc = null;
  if (opts.baseline) {
    try { baselineDoc = require('./findings/diff').validateFindingsDocument(jsonFile(opts.baseline, 512 * 1024 * 1024)); }
    catch (error) { throw Error(`cannot read baseline ${opts.baseline}: ${error.message}`); }
  }
  const ui = require('./ui'), chalk = require('chalk'), terminal = require('./reports/terminal');
  const toolVersion = require('../package.json').version;
  // The same header as the project scan: banner, what is scanned, mode and data sources.
  ui.banner(toolVersion);
  const described = describeInput(input, opts);
  if (described) ui.kv('input', chalk.white(described.kind) + '  ' + chalk.dim(described.label));
  else ui.kv('task', chalk.white(opts.syncAdvisories ? 'prepare a distribution advisory snapshot' : 'import distribution advisories'));
  if (opts.platform) ui.kv('platform', chalk.white(opts.platform));
  ui.kv('mode', chalk.white(opts.offline ? 'offline' : 'online'));
  if (opts.sourceProfile && opts.sourceProfile !== 'all') ui.kv('sources', chalk.white(`${opts.sourceProfile} profile`));
  // Never prints credentials, nor a URL that does not parse.
  if (opts.proxyCache && !opts.offline) ui.kv('proxy', chalk.white(terminal.proxyLabel(opts.proxyCache)));
  if (opts.failOn !== 'none') ui.kv('fail-on', chalk.white(opts.failOn));
  for (const warning of setup.warnings) ui.networkNotice(`⚠ ${warning}`);
  const cacheDir = opts.cacheDir;
  const policy = opts.limits ? jsonFile(opts.limits) : {};
  const credentials = opts.registryAuth ? jsonFile(opts.registryAuth) : {
    token: process.env.VIGIEVULN_REGISTRY_TOKEN, username: process.env.VIGIEVULN_REGISTRY_USER, password: process.env.VIGIEVULN_REGISTRY_PASSWORD,
    registry: process.env.VIGIEVULN_REGISTRY_HOST,
  };
  if ((credentials.token || credentials.username !== undefined) && !credentials.registry)
    ui.networkNotice('⚠ Registry credentials are not bound to a host: they are offered to whichever registry the scanned reference names. Set "registry" in --registry-auth or VIGIEVULN_REGISTRY_HOST.');
  const options = { ...policy, ...opts, onSourceWarning:message=>ui.networkNotice('⚠ '+message), cacheDir, credentials, authOrigins: credentials.authOrigins || [],
    ...(opts.advisoryConfig ? { advisoryConfig: typeof opts.advisoryConfig === 'string' ? jsonFile(opts.advisoryConfig) : opts.advisoryConfig } : {}) };
  if (opts.osv === false && (opts.importAdvisories || opts.syncAdvisories)) throw Error('OSV advisories are excluded by the selected source profile');
  if (opts.importAdvisories) {
    if (!opts.distribution) throw Error('--import-advisories requires --distribution');
    const imported = await require('./system-inventory').importSystemAdvisories(opts.importAdvisories, { ...options, complete: !!opts.snapshotComplete });
    console.log(`Imported ${ui.count(imported.recordCount, 'advisory record')} for ${imported.ecosystem}.`);
  }
  if (!input) {
    if (opts.syncAdvisories) {
      if (!opts.distribution) throw Error('--sync-advisories requires --distribution when no image is supplied');
      const synced = await require('./system-inventory').syncSystemAdvisories(opts.distribution, options);
      console.log(`Prepared ${ui.count(synced.recordCount, 'advisory record')} for ${synced.ecosystem}.`);
      return { synced };
    }
    if (opts.importAdvisories) return {};
    throw Error('an input is required: image, archive, root filesystem, disk or inventory; see vigievuln system scan --help');
  }
  const reports = reportFiles(opts);
  const outputs = [...(opts.exportInventory ? [{label:'inventory',file:path.resolve(opts.exportInventory)}] : []), ...(opts.prepareCache ? [{label:'cache',file:path.resolve(opts.prepareCache)}] : []), ...reports.map(r => ({label:r.format,file:r.file}))];
  if (reports.length) outputs.push({label:'checksums',file:path.join(path.dirname(reports[0].file),'SHA256SUMS')});
  for (let i=0;i<outputs.length;i++) {
    if (fs.existsSync(input) && sameFile(input,outputs[i].file)) throw Error(`${outputs[i].label} output must not overwrite the input artifact`);
    for(let j=0;j<i;j++) if(sameFile(outputs[i].file,outputs[j].file)) throw Error('output paths must be distinct');
  }
  // A long assessment (a kernel carries thousands of advisories) must not look hung: the
  // stages show as the project scan's steps do (a live line in a terminal, a line per stage
  // and per finished step otherwise).
  ui.section('Assessment');
  const progress = new ui.Progress(2 + (outputs.length ? 1 : 0));
  let step = progress.start('Inventory');
  // Writing outputs is quick: its live label is for a terminal only, not one more log line.
  const live = label => { if (ui.isTTY) step?.phase(label); };
  const failStep = error => { step?.fail(error?.message?.split('\n')[0] || 'failed'); step = null; };
  // Stage durations travel with the report (provenance.stageTimings). A stage running for
  // more than 30 s says so on stderr, interactive or not, so a caller can tell a long
  // assessment from a hung one.
  // Running time is monotonic: a suspended machine does not count.
  const clock = () => performance.now();
  const stageTimings = []; let running = { name: 'Inventory', at: clock() }, lastProgress = null;
  const enter = name => { const now = clock(); if (running) stageTimings.push({ stage: running.name, ms: Math.round(now - running.at) }); running = name ? { name, at: now } : null; lastProgress = null; };
  // Every 30 s: the stage, its running time, the requests done where the total is known, and
  // the lookups of each source so far.
  const heartbeat = setInterval(() => {
    if (!running || clock() - running.at < 30000) return;
    const network = require('./providers').networkSummary();
    ui.networkNotice(`· ${running.name}: ${Math.round((clock() - running.at) / 1000)} s${lastProgress ? ` · ${lastProgress}` : ''}${network ? ` · ${network}` : ''}`);
  }, 30000);
  heartbeat.unref();
  try {
  const reportStage = options.onArtifactProgress;
  options.onArtifactProgress = event => { if (event?.stage && event.stage !== running?.name) { enter(event.stage); step?.phase(event.stage); } reportStage?.(event); };
  const reportEnrichment = options.onEnrichmentProgress;
  options.onEnrichmentProgress = event => { if (event?.source) { lastProgress = `${event.source} ${event.completed || 0}/${event.total || 0}`; step?.phase(running?.name || 'CVE enrichment', lastProgress); } reportEnrichment?.(event); };
  let targets;
  try { targets = await acquireInventories(input, options); } catch (error) { failStep(error); throw error; }
  step.done(`${ui.count(targets.length, 'target')} · ${ui.count(targets.reduce((n, t) => n + (t.componentCount || 0), 0), 'component')}`);
  step = progress.start('Vulnerability analysis');
  const savedReferences = new Map();
  for (const target of targets) {
    if (target.metadata?.systemApplications && target.metadata.inspectLocalImages===false && !opts.definitions) continue;
    for (const ref of target.metadata?.declarations || []) if (ref?.id && !savedReferences.has(ref.id)) savedReferences.set(ref.id,ref);
  }
  let imageReferences = [...savedReferences.values()];
  if (opts.definitions) {
    const discovery = require('./images/references').discoverImageReferences(path.resolve(opts.definitions));
    imageReferences = require('./images/references').bindImageDefinitions(targets, discovery.references);
    for (const target of targets) target.metadata.definitionDiscovery = { status: discovery.warnings.length ? 'incomplete' : target.metadata.definitions.length ? 'matched' : 'no-match', source: path.basename(path.resolve(opts.definitions)) };
    if (discovery.warnings.length) for (const target of targets) target.warnings.push(...discovery.warnings.map(w => ({ ...w, capability: 'inventory' })));
  }
  let result;
  try { result = await assessInventories(targets, options); } catch (error) { failStep(error); throw error; }
  enter('Reports');
  const systems = targets.filter(t=>t.metadata.systemApplications);
  if (systems.length) {
    // Use the assessed target for normalized roles/paths and for coverage exported
    // with the report. Saved inventories remain replayable and immutable.
    const assessed = systems.map(t=>{
      const artifact = result.artifacts.find(a=>a.id===t.id);
      return {...artifact,deps:[...result.resolvedDeps.values()].filter(d=>d.artifactTargetId===t.id)};
    });
    step.phase('End of life');
    const {warnings,...maintenance} = await require('./artifacts/system-maintenance').assessSystemMaintenance(assessed,options);
    Object.assign(result,maintenance);
    // The versions an image can move to: of its own branch, and of the newest supported one (lib/images/branches.js).
    if (opts.allLibs !== false) for (const target of assessed) {
      const artifact = result.artifacts.find(a=>a.id===target.id);
      if (!artifact?.imageUpdate?.currentTag) continue;
      step.phase('Image versions');
      artifact.imageUpdate = await require('./images/branches').adviseBranches(artifact.imageUpdate,target.deps,artifact.metadata,
        {...options,severities:new Map(result.cveMatches.filter(m=>m.cve?.severity && m.cve.severity!=='UNKNOWN').map(m=>[m.cve.id,m.cve.severity]))});
    }
    result.warnings.push(...warnings);
    result.certFindings = systems.flatMap(t=>(t.metadata.projectCertificates || []).map(c=>({...c,artifactTargetId:t.id})));
    result.excludedDirs = systems.flatMap(t=>(t.metadata.excludedDirectories || []).map(dir=>({dir,type:'default',artifactTargetId:t.id})));
  }
  // The versions that fix the findings, from what the registries publish (lib/findings/published-releases.js).
  if (opts.allLibs !== false) await require('./findings/published-releases').applyPublishedReleases(result.cveMatches, { offline: options.offline, obsolete: result.obsoleteResults, fetcher: options.fetcher, cacheDir: options.cacheDir,
    advisoryCacheDir: require('node:path').join(options.cacheDir || require('./cache/directory').getCacheDir(), 'advisory-snapshots') });
  result.warnings.push(...require('./findings/system-summary').runningKernelNotices(result.artifacts));
  // What the system really exposes (lib/findings/exposure.js): older kernels that do not run and CVEs the
  // distribution rates without security impact are kept out of the counts, the gates and the alerts.
  result.exposure = require('./findings/exposure').applyExposure({ ...result, projectInfo: { artifacts: result.artifacts } }, { includeMinor: !!opts.includeMinor, lang: opts.lang, cacheDir: opts.cacheDir || options.cacheDir, kevRead: require('./freshness/record').read('kev') });
  result.warnings.push(...result.exposure.notes);
  require('./findings/enrichment').recountOptionalEnrichment(result.artifacts, result.cveMatches);
  result.warnings = result.warnings.map(w => require('./findings/cve-record-coverage').restrictToCounted(w, result.cveMatches)).filter(Boolean);
  result.warnings.push(...require('./images/references').unpinnedImageWarnings([
    ...imageReferences,...(options.registry?[{reference:input}]:[]),
  ]));
  // What a spent time budget left undone (a failure), and the age of the cached data used.
  const networkRun = require('./scan/network-run');
  result.warnings.push(...networkRun.budgetWarnings(setup.networkRun?.circuits, setup.networkRun?.settings), ...networkRun.cachedDataWarnings(setup.health));
  // The verification of this scan (lib/freshness/verification.js).
  result.verification = require('./freshness/verification').buildVerification({
    ...require('./freshness/from-scan').fromScan({ units: result.verificationUnits || [], scopes: require('./freshness/record').scopes(), warnings: result.warnings,
      coverage: [...result.artifacts.flatMap(a => a.coverage || []), ...(result.coverage || [])], matches: result.cveMatches,
      records: result.recordSummary, options, offline: !!opts.offline }),
    policy: require('./freshness/policy').current(), offline: !!opts.offline, runStart: require('./freshness/record').startedAt(),
    archive: require('./cache/archive-import').forVerification({ offline: !!opts.offline }),
    // A collected inventory (a file written by system collect, a tree of the shell collector): the date of its collection.
    inventory: (() => { const at = result.artifacts.filter(a => a.evidence === 'cached-inventory' || a.metadata?.collectedAt).map(a => a.inventoryAt).filter(x => Number.isFinite(Date.parse(x || ''))).sort()[0];
      return at ? { collectedAt: at } : null; })(),
    targetName: id => { const artifact = result.artifacts.find(a => a.id === id); return artifact ? require('./artifacts/system-report').targetName(artifact) : null; } });
  // The verification decides completeness: a source's silence is a note, VigieVuln's own failures stay failures.
  result.warnings = require('./freshness/from-scan').settleWarnings(result.warnings, { offline: !!opts.offline,
    coverage: [...result.artifacts.flatMap(a => a.coverage || []), ...(result.coverage || [])] });
  result.freshness = { mode: opts.offline ? 'offline' : 'online', ...(result.freshness || require('./scan/freshness').summarize([])) };
  const gate = require('./findings/gate').evaluateGate(result.cveMatches, opts.failOn, { eolResults: result.eolResults || [], artifacts: result.artifacts || [] });
  // An end of life that could not be established (no lifecycle data, even cached) cannot pass the gate.
  const gaps = [];
  if (failOn.includes('eol')) for (const artifact of result.artifacts) {
    const check = artifact.coverage.find(c => c.collector === 'endoflife.date');
    if (artifact.distribution && (!check || !['completed','not-applicable'].includes(check.execution))) gaps.push({ target: artifact.id, capability: 'eol' });
  }
  const reliability=require('./scan/reliability');
  // The report is always written (lib/freshness/outcome.js): exit 2 when nothing could be checked, when
  // --fail-on-incomplete or the strict strategy asks for what was not, or --fail-on kev an exploitation not checked.
  // Cancelled only when a failure left no inventory at all.
  const publication=opts.prepareCache ? {blockers:[],cancel:false,incomplete:false,reasons:[]}
    : reliability.publication(result.warnings,{inventoryCount:result.artifacts.reduce((n,a)=>n+(a.componentCount||0),0)});
  const verificationOutcome = opts.prepareCache ? { exit2: false, reasons: [] }
    : require('./freshness/outcome').outcome(result.verification, { required, failOn: failOn.join(',') });
  const counts = require('./findings/summary').summarizeFindings(result.cveMatches, { artifacts: result.artifacts });
  step.done(`${ui.count(counts.total, 'finding')} · ${ui.count(counts.distinctAdvisories, 'advisory ID')}`);
  step = null;
  if (publication.cancel) {
    console.error(reliability.cancellation(publication.reasons,opts.lang));
    process.exitCode=2;
    return {written:[],exitCode:2,warnings:result.warnings};
  }
  const malicious = result.cveMatches.some(m=>m.malicious && !m.suppressed);
  let preparedCache = null;
  if (opts.exportInventory) {
    step = progress.start('Reports'); live('Inventory export');
    await writeSnapshot(opts.exportInventory, targets);
  }
  const exitCode = verificationOutcome.exit2 || gaps.length ? 2 : gate.failed || malicious ? 1 : 0;
  process.exitCode=exitCode;
  if (opts.prepareCache) {
    const gaps = incompleteCapabilities(result, ['advisories', 'sources']);
    if (gaps.length) ui.networkNotice('⚠ Prepared cache has incomplete advisory or source coverage; review the scan notices.');
    // The archive holds what this assessment consulted, not the cache of every scan made on this machine.
    const project = require('./cache/airgap-project').buildProjectScope(result.resolvedDeps, { cves: result.cveMatches.map(m => m.cve?.id) });
    if (!step) step = progress.start('Reports');
    live('Offline cache archive');
    const prepared = await require('./cache/archive').exportCache(opts.prepareCache, { sourceDir: cacheDir, project,
      proxyOrigin: options.proxyCache ? require('./cache/proxy-scope').proxyOrigin(options.proxyCache) : undefined });
    preparedCache = prepared.path;
  }
  const payload = { ...result, toolVersion, locale: opts.lang,
    projectInfo: { name: path.basename(input), src: '(artifact inventory)', toolVersion, generatedAt: new Date().toISOString(),
      artifacts: result.artifacts, freshness: result.freshness, verification: result.verification, ...(imageReferences.length ? { imageReferences } : {}), provenance: { mode: opts.offline ? 'offline' : 'online', stageTimings,notices:[...(setup.notices||[]),...(result.notices||[])],
        configuration:{licenses:!!opts.licenses,osv:opts.osv,nvd:opts.nvd,epss:opts.epss,kev:opts.kev,gcve:opts.gcve,failOn:opts.failOn},
        dataSources: inventoryDataSources(result.artifacts) } } };
  let jsonDiff = null;
  if (baselineDoc) {
    // Differential audit, as scan --baseline: the changes chapter of the HTML report, a diff block in findings.json.
    const { diffFindings, summarizeDiff, baselineProjectWarning } = require('./findings/diff');
    const current = require('./reports/json-export').buildFindings(payload);
    const warning = baselineProjectWarning(baselineDoc, current);
    if (warning) { payload.warnings = [...(payload.warnings || []), warning]; ui.networkNotice('⚠ ' + warning.message); }
    const dd = diffFindings(baselineDoc, current);
    payload.diff = { ...dd, summary: summarizeDiff(dd) };
    jsonDiff = { summary: payload.diff.summary, cve: { added: dd.cve.added, removed: dd.cve.removed, unassessed: dd.cve.unassessed, unassessedAdded: dd.cve.unassessedAdded } };
  }
  let written = [];
  if (opts.report !== false) {
    if (reports.length && !step) step = progress.start('Reports');
    for (const { format, file } of reports) {
      live(REPORT_LABELS[format]);
      await fs.promises.mkdir(path.dirname(file), { recursive: true });
      await REPORTS[format].write(format === 'json' && jsonDiff ? { ...payload, diff: jsonDiff } : format === 'html' ? { ...payload, baselineDoc } : payload, file, opts);
      written.push(file);
    }
    if (written.length) {
      const checksum = path.join(path.dirname(written[0]), 'SHA256SUMS');
      require('./reports/integrity').writeChecksums(written, checksum, { baseDir: path.dirname(checksum) });
    }
  }
  const files = [...(opts.exportInventory ? [['Inventory', path.resolve(opts.exportInventory)]] : []), ...(preparedCache ? [['Offline cache archive', preparedCache]] : []),
    ...written.map(file => [REPORT_LABELS[reports.find(r => r.file === file)?.format] || 'Report', file]),
    ...(written.length ? [['Integrity (SHA-256)', path.join(path.dirname(written[0]), 'SHA256SUMS')]] : [])];
  step?.done(`${ui.count(files.length, 'file')} written`); step = null;
  enter(null); clearInterval(heartbeat);
  // The end summary, as the project scan's: results per target, what was assessed, the gate, the files.
  const {targetPath,targetWarningMessage}=require('./artifacts/report-path');
  const systemIds=new Set(systems.map(t=>t.id));
  const appLabels=new Map(systems.flatMap(t=>t.metadata.systemApplications.applications.map(app=>[app.id,app.type+' · '+targetPath(app.root)])));
  ui.section('Results');
  terminal.printSystemTargets({ artifacts: result.artifacts, deps: [...result.resolvedDeps.values()], matches: result.cveMatches, eolResults: result.eolResults || [],
    blockers: publication.blockers, limits: result.warnings.filter(w => reliability.warningKind(w) === 'limit'), name: require('./artifacts/system-report').targetName,
    summary: require('./findings/system-summary').systemSummary(payload), verification: result.verification });
  if (systems.length && opts.allLibs !== false) terminal.heading('Outdated', result.outdatedResults?.length || 0, chalk.dim('direct dependencies and CMS extensions with a newer version'));
  // A limit of the input or of the sources is information on what was assessed, not an alert.
  // A target is named as the results name it ("nginx:1.24.0 (linux/arm64/v8)"), never by its internal identifier.
  const targetLabels = new Map(result.artifacts.map(a => [a.id, require('./artifacts/system-report').targetName(a) + (a.metadata?.platform ? ` (${require('./images/registry').formatPlatform(a.metadata.platform)})` : '')]));
  terminal.printScanWarnings(result.warnings, { systemIds, label: id => targetLabels.get(id) || id,
    message: w => systemIds.has(w.artifactTargetId) ? targetWarningMessage(w,targetPath,appLabels.get(w.applicationId)) : w.message });
  terminal.printVerification(result.verification, opts.lang);
  const {SYSTEM_NOTICE} = require('./reports/notices');
  ui.info(chalk.dim(SYSTEM_NOTICE[opts.lang] || SYSTEM_NOTICE.en));
  if (gate.failed || malicious) {
    ui.section('Gate');
    if (malicious) console.log(chalk.red.bold(`✗ ${ui.count(result.cveMatches.filter(m=>m.malicious && !m.suppressed).length, 'known malicious package')} detected: always blocks`));
    if (gate.failed) console.log(chalk.red(`✗ --fail-on ${opts.failOn}: ${gate.reason}`));
  }
  terminal.printOutput(files);
  console.log();
  if (gaps.length) console.error(`--fail-on eol: the end of life of ${[...new Set(gaps.map(g => g.target))].length} target(s) could not be established; the gate cannot pass.`);
  if (verificationOutcome.exit2) console.error(chalk.yellow(require('./freshness/outcome').exitLine(verificationOutcome, opts.lang)));
  return { ...result, written, exitCode };
  } catch (error) { failStep(error); throw error; }
  finally { clearInterval(heartbeat); }
  } finally { setup.restore(); }
}

module.exports = { run, makeCommand, inventoryDataSources, describeInput, REPORTS };
