'use strict';

const fs = require('node:fs');
const path = require('node:path');
const {Command} = require('commander');
const {inventoryTarget, writeSnapshot} = require('./artifacts/scan');
const {openArtifact} = require('./artifacts');
const {withLiveRegistry,liveSystemDrive,contains} = require('./system-inventory/windows/live');
const {windowsTree} = require('./inventory/windows-walk');
const {discoverImageReferences, bindImageDefinitions} = require('./images/references');

// A regular SQLite read-only connection can create WAL shared-memory files.
// Immutable mode cannot consult outstanding journals, so report those as incomplete.
function openRpmSqlite(file) {
  for (const suffix of ['-wal', '-journal']) {
    if (fs.statSync(file + suffix, {throwIfNoEntry:false})?.size > 0)
      throw Error('RPM database has an outstanding journal; use a consistent snapshot');
  }
  return require('./cache/sqlite-driver').openSqlite(file, {readonly:true, immutable:true});
}

// Kernel and virtual filesystems expose files whose read blocks forever (/proc/kmsg,
// debugfs event streams); network and user-space mounts are not this system's own content.
const SKIPPED_MOUNT_TYPES = /^(?:proc|sysfs|devtmpfs|devpts|cgroup2?|securityfs|debugfs|tracefs|autofs|overlay|nsfs|mqueue|fusectl|rpc_pipefs|bpf|pstore|configfs|hugetlbfs|binfmt_misc|efivarfs|selinuxfs|nfs4?|nfsd|cifs|smb3?|9p|ceph|glusterfs|lustre|afs|fuse(?:\.\S+)?) /;
function hostExclusions(root, extra = []) {
  const excluded = new Set(['proc', 'sys', 'dev', 'run', 'var/lib/docker', 'var/lib/containerd', 'var/lib/containers/storage']
    .map(p => path.join(root, p)));
  // --exclude-path: absolute, or relative to the collected root.
  for (const p of extra || []) excluded.add(path.isAbsolute(p) ? path.resolve(p) : path.resolve(root, p));
  if (process.platform === 'linux') {
    // Also prune bind-mounted virtual filesystems and nested overlay mounts.
    const mountInfo = fs.readFileSync('/proc/self/mountinfo', 'utf8');
    for (const line of mountInfo.split('\n')) {
      const [mount, info] = line.split(' - ');
      if (!info || !SKIPPED_MOUNT_TYPES.test(info)) continue;
      const dir = mount.split(' ')[4].replace(/\\([0-7]{3})/g, (_, n) => String.fromCharCode(parseInt(n, 8)));
      if (dir !== root && !path.relative(root, dir).startsWith('..')) excluded.add(dir);
    }
  }
  return excluded;
}

const lockParsers = {
  'composer.lock': ['composer', file => require('./codecs/composer/parse').parseComposerLock(file)],
  'Gemfile.lock': ['ruby', file => require('./codecs/ruby/parse').parseGemfileLockFile(file)],
  'poetry.lock': ['pypi', file => require('./codecs/pypi/parse').parsePoetryLock(file)],
  'uv.lock': ['pypi', file => require('./codecs/pypi/parse').parseUvLock(file)],
  'pdm.lock': ['pypi', file => require('./codecs/pypi/parse').parsePdmLock(file)],
  'Pipfile.lock': ['pypi', file => require('./codecs/pypi/parse').parsePipfileLock(file)],
  'gradle.lockfile': ['maven', file => require('./codecs/gradle/parse').parseGradleLockfile(fs.readFileSync(file,'utf8'))],
  'packages.lock.json': ['nuget', file => require('./codecs/nuget/parse').parsePackagesLockJson(file)],
};
// The lockfiles whose failures have one contract, whoever collects them (lib/codecs/npm/lockfile.js).
const npmLocks = new Set(require('./codecs/npm/lockfile').LOCK_NAMES);
const regularFile = file => { try { return fs.lstatSync(file).isFile(); } catch { return false; } };
const MAX_LOCK = 64 * 1024 * 1024;
/** The project of a lockfile, its workspace members included: what it declares and no lockfile holds (lib/codecs/npm/collect.js). */
function npmProject(dir, skipDir) {
  const npm = require('./codecs/npm/collect'), seen = new Map();
  const once = read => file => { if (!seen.has(file)) seen.set(file, read(file)); return seen.get(file); };
  const readLock = once(file => require('./codecs/npm/lockfile').readLockfile(file, {maxBytes:MAX_LOCK, skipDir})), parseManifest = once(file => { try { return require('./codecs/npm/parse').parsePackageJson(file); } catch { return null; } });
  let groups, alone, outdated;
  try { groups = npm.projectGroups(dir, readLock, parseManifest, skipDir); ({alone, outdated} = npm.lockCoverage(groups, readLock, parseManifest, skipDir)); }
  // What the lockfiles hold is still collected, and the rest of the machine.
  catch (error) { return {ignored:file => path.basename(file) === 'package-lock.json' && regularFile(path.join(dir, 'npm-shrinkwrap.json')), readLock, pins:[], notes:[], failure:error.message}; }
  const behind = outdated.filter(o => o.group === groups[0]);
  const declared = [...alone.flatMap(a => a.declared), ...behind.flatMap(o => o.missing)];
  // npm reads npm-shrinkwrap.json and ignores the package-lock.json beside it.
  return {ignored:file => path.basename(file) === 'package-lock.json' && groups.length > 0 && groups[0].packageLock !== file, readLock, pins:npm.exactPins(declared).pins,
    notes:[...alone.flatMap(a => npm.aloneWarnings(a.group, a.declared, parseManifest)), ...behind.flatMap(o => npm.outdatedWarnings(o, parseManifest))]};
}
const projectManifests = new Set(['package.json','composer.json','pyproject.toml','pom.xml','go.mod',
  'Gemfile','build.gradle','build.gradle.kts','Pipfile','requirements.txt']);

// An inventory leaves the machine: neither the account nor the parameters of an address do.
const withoutCredentials = address => String(address).replace(/\/\/[^/@\s]*@/, '//').replace(/[?].*$/, '');
const progress = { files: 0, last: '' };
async function collectTarget(target, options) {
  const warnings = [], descriptors = [], certificateFiles = [], npmProjects = new Map();
  let incomplete = false, count = 0;
  const result = await inventoryTarget(target, {...options, openRpmSqlite, redactParseErrors:true, async onInventoryFile(file, name, deps) {
    progress.files++; progress.last = path.dirname(file);
    if (require('./certs/sniff').isCandidate(name)) certificateFiles.push(file);
    const isLock = npmLocks.has(name) || Object.hasOwn(lockParsers, name);
    if (!isLock && name !== 'bun.lockb' && !projectManifests.has(name) && !/\.(?:cs|fs|vb)proj$/i.test(name)) return;
    const relative = path.relative(target.root, file).split(path.sep).join('/');
    if (!require('./artifacts/component-scope').isSystemProjectPath(relative)) return;
    descriptors.push(relative);
    const beside = name => regularFile(path.join(path.dirname(file), name));
    if (name === 'bun.lockb' && ![...npmLocks].some(beside)) warnings.push({type:'no-lockfile', ecosystem:'npm', capability:'inventory', manifestPath:relative,
      message:relative + ': ' + require('./codecs/npm/collect').CONVERT_BUN});
    if (!isLock) return;
    const add = (ecosystem, item, manifestPath) => {
      const version = require('./inventory/deps-descriptor').cleanVersion(ecosystem === 'npm'
        ? require('./codecs/npm/parse').normaliseNpmVersion(item.version) : item.version);
      if (!version || !item.name) { incomplete = true; return; }
      const dep = require('./inventory/dep-record').makeDepRecord({
        ecosystem, namespace:item.vendor || item.group, name:ecosystem === 'composer' ? item.pkg : item.name,
        version, isDev:item.isDev, scope:item.scope, provenance:'lockfile', manifestPath,
      });
      // A copy from elsewhere than the registry (a Git host, a local file): what is published under its name there is another one.
      if (ecosystem === 'npm' && (item.sources || [item]).every(require('./findings/malware').outsideRegistry)) dep.resolved = withoutCredentials(item.resolved);
      if (item.managerRelations?.length === 1) dep.managerRelation = item.managerRelations[0];
      else if (ecosystem === 'npm' && Object.hasOwn(item,'depth'))
        dep.managerRelation = item.depth === 0 ? 'direct' : item.depth > 0 ? 'transitive' : 'unknown';
      dep.coordKey = JSON.stringify(['lockfile', manifestPath, dep.ecosystem, dep.namespace, dep.name, version, dep.isDev]);
      // Several copies of one version make one record: from elsewhere only when they all are.
      if (!deps.has(dep.coordKey)) count++;
      else if (!deps.get(dep.coordKey).resolved) delete dep.resolved;
      deps.set(dep.coordKey, dep);
    };
    if (npmLocks.has(name)) {
      const dir = path.dirname(file), within = p => path.relative(target.root, p).split(path.sep).join('/');
      const first = !npmProjects.has(dir);
      // What the collection leaves out is not read either as a member of a workspace.
      if (first) npmProjects.set(dir, npmProject(dir, p => options.skipInventoryDir?.(p) || !require('./artifacts/component-scope').isSystemProjectPath(within(p))));
      const project = npmProjects.get(dir), read = project.ignored(file) ? null : project.readLock(file);
      if (!read) return;
      for (const item of read.lock?.deps || []) add('npm', item, relative);
      // Once per directory, whatever the number of its lockfiles.
      if (first) {
        for (const pin of project.pins) add('npm', pin, within(pin.manifestPath));
        if (project.failure) {
          incomplete = true;
          warnings.push({type:'parse-error', capability:'inventory', manifestPath:relative, message:relative + ': not compared with package.json: ' + project.failure});
        }
        for (const note of project.notes) warnings.push({...note, capability:'inventory', manifestPath:within(note.manifestPath)});
      }
      if (!read.problem) return;
      incomplete = true;
      warnings.push({type:'parse-error', capability:'inventory', manifestPath:relative,
        message:require('./codecs/npm/lockfile').problemMessage(relative, read)});
      return;
    }
    try {
      if (fs.statSync(file).size > MAX_LOCK) throw Error('lockfile exceeds size limit');
      const [ecosystem, parse] = lockParsers[name];
      for (const item of (await parse(file)).deps) add(ecosystem, item, relative);
    } catch (error) {
      incomplete = true;
      // Parser errors can quote source lines. Return only a bounded category.
      const cause = error.code === 'EACCES' ? 'permission denied' :
        error.message === 'lockfile exceeds size limit' ? 'file exceeds 64 MiB' :
        /JSON/.test(error.message) ? 'invalid JSON' : 'unrecognized lockfile contents';
      warnings.push({type:'dependency-coverage', capability:'inventory', manifestPath:relative,
        message:'Could not inventory lockfile (' + cause + '): ' + relative});
    }
  }});
  if (options.livePolicy) {
    const registry=target.metadata.windowsCollection.registry, policy=options.livePolicy;
    const reason=registry.reason;
    result.coverage.push({artifactTargetId:result.id,capability:'inventory',collector:'windows-live-registry',
      execution:registry.status==='complete'?'completed':'partial',result:reason?'indeterminate':'inventoried',...(reason?{reason}:{})});
    // Identity already reports a missing SOFTWARE export. Avoid repeating that message.
    if(reason && !result.warnings.some(w=>w.message.includes(reason))) result.warnings.push({type:'dependency-coverage',capability:'inventory',message:reason});
    const skipped=policy.counts.reparse+policy.counts.cloud+policy.counts.unreadable+policy.counts.limits;
    const walkReason=`Live Windows walk: ${policy.counts.reparse} reparse points, ${policy.counts.cloud} cloud paths skipped, ${policy.counts.unreadable} unreadable paths, ${policy.counts.limits} limit gaps.`;
    result.coverage.push({artifactTargetId:result.id,capability:'inventory',collector:'windows-live-walk',
      execution:skipped?'partial':'completed',result:skipped?'indeterminate':'inventoried',count:policy.counts.entries,...(skipped?{reason:walkReason}:{})});
    result.warnings.push(...policy.warnings);
    if(skipped)result.warnings.push({type:'dependency-coverage',capability:'inventory',message:walkReason});
  }
  result.metadata.projectDescriptors = descriptors.sort();
  await require('./artifacts/system-apps').inventoryApplications(target.root, result, descriptors, options.skipInventoryDir);
  const projectRoots = new Set(result.metadata.systemApplications.applications.map(app=>app.root));
  const certs = [], failures = [];
  for (const file of certificateFiles) {
    const relative = path.relative(target.root,file).split(path.sep).join('/');
    if (!require('./artifacts/component-scope').isSystemProjectPath(relative)) continue;
    let dir = path.posix.dirname(relative);
    while (dir !== '.' && !projectRoots.has(dir)) dir = path.posix.dirname(dir);
    if (!projectRoots.has(dir)) continue;
    try { certs.push(...require('./certs/scan').inspectCertificateFile(file,path.basename(file),relative)); }
    catch { failures.push(relative); }
  }
  result.metadata.projectCertificates = certs;
  result.coverage.push({artifactTargetId:result.id,capability:'inventory',collector:'project-certificates',
    execution:failures.length ? 'partial' : 'completed',result:'inventoried',count:certs.length,
    ...(failures.length ? {reason:failures.length+' unreadable certificate/key candidate(s)'} : {})});
  result.warnings = require('./artifacts/access-warnings').foldAccessWarnings([...result.warnings, ...warnings]);
  result.coverage.push({artifactTargetId:result.id, capability:'inventory', collector:'project-lockfiles',
    execution:incomplete ? 'partial' : 'completed', result:incomplete ? 'indeterminate' : 'inventoried', count});
  return result;
}

function defaultInput(options = {}) {
  return (options.platform || process.platform) === 'win32'
    ? path.win32.parse(options.systemRoot || process.env.SystemRoot || '').root || (()=>{throw Error('Windows SystemRoot is unavailable');})()
    : '/';
}

async function withLiveWindowsTarget(target, options, collect) {
  const root = target.root;
  const roots = [...new Set(['Program Files','Program Files (x86)','ProgramData',
    ...(options.includeUsers ? ['Users'] : []), ...(options.root || []), ...(options.projects ? [path.resolve(options.projects)] : [])]
    .map(p=>path.resolve(root,p)))];
  if (roots.some(p=>!contains(root,p))) throw Error('Live Windows roots must be on the system volume');
  const systemRoot = options.systemRoot || process.env.SystemRoot;
  const systemDirectory = path.win32.relative(path.win32.parse(systemRoot).root,systemRoot);
  // Runtime code/assets remain readable while inspected content is guarded. The
  // collector installation itself is excluded from discovery.
  // The standalone executable is one file (its __dirname names the build machine): that file is the installation.
  const compiled = require('./watch/runner').isCompiled();
  const runtimePaths = compiled ? [process.execPath] : [path.resolve(__dirname,'..')];
  const modules=path.join(__dirname,'../node_modules');
  if(!compiled && fs.existsSync(modules))runtimePaths.push(fs.realpathSync(modules));
  const excluded = [...runtimePaths,...hostExclusions(root,options.excludePath),path.join(root,...systemDirectory.split('\\')),
    ...(options.output ? [path.resolve(options.output)] : []),
    ...(options.image || []).map(p=>path.resolve(p)).filter(p=>fs.statSync(p,{throwIfNoEntry:false})?.isDirectory())];
  return withLiveRegistry({...options,inspectedPaths:roots}, async evidence=>{
    let policy;
    try { policy=await windowsTree(root,{...options,roots,excluded}); }
    catch {
      policy=await windowsTree(root,{roots,excluded,enumerate:async()=>[]});
      policy.counts.unreadable++;
      policy.warnings.push({type:'dependency-coverage',capability:'inventory',message:'Live Windows filesystem attributes unavailable; file collection was skipped.'});
    }
    policy.runtimePaths = runtimePaths;
    policy.trustedFiles = new Set(evidence.windowsRegistry.layers.flatMap(layer=>Object.values(layer.fullHives)));
    target.windowsRegistry=evidence.windowsRegistry;
    target.metadata.windowsCollection={registry:evidence.metadata,
      roots:roots.map(p=>path.relative(root,p).split(path.sep).join('/')),walk:policy.counts};
    try {
      return await policy.run(()=>collect({skipInventoryDir:dir=>excluded.some(p=>contains(p,dir)),livePolicy:policy}));
    } finally { delete target.windowsRegistry; }
  });
}

async function run(args, runtime = {}) {
  const command = new Command('vigievuln system collect')
    .description('Collect a local filesystem, and optionally local images, into a portable inventory that system scan assesses on the auditor\'s machine.')
    .argument('[input]', 'system filesystem root, local Docker/OCI archive or VM disk')
    .option('--adb [serial]', 'collect Android metadata from an existing loopback ADB server (user 0)')
    .option('--include-users', 'include user profiles and export loaded user registry hives on live Windows')
    .option('--root <path...>', 'additional application directories on the live Windows system volume')
    .option('--images', 'inspect locally available images declared by the collected projects')
    .requiredOption('-o, --output <file>', 'inventory file to write (JSON)')
    .option('--docker', 'collect every image in the local Docker Engine cache')
    .option('--docker-socket <path>', 'Docker Engine Unix socket', '/var/run/docker.sock')
    .option('--image <path...>', 'additional local image archives, OCI layouts or extracted directories')
    .option('--projects <directory>', 'limit Dockerfile and YAML image declaration discovery to this directory')
    .option('--exclude-path <path...>', 'directories to leave out, absolute or relative to the collected root (the collection kit itself, a data volume)');
  command.parse(args, {from:'user'});
  const opts = command.opts();
  // The header, steps and end summary of the scans, at the scale of a collection. Nothing here
  // reaches the network: the collection reads local files (and an ADB server on loopback).
  const ui = require('./ui'), chalk = require('chalk'), terminal = require('./reports/terminal');
  const header = (kind,label) => {
    ui.banner(require('../package.json').version);
    ui.kv('collect', chalk.white(kind) + '  ' + chalk.dim(label));
    const extra = [opts.docker ? 'every image of the local Docker Engine' : opts.images ? 'local images the projects declare' : null,
      opts.image?.length ? ui.count(opts.image.length, 'image archive or layout', 'image archives or layouts') : null].filter(Boolean);
    if (extra.length) ui.kv('images', chalk.white(extra.join(' · ')));
    if (opts.excludePath?.length) ui.kv('exclude', chalk.white(opts.excludePath.join(chalk.dim(', '))));
    ui.kv('mode', chalk.white('offline') + chalk.dim(' — local files only; assess the inventory with system scan'));
    ui.section('Collection');
  };
  const summary = (all, output, partial) => {
    ui.section('Results');
    for (const target of all) {
      console.log('\n  ' + chalk.bold.white(require('./artifacts/system-report').targetName(target)) + chalk.dim(`  ${terminal.targetKind(target)}`));
      const row = (label, value) => console.log('    ' + chalk.dim(String(label).padEnd(12)) + ' ' + value);
      const d = target.distribution;
      row('system', d ? chalk.white((d.name || d.id) + (d.versionId && !String(d.name || '').includes(d.versionId) ? ` (${d.versionId})` : '')) : chalk.dim('not identified'));
      const deps = target.deps || [];
      row('components', chalk.white(String(deps.length || target.packages?.length || 0)) + (deps.length ? chalk.dim(' — ') + terminal.componentCounts(deps) : ''));
      const warnings = target.warnings || [];
      row('warnings', warnings.length ? chalk.yellow(String(warnings.length)) + (partial ? chalk.dim(' (listed at the end)') : '') : chalk.green('0'));
      if (!partial) for (const w of warnings.slice(0, 5)) console.log('    ' + ' '.repeat(13) + chalk.dim('· ' + String(w.message).replace(/\s+/g, ' ').slice(0, 110)));
      if (!partial && warnings.length > 5) console.log('    ' + ' '.repeat(13) + chalk.dim(`· …and ${warnings.length - 5} more in the inventory`));
    }
    ui.section('Output');
    ui.ok(`Inventory → ${chalk.white(output)}` + chalk.dim(` (${ui.count(all.length, 'target')})`));
  };
  if(opts.adb!==undefined){
    if(opts.adb==='')throw Error('Invalid empty ADB serial');
    if(command.args.length||opts.includeUsers||opts.root||opts.images||opts.docker||opts.image||opts.projects||opts.excludePath||command.getOptionValueSource('dockerSocket')==='cli')
      throw Error('--adb cannot be combined with a filesystem input or other collection modes');
    header('Android device', `ADB${opts.adb === true ? '' : ' serial ' + opts.adb}, user 0`);
    const step = new ui.Progress(1).start('Collection');
    let target;
    try { target=await require('./system-inventory/collect').collectSystemInventory(null,{adb:opts.adb,transport:runtime.adbTransport}); }
    catch (error) { step.fail(error.message.split('\n')[0]); throw error; }
    const output=path.resolve(opts.output);
    await writeSnapshot(output,[target],{compact:true,validate:true});
    step.done('1 target · coverage gaps retained');
    summary([{kind:'android',metadata:{},...target}], output, false);
    console.log();
    return;
  }
  const input = fs.realpathSync(command.args[0] || defaultInput(runtime)), output = path.resolve(opts.output);
  const described = terminal.describeLocalInput(input);
  header(described.kind, described.label);
  const step = new ui.Progress(1).start('Collection');
  // A terminal sees the files examined live; a log gets nothing until the step ends.
  const live = ui.isTTY ? setInterval(() => step.phase('examining', ui.count(progress.files, 'file')), 250) : null;
  live?.unref();
  // A collection that runs for more than 30 s says so on stderr, so a caller can tell a
  // long inventory from a hung one.
  const startedAt = Date.now();
  const heartbeat = setInterval(() => ui.networkNotice(`· collecting: ${Math.round((Date.now() - startedAt) / 1000)} s, ${ui.count(progress.files, 'file')} examined${progress.last ? ', in ' + progress.last : ''}`), 30000);
  heartbeat.unref();
  const stop = () => { clearInterval(heartbeat); if (live) clearInterval(live); };
  try {
  const images = [...new Set((opts.image || []).map(p => path.resolve(p)))];
  const existing = fs.statSync(output, {throwIfNoEntry:false});
  if (existing && (!existing.isFile() || [input,...images].some(p => require('./artifacts/same-file').sameExistingFile(p,output)))) throw Error('output must be a separate inventory file');

  const targets = new Map(), references = [];
  let partial = false;
  async function addInput(file, source, primary, engineImage) {
    const directory = fs.statSync(file).isDirectory();
    const disk = require('./artifacts/disk'), image = disk.opens(file);
    const plain = directory && !image && !fs.existsSync(path.join(file,'oci-layout'));
    const opened = plain ? {targets:[{root:fs.realpathSync(file),kind:'rootfs',metadata:{format:'directory',source}}],cleanup() {}}
      : image ? await disk.openDisk(file) : await openArtifact(file);
    try {
      for (const target of opened.targets) {
        if (target.id && targets.has(target.id)) {
          const meta=targets.get(target.id).metadata;
          (meta.localSources ||= []).push(source);
          if (engineImage) meta.localDocker=engineImage;
          continue;
        }
        const collect = async (liveOptions = {}) => {
          const excluded=hostExclusions(target.root, opts.excludePath);
          if (plain && primary) for (const image of images) {
            if (fs.statSync(image,{throwIfNoEntry:false})?.isDirectory()) excluded.add(fs.realpathSync(image));
          }
          const skipInventoryDir = liveOptions.skipInventoryDir || (dir => excluded.has(dir));
          const inventory=primary
            ? await collectTarget(target,{...liveOptions,source,systemSource:[source,target.metadata.partition],skipInventoryDir})
            : await inventoryTarget(target,{source,openRpmSqlite,redactParseErrors:true,skipInventoryDir});
          if (target.metadata.diskFormat && target.metadata.warnings.length) partial = true;
          targets.set(inventory.id,inventory);
          inventory.metadata.localSources=[source];
          if(primary && plain && fs.realpathSync(target.root)==='/')inventory.metadata.hostname=require('node:os').hostname();
          if (engineImage) inventory.metadata.localDocker=engineImage;
          if (!primary) return;
          inventory.metadata.inspectLocalImages = Boolean(opts.images || opts.docker || images.length);
          let projects=target.root;
          if (opts.projects) {
            projects=fs.realpathSync(plain ? opts.projects : path.join(target.root,opts.projects));
            const relative=path.relative(target.root,projects);
            if (relative==='..' || relative.startsWith('..'+path.sep) || !fs.statSync(projects).isDirectory())
              throw Error('--projects must be a directory within the collected root');
          }
          const prefix=path.relative(target.root,projects);
          const skipSystemDir=require('./artifacts/component-scope').systemDirectoryExclusion(target.root,inventory.metadata.systemDirectories,skipInventoryDir);
          const discovery=skipSystemDir(projects) ? {references:[],warnings:[]} : discoverImageReferences(projects,{
            skipInventoryDir:dir=>skipSystemDir(dir) || !require('./artifacts/component-scope').isSystemProjectPath(path.relative(target.root,dir)),
            deploymentYamlOnly:true, redactParseErrors:true
          });
          for (const ref of discovery.references) references.push({...ref, id:inventory.id+'/'+ref.id,
            declaredInTargetId:inventory.id, path:path.join(prefix,ref.path).split(path.sep).join('/')});
          inventory.metadata.excludedDirectories=[...(liveOptions.livePolicy?.excluded || excluded)].map(dir=>path.relative(target.root,dir)).sort();
          inventory.metadata.definitionDiscovery={source:prefix || '.',status:discovery.warnings.length?'incomplete':'no-match'};
          inventory.warnings = require('./artifacts/access-warnings').foldAccessWarnings([...inventory.warnings, ...discovery.warnings.map(w=>({...w,capability:'inventory'}))]);
        };
        if (primary && plain && (runtime.liveSystemDrive || liveSystemDrive)(target.root,runtime)) {
          await withLiveWindowsTarget(target,{...opts,...runtime,output},collect);
          const inventory=[...targets.values()].at(-1);
          const gaps=inventory.coverage.filter(c=>['windows-live-registry','windows-live-walk'].includes(c.collector) && c.execution==='partial');
          if(gaps.length) { partial=true; }
        } else await collect();
      }
    } finally {await opened.cleanup();}
  }
  await addInput(input,input,true);
  const host=targets.values().next().value;
  let missingImage=false;
  function failed(source,error) {
    partial=true;
    missingImage=true;
    host.warnings.push({type:'dependency-coverage',capability:'inventory',message:source+': '+error.message});
  }
  for (const image of images) {
    try {await addInput(image,image,false);} catch(error) {failed(image,error);}
  }
  function normalized(ref) {
    try {
      const {registry,repository,reference}=require('./images/registry').parseReference(ref);
      return JSON.stringify([registry,repository,reference]);
    } catch {return null;}
  }
  function localNames() {
    const result=new Map();
    for (const target of targets.values()) {
      const meta=target.metadata;
      for (const ref of [...(meta.tags || []),...(meta.localDocker?.tags || []),...(meta.localDocker?.repoDigests || [])]) {
        const key=normalized(ref);
        if (!key) continue;
        if (!result.has(key)) result.set(key,new Set());
        result.get(key).add(target.id);
      }
    }
    return result;
  }
  const known=localNames();
  const wanted=new Set(references.filter(r=>!r.unresolved?.length).map(r=>normalized(r.reference)).filter(k=>k && !known.has(k)));
  if (opts.docker || (opts.images && wanted.size)) {
    const selected=image=>opts.docker || [...(image.RepoTags || []),...(image.RepoDigests || [])].some(r=>wanted.has(normalized(r)));
    try {await require('./images/local-docker').collectImages(opts.dockerSocket,(f,s,m)=>addInput(f,s,false,m),failed,selected);}
    catch(error) {failed('Local Docker Engine',error);}
  }
  const all=[...targets.values()], names=localNames();
  for (const ref of references) ref.localImageCandidates=[...(names.get(normalized(ref.reference)) || [])];
  const declarations=bindImageDefinitions(all,references);
  for (const target of all) {
    const owned=declarations.filter(ref=>ref.declaredInTargetId===target.id);
    if (owned.length) target.metadata.declarations=owned;
    else delete target.metadata.declarations;
    if (target.metadata.definitions?.length && target.metadata.definitionDiscovery?.status!=='incomplete')
      target.metadata.definitionDiscovery={...target.metadata.definitionDiscovery,status:'matched'};
    if (opts.images) for (const ref of owned) {
      if (!ref.boundArtifactIds.length && !ref.localImageCandidates.length)
        failed(ref.path,Error('Declared image unavailable locally: '+ref.declared));
    }
  }
  if (missingImage) host.coverage.push({artifactTargetId:host.id,capability:'inventory',collector:'local-images',execution:'partial',result:'indeterminate'});
  // Paths the collection could not read (not run as root): their content is missing, the collection is partial (docs/IMAGES.md).
  if (all.some(target=>(target.warnings || []).some(w=>w?.reason==='permission-denied' || ['EACCES','EPERM'].includes(w?.code) || /\b(?:EACCES|EPERM)\b/.test(String(w?.message || ''))))) partial=true;
  await writeSnapshot(output, all, {compact:true, validate:true});
  stop();
  step.done(`${ui.count(all.length, 'target')} · ${ui.count(progress.files, 'file')} examined` + (partial ? ' · partial' : ''));
  summary(all, output, partial);
  const filename = './' + path.basename(output);
  const argument = /^[a-zA-Z0-9_./-]+$/.test(filename) ? filename : "'" + filename.replaceAll("'", "'\\''") + "'";
  ui.info('On the auditor machine: ' + chalk.white('vigievuln system scan ' + argument + ' --report-output ./report'));
  console.log();
  // Last, on stderr: what made the collection partial (a watch keeps the end of this log as the reason).
  // Only what made it partial: the notes (a JAR without coordinates, a version not declared) stay in the inventory.
  if (partial) {for (const w of host.warnings.filter(w=>!require('./scan/diagnostics').isInformational(w))) console.error(w.message); process.exitCode = 2;}
  } catch (error) { stop(); step.fail(error.message.split('\n')[0]); throw error; }
}
async function collectSystemTarget(target,options={}) {
 const excluded=hostExclusions(target.root,options.excludePath);
 return collectTarget(target,{...options,systemSource:[options.source||target.metadata.source,target.metadata.partition],skipInventoryDir:dir=>excluded.has(dir)});
}
module.exports = {run,collectSystemTarget,defaultInput,withLiveWindowsTarget,openRpmSqlite};
