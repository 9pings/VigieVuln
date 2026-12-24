#!/usr/bin/env node
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { parseArgs } = require('node:util');
const { ROOT, REPO, mkdir, write, json, digest, execute, bytes, ephemeralCleanup, pruneRuns, setDeadline, withoutDocuments, attachDocuments } = require('./core');
const acquisition = require('./acquire');
const runners = require('./runners');
const { normalize } = require('./normalize');
const { render } = require('./report');
const { recordOutput, optionalJson, readRegular, writeRegular } = require('./container');
const { repin, corpusFiles } = require('./repin');
const { runDirectory } = require('./baseline');
let activeRunDir;

function loadAdjudication(file = path.join(ROOT, 'adjudication.json')) {
  if (!fs.existsSync(file)) write(file, json(path.join(__dirname, 'adjudication.json')));
  const record = json(file);
  if (!record.verdicts || typeof record.verdicts !== 'object' || Array.isArray(record.verdicts) || record.decisions) {
    throw Error('Adjudication must use verdicts; migrate decisions explicitly before running');
  }
  return record;
}

function selection(text, choices, label) {
  const values = text ? text.split(',') : choices;
  if (!values.length || values.some(v => !choices.includes(v))) throw Error(`Invalid ${label}; choose from ${choices.join(',')}`);
  return [...new Set(values)];
}
function validate(corpus) {
  const ids = new Set(); let ceiling = 0;
  for (const input of corpus.inputs) {
    if (!/^[a-z0-9-]+$/.test(input.id) || ids.has(input.id)) throw Error('Invalid or duplicate input ID');
    ids.add(input.id);
    if (input.pin !== undefined && input.pin !== 'fixed') throw Error(`Invalid pin policy: ${input.id}`);
    if (input.expect !== undefined) {
      if (!input.expect || typeof input.expect !== 'object' || Array.isArray(input.expect)) throw Error(`Invalid expectations: ${input.id}`);
      for (const [key, value] of Object.entries(input.expect)) {
        if (key === 'incomplete' ? typeof value !== 'boolean' : !['components', 'findings'].includes(key) || !Number.isInteger(value) || value < 0) throw Error(`Invalid expectation: ${input.id}/${key}`);
      }
    }
    if (!input.originUrl.startsWith('https://') || !input.licence || !input.why) throw Error(`Missing provenance: ${input.id}`);
    if (input.kind === 'source') {
      if (!/^[a-f0-9]{40}$/.test(input.commit)) throw Error(`Unpinned source: ${input.id}`);
      if (!/^[\w.-]+\/[\w.-]+$/.test(input.repository)) throw Error('Invalid GitHub repository');
      if (input.subdir) acquisition.safePath(input.subdir);
      for (const file of Object.keys(input.overlay || {})) acquisition.safePath(file);
      ceiling += input.downloadCeilingBytes;
    } else if (input.kind === 'image') {
      if (!/^sha256:[a-f0-9]{64}$/.test(input.digest)) throw Error(`Unpinned image: ${input.id}`);
      ceiling += input.sizeBytes;
    } else if (input.kind === 'file') {
      acquisition.validateFile(input);
      ceiling += input.downloadCeilingBytes;
    } else throw Error('Unknown input kind');
  }
  if (!(ceiling > 0 && ceiling < 40_000_000_000)) throw Error('Corpus acquisition ceiling exceeds 40 GB');
  // The perimeter: every input names rows that exist, and the result says which rows lack inputs.
  const perimeter = json(path.join(__dirname, 'perimeter.json')), known = new Set(perimeter.rows.map(r => r.id));
  for (const input of corpus.inputs) {
    if (!Array.isArray(input.covers) || !input.covers.length || input.covers.some(id => !known.has(id))) throw Error(`Unknown or missing perimeter rows: ${input.id}`);
  }
  const rows = perimeter.rows.map(row => ({ id: row.id, minimum: row.minimum, inputs: corpus.inputs.filter(i => i.covers.includes(row.id)).map(i => i.id) }));
  return { inputs: ids.size, downloadCeilingBytes: ceiling, perimeterRows: rows.length,
    belowMinimum: rows.filter(r => r.inputs.length < r.minimum).map(r => `${r.id} ${r.inputs.length}/${r.minimum}`) };
}
// The corpus is corpus.json plus one file per family under corpus.d/, so that families are maintained separately.
function loadCorpus() {
  const files = corpusFiles(), corpus = json(files[0]);
  for (const file of files.slice(1)) {
    const extra = json(file);
    if (!Array.isArray(extra.inputs)) throw Error(`${file}: inputs must be a list`);
    corpus.inputs.push(...extra.inputs);
  }
  return corpus;
}

async function aliasRecords(results, { reuse, deadline, limit, online }) {
  const dir = mkdir(path.join(ROOT, 'aliases'));
  const identifiers = [...new Set(results.flatMap(r => r.normalized?.findings.flatMap(f => [f.identifier, ...f.aliases]) || []))].sort();
  const records = [], failures = []; let fetched = 0, cached = 0, skipped = 0;
  for (const id of identifiers) {
    if (!/^[A-Za-z0-9][A-Za-z0-9:_.-]{1,160}$/.test(id)) { skipped++; continue; }
    const file = path.join(dir, `${digest(id)}.json`);
    if (reuse && fs.existsSync(file)) { const record = json(file); if (record.id === id) { records.push(record); cached++; continue; } }
    if (!online || fetched >= limit || Date.now() >= deadline) { skipped++; continue; }
    fetched++;
    try {
      await acquisition.download(`https://api.osv.dev/v1/vulns/${encodeURIComponent(id)}`, file,
        { maxBytes: 10_000_000, deadline });
      const record = json(file);
      if (record.id !== id) throw Error('OSV returned a different identifier');
      records.push(record);
    } catch (error) { failures.push({ id, error: error.message }); }
  }
  return { records, coverage: { requestedIdentifiers: identifiers.length, fetched, cached, skipped, failures,
    note: 'Aliases are reconciled, and an upstream list naming exactly one CVE pairs its other identifiers with it. OSV related links and textual references are not treated as equivalence.' } };
}

/** A saved run's inputs with the corpus's current expectations, for the inputs whose pin did not change: what the
 *  corpus expects of a scan is a rule of the bench, not a property of the saved run. */
function refreshExpectations(run) {
  const { pin } = require('./baseline'), current = new Map(loadCorpus().inputs.map(i => [i.id, i]));
  const refresh = input => {
    const now = current.get(input.id);
    if (!now || pin(now) !== pin(input)) return input;
    const { expect: _old, ...rest } = input;
    return now.expect === undefined ? rest : { ...rest, expect: now.expect };
  };
  return { ...run, inputs: run.inputs.map(refresh), ...(run.corpusInputs ? { corpusInputs: run.corpusInputs.map(refresh) } : {}) };
}
/** The directory of a new run made from a saved one without the selected scans (--rescan RUN --inputs … --tools … --modes …). */
function rescanCopy(fromDir, values) {
  const from = json(path.join(fromDir, 'run.json'));
  const pick = (value, all, label) => value ? selection(value, all, label) : all;
  const inputs = pick(values.inputs, from.inputs.map(i => i.id), 'inputs'), tools = pick(values.tools, from.tools, 'tools'), modes = pick(values.modes, from.modes, 'modes');
  const id = new Date().toISOString().replace(/[:.]/g, '-') + '-' + process.pid, dir = path.join(ROOT, 'runs', id);
  const scans = [];
  for (const input of inputs) for (const mode of modes) for (const tool of tools) scans.push({ input, mode, tool });
  const dropped = new Set(scans.map(x => path.join(x.input, x.mode, x.tool)));
  // Every file is copied, so the saved run stays as it was: the bench refuses multiply linked files when it reads them.
  const copy = (src, dst, rel) => {
    const stat = fs.lstatSync(src);
    if (stat.isSymbolicLink()) throw Error(`Unexpected link in saved run: ${src}`);
    if (stat.isDirectory()) {
      if (dropped.has(rel)) return;
      fs.mkdirSync(dst, { mode: 0o700 });
      for (const name of fs.readdirSync(src)) copy(path.join(src, name), path.join(dst, name), rel ? path.join(rel, name) : name);
    } else if (path.basename(rel) === 'status.json') {
      // A scan record names its own directory: it now lives in the new run.
      const record = json(src);
      if (typeof record.dir !== 'string' || path.relative(fromDir, record.dir) !== path.dirname(rel)) throw Error(`Unexpected scan directory in ${src}`);
      writeRegular(dst, JSON.stringify({ ...record, dir: path.join(dir, path.dirname(rel)) }, null, 2) + '\n');
    } else fs.copyFileSync(src, dst);
  };
  copy(fromDir, dir, '');
  const run = refreshExpectations(json(path.join(dir, 'run.json')));
  writeRegular(path.join(dir, 'run.json'), JSON.stringify({ ...run, id, derivedFrom: from.id }, null, 2) + '\n');
  return { dir, from: from.id, scans };
}

async function main() {
  activeRunDir = undefined;
  const { values } = parseArgs({ options: {
    inputs: { type: 'string' }, tools: { type: 'string' }, modes: { type: 'string' },
    reuse: { type: 'boolean', default: false }, quick: { type: 'boolean', default: false },
    list: { type: 'boolean' }, validate: { type: 'boolean' }, help: { type: 'boolean' },
    'timeout-seconds': { type: 'string', default: '600' }, 'alias-limit': { type: 'string', default: '200' },
    repin: { type: 'boolean' }, 'as-of': { type: 'string' }, 'dry-run': { type: 'boolean' },
    baseline: { type: 'string' }, 'summary-out': { type: 'string' }, jobs: { type: 'string' }, 'vigievuln-jobs': { type: 'string' }, resume: { type: 'string' }, rescan: { type: 'string' }, ephemeral: { type: 'boolean' }, 'prune-runs': { type: 'string' },
    report: { type: 'string' }, renormalize: { type: 'boolean', default: false },
  } });
  if (values.help) {
    console.log('node tools/bench/run.js [--inputs id,id] [--tools vigievuln,trivy,grype,osv-scanner] [--modes recommended,offline] [--reuse] [--quick] [--timeout-seconds 600] [--alias-limit 200] [--list] [--validate] [--report RUN_ID [--renormalize]] [--baseline RUN_ID] [--resume RUN_ID] [--rescan RUN_ID [--inputs id,id] [--tools …] [--modes …]] [--ephemeral] [--prune-runs N] [--repin [--as-of YYYY-MM-DD] [--dry-run]]\nAll writable state: ' + ROOT);
    return;
  }
  if (values.repin && values['prune-runs'] !== undefined) throw Error('--prune-runs cannot be combined with --repin; prune with a scan or report command');
  const corpus = loadCorpus();
  const validation = validate(corpus);
  if (values.repin) {
    const result = await repin({ inputs: values.inputs?.split(','), asOf: values['as-of'], dryRun: values['dry-run'] });
    console.log(`Pins as of ${result.asOf}${values['dry-run'] ? ' (dry run)' : ''}`);
    console.log('| Input | Old → new | Status |\n| --- | --- | --- |');
    for (const row of result.rows) console.log(`| ${row.input} | ${row.old} → ${row.new} | ${row.status} |`);
    if (result.remaining) console.error(`Rate limit: stopped; ${result.remaining} inputs remain to be done (including the limited request).`);
    process.exitCode = result.failed ? 2 : 0; return;
  }
  if (values['as-of'] || values['dry-run']) throw Error('--as-of and --dry-run require --repin');
  const prune = values['prune-runs'] === undefined ? null : Number(values['prune-runs']);
  if (prune !== null && (!Number.isInteger(prune) || prune < 1)) throw Error('prune-runs must be a positive integer');
  if (values.validate) { console.log(JSON.stringify(validation)); return; }
  if (values.list) { console.log(corpus.inputs.map(i => `${i.id}\t${i.kind}\t${i.quick ? 'quick' : ''}\t${i.why}`).join('\n')); return; }
  if (values.report) {
    const dir = runDirectory(values.report);
    activeRunDir = dir;
    const savedRun = json(path.join(dir, 'run.json'));
    const saved = attachDocuments(dir, json(path.join(dir, 'results.json')));
    // The raw outputs are kept: the comparison can be recomputed with the current normaliser without scanning again.
    if (values.renormalize) {
      for (const record of saved) {
        const output = recordOutput(dir, record);
        const raw = path.join(output, 'raw.json'), inventory = path.join(output, 'inventory.cdx.json');
        const input = savedRun.inputs.find(i => i.id === record.input);
        if (!record.normalized) continue;
        if (!input) throw Error('Saved scan input missing from run');
        record.normalized = normalize(record.tool, require('./container').readJson(raw, require('./container').SCANNER_OUTPUT), optionalJson(inventory, require('./container').SCANNER_OUTPUT), input);
        write(path.join(dir, record.input, record.mode, record.tool, 'normalized.json'), record.normalized);
      }
      write(path.join(dir, 'results.json'), withoutDocuments(saved));
    }
    const report = render(savedRun, saved, json(path.join(dir, 'aliases.json')),
      loadAdjudication(), dir, { ...(values.baseline ? { baseline: values.baseline } : {}), renormalize: values.renormalize });
    process.exitCode = report.verdict.exitCode;
    if (values['summary-out']) writeRegular(path.resolve(values['summary-out']), readRegular(path.join(dir, 'summary.md')));
    if (prune !== null) pruneRuns(prune);
    console.log(path.join(dir, 'report.html')); return;
  }
  if (values.baseline) runDirectory(values.baseline);
  if (values.rescan && values.resume) throw Error('--rescan and --resume are exclusive');
  // A rescan is a new run holding a saved run's scans, except the selected ones, which run again with the current
  // code: the scans a change does not concern keep their results, and run.json names each rescanned scan.
  const rescanned = values.rescan ? rescanCopy(runDirectory(values.rescan), values) : null;
  if (rescanned) { values.inputs = undefined; values.tools = undefined; values.modes = undefined; }
  const resumedDir = rescanned ? rescanned.dir : values.resume ? runDirectory(values.resume) : null;
  const resumed = resumedDir ? json(path.join(resumedDir, 'run.json')) : null;
  if (resumed) {
    validate({ inputs: resumed.inputs });
    selection(resumed.tools.join(','), Object.keys(runners.TOOLS), 'saved tools');
    selection(resumed.modes.join(','), ['recommended', 'offline'], 'saved modes');
    if (resumed.id !== path.basename(resumedDir)) throw Error('Mismatched saved run identity');
  }
  if (resumed && (values.inputs || values.tools || values.modes || values.quick)) throw Error('Resume uses saved inputs/tools/lanes; do not override the selection');
  const chosen = selection(values.inputs, corpus.inputs.map(i => i.id), 'inputs');
  const inputs = resumed?.inputs || corpus.inputs.filter(i => chosen.includes(i.id) && (!values.quick || i.quick));
  if (!inputs.length) throw Error('No selected inputs in this subset');
  const tools = resumed?.tools || selection(values.tools, Object.keys(runners.TOOLS), 'tools');
  const modes = resumed?.modes || selection(values.modes, ['recommended', 'offline'], 'modes');
  const timeoutMs = Number(values['timeout-seconds']) * 1000, aliasLimit = Number(values['alias-limit']);
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0 || !Number.isInteger(aliasLimit) || aliasLimit < 0) throw Error('Invalid numeric option');
  const deadline = values.quick || resumed?.options?.quick ? Date.now() + 600000 : Infinity;
  setDeadline(deadline);
  // Fail before any network access if the required storage root is unavailable.
  mkdir(ROOT);
  const id = resumed?.id || new Date().toISOString().replace(/[:.]/g, '-') + '-' + process.pid;
  const runDir = resumedDir || mkdir(path.join(ROOT, 'runs', id));
  activeRunDir = runDir;
  const adjudicationFile = path.join(ROOT, 'adjudication.json');
  loadAdjudication(adjudicationFile);
  const worktree = { head: execFileSync('git', ['rev-parse', 'HEAD'], { cwd: REPO, encoding: 'utf8' }).trim(),
    status: execFileSync('git', ['status', '--short'], { cwd: REPO, encoding: 'utf8' }),
    scannerFiles: {} };
  for (const file of execFileSync('git', ['ls-files', 'vigievuln.js', 'lib', 'data', 'package.json'], { cwd: REPO, encoding: 'utf8' }).trim().split('\n')) {
    worktree.scannerFiles[file] = digest(fs.readFileSync(path.join(REPO, file)));
  }
  const run = resumed || { schema: 'vigievuln-bench-run/1', id, startedAt: new Date().toISOString(), inputs, tools, modes,
    worktree, nodeVersion: process.version, options: values, corpusInputs: corpus.inputs, corpusSha256: digest(JSON.stringify(corpus)),
    storageBeforeBytes: bytes(), preparation: [] };
  if (resumed) {
    run.resumedAt = new Date().toISOString();
    run.resumedWorktree = worktree;
    if (rescanned) run.rescans = [...(run.rescans || []), { at: run.resumedAt, from: rescanned.from, worktree: { head: worktree.head, status: worktree.status }, scans: rescanned.scans }];
    if (values.baseline) run.options.baseline = values.baseline;
  }
  if (values.quick) {
    const missing = [...new Set(corpus.inputs.flatMap(i => i.covers))].filter(f => !inputs.some(i => i.covers.includes(f)));
    run.notes = missing.length ? [`Quick inputs do not cover these families: ${missing.join(', ')}. Add quick-marked inputs in their corpus files.`] : [];
  }
  write(path.join(runDir, 'run.json'), run);
  let stopNetwork;
  try {
    const records = [], installed = {};
    for (const input of inputs) for (const mode of modes) for (const tool of tools) {
      const dir = path.join(runDir, input.id, mode, tool), file = path.join(dir, 'status.json');
      const record = optionalJson(file);
      if (!record) continue;
      recordOutput(runDir, record);
      if (record.input !== input.id || record.mode !== mode || record.tool !== tool) throw Error(`Mismatched checkpoint: ${file}`);
      const normalized = path.join(dir, 'normalized.json');
      const document = optionalJson(normalized);
      if (document) record.normalized = document;
      else if (['completed', 'partial', 'empty-inventory'].includes(record.status)) throw Error(`Checkpoint report missing: ${file}`);
      records.push(record);
    }
    const done = (input, mode, tool) => records.some(r => r.input === input.id && r.mode === mode && r.tool === tool);
    const pendingTools = tools.filter(tool => inputs.some(input => modes.some(mode => !done(input, mode, tool))));
    const options = { reuse: values.reuse || !!resumed, deadline, runDir };
    // Corpus inputs are untrusted: they are unpacked and scanned in containers only (see container.js). The offline
    // lane runs with no network interface at all.
    const container = require('./container');
    if (!container.enabled()) throw Error('Refusing to acquire or scan corpus inputs outside containers (VIGIEVULN_BENCH_CONTAINER=off is for the unit tests only)');
    run.isolation = container.describe();
    stopNetwork = container.startNetwork(runDir, REPO);
    const interrupted = code => {
      try { stopNetwork(); }
      catch (error) { console.error(`Bench failed: ${error.message}`); }
      finally { process.exit(code); }
    };
    process.once('SIGINT', () => interrupted(130));
    process.once('SIGTERM', () => interrupted(143));
    const isolation = true;
    for (const tool of pendingTools) {
      try { installed[tool] = await runners.setup(tool, options); }
      catch (error) { installed[tool] = { error: error.message }; }
    }
    run.versions = { ...run.versions, ...installed };
    const checkpoint = () => { write(path.join(runDir, 'run.json'), run); write(path.join(runDir, 'results.json'), withoutDocuments(records)); };
    // Several inputs are scanned at once. A reference tool never runs twice at the same time (its cache and database
    // are its own), VigieVuln runs several scans at once, each with its own home and temporary directory, and inputs
    // are acquired one at a time. For one input and one tool, the offline lane always follows the recommended one.
    const limiter = capacity => { const free = Array.from({ length: capacity }, (_, i) => i), waiting = [];
      return async task => { const slot = free.length ? free.shift() : await new Promise(resolve => waiting.push(resolve));
        try { return await task(slot); } finally { const next = waiting.shift(); if (next) next(slot); else free.push(slot); } }; };
    const positive = (value, fallback) => { const n = Number(value); return Number.isInteger(n) && n > 0 ? n : fallback; };
    const cores = require('node:os').availableParallelism();
    const jobs = positive(values.jobs, Math.max(1, Math.min(8, Math.floor(cores / 6))));
    const own = positive(values['vigievuln-jobs'], Math.max(1, Math.min(jobs, 4)));
    const lanes = Object.fromEntries(tools.map(tool => [tool, limiter(tool === 'vigievuln' ? own : 1)]));
    const acquiring = limiter(1), inFlight = limiter(jobs);
    run.parallelism = { inputs: jobs, vigievuln: own, referenceTools: 1 };
    async function scan(input, mode, tool, target, slot) {
        if (done(input, mode, tool)) return;
        const dir = mkdir(path.join(runDir, input.id, mode, tool));
        const record = { input: input.id, tool, mode, dir, acquisition: target, status: 'pending' };
        records.push(record);
        const unsupported = runners.unsupported(tool, input);
        if (unsupported) { record.status = 'not-supported'; record.reason = unsupported; }
        else if (target.error || installed[tool].error) { record.status = 'failed'; record.reason = target.error || installed[tool].error; }
        else if (Date.now() >= deadline) { record.status = 'not-run'; record.reason = 'Ten-minute quick deadline reached'; }
        else if (mode === 'offline' && !isolation) { record.status = 'blocked'; record.reason = 'Network namespace unavailable; no unverified offline claim'; }
        else {
          console.log(`[${input.id}] ${mode} ${tool}`);
          try {
            const cmd = runners.command(tool, input, target.path, dir, mode, installed[tool].executable);
            if (tool === 'osv-scanner' && mode === 'offline' && modes.includes('recommended')) {
              const prep = runners.command(tool, input, target.path, path.join(dir, 'fetch'), 'prepare', installed[tool].executable);
              const fetched = await execute(prep.executable, prep.args, { dir: path.join(dir, 'fetch'), tool,
                timeoutMs: Math.min(timeoutMs, deadline - Date.now()), env: prep.env, slot });
              run.preparation.push({ input: input.id, tool, ...fetched });
              if (fetched.failure || ![0, 1].includes(fetched.exitCode)) throw Error(fetched.failure || 'Offline database preparation failed');
            }
            record.databasesBefore = runners.databaseMetadata(tool);
            record.execution = await execute(cmd.executable, cmd.args, { dir, tool,
              timeoutMs: Math.min(timeoutMs, deadline - Date.now()), env: cmd.env, offline: mode === 'offline', slot });
            record.databasesAfter = runners.databaseMetadata(tool);
            const accepted = tool === 'osv-scanner' || tool === 'vigievuln' ? [0, 1] : [0];
            // OSV-Scanner exits with an error when it finds nothing it can read: an empty inventory, not a failure.
            const nothing = tool === 'osv-scanner' && record.execution.exitCode === 128 && !record.execution.failure &&
              /No package sources found/.test(readRegular(path.join(dir, 'stderr.log')).slice(-2000));
            if (nothing) write(cmd.raw, { results: [] });
            if (!nothing && (record.execution.failure || !accepted.includes(record.execution.exitCode))) {
              throw Error(record.execution.failure || `Exit code ${record.execution.exitCode}; see stderr.log`);
            }
            const raw = require('./container').readJson(cmd.raw, require('./container').SCANNER_OUTPUT), inventory = optionalJson(cmd.inventory, require('./container').SCANNER_OUTPUT);
            record.normalized = normalize(tool, raw, inventory, input);
            record.status = record.normalized.scanReliable === false ? 'partial' : 'completed';
            if (!record.normalized.components.length) {
              record.status = 'empty-inventory'; record.reason = 'No inventoried components; not interpreted as clean';
            } else if (record.status === 'partial') record.reason = 'Tool explicitly reports incomplete coverage';
            write(path.join(dir, 'normalized.json'), record.normalized);
          } catch (error) { record.status = error.code === 'BENCH_DEADLINE' ? 'not-run' : 'failed'; record.reason = error.message; }
        }
        // A budget stop has no terminal checkpoint: resume must still launch this triple.
        if (record.status !== 'not-run') write(path.join(dir, 'status.json'), withoutDocuments([record])[0]);
        checkpoint();
    }
    await Promise.all(inputs.map(input => inFlight(async () => {
      if (modes.every(mode => tools.every(tool => done(input, mode, tool)))) return;
      let target;
      try {
        target = await acquiring(async () => {
          console.log(`[${input.id}] acquiring pinned ${input.kind}`);
          if (Date.now() >= deadline) throw Error('Ten-minute quick deadline reached');
          return acquisition[input.kind](input, options);
        });
      } catch (error) { target = { error: error.message }; }
      await Promise.all(tools.map(async tool => {
        for (const mode of modes) await lanes[tool](slot => scan(input, mode, tool, target, slot));
      }));
    })));
    const aliases = await aliasRecords(records, { reuse: values.reuse || !!resumed, deadline,
      limit: aliasLimit, online: modes.includes('recommended') });
    run.aliasCoverage = aliases.coverage; run.finishedAt = new Date().toISOString(); run.storageAfterBytes = bytes();
    write(path.join(runDir, 'aliases.json'), aliases.records); checkpoint();
    const report = render(run, records, aliases.records, loadAdjudication(adjudicationFile), runDir);
    if (values['summary-out']) writeRegular(path.resolve(values['summary-out']), readRegular(path.join(runDir, 'summary.md')));
    console.log(JSON.stringify({ runDir, totals: report.totals }, null, 2));
    process.exitCode = report.verdict.exitCode;
    console.log(`Verdict: ${report.verdict.exitCode} (${report.verdict.reasons.length} reasons); ${path.join(runDir, 'verdict.json')}`);
  } finally {
    if (stopNetwork) {
      stopNetwork();
      if (values.ephemeral) await ephemeralCleanup(run, runDir);
    }
  }
  if (prune !== null) pruneRuns(prune);
}

if (require.main === module) main().catch(error => {
  console.error(`Bench failed: ${error.message}`); process.exitCode = 2;
  if (activeRunDir) try {
    write(path.join(activeRunDir, 'verdict.json'), { schema: 'vigievuln-bench-verdict/1', exitCode: 2,
      reasons: [{ reason: 'bench-execution-error', input: null, message: error.message }] });
  } catch (failure) { console.error(`Cannot save verdict: ${failure.message}`); }
});
module.exports = { main, selection, validate, loadCorpus, aliasRecords, loadAdjudication, rescanCopy, refreshExpectations };
