#!/usr/bin/env node
'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { parseArgs } = require('node:util');
const { ROOT, REPO, mkdir, write, json, digest, execute, bytes } = require('./core');
const acquisition = require('./acquire');
const runners = require('./runners');
const { normalize } = require('./normalize');
const { render } = require('./report');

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
  const corpus = json(path.join(__dirname, 'corpus.json')), dir = path.join(__dirname, 'corpus.d');
  for (const file of fs.existsSync(dir) ? fs.readdirSync(dir).filter(f => f.endsWith('.json')).sort() : []) {
    const extra = json(path.join(dir, file));
    if (!Array.isArray(extra.inputs)) throw Error(`corpus.d/${file}: inputs must be a list`);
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
    note: 'Only aliases are reconciled. OSV upstream/related links and textual references are not treated as equivalence.' } };
}

async function main() {
  const { values } = parseArgs({ options: {
    inputs: { type: 'string' }, tools: { type: 'string' }, modes: { type: 'string' },
    reuse: { type: 'boolean', default: false }, quick: { type: 'boolean', default: false },
    list: { type: 'boolean' }, validate: { type: 'boolean' }, help: { type: 'boolean' },
    'timeout-seconds': { type: 'string', default: '600' }, 'alias-limit': { type: 'string', default: '200' },
    report: { type: 'string' }, renormalize: { type: 'boolean', default: false },
  } });
  if (values.help) {
    console.log('node tools/bench/run.js [--inputs id,id] [--tools vigievuln,trivy,grype,osv-scanner] [--modes recommended,offline] [--reuse] [--quick] [--timeout-seconds 600] [--alias-limit 200] [--list] [--validate] [--report RUN_DIRECTORY [--renormalize]]\nAll writable state: ' + ROOT);
    return;
  }
  const corpus = loadCorpus();
  const validation = validate(corpus);
  if (values.validate) { console.log(JSON.stringify(validation)); return; }
  if (values.list) { console.log(corpus.inputs.map(i => `${i.id}\t${i.kind}\t${i.quick ? 'quick' : ''}\t${i.why}`).join('\n')); return; }
  if (values.report) {
    const dir = fs.realpathSync(values.report);
    if (!dir.startsWith(ROOT + '/runs/')) throw Error('Report input must be a run directory under the fixed data root');
    const saved = json(path.join(dir, 'results.json'));
    // The raw outputs are kept: the comparison can be recomputed with the current normaliser without scanning again.
    if (values.renormalize) {
      for (const record of saved) {
        const raw = path.join(record.dir, 'raw.json'), inventory = path.join(record.dir, 'inventory.cdx.json');
        const input = corpus.inputs.find(i => i.id === record.input);
        if (!record.normalized || !input || !fs.existsSync(raw)) continue;
        record.normalized = normalize(record.tool, json(raw), fs.existsSync(inventory) ? json(inventory) : null, input);
      }
      write(path.join(dir, 'results.json'), saved);
    }
    render(json(path.join(dir, 'run.json')), saved, json(path.join(dir, 'aliases.json')),
      loadAdjudication(), dir);
    console.log(path.join(dir, 'report.html')); return;
  }
  const chosen = selection(values.inputs, corpus.inputs.map(i => i.id), 'inputs');
  const inputs = corpus.inputs.filter(i => chosen.includes(i.id) && (!values.quick || i.quick));
  if (!inputs.length) throw Error('No selected inputs in this subset');
  const tools = selection(values.tools, Object.keys(runners.TOOLS), 'tools');
  const modes = selection(values.modes, ['recommended', 'offline'], 'modes');
  const timeoutMs = Number(values['timeout-seconds']) * 1000, aliasLimit = Number(values['alias-limit']);
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0 || !Number.isInteger(aliasLimit) || aliasLimit < 0) throw Error('Invalid numeric option');
  const deadline = values.quick ? Date.now() + 600000 : Infinity;
  // Fail before any network access if the required storage root is unavailable.
  mkdir(ROOT);
  const id = new Date().toISOString().replace(/[:.]/g, '-') + '-' + process.pid;
  const runDir = mkdir(path.join(ROOT, 'runs', id));
  const adjudicationFile = path.join(ROOT, 'adjudication.json');
  loadAdjudication(adjudicationFile);
  const worktree = { head: execFileSync('git', ['rev-parse', 'HEAD'], { cwd: REPO, encoding: 'utf8' }).trim(),
    status: execFileSync('git', ['status', '--short'], { cwd: REPO, encoding: 'utf8' }),
    scannerFiles: {} };
  for (const file of execFileSync('git', ['ls-files', 'vigievuln.js', 'lib', 'data', 'package.json'], { cwd: REPO, encoding: 'utf8' }).trim().split('\n')) {
    worktree.scannerFiles[file] = digest(fs.readFileSync(path.join(REPO, file)));
  }
  const run = { schema: 'vigievuln-bench-run/1', id, startedAt: new Date().toISOString(), inputs, tools, modes,
    worktree, nodeVersion: process.version, options: values, corpusSha256: digest(JSON.stringify(corpus)),
    storageBeforeBytes: bytes(), preparation: [] };
  write(path.join(runDir, 'run.json'), run);
  const records = [], installed = {};
  const options = { reuse: values.reuse, deadline, runDir };
  // Corpus inputs are untrusted: they are unpacked and scanned in containers only (see container.js).
  const container = require('./container');
  if (!container.enabled()) throw Error('Refusing to acquire or scan corpus inputs outside containers (VIGIEVULN_BENCH_CONTAINER=off is for the unit tests only)');
  run.isolation = container.describe();
  const stopNetwork = container.startNetwork(runDir, REPO);
  process.once('SIGINT', () => { stopNetwork(); process.exit(130); });
  process.once('SIGTERM', () => { stopNetwork(); process.exit(143); });
  try {
  // The offline lane runs with no network interface at all.
  const isolation = true;
  for (const tool of tools) {
    try { installed[tool] = await runners.setup(tool, options); }
    catch (error) { installed[tool] = { error: error.message }; }
  }
  run.versions = installed;
  const checkpoint = () => { write(path.join(runDir, 'run.json'), run); write(path.join(runDir, 'results.json'), records); };
  for (const input of inputs) {
    let target;
    console.log(`[${input.id}] acquiring pinned ${input.kind}`);
    try {
      if (Date.now() >= deadline) throw Error('Ten-minute quick deadline reached');
      target = await acquisition[input.kind](input, options);
    } catch (error) { target = { error: error.message }; }
    for (const mode of modes) for (const tool of tools) {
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
              timeoutMs: Math.min(timeoutMs, deadline - Date.now()), env: prep.env });
            run.preparation.push({ input: input.id, tool, ...fetched });
          }
          record.databasesBefore = runners.databaseMetadata(tool);
          record.execution = await execute(cmd.executable, cmd.args, { dir, tool,
            timeoutMs: Math.min(timeoutMs, deadline - Date.now()), env: cmd.env, offline: mode === 'offline' });
          record.databasesAfter = runners.databaseMetadata(tool);
          const accepted = tool === 'osv-scanner' || tool === 'vigievuln' ? [0, 1] : [0];
          // OSV-Scanner exits with an error when it finds nothing it can read: that is an empty inventory, not a failure.
          const nothing = tool === 'osv-scanner' && record.execution.exitCode === 128 && !record.execution.failure &&
            /No package sources found/.test(fs.readFileSync(path.join(dir, 'stderr.log'), 'utf8').slice(-2000));
          if (nothing) fs.writeFileSync(cmd.raw, JSON.stringify({ results: [] }));
          if (!nothing && (record.execution.failure || !accepted.includes(record.execution.exitCode))) {
            throw Error(record.execution.failure || `Exit code ${record.execution.exitCode}; see stderr.log`);
          }
          const raw = json(cmd.raw), inventory = fs.existsSync(cmd.inventory) ? json(cmd.inventory) : null;
          record.normalized = normalize(tool, raw, inventory, input);
          record.status = record.normalized.scanReliable === false ? 'partial' : 'completed';
          if (!record.normalized.components.length) {
            record.status = 'empty-inventory'; record.reason = 'No inventoried components; not interpreted as clean';
          } else if (record.status === 'partial') record.reason = 'Tool explicitly reports incomplete coverage';
          write(path.join(dir, 'normalized.json'), record.normalized);
        } catch (error) { record.status = 'failed'; record.reason = error.message; }
      }
      write(path.join(dir, 'status.json'), { ...record, normalized: undefined }); checkpoint();
    }
  }
  const aliases = await aliasRecords(records, { reuse: values.reuse, deadline,
    limit: aliasLimit, online: modes.includes('recommended') });
  run.aliasCoverage = aliases.coverage; run.finishedAt = new Date().toISOString(); run.storageAfterBytes = bytes();
  write(path.join(runDir, 'aliases.json'), aliases.records); checkpoint();
  const report = render(run, records, aliases.records, loadAdjudication(adjudicationFile), runDir);
  console.log(JSON.stringify({ runDir, totals: report.totals }, null, 2));
  if (records.some(r => ['failed', 'partial', 'blocked', 'not-run', 'empty-inventory'].includes(r.status))) process.exitCode = 2;
  } finally { stopNetwork(); }
}

if (require.main === module) main().catch(error => { console.error(`Bench failed: ${error.message}`); process.exitCode = 2; });
module.exports = { main, selection, validate, loadCorpus, aliasRecords, loadAdjudication };
