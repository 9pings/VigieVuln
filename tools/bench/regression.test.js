'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { ROOT, mkdir, write, json, pruneRuns, ephemeralCleanup } = require('./core');
const { compareBaseline, previousRuns } = require('./baseline');
const { provePerimeter, expectations } = require('./perimeter');
const { verdict } = require('./verdict');
const { identity, canonicalize, compare } = require('./normalize');

const scratch = fs.mkdtempSync(mkdir(path.join(ROOT, 'tests')) + '/regression-');
test.after(() => fs.rmSync(scratch, { recursive: true, force: true }));
const a = 'a'.repeat(40), b = 'b'.repeat(40);
const source = id => ({ id, kind: 'source', repository: 'public/example', commit: a, originUrl: 'https://fixture.invalid',
  licence: 'CC0', why: 'Synthetic fixture', downloadCeilingBytes: 1000 });
const input = { ...source('project'), covers: ['npm'], expect: { components: 1, findings: 1, incomplete: false } };
const component = identity({ name: 'example', ecosystem: 'npm', version: '1' }, input);
const finding = id => ({ ...component, identifier: id, aliases: [] });
function record(ids = ['CVE-2026-1'], status = 'completed', components = [component]) {
  return { input: input.id, mode: 'recommended', tool: 'vigievuln', status, execution: { durationMs: 100 },
    normalized: { tool: 'vigievuln', components, findings: ids.map(finding), scanReliable: status !== 'partial', inventoryComplete: true } };
}
const run = { id: 'new', startedAt: '2026-12-13T00:00:00Z', inputs: [input], modes: ['recommended'] };
const candidate = (r = record(), pin = a, id = 'old') => ({ run: { ...run, id, inputs: [{ ...input, commit: pin }] }, results: [r], aliases: [] });
const adjudication = { verdicts: {} };

test('baseline: same pin, canonical aliases, real losses/gains, components, duration and adjudication', () => {
  const before = record(['GHSA-example', 'CVE-2026-2']), after = record(['CVE-2026-1', 'CVE-2026-3'], 'partial');
  before.normalized.findings[0].aliases = ['CVE-2026-1'];
  before.normalized.components.push({ ...component, component: 'removed' });
  after.execution.durationMs = 200;
  const [row] = compareBaseline(run, [after], [], adjudication, [candidate(before)]);
  assert.deepEqual([row.lost.length, row.gained.length, row.componentsLost.length, row.componentsGained.length], [1, 1, 1, 0]);
  assert.deepEqual([row.before.findings, row.after.findings], [2, 2]);
  assert.equal(row.lost[0].identifier, 'CVE-2026-2');
  assert.equal(row.durationRatio, 2); assert.equal(row.statusChange, 'completed → partial');
  const reviewed = { verdicts: { [row.lost[0].id]: { verdict: 'advisory withdrawn' } } };
  const [replay] = compareBaseline(run, [after], [], reviewed, [candidate(before)]);
  assert.equal(replay.lost[0].verdict.verdict, 'advisory withdrawn');
  assert.equal(verdict({ perimeter: [], expectations: [], baseline: [row], rows: [] }).exitCode, 1);
  assert.equal(verdict({ perimeter: [], expectations: [], baseline: [replay], rows: [] }).exitCode, 0);
});

test('baseline: different pins excluded, older matching pin selected, missing report never means zero', () => {
  const [mismatch] = compareBaseline(run, [record()], [], adjudication, [candidate(record(), b)]);
  assert.equal(mismatch.comparable, false); assert.match(mismatch.reason, /Pin differs/);
  const [matched] = compareBaseline(run, [record()], [], adjudication, [candidate(record(), b, 'recent'), candidate(record(), a, 'older')]);
  assert.equal(matched.reference, 'older');
  const [failed] = compareBaseline(run, [{ ...record(), normalized: undefined, status: 'failed' }], [], adjudication, [candidate()]);
  assert.equal(failed.scanRegressed, true); assert.equal(failed.lost.length, 0); assert.equal(failed.comparable, false);
  assert.equal(verdict({ perimeter: [], expectations: [], baseline: [failed], rows: [] }).reasons[0].reason, 'scan-regressed');
  const [empty] = compareBaseline(run, [record([], 'empty-inventory', [])], [], adjudication, [candidate(record([]))]);
  assert.equal(empty.scanRegressed, true);
});

test('baseline discovery and forced reference exclude future and current runs', () => {
  const root = mkdir(path.join(scratch, 'runs'));
  for (const [id, date] of [['old', '2026-12-01'], ['newer', '2026-12-12'], ['future', '2026-12-14']]) {
    write(path.join(root, id, 'run.json'), { ...run, id, startedAt: date });
    write(path.join(root, id, 'results.json'), [record()]);
  }
  assert.deepEqual(previousRuns(run, { root }).map(c => c.run.id), ['newer', 'old']);
  assert.deepEqual(previousRuns(run, { root, baseline: 'old' }).map(c => c.run.id), ['old']);
  assert.throws(() => previousRuns(run, { root, baseline: '../elsewhere' }));
  assert.deepEqual(pruneRuns(2, root), ['old']);
  assert.ok(fs.existsSync(path.join(root, 'future/run.json')));
});

test('perimeter: all rows, recommended nonempty report, explicit incomplete, missing evidence and expectations', () => {
  const perimeter = { rows: [{ id: 'npm', minimum: 2 }, { id: 'other', minimum: 1 }] };
  const records = [record(['CVE-2026-1'], 'partial')];
  const proof = provePerimeter(run, records, [], perimeter);
  assert.equal(proof[0].provenInputs.length, 1); assert.equal(proof[0].proven, false);
  assert.equal(proof[0].lanes.recommended.scanned, 1); assert.equal(proof[0].lanes.recommended.common, null);
  assert.match(proof[1].missing[0].reason, /no input/);
  assert.equal(expectations(run, records)[0].expectation, 'incomplete');
  assert.equal(expectations(run, [record([])] )[0].expectation, 'findings');
  assert.equal(expectations(run, [{ ...record(), normalized: undefined, status: 'failed' }])[0].expectation, 'report');
  const empty = provePerimeter(run, [record([], 'empty-inventory', [])], [], perimeter);
  assert.equal(empty[0].provenInputs.length, 0); assert.equal(empty[0].missing[0].reason, 'empty inventory');
  const proofOne = provePerimeter(run, records, [], { rows: [{ id: 'npm', minimum: 1 }] });
  assert.equal(proofOne[0].proven, true);
  const noExport = record(); noExport.normalized.inventoryComplete = false;
  const absentInventory = provePerimeter(run, [noExport], [], { rows: [{ id: 'npm', minimum: 1 }] });
  assert.equal(absentInventory[0].proven, false);
  assert.equal(absentInventory[0].missing[0].reason, 'inventory export missing');
  const wholeCorpus = provePerimeter({ ...run, corpusInputs: [input, { ...input, id: 'unselected' }] }, records, [], perimeter);
  assert.deepEqual(wholeCorpus[0].inputs, ['project', 'unselected']);
  assert.deepEqual(wholeCorpus[0].missing, [{ input: 'unselected', reason: 'scan not run (recommended)' }]);
});

test('verdict: completed references only; shared absences adjudicable; reference failures alone do not fail', () => {
  const vv = record([]).normalized, ref = { ...record().normalized, tool: 'trivy' };
  const docs = canonicalize([vv, ref]).documents;
  const comparison = { input: input.id, mode: 'recommended', ...compare(docs, { vigievuln: 'completed', trivy: 'completed', grype: 'failed' }) };
  const args = { perimeter: [], expectations: [], baseline: [], rows: [comparison] };
  const outcome = verdict(args);
  assert.equal(outcome.exitCode, 1); assert.equal(outcome.reasons.length, 1);
  assert.equal(outcome.reasons[0].reason, 'absent-from-vigievuln-all-references');
  comparison.differences[0].verdict = { verdict: 'not-affected' };
  assert.equal(verdict(args).exitCode, 0);
  assert.equal(verdict({ ...args, rows: [compare(docs, { vigievuln: 'completed', trivy: 'failed' })] }).exitCode, 0);
});

test('ephemeral preserves acquisition checksums and reports, removes acquired input', async () => {
  const id = 'cleanup-fixture-' + process.pid, dir = mkdir(path.join(scratch, 'cleanup'));
  const root = mkdir(path.join(scratch, 'ephemeral-root'));
  write(path.join(root, 'inputs', id, 'receipt.json'), { hashes: { 'source.tar.gz': 'checksum' } });
  write(path.join(dir, 'raw.json'), { kept: true });
  await ephemeralCleanup({ inputs: [{ id }] }, dir, root);
  assert.equal(fs.existsSync(path.join(root, 'inputs', id)), false);
  assert.equal(json(path.join(dir, 'acquisition-receipts.json'))[id].hashes['source.tar.gz'], 'checksum');
  assert.equal(json(path.join(dir, 'raw.json')).kept, true);
  const unfinished = mkdir(path.join(root, 'inputs', id));
  fs.writeFileSync(path.join(unfinished, 'source.tar.gz'), 'unextracted archive');
  await ephemeralCleanup({ inputs: [{ id }] }, dir, root);
  assert.equal(json(path.join(dir, 'acquisition-receipts.json'))[id].incomplete, true);
  assert.equal(json(path.join(dir, 'acquisition-receipts.json'))[id].hashes['source.tar.gz'], require('./core').digest('unextracted archive'));
});

test('resume: status checkpoints survive interruption without rescanning; missing triples execute once', () => {
  const { spawnSync } = require('node:child_process');
  const root = mkdir(path.join(scratch, 'resume-root')), id = 'interrupted';
  const runDir = mkdir(path.join(root, 'runs', id));
  const saved = { ...run, id, tools: ['vigievuln', 'trivy'], options: {}, preparation: [] };
  write(path.join(runDir, 'run.json'), saved);
  const vvDir = mkdir(path.join(runDir, input.id, 'recommended/vigievuln'));
  const prior = { ...record(), dir: vvDir };
  write(path.join(vvDir, 'normalized.json'), prior.normalized);
  write(path.join(vvDir, 'status.json'), { ...prior, normalized: undefined });
  const checkpoint = fs.readFileSync(path.join(vvDir, 'status.json'), 'utf8');
  const calls = path.join(root, 'calls.log');
  const script = `
    const fs = require('node:fs'), path = require('node:path');
    const core = require(${JSON.stringify(require.resolve('./core'))});
    const log = line => fs.appendFileSync(${JSON.stringify(calls)}, line + '\\n');
    core.execute = async () => { log('execute'); return { exitCode: 0, durationMs: 42 }; };
    const runners = require(${JSON.stringify(require.resolve('./runners'))});
    // The scanners are fakes here: no container engine is involved.
    const container = require(${JSON.stringify(require.resolve('./container'))});
    container.enabled = () => true; container.describe = () => ({ engine: 'none (test)' }); container.startNetwork = () => () => {}; container.wrap = (command, args) => ({ name: null, launcher: [command, args] });
    runners.setup = async tool => { log('setup ' + tool); return { executable: process.execPath }; };
    runners.databaseMetadata = () => ({});
    runners.command = (tool, input, target, dir) => {
      core.write(path.join(dir, 'raw.json'), { SchemaVersion: 2, ArtifactName: input.id, Results: [{ Type: 'npm', Packages: [{ Name: 'example', Version: '1' }], Vulnerabilities: [] }] });
      return { executable: 'fixture', args: [], raw: path.join(dir, 'raw.json'), inventory: path.join(dir, 'inventory.json') };
    };
    require(${JSON.stringify(require.resolve('./acquire'))}).source = async () => { log('acquire'); return { path: 'fixture' }; };
    process.argv = [process.execPath, '--resume', ${JSON.stringify(id)}, '--alias-limit', '0'];
    require(${JSON.stringify(require.resolve('./run'))}).main().catch(e => { console.error(e); process.exitCode = 2; });
  `;
  const invoke = () => spawnSync(process.execPath, ['-e', script], { env: { ...process.env, VIGIEVULN_BENCH_DATA: root }, encoding: 'utf8', timeout: 30000 });
  const first = invoke();
  assert.equal(first.status, 1, first.stderr);
  assert.equal(fs.readFileSync(calls, 'utf8'), 'setup trivy\nacquire\nexecute\n');
  assert.equal(fs.readFileSync(path.join(vvDir, 'status.json'), 'utf8'), checkpoint);
  assert.equal(json(path.join(runDir, 'results.json')).length, 2);
  assert.equal(json(path.join(runDir, 'verdict.json')).exitCode, 1);
  const second = invoke();
  assert.equal(second.status, 1, second.stderr);
  assert.equal(fs.readFileSync(calls, 'utf8'), 'setup trivy\nacquire\nexecute\n');
  for (const file of ['report.md', 'report.html']) {
    const report = fs.readFileSync(path.join(runDir, file), 'utf8');
    assert.ok(report.indexOf('Perimeter proof') < report.indexOf('Against the previous run'));
  }
  fs.unlinkSync(path.join(vvDir, 'normalized.json'));
  const broken = spawnSync(process.execPath, [require.resolve('./run'), '--resume', id, '--alias-limit', '0'],
    { env: { ...process.env, VIGIEVULN_BENCH_DATA: root }, encoding: 'utf8', timeout: 30000 });
  assert.equal(broken.status, 2);
  assert.equal(json(path.join(runDir, 'verdict.json')).exitCode, 2);
  assert.match(json(path.join(runDir, 'verdict.json')).reasons[0].message, /Checkpoint report missing/);
});

test('replay: saved input pin, forced baseline and human review drive both reports and verdict', () => {
  const { render } = require('./report');
  const root = mkdir(path.join(scratch, 'replay-runs'));
  const old = { ...run, id: 'old', startedAt: '2026-12-01T00:00:00Z' };
  write(path.join(root, 'old', 'run.json'), old);
  write(path.join(root, 'old', 'results.json'), [record(['CVE-2026-1', 'CVE-2026-2'])]);
  const current = [record(['CVE-2026-1'])];
  const result = render(run, current, [], adjudication, mkdir(path.join(root, 'new')), { root, baseline: 'old' });
  assert.deepEqual([result.baseline[0].before.findings, result.baseline[0].after.findings], [2, 1]);
  const id = result.baseline[0].lost[0].id;
  assert.ok(result.verdict.reasons.some(r => r.reason === 'finding-lost' && r.id === id));
  const reviewed = render(run, current, [], { verdicts: { [id]: { verdict: 'advisory withdrawn' } } }, path.join(root, 'new'), { root, baseline: 'old' });
  assert.equal(reviewed.verdict.reasons.some(r => r.reason === 'finding-lost'), false);
  for (const file of ['report.md', 'report.html']) {
    const report = fs.readFileSync(path.join(root, 'new', file), 'utf8');
    assert.ok(report.includes(id)); assert.ok(report.includes('advisory withdrawn'));
  }
});

test('reports disclose adjudication ID changes when alias coverage differs', () => {
  const { render } = require('./report');
  const root = mkdir(path.join(scratch, 'alias-runs'));
  write(path.join(root, 'old', 'run.json'), { ...run, id: 'old', startedAt: '2026-12-01T00:00:00Z' });
  write(path.join(root, 'old', 'results.json'), [record(['GHSA-example', 'CVE-2026-1234'])]);
  write(path.join(root, 'old', 'aliases.json'), [{ id: 'GHSA-example', aliases: ['CVE-2026-1234'] }]);
  const reference = { ...record(['GHSA-example', 'CVE-2026-1234']), tool: 'trivy' };
  reference.normalized.tool = 'trivy';
  const dir = mkdir(path.join(root, 'new'));
  const result = render(run, [record([]), reference], [], adjudication, dir, { root });
  const lost = result.baseline[0].lost[0], absent = result.rows[0].differences[0];
  assert.equal(lost.identifier, 'CVE-2026-1234');
  assert.equal(absent.identifier, 'GHSA-example');
  assert.notEqual(lost.id, absent.id);
  assert.equal(result.baseline[0].before.findings, 1);
  assert.equal(result.rows[0].missedByAllReferences, 2);
  const reviewed = render(run, [record([]), reference], [], { verdicts: { [lost.id]: { verdict: 'advisory withdrawn' } } }, dir, { root });
  assert.equal(reviewed.verdict.reasons.filter(r => r.reason === 'finding-lost').length, 0);
  assert.equal(reviewed.verdict.reasons.filter(r => r.reason === 'absent-from-vigievuln-all-references').length, 1);
  for (const file of ['report.md', 'report.html']) {
    assert.match(fs.readFileSync(path.join(dir, file), 'utf8'), /IDs can change when alias coverage differs/);
  }
  const readme = fs.readFileSync(path.join(__dirname, 'README.md'), 'utf8');
  assert.match(readme, /IDs can change when alias coverage differs/);
  assert.match(readme, /root-level `pinnedAt`.*initial corpus snapshot/);
});
