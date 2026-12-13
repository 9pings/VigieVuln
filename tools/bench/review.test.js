'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { ROOT, mkdir, write, json } = require('./core');

const scratch = fs.mkdtempSync(mkdir(path.join(ROOT, 'tests')) + '/independent-review-');
test.after(() => fs.rmSync(scratch, { recursive: true, force: true }));
const input = { id: 'fixture', kind: 'source', repository: 'public/example', commit: 'a'.repeat(40),
  originUrl: 'https://github.com/public/example', licence: 'MIT', why: 'test fixture',
  covers: ['npm'], downloadCeilingBytes: 1000 };
function invoke(script, root) {
  return spawnSync(process.execPath, ['-e', script], { env: { ...process.env, VIGIEVULN_BENCH_DATA: root }, encoding: 'utf8', timeout: 30000 });
}

test('validate and list include every independently supplied corpus file', () => {
  const root = mkdir(path.join(scratch, 'corpus-loading'));
  const files = ['base.json', 'extra.json'].map(name => path.join(root, name));
  write(files[0], { inputs: [input] });
  write(files[1], { inputs: [{ ...input, id: 'second', downloadCeilingBytes: 2000 }] });
  for (const option of ['--validate', '--list']) {
    const result = invoke(`
      require(${JSON.stringify(require.resolve('./repin'))}).corpusFiles = () => ${JSON.stringify(files)};
      process.argv = [process.execPath, '${option}'];
      require(${JSON.stringify(require.resolve('./run'))}).main().catch(e => { console.error(e); process.exitCode = 2; });
    `, root);
    assert.equal(result.status, 0, result.stderr);
    if (option === '--validate') {
      assert.equal(JSON.parse(result.stdout).inputs, 2);
      assert.equal(JSON.parse(result.stdout).downloadCeilingBytes, 3000);
    } else assert.deepEqual(result.stdout.trim().split('\n').map(line => line.split('\t')[0]), ['fixture', 'second']);
  }
});

test('repin CLI validates the entire corpus before any request or write', () => {
  for (const [field, value, message] of [['pin', 'Fixed', 'Invalid pin policy'], ['repository', 'public/example/commits?x=', 'Invalid GitHub repository']]) {
    const root = mkdir(path.join(scratch, field)), file = path.join(root, 'corpus.json');
    write(file, { inputs: [input, { ...input, id: 'invalid', [field]: value }] });
    const before = fs.readFileSync(file, 'utf8');
    const result = invoke(`
      const repin = require(${JSON.stringify(require.resolve('./repin'))});
      repin.corpusFiles = () => [${JSON.stringify(file)}];
      const original = repin.repin;
      repin.repin = options => original({ ...options, dir: ${JSON.stringify(root)}, fetcher: async () => {
        console.log('REQUEST'); return new Response(JSON.stringify([{ sha: '${'b'.repeat(40)}' }]));
      } });
      process.argv = [process.execPath, '--repin', '--inputs', 'fixture'];
      require(${JSON.stringify(require.resolve('./run'))}).main().catch(e => { console.error(e.message); process.exitCode = 2; });
    `, root);
    assert.equal(result.status, 2, result.stderr);
    assert.ok(result.stderr.includes(message), result.stderr);
    assert.doesNotMatch(result.stdout, /REQUEST/);
    assert.equal(fs.readFileSync(file, 'utf8'), before);
  }
});

test('repin rejects pruning explicitly before any work, including dry runs', () => {
  for (const args of [['--repin', '--prune-runs', '1'], ['--repin', '--dry-run', '--prune-runs', '1']]) {
    const result = invoke(`
      require(${JSON.stringify(require.resolve('./repin'))}).repin = async () => { console.log('REPIN'); return { rows: [] }; };
      process.argv = [process.execPath, ...${JSON.stringify(args)}];
      require(${JSON.stringify(require.resolve('./run'))}).main().catch(e => { console.error(e.message); process.exitCode = 2; });
    `, scratch);
    assert.equal(result.status, 2, result.stderr);
    assert.match(result.stderr, /--prune-runs cannot be combined with --repin/);
    assert.doesNotMatch(result.stdout, /REPIN/);
  }
});

test('quick deadline between loop guard and execute remains not-run and resumes', () => {
  const root = mkdir(path.join(scratch, 'deadline')), id = 'deadline-run', dir = path.join(root, 'runs', id);
  write(path.join(dir, 'run.json'), { id, startedAt: '2026-12-01T00:00:00Z', inputs: [input], corpusInputs: [input],
    tools: ['trivy'], modes: ['recommended'], options: { quick: true }, preparation: [] });
  const script = expire => `
    const path = require('node:path');
    const core = require(${JSON.stringify(require.resolve('./core'))});
    const runners = require(${JSON.stringify(require.resolve('./runners'))});
    // The scanners are fakes here: no container engine is involved.
    const container = require(${JSON.stringify(require.resolve('./container'))});
    container.enabled = () => true; container.describe = () => ({ engine: 'none (test)' }); container.startNetwork = () => () => {}; container.wrap = () => null;
    runners.setup = async () => ({ executable: process.execPath });
    runners.databaseMetadata = () => ({});
    runners.command = (tool, input, target, dir) => {
      ${expire ? 'core.setDeadline(0);' : ''}
      core.write(path.join(dir, 'raw.json'), { SchemaVersion: 2, ArtifactName: input.id,
        Results: [{ Type: 'npm', Packages: [{ Name: 'example', Version: '1' }], Vulnerabilities: [] }] });
      return { executable: process.execPath, args: ['-e', ''], raw: path.join(dir, 'raw.json'), inventory: path.join(dir, 'inventory.json') };
    };
    require(${JSON.stringify(require.resolve('./acquire'))}).source = async () => ({ path: 'fixture' });
    process.argv = [process.execPath, '--resume', '${id}', '--alias-limit', '0'];
    require(${JSON.stringify(require.resolve('./run'))}).main().catch(e => { console.error(e); process.exitCode = 2; });
  `;
  const first = invoke(script(true), root);
  assert.equal(first.status, 1, first.stderr);
  assert.equal(json(path.join(dir, 'results.json'))[0].status, 'not-run');
  assert.match(json(path.join(dir, 'results.json'))[0].reason, /quick deadline/);
  const status = path.join(dir, input.id, 'recommended/trivy/status.json');
  assert.equal(fs.existsSync(status), false);
  const second = invoke(script(false), root);
  assert.equal(second.status, 1, second.stderr);
  assert.equal(json(status).status, 'completed');
});
