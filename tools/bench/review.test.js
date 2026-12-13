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
    container.enabled = () => true; container.describe = () => ({ engine: 'none (test)' }); container.startNetwork = () => () => {}; container.wrap = (command, args) => ({ name: null, launcher: [command, args] });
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

test('OSV no-package exit remains empty inventory; linked evidence and egress failures remain failures', () => {
  for (const attack of ['none', 'raw-link', 'stderr-link', 'egress']) {
    const root = mkdir(path.join(scratch, 'osv-' + attack)), dir = path.join(root, 'runs/run');
    write(path.join(dir, 'run.json'), { id: 'run', startedAt: '2026-12-01', inputs: [input], corpusInputs: [input],
      tools: ['osv-scanner'], modes: ['recommended'], options: {}, preparation: [] });
    const sentinel = path.join(root, 'sentinel'); fs.writeFileSync(sentinel, 'unchanged');
    const result = invoke(`
      const fs=require('node:fs'), path=require('node:path');
      const core=require(${JSON.stringify(require.resolve('./core'))});
      core.execute=async (command,args,{dir}) => {
        core.mkdir(path.join(dir,'output'));
        ${attack === 'stderr-link' ? `fs.symlinkSync(${JSON.stringify(sentinel)},path.join(dir,'stderr.log'));` : "fs.writeFileSync(path.join(dir,'stderr.log'),'No package sources found');"}
        ${attack === 'raw-link' ? `fs.symlinkSync(${JSON.stringify(sentinel)},path.join(dir,'output/raw.json'));` : ''}
        return {exitCode:128,failure:${attack === 'egress' ? "'egress-refused'" : 'null'}};
      };
      const c=require(${JSON.stringify(require.resolve('./container'))});
      c.enabled=()=>true;c.describe=()=>({engine:'fixture'});c.startNetwork=()=>()=>{};
      const r=require(${JSON.stringify(require.resolve('./runners'))});
      r.setup=async()=>({executable:'fixture'});r.databaseMetadata=()=>({});
      require(${JSON.stringify(require.resolve('./acquire'))}).source=async()=>({path:'fixture'});
      process.argv=[process.execPath,'--resume','run','--alias-limit','0'];
      require(${JSON.stringify(require.resolve('./run'))}).main().catch(e=>{console.error(e);process.exitCode=2});
    `, root);
    assert.equal(result.status, 1, result.stderr);
    // results.json lists the scan; its document is in the scan's own normalized.json.
    const record = require('./core').attachDocuments(dir, json(path.join(dir, 'results.json')))[0];
    assert.equal(record.status, attack === 'none' ? 'empty-inventory' : 'failed');
    if (attack === 'none') assert.equal(record.normalized.components.length, 0);
    else assert.equal(record.normalized, undefined);
    assert.equal(fs.readFileSync(sentinel, 'utf8'), 'unchanged');
    assert.ok(json(path.join(dir, 'verdict.json')).reasons.length > 0);
  }
});

test('ephemeral never removes inputs after a lock or shutdown failure', () => {
  for (const phase of ['start', 'stop']) {
    const root = mkdir(path.join(scratch, 'cleanup-' + phase)), dir = path.join(root, 'runs/run');
    write(path.join(dir, 'run.json'), { id: 'run', startedAt: '2026-12-01', inputs: [input],
      tools: ['trivy'], modes: ['recommended'], options: {}, preparation: [] });
    const receipt = path.join(root, 'inputs', input.id, 'receipt.json');
    write(receipt, { hashes: { fixture: 'synthetic' } });
    const result = invoke(`
      const c=require(${JSON.stringify(require.resolve('./container'))});
      c.enabled=()=>true;c.describe=()=>({engine:'fixture'});
      c.startNetwork=()=>{${phase === 'start' ? "throw Error('fixture lock failure');" : "return ()=>{throw Error('fixture shutdown failure')};"}};
      const r=require(${JSON.stringify(require.resolve('./runners'))});
      r.setup=async()=>{throw Error('fixture setup failure')};
      require(${JSON.stringify(require.resolve('./acquire'))}).source=async()=>({path:'fixture'});
      process.argv=[process.execPath,'--resume','run','--ephemeral','--alias-limit','0'];
      require(${JSON.stringify(require.resolve('./run'))}).main().catch(e=>{console.error(e);process.exitCode=2});
    `, root);
    assert.equal(result.status, 2, result.stderr);
    assert.match(result.stderr, /fixture (lock|shutdown) failure/);
    assert.equal(json(receipt).hashes.fixture, 'synthetic');
  }
});

test('signals retain their exit codes and inputs when shutdown fails', () => {
  for (const [signal, code] of [['SIGINT', 130], ['SIGTERM', 143]]) for (const fails of [false, true]) {
    const root = mkdir(path.join(scratch, `signal-${signal}-${fails}`)), dir = path.join(root, 'runs/run');
    write(path.join(dir, 'run.json'), { id: 'run', startedAt: '2026-12-01', inputs: [input],
      tools: ['trivy'], modes: ['recommended'], options: {}, preparation: [] });
    const receipt = path.join(root, 'inputs', input.id, 'receipt.json');
    write(receipt, { hashes: { fixture: 'synthetic' } });
    const result = invoke(`
      const c=require(${JSON.stringify(require.resolve('./container'))});
      c.enabled=()=>true;c.describe=()=>({engine:'fixture'});
      c.startNetwork=()=>()=>{console.log('STOP');${fails ? "throw Error('fixture shutdown failure');" : ''}};
      require(${JSON.stringify(require.resolve('./runners'))}).setup=()=>new Promise(()=>{
        setInterval(()=>{},1000);
        process.kill(process.pid,${JSON.stringify(signal)});
      });
      process.argv=[process.execPath,'--resume','run','--ephemeral','--alias-limit','0'];
      require(${JSON.stringify(require.resolve('./run'))}).main().catch(e=>{console.error(e);process.exitCode=2});
    `, root);
    assert.equal(result.status, code, result.stderr);
    assert.equal(result.signal, null);
    assert.equal(result.stdout.trim(), 'STOP');
    assert.equal(result.stderr, fails ? 'Bench failed: fixture shutdown failure\n' : '');
    assert.equal(json(receipt).hashes.fixture, 'synthetic');
  }
});

test('run reuse retains acquisition fingerprints and replacement receipts', () => {
  const root = mkdir(path.join(scratch, 'fingerprint')), corpus = path.join(root, 'corpus.json');
  const body = 'synthetic file', sha = require('./core').digest(body);
  const spec = { ...input, commit: undefined, repository: undefined, kind: 'file', fileType: 'sbom', filename: 'fixture.json', url: 'https://fixture.invalid/fixture.json',
    sha256: sha, expandedCeilingBytes: 1000 };
  write(corpus, { inputs: [spec] });
  const script = `
    const path=require('node:path'),fs=require('node:fs');
    const core=require(${JSON.stringify(require.resolve('./core'))});
    core.execute=async()=>({exitCode:0});
    const c=require(${JSON.stringify(require.resolve('./container'))});
    c.enabled=()=>true;c.describe=()=>({engine:'fixture'});c.startNetwork=()=>()=>{};
    const r=require(${JSON.stringify(require.resolve('./runners'))});
    r.setup=async()=>({executable:'fixture'});r.databaseMetadata=()=>({});
    r.command=(tool,input,target,dir)=>{
      const raw=path.join(dir,'output/raw.json');
      core.write(raw,{SchemaVersion:2,ArtifactName:'fixture',Results:[]});
      return {executable:'fixture',args:[],raw,inventory:path.join(dir,'output/inventory.cdx.json')};
    };
    require(${JSON.stringify(require.resolve('./repin'))}).corpusFiles=()=>[${JSON.stringify(corpus)}];
    require(${JSON.stringify(require.resolve('./egress-proxy'))}).publicFetch=async()=>{
      fs.appendFileSync(path.join(core.ROOT,'fetches'),'fetch\\n');
      return new Response(${JSON.stringify(body)});
    };
    process.argv=[process.execPath,'--inputs','fixture','--tools','trivy','--modes','recommended','--reuse','--alias-limit','0'];
    require(${JSON.stringify(require.resolve('./run'))}).main().catch(e=>{console.error(e);process.exitCode=2});
  `;
  for (const change of [{}, { why: 'Only the explanation changed' }, { filename: 'renamed.json' }]) {
    write(corpus, { inputs: [{ ...spec, ...change }] });
    const result = invoke(script, root); assert.equal(result.status, 1, result.stderr);
  }
  assert.equal(fs.readFileSync(path.join(root, 'fetches'), 'utf8'), 'fetch\nfetch\n');
  const replacements = fs.readdirSync(path.join(root, 'runs')).map(id => path.join(root, 'runs', id, 'replaced-inputs/fixture.json')).filter(fs.existsSync);
  assert.equal(replacements.length, 1);
  assert.equal(json(replacements[0]).identity, sha);
  assert.ok(json(path.join(root, 'inputs/fixture/receipt.json')).path.endsWith('/renamed.json'));
});
