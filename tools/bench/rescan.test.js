'use strict';
// --rescan: a new run from a saved one, without the selected scans; the saved run is never modified.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs'), path = require('node:path'), os = require('node:os');

test('a rescan copies the saved run without the selected scans and leaves the saved run as it was', () => {
  const root = fs.mkdtempSync(path.join(process.env.TMPDIR || os.tmpdir(), 'bench-rescan-'));
  const saved = process.env.VIGIEVULN_BENCH_DATA;
  process.env.VIGIEVULN_BENCH_DATA = root;
  try {
    for (const id of Object.keys(require.cache)) if (id.includes(`${path.sep}tools${path.sep}bench${path.sep}`)) delete require.cache[id];
    const { rescanCopy } = require('./run');
    const from = path.join(root, 'runs', 'r1');
    const put = (rel, text) => { fs.mkdirSync(path.dirname(path.join(from, rel)), { recursive: true }); fs.writeFileSync(path.join(from, rel), text); };
    put('run.json', JSON.stringify({ id: 'r1', inputs: [{ id: 'a' }, { id: 'b' }], tools: ['vigievuln', 'trivy'], modes: ['recommended', 'offline'] }));
    for (const input of ['a', 'b']) for (const mode of ['recommended', 'offline']) for (const tool of ['vigievuln', 'trivy']) {
      put(`${input}/${mode}/${tool}/status.json`, JSON.stringify({ dir: path.join(from, input, mode, tool) }));
      put(`${input}/${mode}/${tool}/output/raw.json`, `${input}${mode}${tool}`);
    }
    const r = rescanCopy(from, { inputs: 'a', tools: 'vigievuln' });
    assert.deepEqual(r.scans, [{ input: 'a', mode: 'recommended', tool: 'vigievuln' }, { input: 'a', mode: 'offline', tool: 'vigievuln' }]);
    assert.equal(r.from, 'r1');
    assert.equal(fs.existsSync(path.join(r.dir, 'a/recommended/vigievuln')), false);
    assert.equal(fs.existsSync(path.join(r.dir, 'a/recommended/trivy/status.json')), true);
    const run = JSON.parse(fs.readFileSync(path.join(r.dir, 'run.json')));
    assert.equal(run.id, path.basename(r.dir)); assert.equal(run.derivedFrom, 'r1');
    // Every file is copied, never linked: the bench reads single-link files only, and the saved run stays unchanged.
    assert.equal(fs.statSync(path.join(r.dir, 'b/offline/trivy/output/raw.json')).nlink, 1);
    assert.equal(fs.readFileSync(path.join(r.dir, 'b/offline/trivy/output/raw.json'), 'utf8'), 'bofflinetrivy');
    fs.writeFileSync(path.join(r.dir, 'b/offline/trivy/status.json'), '{"changed":true}');
    assert.deepEqual(JSON.parse(fs.readFileSync(path.join(from, 'b/offline/trivy/status.json'), 'utf8')), { dir: path.join(from, 'b/offline/trivy') });
    // Each kept scan names its directory in the new run.
    assert.equal(JSON.parse(fs.readFileSync(path.join(r.dir, 'b/recommended/vigievuln/status.json'))).dir, path.join(r.dir, 'b/recommended/vigievuln'));
    assert.equal(fs.existsSync(path.join(from, 'a/recommended/vigievuln/status.json')), true);
  } finally {
    if (saved === undefined) delete process.env.VIGIEVULN_BENCH_DATA; else process.env.VIGIEVULN_BENCH_DATA = saved;
    fs.rmSync(root, { recursive: true, force: true });
  }
});
