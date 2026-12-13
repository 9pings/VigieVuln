'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { ROOT, mkdir, write, json, digest } = require('./core');
const { repin, selectTag } = require('./repin');

const scratch = fs.mkdtempSync(mkdir(path.join(ROOT, 'tests')) + '/regression-');
test.after(() => fs.rmSync(scratch, { recursive: true, force: true }));
const a = 'a'.repeat(40), b = 'b'.repeat(40);
function corpus(name, inputs, extra = []) {
  const dir = mkdir(path.join(scratch, name));
  write(path.join(dir, 'corpus.json'), { inputs });
  if (extra.length) write(path.join(dir, 'corpus.d/family.json'), { inputs: extra });
  return dir;
}
const source = id => ({ id, kind: 'source', repository: 'public/example', commit: a });
const response = value => new Response(JSON.stringify(value));

test('repin: one GitHub request per movable input, default branch/date, dry run and file ownership', async () => {
  const fixed = { ...source('fixed'), pin: 'fixed' };
  const dir = corpus('pins', [fixed, source('default')], [{ ...source('branch'), branch: 'release/1' }]);
  const before = fs.readFileSync(path.join(dir, 'corpus.json'), 'utf8');
  const calls = [];
  const fetcher = async (url, options) => { calls.push({ url: new URL(url), options }); return response([{ sha: b }]); };
  const options = { dir, fetcher, now: new Date('2026-12-13T12:00:00Z'), token: '' };
  const dry = await repin({ ...options, dryRun: true });
  assert.equal(dry.asOf, '2026-11-13');
  assert.equal(calls.length, 2);
  assert.equal(calls[0].options.headers.Authorization, undefined);
  assert.equal(calls[0].url.searchParams.get('sha'), null);
  assert.equal(calls[1].url.searchParams.get('sha'), 'release/1');
  assert.equal(calls[0].url.searchParams.get('until'), '2026-11-13T23:59:59Z');
  assert.equal(calls[0].url.searchParams.get('per_page'), '1');
  assert.equal(fs.readFileSync(path.join(dir, 'corpus.json'), 'utf8'), before);
  assert.equal(json(path.join(dir, 'corpus.d/family.json')).inputs[0].commit, a);
  await repin(options);
  const saved = json(path.join(dir, 'corpus.json'));
  assert.deepEqual(saved.inputs[0], fixed);
  assert.equal(saved.inputs[1].commit, b);
  assert.equal(saved.inputs[1].pinnedAsOf, '2026-11-13');
  assert.equal(saved.inputs[1].pinnedAt, '2026-12-13T12:00:00.000Z');
  assert.equal(json(path.join(dir, 'corpus.d/family.json')).inputs[0].commit, b);
  assert.equal(fs.readFileSync(path.join(dir, 'corpus.json'), 'utf8'), JSON.stringify(saved, null, 2) + '\n');
  await assert.rejects(repin({ ...options, asOf: '2026-02-30' }), /Invalid as-of/);
});

test('repin: rate limit stops immediately, reports unfinished inputs, preserves fixed pins', async () => {
  const dir = corpus('limited', [source('first'), source('limited'), { ...source('fixed'), pin: 'fixed' }, source('last')]);
  let calls = 0;
  const result = await repin({ dir, asOf: '2026-01-01', fetcher: async () => ++calls === 1 ? response([{ sha: b }]) :
    new Response('{}', { status: 403, headers: { 'x-ratelimit-remaining': '0' } }) });
  assert.equal(calls, 2); assert.equal(result.remaining, 2); assert.equal(result.failed, true);
  assert.deepEqual(json(path.join(dir, 'corpus.json')).inputs.map(i => i.commit), [b, a, a, a]);
});

test('repin: select embedded dates, Ubuntu revisions and platform digest, never latest/push date', async () => {
  assert.equal(selectTag(['bookworm-20261114-slim', 'bookworm-20261113-slim', 'bookworm-20260230-slim', 'latest'], '^bookworm-(\\d{8})-slim$', '2026-11-13'), 'bookworm-20261113-slim');
  assert.equal(selectTag(['noble-20261110.1', 'noble-20261110.10', 'noble-20261114'], '^noble-(\\d{8})(?:\\.\\d+)?$', '2026-11-13'), 'noble-20261110.10');
  const input = { id: 'image', kind: 'image', registry: 'registry-1.docker.io', repository: 'library/debian',
    platform: 'linux/amd64', digest: 'sha256:' + 'a'.repeat(64), tagPattern: '^bookworm-(\\d{8})-slim$',
    sizeBytes: 100, sizeBasis: 'Old manifest', originUrl: 'https://registry-1.docker.io/v2/library/debian/manifests/old' };
  const manifest = { schemaVersion: 2, config: { size: 1000 }, layers: [{ size: 30000000 }, { size: 20000000 }] };
  const pin = 'sha256:' + digest(JSON.stringify(manifest));
  const dir = corpus('images', [input, { ...input, id: 'undated', tagPattern: undefined }]);
  const urls = [];
  const result = await repin({ dir, asOf: '2026-11-13', fetcher: async url => {
    urls.push(url);
    if (url.includes('/token?')) return response({ token: 'public' });
    if (url.includes('/tags/')) return response({ tags: ['bookworm-20261110-slim', 'bookworm-20261114-slim'] });
    if (url.endsWith(encodeURIComponent(pin))) return response(manifest);
    return response({ manifests: [{ digest: pin, platform: { os: 'linux', architecture: 'amd64' } }] });
  } });
  assert.equal(urls.length, 4); assert.ok(urls[2].endsWith('bookworm-20261110-slim'));
  assert.equal(result.rows[0].new, pin);
  const saved = json(path.join(dir, 'corpus.json')).inputs[0];
  assert.equal(saved.sizeBytes, 50001000);
  assert.equal(saved.sizeBasis, 'Compressed config and layer descriptor sizes from platform manifest');
  assert.equal(saved.originUrl, `https://registry-1.docker.io/v2/library/debian/manifests/${encodeURIComponent(pin)}`);
  assert.match(result.rows[1].status, /not re-pinnable/);
});

test('repin image metadata: direct manifests, invalid sizes and dry-run', async () => {
  for (const [name, manifest] of Object.entries({ valid: { config: { size: 20 }, layers: [{ size: 20000000 }] },
    missing: { config: {}, layers: [] }, negative: { config: { size: 1 }, layers: [{ size: -1 }] },
    overflow: { config: { size: Number.MAX_SAFE_INTEGER }, layers: [{ size: 1 }] } })) {
    const input = { id: 'image', kind: 'image', registry: 'registry-1.docker.io', repository: 'library/debian',
      platform: 'linux/amd64', digest: 'sha256:' + 'a'.repeat(64), sizeBytes: 10, tagPattern: '^bookworm-(\\d{8})$' };
    const dir = corpus('metadata-' + name, [input]), file = path.join(dir, 'corpus.json');
    const before = fs.readFileSync(file, 'utf8');
    const fetcher = async url => url.includes('/token?') ? response({ token: 'public' }) :
      url.includes('/tags/') ? response({ tags: ['bookworm-20261110'] }) : response(manifest);
    await repin({ dir, asOf: '2026-11-13', fetcher, dryRun: true });
    assert.equal(fs.readFileSync(file, 'utf8'), before);
    const result = await repin({ dir, asOf: '2026-11-13', fetcher });
    if (name === 'valid') assert.equal(json(file).inputs[0].sizeBytes, 20000020);
    else {
      assert.equal(result.failed, true);
      assert.equal(fs.readFileSync(file, 'utf8'), before);
    }
  }
});

test('repin refuses platform metadata that does not match the selected digest', async () => {
  const input = { id: 'image', kind: 'image', registry: 'registry-1.docker.io', repository: 'library/debian',
    platform: 'linux/amd64', digest: 'sha256:' + 'a'.repeat(64), sizeBytes: 10, tagPattern: '^bookworm-(\\d{8})$' };
  const dir = corpus('wrong-manifest', [input]), file = path.join(dir, 'corpus.json');
  const before = fs.readFileSync(file, 'utf8');
  const pin = 'sha256:' + 'b'.repeat(64);
  const result = await repin({ dir, asOf: '2026-11-13', fetcher: async url => {
    if (url.includes('/token?')) return response({ token: 'public' });
    if (url.includes('/tags/')) return response({ tags: ['bookworm-20261110'] });
    if (url.endsWith(encodeURIComponent(pin))) return response({ config: { size: 10 }, layers: [] });
    return response({ manifests: [{ digest: pin, platform: { os: 'linux', architecture: 'amd64' } }] });
  } });
  assert.equal(result.failed, true);
  assert.match(result.rows[0].status, /digest mismatch/);
  assert.equal(fs.readFileSync(file, 'utf8'), before);
});


test('repin uses checked HTTPS for redirects and does not forward credentials across origins', async t => {
  const dir = corpus('checked-redirects', [source('first')]), calls = [];
  t.mock.method(require('./egress-proxy'), 'publicFetch', async (url, options) => {
    calls.push({ url, options });
    if (calls.length === 1) return new Response(null, { status: 302, headers: { location: 'https://public.example/commits' } });
    return response([{ sha: b }]);
  });
  const result = await repin({ dir, asOf: '2026-01-01', token: 'fixture-token' });
  assert.equal(result.failed, false); assert.equal(calls.length, 2);
  assert.equal(calls[0].options.headers.Authorization, 'Bearer fixture-token');
  assert.equal(calls[1].options.headers.Authorization, undefined);
  assert.equal(calls[1].url, 'https://public.example/commits');
  assert.equal(json(path.join(dir, 'corpus.json')).inputs[0].commit, b);
});

test('repin refuses private redirects, hostile JSON and oversized metadata without changing pins', async t => {
  for (const [name, body, expected] of [
    ['depth', '['.repeat(65) + '0' + ']'.repeat(65), /depth limit/],
    ['key', '[{"sha":"' + b + '","__proto__":{}}]', /Unsafe JSON key/],
    ['size', ' '.repeat(10_000_001), /Metadata size limit/],
    ['utf8', Buffer.from([34, 255, 34]), /encoded data/],
    ['private', null, /private-address/],
    ['downgrade', null, /Public HTTPS/],
  ]) {
    const dir = corpus('hostile-' + name, [source('first')]), file = path.join(dir, 'corpus.json');
    const before = fs.readFileSync(file, 'utf8'); let calls = 0;
    const mock = t.mock.method(require('./egress-proxy'), 'publicFetch', async url => {
      calls++;
      if (name === 'private' || name === 'downgrade') {
        if (url.includes('private.example')) throw Error('private-address');
        return new Response(null, { status: 302, headers: { location: name === 'private' ? 'https://private.example/a' : 'http://public.example/a' } });
      }
      return new Response(body);
    });
    const result = await repin({ dir, asOf: '2026-01-01' });
    mock.mock.restore();
    assert.equal(result.failed, true, name); assert.match(result.rows[0].status, expected, name);
    assert.equal(calls, name === 'private' ? 2 : 1);
    assert.equal(fs.readFileSync(file, 'utf8'), before);
  }
});
