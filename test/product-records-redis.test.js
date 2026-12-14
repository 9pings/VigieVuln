'use strict';
// Redis version of a redis-server built from source (official image): read from the build-id literal that
// release.c concatenates, REDIS_VERSION REDIS_BUILD_ID REDIS_GIT_DIRTY REDIS_GIT_SHA1.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { acquireInventories } = require('../lib/artifacts/scan');

function temp(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-redis-banner-'));
  t.after(() => {
    require('../lib/cache/db').closeCacheDbs();
    fs.rmSync(dir, { recursive: true, force: true });
  });
  return dir;
}
// A minimal ELF whose only load segment is read-only data holding the text.
function elf(text) {
  const buf = Buffer.alloc(1024);
  buf.set([127, 69, 76, 70, 2, 1, 1]);
  buf.writeUInt16LE(3, 16);
  buf.writeUInt16LE(62, 18);
  buf.writeBigUInt64LE(64n, 32);
  buf.writeUInt16LE(56, 54);
  buf.writeUInt16LE(1, 56);
  buf.writeUInt32LE(1, 64);
  buf.writeUInt32LE(4, 68);
  buf.writeBigUInt64LE(960n, 96);
  buf.write(text, 321, 'latin1');
  return buf;
}

test('redis-server: the version comes from the build-id literal, only where its boundary is certain', async t => {
  const root = path.join(temp(t), 'root');
  fs.mkdirSync(root);
  const put = (name, text) => fs.writeFileSync(path.join(root, name), elf(text));
  // The literal as found in /usr/local/bin/redis-server of redis:7.2.5-alpine (read-only segment, once).
  put('redis-server', '\x00unknown command\0' + '7.2.5buildkitsandbox-1725664951000000000\0zipEntrySafe\0');
  fs.mkdirSync(path.join(root, 'digit-host'));
  // A host name that starts with a digit leaves the end of the version unknown.
  fs.writeFileSync(path.join(root, 'digit-host', 'redis-server'), elf('\x004.0.11841ce7054bd9-1542359302000000000\0'));
  fs.mkdirSync(path.join(root, 'epoch-only'));
  // With SOURCE_DATE_EPOCH the build id is the epoch alone: no boundary either.
  fs.writeFileSync(path.join(root, 'epoch-only', 'redis-server'), elf('\x007.2.51725664951000000000\0'));
  fs.mkdirSync(path.join(root, 'two'));
  fs.writeFileSync(path.join(root, 'two', 'redis-server'), elf('\x007.2.5host-1725664951000000000\x007.4.1host-1725664951000000000\0'));
  // The same literal in Valkey: the Redis banner applies to redis-server only.
  put('valkey-server', '\x008.0.1buildkitsandbox-1725664951000000000\0');
  const [target] = await acquireInventories(root, { offline: true });
  const version = file => target.deps.find(d => d.artifactPath === file)?.version ?? null;
  const redis = target.deps.find(d => d.artifactPath === 'redis-server');
  assert.equal(redis.version, '7.2.5');
  assert.equal(redis.binaryEvidence.product, 'redis');
  assert.equal(redis.binaryEvidence.source, 'embedded-version-banner');
  assert.equal(version('digit-host/redis-server'), null);
  assert.equal(version('epoch-only/redis-server'), null);
  assert.equal(version('two/redis-server'), null, 'two versions in one file give none');
  assert.notEqual(target.deps.find(d => d.artifactPath === 'valkey-server')?.binaryEvidence?.product, 'redis');
});
