'use strict';
// Google's transparency log of its own Android applications (developers.google.com/android/binary_transparency): an
// append-only list, signed, of the SHA-256 of each file Google releases. Read whole, as the leaf hashes of its Merkle
// tree (32 bytes per entry): nothing of the device is sent, and the signed root proves that the copy is complete.
const BASE = 'https://www.gstatic.com/android/binary_transparency/google1p/apk/';
const LOGS = Object.freeze({
 '2026-02': { path: '2026/02/', origin: 'android.transparency.goog/google1p/apk/2026/1',
  key: 'android.transparency.goog/google1p/apk/2026/1+fc654374+ATr9NQE0gvOtVfj5cCStUzdlflEp3oZoNHD8pImzPj5O' },
});
const TTL = 24 * 3600 * 1000, TILE = 256, CHUNK = 65536, HASH = 32, MAX_LEAVES = 2 ** 24;
const integer = (value, min, max) => Number.isSafeInteger(value) && value >= min && value <= max;
// https://c2sp.org/tlog-tiles: groups of three digits, all but the last marked with an x; a partial tile names its width.
function tilePath(n) {
 const digits = String(n), groups = digits.padStart(Math.ceil(digits.length / 3) * 3, '0').match(/.{3}/g);
 return groups.map((g, i) => i < groups.length - 1 ? 'x' + g : g).join('/');
}
function build(type, params = {}) {
 const keys = Object.keys(params || {}).sort().join(), log = Object.hasOwn(LOGS, String(params?.log)) ? LOGS[params.log] : null;
 const init = { headers: { Accept: 'application/octet-stream, text/plain' }, redirect: 'error' };
 if (log && type === 'checkpoint' && keys === 'log') return { url: BASE + log.path + 'checkpoint', init };
 if (log && type === 'tile' && keys === 'leaves,log,tile' && integer(params.tile, 0, MAX_LEAVES / TILE - 1) && integer(params.leaves, 1, TILE))
  return { url: `${BASE}${log.path}tile/0/${tilePath(params.tile)}${params.leaves < TILE ? `.p/${params.leaves}` : ''}`, init };
 // 256 tiles in one answer: only a proxy assembles it (assembleChunk), so that its clients do not send 256 requests.
 if (log && type === 'chunk' && keys === 'chunk,leaves,log' && integer(params.chunk, 0, MAX_LEAVES / CHUNK - 1) && integer(params.leaves, 1, CHUNK))
  return { url: `${BASE}${log.path}tile/0/`, init, proxyOnly: true };
 throw Error('invalid Android transparency log request');
}
module.exports = { id: 'android-log', source: 'android-log', label: 'Google application transparency log', ttlMs: TTL, TTL, OPERATOR_REGION: 'us', LOGS, TILE, CHUNK, HASH, MAX_LEAVES, tilePath, build, revalidateTypes: ['checkpoint'] };
