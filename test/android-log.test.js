'use strict';
// Google's transparency log of its applications: signature, tiles, incremental copy, comparison. Synthetic log, no network.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { LOGS, TILE, HASH, tilePath, build } = require('../lib/providers/android-log');
const D = require('../lib/providers/android-log/data');
const router = require('../lib/providers');

const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
const ORIGIN = 'example.test/log', ID = 'aabbccdd';
const log = { path: LOGS['2026-02'].path, origin: ORIGIN, key: `${ORIGIN}+${ID}+${Buffer.concat([Buffer.from([1]), publicKey.export({ format: 'der', type: 'spki' }).subarray(12)]).toString('base64')}` };
const release = n => ({ sha256: crypto.createHash('sha256').update('file ' + n).digest('hex'), name: 'com.google.app' + n % 7, versionCode: String(n) });
const all = Buffer.concat(Array.from({ length: 66000 }, (_, n) => { const r = release(n); return D.leafOf(r.sha256, r.name, r.versionCode); }));
function checkpoint(size, { key = privateKey, root = D.leavesHash(all.subarray(0, size * HASH)).toString('base64') } = {}) {
	const body = `${ORIGIN}\n${size}\n${root}\n`;
	return `${body}\n\u2014 other.test/witness AAAAAAAA\n\u2014 ${ORIGIN} ${Buffer.concat([Buffer.from(ID, 'hex'), crypto.sign(null, Buffer.from(body), key)]).toString('base64')}\n`;
}
// The server of the log: `size` entries, its requests counted, an answer altered by `alter(url, bytes)`.
function server(size, { text = checkpoint(size), alter = (url, b) => b } = {}) {
	const urls = [], tiles = new Map();
	for (let t = 0; t * TILE < size; t++) { const w = Math.min(TILE, size - t * TILE); tiles.set('tile/0/' + tilePath(t) + (w < TILE ? '.p/' + w : ''), all.subarray(t * TILE * HASH, (t * TILE + w) * HASH)); }
	const fetcher = async url => {
		urls.push(String(url)); const name = String(url).split('/2026/02/')[1];
		if (name === 'checkpoint') return new Response(text);
		return tiles.has(name) ? new Response(alter(name, tiles.get(name))) : new Response('', { status: 404 });
	};
	return { fetcher, urls };
}
const dir = t => { const d = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-android-log-')); t.after(() => { require('../lib/cache/db').closeCacheDbs?.(); fs.rmSync(d, { recursive: true, force: true }); }); return d; };
const read = (cacheDir, s, more = {}) => D.readLog('2026-02', { cacheDir, log, fetcher: s?.fetcher, ...more });
test.beforeEach(() => router.configureResourceRoute({ proxyUrl: null, hosted: false, store: null, hostedStore: null, fetcher: null, health: null, circuits: null }));

test('tile paths and requests are those of the specification, nothing else is accepted', () => {
	assert.equal(tilePath(0), '000'); assert.equal(tilePath(999), '999'); assert.equal(tilePath(6807), 'x006/807'); assert.equal(tilePath(1234067), 'x001/x234/067');
	assert.match(build('tile', { log: '2026-02', tile: 6807, leaves: 53 }).url, /2026\/02\/tile\/0\/x006\/807\.p\/53$/);
	for (const bad of [['tile', { log: '2026-02', tile: -1, leaves: 1 }], ['tile', { log: '2026-02', tile: 0, leaves: 257 }], ['tile', { log: '__proto__', tile: 0, leaves: 1 }], ['checkpoint', { log: '2026-02', x: 1 }], ['entries', { log: '2026-02' }]])
		assert.throws(() => build(...bad));
});

test('a real checkpoint of Google is accepted with its published key, an altered one is not', () => {
	const text = fs.readFileSync(path.join(__dirname, 'fixtures/android-log-checkpoint.txt'), 'utf8');
	assert.ok(D.readCheckpoint(text, LOGS['2026-02']).size > 1e6);
	assert.throws(() => D.readCheckpoint(text.replace(/^(\d+)$/m, n => String(+n + 1)), LOGS['2026-02']), /signature/);
});

test('the log is read once, then only its new entries; files are found by hash, package and version', async t => {
	const cacheDir = dir(t), first = server(65700), one = await read(cacheDir, first);
	assert.equal(one.error, null); assert.equal(one.size, 65700); assert.equal(first.urls.length, 1 + Math.ceil(65700 / TILE));
	assert.deepEqual(D.findFiles(one, [release(0), release(65699), release(65700), { ...release(5), versionCode: '6' }, { ...release(5), name: 'com.other' }]), [true, true, false, false, false]);
	const again = server(65700); await read(cacheDir, again); assert.equal(again.urls.length, 0);
	const later = server(66000), two = await read(cacheDir, later, { refresh: true });
	assert.equal(two.error, null); assert.equal(later.urls.length, 1 + 2);	// tile 256 (partial, now longer) and tile 257
	assert.deepEqual(D.findFiles(two, [release(1), release(65700)]), [true, true]);
	const offline = await read(cacheDir, null, { offline: true, fetcher: () => assert.fail('network offline') });
	assert.equal(offline.size, 66000); assert.deepEqual(D.findFiles(offline, [release(65999)]), [true]);
});

test('an altered, truncated, shortened or wrongly signed log is refused and the saved copy stays', async t => {
	const cacheDir = dir(t); await read(cacheDir, server(1000));
	const other = crypto.generateKeyPairSync('ed25519').privateKey;
	for (const [bad, reason] of [
		[server(2000, { alter: (n, b) => n === 'tile/0/005' ? Buffer.concat([b.subarray(1), b.subarray(0, 1)]) : b }), /signed root/],
		[server(2000, { alter: (n, b) => n === 'tile/0/005' ? b.subarray(0, 100) : b }), /truncated/],
		[server(2000, { alter: (n, b) => n === 'tile/0/005' ? Buffer.concat([b, b]) : b }), /larger/],
		[server(2000, { text: checkpoint(2000, { key: other }) }), /signature/],
		[server(900), /shorter/],
	]) {
		const result = await read(cacheDir, bad, { refresh: true });
		assert.match(result.error, reason); assert.equal(result.current, false); assert.equal(result.size, 1000);
		assert.deepEqual(D.findFiles(result, [release(999), release(1500)]), [true, false]);
	}
	assert.equal((await read(dir(t), server(2000, { alter: (n, b) => Buffer.alloc(b.length) }))).size, 0);
});

test('a proxy that does not know the log is named as such; one that does sends whole chunks, still verified', async t => {
	router.configureResourceRoute({ proxyUrl: 'https://proxy.test', hosted: false });
	// An older proxy: the public log is read at its source, unless the scan allows no direct request.
	const old = source => ({ fetcher: async (url, init) => String(url).startsWith('https://proxy.test') ? new Response('{"error":"unknown provider"}', { status: 400 }) : source(url, init) });
	assert.equal((await read(dir(t), old(server(1000).fetcher))).size, 1000);
	const missing = await read(dir(t), old(async () => { throw Error('proxy-only: blocked'); }));
	assert.equal(missing.size, 0); assert.equal(missing.notServed, true);
	const asked = [], proxy = forged => ({ fetcher: async (url, init) => {
		const { type, params } = JSON.parse(init.body); asked.push(type);
		return new Response(type === 'checkpoint' ? checkpoint(66000) : forged ? Buffer.alloc(params.leaves * HASH) : all.subarray(params.chunk * 65536 * HASH, (params.chunk * 65536 + params.leaves) * HASH));
	} });
	const ok = await read(dir(t), proxy(false));
	assert.equal(ok.error, null); assert.deepEqual(asked, ['checkpoint', 'chunk', 'chunk']);
	assert.match((await read(dir(t), proxy(true))).error, /signed root/);
});

test('applications of a device: releases of Google are recognised whoever installed them, absence is no verdict', async t => {
	const { assessAndroidApplications } = require('../lib/artifacts/android-applications'), { LISTS } = require('../lib/providers/app-indicators');
	const cacheDir = dir(t), app = (n, name, path, extra = []) => ({ manager: 'android-apk', name, version: String(n), installEvidence: { path, longVersionCode: String(n), versionName: '1', origin: { installer: null, initiator: 'com.android.shell' }, files: [{ name: 'base.apk', sha256: release(n).sha256 }, ...extra] } });
	const google = n => app(n, release(n).name, `/data/app/${n}/base.apk`);
	const target = { id: 't', deps: [google(3), app(4, release(5).name, '/data/app/4/base.apk'), { ...google(6), installEvidence: { ...google(6).installEvidence, files: [...google(6).installEvidence.files, { name: 'split.apk', sha256: 'a'.repeat(64) }] } },
		app(7, 'org.example.app', '/data/app/7/base.apk'), app(8, 'com.google.factory', '/product/app/8/8.apk')] };
	await read(cacheDir, server(1000));
	// The saved copy is the synthetic one: offline, its signature was checked when it was read.
	const { summary } = await assessAndroidApplications(target, { cacheDir, offline: true }), g = summary.google;
	assert.deepEqual([g.recognised, g.partly, g.absent, g.absentFactory], [[release(3).name], [release(6).name], [release(5).name], 1]);
	assert.deepEqual(summary.outside.filter(x => x.googleRelease).map(x => x.package), [release(3).name]);
	assert.equal(Object.keys(LISTS).length, summary.known.lists.length);
	assert.equal((await assessAndroidApplications({ id: 'i', deps: [target.deps[4]] }, { cacheDir, offline: true })).summary.google, undefined, 'a factory image does not read the log');
	assert.equal((await assessAndroidApplications(target, { cacheDir: dir(t), offline: true })).summary.google.status, 'not-read');
	assert.equal((await assessAndroidApplications(target, { cacheDir, offline: true, distributionSourceRegion: 'eu' })).summary.google.status, 'excluded');
});

test('a device is named by its maker and product; a complete collection is no failed check', () => {
	const { targetName } = require('../lib/artifacts/system-report'), { checkKind, LIMIT } = require('../lib/scan/reliability');
	const distribution = { id: 'android', name: 'Android', versionId: '16', android: { fingerprint: 'google/sdk_gphone64/emu64:16/X/1:user/release-keys' } };
	assert.equal(targetName({ id: 'android-device:sha256:00', metadata: {}, distribution }), 'google sdk_gphone64 · Android 16');
	assert.equal(targetName({ id: 'android-device:sha256:00', metadata: {}, distribution: { ...distribution, android: {} } }), 'Android');
	assert.equal(checkKind({ collector: 'android-adb-scope', execution: 'partial' }), LIMIT || 'limit');
	assert.notEqual(checkKind({ collector: 'android-adb-files', execution: 'partial' }), 'limit');
});

test('a damaged saved copy recognises nothing offline, and is read again online', async t => {
	const cacheDir = dir(t), source = server(66000), { createCacheRepository } = require('../lib/cache/repository');
	await read(cacheDir, source);
	const repo = createCacheRepository(cacheDir), { chunks } = repo.get(D.NAMESPACE, '2026-02').value, key = '2026-02:' + chunks[1].hash;
	const altered = Buffer.from(repo.get(D.NAMESPACE, key).value); altered[40] ^= 1; repo.put(D.NAMESPACE, key, altered);
	const offline = await read(cacheDir, null, { offline: true, fetcher: () => assert.fail('network offline') });
	assert.throws(() => D.findFiles(offline, [release(1)]), /damaged/);
	const again = server(66000), repaired = await read(cacheDir, again);
	assert.equal(repaired.error, null); assert.ok(again.urls.length < 10, 'only the damaged part is read');
	assert.deepEqual(D.findFiles(repaired, [release(1), release(65999)]), [true, true]);
});

test('a saved state that is incomplete, or cannot be decoded, is no copy: offline says so, online reads the log again', async t => {
	const cacheDir = dir(t); await read(cacheDir, server(66000));
	const repo = require('../lib/cache/repository').createCacheRepository(cacheDir), good = repo.get(D.NAMESPACE, '2026-02').value;
	for (const broken of [{ ...good, chunks: good.chunks.slice(0, 1) }, { ...good, root: 'x' }]) {
		repo.put(D.NAMESPACE, '2026-02', broken);
		assert.equal((await read(cacheDir, null, { offline: true, fetcher: () => assert.fail('network offline') })).size, 0);
	}
	const again = await read(cacheDir, server(66000));
	assert.equal(again.error, null); assert.deepEqual(D.findFiles(again, [release(65999)]), [true]);
	const undecodable = { get: (ns, key) => { if (key.includes(':')) throw Error('incorrect header check'); return repo.get(ns, key); }, put: (...a) => repo.put(...a), delete: (...a) => repo.delete(...a) };
	assert.equal((await read(cacheDir, server(66000), { cacheRepository: undecodable })).size, 66000);
});
