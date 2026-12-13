#!/usr/bin/env node
'use strict';
// Public TLS CONNECT only. Resolve once, reject the entire answer if any address is non-public,
// and connect to the checked address. Tool identity is a deployment property, never a request header.
const http = require('node:http');
const https = require('node:https');
const net = require('node:net');
const dns = require('node:dns').promises;
const fs = require('node:fs');

function isPrivate(address) {
  if (net.isIPv4(address)) {
    const [a, b, c] = address.split('.').map(Number);
    return a === 0 || a === 10 || a === 127 || a >= 224 || (a === 100 && b >= 64 && b <= 127) ||
      (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && (b === 168 || b === 0 || (b === 88 && c === 99))) ||
      (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) || (a === 203 && b === 0 && c === 113);
  }
  if (!net.isIPv6(address) || address.includes('%')) return true;
  // Accept only global unicast 2000::/3, excluding special-purpose 2001::/23,
  // documentation and 6to4. This also rejects every spelling of mapped IPv4 and NAT64.
  const normalized = new URL(`http://[${address}]/`).hostname.slice(1, -1);
  const words = normalized.split(':');
  const first = parseInt(words[0] || '0', 16), second = parseInt(words[1] || '0', 16);
  return first < 0x2000 || first > 0x3fff || first === 0x2002 ||
    (first === 0x2001 && (second < 0x200 || second === 0xdb8)) || (first === 0x3fff && second < 0x1000);
}
const localNetworks = () => Object.values(require('node:os').networkInterfaces()).flat().map(item => item.cidr).filter(Boolean);
function addressNumber(address) {
  if (net.isIPv4(address)) return address.split('.').reduce((n, octet) => (n << 8n) | BigInt(octet), 0n);
  const normalized = new URL(`http://[${address}]/`).hostname.slice(1, -1);
  const halves = normalized.split('::'), left = halves[0] ? halves[0].split(':') : [], right = halves[1] ? halves[1].split(':') : [];
  const words = halves.length === 2 ? [...left, ...Array(8 - left.length - right.length).fill('0'), ...right] : left;
  return words.reduce((n, word) => (n << 16n) | BigInt('0x' + word), 0n);
}
function inNetwork(address, cidr) {
  const [network, bits] = cidr.split('/'), family = net.isIP(address);
  if (!family || net.isIP(network) !== family) return false;
  const width = family === 4 ? 32 : 128, prefix = Number(bits);
  if (!Number.isInteger(prefix) || prefix < 0 || prefix > width) throw Error('invalid-denied-network');
  const shift = BigInt(width - prefix);
  return addressNumber(address) >> shift === addressNumber(network) >> shift;
}
function hostname(value) {
  if (typeof value !== 'string' || value.length > 253 || value.endsWith('.') || !value.includes('.') ||
      !value.split('.').every(part => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(part))) throw Error('malformed-host');
  const host = value.toLowerCase();
  // WHATWG canonicalization exposes decimal, octal, hex and shortened IPv4 spellings.
  if (new URL(`https://${host}`).hostname !== host || net.isIP(host)) throw Error('address-literal');
  return host;
}
function allowed(tool, host, allow) {
  const list = allow?.[tool];
  if (list === null) return true;
  if (!Array.isArray(list)) return false;
  return list.some(entry => entry === host || (entry.startsWith('.') && host.endsWith(entry)));
}
async function publicAddress(host, lookup = dns.lookup.bind(dns), denied = localNetworks()) {
  let timer;
  try {
    const answers = await Promise.race([lookup(host, { all: true }), new Promise((resolve, reject) => {
      timer = setTimeout(() => reject(Error('dns-timeout')), 5000);
    })]);
    if (!answers.length || answers.length > 64 || answers.some(a => isPrivate(a.address) || denied.some(cidr => inNetwork(a.address, cidr)))) throw Error('private-address');
    // The proxy exit bridge has IPv4 routing; validate every answer before choosing one.
    return (answers.find(answer => net.isIPv4(answer.address)) || answers[0]).address;
  } finally { clearTimeout(timer); }
}
// Used by host acquisition too: registry redirects and authentication realms are attacker-controlled.
async function publicFetch(url, options = {}) {
  const target = new URL(url);
  if (target.protocol !== 'https:' || target.username || target.password || (target.port && target.port !== '443')) throw Error('Public HTTPS required');
  const host = hostname(target.hostname), address = await publicAddress(host);
  return new Promise((resolve, reject) => {
    const request = https.request(target, { method: 'GET', headers: options.headers, signal: options.signal,
      agent: false, lookup: (name, opts, callback) => callback(null, opts.all ? [{ address, family: net.isIP(address) }] : address, net.isIP(address)) }, response => {
      const headers = new Headers();
      for (const [key, value] of Object.entries(response.headers)) if (value !== undefined) headers.set(key, Array.isArray(value) ? value.join(', ') : value);
      resolve(new Response(require('node:stream').Readable.toWeb(response), { status: response.statusCode, headers }));
    });
    request.on('error', reject); request.end();
  });
}

// A CONNECT tunnel must start with a bounded TLS ClientHello naming the authorized host.
// This is not TLS interception: payloads remain encrypted and their HTTP semantics are not inspected.
function clientHelloHost(data) {
  if (data.length < 5) return null;
  if (data[0] !== 22 || data[1] !== 3) throw Error('not-tls');
  const length = data.readUInt16BE(3);
  if (length > 18432 || length < 42) throw Error('bad-client-hello');
  if (data.length < length + 5) return null;
  const record = data.subarray(5, 5 + length);
  if (record[0] !== 1 || record.readUIntBE(1, 3) !== length - 4) throw Error('bad-client-hello');
  let offset = 38;
  const skip = size => { offset += size; if (offset > record.length) throw Error('bad-client-hello'); };
  skip(1 + record[offset]);
  skip(2 + record.readUInt16BE(offset));
  skip(1 + record[offset]);
  const end = offset + 2 + record.readUInt16BE(offset); skip(2);
  if (end !== record.length) throw Error('bad-client-hello');
  let host;
  while (offset < end) {
    const type = record.readUInt16BE(offset), size = record.readUInt16BE(offset + 2); skip(4);
    if (type === 0) {
      if (host || size < 6 || record.readUInt16BE(offset) !== size - 2 || record[offset + 2] !== 0 || record.readUInt16BE(offset + 3) !== size - 5) throw Error('bad-sni');
      host = hostname(record.subarray(offset + 5, offset + size).toString('ascii'));
    }
    skip(size);
  }
  if (!host) throw Error('missing-sni');
  return host;
}
function createProxy({ tool, allow, log, lookup, connect = net.connect, maxConnections = 4096,
  denied = localNetworks(), headerMs = 10000, idleMs = 120000, tunnelMs = 600000 } = {}) {
  const sockets = new Set(); let sequence = 0;
  const server = http.createServer({ maxHeaderSize: 8192, headersTimeout: headerMs, requestTimeout: headerMs }, (request, response) => {
    log({ tool, from: request.socket.remoteAddress, method: request.method, verdict: 'refused', reason: 'plain-http' });
    response.writeHead(403, { connection: 'close' }); response.end();
  });
  server.maxHeadersCount = 40;
  server.on('upgrade', (request, socket) => { log({ tool, verdict: 'refused', reason: 'upgrade' }); socket.destroy(); });
  server.on('connection', socket => {
    if (sockets.size >= maxConnections) {
      log({ tool, from: socket.remoteAddress, verdict: 'refused', reason: 'connection-limit' }); socket.destroy(); return;
    }
    sockets.add(socket);
    const timer = setTimeout(() => { log({ tool, verdict: 'refused', reason: 'header-timeout' }); socket.destroy(); }, headerMs);
    socket.headerTimer = timer;
    socket.on('error', () => socket.destroy());
    socket.on('close', () => { clearTimeout(timer); sockets.delete(socket); });
  });
  server.on('clientError', (error, socket) => {
    log({ tool, from: socket.remoteAddress, verdict: 'refused', reason: 'http-parser' }); socket.destroy();
  });
  server.on('connect', async (request, client, head) => {
    clearTimeout(client.headerTimer);
    const from = client.remoteAddress, requestId = ++sequence;
    const audit = entry => log({ requestId, ...entry });
    audit({ tool, from, host: String(request.url).slice(0, 300), verdict: 'requested' });
    let host, upstream;
    const close = () => { upstream?.destroy(); client.destroy(); };
    const lifetime = setTimeout(close, tunnelMs);
    client.once('close', () => { clearTimeout(lifetime); upstream?.destroy(); });
    client.setTimeout(headerMs, close);
    const refuse = reason => {
      audit({ tool, from, host: host || String(request.url).slice(0, 300), verdict: 'refused', reason });
      client.end('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n');
    };
    try {
      const match = /^([^:]+):443$/.exec(request.url || '');
      if (!match || head.length || request.headers['transfer-encoding'] || request.headers['content-length'] ||
          request.rawHeaders.length > 80) return refuse('malformed-connect');
      host = hostname(match[1]);
      if (!allowed(tool, host, allow)) return refuse('not-in-allowlist');
      const address = await publicAddress(host, lookup, denied);
      if (client.destroyed) return;
      // Acknowledge CONNECT, then validate the TLS greeting before opening the upstream socket.
      client.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      let greeting = Buffer.alloc(0);
      const hello = chunk => {
        try {
          if (greeting.length + chunk.length > 65536) throw Error('hello-size');
          greeting = Buffer.concat([greeting, chunk]);
          const sni = clientHelloHost(greeting);
          if (!sni) return;
          if (sni !== host) throw Error('sni-mismatch');
          client.removeListener('data', hello); client.pause();
          upstream = connect({ host: address, port: 443 });
          upstream.setTimeout(idleMs, close);
          upstream.once('error', () => { audit({ tool, host, verdict: 'failed', reason: 'upstream' }); close(); });
          upstream.once('close', close);
          upstream.once('connect', () => {
            audit({ tool, from, host, address, port: 443, verdict: 'allowed' });
            client.setTimeout(idleMs); upstream.write(greeting);
            upstream.pipe(client); client.pipe(upstream); client.resume();
          });
        } catch { audit({ tool, from, host, verdict: 'refused', reason: 'invalid-tls-hello' }); close(); }
      };
      client.on('data', hello);
    } catch (error) { refuse(error.message); }
  });
  server.destroyConnections = () => { for (const socket of sockets) socket.destroy(); };
  return server;
}

if (require.main === module) {
  const [logFile, allowFile, tool, subnet, deniedJson] = process.argv.slice(2);
  const allow = JSON.parse(fs.readFileSync(allowFile, 'utf8'));
  let bytes = fs.statSync(logFile).size;
  const log = entry => {
    const line = JSON.stringify({ at: new Date().toISOString(), ...entry }) + '\n';
    bytes += Buffer.byteLength(line);
    if (bytes > 16 * 1024 * 1024) process.exit(2); // No unlogged egress after exhaustion.
    fs.appendFileSync(logFile, line);
  };
  // Listen exclusively on the internal network; nothing is published on the host or exit network.
  const [network, bits] = subnet.split('/'), mask = (0xffffffff << (32 - Number(bits))) >>> 0;
  const number = ip => ip.split('.').reduce((n, octet) => ((n << 8) | Number(octet)) >>> 0, 0);
  const address = Object.values(require('node:os').networkInterfaces()).flat().find(item =>
    item.family === 'IPv4' && !item.internal && ((number(item.address) & mask) >>> 0) === ((number(network) & mask) >>> 0))?.address;
  if (!address || !net.isIPv4(network) || !Number.isInteger(Number(bits)) || Number(bits) < 8 || Number(bits) > 30) throw Error('Missing internal proxy interface');
  createProxy({ tool, allow, log, denied: [...localNetworks(), ...JSON.parse(deniedJson)] }).listen(3128, address, () => log({ event: 'listening', tool, address }));
}
module.exports = { localNetworks, inNetwork, isPrivate, hostname, allowed, publicAddress, publicFetch, clientHelloHost, createProxy };
