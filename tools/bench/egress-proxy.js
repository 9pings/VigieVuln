#!/usr/bin/env node
'use strict';
// The only way out of the bench's internal network. An HTTPS CONNECT proxy that lets a scanner reach public hosts on
// port 443 and nothing else: no address of the machine, of its local network or of another container, whatever name
// resolves to it. With an allowlist, only the hosts it names. Every request is logged, allowed or refused.
const http = require('node:http');
const net = require('node:net');
const dns = require('node:dns').promises;
const fs = require('node:fs');

const [logFile, allowFile] = process.argv.slice(2);
const allow = allowFile && fs.existsSync(allowFile) ? JSON.parse(fs.readFileSync(allowFile, 'utf8')) : null;
const log = entry => fs.appendFileSync(logFile, JSON.stringify({ at: new Date().toISOString(), ...entry }) + '\n');

/** An address a scanner has no business reaching: loopback, private, link-local, carrier NAT, multicast, unspecified. */
function isPrivate(address) {
  if (net.isIPv4(address)) {
    const [a, b] = address.split('.').map(Number);
    return a === 0 || a === 10 || a === 127 || a >= 224 || (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 192 && b === 0) || (a === 198 && (b === 18 || b === 19));
  }
  const v6 = address.toLowerCase();
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(v6);
  if (mapped) return isPrivate(mapped[1]);
  return v6 === '::' || v6 === '::1' || /^f[cd]/.test(v6) || /^fe[89ab]/.test(v6) || /^ff/.test(v6) || /^64:ff9b:/.test(v6);
}
/** `host` is allowed for `tool` when no list exists for it, or when the list names it or a parent domain (".example.org"). */
function allowed(tool, host) {
  const list = allow?.[tool];
  if (!Array.isArray(list)) return true;
  return list.some(entry => entry === host || (entry.startsWith('.') && host.endsWith(entry)));
}
const tools = new Map(); // source address -> tool, announced by the first request of a container
const server = http.createServer((request, response) => {
  // Plain HTTP is never forwarded: a scanner's data sources are all HTTPS.
  log({ tool: tools.get(request.socket.remoteAddress) || null, from: request.socket.remoteAddress, method: request.method, url: String(request.url).slice(0, 300), verdict: 'refused', reason: 'plain-http' });
  response.writeHead(403, { 'content-type': 'text/plain' }); response.end('Only HTTPS CONNECT is forwarded.\n');
});
server.on('connect', async (request, client, head) => {
  const from = client.remoteAddress, tool = String(request.headers['proxy-authorization'] || '').startsWith('Basic ')
    ? Buffer.from(request.headers['proxy-authorization'].slice(6), 'base64').toString().split(':')[0] : tools.get(from) || null;
  if (tool) tools.set(from, tool);
  const match = /^([a-z0-9.-]{1,253}|\[[0-9a-f:.]+\]):(\d{1,5})$/i.exec(request.url || '');
  const refuse = reason => { log({ tool, from, host: match?.[1] || String(request.url).slice(0, 300), port: match ? Number(match[2]) : null, verdict: 'refused', reason });
    client.end('HTTP/1.1 403 Forbidden\r\n\r\n'); };
  if (!match) return refuse('malformed');
  const host = match[1].replace(/^\[|\]$/g, '').toLowerCase(), port = Number(match[2]);
  if (port !== 443) return refuse('port');
  if (net.isIP(host)) return refuse('address-literal');
  if (!allowed(tool, host)) return refuse('not-in-allowlist');
  let addresses;
  try { addresses = (await dns.lookup(host, { all: true })).map(a => a.address); } catch { return refuse('unresolved'); }
  // The connection goes to the address that was checked, never to a second resolution of the name.
  const address = addresses.find(a => !isPrivate(a));
  if (!address || addresses.some(isPrivate)) return refuse('private-address');
  const upstream = net.connect({ host: address, port });
  upstream.setTimeout(120000, () => upstream.destroy());
  upstream.once('connect', () => {
    log({ tool, from, host, port, address, verdict: 'allowed' });
    client.write('HTTP/1.1 200 Connection Established\r\n\r\n');
    if (head.length) upstream.write(head);
    upstream.pipe(client); client.pipe(upstream);
  });
  const close = () => { upstream.destroy(); client.destroy(); };
  upstream.once('error', () => { if (!client.destroyed) client.end('HTTP/1.1 502 Bad Gateway\r\n\r\n'); close(); });
  client.once('error', close); client.once('close', close);
});
if (require.main === module) server.listen(3128, '0.0.0.0', () => log({ event: 'listening', allowlist: allow ? Object.keys(allow) : null }));
module.exports = { isPrivate, allowed };
