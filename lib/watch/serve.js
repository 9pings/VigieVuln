'use strict';
/**
 * lib/watch/serve.js — `vigievuln watch serve`: a read-only mini server for the status page of a
 * watching machine.
 *
 * It answers GET and HEAD of three addresses, and nothing else:
 *   /, /status.html   the status page (lib/reports/status), which reads /status.json again every minute
 *   /status.json      the status of every entry (lib/watch/status.js), with the end of life each entry's
 *                     last findings name (not in the file lib/watch/status.js writes); never cached
 * There is no write route, no client management, no file served from a path: an address is one of the
 * three, or 404. It listens on the loopback interface by default; on loopback it also refuses requests
 * whose Host is not a loopback name (a web page cannot reach it by rebinding a domain name).
 * Sources are shown as lib/watch/status.js sanitises them (no password, no query).
 *
 * writePages(dir) writes the same pages as files (status.html, status.json) for any
 * static web server, or to open from disk.
 */
const fs = require('node:fs');
const path = require('node:path');
const http = require('node:http');
const store = require('./store');

const DEFAULT_PORT = 8765;
const LOOPBACK = new Set(['127.0.0.1', '::1', 'localhost']);
const isLoopback = host => LOOPBACK.has(String(host).replace(/^\[|\]$/g, '')) || /^127\.\d+\.\d+\.\d+$/.test(host);

// ---------------------------------------------------------------- data

// The findings and inventories of the last checks, read again only when the file changed.
const cache = new Map();
function readCached(file) {
	let stat;
	try { stat = fs.statSync(file); } catch { cache.delete(file); return null; }
	const hit = cache.get(file);
	if (hit && hit.mtimeMs === stat.mtimeMs && hit.size === stat.size) return hit.value;
	let value = null;
	try { value = JSON.parse(fs.readFileSync(file, 'utf8')); } catch { value = null; }
	cache.set(file, { mtimeMs: stat.mtimeMs, size: stat.size, value });
	return value;
}
function entryFile(entry, name) {
	if (!entry || !store.KINDS[entry.kind]) return null;
	try { store.checkName(entry.name); return path.join(store.dataDir(entry.kind, entry.name), name); } catch { return null; }
}
const findingsOf = entry => { const f = entryFile(entry, 'findings.json'); const doc = f && readCached(f); return doc && doc.schema === 'fad-findings/1' ? doc : null; };

/** status.json as served: lib/watch/status.js's document, with each entry's end of life. */
function statusDocument({ now = Date.now() } = {}) {
	const { buildStatus } = require('./status');
	const { enrichStatus } = require('../reports/status');
	return enrichStatus(buildStatus({ now }), { findingsOf, now });
}

// ---------------------------------------------------------------- pages

function pages(options) {
	const { statusPage, resolveTemplate } = require('../reports/status');
	const lang = options.lang === 'fr' ? 'fr' : 'en';
	// Resolved once: a refused template stops the server before it starts.
	const template = resolveTemplate(options.template, { vars: options.vars, lang });
	const common = { lang, template, title: options.title, refreshSeconds: options.refreshSeconds, foldFrom: options.foldFrom };
	return {
		status: (status, extra = {}) => statusPage(status, { ...common, ...extra }),
	};
}

/** Writes status.html and status.json into dir. → the files written */
function writePages(dir, options = {}) {
	const now = options.now ?? Date.now(), render = pages(options);
	const status = statusDocument({ now });
	fs.mkdirSync(dir, { recursive: true });
	const files = [];
	const write = (name, text) => { const file = path.join(dir, name); fs.writeFileSync(file, text); files.push(file); };
	write('status.json', JSON.stringify(status, null, 1) + '\n');
	write('status.html', render.status(status, { static: true, now }).html);
	return files;
}

// ---------------------------------------------------------------- server

const BASE_HEADERS = { 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'X-Frame-Options': 'DENY', 'Cross-Origin-Resource-Policy': 'same-origin' };

/** The request handler. options: lang, template, vars, title, refreshSeconds, foldFrom, host (the bound address), now() */
function createHandler(options = {}) {
	const render = pages(options), now = options.now || Date.now;
	const loopback = isLoopback(options.host || '127.0.0.1');
	let memo = null;
	// Many screens may read at once: the status is computed at most every two seconds.
	const current = () => { const at = now(); if (!memo || at - memo.at > 2000) memo = { at, status: statusDocument({ now: at }) }; return memo.status; };
	const send = (res, req, code, type, body, headers = {}) => {
		res.writeHead(code, { ...BASE_HEADERS, 'Content-Type': type, 'Content-Length': Buffer.byteLength(body), ...headers });
		res.end(req.method === 'HEAD' ? undefined : body);
	};
	const text = (res, req, code, body, headers) => send(res, req, code, 'text/plain; charset=utf-8', body + '\n', { 'Cache-Control': 'no-store', 'Content-Security-Policy': "default-src 'none'", ...headers });
	const page = (res, req, result) => send(res, req, 200, 'text/html; charset=utf-8', result.html, { 'Cache-Control': 'no-cache', 'Content-Security-Policy': result.csp + "; frame-ancestors 'none'" });
	return (req, res) => {
		try {
			if (req.method !== 'GET' && req.method !== 'HEAD') return text(res, req, 405, 'read-only: GET and HEAD only', { Allow: 'GET, HEAD' });
			if (loopback) {
				const host = String(req.headers.host || '').replace(/:\d+$/, '');
				if (!isLoopback(host)) return text(res, req, 421, 'this server answers loopback names only');
			}
			let url;
			try { url = new URL(req.url, 'http://localhost'); } catch { return text(res, req, 400, 'bad request'); }
			switch (url.pathname) {
				case '/': case '/status.html': {
					return page(res, req, render.status(current(), { now: now() }));
				}
				case '/status.json':
					return send(res, req, 200, 'application/json; charset=utf-8', JSON.stringify(current()), { 'Cache-Control': 'no-store', 'Content-Security-Policy': "default-src 'none'" });
				default: return text(res, req, 404, 'not found');
			}
		} catch (error) {
			options.onError?.(error);
			if (!res.headersSent) text(res, req, 500, 'the status could not be read');
			else res.destroy();
		}
	};
}

/** Starts the server. → { server, url, close() } */
function serve(options = {}) {
	const host = options.host || '127.0.0.1', port = options.port ?? DEFAULT_PORT;
	const server = http.createServer(createHandler({ ...options, host }));
	server.requestTimeout = 15000; server.headersTimeout = 10000; server.keepAliveTimeout = 5000;
	server.maxHeadersCount = 50;
	return new Promise((resolve, reject) => {
		server.once('error', reject);
		server.listen(port, host, () => {
			server.off('error', reject);
			const a = server.address(), shown = a.family === 'IPv6' || a.family === 6 ? `[${a.address}]` : a.address;
			resolve({ server, url: `http://${shown}:${a.port}/`, port: a.port, close: () => new Promise(r => server.close(() => r())) });
		});
	});
}

module.exports = { serve, createHandler, writePages, statusDocument, isLoopback, DEFAULT_PORT };
