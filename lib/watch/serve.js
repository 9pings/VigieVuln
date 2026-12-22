'use strict';
/**
 * lib/watch/serve.js — `vigievuln watch serve`: a read-only mini server for the status page of a
 * watching machine.
 *
 * It answers GET and HEAD of four addresses, and nothing else:
 *   /, /status.html   the status page (lib/reports/status), which reads /status.json again every minute
 *   /status.json      the status of every entry (lib/watch/status.js); never cached
 *   /fleet.html       the fleet view of the systems that share tags (?group=<tags>), else their list
 * There is no write route, no client management, no file served from a path: an address is one of the
 * four, or 404. It listens on the loopback interface by default; on loopback it also refuses requests
 * whose Host is not a loopback name (a web page cannot reach it by rebinding a domain name).
 * Sources are shown as lib/watch/status.js sanitises them (no password, no query).
 *
 * writePages(dir) writes the same pages as files (status.html, status.json, fleet-<tags>.html) for any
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

// The findings and inventories of the last checks, read again only when the file changed. One slot per
// entry and document: each check writes a new generation directory, and keying by path kept every
// generation's documents for the life of the server. Entries no longer watched are dropped (prune).
const cache = new Map();
function readCached(slot, file) {
	let stat;
	try { stat = fs.statSync(file); } catch { cache.delete(slot); return null; }
	const hit = cache.get(slot);
	if (hit && hit.file === file && hit.mtimeMs === stat.mtimeMs && hit.size === stat.size) return hit.value;
	let value = null;
	try { value = JSON.parse(fs.readFileSync(file, 'utf8')); } catch { value = null; }
	cache.set(slot, { file, mtimeMs: stat.mtimeMs, size: stat.size, value });
	return value;
}
function pruneCache(entries) {
	const live = new Set(entries.map(e => `${e.kind}/${e.name}`));
	for (const slot of cache.keys()) if (!live.has(slot.slice(0, slot.lastIndexOf('/')))) cache.delete(slot);
}
function entryFile(entry, name) {
	if (!entry || !store.KINDS[entry.kind]) return null;
	try { store.checkName(entry.name); return path.join(store.dataDir(entry.kind, entry.name), name); } catch { return null; }
}
const cached = (entry, name) => { const f = entryFile(entry, name); return f ? readCached(`${entry.kind}/${entry.name}/${name}`, f) : null; };
const findingsOf = entry => { const doc = cached(entry, 'findings.json'); return doc && doc.schema === 'fad-findings/1' ? doc : null; };
const inventoryOf = entry => { const doc = cached(entry, 'inventory.json'); return doc && Array.isArray(doc.targets) ? doc : null; };

/** status.json as served: lib/watch/status.js's document (machine, schedule, entries with their end of life). */
function statusDocument({ now = Date.now() } = {}) {
	const status = require('./status').buildStatus({ now });
	pruneCache(status.entries || []);
	return status;
}

/** System entries that share the same tags, two or more: one fleet each. → Map tags key → entries */
function fleetGroups(status) {
	const groups = new Map();
	for (const e of status.entries) if (e.kind === 'system' && !e.error && e.tags?.length) {
		const key = e.tags.join('/');
		if (!groups.has(key)) groups.set(key, []);
		groups.get(key).push(e);
	}
	for (const [key, list] of groups) if (list.length < 2) groups.delete(key);
	return groups;
}
function fleetOf(key, entries, { now = Date.now() } = {}) {
	const { fleetFromDocs } = require('../reports/fleet');
	const docs = entries.map(findingsOf);
	const meta = entries.map((e, i) => {
		const r = e.lastCheck?.result;
		const check = !e.lastCheck || !docs[i] ? 'failed' : r === 'failed' ? 'failed' : r === 'incomplete' ? 'incomplete' : 'complete';
		return { check, failure: e.lastCheck?.reason || (!e.lastCheck ? 'never checked' : !docs[i] ? 'no readable result' : null), collectedAt: e.collection?.collectedAt || null,
			maxAgeDays: e.collection?.maxAgeDays || null };
	});
	return fleetFromDocs(docs, { names: entries.map(e => e.name), tags: entries.map(e => e.tags), meta, inventories: entries.map(inventoryOf), title: key, now });
}
const fleetFile = key => 'fleet-' + key.replace(/\//g, '__') + '.html';

// ---------------------------------------------------------------- pages

function pages(options) {
	const { statusPage, resolveTemplate } = require('../reports/status');
	const lang = options.lang === 'fr' ? 'fr' : 'en';
	// Resolved once: a refused template stops the server before it starts.
	const template = resolveTemplate(options.template, { vars: options.vars, lang });
	const common = { lang, template, title: options.title, refreshSeconds: options.refreshSeconds, foldFrom: options.foldFrom };
	return {
		status: (status, extra = {}) => statusPage(status, { ...common, ...extra }),
		fleet: fleet => require('../reports/fleet').fleetPage(fleet, { lang, template }),
		fleetIndex: groups => require('../reports/fleet').fleetIndexPage(groups, { lang, template }),
	};
}

/** Writes status.html, status.json and one fleet-<tags>.html per fleet into dir. → the files written */
function writePages(dir, options = {}) {
	const now = options.now ?? Date.now(), render = pages(options);
	const status = statusDocument({ now }), groups = fleetGroups(status);
	const links = Object.fromEntries([...groups.keys()].map(key => [key, fleetFile(key)]));
	fs.mkdirSync(dir, { recursive: true });
	const files = [];
	const write = (name, text) => { const file = path.join(dir, name); fs.writeFileSync(file, text); files.push(file); };
	write('status.json', JSON.stringify(status, null, 1) + '\n');
	write('status.html', render.status(status, { static: true, now, fleetLinks: links }).html);
	for (const [key, entries] of groups) write(fleetFile(key), render.fleet(fleetOf(key, entries, { now })).html);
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
					const status = current(), groups = fleetGroups(status);
					return page(res, req, render.status(status, { now: now(), fleetLinks: true, fleetIndex: groups.size ? 'fleet.html' : null }));
				}
				case '/status.json':
					return send(res, req, 200, 'application/json; charset=utf-8', JSON.stringify(current()), { 'Cache-Control': 'no-store', 'Content-Security-Policy': "default-src 'none'" });
				case '/fleet.html': {
					const groups = fleetGroups(current()), key = url.searchParams.get('group');
					if (key == null) return page(res, req, render.fleetIndex([...groups].map(([k, list]) => ({ key: k, hosts: list.length }))));
					if (!groups.has(key)) return text(res, req, 404, 'no fleet has these tags');
					return page(res, req, render.fleet(fleetOf(key, groups.get(key), { now: now() })));
				}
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

module.exports = { cacheSlots: () => [...cache.keys()], findingsOf, serve, createHandler, writePages, statusDocument, fleetGroups, fleetOf, isLoopback, DEFAULT_PORT };
