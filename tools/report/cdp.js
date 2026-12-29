'use strict';
/**
 * Minimal Chrome DevTools Protocol driver (no dependency): screenshots, measurements and
 * interaction checks of the prototypes in headless Chrome.
 *
 *   const { withChrome } = require('./cdp');
 *   await withChrome(async page => { await page.open(url); await page.shot(file); });
 */
const { spawn } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');

async function withChrome(fn, { width = 1560, height = 1000 } = {}) {
	const tmp = process.env.TMPDIR || require('node:os').tmpdir();
	const profile = fs.mkdtempSync(path.join(tmp, 'vv-chrome-'));
	const chrome = spawn('google-chrome', ['--headless=new', '--no-sandbox', '--disable-gpu', '--hide-scrollbars', '--remote-debugging-port=0', `--user-data-dir=${profile}`,
		`--window-size=${width},${height}`, '--force-device-scale-factor=1', '--no-first-run', '--disable-extensions', '--allow-file-access-from-files=false', 'about:blank'], { stdio: ['ignore', 'ignore', 'pipe'] });
	const wsUrl = await new Promise((resolve, reject) => {
		let buffer = '';
		const timer = setTimeout(() => reject(new Error('chrome did not start: ' + buffer.slice(0, 400))), 20000);
		chrome.stderr.on('data', chunk => { buffer += chunk; const m = buffer.match(/DevTools listening on (ws:\/\/\S+)/); if (m) { clearTimeout(timer); resolve(m[1]); } });
	});
	const port = new URL(wsUrl).port;
	const targets = await (await fetch(`http://127.0.0.1:${port}/json`)).json();
	const pageTarget = targets.find(t => t.type === 'page');
	const ws = new WebSocket(pageTarget.webSocketDebuggerUrl);
	await new Promise((resolve, reject) => { ws.onopen = resolve; ws.onerror = reject; });
	let id = 0; const pending = new Map(), listeners = [];
	ws.onmessage = event => {
		const msg = JSON.parse(event.data);
		if (msg.id && pending.has(msg.id)) { const { resolve, reject } = pending.get(msg.id); pending.delete(msg.id); msg.error ? reject(new Error(msg.error.message)) : resolve(msg.result); }
		else for (const l of listeners) l(msg);
	};
	const send = (method, params = {}) => new Promise((resolve, reject) => { pending.set(++id, { resolve, reject }); ws.send(JSON.stringify({ id, method, params })); });
	const waitEvent = (name, timeout = 30000) => new Promise((resolve, reject) => {
		const timer = setTimeout(() => reject(new Error('timeout waiting ' + name)), timeout);
		const l = msg => { if (msg.method === name) { clearTimeout(timer); listeners.splice(listeners.indexOf(l), 1); resolve(msg.params); } };
		listeners.push(l);
	});
	await send('Page.enable'); await send('Runtime.enable'); await send('Performance.enable'); await send('Network.enable');
	const consoleErrors = [], requests = [];
	listeners.push(msg => {
		if (msg.method === 'Runtime.exceptionThrown') consoleErrors.push(msg.params.exceptionDetails.exception?.description || msg.params.exceptionDetails.text);
		if (msg.method === 'Runtime.consoleAPICalled' && msg.params.type === 'error') consoleErrors.push(msg.params.args.map(a => a.value || a.description).join(' '));
		if (msg.method === 'Network.requestWillBeSent') requests.push(msg.params.request.url);
	});
	const page = {
		send, consoleErrors, requests,
		async open(url) { const loaded = waitEvent('Page.loadEventFired'); await send('Page.navigate', { url }); await loaded; await page.sleep(150); },
		async eval(expression, awaitPromise = true) {
			const r = await send('Runtime.evaluate', { expression, awaitPromise, returnByValue: true });
			if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text);
			return r.result.value;
		},
		sleep: ms => new Promise(r => setTimeout(r, ms)),
		async go(hash) { await page.eval(`location.hash = ${JSON.stringify(hash)}`); await page.sleep(120); },
		async scheme(dark) { await send('Emulation.setEmulatedMedia', { features: [{ name: 'prefers-color-scheme', value: dark ? 'dark' : 'light' }] }); await page.sleep(60); },
		async size(w, h) { await send('Emulation.setDeviceMetricsOverride', { width: w, height: h, deviceScaleFactor: 1, mobile: false }); await page.sleep(80); },
		async shot(file, { full = false } = {}) {
			let clip;
			if (full) { const m = await send('Page.getLayoutMetrics'); clip = { x: 0, y: 0, width: m.cssContentSize.width, height: Math.min(m.cssContentSize.height, 9000), scale: 1 }; }
			const r = await send('Page.captureScreenshot', { format: 'png', captureBeyondViewport: !!full, ...(clip ? { clip } : {}) });
			fs.mkdirSync(path.dirname(file), { recursive: true });
			fs.writeFileSync(file, Buffer.from(r.data, 'base64'));
		},
		async pdf(file) { const r = await send('Page.printToPDF', { printBackground: true, preferCSSPageSize: true }); fs.writeFileSync(file, Buffer.from(r.data, 'base64')); },
		async metrics() { const r = await send('Performance.getMetrics'); return Object.fromEntries(r.metrics.map(m => [m.name, m.value])); },
		async click(selector) { await page.eval(`document.querySelector(${JSON.stringify(selector)}).click()`); await page.sleep(100); },
	};
	try { return await fn(page); }
	finally { try { ws.close(); } catch { /* closing */ } chrome.kill('SIGKILL'); await new Promise(r => setTimeout(r, 200)); fs.rmSync(profile, { recursive: true, force: true }); }
}

module.exports = { withChrome };
