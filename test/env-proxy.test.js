'use strict';
// HTTPS_PROXY of the environment is honoured (third review, finding 20: the CLI ignored it and went out directly).
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const { spawn } = require('node:child_process');
const { environmentProxy, runtimeSupportsEnvProxy } = require('../lib/cache/proxy-cache');

test('the proxy of the environment, unless it is already honoured', () => {
	assert.equal(environmentProxy({ HTTPS_PROXY: 'http://p:3128' }), 'http://p:3128');
	assert.equal(environmentProxy({ http_proxy: 'http://q:8080' }), 'http://q:8080');
	assert.equal(environmentProxy({ HTTPS_PROXY: 'http://p:3128', NODE_USE_ENV_PROXY: '1' }), null);
	assert.equal(environmentProxy({ HTTPS_PROXY: '  ' }), null);
	assert.equal(environmentProxy({}), null);
	// NODE_USE_ENV_PROXY exists from Node 24.0 and 22.21 (checked on 22.20.0, 22.21.0, 22.23.4, 24.24.0).
	assert.equal(runtimeSupportsEnvProxy({ node: '22.20.0' }), false);
	assert.equal(runtimeSupportsEnvProxy({ node: '22.21.0' }), true);
	assert.equal(runtimeSupportsEnvProxy({ node: '23.11.0' }), false);
	assert.equal(runtimeSupportsEnvProxy({ node: '24.0.0' }), true);
});

test('a scan goes through the proxy HTTPS_PROXY names', { skip: !runtimeSupportsEnvProxy() && 'this Node.js release does not read HTTPS_PROXY' }, async t => {
	const seen = [];
	const proxy = http.createServer((req, res) => { seen.push(`${req.method} ${req.url}`); res.writeHead(403); res.end(); });
	proxy.on('connect', (req, socket) => { seen.push(`CONNECT ${req.url}`); socket.end('HTTP/1.1 403 Forbidden\r\n\r\n'); });
	await new Promise(resolve => proxy.listen(0, '127.0.0.1', resolve));
	t.after(() => proxy.close());
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-env-proxy-'));
	t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
	fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'p', dependencies: { lodash: '4.17.21' } }));
	// With its scheme, and without (`127.0.0.1:3128`, as curl reads it: http://).
	for (const value of [`http://127.0.0.1:${proxy.address().port}`, `127.0.0.1:${proxy.address().port}`]) {
		seen.length = 0;
		const env = { ...process.env, HTTPS_PROXY: value, NO_COLOR: '1' };
		for (const key of ['NODE_USE_ENV_PROXY', '__FAD_PROXY_REEXEC__', 'NO_PROXY', 'no_proxy']) delete env[key];
		const child = spawn(process.execPath, [path.join(__dirname, '..', 'vigievuln.js'), 'scan', dir, '--no-report', '--timeout', '5s', '--retries', '0'], { env, stdio: 'ignore' });
		const killer = setTimeout(() => child.kill('SIGKILL'), 60000);
		await new Promise(resolve => child.on('exit', resolve));
		clearTimeout(killer);
		assert.ok(seen.some(s => /^CONNECT [a-z0-9.-]+:443$/.test(s)), `${value}: the proxy saw: ${seen.join(', ') || 'nothing'}`);
	}
});

test('a proxy value without a scheme is http://; one Node cannot use is left out, its credentials masked', () => {
	const { normaliseProxyUrl, environmentProxySettings } = require('../lib/cache/proxy-cache');
	assert.equal(normaliseProxyUrl('proxy.corp:3128').url, 'http://proxy.corp:3128');
	assert.equal(normaliseProxyUrl('127.0.0.1:3128').url, 'http://127.0.0.1:3128');
	assert.equal(normaliseProxyUrl('user:pw@proxy:8080').url, 'http://user:pw@proxy:8080');
	assert.equal(normaliseProxyUrl('https://proxy:8443').url, 'https://proxy:8443');
	const socks = normaliseProxyUrl('socks5://user:secret@proxy:1080');
	assert.equal(socks.url, undefined);
	assert.equal(socks.shown, 'socks5://***@proxy:1080');
	assert.equal(environmentProxy({ HTTPS_PROXY: 'proxy.corp:3128' }), 'http://proxy.corp:3128');
	const s = environmentProxySettings({ HTTPS_PROXY: 'socks5://u:secret@h:1', http_proxy: 'p:3128', PATH: '/bin' });
	assert.equal(s.env.HTTPS_PROXY, undefined);
	assert.equal(s.env.http_proxy, 'http://p:3128');
	assert.equal(s.env.PATH, '/bin');
	assert.equal(s.url, 'http://p:3128');
	assert.equal(s.warnings.length, 1);
	assert.doesNotMatch(s.warnings[0], /secret/);
	assert.equal(environmentProxy({ HTTPS_PROXY: '::not a url' }), null);
});

test('a proxy variable without a scheme or unusable never stops a command (regression: exit 1 on --version)', t => {
	const home = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-env-proxy-home-'));
	t.after(() => fs.rmSync(home, { recursive: true, force: true }));
	const { spawnSync } = require('node:child_process');
	for (const value of ['proxy.corp:3128', '127.0.0.1:3128', 'socks5://user:secret@proxy:1080', '::bad']) {
		const env = { ...process.env, HOME: home, USERPROFILE: home, HTTPS_PROXY: value };
		for (const key of ['NODE_USE_ENV_PROXY', '__FAD_PROXY_REEXEC__', 'XDG_CONFIG_HOME', 'XDG_CACHE_HOME', 'VIGIEVULN_CONFIG_DIR', 'VIGIEVULN_CACHE_DIR']) delete env[key];
		const r = spawnSync(process.execPath, [path.join(__dirname, '..', 'vigievuln.js'), '--version'], { env, encoding: 'utf8', timeout: 30000 });
		assert.equal(r.status, 0, `${value}: ${r.stderr}`);
		assert.match(r.stdout, /^\d+\.\d+\.\d+/);
		assert.doesNotMatch(r.stderr, /secret|InvalidArgumentError|TypeError/);
		if (/socks|bad/.test(value)) assert.match(r.stderr, /is not a usable proxy/);
	}
});

test('the re-exec keeps the Node options, passes on a signal and ends as its child ends', { skip: process.platform === 'win32' && 'POSIX signals' }, async t => {
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-relay-'));
	t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
	const child = path.join(dir, 'child.js'), parent = path.join(dir, 'parent.js');
	fs.writeFileSync(child, `process.stdout.write(JSON.stringify({execArgv: process.execArgv, proxy: process.env.NODE_USE_ENV_PROXY}) + '\\n');
if (process.argv[2] === 'wait') setInterval(() => {}, 1000); else process.exit(Number(process.argv[2] || 0));`);
	fs.writeFileSync(parent, `require(${JSON.stringify(path.join(__dirname, '..', 'lib/cache/proxy-cache.js'))}).reexecWithEnvironmentProxy({ env: { ...process.env, HTTPS_PROXY: 'proxy.corp:3128' }, argv: [process.argv[0], ${JSON.stringify(child)}, ...process.argv.slice(2)] });`);
	const run = (args, onLine) => new Promise(resolve => {
		const p = spawn(process.execPath, ['--max-old-space-size=123', parent, ...args], { stdio: ['ignore', 'pipe', 'inherit'] });
		let out = '';
		p.stdout.on('data', d => { out += d; if (onLine && out.includes('\n')) { onLine(p); onLine = null; } });
		p.on('exit', (code, signal) => resolve({ code, signal, out }));
	});
	const ok = await run(['3']);
	assert.equal(ok.code, 3, 'the exit code of the child');
	assert.deepEqual(JSON.parse(ok.out), { execArgv: ['--max-old-space-size=123'], proxy: '1' });
	const killed = await run(['wait'], p => p.kill('SIGTERM'));
	assert.equal(killed.signal, 'SIGTERM', 'the signal is passed on, and the parent ends by it: ' + JSON.stringify(killed));
});
