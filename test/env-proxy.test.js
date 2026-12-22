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
});

test('a scan goes through the proxy HTTPS_PROXY names', { skip: !runtimeSupportsEnvProxy() && 'Node.js 22 does not read HTTPS_PROXY' }, async t => {
	const seen = [];
	const proxy = http.createServer((req, res) => { seen.push(`${req.method} ${req.url}`); res.writeHead(403); res.end(); });
	proxy.on('connect', (req, socket) => { seen.push(`CONNECT ${req.url}`); socket.end('HTTP/1.1 403 Forbidden\r\n\r\n'); });
	await new Promise(resolve => proxy.listen(0, '127.0.0.1', resolve));
	t.after(() => proxy.close());
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-env-proxy-'));
	t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
	fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'p', dependencies: { lodash: '4.17.21' } }));
	const env = { ...process.env, HTTPS_PROXY: `http://127.0.0.1:${proxy.address().port}`, NO_COLOR: '1' };
	for (const key of ['NODE_USE_ENV_PROXY', '__FAD_PROXY_REEXEC__', 'NO_PROXY', 'no_proxy']) delete env[key];
	const child = spawn(process.execPath, [path.join(__dirname, '..', 'vigievuln.js'), 'scan', dir, '--no-report', '--timeout', '5s', '--retries', '0'], { env, stdio: 'ignore' });
	const killer = setTimeout(() => child.kill('SIGKILL'), 60000);
	await new Promise(resolve => child.on('exit', resolve));
	clearTimeout(killer);
	assert.ok(seen.some(s => /^CONNECT [a-z0-9.-]+:443$/.test(s)), `the proxy saw: ${seen.join(', ') || 'nothing'}`);
});
