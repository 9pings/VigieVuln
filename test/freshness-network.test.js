'use strict';
// The freshness strategy decides the network use of the whole run, through the CLI, with a faked fetch
// that logs every request (nothing leaves the machine):
// - `--freshness offline` and the configuration's `{"freshness": {"preset": "offline"}}` send nothing,
//   exactly like --offline, in a project scan and in a system scan;
// - a check obtained during the run counts whatever the limit (`--freshness strict --refresh-after 0`);
// - an empty value of a gate option is refused (an unset CI variable), never read as "no requirement".
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { configFileOf } = require('./helpers/home-dirs');

const CLI = path.resolve(__dirname, '../vigievuln.js');
const QUIET = ['--no-nvd', '--no-epss', '--no-kev', '--no-euvd', '--no-certfr', '--no-gcve', '--no-eol', '--no-retire', '--no-binaries', '--no-certs',
	'--no-hidden-text', '--no-all-libs', '--cve-offline', '--retries', '0'];
const HOOK = `const fs=require('node:fs');
globalThis.fetch = async (url, init={}) => {
  const u = new URL(typeof url==='string'?url:url.url);
  fs.appendFileSync(process.env.VV_REQ_LOG, (init.method||'GET')+' '+u.host+u.pathname+'\\n');
  if (u.hostname==='api.osv.dev' && u.pathname==='/v1/querybatch') { const q=JSON.parse(init.body); return Response.json({results:q.queries.map(()=>({}))}); }
  if (u.hostname==='api.osv.dev') return Response.json({});
  if (u.hostname==='registry.npmjs.org') { const name=decodeURIComponent(u.pathname.slice(1)); return Response.json({name,'dist-tags':{latest:'1.3.0'},versions:{'1.3.0':{name,version:'1.3.0'}},time:{'1.3.0':'2020-01-01T00:00:00.000Z'}}); }
  return new Response('not found',{status:404});
};`;

function setup(t) {
	const root = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-freshness-net-'));
	t.after(() => fs.rmSync(root, { recursive: true, force: true }));
	const home = path.join(root, 'home'), src = path.join(root, 'project'), rootfs = path.join(root, 'rootfs'), out = path.join(root, 'out');
	const hook = path.join(root, 'hook.cjs'), log = path.join(root, 'requests.log');
	fs.writeFileSync(hook, HOOK);
	fs.mkdirSync(src, { recursive: true });
	fs.writeFileSync(path.join(src, 'package.json'), JSON.stringify({ name: 'demo', version: '1.0.0', dependencies: { 'left-pad': '1.3.0' } }));
	fs.writeFileSync(path.join(src, 'package-lock.json'), JSON.stringify({ name: 'demo', version: '1.0.0', lockfileVersion: 3, requires: true, packages: {
		'': { name: 'demo', version: '1.0.0', dependencies: { 'left-pad': '1.3.0' } },
		'node_modules/left-pad': { version: '1.3.0', resolved: 'https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz' } } }));
	fs.mkdirSync(path.join(rootfs, 'etc'), { recursive: true });
	fs.mkdirSync(path.join(rootfs, 'var/lib/dpkg'), { recursive: true });
	fs.writeFileSync(path.join(rootfs, 'etc/os-release'), 'NAME="Debian GNU/Linux"\nVERSION_ID="13"\nVERSION_CODENAME=trixie\nID=debian\n');
	fs.writeFileSync(path.join(rootfs, 'var/lib/dpkg/status'), 'Package: zlib1g\nStatus: install ok installed\nArchitecture: amd64\nSource: zlib\nVersion: 1:1.3.dfsg+really1.3.1-1+b1\n\n');
	const config = value => { fs.mkdirSync(path.dirname(configFileOf(home)), { recursive: true }); fs.writeFileSync(configFileOf(home), JSON.stringify(value)); };
	const run = args => {
		fs.rmSync(out, { recursive: true, force: true });
		fs.writeFileSync(log, '');
		const env = { ...process.env, HOME: home, USERPROFILE: home, VV_REQ_LOG: log, FORCE_COLOR: '0' };
		for (const k of ['XDG_CONFIG_HOME', 'XDG_CACHE_HOME', 'VIGIEVULN_CONFIG_DIR', 'VIGIEVULN_CACHE_DIR', 'APPDATA', 'LOCALAPPDATA', 'HTTPS_PROXY', 'HTTP_PROXY', 'https_proxy', 'http_proxy']) delete env[k];
		const r = spawnSync(process.execPath, ['--require', hook, CLI, ...args, '-o', out], { cwd: root, env, encoding: 'utf8', timeout: 90000 });
		assert.ifError(r.error);
		const file = path.join(out, 'findings.json');
		return { ...r, text: (r.stdout + r.stderr).replace(/\x1b\[[0-9;]*m/g, ''), requests: fs.readFileSync(log, 'utf8').split('\n').filter(Boolean),
			doc: fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, 'utf8')) : null };
	};
	return { src, rootfs, config, run };
}

test('--freshness offline and the configuration preset "offline" send no request, as --offline does', t => {
	const s = setup(t);
	const online = s.run(['scan', s.src, ...QUIET]);
	assert.ok(online.requests.length > 0, 'the faked network is used online: ' + online.text);
	for (const [label, args, cfg] of [['--offline', ['--offline'], null], ['--freshness offline', ['--freshness', 'offline'], null], ['configuration', [], { freshness: { preset: 'offline' } }]]) {
		s.config(cfg || {});
		const r = s.run(['scan', s.src, ...QUIET, ...args]);
		assert.deepEqual(r.requests, [], `${label}: ${r.text}`);
		assert.equal(r.doc.verification.policy.network, false, label);
		assert.equal(r.doc.provenance.mode, 'offline', label);
		assert.match(r.text, /mode\s+offline/, label);
	}
	s.config({ freshness: { preset: 'offline' } });
	assert.ok(s.run(['scan', s.src, ...QUIET, '--freshness', 'online', '--refresh-after', '0']).requests.length > 0, 'the command line wins over the configuration');
});

test('system scan: --freshness offline and the configuration preset send no request', t => {
	const s = setup(t);
	for (const [label, args, cfg] of [['--freshness offline', ['--freshness', 'offline'], {}], ['configuration', [], { freshness: { preset: 'offline' } }]]) {
		s.config(cfg);
		const r = s.run(['system', 'scan', s.rootfs, '--retries', '0', ...args]);
		assert.deepEqual(r.requests, [], `${label}: ${r.text}`);
		assert.match(r.text, /mode\s+offline/, label);
	}
});

test('a check obtained during the run counts whatever the limit: strict with --refresh-after 0 and --max-age 0 pass', t => {
	const s = setup(t);
	for (const args of [['--freshness', 'strict', '--refresh-after', '0'], ['--freshness', 'strict', '--force-update'], ['--max-age', '0', '--fail-on-incomplete']]) {
		const r = s.run(['scan', s.src, ...QUIET, ...args]);
		assert.equal(r.status, 0, `${args.join(' ')}: ${r.text}`);
		assert.equal(r.doc.verification.state, 'complete', args.join(' '));
		assert.doesNotMatch(r.text, /Beyond the limit/);
	}
});

test('an empty gate value (an unset variable) is refused, never read as "no requirement"', t => {
	const s = setup(t);
	for (const [args, message] of [[['--freshness', ''], /--freshness is empty/], [['--fail-on-incomplete', ''], /--fail-on-incomplete is empty/],
		[['--fail-on', 'kev', '--no-kev'], /--fail-on kev needs the exploitation check/]]) {
		const r = s.run(['scan', s.src, ...QUIET.filter(a => a !== '--no-kev'), '--offline', ...args]);
		assert.equal(r.status, 2, r.text);
		assert.match(r.text, message);
		const sys = s.run(['system', 'scan', s.rootfs, '--offline', ...args]);
		assert.equal(sys.status, 2, sys.text);
		assert.match(sys.text, message);
	}
	const kev = s.run(['system', 'scan', s.rootfs, '--offline', '--fail-on', 'kev', '--enrich', 'nvd']);
	assert.equal(kev.status, 2, kev.text);
	assert.match(kev.text, /--fail-on kev needs the exploitation check/);
	s.config({ freshness: { maxAge: { advisories: 5 } } });
	const number = s.run(['scan', s.src, ...QUIET, '--offline']);
	assert.equal(number.status, 2, number.text);
	assert.match(number.text, /freshness\.maxAge\.advisories: 5 is not a duration/);
});
