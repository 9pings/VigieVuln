'use strict';
const { test, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs'), path = require('node:path'), os = require('node:os');
const { execFileSync } = require('node:child_process');
const root = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-cpp-cli-'));
require('../lib/cache/directory').setActiveCacheDir(root);
after(() => { require('../lib/cache/db').closeCacheDbs(); fs.rmSync(root, { recursive: true, force: true }); });

test('offline CLI publishes declared findings with inventory gaps', async () => {
	const source = path.join(__dirname, 'fixtures/cpp/meson'), cacheDir = path.join(root, '.vigie-vuln');
	const { deps } = await require('../lib/codecs/cpp.codec').collect(source);
	const advisory = require('./fixtures/cpp/advisories/osv-CVE-2022-37434.json');
	await require('../lib/providers/osv/query').queryOsvForDeps(deps, { cacheDir,
		fetcher: async url => Response.json(url.endsWith('/query') ? { vulns: [{ id: advisory.id }] } : advisory) });
	require('../lib/cache/db').closeCacheDbs();
	const trap = path.join(root, 'offline.cjs');
	fs.writeFileSync(trap, `require("node:os").homedir = () => ${JSON.stringify(root)};\nglobalThis.fetch = () => { throw Error("unexpected network in offline C++ scan"); };\n`);
	const output = path.join(root, 'report');
	const args = ['--require', trap, path.join(__dirname, '../vigievuln.js'), 'scan', source, '--ecosystem', 'cpp', '--offline',
		'-d', 'eol,nvd,nvd-mirror,epss,kev,euvd,gcve,certfr,retire,packagist-audit,ruby-advisories,binaries,certs,hidden-text,jars,transitive,osv-db',
		'-r', 'json', '-o', output];
	let stdout;
	try { stdout = execFileSync(process.execPath, args, { encoding: 'utf8', env: { ...process.env, FORCE_COLOR: '0' }, timeout: 30000 }); }
	catch (error) { assert.fail(`${error.message}\n${error.stdout}\n${error.stderr}`); }
	const files = fs.readdirSync(output);
	const json = JSON.parse(fs.readFileSync(path.join(output, files.find(f => f.endsWith('.json'))), 'utf8'));
	assert.equal(json.summary.dependencies, 5);
	assert.equal(json.summary.cve.total, 2);
	assert.equal(json.summary.scanReliable, false);
	assert.ok(json.cve.every(f => f.dep.provenance === 'declared'));
	assert.ok(!stdout.includes('unexpected network'));
	assert.ok(json.warnings.some(w => w.type === 'dependency-coverage'));
});
