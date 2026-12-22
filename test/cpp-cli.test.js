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

test('Conan CLI uses cached source evidence; a cold inventory is reported as nothing checked, with an actionable reason', async () => {
	const source = path.join(__dirname, 'fixtures/conancenter/text');
	const codec = require('../lib/codecs/cpp.codec');
	const cacheDir = path.join(root, 'conan-home/.vigie-vuln');
	const { deps } = await codec.collect(source);
	const ids = ['CVE-2022-40674', 'CVE-2022-43680'];
	const fetcher = async (url, init) => {
		if (url.startsWith('https://raw.githubusercontent.com/conan-io/conan-center-index/'))
			return new Response(fs.readFileSync(path.join(__dirname, 'fixtures/conancenter/recipes', url.split('/').at(-3) + '.yml')));
		if (url.endsWith('/query')) return Response.json(JSON.parse(init.body).version === 'R_2_4_8' ? { vulns: ids.map(id => ({ id })) } : {});
		return Response.json(require('./fixtures/conancenter/advisories/' + url.split('/').at(-1) + '.json'));
	};
	await codec.checkRegistry(deps, { cacheDir, fetcher });
	await require('../lib/providers/osv/query').queryOsvForDeps(deps, { cacheDir, fetcher });
	require('../lib/cache/db').closeCacheDbs();
	for (const warm of [true, false]) {
		const home = path.join(root, warm ? 'conan-home' : 'conan-cold');
		fs.mkdirSync(home, { recursive: true });
		const trap = path.join(home, 'offline.cjs'), output = path.join(home, 'report');
		fs.writeFileSync(trap, `require("node:os").homedir = () => ${JSON.stringify(home)};\nglobalThis.fetch = () => { throw Error("unexpected Conan offline request"); };\n`);
		const run = require('node:child_process').spawnSync(process.execPath, ['--require', trap,
			path.join(__dirname, '../vigievuln.js'), 'scan', source, '--ecosystem', 'cpp', '--offline',
			'-d', 'eol,nvd,nvd-mirror,epss,kev,euvd,gcve,certfr,retire,packagist-audit,ruby-advisories,binaries,certs,hidden-text,jars,transitive,osv-db',
			'-r', 'json', '-o', output], { encoding: 'utf8', env: { ...process.env, FORCE_COLOR: '0' }, timeout: 30000 });
		assert.ifError(run.error);
		const log = run.stdout + run.stderr;
		assert.ok(!log.includes('unexpected Conan offline request'), log);
		assert.equal(run.status, warm ? 0 : 2, log);
		if (warm) {
			const report = JSON.parse(fs.readFileSync(path.join(output, 'findings.json')));
			assert.equal(report.summary.dependencies, 8);
			assert.equal(report.summary.cve.total, 2);
			assert.equal(report.summary.scanReliable, false);
			assert.ok(report.cve.every(c => c.dep.packageMetadata.cpp.conancenter.metadataSha256));
			assert.ok(report.warnings.some(w => w.reason === 'conancenter-patched-source-applicability-unknown'));
		} else {
			// Cold: the report is written and says nothing could be checked (exit 2), with the actionable reason.
			assert.doesNotMatch(log, /Scan cancelled/);
			assert.match(run.stderr, /Exit code 2: no package could be checked/);
			const report = JSON.parse(fs.readFileSync(path.join(output, 'findings.json')));
			assert.equal(report.verification.nothingChecked, true);
			assert.deepEqual(report.verification.unverified.filter(g => g.unit === 'package').map(g => [g.cause, g.count]), [['not-saved', 7]]);
			assert.deepEqual(report.cve, []);
			assert.ok(report.warnings.some(w => w.reason === 'conancenter-cached-evidence-unavailable' && /Retry online to cache ConanCenter/.test(w.message)));
			assert.match(run.stdout, /⚠ Not checked: 7 of 7 packages \(cpp\) — not in the saved data/);
		}
	}
});
