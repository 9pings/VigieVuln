const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

for (const hosted of [true, false]) {
  for (const strict of [null, 'advisories', 'sources']) {
    test(`CLI Wordfence 503 publishes a partial report${strict ? ' and exits 2' : ''}: hosted=${hosted}, strict=${strict}`, t => {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-source-outage-'));
      t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
      const src = path.join(dir, 'source');
      fs.mkdirSync(path.join(src, 'wp-admin'), { recursive: true });
      fs.mkdirSync(path.join(src, 'wp-includes'));
      fs.writeFileSync(path.join(src, 'wp-load.php'), '<?php');
      fs.writeFileSync(path.join(src, 'wp-admin/index.php'), '<?php');
      fs.writeFileSync(path.join(src, 'wp-includes/version.php'), "<?php $wp_version = '6.4.2';");
      const hook = path.join(dir, 'fixture.cjs');
      fs.writeFileSync(hook, `
        require('node:os').homedir = () => __dirname;
        globalThis.fetch = async (url, init) => {
          const u = new URL(url);
          if (u.pathname === '/v1/proxy/status') return Response.json({ok:true, service:'vigievuln-proxy'});
          if (u.pathname === '/v1/resource') {
            const q = JSON.parse(init.body);
            require('node:assert/strict').equal(q.provider, 'wordfence');
            require('node:assert/strict').equal(q.type, 'software');
          } else require('node:assert/strict').equal(u.hostname, 'www.wordfence.com');
          require('node:fs').appendFileSync(__dirname + '/requests', 'wordfence\\n');
          return Response.json({error:'Wordfence unavailable'}, {status:503});
        };
      `);
      const out = path.join(dir, 'report');
      const args = ['--require', hook, path.join(__dirname, '../vigievuln.js'), 'scan', src,
        '--wordfence-live', '--retries', '0', '--report-html', '--report-json', '-o', out];
      if (hosted) args.push('--proxy-cache', 'default');
      if (strict) args.push('--fail-on-incomplete', strict);
      const env = { PATH: process.env.PATH, FORCE_COLOR:'0',
        ...(hosted ? {VIGIEVULN_PROXY_CACHE_TOKEN:'fixture-proxy-token'} : {WORDFENCE_API_KEY:'fixture-wordfence-key'}) };
      const run = spawnSync(process.execPath, args, { env, cwd:dir, encoding:'utf8', timeout:30000 });
      assert.match(fs.readFileSync(path.join(dir, 'requests'), 'utf8'), /wordfence/);
      // The report is always written: the failed WordPress advisory check (a required CMS check, VigieVuln's
      // own gap) makes it partial; --fail-on-incomplete advisories|sources turns that into exit 2.
      const log = `${run.error || ''}\n${run.stdout}\n${run.stderr}`;
      assert.equal(run.status, strict ? 2 : 0, log);
      assert.doesNotMatch(log, /Scan cancelled|Coverage incomplete/);
      if (strict) assert.match(run.stderr, /Exit code 2: partly checked/);
      assert.deepEqual(fs.readdirSync(out).sort(),['SHA256SUMS','cve-report.html','findings.json']);
      assert.match(run.stdout, /Sources unavailable: wordfence/);
      assert.match(run.stdout, /⚠ \d+ checks? not done/);
      const doc = JSON.parse(fs.readFileSync(path.join(out, 'findings.json'), 'utf8'));
      assert.equal(doc.verification.state, 'partial');
      assert.equal(doc.summary.scanReliable, false);
      assert.ok(doc.verification.unverified.some(g => g.unit === 'check' && g.items.some(i => /wordpress:.*Wordfence (v3 feed|projection) request failed with HTTP 503/.test(i))), JSON.stringify(doc.verification.unverified));
      // The Wordfence outage names the failed WordPress advisory check in the report.
      assert.ok(doc.warnings.some(w => w.type === 'scan-reliability' && w.kind === 'failure' && /Incomplete advisories check for wordpress:.*\(wordfence-v3\).*HTTP 503/.test(w.message)), JSON.stringify(doc.warnings));
      assert.match(fs.readFileSync(path.join(out, 'cve-report.html'), 'utf8').replace(/<script[\s\S]*?<\/script>/g,''), /class="banner fail" role="alert"/);
    });
  }
}

for (const strict of [false, true]) test(`CLI Packagist 503 with OSV off: nothing checked, the report is written, exit 2, strict=${strict}`, t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-packagist-outage-'));
  t.after(() => fs.rmSync(dir, {recursive:true,force:true}));
  const src = path.join(dir,'source'); fs.mkdirSync(src);
  fs.writeFileSync(path.join(src,'composer.json'), JSON.stringify({require:{'monolog/monolog':'1.0.0'}}));
  fs.writeFileSync(path.join(src,'composer.lock'), JSON.stringify({packages:[{name:'monolog/monolog',version:'1.0.0'}]}));
  const hook = path.join(dir,'fixture.cjs');
  fs.writeFileSync(hook, `require('node:os').homedir=()=>__dirname;
    globalThis.fetch=async()=>Response.json({error:'Unavailable'},{status:503});`);
  const out = path.join(dir,'report');
  const args = ['--require',hook,path.join(__dirname,'../vigievuln.js'),'scan',src,'--ecosystem','composer',
    '-d','osv,nvd,eol,epss,kev,euvd,certfr,retire,transitive,all-libs',
    '--retries','0','--report-html','--report-json','-o',out];
  if(strict) args.push('--fail-on-incomplete','sources');
  const run=spawnSync(process.execPath,args,{cwd:dir,env:{PATH:process.env.PATH,FORCE_COLOR:'0'},encoding:'utf8',timeout:30000});
  // OSV is disabled (-d osv) and every other source answers 503: no source checked the only package.
  // The report is written and says so; nothing at all could be checked, so the run exits 2 with or without the gate.
  assert.equal(run.status,2,run.stdout+run.stderr);
  assert.doesNotMatch(run.stdout+run.stderr,/Scan cancelled/);
  assert.match(run.stderr,/Exit code 2: no package could be checked/);
  assert.match(run.stdout,/Not checked: 1 of 1 package \(Packagist\) — Packagist advisories did not answer — an absence of findings proves nothing for them/);
  assert.deepEqual(fs.readdirSync(out).sort(),['SHA256SUMS','cve-report.html','findings.json']);
  const doc=JSON.parse(fs.readFileSync(path.join(out,'findings.json'),'utf8'));
  assert.equal(doc.verification.nothingChecked,true);
  assert.deepEqual(doc.verification.unverified.map(g=>[g.unit,g.cause,g.source,g.items]),[['package','source-unreachable','packagist',['monolog/monolog@1.0.0']]]);
  // The Packagist outage is a limit note of the report, never a failure by itself.
  assert.ok(doc.warnings.some(w=>/^Packagist.*503/.test(w.message)&&w.kind==='limit'),JSON.stringify(doc.warnings));
});
