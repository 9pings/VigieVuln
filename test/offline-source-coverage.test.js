const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

// Maven with OSV excluded by option: the package is not checkable (no other source checks it), which never
// makes the report partial, even under the sources gate. npm offline with nothing saved: the package is not
// checked (not in the saved data); nothing at all could be checked, so the run exits 2. Both write the report.
for (const ecosystem of ['maven', 'npm']) test(`offline ${ecosystem}: ${ecosystem === 'maven' ? 'OSV excluded is not checkable' : 'missing saved data is not checked'} under the sources gate`, t => {
 const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-offline-sources-'));
 t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
 const src = path.join(dir, 'src'); fs.mkdirSync(src);
 if (ecosystem === 'maven') fs.writeFileSync(path.join(src, 'pom.xml'), '<project><modelVersion>4.0.0</modelVersion><groupId>example</groupId><artifactId>app</artifactId><version>1</version><dependencies><dependency><groupId>org.example</groupId><artifactId>lib</artifactId><version>1.0</version></dependency></dependencies></project>');
 else fs.writeFileSync(path.join(src, 'package.json'), JSON.stringify({name:'example',version:'1.0.0',dependencies:{example:'1.0.0'}}));
 const hook = path.join(dir, 'hook.cjs'); fs.writeFileSync(hook, `require('node:os').homedir = () => ${JSON.stringify(dir)};`);
 const output = path.join(dir, 'out');
 const args = ['--require', hook, path.join(__dirname, '../vigievuln.js'), 'scan', src, '--ecosystem', ecosystem, '--offline', '-d', 'nvd,eol,epss,kev,euvd,certfr,retire,transitive,all-libs,gcve', '--no-binaries', '--no-certs', '--report-json', '-o', output, '--fail-on-incomplete', 'sources'];
 if (ecosystem === 'maven') args.push('--no-osv');
 const run = spawnSync(process.execPath, args, {cwd:dir, env:{PATH:process.env.PATH, FORCE_COLOR:'0'}, encoding:'utf8', timeout:30000});
 assert.doesNotMatch(run.stdout+run.stderr,/Scan cancelled|Coverage incomplete/);
 const doc = JSON.parse(fs.readFileSync(path.join(output, 'findings.json'), 'utf8'));
 if (ecosystem === 'maven') {
  assert.equal(run.status, 0, run.stdout + run.stderr);
  assert.equal(doc.verification.state, 'complete');
  assert.deepEqual(doc.verification.notCheckable.map(n => [n.reason, n.items]), [['excluded', ['org.example:lib@1.0']]]);
  assert.match(run.stdout, /· Not checkable: 1 \(source excluded by option 1\)/);
 } else {
  assert.equal(run.status, 2, run.stdout + run.stderr);
  assert.match(run.stderr, /Exit code 2: no package could be checked; partly checked/);
  assert.equal(doc.verification.nothingChecked, true);
  assert.deepEqual(doc.verification.unverified.map(g => [g.unit, g.cause, g.source, g.items]), [['package', 'not-saved', 'osv', ['example@1.0.0']]]);
  assert.match(run.stdout, /Not checked: 1 of 1 package \(npm\) — not in the saved data/);
 }
});

test('Packagist without the package in its answer leaves it not checked, online and offline; the report is written, exit 2', t => {
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'vv-packagist-coverage-'));
 t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
 const project=path.join(dir,'project');
 fs.mkdirSync(project);
 fs.writeFileSync(path.join(project,'composer.json'),JSON.stringify({require:{'example/widget':'1.0.0'}}));
 fs.writeFileSync(path.join(project,'composer.lock'),JSON.stringify({packages:[{name:'example/widget',version:'1.0.0'}]}));
 const hook=path.join(dir,'fetch.cjs');
 fs.writeFileSync(hook,`globalThis.fetch=async url=>{
   if(url.includes('security-advisories'))return Response.json({advisories:{}});
   return Response.json({package:{name:'example/widget',versions:{'1.0.0':{version:'1.0.0'}}}});
 };`);
 for(const mode of ['online','offline']){
  const home=path.join(dir,mode), out=path.join(home,'report');
  fs.mkdirSync(home);
  const args=['--require',hook,path.resolve(__dirname,'../vigievuln.js'),'scan',project,'--ecosystem','composer',
   '-d','osv,nvd,euvd,eol,epss,kev,certfr,retire,transitive,all-libs,gcve','--cve-offline','--no-binaries','--no-certs',
   '--report-json','-o',out,'--fail-on-incomplete','sources',...(mode==='offline'?['--offline']:[])];
  const run=spawnSync(process.execPath,args,{cwd:home,env:{HOME:home,USERPROFILE:home,PATH:process.env.PATH},encoding:'utf8',timeout:10000});
  // OSV is turned off and Packagist's answer does not hold the package: not checked (Packagist did not answer
  // for it online; not in the saved data offline). Nothing could be checked: exit 2, with the gate's reason too.
  assert.equal(run.status,2,run.stdout+run.stderr);
  assert.doesNotMatch(run.stdout+run.stderr,/Scan cancelled/);
  assert.match(run.stderr,/Exit code 2: no package could be checked; partly checked/);
  const doc=JSON.parse(fs.readFileSync(path.join(out,'findings.json'),'utf8'));
  assert.deepEqual(doc.verification.unverified.map(g=>[g.unit,g.cause,g.source,g.items]),[['package',mode==='online'?'source-unreachable':'not-saved','packagist',['example/widget@1.0.0']]]);
  assert.match(run.stdout,mode==='online'?/Not checked: 1 of 1 package \(Packagist\) — Packagist advisories did not answer/:/Not checked: 1 of 1 package \(Packagist\) — not in the saved data/);
  // Online, the missing Packagist evidence is also a limit note of the report.
  if(mode==='online')assert.ok(doc.warnings.some(w=>w.type==='packagist-advisory-data-unknown'&&w.kind==='limit'&&/example\/widget/.test(w.message)),JSON.stringify(doc.warnings));
 }
});
