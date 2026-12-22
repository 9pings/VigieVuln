const isolatedTestCache = require('./helpers/isolated-cache')('hosted-proxy');
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const path = require('node:path');
const { resolveHostedProxy, checkHostedProxy, loginForProxy } = require('../lib/service/hosted-proxy');
const { configFileOf } = require('./helpers/home-dirs');

test('hosted proxy selects only the two official origins and requires an account key online', () => {
  assert.equal(resolveHostedProxy({vigievulnProxy:true}, {VIGIEVULN_PROXY_CACHE_TOKEN:'secret'}).proxyCache, 'https://api.vigievuln.fr');
  assert.equal(resolveHostedProxy({vigievulnProxy:'com',proxyCacheToken:'explicit'}, {}).proxyCache, 'https://api.vigievuln.com');
  assert.throws(()=>resolveHostedProxy({vigievulnProxy:'https://evil.invalid'}, {}), /fr or com/);
  assert.throws(()=>resolveHostedProxy({vigievulnProxy:true}, {}), /requires a proxy key/);
  assert.throws(()=>resolveHostedProxy({vigievulnProxy:true,proxyCache:'http://localhost'}, {}), /not both/);
  assert.equal(resolveHostedProxy({vigievulnProxy:true,offline:true}, {}).proxyCacheToken, null);
  for (const proxyCache of ['default','vigievuln']) {
    const resolved=resolveHostedProxy({proxyCache}, {VIGIEVULN_PROXY_CACHE_TOKEN:'secret'});
    assert.equal(resolved.proxyCache,'https://api.vigievuln.fr');
    assert.equal(resolved.vigievulnProxy,'fr');
  }
  assert.equal(resolveHostedProxy({proxyCache:'https://api.vigievuln.com/'},{VIGIEVULN_PROXY_CACHE_TOKEN:'secret'}).vigievulnProxy,'com');
});

test('proxy cache setting persists across CLI invocations and can be removed', () => {
  const fs=require('node:fs'),os=require('node:os');
  const home=fs.mkdtempSync(path.join(os.tmpdir(),'vigie-proxy-setting-'));
  const env={...process.env,HOME:home,USERPROFILE:home,FORCE_COLOR:'0',VIGIEVULN_PROXY_CACHE_TOKEN:'',FAD_PROXY_CACHE_TOKEN:'',VIGIEVULN_ENV:'',FAD_CHECKER_ENV:''};
  const cli=path.join(__dirname,'../vigievuln.js');
  const run=(...args)=>spawnSync(process.execPath,[cli,...args],{env,encoding:'utf8'});
  try {
    assert.equal(run('--set-proxy-cache','vigievuln').status,0);
    const config=JSON.parse(fs.readFileSync(configFileOf(home),'utf8'));
    assert.equal(config.proxyCache,'vigievuln');
    assert.match(run('--show-config').stdout,/"proxyCache": "vigievuln"/);
    const scan=run('scan',home);
    assert.equal(scan.status,2);
    assert.match(scan.stderr,/requires a proxy key/);
    assert.equal(run('--set-proxy-cache-token','secret-token-example').status,0);
    const shown=run('--show-config').stdout;
    assert.match(shown,/"proxyCacheToken": "\*\*\*"/);
    assert.doesNotMatch(shown,/secret-token-example/);
    assert.equal(run('--unset-proxy-cache-token').status,0);
    assert.equal(run('--set-proxy-cache','not-a-proxy').status,1);
    assert.equal(run('--unset-proxy-cache').status,0);
    assert.equal(JSON.parse(fs.readFileSync(configFileOf(home),'utf8')).proxyCache,undefined);
  } finally {fs.rmSync(home,{recursive:true,force:true})}
});

test('account login creates a dedicated proxy key and logs out the session', async () => {
  const calls=[];
  const fetcher=async (url,opts)=>{
    calls.push({url,opts});
    if(url.endsWith('/login')) return Response.json({token:'session',tokenType:'Bearer',expiresAt:Date.now()+60000,account:{id:'id',email:'a@example.test',terms:{version:'v1',documentUrl:'/terms/v1',accepted:true}}});
    if(url.endsWith('/proxy-keys')) return Response.json({key:{token:'proxy-key'}},{status:201});
    return Response.json({revoked:1});
  };
  assert.equal(await loginForProxy({origin:'https://api.vigievuln.fr',email:'a@example.test',password:'secret',fetcher}),'proxy-key');
  assert.deepEqual(calls.map(c=>new URL(c.url).pathname),['/v1/accounts/login','/v1/accounts/proxy-keys','/v1/accounts/logout']);
  assert.equal(calls[1].opts.headers.authorization,'Bearer session');
  assert.ok(calls.every(c=>c.opts.redirect==='error'));
});

test('proxy login requires explicit consent before creating a key and revokes its temporary session', async () => {
  for (const mode of ['yes','no','noninteractive']) {
    const calls=[], messages=[];
    const terms={version:'2026-10-28',url:'/terms',documentUrl:'/terms/2026-10-28',accepted:false};
    const account={id:'id',email:'a@example.test',terms};
    const fetcher=async(url,opts)=>{
      calls.push({url,opts});
      if(url.endsWith('/login')) return Response.json({token:'session',tokenType:'Bearer',expiresAt:Date.now()+60000,account});
      if(url.endsWith('/terms')) return Response.json({account:{...account,terms:{...terms,accepted:true}}});
      if(url.endsWith('/proxy-keys')) return Response.json({key:{token:'proxy-key'}});
      return Response.json({revoked:1});
    };
    const request=loginForProxy({email:account.email,password:'secret',fetcher,interactive:mode!=='noninteractive',
      ask:async()=>mode,warn:message=>messages.push(message)});
    if(mode==='yes') assert.equal(await request,'proxy-key');
    else await assert.rejects(request,mode==='no'?/terms not accepted/:/terms acceptance required/);
    assert.match(messages.join('\n'),/2026-10-28.*https:\/\/www\.vigievuln\.fr\/terms\/2026-10-28/);
    assert.deepEqual(calls.map(c=>c.url.split('/').pop()),mode==='yes'?['login','terms','proxy-keys','logout']:['login','logout']);
    if(mode==='yes') assert.deepEqual(JSON.parse(calls[1].opts.body),{termsVersion:'2026-10-28',accepted:true});
  }
});

test('a forbidden key creation points to account and terms review', async () => {
  const {createProxyKey}=require('../lib/service/hosted-proxy');
  await assert.rejects(createProxyKey({createProxyKey:async()=>{throw Object.assign(new Error('forbidden'),{code:'FORBIDDEN'});}}),
    /current terms.*vigievuln login/);
});

test('scan proxy login and stored account sessions enforce terms before key creation', () => {
  const fs=require('node:fs'),os=require('node:os');
  for(const [stored,mode] of [[false,'yes'],[false,'no'],[true,'yes'],[true,'noninteractive']]) {
    const home=fs.mkdtempSync(path.join(os.tmpdir(),'vv-proxy-terms-'));
    try {
      const calls=path.join(home,'calls'), hook=path.join(home,'hook.cjs');
      if(stored) {
        require('../lib/service/account-session').createAccountSessionStore({homeDir:home}).write({token:'stored_session',expiresAt:Date.now()+60000});
      }
      fs.writeFileSync(hook,`
        const fs=require('node:fs');require('node:os').homedir=()=>${JSON.stringify(home)};
        if(${JSON.stringify(mode)}!=='noninteractive') {
          Object.defineProperty(process.stdin,'isTTY',{value:true});Object.defineProperty(process.stderr,'isTTY',{value:true});
          const answers=${JSON.stringify(stored?[mode]:['a@example.test','secret',mode])};
          require('node:readline').createInterface=()=>({question:(_q,cb)=>cb(answers.shift()),close(){}});
        }
        globalThis.fetch=async(url,opts={})=>{
          fs.appendFileSync(${JSON.stringify(calls)},JSON.stringify({url,method:opts.method,body:opts.body})+'\\n');
          const terms={version:'2026-10-28',url:'/terms',documentUrl:'/terms/2026-10-28',accepted:false}, account={id:'id',email:'a@example.test',terms};
          if(url.endsWith('/login'))return Response.json({token:'temporary',tokenType:'Bearer',expiresAt:Date.now()+60000,account});
          if(url.endsWith('/me'))return Response.json({account});
          if(url.endsWith('/terms'))return Response.json({account:{...account,terms:{...terms,accepted:true}}});
          if(url.endsWith('/proxy-keys'))return Response.json({key:{token:'proxy_key'}});
          if(url.endsWith('/logout'))return Response.json({revoked:1});
          return new Response('',{status:503, headers:{'retry-after':'120'}});
        };`);
      const env={...process.env,HOME:home,USERPROFILE:home,NODE_OPTIONS:`--require=${hook}`,FORCE_COLOR:'0',VIGIEVULN_PROXY_CACHE_TOKEN:'',FAD_PROXY_CACHE_TOKEN:'',VIGIEVULN_ENV:'',FAD_CHECKER_ENV:''};
      const result=spawnSync(process.execPath,[path.join(__dirname,'../vigievuln.js'),'scan',home,'--proxy-cache','default'],{env,encoding:'utf8',timeout:15000});
      assert.equal(result.status,2,result.stderr); // Successful consent reaches the deliberately failing proxy preflight.
      assert.match(result.stderr,/2026-10-28.*https:\/\/www\.vigievuln\.fr\/terms\/2026-10-28/);
      const recorded=fs.readFileSync(calls,'utf8').trim().split('\n').map(JSON.parse);
      const names=recorded.map(c=>c.url.split('/').pop());
      if(mode==='yes') {
        assert.deepEqual(names,stored?['me','terms','proxy-keys','status']:['login','terms','proxy-keys','logout','status']);
        assert.deepEqual(JSON.parse(recorded.find(c=>c.url.endsWith('/terms')).body),{termsVersion:'2026-10-28',accepted:true});
      } else {
        assert.match(result.stderr,mode==='no'?/terms not accepted/:/terms acceptance required/);
        assert.deepEqual(names,stored?['me']:['login','logout']);
        assert.equal(fs.existsSync(configFileOf(home)),false);
      }
      if(stored) assert.equal(require('../lib/service/account-session').createAccountSessionStore({homeDir:home}).read().token,'stored_session');
      else assert.equal(fs.existsSync(path.join(home,'.vigievuln','account-session.json')),false);
    } finally {fs.rmSync(home,{recursive:true,force:true});}
  }
});

test('anonymized export works offline even with the official proxy configured and no key', () => {
  const fs=require('node:fs'),os=require('node:os');
  const home=fs.mkdtempSync(path.join(os.tmpdir(),'vigie-offline-export-'));
  const project=path.join(home,'project');fs.mkdirSync(project);
  fs.writeFileSync(path.join(project,'package.json'),JSON.stringify({name:'example',version:'1.0.0',dependencies:{'left-pad':'1.3.0'}}));
  const preload=path.join(home,'block-network.cjs');
  fs.writeFileSync(preload,'globalThis.fetch = () => { throw new Error("unexpected network access") };');
  const env={...process.env,HOME:home,USERPROFILE:home,VIGIEVULN_PROXY_CACHE_TOKEN:'',FAD_PROXY_CACHE_TOKEN:'',VIGIEVULN_ENV:'',FAD_CHECKER_ENV:'',NODE_OPTIONS:`--require=${preload}`,FORCE_COLOR:'0'};
  const cli=path.join(__dirname,'../vigievuln.js');
  const run=(...args)=>spawnSync(process.execPath,[cli,...args],{env,encoding:'utf8',timeout:15000});
  try {
    assert.equal(run('--set-proxy-cache','vigievuln').status,0);
    const output=path.join(home,'deps.json');const r=run('scan',project,'--export-anonymized',output);
    assert.equal(r.status,0,r.stderr);assert.ok(fs.existsSync(output));
    const projectFile=path.join(home,'project.json');const prepared=run('scan',project,'--prepare-project',projectFile);
    assert.equal(prepared.status,0,prepared.stderr);
    assert.equal(JSON.parse(fs.readFileSync(projectFile,'utf8')).schema,'fad-deps/2');
  } finally {fs.rmSync(home,{recursive:true,force:true})}
});

test('preflight authenticates without redirects and fails clearly on expired keys', async () => {
  await checkHostedProxy('https://api.vigievuln.fr', 'secret', async (url, options) => {
    assert.equal(url, 'https://api.vigievuln.fr/v1/proxy/status');
    assert.equal(options.headers.authorization, 'Bearer secret');
    assert.equal(options.headers['x-vigievuln-client-version'], require('../package.json').version);
    assert.equal(options.redirect, 'error');
    assert.ok(options.signal);
    return Response.json({ok:true,service:'vigievuln-proxy'});
  });
  for (const status of [401,403]) await assert.rejects(checkHostedProxy('https://api.vigievuln.fr', 'secret', async()=>new Response('',{status})), /invalid, expired or revoked/);
  await assert.rejects(checkHostedProxy('https://api.vigievuln.fr','secret',async()=>Response.json({ok:true})), /unexpected/);
});

test('proxy minimum version gives clear update instructions', async () => {
  await assert.rejects(checkHostedProxy('https://api.vigievuln.fr', 'secret', async () =>
    Response.json({code:'CLI_UPGRADE_REQUIRED',minimumCliVersion:'1.2.0'}, {status:426})),
  /1\.2\.0 or newer.*npm install -g vigievuln@latest/);
});

test('CLI rejects missing hosted credentials before starting a scan', () => {
  const fs=require('node:fs'), os=require('node:os');
  const home=fs.mkdtempSync(path.join(os.tmpdir(),'vigie-no-session-'));
  try {
    const env = {...process.env, HOME:home, USERPROFILE:home, VIGIEVULN_PROXY_CACHE_TOKEN:'', FAD_PROXY_CACHE_TOKEN:'', VIGIEVULN_ENV:'', FAD_CHECKER_ENV:'', FORCE_COLOR:'0'};
    const result=spawnSync(process.execPath,[path.join(__dirname,'../vigievuln.js'),'scan',__dirname,'--vigievuln-proxy'],{env,encoding:'utf8'});
    assert.equal(result.status,2);assert.match(result.stderr,/requires a proxy key/);assert.doesNotMatch(result.stdout,/Collection/);
  } finally { fs.rmSync(home,{recursive:true,force:true}); }
});

test('hosted OSV database options perform only package lookups and never download a bulk archive',t=>{
 const fs=require('node:fs'),os=require('node:os');
 const home=fs.mkdtempSync(path.join(os.tmpdir(),'vigie-hosted-osv-options-'));
 t.after(()=>fs.rmSync(home,{recursive:true,force:true}));
 const project=path.join(home,'project');fs.mkdirSync(project);
 fs.writeFileSync(path.join(project,'pom.xml'),'<project><modelVersion>4.0.0</modelVersion><groupId>test</groupId><artifactId>fixture</artifactId><version>1</version><dependencies><dependency><groupId>org.example</groupId><artifactId>widget</artifactId><version>1.0</version></dependency></dependencies></project>');
 const hook=path.join(home,'fetch.cjs'),calls=path.join(home,'calls.jsonl');
 fs.writeFileSync(hook,`require('node:os').homedir=()=>${JSON.stringify(home)};
 globalThis.fetch=async(url,init={})=>{
  const fs=require('node:fs');fs.appendFileSync(${JSON.stringify(calls)},JSON.stringify({url,body:init.body})+'\\n');
  if(url==='https://api.vigievuln.fr/v1/proxy/status')return Response.json({ok:true,service:'vigievuln-proxy'});
  if(url!=='https://api.vigievuln.fr/v1/resource')throw Error('unexpected external request '+url);
  const request=JSON.parse(init.body);
  if(request.provider==='vigievuln'&&request.type==='advisories')return Response.json({records:[],complete:true},{headers:{'x-fad-proxy':'hit','x-fad-proxy-fetched-at':new Date().toISOString()}});
  if(request.provider!=='osv'||request.type!=='packages')throw Error('unexpected provider operation '+request.provider+'.'+request.type);
  return Response.json({results:request.params.queries.map(()=>({}))},{headers:{'x-fad-proxy':'hit','x-fad-proxy-fetched-at':new Date().toISOString()}});
 };`);
 const env={...process.env,HOME:home,USERPROFILE:home,NODE_OPTIONS:`--require=${hook}`,VIGIEVULN_PROXY_CACHE_TOKEN:'test-key',VIGIEVULN_ENV:'',FAD_CHECKER_ENV:'',FORCE_COLOR:'0'};
 const isolatedFlags=['--cve-offline','--no-gcve','--no-transitive','--no-all-libs','--no-nvd','--no-euvd','--no-certfr','--no-epss','--no-kev','--no-eol','--no-retire','--no-binaries','--no-jars','--no-certs','--retries','0','--advisory-query-ttl','0'];
 for(const flags of [['--osv-db'],['-a','osv-db'],['--osv-db-refresh']]){
  fs.rmSync(calls,{force:true});
  const findings=path.join(home,'vigievuln-report','findings.json');fs.rmSync(findings,{force:true});
  const r=spawnSync(process.execPath,[path.join(__dirname,'../vigievuln.js'),'scan',project,'--proxy-cache','default',...isolatedFlags,...flags],{cwd:home,env,encoding:'utf8',timeout:15000});
  // OSV and the reviewed advisories both answer through the hosted proxy, consulted during
  // this run (`--advisory-query-ttl 0` asks for new consultations). OSV checks the package: the report
  // is complete; with -a cve-offline the saved CVE list is all there is, and its absence is one
  // complementary note, never a gap.
  assert.equal(r.status,0,r.stdout+r.stderr);
  const report=JSON.parse(fs.readFileSync(findings,'utf8'));assert.equal(report.summary.scanReliable,true);
  assert.equal(report.verification.state,'complete',JSON.stringify(report.verification.unverified));
  assert.deepEqual(report.verification.units.map(u=>[u.id,u.state,u.by]),[['org.example:widget@1.0','verified','osv']]);
  assert.deepEqual(report.verification.complementaryNotDone.map(c=>c.source),['cveproject']);
  assert.match(r.stdout,/✓ Complete as of \d{4}-\d{2}-\d{2} · 1 package checked/);
  assert.ok(!report.warnings.some(w=>w.code==='package-advisory-coverage'||w.code==='saved-data-freshness'||w.type==='source-stale'),JSON.stringify(report.warnings));
  const requests=fs.readFileSync(calls,'utf8').trim().split('\n').map(JSON.parse);
  assert.ok(requests.some(c=>c.body&&JSON.parse(c.body).provider==='osv'));
  assert.ok(requests.every(c=>!c.url.includes('storage.googleapis.com')));
  assert.ok(requests.filter(c=>c.body).every(c=>{const p=JSON.parse(c.body);return p.provider==='osv'&&p.type==='packages'||p.provider==='vigievuln'&&p.type==='advisories'}));
 }
});

test('hosted online lookups cannot be bypassed by an explicitly supplied local store', async () => {
  const {configureResourceRoute,getResource}=require('../lib/providers');
  let calls=0;
  const store={get(){throw new Error('hosted lookup must not read local store')}};
  configureResourceRoute({proxyUrl:'https://proxy.invalid',hosted:true,token:'test',store:null,health:null,
    fetcher:async()=>{calls++;return Response.json({data:[]})}});
  try {
    const result=await getResource('epss','scores',{ids:['CVE-2021-44228']},{store});
    assert.equal(result.status,200);assert.equal(calls,1);
  } finally {configureResourceRoute({proxyUrl:null,hosted:false,token:null,fetcher:null});}
});

test('hosted cache reuses only proxy-confirmed data within the refresh-after of the policy and warns on stale fallback', async () => {
  const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
  const {configureResourceRoute,getResource}=require('../lib/providers');
  const {createCacheStore}=require('../lib/cache/proxy-cache');
  const {createSourceHealth}=require('../lib/scan/source-health');
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'vigie-hosted-cache-'));
  const health=createSourceHealth(), store=createCacheStore(dir);
  let calls=0, stamp=Date.now(), fail=false;
  configureResourceRoute({proxyUrl:'https://proxy.invalid',hosted:true,token:'test',store:null,hostedStore:store,health,
    fetcher:async()=>{ calls++; return fail ? new Response('',{status:503}) : Response.json({data:[]},{headers:{'x-fad-proxy':'hit','x-fad-proxy-fetched-at':new Date(stamp).toISOString()}}); }});
  const params={ids:['CVE-2021-44228']};
  try {
    await (await getResource('epss','scores',params)).json();
    await (await getResource('epss','scores',params)).json();
    assert.equal(calls,1);
    const key=require('../lib/providers').providerKey('epss','scores',params,{});
    const entry=store.get(key);
    assert.ok(entry.ttlMs<=4*3600000);
    // Past the refresh-after of the run's freshness policy (advisories 6 h, signals 24 h), the proxy is asked
    // again; when it fails, the saved answer is served as it is, marked stale (never erased for its age).
    require('../lib/cache/db').getCacheDb(dir).prepare('UPDATE resources SET fetched_at=? WHERE key=?').run(Date.now()-24*3600000-1,'serve-cache:'+key);
    fail=true;
    // Avoid delayed production retry behavior in this deterministic test.
    const result=await getResource('epss','scores',params,{noSourceRetry:true,retryProxyDenied:false});
    assert.equal(result.headers.get('x-fad-proxy'),'stale');
    assert.equal(calls,2);
    assert.equal(health.stale()[0].id,'epss');
  } finally {configureResourceRoute({proxyUrl:null,hosted:false,token:null,fetcher:null,hostedStore:null,health:null});require('../lib/cache/db').closeCacheDbs();fs.rmSync(dir,{recursive:true,force:true});}
});

test('hosted stale responses record the source and oldest cache date', async () => {
  const {configureResourceRoute,getResource}=require('../lib/providers');
  const {createSourceHealth}=require('../lib/scan/source-health');
  const health=createSourceHealth();
  configureResourceRoute({proxyUrl:'https://proxy.invalid',hosted:true,token:'test',store:null,health,
    fetcher:async()=>Response.json({data:[]},{headers:{'x-fad-proxy':'stale','x-fad-proxy-fetched-at':'2026-10-27T10:00:00.000Z'}})});
  try {
    assert.equal((await getResource('epss','scores',{ids:['CVE-2021-44228']},{streaming:true})).status,200);
    assert.deepEqual(health.stale(),[{id:'epss',at:Date.parse('2026-10-27T10:00:00.000Z')}]);
    assert.deepEqual(health.degraded(),[]);
  } finally {configureResourceRoute({proxyUrl:null,hosted:false,token:null,fetcher:null,health:null});}
});
test('cache age and revalidation do not imply a refresh failure, while explicit failure does',async()=>{
 const {configureResourceRoute,getResource}=require('../lib/providers'),{createSourceHealth}=require('../lib/scan/source-health'),health=createSourceHealth();let tag='hit',reason=null;
 configureResourceRoute({proxyUrl:'https://proxy.invalid',hosted:true,store:null,hostedStore:null,health,fetcher:async()=>Response.json({data:[]},{headers:{'x-fad-proxy':tag,'x-fad-proxy-fetched-at':'2026-10-27T10:00:00.000Z',...(reason?{'x-fad-proxy-reason':reason}:{})}})});
 try{const opts={streaming:true,noStore:true};await getResource('npm','package',{name:'demo'},opts);assert.equal(health.stale().length,0);
  tag='stale';reason='revalidating';await getResource('npm','package',{name:'demo'},opts);assert.equal(health.stale()[0].blocking,undefined);
  reason='refresh-failed';await getResource('npm','package',{name:'demo'},opts);assert.equal(health.stale()[0].blocking,true);
 }finally{configureResourceRoute({proxyUrl:null,hosted:false,fetcher:null,health:null});}
});

test('hosted Maven scanner requests only dependency keys and matches the returned CVEs', async () => {
  const fs = require('node:fs');
  const path = require('node:path');
  const { extractMavenRelevantCve } = require('../lib/providers/cveproject/download');
  const { configureResourceRoute } = require('../lib/providers');
  const fixture = JSON.parse(fs.readFileSync(path.join(__dirname, 'fixtures/cve-samples/cve-with-packagename.json'), 'utf8'));
  const cve = extractMavenRelevantCve(fixture);
  const calls = [];
  configureResourceRoute({proxyUrl: 'https://proxy.invalid', token: 'test', store: null, health: null,
    fetcher: async (url, init) => {
      const body = JSON.parse(init.body); calls.push(body);
      assert.equal(body.type, 'cve-maven');
      assert.ok(body.params.keys.includes('p:org.apache.logging.log4j:log4j-core'));
      assert.ok(body.params.keys.every(key => !key.includes('/') && !key.includes('nuget-only')));
      return new Response(JSON.stringify({cves: [cve], builtAt: '2026-10-28'}), {status: 200});
    }});
  try {
    const dep = {groupId:'org.apache.logging.log4j', artifactId:'log4j-core', version:'2.14.1', ecosystem:'maven', coordKey:'org.apache.logging.log4j:log4j-core'};
    const scanner = require('../lib/codecs/maven.codec').nativeScanners[0];
    const go = {ecosystem:'go',groupId:'',artifactId:'github.com/example/module',version:'1.0'};
    const nuget = {ecosystem:'nuget',groupId:'',artifactId:'nuget-only',version:'1.0'};
    const result = await scanner.scan(new Map([['log4j', dep],['go',go],['nuget',nuget]]), {hostedProxy:true});
    assert.ok(result.matches.some(m => m.cve.id === 'CVE-2021-44228'));
    assert.equal(calls.length, 1);
  } finally { configureResourceRoute({proxyUrl:null, token:null, fetcher:null}); }
});

test('a hosted scan writes stale source warnings in HTML and JSON and supports a strict gate', () => {
  const fs=require('node:fs'),os=require('node:os');const home=fs.mkdtempSync(path.join(os.tmpdir(),'vigie-stale-report-'));
  const project=path.join(home,'project');fs.mkdirSync(project);
  fs.writeFileSync(path.join(project,'pom.xml'),'<project><modelVersion>4.0.0</modelVersion><groupId>test</groupId><artifactId>demo</artifactId><version>1</version><dependencies><dependency><groupId>org.example</groupId><artifactId>demo</artifactId><version>1.0</version></dependency></dependencies></project>');
  const hook=path.join(home,'hook.cjs');
  fs.writeFileSync(hook,`globalThis.fetch=async (url,init={})=>{if(String(url).endsWith('/v1/proxy/status'))return Response.json({ok:true,service:'vigievuln-proxy'});if(String(url).endsWith('/v1/resource'))return process.env.VV_MISSING ? new Response('',{status:503}) : Response.json({cves:[],builtAt:'2026-10-27'},{headers:{'x-fad-proxy':'stale','x-fad-proxy-reason':'refresh-failed','x-fad-proxy-fetched-at':'2026-10-27T10:00:00.000Z'}});throw Error('unexpected network')}`);
  const env={...process.env,HOME:home,USERPROFILE:home,VIGIEVULN_PROXY_CACHE_TOKEN:'test-key',VIGIEVULN_ENV:'',FAD_CHECKER_ENV:'',NODE_OPTIONS:`--require=${hook}`,FORCE_COLOR:'0'};
  const out=path.join(home,'out');
  try {
    // This checks reporting after exhaustion; retry timing has dedicated throttle tests.
    const args=[path.join(__dirname,'../vigievuln.js'),'scan',project,'--proxy-cache','default','--retries','0','--proxy-rate-limit-wait-ms','0','--no-transitive','--no-all-libs','--no-osv','--no-nvd','--no-epss','--no-kev','--no-euvd','--no-certfr','--no-eol','--no-binaries','--no-jars','--no-certs','--report-html','--report-json','-o',out,'--fail-on-incomplete','sources'];
    const r=spawnSync(process.execPath,args,{env,encoding:'utf8',timeout:20000});
    // The proxy serves its saved answers marked stale (refresh failed): they are used, dated, and each is a
    // limit note of the JSON and the HTML. OSV is excluded by option, so the package is not checkable: the
    // report is complete and even --fail-on-incomplete sources exits 0.
    assert.equal(r.status,0,r.stderr+'\n'+r.stdout);
    assert.match(r.stdout,/proxy\s+https:\/\/api\.vigievuln\.fr/);
    assert.doesNotMatch(r.stdout+r.stderr,/Scan cancelled|Coverage incomplete/);
    const doc=JSON.parse(fs.readFileSync(path.join(out,'findings.json'),'utf8'));
    assert.equal(doc.verification.state,'complete');
    assert.deepEqual(doc.verification.notCheckable.map(n=>[n.reason,n.items]),[['excluded',['org.example:demo@1.0']]]);
    const stale=doc.warnings.filter(w=>w.type==='source-stale');
    assert.ok(stale.length&&stale.every(w=>w.kind==='limit'),JSON.stringify(doc.warnings));
    assert.ok(stale.some(w=>/cached data from 2026-10-27T10:00:00\.000Z was used/.test(w.message)),JSON.stringify(stale));
    assert.match(fs.readFileSync(path.join(out,'cve-report.html'),'utf8'),/cached data from 2026-10-27/);
    // Nothing saved and the proxy answers 503: the retire.js signatures could not be had (a required check of
    // VigieVuln's own), so the report is partial; --fail-on-incomplete sources makes that exit 2. Both write it.
    for(const gate of [false,true]){
      const missingOut=path.join(home,gate?'missing-gate':'missing');
      const missingArgs=args.slice(0,-2);missingArgs[missingArgs.indexOf('-o')+1]=missingOut;
      missingArgs.push('--no-reuse-stable-advisories',...(gate?['--fail-on-incomplete','sources']:[]));
      const missing=spawnSync(process.execPath,missingArgs,{env:{...env,VV_MISSING:'1'},encoding:'utf8',timeout:20000});
      assert.equal(missing.status,gate?2:0,missing.stderr+'\n'+missing.stdout);
      if(gate)assert.match(missing.stderr,/Exit code 2: partly checked/);
      const partial=JSON.parse(fs.readFileSync(path.join(missingOut,'findings.json'),'utf8'));
      assert.equal(partial.verification.state,'partial');
      assert.deepEqual(partial.verification.unverified.map(g=>[g.unit,g.cause,g.source]),[['check','source-unreachable','retire']]);
      assert.match(missing.stdout,/⚠ 1 check not done — retire\.js did not answer — the rest stands/);
      assert.ok(partial.warnings.filter(w=>w.type==='source-unavailable').every(w=>w.kind==='limit'),JSON.stringify(partial.warnings));
    }
  } finally {fs.rmSync(home,{recursive:true,force:true})}
});

test('hosted EUVD uses only matching CVE identifiers and no bulk catalogue', async () => {
  const { configureResourceRoute } = require('../lib/providers');
  const { enrichEuvd } = require('../lib/providers/euvd/enrich');
  const calls = [];
  const fetcher=async (url,init)=>{
    const body=JSON.parse(init.body); calls.push(body); assert.equal(body.type,'cves');
    return new Response(JSON.stringify({items:[{cve:'CVE-2021-44228',id:'EUVD-2021-34768',exploitedSince:'2021-12-10'}]}),{status:200});
  };
  configureResourceRoute({proxyUrl:'https://proxy.invalid',token:'test',store:null,health:null,fetcher});
  try {
    const matches=[{cve:{id:'CVE-2021-44228'}}];
    await enrichEuvd(matches,{hostedProxy:true,fetcher});
    assert.deepEqual(matches[0].cve.euvd,{id:'EUVD-2021-34768',exploitedSince:'2021-12-10'});
    assert.equal(calls.length,1);
  } finally { configureResourceRoute({proxyUrl:null,token:null,fetcher:null}); }
});

test('hosted CERT-FR uses only relevant CVE identifiers, not the advisory catalogue', async () => {
  const { configureResourceRoute } = require('../lib/providers');
  const { enrichCertFr } = require('../lib/providers/certfr/enrich');
  const calls = [];
  const fetcher=async (url,init)=>{
    const body=JSON.parse(init.body); calls.push(body); assert.equal(body.type,'cves');
    return new Response(JSON.stringify({items:[{cve:'CVE-2021-44228',advisories:[{ref:'CERTFR-2021-ALE-022',kind:'alerte',title:'Log4j'}]}]}),{status:200});
  };
  configureResourceRoute({proxyUrl:'https://proxy.invalid',token:'test',store:null,health:null,fetcher});
  try {
    const matches=[{cve:{id:'CVE-2021-44228'}}];
    await enrichCertFr(matches,{hostedProxy:true,fetcher});
    assert.equal(matches[0].cve.certfr[0].ref,'CERTFR-2021-ALE-022');
    assert.equal(calls.length,1);
  } finally { configureResourceRoute({proxyUrl:null,token:null,fetcher:null}); }
});

test('hosted KEV uses targeted CVE identifiers and preserves exploitation details', async () => {
  const { configureResourceRoute } = require('../lib/providers');
  const { enrichKev } = require('../lib/providers/kev/enrich');
  const calls=[];
  const fetcher=async (url,init)=>{const body=JSON.parse(init.body);calls.push(body);assert.equal(body.type,'cves');return new Response(JSON.stringify({items:[{cve:'CVE-2021-44228',kev:{dateAdded:'2021-12-10',dueDate:'2021-12-24',ransomware:true}}]}),{status:200});};
  configureResourceRoute({proxyUrl:'https://proxy.invalid',token:'test',store:null,health:null,fetcher});
  try { const matches=[{cve:{id:'CVE-2021-44228'}}]; await enrichKev(matches,{hostedProxy:true,fetcher});assert.equal(matches[0].cve.kev,true);assert.equal(matches[0].cve.kevRansomware,true);assert.equal(calls.length,1); }
  finally { configureResourceRoute({proxyUrl:null,token:null,fetcher:null}); }
});

test('official proxy key fetches VV partial ranges without OSV and reuses them offline',t=>{
 const fs=require('node:fs'),os=require('node:os');const home=fs.mkdtempSync(path.join(os.tmpdir(),'vigie-reviewed-hosted-'));t.after(()=>fs.rmSync(home,{recursive:true,force:true}));
 const project=path.join(home,'project');fs.mkdirSync(project);fs.writeFileSync(path.join(project,'package.json'),JSON.stringify({name:'fixture',version:'1.0.0',dependencies:{'uri-js':'4.4.1'}}));
 const calls=path.join(home,'calls.jsonl'),hook=path.join(home,'fetch.cjs');
 fs.writeFileSync(hook,`require('node:os').homedir=()=>${JSON.stringify(home)};
 globalThis.fetch=async(url,init={})=>{
  require('node:fs').appendFileSync(${JSON.stringify(calls)},JSON.stringify({url,token:new Headers(init.headers).get('x-fad-proxy-token'),authorization:new Headers(init.headers).get('authorization'),body:init.body})+'\\n');
  if(url==='https://api.vigievuln.fr/v1/proxy/status')return Response.json({ok:true,service:'vigievuln-proxy'});
  if(url!=='https://api.vigievuln.fr/v1/resource')throw Error('unexpected request '+url);
  const request=JSON.parse(init.body);if(request.provider!=='vigievuln'||request.type!=='advisories')throw Error('unexpected provider '+request.provider);
  return Response.json({complete:true,records:[{id:'VV:CVE-2026-103387',aliases:['CVE-2026-103387'],summary:'Test',details:'Evidence',affected:[{package:{ecosystem:'npm',name:'uri-js'},ranges:[{type:'ECOSYSTEM',events:[{introduced:'4.4.0'},{last_affected:'4.4.1'}]}],versions:[],database_specific:{vigievuln_partial_versions:true,unaffected_versions:['4.4.2']}}],references:[{type:'ORIGINAL',url:'https://www.cve.org/CVERecord?id=CVE-2026-103387'}],curation:{method:'AI-assisted reconciliation'}}]},{headers:{'x-fad-proxy-fetched-at':new Date().toISOString()}});
 };`);
 const env={...process.env,HOME:home,USERPROFILE:home,NODE_OPTIONS:`--require=${hook}`,VIGIEVULN_PROXY_CACHE_TOKEN:'test-key',VIGIEVULN_ENV:'',FAD_CHECKER_ENV:'',FORCE_COLOR:'0'};
 const flags=['--cve-offline','--no-osv','--no-gcve','--no-transitive','--no-all-libs','--no-nvd','--no-euvd','--no-certfr','--no-epss','--no-kev','--no-eol','--no-retire','--no-binaries','--no-jars','--no-certs','--retries','0'];
 const run=(name,extra=[],runEnv=env)=>spawnSync(process.execPath,[path.join(__dirname,'../vigievuln.js'),'scan',project,'--proxy-cache','default',...flags,'--report-json',path.join(home,name),...extra],{env:runEnv,encoding:'utf8',timeout:20000});
 // The reviewed advisories answered for the package: the scan is published and carries their finding.
 // OSV is excluded by option: the package is not checkable (the reviewed advisories are complementary), so the
 // report is complete; KEV is excluded too (exploitation not checkable); -a cve-offline finds no saved CVE list, no gap either.
 const published=name=>{const report=JSON.parse(fs.readFileSync(path.join(home,name)));assert.ok(report.cve.some(x=>x.id==='CVE-2026-103387'&&x.aliases.includes('VV:CVE-2026-103387')),name);assert.equal(report.summary.scanReliable,true,name);
  assert.equal(report.verification.state,'complete',name);assert.deepEqual(report.verification.notCheckable.map(n=>[n.reason,n.aspect,n.items]),[['excluded',undefined,['uri-js@4.4.1']],['excluded','exploitation',['CVE-2026-103387']]],name);
  assert.ok(!report.warnings.some(w=>w.code==='saved-data-freshness'),name);};
 const online=run('online.json');assert.equal(online.status,0,online.stdout+online.stderr);published('online.json');
 const requests=fs.readFileSync(calls,'utf8').trim().split('\n').map(JSON.parse),resource=requests.find(x=>x.body&&JSON.parse(x.body).provider==='vigievuln');assert.equal(resource.token,'test-key');
 const savedEnv={...env,VIGIEVULN_PROXY_CACHE_TOKEN:'',FAD_PROXY_CACHE_TOKEN:''};
 const save=spawnSync(process.execPath,[path.join(__dirname,'../vigievuln.js'),'--set-proxy-cache-token','stored-key'],{env:savedEnv,encoding:'utf8'});assert.equal(save.status,0,save.stderr);
 fs.rmSync(calls);const saved=run('saved.json',['--advisory-query-ttl','0'],savedEnv);assert.equal(saved.status,0,saved.stdout+saved.stderr);published('saved.json');const savedCalls=fs.readFileSync(calls,'utf8').trim().split('\n').map(JSON.parse);assert.ok(savedCalls.some(x=>x.body&&JSON.parse(x.body).provider==='vigievuln'&&x.token==='stored-key'));
 const before=fs.readFileSync(calls,'utf8');const offline=run('offline.json',['--offline']);assert.equal(offline.status,0,offline.stdout+offline.stderr);assert.equal(fs.readFileSync(calls,'utf8'),before);published('offline.json');
});

test('hosted status preflight retries a temporary 429 before validating the service',async()=>{
  let calls=0,time=0;
  const messages=[];
  const throttle=require('../lib/providers/proxy-throttle').createProxyThrottle({now:()=>time,sleep:async ms=>{time+=ms},warn:m=>messages.push(m)});
  await checkHostedProxy('https://proxy.invalid','fixture',async()=>++calls===1
    ? new Response(null,{status:429,headers:{'retry-after':'12'}})
    : Response.json({ok:true,service:'vigievuln-proxy'}),{throttle});
  assert.equal(time,12000);
  assert.match(messages[0],/proxy.status.*429.*12s/);
});
