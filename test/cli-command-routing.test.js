'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { routeArguments } = require('../lib/cli-command-routing');
const { createAccountSessionStore } = require('../lib/service/account-session');
const { cacheDirOf, configDirOf, configFileOf } = require('./helpers/home-dirs');
const CLI = path.join(__dirname, '../vigievuln.js');
const ID = '12345678-1234-1234-1234-123456789abc';
const PROJECT = { id: ID, name: 'My Project', revision: 7 };

test('cache prepare routes a descriptor and output into one invocation', () => {
  assert.deepEqual(routeArguments(['cache','prepare','deps.json','--output','bundle.tar.gz']).args,
    ['--prepare-offline','deps.json','--output','bundle.tar.gz']);
  assert.throws(()=>routeArguments(['cache','prepare','deps.json','--export-cache','x']),/cannot be combined/);
});

function fixture(t, settings = {}) {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-commands-'));
  t.after(() => { require('../lib/cache/db').closeCacheDbs(); fs.rmSync(home, { recursive: true, force: true }); });
  const src = path.join(home, 'private source'), capture = path.join(home, 'calls.jsonl');
  fs.mkdirSync(src);
  fs.writeFileSync(path.join(src, 'package.json'), JSON.stringify({ name: 'secret-root', dependencies: { demo: '1.2.3', '@private/hidden': '2.0.0' } }));
  // The store's own file: session/ of the configuration directory, %LOCALAPPDATA%\VigieVuln\session on Windows.
  const store=createAccountSessionStore({homeDir:home,now:()=>settings.expired?0:Date.now()}), sessionFile=store.filePath;
  if (settings.session !== false) store.write({ token: 'account_session', expiresAt: settings.expired ? 1 : Date.now() + 3600000 });
  const hook = path.join(home, 'mock.cjs');
  fs.writeFileSync(hook, `
    const fs=require('node:fs');const settings=${JSON.stringify(settings)};
    require('node:os').homedir=()=>${JSON.stringify(home)};
    for(const id of ['http','https']){const m=require(id);m.get=m.request=()=>{throw Error('external network forbidden')}}
    if(settings.tty){
      Object.defineProperty(process.stdin,'isTTY',{value:true});Object.defineProperty(process.stderr,'isTTY',{value:true});
      const answers=settings.answers||['person@example.test','private_password'];
      require('node:readline').createInterface=()=>({question:(_q,cb)=>cb(answers.shift()),close(){}});
    }
    if(settings.forbidSession){require(${JSON.stringify(path.join(__dirname, '../lib/service/account-session'))}).createAccountSessionStore=()=>{throw Error('session accessed during local export')};}
    globalThis.fetch=async(url,init={})=>{
      const request={url,method:init.method,body:init.body?JSON.parse(init.body):null};
      fs.appendFileSync(${JSON.stringify(capture)},JSON.stringify(request)+'\\n');
      if(settings.noNetwork)throw Error('network forbidden');
      const terms={version:'2026-10-28',url:'/terms',documentUrl:'/terms/2026-10-28',accepted:!settings.terms};
      if(settings.customOrigin && url===settings.customOrigin+'/v1/accounts/login')return Response.json({token:'custom_session',tokenType:'Bearer',expiresAt:Date.now()+3600000,account:{id:'account',email:'person@example.test',terms}});
      if(settings.customOrigin && url===settings.customOrigin+'/v1/accounts/proxy-keys')return Response.json({key:{token:'custom_proxy_key'}});
      if(url==='https://www.vigievuln.fr/v1/accounts/me')return settings.revoked?new Response('',{status:401}):Response.json({account:{id:'account',email:'person@example.test',terms}});
      if(url==='https://www.vigievuln.fr/v1/accounts/login')return Response.json({token:'new_session',tokenType:'Bearer',expiresAt:Date.now()+3600000,account:{id:'account',email:'person@example.test',terms}});
      if(url==='https://www.vigievuln.fr/v1/accounts/terms')return Response.json({account:{id:'account',email:'person@example.test',terms:{...terms,accepted:true}}});
      if(url==='https://www.vigievuln.fr/v1/accounts/logout')return Response.json({revoked:1});
      if(url==='https://www.vigievuln.fr/v1/projects' && init.method==='GET')return Response.json({projects:settings.projects||[]});
      if(url==='https://www.vigievuln.fr/v1/projects/${ID}' && init.method==='GET')return Response.json({project:settings.current||${JSON.stringify(PROJECT)}});
      if(url==='https://www.vigievuln.fr/v1/projects' && init.method==='POST')return Response.json({project:{id:'${ID}',name:request.body.name,revision:1}});
      if(url==='https://www.vigievuln.fr/v1/projects/${ID}' && init.method==='PUT')return settings.conflict?new Response('',{status:409}):Response.json({project:{...${JSON.stringify(PROJECT)},revision:8}});
      throw Error('unexpected endpoint '+url);
    };`);
  return { home, src, sessionFile, session:()=>store.read(),
    calls: () => fs.existsSync(capture) ? fs.readFileSync(capture, 'utf8').trim().split('\n').map(JSON.parse) : [],
    run: args => spawnSync(process.execPath, [CLI, ...args], { cwd: home, encoding: 'utf8', timeout: 20000,
      env: { ...process.env, HOME: home, USERPROFILE: home, NODE_OPTIONS: `--require=${hook}`, VIGIEVULN_ENV: '', FAD_CHECKER_ENV: '', FORCE_COLOR: '0' } }) };
}
function success(run) { assert.equal(run.status, 0, `${run.error || ''}\n${run.stderr}\n${run.stdout}`); }

test('pending terms block noninteractive project access and preserve the stored session', t => {
  const f=fixture(t,{terms:true}), before=fs.readFileSync(f.sessionFile,'utf8');
  const run=f.run(['project','status']);
  assert.equal(run.status,2);assert.match(run.stderr,/terms acceptance required/);
  assert.match(run.stderr,/https:\/\/www\.vigievuln\.fr\/terms\/2026-10-28/);
  assert.equal(fs.readFileSync(f.sessionFile,'utf8'),before);
  assert.deepEqual(f.calls().map(c=>c.url.split('/').pop()),['me']);
});

test('interactive login explicitly accepts pending terms before succeeding', t => {
  const f=fixture(t,{session:false,tty:true,terms:true,answers:['person@example.test','private_password','yes']});
  success(f.run(['login']));
  assert.deepEqual(f.calls().map(c=>c.url.split('/').pop()),['login','terms']);
  assert.deepEqual(f.calls()[1].body,{termsVersion:'2026-10-28',accepted:true});
  assert.equal(f.session().token,'new_session');
});

test('project push counts the raw UTF-8 file before any network at the 500000-byte boundary', t => {
  for (const extra of [0,1]) {
    const f=fixture(t), file=path.join(f.home,'descriptor.json');
    const prefix='{"schema":"fad-deps/2","deps":[],"padding":"', suffix='"}';
    const space=500000-Buffer.byteLength(prefix+suffix);
    const contents=prefix+'é'.repeat(Math.floor(space/2))+'x'.repeat(space%2+extra)+suffix;
    fs.writeFileSync(file,contents);
    assert.equal(fs.statSync(file).size,500000+extra);
    const run=f.run(['project','push','--file',file,'--name','boundary']);
    if(extra) {
      assert.equal(run.status,2);assert.match(run.stderr,/500000 UTF-8 bytes/);assert.deepEqual(f.calls(),[]);
    } else {success(run);assert.equal(f.calls().length,2);}
  }
});

test('routing rejects removed source flags and maps scan/config/cache/auth without consuming option values', () => {
  for (const args of [['serve-cache','--port','0'], ['--completion','bash'], ['project','status']])
    assert.deepEqual(routeArguments(args).args, args);
  assert.deepEqual(routeArguments(['scan','source path','--offline','--report-json','a.json']).args, ['--src','source path','--offline','--report-json','a.json']);
  assert.throws(()=>routeArguments(['-s','source']),/removed/);
  assert.deepEqual(routeArguments(['config','show']).args, ['--show-config']);
  assert.deepEqual(routeArguments(['cache','import','a.tar.gz','--replace','--force']).args, ['--import-cache','a.tar.gz','--replace','--force']);
  assert.deepEqual(routeArguments(['cache','export','a.tar.gz','--include-config']).args, ['--export-cache','a.tar.gz','--include-config']);
  assert.deepEqual(routeArguments(['cache','export','a.tar.gz','--source-profile','proxy','--proxy-cache=https://example.test','--config','settings.json']).args, ['--export-cache','a.tar.gz','--source-profile','proxy','--proxy-cache=https://example.test','--config','settings.json']);
  assert.deepEqual(routeArguments(['cache','import','a.tar.gz','--vigievuln-proxy','fr']).args, ['--import-cache','a.tar.gz','--vigievuln-proxy','fr']);
  for (const [cmd, alias] of [['login','login'],['logout','logout'],['whoami','status']]) assert.deepEqual(routeArguments([cmd]).args, ['auth',alias]);
  for (const args of [['scan','.','-s','other'],['scan','.','--source=other'],['cache','import'],['cache','export','out','--force'],['cache','export','out','--proxy-cache'],['cache','export','out','--source-profile='],['config','show','secret']]) assert.throws(() => routeArguments(args));
});

for(const command of ['login','whoami','auth status','auth whoami']) test(`${command} checks an existing session without prompting`, t => {
  const f=fixture(t);const run=f.run(command.split(' '));success(run);
  assert.match(run.stdout,/Signed in as person@example.test/);assert.doesNotMatch(run.stderr,/Register:/);
  assert.deepEqual(f.calls().map(c=>c.url),['https://www.vigievuln.fr/v1/accounts/me']);
  const cfg=configFileOf(f.home);
  if(command==='login') assert.equal(JSON.parse(fs.readFileSync(cfg)).proxyCache,'vigievuln');
  else assert.equal(fs.existsSync(cfg),false);
});

test('logout and auth logout revoke and clear locally without asking to sign in', t => {
  for(const args of [['logout'],['auth','logout']]) {
    const f=fixture(t);success(f.run(args));assert.equal(fs.existsSync(f.sessionFile),false);
    success(f.run(args));assert.equal(f.calls().length,1);
  }
});

test('help of every command group prints without account traffic; completion remains intact', t => {
  const f=fixture(t,{noNetwork:true,forbidSession:true});
  for(const args of [['--help'],['scan','--help'],['watch','--help'],['system','watch','--help'],['login','--help'],['project','--help'],['cache','--help'],['config','--help']]) success(f.run(args));
  const help=f.run(['watch','--help']).stdout;
  for(const pattern of [/add \[options\] <name> <dir>/,/schedule/,/Exit codes of check: 0 nothing new, 1 alerts, 2/]) assert.match(help,pattern);
  assert.match(f.run(['system','watch','--help']).stdout,/hooks/);
  // The former one-shot upload form is gone, without a compatibility layer.
  assert.equal(f.run(['watch',f.src,'--name','x']).status,2);
  assert.match(f.run(['--help']).stdout,/config show/);
  for(const shell of ['bash','zsh']) {
    const run=f.run(['--completion',shell]);success(run);
    assert.equal(run.stdout,fs.readFileSync(path.join(__dirname,'../completions',`vigievuln.${shell}`),'utf8'));
  }
  assert.equal(f.calls().length,0);
});

test('scan positional alias and legacy -s produce identical local project descriptors', t => {
  const f=fixture(t,{noNetwork:true});
  const files=['old.json','new.json'].map(file=>path.join(f.home,file));
  success(f.run(['scan',f.src,'--prepare-project',files[0]]));
  success(f.run(['scan',f.src,'--prepare-project',files[1]]));
  assert.deepEqual(JSON.parse(fs.readFileSync(files[0])),JSON.parse(fs.readFileSync(files[1])));
  assert.equal(f.calls().length,0);
});

test('config and cache aliases execute existing masked config and archive handlers offline', t => {
  const f=fixture(t,{noNetwork:true});
  const cache=cacheDirOf(f.home);fs.mkdirSync(cache,{recursive:true});fs.mkdirSync(configDirOf(f.home),{recursive:true});
  fs.writeFileSync(configFileOf(f.home),JSON.stringify({proxyCacheToken:'secret-proxy'}));
  const repo=require('../lib/cache/repository').createCacheRepository(cache);
  repo.put('fixture','sample',{hello:'world'});
  const shown=f.run(['config','show']);success(shown);assert.doesNotMatch(shown.stdout,/secret-proxy/);
  assert.equal(shown.stdout,f.run(['--show-config']).stdout);
  const archive=path.join(f.home,'cache.tar.gz');success(f.run(['cache','export',archive]));
  repo.delete('fixture','sample');success(f.run(['cache','import',archive]));
  assert.deepEqual(repo.get('fixture','sample').value,{hello:'world'});
  assert.equal(f.calls().length,0);
});

for (const expired of [false,true]) test(`account commands require login for ${expired?'expired':'missing'} sessions without advertising registration`, t => {
  for(const args of [['login'],['whoami'],['auth','status'],['project','status']]) {
    const f=fixture(t,{session:expired,expired});
    const run=f.run(args);
    assert.equal(run.status,2);
    assert.match(run.stderr,/login required.*vigievuln login/);
    assert.doesNotMatch(run.stderr+run.stdout,/Register:/);
    assert.equal(f.calls().length,0);
  }
});

test('top-level login prompts only when necessary and persists an account session, not a proxy key', t => {
  const f=fixture(t,{session:false,tty:true});
  const first=f.run(['login']);success(first);assert.match(first.stderr,/Register:/);
  const stored=f.session();
  assert.deepEqual(Object.keys(stored).sort(),['expiresAt','token']);
  const second=f.run(['login']);success(second);assert.doesNotMatch(second.stderr,/Register:|E-mail:|Password:/);
  assert.deepEqual(f.calls().map(c=>c.url.split('/').pop()),['login','me']);
  assert.equal(JSON.parse(fs.readFileSync(configFileOf(f.home))).proxyCache,'vigievuln');
});

test('login uses the configured custom proxy and binds its session and proxy key to that origin', t => {
  const f=fixture(t,{session:false,tty:true,customOrigin:'https://proxy.example.test'});
  const dir=configDirOf(f.home);fs.mkdirSync(dir,{recursive:true});
  fs.writeFileSync(path.join(dir,'config.json'),JSON.stringify({proxyCache:'https://proxy.example.test'}));
  success(f.run(['login']));
  assert.deepEqual(f.calls().map(c=>c.url),['https://proxy.example.test/v1/proxy/capabilities','https://proxy.example.test/v1/accounts/login','https://proxy.example.test/v1/accounts/proxy-keys']);
  const config=JSON.parse(fs.readFileSync(path.join(dir,'config.json')));
  assert.equal(config.proxyCacheTokenOrigin,'https://proxy.example.test');
  assert.equal(config.proxyCacheToken,'custom_proxy_key');
  assert.equal(f.session().origin,'https://proxy.example.test');
});

test('legacy auth login and project status also prompt when a terminal needs authentication', t => {
  for(const args of [['auth','login'],['project','status']]) {
    const f=fixture(t,{session:false,tty:true});
    const run=f.run(args);success(run);assert.match(run.stderr,/Register:/);
    assert.equal(f.calls()[0].url,'https://www.vigievuln.fr/v1/accounts/login');
  }
});
test('cache prepare routes artifact inventories into native image cache warming',t=>{
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'vv-inventory-route-'));t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));const file=path.join(dir,'inventory.json');
 fs.writeFileSync(file,JSON.stringify({schema:'vigievuln-artifact-inventory/1',targets:[]}));
 assert.deepEqual(routeArguments(['cache','prepare',file,'--output','bundle.tar.gz','--source-profile','proxy']).args,['system','scan','--inventory',file,'--no-report','--prepare-cache','bundle.tar.gz','--source-profile','proxy']);
 assert.throws(()=>routeArguments(['cache','prepare',file]),/--output/);
});
