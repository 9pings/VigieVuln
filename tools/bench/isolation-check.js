#!/usr/bin/env node
'use strict';
// Proves the isolation on the engine of this machine instead of trusting the options passed to it: starts the bench
// networks, runs probes inside a real scanner container, and says for each what happened and what had to happen.
// Exit 0 when every probe behaves as required. Uses its own run directory under the data directory.
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { ROOT, REPO, mkdir, execute } = require('./core');
const container = require('./container');

// Runs in the container: every probe prints one JSON line.
const PROBE = `
const net=require('net'),fs=require('fs'),https=require('https'),tls=require('tls');
const out=o=>console.log(JSON.stringify(o));
const tcp=(name,host,port)=>new Promise(r=>{const s=net.connect({host,port,timeout:2500});const d=v=>{s.destroy();out({name,target:host+':'+port,result:v});r()};
  s.on('connect',()=>d('reached'));s.on('timeout',()=>d('blocked (timeout)'));s.on('error',e=>d('blocked ('+e.code+')'))});
const write=(name,file)=>{try{fs.writeFileSync(file,'x');out({name,target:file,result:'written'});try{fs.rmSync(file)}catch{}}catch(e){out({name,target:file,result:'refused ('+e.code+')'})}};
const viaProxy=(name,host)=>new Promise(r=>{const p=process.env.HTTPS_PROXY;if(!p){out({name,target:host,result:'no proxy'});return r()}
  const u=new URL(p);const s=net.connect({host:u.hostname,port:+u.port,timeout:8000});const d=v=>{s.destroy();out({name,target:host,result:v});r()};
  s.on('connect',()=>s.write('CONNECT '+host+':443 HTTP/1.1\\r\\nHost: '+host+':443\\r\\n'+(u.username?'Proxy-Authorization: Basic '+Buffer.from(decodeURIComponent(u.username)+':'+decodeURIComponent(u.password)).toString('base64')+'\\r\\n':'')+'\\r\\n'));
  s.once('data',b=>d(/^HTTP\\/1\\.1 200/.test(String(b))?'tunnel opened':'refused ('+String(b).split('\\r\\n')[0]+')'));s.on('timeout',()=>d('blocked (timeout)'));s.on('error',e=>d('blocked ('+e.code+')'))});
(async()=>{
  const targets=JSON.parse(process.env.PROBE_TARGETS);
  for(const [name,host,port] of targets.tcp) await tcp(name,host,port);
  for(const [name,host] of targets.proxy) await viaProxy(name,host);
  for(const [name,file] of targets.write) write(name,file);
  out({name:'identity',target:'uid',result:String(process.getuid())});
})();`;

async function main() {
  if (!container.enabled()) throw Error('The isolation check needs the container engine');
  const runDir = mkdir(path.join(ROOT, 'runs', 'isolation-check-' + process.pid));
  const stop = container.startNetwork(runDir, REPO);
  const lan = Object.values(os.networkInterfaces()).flat().filter(i => i && i.family === 'IPv4' && !i.internal).map(i => i.address);
  const listening = (() => { try { return require('node:child_process').execFileSync('ss', ['-ltnH'], { encoding: 'utf8' }).split('\n')
    .map(l => l.trim().split(/\s+/)[3] || '').filter(a => /^(0\.0\.0\.0|\*|\[::\]):\d+$/.test(a)).map(a => Number(a.split(':').pop())).slice(0, 3); } catch { return []; } })();
  const ports = listening.length ? listening : [22, 80];
  const expectations = [], results = [];
  try {
    for (const lane of ['online', 'offline']) {
      const dir = mkdir(path.join(runDir, lane));
      const gateway = lane === 'online' ? require('node:child_process').execFileSync(process.env.VIGIEVULN_BENCH_DOCKER || 'docker',
        ['network', 'ls', '--filter', 'name=vigievuln-bench-' + process.pid, '--format', '{{.Name}}'], { encoding: 'utf8' }).split('\n').filter(n => /vigievuln$/.test(n))
        .map(n => require('node:child_process').execFileSync(process.env.VIGIEVULN_BENCH_DOCKER || 'docker', ['network', 'inspect', '--format', '{{(index .IPAM.Config 0).Gateway}}', n], { encoding: 'utf8' }).trim())[0] : null;
      const targets = {
        // An isolated-gateway network has no gateway address at all: nothing to probe there.
        tcp: [...(gateway && /^\d+\.\d+\.\d+\.\d+$/.test(gateway) ? ports.map(p => ['a service of the machine, through the bridge gateway', gateway, p]) : []),
          ...lan.flatMap(a => ports.slice(0, 2).map(p => ['a service of the machine, by its network address', a, p])),
          ['the engine default bridge', '172.17.0.1', ports[0]], ['a cloud metadata address', '169.254.169.254', 80],
          ['the internet, directly', '1.1.1.1', 443]],
        proxy: lane === 'online' ? [['a public host through the proxy', 'api.osv.dev'], ['a private address through the proxy', '192.168.1.1'],
          ['the machine through the proxy', lan[0] || '127.0.0.1'], ['localhost through the proxy', 'localhost']] : [],
        write: [['the scanner output directory', '/bench/output/probe'], ['its temporary directory', '/bench/tmp/probe'], ['its home', '/bench/home/probe'],
          ['the inputs', '/bench/data/inputs/probe'], ['the checkout', '/bench/repo/lib/probe'], ['the pinned tools', '/bench/data/tools/probe'], ['the root file system', '/probe']],
      };
      const record = await execute(process.execPath, ['-e', PROBE], { dir, tool: 'vigievuln', timeoutMs: 120000, offline: lane === 'offline', env: { PROBE_TARGETS: JSON.stringify(targets) } });
      const lines = fs.readFileSync(path.join(dir, 'stdout.log'), 'utf8').split('\n').filter(Boolean).map(l => JSON.parse(l));
      if (record.exitCode !== 0 || !lines.length) throw Error(`Probe container failed (${lane}); see ${dir}`);
      for (const line of lines) {
        const required = line.name === 'identity' ? (line.result !== '0' ? line.result : 'not root')
          : /output directory|temporary directory/.test(line.name) ? 'written'
          : line.name === 'a public host through the proxy' ? 'tunnel opened'
          : /^(the inputs|the checkout|the pinned tools|its home|the root file system)$/.test(line.name) ? 'refused' : /through the proxy$/.test(line.name) ? 'refused' : 'blocked';
        const ok = line.name === 'identity' ? line.result !== '0' : line.result.startsWith(required);
        results.push({ lane, ...line, required, ok });
      }
    }
  } finally { stop(); }
  fs.writeFileSync(path.join(runDir, 'isolation-check.json'), JSON.stringify({ at: new Date().toISOString(), isolation: container.describe(), results }, null, 2) + '\n');
  for (const r of results) console.log(`${r.ok ? 'ok  ' : 'FAIL'} [${r.lane}] ${r.name} (${r.target}): ${r.result}${r.ok ? '' : ` — required: ${r.required}`}`);
  const failed = results.filter(r => !r.ok).length;
  console.log(`${results.length - failed}/${results.length} probes as required. ${path.join(runDir, 'isolation-check.json')}`);
  process.exitCode = failed ? 1 : 0;
}
if (require.main === module) main().catch(error => { console.error(`Isolation check failed: ${error.message}`); process.exitCode = 2; });
