'use strict';
// Opt-in benchmark. Usage: node test/helpers/disk-benchmark.cjs generate <work-dir>
// or: node test/helpers/disk-benchmark.cjs measure <work-dir> <tag> <image> [reader-source]
const fs = require('node:fs'), path = require('node:path'), Module = require('node:module');
const {performance} = require('node:perf_hooks');
const {execFileSync} = require('node:child_process');
const [command,work,tag,input,reader] = process.argv.slice(2);
const repo = path.resolve(__dirname,'../..');
async function main() {
  if(command === 'generate') {
    const {tree,ext4} = require('./disk-fixture');
    for(const [name,files,largeFiles,mib] of [['indexed-small',20000,4,1536],['indexed-large',40000,8,3072]]) {
      const root=path.join(work,name+'-tree'),raw=path.join(work,name+'.raw');
      tree(root,{files,largeFiles,filesPerDirectory:files,smallBytes:16384,varied:true});
      ext4(root,raw,{mib});
      // Indexed directories visit files in hash order, unlike sequential allocation.
      execFileSync('/usr/sbin/e2fsck',['-fyD',raw]);
      execFileSync('qemu-img',['convert','-c','-f','raw','-O','qcow2',raw,path.join(work,name+'.qcow2')]);
      fs.rmSync(root,{recursive:true});
    }
    return;
  }
  if(command !== 'measure' || !input) throw Error('Expected generate or measure; see usage in this file');
  const metrics={stages:[],readBytes:0,readMs:0,writeBytes:0,writeMs:0};
  const tmp=fs.mkdtempSync(path.join(process.env.TMPDIR || os.tmpdir(),'disk-benchmark-'));
  const report=path.join(work,tag+'.metrics.json');
  let code=fs.readFileSync(reader || path.join(repo,'lib/artifacts/disk.js'),'utf8');
  // Instrument operation boundaries without changing reader decisions. Keep old reader
  // source outside the checkout to compare revisions without copying the repository.
  const readExpression='fs.readSync(fd, buffer, offset, Math.min(length,size-position), start+position)';
  if(!code.includes(readExpression))throw Error('Reader IO instrumentation did not match');
  code=code.replace(readExpression,'benchmarkRead(fd, buffer, offset, Math.min(length,size-position), start+position)');
  for(const name of ['engine','list','extract']) {
    code=code.replace(`async function ${name}(`,`async function original_${name}(`);
    code+=`\nasync function ${name}(...args) {const start=performance.now(),r=metrics.readBytes,w=metrics.writeBytes,rm=metrics.readMs,wm=metrics.writeMs;try {const result=await original_${name}(...args);metrics.stages.push({stage:'${name}',label:args[1],ms:performance.now()-start,readBytes:metrics.readBytes-r,writeBytes:metrics.writeBytes-w,readMs:metrics.readMs-rm,writeMs:metrics.writeMs-wm,...('${name}'==='list'?{type:result.type,outerType:result.outerType,files:result.files.length}:{})});fs.writeFileSync(report,JSON.stringify(metrics,null,2));return result;}catch(e){metrics.stages.push({stage:'${name}',ms:performance.now()-start,error:e.message});throw e;}}\n`;
  }
  const mod=new Module(path.join(repo,'lib/artifacts/benchmark-disk.js'),module);
  mod.filename=path.join(repo,'lib/artifacts/benchmark-disk.js');mod.paths=Module._nodeModulePaths(path.dirname(mod.filename));
  global.__diskBenchmark={metrics,report,performance,benchmarkRead(...args) {const start=performance.now();const n=fs.readSync(...args);metrics.readMs+=performance.now()-start;metrics.readBytes+=n;return n;}};
  mod._compile('const {metrics,report,performance,benchmarkRead}=global.__diskBenchmark;\n'+code,mod.filename);
  const write=fs.writeSync,log=console.log;
  let result;
  try {
    fs.writeSync=function(fd,...args){if(fd===2)return write.call(this,fd,...args);const start=performance.now();const n=write.call(this,fd,...args);metrics.writeMs+=performance.now()-start;metrics.writeBytes+=n;return n;};
    console.log=s=>{result=JSON.parse(s);};
    const start=performance.now();await mod.exports.readDisk(input,tmp);metrics.readerMs=performance.now()-start;
    fs.writeSync=write;console.log=log;
    const {collectSystemTarget}=require('../../lib/cli-collect'),targets=[],inventoryStart=performance.now();
    for(const target of result.targets)targets.push(await collectSystemTarget({root:target.root,kind:'rootfs',metadata:{format:'directory',warnings:[
      ...(target.skipped?[`${target.skipped} files exceed the per-file disk limit`]:[]),
      ...(result.skippedPartitions?[`${result.skippedPartitions} partitions use unsupported filesystems`]:[]),
    ]}}));
    metrics.inventoryMs=performance.now()-inventoryStart;
    const stable=targets.map(({packages,deps,warnings,coverage,distribution,metadata})=>({packages,deps,warnings,coverage,distribution,applications:metadata.systemApplications}));
    fs.writeFileSync(path.join(work,tag+'.inventory.json'),JSON.stringify(stable,null,2));
    fs.writeFileSync(report,JSON.stringify(metrics,null,2));console.log(JSON.stringify(metrics));
  } finally {fs.writeSync=write;console.log=log;fs.rmSync(tmp,{recursive:true,force:true});delete global.__diskBenchmark;}
}
const os = require('node:os');
main().catch(error=>{console.error(error);process.exitCode=1;});
