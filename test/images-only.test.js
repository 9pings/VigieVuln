'use strict';
const {test}=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs'),os=require('node:os'),path=require('node:path'),{spawnSync}=require('node:child_process');
const cli=path.join(__dirname,'../vigievuln.js');
function project(t){
 const home=fs.mkdtempSync(path.join(os.tmpdir(),'vigie-images-only-'));t.after(()=>fs.rmSync(home,{recursive:true,force:true}));
 const src=path.join(home,'project');fs.mkdirSync(src);
 fs.writeFileSync(path.join(src,'package.json'),JSON.stringify({name:'fixture',version:'1.0.0',dependencies:{minimist:'1.2.0'}}));
 fs.writeFileSync(path.join(src,'package-lock.json'),JSON.stringify({name:'fixture',version:'1.0.0',lockfileVersion:3,packages:{'':{name:'fixture',version:'1.0.0',dependencies:{minimist:'1.2.0'}},'node_modules/minimist':{version:'1.2.0'}}}));
 fs.writeFileSync(path.join(src,'Dockerfile'),'FROM alpine:3.16.0\n');
 return {home,src,run:(args,cwd=home)=>spawnSync(process.execPath,[cli,...args],{cwd,env:{...process.env,HOME:home,USERPROFILE:home,VIGIEVULN_ENV:'',FAD_CHECKER_ENV:'',FORCE_COLOR:'0'},encoding:'utf8',timeout:60000})};
}

test('--images-only scans the declared images alone, apart from the dependency report',t=>{
 const {home,src,run}=project(t);
 // Offline with an empty cache the image cannot be acquired, and a scan without any inventory
 // is cancelled. The run still shows the scope: the image is the only thing looked at.
 const r=run(['scan',src,'--images-only','--offline','-r','json']);
 const out=r.stdout+r.stderr;
 assert.match(out,/scope\s+container images only/);
 assert.doesNotMatch(out,/collecting npm|detecting ecosystems/,'no dependency collection');
 assert.match(out,/Image inventories: 1 image\(s\)/);
 assert.match(out,/Required image inventory was not prepared or imported into the offline cache\.\s+alpine:3\.16\.0/);
 assert.equal(r.status,2,out);
 assert.equal(fs.existsSync(path.join(home,'vigievuln-report')),false,'the dependency report directory is left alone');
 // The same tree without the option is the dependency scan: its report, its directory.
 const deps=run(['scan',src,'--offline','-r','json','--no-binaries','--no-certs']);
 assert.match(deps.stdout+deps.stderr,/collecting npm/);assert.doesNotMatch(deps.stdout+deps.stderr,/container images only|Image inventories/);
});

test('--images-only refuses contradictory options and is listed in the scan help',t=>{
 const {home,src,run}=project(t);
 const refused=run(['scan',src,'--images-only','--no-images','--offline']);
 assert.equal(refused.status,2);assert.match(refused.stderr+refused.stdout,/--images-only cannot be combined with --no-images/);
 const descriptor=path.join(home,'deps.json');fs.writeFileSync(descriptor,JSON.stringify({schema:'fad-deps/1',deps:[]}));
 const wrong=run(['scan',descriptor,'--images-only','--offline']);
 assert.equal(wrong.status,2);assert.match(wrong.stderr+wrong.stdout,/--images-only applies to a source tree scan/);
 const help=run(['scan','--help']);
 assert.match(help.stdout,/--images-only\s+scan only the container images the project declares/);assert.match(help.stdout,/vigievuln-report-images/);
});
