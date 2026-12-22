'use strict';
const {test}=require('node:test');const assert=require('node:assert/strict');
const terminal=require('../lib/reports/terminal');
// A terminal without emoji (a locale that is not UTF-8): the words alone, as before the signs (ui.asciiSigns).
function capture(fn){const locale=process.env.LC_ALL;process.env.LC_ALL='C';try{return captureRaw(fn);}finally{if(locale===undefined)delete process.env.LC_ALL;else process.env.LC_ALL=locale;}}
function captureRaw(fn){const chunks=[],log=console.log,write=process.stdout.write;console.log=(...a)=>chunks.push(a.join(' ')+'\n');process.stdout.write=s=>{chunks.push(String(s));return true;};try{fn();}finally{console.log=log;process.stdout.write=write;}return chunks.join('').replace(/\x1b\[[0-9;]*m/g,'');}
const dep=(id,extra={})=>({ecosystem:'system',name:'openssl',artifactId:'openssl',version:'3.0.1-1',manager:'dpkg',packageType:'deb',artifactTargetId:id,...extra});
const match=(id,cveId,severity,extra={})=>({dep:dep(id),cve:{id:cveId,severity,...extra}});

test('project and system scans share the labels of a finding',()=>{
 assert.equal(terminal.depLabel({ecosystem:'npm',artifactId:'tar'}),'npm:tar');
 assert.equal(terminal.depLabel({ecosystem:'maven',groupId:'g',artifactId:'a'}),'g:a');
 assert.equal(terminal.depLabel({ecosystem:'php',groupId:'',artifactId:'php'}),'php:php');
 assert.equal(terminal.depLabel(dep('t')),'deb:openssl');
 const line=capture(()=>console.log(terminal.findingLine(match('t','CVE-1','HIGH',{epssPercentile:0.42,kev:true,kevVendor:'OpenSSL',kevProduct:'OpenSSL'}))));
 assert.match(line,/HIGH\s+CVE-1\s+deb:openssl:3\.0\.1-1 epss 42% {2}KEV {2}OpenSSL/);
 assert.doesNotMatch(capture(()=>console.log(terminal.findingLine(match('t','CVE-1','HIGH',{epssPercentile:0.42}),{scores:false}))),/epss/);
 assert.equal(terminal.fmtStats({critical:1,low:2},{ascii:true}).replace(/\x1b\[[0-9;]*m/g,''),'1 critical  2 low');
 // Where the terminal shows emoji, the sign of each level before its count; nothing is aligned after a sign.
 assert.equal(terminal.fmtStats({critical:1,high:2,medium:3,low:4,unknown:5},{ascii:false}).replace(/\x1b\[[0-9;]*m/g,''),'💣 1 critical  🚨 2 high  ⚠️ 3 medium  🔔 4 low  ℹ️ 5 unrated');
 assert.equal(terminal.kevBadge(2,{ascii:false}).replace(/\x1b\[[0-9;]*m/g,''),' ☠️ 2 KEV ');
 assert.equal(terminal.proxyLabel('https://user:secret@proxy.example/path?token=x'),'https://proxy.example/path');
 assert.equal(terminal.proxyLabel('not a url'),'configured');
});

test('the system summary gives each target its counts, end of life and completeness',()=>{
 const artifacts=[{id:'a',kind:'image',metadata:{platform:{os:'linux',architecture:'amd64'}},distribution:{id:'debian',versionId:'12',name:'Debian GNU/Linux 12 (bookworm)'}},
  {id:'b',kind:'image',metadata:{platform:{os:'linux',architecture:'arm64'}},distribution:{id:'alpine',versionId:'3.20.1',name:'Alpine Linux v3.20'}}];
 const deps=[dep('a'),dep('a',{ecosystem:'npm',name:'tar',artifactId:'tar'}),dep('b',{manager:'apk',packageType:'apk'})];
 const matches=[match('a','CVE-A1','CRITICAL',{kev:true,fixVersion:'3.0.2-1'}),match('a','CVE-A2','LOW'),{...match('a','CVE-A3','HIGH'),suppressed:true},match('b','CVE-B1','MEDIUM')];
 const eolResults=[{product:'debian',cycle:'12',status:'eol',eol:'2026-06-10',dep:{artifactTargetId:'a'}}];
 const blockers=[{message:'redhat-oval: No data cached for this release.',artifactTargetId:'b'}];
 const out=capture(()=>terminal.printSystemTargets({artifacts,deps,matches,eolResults,blockers,limits:[{message:'one source',artifactTargetId:'a'}],name:a=>'image-'+a.id}));
 const [first,second]=out.split('image-b');
 assert.match(first,/image-a {2}image · linux\/amd64/);
 assert.match(first,/system\s+Debian GNU\/Linux 12 \(bookworm\)\n/);
 assert.match(first,/components\s+2 — 1 OS packages \(dpkg\) · 1 npm/);
 assert.match(first,/findings\s+2 {2}1 critical {2}1 low {3}1 KEV {3}· fixed version published for 1/);
 assert.match(first,/end of life\s+debian 12 \(end of life since 2026-06-10\)/);
 assert.match(first,/checked\s+complete · 1 note on what was assessed/);
 assert.doesNotMatch(out,/assessment\s/,'the row is "checked" now');
 assert.doesNotMatch(first,/CVE-A3/,'a suppressed finding is not shown');
 assert.match(second,/image · linux\/arm64/);
 assert.match(second,/system\s+Alpine Linux v3\.20 \(3\.20\.1\)/);
 assert.match(second,/checked\s+partly — 1 check not done\n/);
 // With the scan's verification, each target says its own: complete as of its date, partly, or no package checked.
 const now=Date.parse('2026-12-21T08:00:00Z'),unit=(t,n,checks)=>({id:n+'@1',kind:'system',ecosystem:'system',name:n,version:'1',artifactTargetId:t,checks});
 const verification=require('../lib/freshness/verification').buildVerification({units:[unit('a','x',{osv:now}),unit('a','y',{osv:now}),unit('b','z',{}),unit('b','w',{osv:now}),unit('c','q',{})],
  events:[{source:'osv',cause:'not-saved'}],now,offline:true});
 const three=[...artifacts,{id:'c',kind:'image',metadata:{platform:{os:'linux',architecture:'amd64'}},distribution:{id:'debian',versionId:'12',name:'Debian GNU/Linux 12 (bookworm)'}}];
 const stated=capture(()=>terminal.printSystemTargets({artifacts:three,deps,matches,eolResults,blockers,limits:[],verification,name:a=>'image-'+a.id})).split(/image-[bc]/);
 assert.match(stated[0],/checked\s+complete as of 2026-12-21 · 2 packages checked\n/);
 assert.match(stated[1],/checked\s+partly — 1 package not checked of 2\n/);
 assert.match(stated[2],/checked\s+no package checked \(1 package\)\n/);
 assert.match(second,/MEDIUM\s+CVE-B1/);
});

test('scan issues name the check a folded warning comes from',()=>{
 const out=capture(()=>terminal.printScanWarnings([{type:'scan-reliability',message:'system-osv: not-run (advisories).',reliabilityFailure:true}]));
 assert.match(out,/1 scan issue\b/);
 assert.match(out,/\[scan-reliability\] system-osv: not-run/);
});

test('the terminal shows the signs as emoji where it can, their ASCII forms elsewhere',()=>{
 const {asciiSigns}=require('../lib/ui');
 assert.equal(asciiSigns({LANG:'fr_FR.UTF-8'},'linux'),false);
 assert.equal(asciiSigns({},'darwin'),false,'no locale set: UTF-8, as diff assumed until now');
 assert.equal(asciiSigns({LANG:'C'},'linux'),true);
 assert.equal(asciiSigns({LC_ALL:'en_US.ISO-8859-1',LANG:'en_US.UTF-8'},'linux'),true);
 assert.equal(asciiSigns({LANG:'C.UTF-8',TERM:'linux'},'linux'),true,'the Linux console has no emoji font');
 assert.equal(asciiSigns({},'win32'),true,'the classic Windows console host');
 assert.equal(asciiSigns({WT_SESSION:'x'},'win32'),false,'Windows Terminal');
});
