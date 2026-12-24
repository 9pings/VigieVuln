'use strict';
// The decision view of a system: counts by (vulnerability, source package), the gesture closing
// each (reboot onto an installed kernel, package update, no fix, kernel not running), the
// running kernel, the end-of-life state kept apart from "no known vulnerability", the tracker's
// own context next to a finding, the --fail-on eol gate and the remediation plan's reboot and
// migration changes.
const {test}=require('node:test');
const assert=require('node:assert/strict');
const {systemSummary}=require('../lib/findings/system-summary');
const {distributionContext,contextLabel}=require('../lib/findings/distribution-context');
const {buildFindings}=require('../lib/reports/json-export');
const {buildRemediationPlan}=require('../lib/findings/remediation-plan');
const {evaluateGate,parseFailOn}=require('../lib/findings/gate');
const terminal=require('../lib/reports/terminal');

const T='host-1';
const pkg=(name,version,sourceName,extra={})=>({ecosystem:'system',manager:'dpkg',packageType:'deb',name,artifactId:name,version,sourceName,sourceVersion:version,
 architecture:'amd64',artifactTargetId:T,coordKey:`artifact:${T}:${name}:${version}`,manifestPaths:['/var/lib/dpkg/status'],artifactPath:'/var/lib/dpkg/status',...extra});
const running=pkg('linux-image-6.12.57+deb13-amd64','6.12.57-1','linux');
const newer=pkg('linux-image-6.12.63+deb13-amd64','6.12.63-1','linux');
const older=pkg('linux-image-6.12.48+deb13-amd64','6.12.48-1','linux');
const headers=pkg('linux-headers-6.12.57+deb13-amd64','6.12.57-1','linux');
const libssl=pkg('libssl3t64','3.5.1-1','openssl'), openssl=pkg('openssl','3.5.1-1','openssl'), tar=pkg('tar','1.35-3','tar');
const components=[running,newer,older,headers,libssl,openssl,tar];
const m=(dep,id,extra={})=>({dep,cve:{id,severity:'HIGH',...extra},source:'osv'});
const matches=[
 // Kernel CVE fixed in 6.12.60: the running image, the older image and the headers are affected; 6.12.63 is installed.
 m(running,'CVE-2025-1000',{fixVersion:'6.12.60-1',kev:true,severity:'CRITICAL'}),m(older,'CVE-2025-1000',{fixVersion:'6.12.60-1'}),m(headers,'CVE-2025-1000',{fixVersion:'6.12.60-1'}),
 // Kernel CVE fixed after every installed image: an update is needed.
 m(running,'CVE-2025-2000',{fixVersion:'6.12.70-1'}),m(newer,'CVE-2025-2000',{fixVersion:'6.12.70-1'}),
 // Kernel CVE only the older image has.
 m(older,'CVE-2025-3000',{fixVersion:'6.12.50-1'}),
 // Kernel CVE without a fix.
 m(running,'CVE-2025-4000'),
 // One OpenSSL CVE on two binary packages of one source: one decision.
 m(libssl,'CVE-2025-5000',{fixVersion:'3.5.4-1'}),m(openssl,'CVE-2025-5000',{fixVersion:'3.5.4-1'}),
 // A Debian "unimportant" CVE without a fix, with a no-dsa note from the tracker history.
 m(tar,'CVE-2005-2541',{distributionUrgency:{source:'Debian',release:'Debian:13',value:'unimportant'},
  historicalEvidence:{distribution:{id:'debian',codename:'trixie'},annotations:[{kind:'no-dsa',note:'(Minor issue)'}]}}),
];
const artifact=(kernel,extra={})=>({id:T,kind:'rootfs',distribution:{id:'debian',versionId:'13',name:'Debian GNU/Linux 13 (trixie)'},
 metadata:{source:'web1',...(kernel?{runningKernel:{release:kernel,source:'proc/sys/kernel/osrelease'}}:{})},components,coverage:[],...extra});
const payload=(kernel,extra={})=>({cveMatches:matches,eolResults:[],warnings:[],projectInfo:{artifacts:[artifact(kernel)],src:'(artifact inventory)'},...extra});

test('findings are counted by vulnerability and source package, with the gesture closing each',()=>{
 const s=systemSummary(payload('6.12.57+deb13-amd64'));
 const [sys]=s.systems;
 assert.equal(sys.state,'vulnerable');
 assert.deepEqual(sys.findings,{occurrences:10,osPackageOccurrences:10,vulnerabilityPackagePairs:10,vulnerabilitySourcePairs:6,sourcePackages:3,kev:1});
 assert.deepEqual(sys.gestures,{reboot:{vulnerabilities:1,findings:1},'package-update':{vulnerabilities:2,findings:4},'no-fix':{vulnerabilities:2,findings:2},'not-running':{vulnerabilities:1,findings:3}});
 assert.equal(sys.runningKernel.state,'installed');
 assert.deepEqual(sys.runningKernel.rebootTargets,[{name:newer.name,version:'6.12.63-1',release:'6.12.63+deb13-amd64'}]);
 // Per finding: the running image is closed by a reboot, the older image and the headers are not running.
 assert.deepEqual(s.finding(matches[0]),{sourcePackage:'linux',gesture:'reboot',kernel:{role:'running',runningRelease:'6.12.57+deb13-amd64',fixInstalled:{name:newer.name,version:'6.12.63-1',release:'6.12.63+deb13-amd64'}}});
 assert.equal(s.finding(matches[1]).kernel.role,'installed-not-running');
 assert.equal(s.finding(matches[1]).gesture,'not-running');
 assert.equal(s.finding(matches[2]).kernel.role,'kernel-package');
 assert.equal(s.finding(matches[3]).gesture,'package-update');
 // The newer image is the kernel the next reboot loads: counted, never "not running" (review r4, 5b).
 assert.deepEqual(s.finding(matches[4]),{sourcePackage:'linux',gesture:'package-update',kernel:{role:'installed-next-boot',runningRelease:'6.12.57+deb13-amd64'}});
 assert.deepEqual(sys.runningKernel.nextBootImages,[{name:newer.name,version:'6.12.63-1',release:'6.12.63+deb13-amd64'}]);
 assert.deepEqual(sys.runningKernel.notRunningImages.map(i=>i.name),[older.name]);
 assert.equal(s.finding(matches[6]).gesture,'no-fix');
 assert.deepEqual(s.finding(matches[7]),{sourcePackage:'openssl',gesture:'package-update'});
});

test('a system whose distribution packages no covering source checked is "not assessed", never "no known vulnerability"',()=>{
 const notAssessed=[{artifactTargetId:T,group:'distribution',packages:7,ecosystems:['dpkg debian 13']}];
 const clean={...payload(null),cveMatches:[]};
 const s=systemSummary({...clean,projectInfo:{...clean.projectInfo,freshness:{notAssessed}}});
 assert.equal(s.systems[0].state,'not-assessed');
 assert.deepEqual(s.systems[0].notAssessed,[{group:'distribution',packages:7,ecosystems:['dpkg debian 13']}]);
 // Another target's gap, or findings of its own (from other lanes), decide as before.
 assert.equal(systemSummary({...clean,projectInfo:{...clean.projectInfo,freshness:{notAssessed:[{...notAssessed[0],artifactTargetId:'other'}]}}}).systems[0].state,'no-known-vulnerability');
 assert.equal(systemSummary({...payload(null),projectInfo:{...clean.projectInfo,freshness:{notAssessed}}}).systems[0].state,'vulnerable');
 // The terminal says it on the status line, and not "complete".
 const lines=[];const row=(k,v)=>lines.push(`${k} ${v}`);
 terminal.printSystemDecision(s.systems[0],row);
 assert.match(lines.join('\n').replace(/\x1b\[[0-9;]*m/g,''),/status no package checked — 7 package\(s\) \(dpkg debian 13\): an absence of findings proves nothing for them/);
 assert.doesNotMatch(lines.join('\n'),/no known vulnerability/);
});

test('without evidence of the running kernel, the newest installed image is assessed as the running one; the older ones are not running',()=>{
 const s=systemSummary(payload(null));
 const [sys]=s.systems;
 assert.equal(sys.runningKernel.state,'assumed');
 assert.equal(sys.runningKernel.release,'6.12.63+deb13-amd64');
 assert.equal(sys.runningKernel.installedImages,3);
 assert.deepEqual(sys.runningKernel.notRunningImages.map(i=>i.name).sort(),[older.name,running.name].sort());
 // 6.12.63 has CVE-2025-2000 (fix 6.12.70): an update; every other kernel finding belongs to an image that does not run.
 assert.equal(s.finding(matches[4]).kernel.role,'running');
 assert.equal(s.finding(matches[4]).gesture,'package-update');
 for (const i of [0,1,3,5,6]) assert.equal(s.finding(matches[i]).kernel.role,'installed-not-running',String(i));
 // The headers of 6.12.57 are bound to a release that does not run either.
 assert.equal(s.finding(matches[2]).kernel.role,'installed-not-running');
});

test('an end-of-life release is its own state, never "no known vulnerability"',()=>{
 const eolResults=[{product:'Debian GNU/Linux 11 (bullseye)',productSlug:'debian',cycle:'11',status:'eol',eol:'2026-08-31',latest:'13.8',supportedCycle:'13',extendedSupport:'2031-06-30',via:'os-release',dep:{ecosystem:'system',name:'debian',version:'11',artifactTargetId:T}}];
 const clean={...payload(null),cveMatches:[]};
 assert.equal(systemSummary(clean).systems[0].state,'no-known-vulnerability');
 const eol=systemSummary({...clean,eolResults});
 assert.equal(eol.systems[0].state,'end-of-life');
 assert.deepEqual(eol.systems[0].lifecycle,{status:'eol',product:'Debian GNU/Linux 11 (bullseye)',cycle:'11',eol:'2026-08-31',extendedSupport:'2031-06-30',supportedCycle:'13',latest:'13.8'});
 // Out of active support with security fixes is not end of life.
 assert.equal(systemSummary({...clean,eolResults:[{...eolResults[0],status:'unsupported'}]}).systems[0].state,'no-known-vulnerability');
 // The gate.
 assert.deepEqual(parseFailOn('high,EOL'),['high','eol']);
 assert.equal(parseFailOn('high,eool'),null,'a typo never disables the gate');
 assert.equal(evaluateGate([],'eol',{eolResults}).failed,true);
 assert.match(evaluateGate([],'eol',{eolResults}).reason,/1 end-of-life component\(s\): Debian GNU\/Linux 11 \(bullseye\)$/);
 assert.equal(evaluateGate([],'eol',{eolResults:[{...eolResults[0],status:'unsupported'}]}).failed,false);
 assert.equal(evaluateGate([],'eol',{eolResults:[{...eolResults[0],dep:{isDev:true}}]}).failed,false,'a development dependency does not fail it');
 const both=evaluateGate([{cve:{severity:'HIGH'}}],'critical,eol',{eolResults});
 assert.equal(both.failed,true);assert.equal(both.level,'critical,eol');
 assert.equal(evaluateGate([{cve:{severity:'HIGH'}}],'high,eol',{eolResults:[]}).failed,true);
});

test('the tracker context stands next to a finding; nothing is dropped for it',()=>{
 const context=distributionContext(matches[9].cve);
 assert.deepEqual(context,{source:'Debian',release:'Debian:13',urgency:'unimportant',noDsa:true,noDsaReason:'Minor issue',state:null,notes:['Minor issue']});
 assert.equal(contextLabel(context),'Debian: unimportant · no-dsa (Minor issue)');
 assert.equal(distributionContext({id:'CVE-1'}),null);
 assert.equal(contextLabel(distributionContext({distributionStatus:{source:'Red Hat',release:'9',state:'Will not fix'}})),'Red Hat: will not fix');
 assert.equal(contextLabel(distributionContext({historicalEvidence:{urgency:'low',nodsa:true,nodsaReason:'Minor issue'}})),'low · no-dsa (Minor issue)');
});

test('findings.json carries the decision view per system and per finding',()=>{
 const doc=buildFindings(payload('6.12.57+deb13-amd64'));
 assert.equal(doc.summary.systems.length,1);
 assert.equal(doc.summary.systems[0].findings.vulnerabilitySourcePairs,6);
 // Counted per (vulnerability, source package); every occurrence is kept in the detail.
 assert.equal(doc.summary.cve.total,6);
 assert.equal(doc.summary.cve.occurrences,10);
 assert.equal(doc.cve.length,10);
 assert.equal(doc.summary.cve.development,0);
 const byId=(id,name)=>doc.cve.find(c=>c.id===id && c.dep.coord===name);
 assert.equal(byId('CVE-2025-1000',running.name).remediationGesture,'reboot');
 assert.equal(byId('CVE-2025-1000',running.name).kernel.fixInstalled.release,'6.12.63+deb13-amd64');
 assert.equal(byId('CVE-2025-1000',older.name).kernel.role,'installed-not-running');
 assert.equal(byId('CVE-2025-5000','openssl').sourcePackage,'openssl');
 assert.equal(byId('CVE-2005-2541','tar').distributionContext.urgency,'unimportant');
 assert.equal(byId('CVE-2005-2541','tar').remediationGesture,'no-fix');
 // A project scan has no systems.
 assert.equal(buildFindings({cveMatches:[],projectInfo:{}}).summary.systems,undefined);
});

test('the remediation plan has a reboot change and a migration ranked after exploited or critical changes',()=>{
 const eolResults=[{product:'Debian',productSlug:'debian',cycle:'13',status:'eol',eol:'2030-06-30',latest:'14.1',supportedCycle:'14',via:'os-release',dep:{ecosystem:'system',name:'debian',version:'13',artifactTargetId:T,manifestPaths:['etc/os-release']}}];
 const plan=buildRemediationPlan(payload('6.12.57+deb13-amd64',{eolResults}));
 const [host]=plan.owners;
 const kinds=host.changes.map(c=>c.kind);
 assert.deepEqual(kinds,['reboot','migration','system-packages','remove-old-kernels'],'the exploited reboot first, the migration before the other updates, the older kernels last');
 const remove=host.changes.at(-1);
 assert.deepEqual(remove.components.map(c=>c.component),[older.name],'the older image only: 6.12.63, newer, is the one the reboot takes');
 assert.equal(remove.target,'6.12.57+deb13-amd64');
 const reboot=host.changes[0];
 assert.equal(reboot.installed,'6.12.57+deb13-amd64');
 assert.equal(reboot.target,'6.12.63+deb13-amd64');
 assert.equal(reboot.targetStatus,'installed');
 assert.equal(reboot.exploited,true);
 const migration=host.changes[1];
 assert.equal(migration.component,'Debian');
 assert.equal(migration.installed,'13');
 assert.equal(migration.target,'14.1');
 assert.deepEqual(migration.lifecycle,{product:'Debian',productSlug:'debian',cycle:'13',installed:'13',eol:'2030-06-30',supportedCycle:'14',extendedSupport:null,via:'os-release'});
 assert.equal(plan.summary.migrations,1);
 assert.equal(plan.summary.reboots,1);
 // A project's end-of-life runtime joins the project of the same directory.
 const proj=buildRemediationPlan({projectInfo:{src:'/src'},cveMatches:[],eolResults:[{product:'Ruby',productSlug:'ruby',cycle:'2.7',status:'eol',eol:'2023-03-31',latest:'3.4.8',supportedCycle:'3.4',via:'runtime-version-file',
  dep:{ecosystem:'ruby',name:'ruby',version:'2.7.8',manifestPaths:['/src/app/.ruby-version']}}]});
 assert.equal(proj.owners[0].changes[0].kind,'migration');
 assert.equal(proj.owners[0].changes[0].location,'app/.ruby-version');
});

test('the terminal shows the state, the decision counts, the gestures, the kernel and one line per source package',()=>{
 const chunks=[],log=console.log;console.log=(...a)=>chunks.push(a.join(' '));
 try{
  const p=payload('6.12.57+deb13-amd64');
  terminal.printSystemTargets({artifacts:p.projectInfo.artifacts,deps:components,matches,eolResults:[],name:()=>'web1',summary:systemSummary(p)});
 }finally{console.log=log;}
 const out=chunks.join('\n').replace(/\x1b\[[0-9;]*m/g,'');
 assert.match(out,/findings\s+6 .*· 10 occurrences in binary packages/);
 assert.match(out,/to decide\s+6 vulnerability × source package pairs \(3 source packages\) · 10 × binary package · 10 occurrences/);
 assert.match(out,/closed by\s+reboot onto the installed kernel 1 · package update 2 · no published fix 2 · installed kernel not running 1/);
 assert.match(out,/kernel\s+running 6\.12\.57\+deb13-amd64 · fix installed \(6\.12\.63\+deb13-amd64\): reboot required/);
 assert.match(out,/CVE-2025-1000\s+deb:linux-image-6\.12\.57\+deb13-amd64:6\.12\.57-1 .*\+2 packages of the same source package.*fix installed, reboot required/);
 assert.match(out,/CVE-2025-5000 .*\+1 package of the same source package/);
 assert.match(out,/CVE-2005-2541 .*\[Debian: unimportant · no-dsa \(Minor issue\)\]/);
 assert.equal((out.match(/CVE-2025-5000/g)||[]).length,1,'one line per source package');
});

test('what the running kernel leaves open is a note on what was assessed, never a failure',()=>{
 const {runningKernelNotices}=require('../lib/findings/system-summary');
 const reliability=require('../lib/scan/reliability');
 const [unknown]=runningKernelNotices([artifact(null)]);
 assert.equal(unknown.code,'running-kernel-assumed');
 assert.match(unknown.message,/the newest installed kernel 6\.12\.63\+deb13-amd64 .* is assessed as the running one; the 2 older image\(s\) are not\. To assess the kernel that runs, collect the live host/);
 assert.equal(reliability.warningKind(unknown),'limit');
 assert.equal(reliability.isBlocking(unknown),false);
 assert.match(runningKernelNotices([artifact('6.12.40+deb13-amd64')])[0].message,/6\.12\.40\+deb13-amd64 is not an installed package/);
 // A newer image installed: the next reboot loads it; a note of type running-kernel (never "[scan-reliability]").
 const [next]=runningKernelNotices([artifact('6.12.57+deb13-amd64')]);
 assert.equal(next.code,'running-kernel-next-boot');
 assert.equal(next.type,'running-kernel');
 assert.equal(unknown.type,'running-kernel');
 assert.match(next.message,/^1 kernel image\(s\) newer than the running one installed \(linux-image-6\.12\.63\+deb13-amd64 6\.12\.63-1\): the next reboot loads the newest; their vulnerabilities are counted\.$/);
 assert.equal(reliability.isBlocking(next),false);
 assert.deepEqual(runningKernelNotices([artifact('6.12.63+deb13-amd64')]),[]);
 assert.deepEqual(runningKernelNotices([{...artifact(null),components:[libssl]}]),[],'a container without a kernel says nothing');
});

test('a runtime declared in two projects gives each project its migration',()=>{
 const e={product:'Node.js',productSlug:'nodejs',cycle:'16',status:'eol',eol:'2023-09-11',latest:'24.12.0',supportedCycle:'24',via:'declared-runtime',
  dep:{ecosystem:'runtime',name:'nodejs',version:'16',provenance:'declared-runtime',manifestPaths:['/src/api/.nvmrc','/src/api/package.json','/src/web/.nvmrc']}};
 const plan=buildRemediationPlan({projectInfo:{src:'/src'},cveMatches:[],eolResults:[e]});
 assert.deepEqual(plan.owners.flatMap(o=>o.changes.map(c=>[c.kind,c.location,c.target])),[['migration','api/.nvmrc','24.12.0'],['migration','web/.nvmrc','24.12.0']]);
});

test('C2: a userspace package built from the kernel sources (linux-perf) is never "not running"; F14: modules of the running release run', () => {
 const perf=pkg('linux-perf','6.12.57-1','linux'), modules=pkg('linux-modules-6.12.57+deb13-amd64','6.12.57-1','linux');
 const list=[m(perf,'CVE-2025-7000',{fixVersion:'6.12.60-1'}),m(modules,'CVE-2025-7000',{fixVersion:'6.12.60-1'})];
 const p={cveMatches:list,eolResults:[],warnings:[],projectInfo:{artifacts:[artifact('6.12.57+deb13-amd64',{components:[...components,perf,modules]})],src:'(artifact inventory)'}};
 const s=systemSummary(p);
 assert.deepEqual(s.finding(list[0]),{sourcePackage:'linux',gesture:'package-update'},'linux-perf: update the package');
 assert.equal(s.finding(list[1]).gesture,'reboot','modules of the running release: the fixed image is installed, a reboot closes it');
 // Without a fix: no-fix, still never "not running".
 const nofix=[m(perf,'CVE-2025-7001')];
 assert.equal(systemSummary({...p,cveMatches:nofix}).finding(nofix[0]).gesture,'no-fix');
});

test('F14: Red Hat kernel-core and kernel-modules of the running release are running; SUSE and real-time images are matched', () => {
 const rk=require('../lib/system-inventory/running-kernel');
 const rpm=(name,version,extra={})=>({...pkg(name,version,'kernel',{manager:'rpm',packageType:'rpm',architecture:'x86_64'}),...extra});
 const kernel=rpm('kernel','5.14.0-427.13.1.el9_4'), core=rpm('kernel-core','5.14.0-427.13.1.el9_4'), mods=rpm('kernel-modules','5.14.0-427.13.1.el9_4'), tools=rpm('kernel-tools','5.14.0-427.13.1.el9_4');
 const list=[m(kernel,'CVE-2025-8000',{fixVersion:'5.14.0-500.el9'}),m(core,'CVE-2025-8000',{fixVersion:'5.14.0-500.el9'}),m(mods,'CVE-2025-8000',{fixVersion:'5.14.0-500.el9'}),m(tools,'CVE-2025-8000',{fixVersion:'5.14.0-500.el9'})];
 const art={...artifact('5.14.0-427.13.1.el9_4.x86_64'),distribution:{id:'rhel',versionId:'9.4'},components:[kernel,core,mods,tools]};
 const s=systemSummary({cveMatches:list,eolResults:[],warnings:[],projectInfo:{artifacts:[art]}});
 assert.deepEqual(list.map(x=>s.finding(x).gesture),['package-update','package-update','package-update','package-update']);
 assert.equal(s.systems[0].gestures['not-running'].findings,0);
 // SUSE kernel-default and Red Hat real-time kernel-rt-core: their releases as uname -r prints them.
 assert.equal(rk.kernelImageRelease({name:'kernel-default',manager:'rpm',version:'6.4.0-150600.23.25.1',architecture:'x86_64'}),'6.4.0-150600.23.25-default');
 assert.equal(rk.matchRunningKernel([{name:'kernel-default',manager:'rpm',version:'6.4.0-150600.23.25.1',architecture:'x86_64'}],{release:'6.4.0-150600.23.25-default'}).state,'installed');
 assert.equal(rk.kernelImageRelease({name:'kernel-rt-core',manager:'rpm',version:'5.14.0-427.13.1.el9_4',architecture:'x86_64'}),'5.14.0-427.13.1.el9_4.x86_64+rt');
 assert.equal(rk.kernelImageRelease({name:'kernel-rt',manager:'rpm',version:'4.18.0-513.5.1.rt7.307.el8_9',architecture:'x86_64'}),'4.18.0-513.5.1.rt7.307.el8_9.x86_64');
 assert.equal(rk.kernelImageRelease({name:'kernel-tools',manager:'rpm',version:'5.14.0-427.13.1.el9_4',architecture:'x86_64'}),null);
 // SUSE real-time (SLE RT, openSUSE): kernel-rt 6.4.0-150600.10.20.1 runs as 6.4.0-150600.10.20-rt, as kernel-default does.
 assert.equal(rk.kernelImageRelease({name:'kernel-rt',manager:'rpm',version:'6.4.0-150600.10.20.1',architecture:'x86_64'}),'6.4.0-150600.10.20-rt');
 assert.equal(rk.matchRunningKernel([{name:'kernel-rt',manager:'rpm',version:'6.4.0-150600.10.20.1',architecture:'x86_64'}],{release:'6.4.0-150600.10.20-rt'}).state,'installed');
});

test('gate: an unknown level never passes (fail closed); the eol gate reads the development scope like the CVE gate', () => {
 assert.equal(evaluateGate([], 'hihg').failed, true);
 const eol=(dep)=>({product:'Spring Framework',cycle:'4.3',status:'eol',dep});
 assert.equal(evaluateGate([], 'eol', {eolResults:[eol({scope:'test'})]}).failed, false, 'a test-scope component (no isDev) is development');
 assert.equal(evaluateGate([], 'eol', {eolResults:[eol({scope:'compile'})]}).failed, true);
 assert.equal(evaluateGate([], 'eol', {eolResults:[eol({scope:'test',isDev:false})]}).failed, true, 'isDev decides when present');
});
