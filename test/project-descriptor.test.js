const {test}=require('node:test');
const assert=require('node:assert/strict');
const {buildProjectDescriptor}=require('../lib/inventory/project-descriptor');

test('project descriptor keeps directness per version and strips paths',()=>{
 const resolved=new Map([['npm:demo',{ecosystem:'npm',name:'demo',versions:['1.0.0','2.0.0'],
  versionRelations:{'1.0.0':['direct'],'2.0.0':['transitive']},scope:'prod',manifestPaths:['/private/path']}],
  ['npm:unknown',{ecosystem:'npm',name:'unknown',version:'3.0.0',scope:'prod'}]]);
 const out=buildProjectDescriptor(resolved);
 assert.equal(out.schema,'fad-deps/2');
 assert.deepEqual(out.deps.map(x=>[x.name,x.version,x.relation]),[['demo','1.0.0','direct'],['demo','2.0.0','transitive'],['unknown','3.0.0','unknown']]);
 assert.ok(!JSON.stringify(out).includes('/private/path'));
});

test('a Maven dependency declared without its own version is direct once one version is resolved',()=>{
 const maven=(name,extra)=>[`maven:g:${name}`,{ecosystem:'maven',namespace:'g',name,scope:'compile',...extra}];
 const out=buildProjectDescriptor(new Map([
  maven('managed',{version:'1.0.0',versions:['1.0.0'],declaredDirect:true}),
  maven('explicit',{version:'2.0.0',versions:['2.0.0'],declaredDirect:true,versionRelations:{'2.0.0':'direct'}}),
  maven('two-versions',{version:'2.0.0',versions:['1.0.0','2.0.0'],declaredDirect:true,versionRelations:{'2.0.0':'direct'}}),
  maven('unresolved',{version:null,versions:[],declaredDirect:true}),
  maven('pin-only',{version:'1.0.0',versions:['1.0.0'],declaredDirect:true,managedOnly:true}),
  maven('transitive-only',{version:'1.0.0',versions:['1.0.0']}),
  ['npm:lib',{ecosystem:'npm',name:'lib',version:'1.0.0',declaredDirect:true}],
 ]));
 const relation=(name,version)=>out.deps.find(d=>d.name===name && d.version===version)?.relation;
 assert.equal(relation('managed','1.0.0'),'direct');
 assert.equal(relation('explicit','2.0.0'),'direct');
 assert.equal(relation('two-versions','2.0.0'),'direct');
 assert.equal(relation('two-versions','1.0.0'),'unknown','the declaration cannot designate two versions');
 assert.equal(relation('unresolved',null),'unknown','no version, no proof');
 assert.equal(relation('pin-only','1.0.0'),'unknown','a managed pin is not a declaration');
 assert.equal(relation('transitive-only','1.0.0'),'unknown');
 assert.equal(relation('lib','1.0.0'),'unknown','the rule is Maven\'s: other ecosystems need lock evidence');
});

test('a consultation made during the run is current even with a zero TTL',()=>{
 const {runTtl}=require('../lib/advisories/freshness');
 assert.ok(runTtl(0)>=process.uptime()*1000,'covers everything since the process started');
 assert.equal(runTtl(4*3600000),4*3600000,'a longer TTL is kept');
 assert.ok(runTtl(undefined)>0);
});

test('mixed unknown evidence stays unknown in the path-free descriptor',()=>{
 for (const relations of [['direct','unknown'], ['unknown','direct'], ['direct','transitive','unknown']]) {
  const out=buildProjectDescriptor(new Map([['pypi:leaf',{
   ecosystem:'pypi',name:'leaf',version:'1',versionRelations:{'1':relations},scope:'prod',
  }]]));
  assert.deepEqual(out.deps.map(d=>[d.name,d.version,d.relation]),[['leaf','1','unknown']]);
 }
});
