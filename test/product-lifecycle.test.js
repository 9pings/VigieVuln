'use strict';
// The end of life of the programs an image or a host runs, outside what its distribution maintains.
const {test} = require('node:test'), assert = require('node:assert/strict');
const {assessSystemMaintenance} = require('../lib/artifacts/system-maintenance');
const {catalog} = require('../lib/artifacts/product-catalog');
const cycles = {
 traefik:[{cycle:'3.8',eol:false,latest:'3.8.3'},{cycle:'2.11',eol:'2026-09-07',latest:'2.11.67'}],
 nginx:[{cycle:'1.31',eol:false,latest:'1.31.11'},{cycle:'1.24',eol:'2024-04-23',latest:'1.24.0'}],
};
const run = deps => assessSystemMaintenance([{id:'t',kind:'image',evidence:'content-inventory',deps,components:[],coverage:[],distribution:null,metadata:{systemApplications:{applications:[],inventory:[],relations:[]}}}],
 {offline:true,allLibs:false,cycles,now:Date.parse('2027-01-02T00:00:00Z')}).then(r=>r.eolResults.map(e=>[e.product,e.cycle,e.eol]));
const nginx = extra => ({ecosystem:'binary',name:'nginx',version:'1.24.0',systemSection:'runtime',binaryEvidence:{product:'nginx'},artifactTargetId:'t',manifestPaths:['usr/sbin/nginx'],...extra});
test('the main module of a Go program is its product; a library of the same publisher is not',async()=>{
 const go = (registryName,kind)=>({ecosystem:'go',registryName,name:registryName,version:'v2.11.0',imageRole:'direct',provenance:'binary-module',binaryEvidence:{original:{kind:kind||'mod'}},artifactTargetId:'t',manifestPaths:['usr/local/bin/traefik']});
 assert.deepEqual(await run([go('github.com/traefik/traefik/v2')]),[['Traefik','2.11','2026-09-07']]);
 assert.deepEqual(await run([go('github.com/traefik/paerser')]),[]);
 assert.deepEqual(await run([go('github.com/traefik/traefik/v2','dep')]),[],'a program that embeds the module is not the product');
});
test('a program the distribution packages follows the distribution; the publisher\'s own package follows its branch',async()=>{
 const owner = {name:'nginx',version:'1.24.0-1',manager:'dpkg'}, pkg = status=>({ecosystem:'system',...owner,...(status?{packageOrigin:{status}}:{}),artifactTargetId:'t',manifestPaths:['var/lib/dpkg/status']});
 assert.deepEqual(await run([nginx()]),[['NGINX','1.24','2024-04-23']]);
 assert.deepEqual(await run([nginx({osPackageOwners:[owner]}),pkg()]),[]);
 assert.deepEqual(await run([nginx({osPackageOwners:[owner]}),pkg('third-party')]),[['NGINX','1.24','2024-04-23']]);
 assert.deepEqual(await run([nginx({version:'1.31.2'})]),[]);
});
test('the former runtimes keep a lifecycle',()=>{
 for(const [id,slug] of Object.entries({php:'php',python:'python',node:'nodejs',ruby:'ruby',nginx:'nginx',mariadb:'mariadb',dotnet:'dotnet'}))assert.equal(catalog.get(id)?.lifecycle,slug,id);
});
