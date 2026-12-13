'use strict';
const {test} = require('node:test');
const assert = require('node:assert/strict');
const {findWindowsCycle, windowsLifecycleProduct} = require('../lib/system-inventory/windows/lifecycle');
const server = require('./fixtures/windows-lifecycle/windows-server.json');
const client = require('./fixtures/windows-lifecycle/windows.json');
const identity = (extra = {}) => ({id:'windows',versionSource:'registry',versionId:'10.0.20348.6019',installationType:'Server Core',...extra});
const desktop = (extra = {}) => identity({versionId:'10.0.22621.4317',installationType:'Client',release:'22H2',editionId:'Professional',...extra});

test('real server cycles match the registry build, never the stale product name', () => {
 for (const [build,cycle] of [['20348','2022'],['14393','2016'],['25398','23h2-ac'],['19042','20h2-sac']]) {
  const d=identity({versionId:`10.0.${build}.6019`,name:'Windows Server 2016',productName:'Windows Server 2016'}),before=structuredClone(d);
  assert.equal(findWindowsCycle(d,server).cycle.cycle,cycle);
  assert.deepEqual(d,before);
 }
 assert.equal(findWindowsCycle(identity({versionId:'6.3.9600'}),server).cycle.cycle,'2012-r2');
 assert.equal(windowsLifecycleProduct(identity()),'windows-server');
 assert.equal(windowsLifecycleProduct(desktop()),'windows');
});

test('client release, edition family and LTSC select distinct real cycles of the same build', () => {
 for(const [editionId,cycle] of [['Core','11-24h2-w'],['Professional','11-24h2-w'],['ProfessionalEducation','11-24h2-w'],['ProfessionalWorkstation','11-24h2-w'],['Enterprise','11-24h2-e'],['Education','11-24h2-e'],['IoTEnterprise','11-24h2-e'],['EnterpriseS','11-24h2-e-lts'],['EnterpriseSN','11-24h2-e-lts'],['IoTEnterpriseS','11-24h2-iot-lts']])
  assert.equal(findWindowsCycle(desktop({versionId:'10.0.26100.1234',release:'24H2',editionId}),client).cycle.cycle,cycle);
 for(const editionId of ['Professional','Enterprise','IoTEnterprise'])
  assert.equal(findWindowsCycle(desktop({versionId:'10.0.19045.1234',release:'22H2',editionId}),client).cycle.cycle,'10-22h2');
});

test('missing or conflicting evidence never selects a lifecycle cycle', () => {
 const cases=[
  [identity({versionSource:'image-configuration'}),server,/registry/],
  [identity({installationType:null}),server,/InstallationType/],
  [identity({installationType:'Nano Server',versionId:'10.0.14393.9999'}),server,/own schedule/],
  [identity({versionId:'10.0.99999.1'}),server,/absent/],
  [identity({versionId:'10.0'}),server,/build family/],
  [identity({name:'Windows Server Insider Preview'}),server,/Insider/],
  [identity({versionId:'10.0.17763.9625',release:'1809',editionId:'ServerStandard',name:'Windows Server 2019'}),server,/distinguish/],
  [desktop({editionId:null}),client,/EditionID/],
  [desktop({editionId:'UnknownEdition'}),client,/EditionID/],
  [desktop({release:null}),client,/DisplayVersion/],
  [desktop({release:'24H2'}),client,/do not match/],
  [identity(),null,/unavailable/],
  [identity(),[{...server.find(c=>c.cycle==='2022'),eol:null}],/end date/],
 ];
 for(const [d,cycles,reason] of cases){const r=findWindowsCycle(d,cycles);assert.equal(r.cycle,null);assert.match(r.reason,reason);}
});
