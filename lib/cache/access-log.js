'use strict';

// What this process read or wrote in a cache database: generic entries and snapshots,
// the keys used inside the shared registry maps, advisory packages and records, NVD records. A project archive exports these with the
// advisories of its packages and nothing else (airgap-project.js): what another scan
// left on the machine does not travel with it.
const path=require('node:path');

const logs=new Map();
function accessLog(cacheDir=require('./directory').getCacheDir()){
 const root=path.resolve(cacheDir);
 let log=logs.get(root);
 if(!log){log={entries:new Map(),snapshots:new Set(),maps:new Map(),packages:new Map(),records:new Map(),cves:new Set()};logs.set(root,log)}
 return log;
}
const note=(map,group,value)=>{let set=map.get(group);if(!set)map.set(group,set=new Set());set.add(String(value))};
const isEmpty=log=>!log.entries.size&&!log.snapshots.size&&!log.packages.size&&!log.records.size&&!log.cves.size;

module.exports={accessLog,note,isEmpty};
