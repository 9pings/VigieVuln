'use strict';
const BASE='https://android-api.osv.dev/v1/';
// The SDK levels whose OSV-published feed exists, with the release each one belongs to (12L is SDK 32, release 12).
// Every feed of this list was read with the same projection on 2026-12-14, with no record rejected.
const RELEASES={28:'9',29:'10',30:'11',31:'12',32:'12',33:'13',34:'14',35:'15',36:'16',37:'17'};
function build(type,params={}){
 if(type!=='sdk-feed'||!params||Object.keys(params).length!==1||!Object.hasOwn(RELEASES,params.sdk)||!Number.isInteger(params.sdk))throw Error('invalid Android SDK feed request');
 return {url:BASE+`android_sdk_${params.sdk}.json`,init:{headers:{Accept:'application/json'},redirect:'error'}};
}
module.exports={id:'android',ttlMs:4*3600000,revalidateTypes:['sdk-feed'],RELEASES,build,
 snapshotProjection(type,params){
  build(type,params);
  const project=bytes=>require('./data').projectFeed(require('./data').parseJson(bytes));
  return {id:'android-sdk-v1',sourceParams:params,maxSourceBytes:4*1024*1024,ttlMs:4*3600000,contentType:'application/json',
   validate(bytes){project(bytes);},project(bytes){return Buffer.from(JSON.stringify(project(bytes)));}};
 },
 assessAndroidUpdates(distribution,options){return require('./updates').assessAndroidUpdates(distribution,options);}
};
