'use strict';
const BASE='https://android-api.osv.dev/v1/';
// Only the stable branch exercised by the study is qualified for this first assessment.
const RELEASES={34:'14'};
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
