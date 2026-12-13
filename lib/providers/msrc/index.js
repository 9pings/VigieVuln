'use strict';
const BASE='https://api.msrc.microsoft.com/cvrf/v3.0/';
const documentUrl=value=>typeof value==='string' && /^https:\/\/api\.msrc\.microsoft\.com\/cvrf\/v3\.0\/cvrf\/[A-Za-z0-9][A-Za-z0-9_-]{0,79}$/.test(value);
const revision=value=>typeof value==='string' && /^\d{4}-\d\d-\d\dT[0-9:.]+Z$/.test(value) && Number.isFinite(Date.parse(value));
function build(type,params={}){
 if(!params || typeof params!=='object' || Array.isArray(params))throw Error('invalid MSRC request');
 const init={headers:{Accept:'application/json'},redirect:'error'};
 if(type==='index' && !Object.keys(params).length)return {url:BASE+'updates',init};
 if(type==='document' && Object.keys(params).every(k=>['url','revision'].includes(k)) && documentUrl(params.url) && revision(params.revision))return {url:params.url,init};
 throw Error('invalid MSRC request');
}
module.exports={id:'msrc',ttlMs:4*3600000,revalidateTypes:['index','document'],build,documentUrl,revision,
 snapshotProjection(type,params){
  if(type!=='document')return null;build(type,params);
  const parse=body=>require('./data').projectDocument(require('./data').parseJson(body));
  return {id:'windows-v2',sourceParams:{url:params.url,revision:params.revision},maxSourceBytes:64*1024*1024,ttlMs:4*3600000,contentType:'application/json',
   validate(body){parse(body);},project(body){return Buffer.from(JSON.stringify(parse(body)));}};
 },
 assessWindowsUpdates(distribution,options){return require('./updates').assessWindowsUpdates(distribution,options);}
};
