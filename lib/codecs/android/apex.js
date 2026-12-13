'use strict';
const {createHash}=require('node:crypto');
const {readMember}=require('./apk');

// APEX and CAPEX both carry a small outer manifest. Never unpack the payload or original_apex.
function readApex(file,options={}){
 const bytes=readMember(file,'apex_manifest.pb',options);let cursor=0;
 function varint(){
  let value=0n;
  for(let i=0;i<10;i++){
   if(cursor>=bytes.length)throw Error('Truncated APEX varint');
   const byte=bytes[cursor++];if(i===9&&byte>1)throw Error('Invalid APEX varint');
   value|=BigInt(byte&127)<<BigInt(i*7);if(!(byte&128))return value;
  }
  throw Error('Invalid APEX varint');
 }
 const fields=new Map();
 while(cursor<bytes.length){
  const tag=varint(),field=Number(tag>>3n),wire=Number(tag&7n);let value;
  if(!field||field>0x1fffffff)throw Error('Invalid APEX field');
  if(wire===0)value=varint();
  else if(wire===2){
   const size=Number(varint());if(!Number.isSafeInteger(size)||size>bytes.length-cursor)throw Error('Invalid APEX length');
   value=bytes.subarray(cursor,cursor+size);cursor+=size;
  }else if(wire===1||wire===5){cursor+=wire===1?8:4;if(cursor>bytes.length)throw Error('Truncated APEX field');}
  else throw Error('Unsupported APEX wire type');
  if([1,2,5].includes(field)){
   if(fields.has(field)||(field===2?wire!==0:wire!==2))throw Error('Duplicate or invalid APEX identity');
   fields.set(field,value);
  }
 }
 const decode=b=>b?new TextDecoder('utf-8',{fatal:true}).decode(b):null;
 const packageName=decode(fields.get(1)),versionName=decode(fields.get(5)),version=fields.get(2);
 if(!packageName||packageName.length>255||!/^\w+(?:\.\w+)+$/.test(packageName)||version===undefined||version>0x7fffffffffffffffn||versionName&&(versionName.length>4096||/[\x00-\x1f\x7f]/.test(versionName)))throw Error('Invalid APEX identity');
 return {packageName,versionName,versionCode:version.toString(),longVersionCode:version.toString(),manifestSha256:createHash('sha256').update(bytes).digest('hex')};
}
module.exports={readApex};
