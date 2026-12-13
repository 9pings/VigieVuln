'use strict';
const {createHash}=require('node:crypto'),{Readable}=require('node:stream');
const {chain}=require('stream-chain'),{parser}=require('stream-json'),{Assembler}=require('stream-json/assembler.js');
const {projectProducts,vulnerabilityProjector,projectDocument}=require('./data');
async function readDocument(response,limit,signal){
 if(!response.ok){await response.body?.cancel();throw Error(`MSRC HTTP ${response.status}`);}
 if(!response.body)throw Error('Empty MSRC response');
 if(Number(response.headers.get('content-length'))>limit){await response.body.cancel();throw Error('MSRC response exceeds byte limit');}
 let size=0,projector=null;const hash=createHash('sha256'),decoder=new TextDecoder('utf-8',{fatal:true});
 async function* chunks(){
  for await(const chunk of response.body){
   size+=chunk.length;if(size>limit)throw Error('MSRC response exceeds byte limit');hash.update(chunk);
   // Bound tokenizer batches even when a relay returns one large buffer.
   for(let offset=0;offset<chunk.length;offset+=65536){signal?.throwIfAborted();yield decoder.decode(chunk.subarray(offset,offset+65536),{stream:true});}
  }
  yield decoder.decode();
 }
 const assembler=new Assembler({reviver(key,value){
  // ProductTree normally precedes vulnerabilities. With another key order, the
  // ordinary final projection processes records after the tree becomes known.
  if(assembler.depth===2&&assembler.stack[1]==='Vulnerability'&&Array.isArray(this)&&assembler.stack[0].ProductTree){
   projector ||= vulnerabilityProjector(projectProducts(assembler.stack[0].ProductTree));projector.add(value);return undefined;
  }
  return value;
 }});
 const keys=new Set();
 const stream=chain([Readable.from(chunks(),{objectMode:false,highWaterMark:65536}),parser({streamKeys:false,streamStrings:false,streamNumbers:false}),token=>{
  if(token.name==='keyValue'&&assembler.depth===1){if(keys.has(token.value))throw Error('Invalid MSRC duplicate document key');keys.add(token.value);}
  assembler.consume(token);return null;
 }]);
 try{for await(const ignored of stream){signal?.throwIfAborted();}}finally{stream.destroy();}
 signal?.throwIfAborted();let body=assembler.current;
 if(projector){
  const projected=projector.result();
  body=projectDocument({...body,Vulnerability:[]});
  body.Vulnerability=projected.Vulnerability;body.Projection.skippedVulnerabilities+=projected.skipped;
 }else body=projectDocument(body);
 return {body,sha256:hash.digest('hex')};
}
module.exports={readDocument};
