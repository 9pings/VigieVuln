'use strict';
const MAX_MANIFEST_BYTES=2*1024*1024,ANDROID='http://schemas.android.com/apk/res/android';
function demand(ok,reason){if(!ok)throw Error('Invalid Android manifest: '+reason);}
function parseManifest(input){
 const b=Buffer.from(input);demand(b.length>=8&&b.length<=MAX_MANIFEST_BYTES,'byte limit or truncated header');
 demand(b.readUInt16LE(0)===3&&b.readUInt16LE(2)===8&&b.readUInt32LE(4)===b.length,'binary XML header');
 let strings=null,identity=null,nodes=0,decoded=0;const stack=[];
 const string=index=>{if(index===0xffffffff)return null;demand(strings&&index<strings.length,'string index');return strings[index];};
 for(let offset=8;offset<b.length;){
  demand(offset+8<=b.length,'truncated chunk');
  const type=b.readUInt16LE(offset),header=b.readUInt16LE(offset+2),size=b.readUInt32LE(offset+4),end=offset+size;
  demand(header>=8&&size>=header&&end<=b.length&&size%4===0,'chunk bounds');
  if(type===1){
   demand(!strings&&!identity&&header===28,'string pool header');
   const count=b.readUInt32LE(offset+8),styles=b.readUInt32LE(offset+12),flags=b.readUInt32LE(offset+16),start=b.readUInt32LE(offset+20),styleStart=b.readUInt32LE(offset+24);
   demand(count<=65536&&styles===0&&styleStart===0&&start>=header+count*4&&start<=size,'string pool bounds');
   strings=[];const utf8=!!(flags&0x100);
   for(let i=0;i<count;i++){
    let p=offset+start+b.readUInt32LE(offset+header+i*4);
    function length(){
     demand(p+(utf8?1:2)<=end,'string length');let n=utf8?b[p++]:b.readUInt16LE(p);if(!utf8)p+=2;
     const high=utf8?0x80:0x8000;if(n&high){demand(p+(utf8?1:2)<=end,'long string length');const low=utf8?b[p++]:b.readUInt16LE(p);if(!utf8)p+=2;n=(n&(high-1))*(utf8?256:65536)+low;}return n;
    }
    const units=length(),bytes=utf8?length():units*2;
    demand(units<=65536&&bytes<=MAX_MANIFEST_BYTES&&(decoded+=units)<=MAX_MANIFEST_BYTES&&p+bytes+(utf8?1:2)<=end,'string bounds');
    demand(utf8?b[p+bytes]===0:b.readUInt16LE(p+bytes)===0,'string terminator');
    const value=new TextDecoder(utf8?'utf-8':'utf-16le',{fatal:true}).decode(b.subarray(p,p+bytes));
    demand(value.length===units,'string length mismatch');strings.push(value);
   }
  }else if(type===0x180){demand(strings&&header===8&&(size-8)/4<=strings.length&&!identity,'resource map');}
  else{
   demand(strings&&header===16&&++nodes<=100000,'XML node header');
   if(type===0x100||type===0x101){demand(size===24,'namespace bounds');string(b.readUInt32LE(offset+16));string(b.readUInt32LE(offset+20));}
   else if(type===0x102){
    demand(size>=36,'start element bounds');const ns=string(b.readUInt32LE(offset+16)),name=string(b.readUInt32LE(offset+20));
    const start=b.readUInt16LE(offset+24),width=b.readUInt16LE(offset+26),count=b.readUInt16LE(offset+28);
    demand(start>=20&&width>=20&&count<=4096&&16+start+count*width<=size&&stack.length<256,'attribute bounds');
    const root=stack.length===0;demand(!root||(!identity&&name==='manifest'&&ns===null),'manifest root');
    const attributes=new Map();
    for(let i=0;i<count;i++){
     const p=offset+16+start+i*width,namespace=string(b.readUInt32LE(p)),key=string(b.readUInt32LE(p+4));string(b.readUInt32LE(p+8));
     demand(b.readUInt16LE(p+12)===8&&b[p+14]===0,'typed value');
     const kind=b[p+15],data=b.readUInt32LE(p+16),value=kind===3?string(data):null;
     if(!root)continue;
     const qualified=namespace===null?key:namespace===ANDROID?'android:'+key:null;
     if(!['package','split','android:versionName','android:versionCode','android:versionCodeMajor'].includes(qualified))continue;
     demand(!attributes.has(qualified),'duplicate identity attribute');attributes.set(qualified,{kind,data,value});
    }
    if(root){
     const text=key=>{const a=attributes.get(key);return a?.kind===3?a.value:null;};
     const integer=key=>{const a=attributes.get(key);if(!a)return null;if(a.kind===0x10||a.kind===0x11)return BigInt(a.data);if(a.kind===3&&/^\d{1,10}$/.test(a.value)&&BigInt(a.value)<=0xffffffffn)return BigInt(a.value);return null;};
     const packageName=text('package');demand(typeof packageName==='string'&&packageName.length<=255&&/^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)*$/.test(packageName),'package name');
     const versionName=text('android:versionName'),split=text('split'),code=integer('android:versionCode'),major=integer('android:versionCodeMajor');
     demand([versionName,split].every(v=>v===null||v.length<=4096&&!/[\x00-\x1f\x7f]/.test(v)),'identity text');
     const unresolvedMajor=attributes.has('android:versionCodeMajor')&&major===null;
     identity={packageName,versionName,versionCode:code===null?null:code.toString(),versionCodeMajor:major===null?null:major.toString(),
      longVersionCode:code===null||unresolvedMajor?null:((major??0n)*0x100000000n+code).toString(),split,
      versionNameResource:attributes.get('android:versionName')?.kind===1?'0x'+attributes.get('android:versionName').data.toString(16):null};
    }
    stack.push({ns,name});
   }else if(type===0x103){
    demand(size===24&&stack.length,'end element bounds');const closed=stack.pop();demand(closed.ns===string(b.readUInt32LE(offset+16))&&closed.name===string(b.readUInt32LE(offset+20)),'unbalanced elements');
   }else if(type===0x104){demand(size===28&&stack.length,'text node bounds');string(b.readUInt32LE(offset+16));}
   else throw Error('Unsupported Android XML chunk');
  }
  offset=end;
 }
 demand(identity&&stack.length===0,'incomplete manifest');return identity;
}
module.exports={parseManifest,MAX_MANIFEST_BYTES};
