'use strict';
// Small, generated AXML fixtures; no downloaded application bytes are redistributed.
const {zipSync}=require('fflate');
function manifest({packageName='org.example.app',versionName='1.0',versionCode=1,major=null,resource=false,utf16=false,split=null,duplicate=false}={}){
 const strings=['manifest','package',packageName,'http://schemas.android.com/apk/res/android','versionName','versionCode','versionCodeMajor','split'];
 if(versionName!==null)strings.push(versionName);if(split!==null)strings.push(split);
 const values=strings.map(s=>utf16?Buffer.concat([Buffer.from([s.length&255,s.length>>>8]),Buffer.from(s,'utf16le'),Buffer.alloc(2)]):Buffer.concat([Buffer.from([s.length,Buffer.byteLength(s)]),Buffer.from(s),Buffer.alloc(1)]));
 const data=Buffer.concat(values),poolSize=Math.ceil((28+4*strings.length+data.length)/4)*4,pool=Buffer.alloc(poolSize);
 pool.writeUInt16LE(1,0);pool.writeUInt16LE(28,2);pool.writeUInt32LE(poolSize,4);pool.writeUInt32LE(strings.length,8);pool.writeUInt32LE(utf16?0:0x100,16);pool.writeUInt32LE(28+4*strings.length,20);
 let cursor=0;values.forEach((v,i)=>{pool.writeUInt32LE(cursor,28+4*i);cursor+=v.length;});data.copy(pool,28+4*strings.length);
 function attr(ns,name,type,value){const b=Buffer.alloc(20);b.writeUInt32LE(ns,0);b.writeUInt32LE(strings.indexOf(name),4);b.writeUInt32LE(0xffffffff,8);b.writeUInt16LE(8,12);b[15]=type;b.writeUInt32LE(value,16);return b;}
 const attrs=[attr(0xffffffff,'package',3,2)];
 if(duplicate)attrs.push(attr(0xffffffff,'package',3,2));
 if(versionName!==null)attrs.push(attr(3,'versionName',resource?1:3,resource?0x7f010001:strings.indexOf(versionName)));
 if(versionCode!==null)attrs.push(attr(3,'versionCode',0x10,versionCode));
 if(major!==null)attrs.push(attr(3,'versionCodeMajor',0x10,major));
 if(split!==null)attrs.push(attr(0xffffffff,'split',3,strings.indexOf(split)));
 const start=Buffer.alloc(36+20*attrs.length);start.writeUInt16LE(0x102,0);start.writeUInt16LE(16,2);start.writeUInt32LE(start.length,4);start.writeUInt32LE(0xffffffff,12);start.writeUInt32LE(0xffffffff,16);start.writeUInt32LE(0,20);start.writeUInt16LE(20,24);start.writeUInt16LE(20,26);start.writeUInt16LE(attrs.length,28);Buffer.concat(attrs).copy(start,36);
 const end=Buffer.alloc(24);end.writeUInt16LE(0x103,0);end.writeUInt16LE(16,2);end.writeUInt32LE(24,4);end.writeUInt32LE(0xffffffff,12);end.writeUInt32LE(0xffffffff,16);end.writeUInt32LE(0,20);
 const header=Buffer.alloc(8);header.writeUInt16LE(3,0);header.writeUInt16LE(8,2);header.writeUInt32LE(8+pool.length+start.length+end.length,4);
 return Buffer.concat([header,pool,start,end]);
}
function apk(options={},extra={}){return Buffer.from(zipSync({'AndroidManifest.xml':manifest(options),...extra}));}
module.exports={manifest,apk};
