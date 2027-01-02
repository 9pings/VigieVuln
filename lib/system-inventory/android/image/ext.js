'use strict';
// Just enough of ext4 (https://docs.kernel.org/filesystems/ext4/) to tell whether a filesystem holds a given file,
// without the disk decoder. What this does not read (inline data, block maps beyond the direct blocks) is "no".
const MAX_BLOCKS=1024;
const isExt=source=>source.size>=2048&&source.read(1080,2).readUInt16LE(0)===0xef53;

function openExt(source){
 const sb=source.read(1024,1024),bits=10+sb.readUInt32LE(24),perGroup=sb.readUInt32LE(40);
 if(bits>16||!perGroup)throw Error('Damaged ext4 filesystem');
 const block=2**bits,inodeSize=sb.readUInt32LE(76)?sb.readUInt16LE(88):128,wide=sb.readUInt32LE(96)&0x80,descriptor=wide?sb.readUInt16LE(254):32;
 const groups=(sb.readUInt32LE(20)+1)*block;
 function inode(number){
  const group=source.read(groups+Math.floor((number-1)/perGroup)*descriptor,descriptor);
  const table=group.readUInt32LE(8)+(wide&&descriptor>=44?group.readUInt32LE(40)*0x100000000:0);
  return source.read(table*block+(number-1)%perGroup*inodeSize,128);
 }
 // Physical blocks of a directory, `left` at most in all.
 function *blocks(node,left){
  const count=Math.ceil(node.readUInt32LE(4)/block),extents=node.readUInt32LE(32)&0x80000;
  if(!extents){for(let i=0;i<Math.min(count,12);i++){const at=node.readUInt32LE(40+i*4);if(at)yield at;}return;}
  const pending=[{bytes:node.subarray(40,100),depth:5}];
  while(pending.length){
   const {bytes,depth}=pending.pop(),entries=bytes.readUInt16LE(2),level=bytes.readUInt16LE(6);
   if(bytes.readUInt16LE(0)!==0xf30a||12+entries*12>bytes.length||level>depth)throw Error('Damaged ext4 extents');
   for(let i=0;i<entries;i++){
    const at=12+i*12;
    if(level){if(--left<0)return;pending.push({bytes:source.read((bytes.readUInt32LE(at+4)+bytes.readUInt16LE(at+8)*0x100000000)*block,block),depth:level-1});continue;}
    const start=bytes.readUInt32LE(at+8)+bytes.readUInt16LE(at+6)*0x100000000,length=bytes.readUInt16LE(at+4);
    for(let j=0;j<length;j++){if(--left<0)return;yield start+j;}
   }
  }
 }
 function child(number,name){
  const node=inode(number);if((node.readUInt16LE(0)&0xf000)!==0x4000)return 0;
  for(const at of blocks(node,MAX_BLOCKS)){
   const bytes=source.read(at*block,block);
   for(let p=0;p+8<=block;){
    const length=bytes.readUInt16LE(p+4);if(length<8||p+length>block)break;
    if(bytes.readUInt32LE(p)&&bytes.toString('utf8',p+8,p+8+bytes[p+6])===name)return bytes.readUInt32LE(p);
    p+=length;
   }
  }
  return 0;
 }
 return {has(path){let number=2;for(const name of path.split('/'))if(!(number=child(number,name)))return false;return true;}};
}
module.exports={isExt,openExt};
