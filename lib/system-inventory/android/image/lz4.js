'use strict';
// One LZ4 block (lz4 Block Format Description), decoded until `length` bytes are produced: EROFS may keep only the
// beginning of a block. A block that ends before, or a copy outside the output, is damaged data.
function lz4Block(input,length){
 const damaged=()=>Error('Damaged LZ4 data');
 const output=Buffer.allocUnsafe(length),end=input.length;let from=0,to=0;
 while(to<length){
  if(from>=end)throw damaged();
  const token=input[from++];
  let literals=token>>>4;
  if(literals===15){let more;do{if(from>=end)throw damaged();more=input[from++];literals+=more;}while(more===255);}
  if(literals){
   if(literals>length-to)literals=length-to;
   if(literals>end-from)throw damaged();
   if(literals>32)input.copy(output,to,from,from+literals);else for(let i=0;i<literals;i++)output[to+i]=input[from+i];
   from+=literals;to+=literals;if(to===length)break;
  }
  if(from+2>end)throw damaged();
  const distance=input[from]|input[from+1]<<8;from+=2;
  if(!distance||distance>to)throw damaged();
  let match=token&15;
  if(match===15){let more;do{if(from>=end)throw damaged();more=input[from++];match+=more;}while(more===255);}
  match+=4;if(match>length-to)match=length-to;
  let source=to-distance;
  if(distance>=match&&match>32)output.copyWithin(to,source,source+match);
  else if(distance===1)output.fill(output[source],to,to+match);
  else for(let i=0;i<match;i++)output[to+i]=output[source++];
  to+=match;
 }
 return output;
}
module.exports={lz4Block};
