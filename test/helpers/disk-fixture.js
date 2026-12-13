'use strict';
const fs = require('node:fs');
const path = require('node:path');
const {execFileSync} = require('node:child_process');

// Synthetic inputs only; no downloaded filesystem content or executable code.
function tree(root, {files=100, largeFiles=0, filesPerDirectory=100, smallBytes=4096, varied=false}={}) {
  const put=(name,data)=>{const file=path.join(root,name);fs.mkdirSync(path.dirname(file),{recursive:true});fs.writeFileSync(file,data);};
  put('etc/os-release','ID=ubuntu\nVERSION_ID="24.04"\nVERSION_CODENAME=noble\n');
  put('var/lib/dpkg/status',Array.from({length:300},(_,i)=>`Package: fixture-${i}\nStatus: install ok installed\nVersion: 1.0.${i}\nArchitecture: amd64\n\n`).join('')+'Package: malformed\n\n');
  put('srv/app/node_modules/library/package.json','{"name":"library","version":"1.0.0"}');
  put('srv/app/package.json','{"name":"fixture-app","version":"2.0.0"}');
  put('opt/broken/package.json','{');
  put('usr/lib/python3/site-packages/fixture.dist-info/METADATA','Name: fixture-python\nVersion: 1.2.3\n');
  put('var/lib/dpkg/info/fixture-0.list','/usr/share/fixture/00000/file-0.dat\n');
  const small=Buffer.alloc(smallBytes,0x61);let smallSeed=987654;
  for(let i=0;i<files;i++){
    if(varied)for(let j=0;j<smallBytes/4;j++){smallSeed^=smallSeed<<13;smallSeed^=smallSeed>>>17;smallSeed^=smallSeed<<5;small[j]=smallSeed&255;}
    put(`usr/${i%2?'lib':'share'}/fixture/${String(Math.floor(i/filesPerDirectory)).padStart(5,'0')}/file-${i}.dat`,small);
  }
  // 25% deterministic pseudo-random bytes per cluster, the rest compressible text.
  const block=Buffer.alloc(65536,0x61);let seed=123456;
  for(let i=0;i<16384;i++){seed^=seed<<13;seed^=seed>>>17;seed^=seed<<5;block[i]=seed&255;}
  for(let i=0;i<largeFiles;i++){
    const name=path.join(root,`usr/share/fixture/large-${i}.dat`);fs.mkdirSync(path.dirname(name),{recursive:true});
    const fd=fs.openSync(name,'w');try{for(let j=0;j<4096;j++)fs.writeSync(fd,block);}finally{fs.closeSync(fd);}
  }
  fs.symlinkSync('/etc',path.join(root,'alias'));
}
function ext4(root,file,{mib=32,gpt=false}={}) {
  if(gpt){
    fs.closeSync(fs.openSync(file,'w'));fs.truncateSync(file,mib*1024**2);
    execFileSync('/usr/sbin/sgdisk',['-n',`1:2048:${mib*2048-2049}`,'-t','1:8300',file]);
    execFileSync('/usr/sbin/mke2fs',['-q','-F','-t','ext4','-b','4096','-E','offset=1048576','-d',root,file,String((mib-2)*256)]);
  }else execFileSync('/usr/sbin/mke2fs',['-q','-F','-t','ext4','-d',root,file,`${mib}M`]);
}
module.exports={tree,ext4};
