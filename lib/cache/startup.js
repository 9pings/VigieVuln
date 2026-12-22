'use strict';

const fs=require('node:fs');
const path=require('node:path');
const os=require('node:os');
const {isRefreshEntry}=require('../providers/cveproject/refresh-files');
function statOrNull(file){try{return fs.lstatSync(file)}catch(error){if(error.code==='ENOENT')return null;throw error}}

function cleanRoot(root,{keepConfig=false}={}){
 let stat;try{stat=fs.lstatSync(root)}catch(error){if(error.code==='ENOENT')return;throw error}
 if(!stat.isDirectory()||stat.isSymbolicLink())throw Error('unsafe cache directory');
 // The watched entries (vigievuln watch) and the user's report templates (--report-template <name>) now live
 // outside this directory (lib/cache/state-dirs.js); the 1.6 development builds kept them here, and until
 // they are moved (lib/cache/state-migration.js, below) they are kept with the configuration.
 const keep=new Set(['cache.sqlite','cache.sqlite-wal','cache.sqlite-shm',...(keepConfig?['config.json','watch','templates']:[])]);
 if(keepConfig&&statOrNull(path.join(root,'config.json'))){
  const item=fs.lstatSync(path.join(root,'config.json'));
  if(!item.isFile()||item.isSymbolicLink()||item.nlink!==1)throw Error('unsafe cache configuration');
 }
 for(const dir of keepConfig?['watch','templates']:[])if(statOrNull(path.join(root,dir))){
  const item=fs.lstatSync(path.join(root,dir));
  if(!item.isDirectory()||item.isSymbolicLink())throw Error(`unsafe ${dir} directory`);
 }
 // A CVE list refresh of another process sharing this cache may be running: its lock and staging stay its own.
 for(const name of fs.readdirSync(root))if(!keep.has(name)&&!isRefreshEntry(name))fs.rmSync(path.join(root,name),{recursive:true,force:true});
}

function prepareDirectCache({homeDir=os.homedir()}={}){
 const current=path.join(homeDir,'.vigie-vuln'),legacy=path.join(homeDir,'.fad-checker');
 const existing=statOrNull(current),old=statOrNull(legacy);
 if(existing){
  const stat=existing;
  if(!stat.isDirectory()||stat.isSymbolicLink())throw Error('unsafe cache directory');
 }
 if(old&&(!old.isDirectory()||old.isSymbolicLink()))throw Error('unsafe legacy cache directory');
 fs.mkdirSync(current,{recursive:true,mode:0o700});
 const config=path.join(current,'config.json'),oldConfig=path.join(legacy,'config.json');
 if(!statOrNull(config)&&statOrNull(oldConfig)){
  const stat=fs.lstatSync(oldConfig);
  if(!stat.isFile()||stat.isSymbolicLink()||stat.nlink!==1)throw Error('unsafe legacy cache configuration');
  fs.copyFileSync(oldConfig,config,fs.constants.COPYFILE_EXCL);fs.chmodSync(config,0o600);
 }
 cleanRoot(current,{keepConfig:true});
 if(old){
  fs.rmSync(legacy,{recursive:true,force:true});
 }
 // Out of reach of the 1.5.x startup, which erases everything here but cache.sqlite and config.json.
 try{require('./state-migration').migrateLegacyState({homeDir})}
 catch(error){process.stderr.write(`VigieVuln: warning: the watch state and report templates were not moved out of ${current}: ${error.message}\n`)}
 return current;
}

function prepareScopedCache(root){cleanRoot(root);return root}

function prepareServeCache({homeDir=os.homedir()}={}){
 const current=path.join(homeDir,'.vigie-vuln-proxy-cache'),legacy=path.join(homeDir,'.fad-checker-proxy-cache');
 cleanRoot(current);
 if(fs.existsSync(legacy)){
  const stat=fs.lstatSync(legacy);
  if(!stat.isDirectory()||stat.isSymbolicLink())throw Error('unsafe legacy proxy cache directory');
  fs.rmSync(legacy,{recursive:true,force:true});
 }
 return current;
}

module.exports={cleanRoot,prepareDirectCache,prepareScopedCache,prepareServeCache};
