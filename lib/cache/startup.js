'use strict';
/**
 * lib/cache/startup.js — what every command does first: move the files of older releases out of the
 * home directory (lib/cache/migration.js), then clear the transient files of the cache directory.
 *
 * The clearing only ever touches the cache directory of this account (lib/cache/directory.js), and
 * never the configuration directory: not a directory chosen by VIGIEVULN_CACHE_DIR or --cache-dir
 * (it may hold other files), not a cache directory that is, contains or lies inside the
 * configuration directory, not an old folder still in use while its migration is postponed.
 */
const fs=require('node:fs');
const path=require('node:path');
const os=require('node:os');
const {isRefreshEntry}=require('../providers/cveproject/refresh-files');
const dirs=require('./directory');

// Kept in a cache root: the database, a CVE list refresh another process may be running (its lock and
// staging stay its own), and in the cache directory of the account, the caches of each proxy origin
// and the serve-cache store, which have their own startups.
const DATABASE=['cache.sqlite','cache.sqlite-wal','cache.sqlite-shm'];
// The copy a migration of the home folder is making into this directory (lib/cache/migration.js move),
// its process alive: never removed under it. A dead process's copy is a leftover, removed.
function copyInProgress(name){
 const {TEMP_COPY,pidAlive}=require('./migration'),m=TEMP_COPY.exec(name);
 return !!m&&pidAlive(Number(m[1]));
}
const inside=(child,parent)=>{const rel=path.relative(parent,child);return rel===''||(!!rel&&!rel.startsWith('..')&&!path.isAbsolute(rel))};

function cleanRoot(root,{keep=[],protect=[]}={}){
 let stat;try{stat=fs.lstatSync(root)}catch(error){if(error.code==='ENOENT')return;throw error}
 if(!stat.isDirectory()||stat.isSymbolicLink())throw Error('unsafe cache directory');
 const kept=new Set([...DATABASE,...keep]);
 for(const name of fs.readdirSync(root)){
  const file=path.join(root,name);
  if(kept.has(name)||isRefreshEntry(name)||protect.some(dir=>inside(dir,file)||inside(file,dir))||copyInProgress(name))continue;
  fs.rmSync(file,{recursive:true,force:true});
 }
}

/** The startup of every command: → the cache directory of this run. */
function prepareDirectCache({homeDir=os.homedir(),env=process.env,platform=process.platform}={}){
 let migration=null;
 try{migration=require('./migration').migrateHome({homeDir,env,platform})}
 catch(error){process.stderr.write(`VigieVuln: warning: the files of older releases were not moved out of ${homeDir}: ${error.message}\n`)}
 const options={home:homeDir,env,platform},target=dirs.appDirs(options),cacheDir=dirs.getCacheDir(options);
 // The old folders of this home belong to another user (root with that user's HOME): nothing is created there.
 if(migration?.foreign)return cacheDir;
 // An old folder still in use (migration postponed) or a directory the user chose: left as it is.
 if(cacheDir!==target.cache||target.cacheOverride)return cacheDir;
 fs.mkdirSync(cacheDir,{recursive:true,mode:0o700});
 if(inside(target.config,cacheDir)||inside(cacheDir,target.config))return cacheDir;
 cleanRoot(cacheDir,{keep:[dirs.LAYOUT.proxyScopes,dirs.LAYOUT.serveCache],protect:[target.config,target.session]});
 return cacheDir;
}

/**
 * The message of a start-up that cannot use its directories (lib/cache/directory.js): which one, why,
 * and the variables that choose another. Never a raw stack.
 */
function startupMessage(error,{env=process.env,homeDir=os.homedir(),platform=process.platform}={}){
 if(error?.code==='VIGIEVULN_CONFIG_UNREADABLE')return `VigieVuln: ${error.message}.`;
 const target=dirs.appDirs({env,home:homeDir,platform}),where=error?.path||target.cache;
 if(/unsafe (VigieVuln )?cache directory/.test(error?.message||'')){
  let real=null;try{real=fs.realpathSync(target.cache)}catch{/* dangling */}
  return `VigieVuln: the cache directory ${target.cache} is a link or not a directory, and VigieVuln clears transient files there: `+
   (real&&real!==target.cache?`to keep the cache where it points, set VIGIEVULN_CACHE_DIR=${real}`:'remove it, or choose another cache directory with VIGIEVULN_CACHE_DIR')+'.';
 }
 return `VigieVuln: cannot use ${where} (${error?.code||error?.message||error}). VigieVuln keeps its cache in ${target.cache} and its configuration in ${target.config}: `+
  'make them directories this user can write (one created by another user, root with sudo for instance, belongs to it), or choose others with VIGIEVULN_CACHE_DIR and VIGIEVULN_CONFIG_DIR.';
}

// The cache of one proxy origin (lib/cache/proxy-scope.js): its own directory, cleared the same way.
function prepareScopedCache(root){cleanRoot(root);return root}

// The store of serve-cache: its own database in its own directory.
function prepareServeCache(){
 const root=dirs.getProxyCacheDir();
 if(root===path.join(dirs.getCacheRoot(),dirs.LAYOUT.serveCache))cleanRoot(root);
 return root;
}

module.exports={cleanRoot,prepareDirectCache,prepareScopedCache,prepareServeCache,startupMessage};
