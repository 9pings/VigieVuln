'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const os=require('node:os');
const path=require('node:path');
const {getCacheDir,getProxyCacheDir,getConfigDir}=require('../lib/cache/directory');
const {prepareDirectCache,prepareServeCache}=require('../lib/cache/startup');

function home(t){const dir=fs.mkdtempSync(path.join(os.tmpdir(),'vigie-cache-location-'));t.after(()=>{require('../lib/cache/directory').resetPostponed();fs.rmSync(dir,{recursive:true,force:true})});return dir}
const linux=dir=>({homeDir:dir,env:{},platform:'linux'});

test('cache directory lookup never migrates a legacy directory',t=>{
 const dir=home(t),old=path.join(dir,'.fad-checker'),current=path.join(dir,'.cache','vigie-vuln');
 fs.mkdirSync(old);fs.writeFileSync(path.join(old,'cache.json'),'old');
 assert.equal(getCacheDir(linux(dir)),current);
 assert.equal(fs.existsSync(current),false);
 assert.equal(fs.readFileSync(path.join(old,'cache.json'),'utf8'),'old');
});

test('startup removes legacy cache files and copies only the old config when needed',t=>{
 const dir=home(t),old=path.join(dir,'.fad-checker'),config=path.join(dir,'.config','vigie-vuln');
 fs.mkdirSync(old);fs.writeFileSync(path.join(old,'config.json'),'private key');
 fs.writeFileSync(path.join(old,'cache.json'),'old');
 prepareDirectCache(linux(dir));
 assert.equal(fs.readFileSync(path.join(config,'config.json'),'utf8'),'private key');
 assert.equal(fs.statSync(path.join(config,'config.json')).mode&0o777,0o600);
 assert.deepEqual(fs.readdirSync(path.join(dir,'.cache','vigie-vuln')),[]);
 assert.equal(fs.existsSync(old),false);
});

test('the serve-cache store: serve-cache/ of the cache directory; the pre-1.2 store is purged, the 1.5 one moved',t=>{
 const dir=home(t),old=path.join(dir,'.fad-checker-proxy-cache'),before16=path.join(dir,'.vigie-vuln-proxy-cache'),current=path.join(dir,'.cache','vigie-vuln','serve-cache');
 fs.mkdirSync(old);fs.mkdirSync(before16);
 fs.writeFileSync(path.join(old,'old.json'),'old');fs.writeFileSync(path.join(before16,'cache.sqlite'),'served');fs.writeFileSync(path.join(before16,'stray.json'),'x');
 assert.equal(getProxyCacheDir(linux(dir)),current);
 prepareDirectCache(linux(dir));
 assert.equal(fs.existsSync(old),false);assert.equal(fs.existsSync(before16),false);
 assert.equal(fs.readFileSync(path.join(current,'cache.sqlite'),'utf8'),'served');
 const saved=process.env.HOME,savedXdg=process.env.XDG_CACHE_HOME;process.env.HOME=dir;delete process.env.XDG_CACHE_HOME;
 t.after(()=>{process.env.HOME=saved;if(savedXdg!==undefined)process.env.XDG_CACHE_HOME=savedXdg});
 if(!process.env.VIGIEVULN_CACHE_DIR){assert.equal(prepareServeCache(),current);assert.deepEqual(fs.readdirSync(current),['cache.sqlite'])}
});

test('symbolic links cannot be cache roots; the configuration directory may be one',t=>{
 const dir=home(t),outside=path.join(dir,'outside');fs.mkdirSync(outside);fs.mkdirSync(path.join(dir,'.cache'));
 try{fs.symlinkSync(outside,path.join(dir,'.cache','vigie-vuln'),'dir')}
 catch(error){if(['EPERM','EACCES','ENOSYS'].includes(error.code))return t.skip('symlink unavailable');throw error}
 assert.throws(()=>getCacheDir(linux(dir)),/unsafe VigieVuln cache directory/);
 assert.throws(()=>prepareDirectCache(linux(dir)),/unsafe VigieVuln cache directory/);
 // A dotfiles manager links ~/.config/vigie-vuln: nothing is ever cleared there.
 fs.mkdirSync(path.join(dir,'.config'));fs.symlinkSync(outside,path.join(dir,'.config','vigie-vuln'),'dir');
 assert.equal(getConfigDir(linux(dir)),path.join(dir,'.config','vigie-vuln'));
});
