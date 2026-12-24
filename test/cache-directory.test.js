'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const fs=require('node:fs');
const os=require('node:os');
const path=require('node:path');
const {appDirs,getCacheDir,getProxyCacheDir,getConfigDir}=require('../lib/cache/directory');
const {prepareDirectCache,prepareServeCache}=require('../lib/cache/startup');

function home(t){const dir=fs.mkdtempSync(path.join(os.tmpdir(),'vigie-cache-location-'));t.after(()=>{require('../lib/cache/directory').resetPostponed();fs.rmSync(dir,{recursive:true,force:true})});return dir}
// The layout of the platform the tests run on (lib/cache/directory.js): ~/.config and ~/.cache on Linux,
// %APPDATA% and %LOCALAPPDATA% under the home on Windows (the test runner unsets those variables).
const native=dir=>({homeDir:dir,env:{}});
const layout=dir=>appDirs(native(dir));

test('cache directory lookup never migrates a legacy directory',t=>{
 const dir=home(t),old=path.join(dir,'.fad-checker'),current=layout(dir).cache;
 fs.mkdirSync(old);fs.writeFileSync(path.join(old,'cache.json'),'old');
 assert.equal(getCacheDir(native(dir)),current);
 assert.equal(fs.existsSync(current),false);
 assert.equal(fs.readFileSync(path.join(old,'cache.json'),'utf8'),'old');
});

test('startup removes legacy cache files and copies only the old config when needed',t=>{
 const dir=home(t),old=path.join(dir,'.fad-checker'),{config,cache}=layout(dir);
 fs.mkdirSync(old);fs.writeFileSync(path.join(old,'config.json'),'private key');
 fs.writeFileSync(path.join(old,'cache.json'),'old');
 prepareDirectCache(native(dir));
 assert.equal(fs.readFileSync(path.join(config,'config.json'),'utf8'),'private key');
 // Windows has no POSIX modes (the file keeps the ACL of the user's profile).
 if(process.platform!=='win32')assert.equal(fs.statSync(path.join(config,'config.json')).mode&0o777,0o600);
 assert.deepEqual(fs.readdirSync(cache),[]);
 assert.equal(fs.existsSync(old),false);
});

test('the serve-cache store: serve-cache/ of the cache directory; the pre-1.2 store is purged, the 1.5 one moved',t=>{
 const dir=home(t),old=path.join(dir,'.fad-checker-proxy-cache'),before16=path.join(dir,'.vigie-vuln-proxy-cache'),current=path.join(layout(dir).cache,'serve-cache');
 fs.mkdirSync(old);fs.mkdirSync(before16);
 fs.writeFileSync(path.join(old,'old.json'),'old');fs.writeFileSync(path.join(before16,'cache.sqlite'),'served');fs.writeFileSync(path.join(before16,'stray.json'),'x');
 assert.equal(getProxyCacheDir(native(dir)),current);
 prepareDirectCache(native(dir));
 assert.equal(fs.existsSync(old),false);assert.equal(fs.existsSync(before16),false);
 assert.equal(fs.readFileSync(path.join(current,'cache.sqlite'),'utf8'),'served');
 // The home of this process: HOME, and USERPROFILE on Windows (os.homedir()).
 const saved={HOME:process.env.HOME,USERPROFILE:process.env.USERPROFILE,XDG_CACHE_HOME:process.env.XDG_CACHE_HOME,LOCALAPPDATA:process.env.LOCALAPPDATA};
 process.env.HOME=dir;process.env.USERPROFILE=dir;delete process.env.XDG_CACHE_HOME;delete process.env.LOCALAPPDATA;
 t.after(()=>{for(const [k,v] of Object.entries(saved)){if(v===undefined)delete process.env[k];else process.env[k]=v}});
 if(!process.env.VIGIEVULN_CACHE_DIR){assert.equal(prepareServeCache(),current);assert.deepEqual(fs.readdirSync(current),['cache.sqlite'])}
});

test('symbolic links cannot be cache roots; the configuration directory may be one',t=>{
 const dir=home(t),outside=path.join(dir,'outside'),{config,cache}=layout(dir);fs.mkdirSync(outside);fs.mkdirSync(path.dirname(cache),{recursive:true});
 try{fs.symlinkSync(outside,cache,'dir')}
 catch(error){if(['EPERM','EACCES','ENOSYS'].includes(error.code))return t.skip('symlink unavailable');throw error}
 assert.throws(()=>getCacheDir(native(dir)),/unsafe VigieVuln cache directory/);
 assert.throws(()=>prepareDirectCache(native(dir)),/unsafe VigieVuln cache directory/);
 // A dotfiles manager links ~/.config/vigie-vuln: nothing is ever cleared there.
 fs.mkdirSync(path.dirname(config),{recursive:true});fs.symlinkSync(outside,config,'dir');
 assert.equal(getConfigDir(native(dir)),config);
});
