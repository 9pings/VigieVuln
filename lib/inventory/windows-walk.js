'use strict';

const fs = require('node:fs');
const path = require('node:path');
const {AsyncLocalStorage} = require('node:async_hooks');
const {powershell, contains} = require('../system-inventory/windows/live');
const {DEFAULT_LIMITS} = require('../artifacts');
const active = new AsyncLocalStorage();
const nativeReaddir = fs.readdirSync;
// Several codecs use their own synchronous walkers or open sibling manifests.
// Route those filesystem entry points through the same async-local policy. Outside
// a live collection the original functions and their arguments are used unchanged.
let installed = false;
function installGuards() {
  if (installed) return;
  installed = true;
  const policyFor = file => {
    if (file instanceof URL) file = require('node:url').fileURLToPath(file);
    if (Buffer.isBuffer(file)) file = file.toString();
    const policy = active.getStore();
    return typeof file === 'string' && policy?.contains(file) ? policy : null;
  };
  const entries = (policy, dir, options) => {
    if (options?.recursive) throw Error('Recursive enumeration is unavailable during live Windows collection');
    const rows = policy.readDirectory(String(dir));
    return options?.withFileTypes ? rows : rows.map(e => options === 'buffer' || options?.encoding === 'buffer' ? Buffer.from(e.name) : e.name);
  };
  for (const name of ['readdir','readFile','open']) {
    const sync = fs[name+'Sync'], promise = fs.promises[name], callback = fs[name];
    fs[name+'Sync'] = function(file, ...args) {
      const policy = policyFor(file);
      if (policy) {
        if (name === 'readdir') return entries(policy,file,args[0]);
        assertReadable(file);
      }
      return sync.call(this,file,...args);
    };
    fs.promises[name] = async function(file, ...args) {
      const policy = policyFor(file);
      if (policy) {
        if (name === 'readdir') return entries(policy,file,args[0]);
        assertReadable(file);
      }
      return promise.call(this,file,...args);
    };
    fs[name] = function(file, ...args) {
      const policy = policyFor(file);
      if (policy) {
        const done = args.at(-1);
        try {
          if (name === 'readdir') { const rows=entries(policy,file,args[0]); queueMicrotask(()=>done(null,rows)); return; }
          assertReadable(file);
        } catch (error) { queueMicrotask(()=>done(error)); return; }
      }
      return callback.call(this,file,...args);
    };
  }
}
const unsafeAttributes = 0x400 | 0x1000 | 0x40000 | 0x400000;
const syncName = /^(?:OneDrive(?:\s*-.*)?|Dropbox|Google Drive|GoogleDrive|iCloudDrive|iCloud Drive|Box|Nextcloud)$/i;
const quote = value => "'" + value.replaceAll("'", "''") + "'";

// Enumerate attributes only, before any collector opens content. One system helper
// serves all walks; unknown attributes, errors and exhausted limits fail closed.
async function windowsTree(root, options = {}) {
  const roots = options.roots || ['Program Files', 'Program Files (x86)', 'ProgramData'].map(p => path.join(root,p));
  const excluded = [...(options.excluded || [])];
  const syncRoots = options.syncRoots || [process.env.OneDrive,process.env.OneDriveConsumer,process.env.OneDriveCommercial].filter(p=>p && contains(root,p));
  const limits = {...DEFAULT_LIMITS, ...options.limits};
  for (const name of ['maxDepth','maxEntries'])
    if (!Number.isSafeInteger(limits[name]) || limits[name] < 1) throw Error('Invalid Windows walk '+name);
  const directories = new Map(), warnings = [], counts = {entries:0,reparse:0,cloud:0,unreadable:0,limits:0,excluded:0};
  const key = value => path.resolve(value).toLowerCase();
  const cloud = file => {
    const parts = path.relative(root,file).split(path.sep);
    return syncRoots.some(dir=>contains(dir,file)) || parts[0]?.toLowerCase()==='users' && parts.length>=3 && syncName.test(parts[2]);
  };
  const add = (file, directory) => {
    const parent=path.dirname(file);
    if (!directories.has(key(parent))) directories.set(key(parent),new Map());
    directories.get(key(parent)).set(path.basename(file), {name:path.basename(file),
      isDirectory:()=>directory,isFile:()=>!directory,isSymbolicLink:()=>false});
    if(directory && !directories.has(key(file))) directories.set(key(file),new Map());
  };
  const records = options.enumerate ? await options.enumerate({root,roots,excluded,limits}) : JSON.parse((await powershell(`
    $roots=@(${roots.map(quote).join(',')}); $excluded=@(${excluded.map(quote).join(',')}); $syncRoots=@(${syncRoots.map(quote).join(',')})
    $rows=New-Object 'Collections.Generic.List[object]'
    $stack=New-Object 'Collections.Generic.Stack[object]'
    foreach($r in $roots) {
      $safe=$true; $parent=[IO.Path]::GetDirectoryName($r)
      while($parent) {
        try {
          if(([int][IO.File]::GetAttributes($parent) -band ${unsafeAttributes}) -ne 0) {
            $rows.Add(@{path=$r;attributes=${unsafeAttributes}}); $safe=$false; break
          }
        } catch { $rows.Add(@{path=$r;error='unreadable'}); $safe=$false; break }
        $parent=[IO.Path]::GetDirectoryName($parent)
      }
      if($safe) { $stack.Push(@($r,0)) }
    }
    $n=0
    while($stack.Count -gt 0) {
      $item=$stack.Pop(); $p=[string]$item[0]; $depth=[int]$item[1]
      if(++$n -gt ${limits.maxEntries}) { $rows.Add(@{path=$p;error='limit'}); break }
      if($depth -gt ${limits.maxDepth}) { $rows.Add(@{path=$p;error='limit'}); continue }
      $skip=$false
      foreach($x in $excluded) { if($p.Equals($x,[StringComparison]::OrdinalIgnoreCase) -or $p.StartsWith($x.TrimEnd('\\')+'\\',[StringComparison]::OrdinalIgnoreCase)) { $skip=$true; break } }
      if($skip) { continue }
      $parts=$p.Substring(${root.length}).TrimStart('\\','/').Split([char]'\\')
      $cloud=$parts.Count -ge 3 -and $parts[0] -ieq 'Users' -and $parts[2] -match '^(?i:OneDrive(?:\\s*-.*)?|Dropbox|Google Drive|GoogleDrive|iCloudDrive|iCloud Drive|Box|Nextcloud)$'
      foreach($x in $syncRoots) { if($p.Equals($x,[StringComparison]::OrdinalIgnoreCase) -or $p.StartsWith($x.TrimEnd('\\')+'\\',[StringComparison]::OrdinalIgnoreCase)) { $cloud=$true; break } }
      if($cloud) { $rows.Add(@{path=$p;error='cloud'}); continue }
      try {
        $a=[int][IO.File]::GetAttributes($p)
        $rows.Add(@{path=$p;attributes=$a})
        if(($a -band ${unsafeAttributes}) -ne 0) { continue }
        if(($a -band 16) -ne 0) {
          foreach($child in [IO.Directory]::EnumerateFileSystemEntries($p)) {
            if($stack.Count+$n -ge ${limits.maxEntries}) { $rows.Add(@{path=$p;error='limit'}); break }
            $stack.Push(@($child,$depth+1))
          }
        }
      } catch [IO.FileNotFoundException] { $rows.Add(@{path=$p;error='missing'}) }
        catch [IO.DirectoryNotFoundException] { $rows.Add(@{path=$p;error='missing'}) }
        catch [UnauthorizedAccessException] { $rows.Add(@{path=$p;error='EACCES'}) }
        catch { $rows.Add(@{path=$p;error='unreadable'}) }
    }
    [Console]::Write((ConvertTo-Json -InputObject @($rows.ToArray()) -Compress -Depth 4))
  `, {...options, maxBuffer:256 * 1024 * 1024})).stdout);
  const blocked=[];
  // Parents precede children in the helper. Apply the same rules to injected data.
  for(const record of records) {
    const file=record.path;
    if (!contains(root,file) || !roots.some(r=>contains(r,file)) || blocked.some(r=>contains(r,file))) continue;
    if (++counts.entries > limits.maxEntries) { counts.limits++; break; }
    if (excluded.some(dir=>contains(dir,file))) { counts.excluded++; blocked.push(file); continue; }
    if (cloud(file)) { counts.cloud++; blocked.push(file); continue; }
    if (record.error==='missing') continue;
    if (record.error || !Number.isInteger(record.attributes)) {
      if (record.error==='limit') counts.limits++;
      else if (record.error==='cloud') counts.cloud++;
      else {
        counts.unreadable++;
        warnings.push({type:'dependency-coverage',capability:'inventory',code:record.error==='EACCES'?'EACCES':'EIO',
          manifestPath:path.relative(root,file),message:'Live Windows path could not be enumerated: '+path.relative(root,file)});
      }
      blocked.push(file); continue;
    }
    if(record.attributes & unsafeAttributes) {
      counts[record.attributes & 0x400 ? 'reparse' : 'cloud']++;
      blocked.push(file); continue;
    }
    if(path.relative(root,file).split(path.sep).length > limits.maxDepth) { counts.limits++; blocked.push(file); continue; }
    add(file,!!(record.attributes & 16));
    let parent=path.dirname(file);
    while(parent!==root && contains(root,parent)) { add(parent,true); parent=path.dirname(parent); }
  }
  return {counts,warnings,roots,excluded,
    contains(file) { return contains(root,file); },
    readDirectory(dir) { return [...(directories.get(key(dir))?.values() || [])]; },
    allows(file) { return !!directories.get(key(path.dirname(file)))?.has(path.basename(file)); },
    run(callback) { installGuards(); return active.run(this,callback); },
  };
}
function readDirectorySync(dir) {
  const policy=active.getStore();
  return policy ? policy.readDirectory(dir) : nativeReaddir(dir,{withFileTypes:true});
}
async function readDirectory(dir) {
  const policy=active.getStore();
  return policy ? policy.readDirectory(dir) : fs.promises.readdir(dir,{withFileTypes:true});
}
function assertReadable(file) {
  if (file instanceof URL) file = require('node:url').fileURLToPath(file);
  const policy=active.getStore();
  if(policy && policy.contains(String(file)) && !policy.allows(String(file)) && !policy.trustedFiles?.has(String(file)) && !policy.runtimePaths?.some(dir=>contains(dir,String(file)))) throw Object.assign(Error('Path excluded by live Windows traversal policy'),{code:'EACCES'});
}
module.exports={windowsTree,readDirectorySync,readDirectory,assertReadable,unsafeAttributes};
