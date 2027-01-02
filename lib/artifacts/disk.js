'use strict';

const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const {execFile} = require('node:child_process');
const {promisify} = require('node:util');
const {DEFAULT_LIMITS} = require('./index');

const isDisk = file => /\.(?:raw|img|qcow2|vhdx?|vmdk|vdi)$/i.test(file);
const maxEntries = DEFAULT_LIMITS.maxEntries;
const maxFile = 512 * 1024 ** 2;
const maxDiskReadMs = 2 * 60 * 60 * 1000;
const progressPrefix = 'VIGIEVULN_DISK_PROGRESS ';

function progressReporter(onProgress) {
  const state = {stage:'starting reader',readBytes:0,writtenBytes:0,entries:0,files:0};
  let last = 0;
  return {state,emit(stage) {
    if (stage) state.stage = stage;
    if (!onProgress) return;
    const now = Date.now();
    // WASM runs synchronously: report from IO/listing callbacks, not a JS timer.
    if (stage || now-last >= 5000) {last=now;onProgress({...state});}
  }};
}

// Give the decoder one seekable, read-only descriptor. Backing-file names
// supplied in disk metadata cannot open another file on the host.
// `read` replaces the descriptor for a partition that is not one range of it (Android logical partitions).
async function engine({fd,size,start,progress,read:readAt}, filename, print) {
  const wasm = process.versions.bun ? (await import('./disk-wasm.mjs')).default : require.resolve('7z-wasm/7zz.wasm');
  const z = await require('7z-wasm')({wasmBinary:fs.readFileSync(wasm), print, printErr:print});
  const FS = z.FS;
  const node = FS.create('/' + filename, 0o444);
  node.usedBytes = size;
  node.stream_ops = {...node.stream_ops, read(stream, buffer, offset, length, position) {
    if (!Number.isSafeInteger(position) || position < 0) throw Error('Invalid disk read offset');
    if (position >= size) return 0;
    if (readAt) return readAt(position,Math.min(length,size-position)).copy(buffer,offset);
    const read = fs.readSync(fd, buffer, offset, Math.min(length,size-position), start+position);
    if (progress) {progress.state.readBytes+=read;progress.emit();}
    return read;
  }};
  return z;
}

// A member path is relative and made of real segments. Anything else is a corrupt or hostile listing.
function validPath(file) {
  return !!file && file.length <= 4096 && file.split('/').every(p => p && p !== '.' && p !== '..');
}
// A valid Linux name is not always one this host can create as written: a control character anywhere, and on Windows
// a backslash, the reserved characters and the device names. A backslash is an ordinary character on other hosts:
// systemd ships `system-systemd\x2dcryptsetup.slice` in every image.
function safePath(file) {
  if (!validPath(file) || /[\x00-\x1f\x7f]/.test(file)) return false;
  return process.platform !== 'win32' || (!file.includes('\\') && file.split('/').every(p =>
    !/[<>:"|?*]|[. ]$/.test(p) && !/^(con|prn|aux|nul|com[0-9]|lpt[0-9])(?:\.|$)/i.test(p)));
}

// Select complete subtrees only when every descendant was approved. This avoids
// the decoder comparing thousands of sibling file selectors for each extracted file.
function selectionPaths(files, excluded, folders) {
  const dirs = new Set(), blocked = new Set();
  const ancestors = (file, set) => {
    for (let dir=path.posix.dirname(file);dir!=='.';dir=path.posix.dirname(dir)) set.add(dir);
  };
  for (const file of files) ancestors(file.path,dirs);
  for (const folder of folders) if (!dirs.has(folder)) excluded.push(folder);
  for (const file of excluded) ancestors(file,blocked);
  const selected = new Set();
  for (const file of files) {
    let candidate = file.path;
    for (let dir=path.posix.dirname(file.path);dir!=='.';dir=path.posix.dirname(dir)) {
      if (!blocked.has(dir)) candidate=dir;
    }
    selected.add(candidate);
  }
  return [...selected];
}

async function list(source, filename, topLevel = false) {
  let outerType, type, method, entries = 0, entry, bytes = 0;
  const files = [], excluded = [], folders = [], oversized = [];
  let skipped = 0, unrepresentable = 0;
  function finish() {
    if (!entry) return;
    if (!validPath(entry.path)) throw Error('Invalid disk member path');
    // A name this host cannot create is left out, like a link: the rest of the filesystem is still read.
    if (!safePath(entry.path)) {
      if (!entry.folder) unrepresentable++;
      excluded.push(entry.path);
    } else if (!entry.folder && !entry.special) {
      if (!Number.isSafeInteger(entry.size) || entry.size < 0) throw Error('Invalid disk member size');
      if (entry.size > maxFile && !['GPT','MBR'].includes(type) && !(topLevel && type === 'QCOW')) {skipped++;oversized.push(entry.path);excluded.push(entry.path);}
      else files.push({path:entry.path,size:entry.size,offset:entry.offset,...(entry.fileSystem ? {fileSystem:entry.fileSystem} : {})});
    } else if (entry.folder && !entry.special) folders.push(entry.path);
    else excluded.push(entry.path);
    entry = null;
  }
  let listing = false, failure = null;
  const read = line => {
    bytes += Buffer.byteLength(line);
    if (bytes > 256 * 1024 ** 2) throw Error('Disk listing exceeds metadata budget');
    if (!listing) {
      if (line.startsWith('Type = ')) { type = line.slice(7); outerType ??= type; }
      if (line.startsWith('Method = ')) method = line.slice(9);
      if (line === '----------') listing = true;
    } else if (topLevel && type === 'QCOW' && line.startsWith('Size = ') && !entry) {
      // A QCOW container exposes one unnamed virtual disk stream.
      entry = {path:filename.replace(/\.qcow2$/, ''),size:Number(line.slice(7))};
    } else if (line.startsWith('Path = ')) {
      finish();
      if (++entries > maxEntries) throw Error('Disk entry limit exceeded');
      if (source.progress) {source.progress.state.entries++;source.progress.emit();}
      entry = {path:line.slice(7)};
    } else if (entry) {
      if (line.startsWith('Size = ')) entry.size = Number(line.slice(7));
      if (line.startsWith('Offset = ')) entry.offset = Number(line.slice(9));
      if (line.startsWith('File System = ')) entry.fileSystem = line.slice(14);
      if (line === 'Folder = +') entry.folder = true;
      // 7-Zip lists trailing unallocated MBR space as a file with no type.
      if (type === 'MBR' && line === 'File System = ') entry.special = true;
      if (/^Mode = [^d-]|^(?:Symbolic Link|Hard Link|Reparse) = .+/.test(line)) entry.special = true;
    }
  };
  // An exception thrown from the output callback does not stop the decoder: its output layer keeps the unfinished
  // line and submits an ever longer one at each new line, so the listing never ends. Keep the first error, ignore
  // what follows, and raise it once the decoder has returned.
  const z = await engine(source, filename, line => {
    if (failure) return;
    try { read(line); } catch (error) { failure = error; }
  });
  const code = z.callMain(['l','-slt',...(topLevel ? ['-t*'] : []),'/' + filename]);
  if (failure) throw failure;
  if (code !== 0 || !listing) throw Object.assign(Error('Cannot inspect this disk or filesystem'), {code:'UNRECOGNIZED_DISK'});
  finish();
  return {files,outerType,type,method,skipped,oversized,unrepresentable,selected:type === 'Ext' ? selectionPaths(files,excluded,folders) : null};
}

async function extract(source, filename, destination, files, budget, topLevel = false, selected = null) {
  if (!files.length) return;
  let total = 0;
  for (const member of files) total += member.size;
  if (!Number.isSafeInteger(total) || total > budget.bytes) throw Error('Disk expansion exceeds available space or collection budget');
  budget.bytes -= total;
  const z = await engine(source,filename,()=>{});
  const {FS, NODEFS} = z;
  FS.mkdir('/out');
  // Only known, listed files may be written. Directory creation uses this
  // private initially empty tree. Never recreate symlinks, devices or hardlinks.
  const allowed = new Map(files.map(f=>[path.join(destination,f.path),f.size]));
  const dirs = new Set([destination]);
  for (const file of allowed.keys()) {
    let dir = path.dirname(file);
    while (!dirs.has(dir)) {dirs.add(dir); dir=path.dirname(dir);}
  }
  // The decoder's file system joins the mount root and member names with '/', so on Windows a member's host path
  // reads C:\Temp\root-x/system/build.prop. Compare host paths in this host's own form, as the allowed list is.
  const hostPath = node => path.normalize(NODEFS.realPath(node));
  const mknod = NODEFS.node_ops.mknod;
  NODEFS.node_ops.mknod = (parent,name,mode,dev) => {
    const dest = path.join(hostPath(parent),name);
    const dir = FS.isDir(mode);
    if (!safePath(name) || !(dir ? dirs.has(dest) : FS.isFile(mode) && allowed.has(dest))) throw Error('Unexpected disk extraction path');
    const node = mknod(parent,name,dir ? 0o40700 : 0o100600,dev);
    if (!dir && source.progress) {source.progress.state.files++;source.progress.emit();}
    return node;
  };
  NODEFS.node_ops.symlink = NODEFS.node_ops.rename = () => {throw Error('Disk links and renames are disabled');};
  const checkSize = (node,end) => {
    const limit = allowed.get(hostPath(node));
    if (limit === undefined || !Number.isSafeInteger(end) || end < 0 || end > limit) throw Error('Disk member exceeded its declared size');
  };
  NODEFS.node_ops.setattr = (node, attr) => {
    if (attr.size !== undefined) {checkSize(node,attr.size); fs.truncateSync(hostPath(node),attr.size);}
  };
  const write = NODEFS.stream_ops.write;
  NODEFS.stream_ops.write = (stream,buf,off,len,pos) => {
    checkSize(stream.node,pos+len);
    const written = write(stream,buf,off,len,pos);
    if (source.progress) {source.progress.state.writtenBytes+=written;source.progress.emit();}
    return written;
  };
  FS.mount(NODEFS,{root:destination},'/out');
  FS.writeFile('/selected',(selected || files.map(f=>f.path)).join('\n')+'\n');
  let output;
  if (topLevel) {
    output = FS.open('/out/'+files[0].path,'w');
    // -so sends only the unnamed disk stream to stdout; keep it in the same bounded writer.
    const stdout = FS.getStream(1);
    stdout.stream_ops = {...stdout.stream_ops,write(_stream,buf,off,len) {return FS.write(output,buf,off,len);}};
  }
  try {
    // -snh-: two names of one inode are written as two files. The decoder would otherwise ask this private tree
    // for a hard link, which it refuses, and report the whole filesystem as failed (perl, gunzip in any Ubuntu).
    if (z.callMain(['x',...(topLevel ? ['-t*','-so'] : ['-i@/selected']),'-y','-spd','-ssc','-snh-','-scsUTF-8','-o/out','/'+filename]) !== 0) throw Error('Disk extraction failed');
  } finally {if (output) FS.close(output);}
  for (const [file,expected] of allowed) {
    const st=fs.lstatSync(file);
    if (!st.isFile() || st.size!==expected) throw Error('Disk member failed verification');
  }
}

async function readDisk(input, temp, options = {}) {
  const progress = progressReporter(options.onProgress);
  progress.emit('opening container');
  const stat = fs.statfsSync(temp);
  const budget = {bytes:Math.min(DEFAULT_LIMITS.maxBytes, Math.floor(stat.bavail * stat.bsize * 0.8))};
  const finish = result => {
    // Emscripten sets the worker exit code on unsuccessful format probes.
    // The parent receives skipped-partition coverage alongside the usable roots.
    process.exitCode = 0;
    progress.emit('completed');
    console.log(JSON.stringify(result));
  };
  const android = await require('../system-inventory/android/image/read').readAndroidImage(input,temp,{progress,budget,ext:{list,extract}});
  if (android) { finish({targets:android,skippedPartitions:0,bootPartitions:0}); return; }
  const targets=[];
  // A BIOS boot or EFI system partition holds the boot loader, not the installed system: not
  // reading it is stated, not counted with the partitions whose filesystem is not supported.
  let skippedPartitions = 0, bootPartitions = 0;
  const bootLabels = new Set();
  const skipPartition = label => { if (bootLabels.has(label)) bootPartitions++; else skippedPartitions++; };
  async function visitFile(file, label, unwrap = false) {
    const handle = await fs.promises.open(file,'r');
    try {
      const {size} = await handle.stat();
      if (!Number.isSafeInteger(size)) throw Error('Invalid disk size');
      const source = {fd:handle.fd,start:0,size,progress};
      const magic = Buffer.alloc(4);
      if (unwrap && fs.readSync(handle.fd,magic,0,4,0) === 4 && magic.equals(Buffer.from([0x51,0x46,0x49,0xfb]))) {
        progress.emit('opening QCOW container');
        const filename = 'disk.raw.qcow2', container = await list(source,filename,true);
        if (container.type === 'QCOW' && container.method === 'Deflate') {
          if (container.files.length !== 1) throw Error('Invalid QCOW disk stream');
          const decodedBytes = container.files[0].size;
          // Keep the streaming path when a decoded copy would leave less than
          // one virtual disk's worth of room for extracted content.
          if (decodedBytes > budget.bytes/2) {await visit(source,label);return;}
          // Decode compressed clusters sequentially once. Random ext reads otherwise
          // repeatedly inflate clusters when directory order differs from allocation order.
          const stage = fs.mkdtempSync(path.join(temp,'disk-'));
          try {
            progress.emit('decompressing QCOW clusters');
            await extract(source,filename,stage,container.files,budget,true);
            await visitFile(path.join(stage,container.files[0].path),label);
          } finally {
            fs.rmSync(stage,{recursive:true,force:true});
            budget.bytes += decodedBytes;
          }
          return;
        }
      }
      await visit(source,label);
    } finally {await handle.close();}
  }
  async function visit(source, label) {
    const unsupported=require('../system-inventory/android/formats').unsupportedFormat(source.fd,source.start,source.size);
    if(unsupported){
      if(label){skipPartition(label);return;}
      throw Error('Unsupported '+unsupported+': unpack it first. For an Android image, supply a disk, super or partition image (ext4 or EROFS, raw or sparse), or extracted partition directories.');
    }
    const filename = 'input' + (label ? '.img' : path.extname(input).toLowerCase());
    let listing;
    try { progress.emit('listing filesystem/partitions'); listing = await list(source,filename); }
    catch (error) {
      if (label && error.code === 'UNRECOGNIZED_DISK') { skipPartition(label); return; }
      throw error;
    }
    if (!label && ['GPT','MBR'].includes(listing.type)) {
      if (listing.files.length > 128) throw Error('Disk partition limit exceeded');
      for (const part of listing.files) {
        if (['BIOS Boot','EFI System'].includes(part.fileSystem)) bootLabels.add(part.path);
        if (listing.outerType === listing.type && Number.isSafeInteger(part.offset)) {
          // A raw partition can be scanned through a bounded window on the same fd.
          if (part.offset < 0 || part.offset > source.size-part.size) throw Error('Invalid partition bounds');
          await visit({fd:source.fd,start:part.offset,size:part.size,progress},part.path);
        } else {
          const stage=fs.mkdtempSync(path.join(temp,'part-'));
          try {
            progress.emit('staging partition');
            await extract(source,filename,stage,[part],budget);
            await visitFile(path.join(stage,part.path),part.path);
          } finally {fs.rmSync(stage,{recursive:true,force:true});}
        }
      }
    } else if (listing.type === 'Ext') {
      const root=fs.mkdtempSync(path.join(temp,'root-'));
      progress.emit('extracting file contents');
      await extract(source,filename,root,listing.files,budget,false,listing.selected);
      targets.push({root,partition:label,skipped:listing.skipped,unrepresentable:listing.unrepresentable});
    } else if (label) skipPartition(label);
    else throw Error('Unsupported disk filesystem: '+ (listing.type || 'unrecognized'));
  }
  await visitFile(input,null,true);
  if (!targets.length) throw Error('No readable ext filesystem found in disk');
  finish({targets,skippedPartitions,bootPartitions});
}

async function openDisk(file, options = {}) {
  const timeout = options.artifactLimits?.maxDiskReadMs ?? 15*60*1000;
  if (!Number.isSafeInteger(timeout) || timeout < 1 || timeout > maxDiskReadMs) throw Error(`Invalid artifact limit maxDiskReadMs: expected 1..${maxDiskReadMs} milliseconds`);
  const temp=await fs.promises.mkdtemp(path.join(os.tmpdir(),'vigievuln-disk-'));
  const cleanup=()=>fs.promises.rm(temp,{recursive:true,force:true});
  try {
    const compiled=process.versions.bun && /(?:^|[\\/])\$bunfs[\\/]/.test(process.argv[1]);
    const args=compiled ? [] : [path.resolve(__dirname,'../../vigievuln.js')];
    const {stdout}=await promisify(execFile)(process.execPath,[...args,'__read-system-disk',file,temp],
      {timeout,killSignal:'SIGKILL',maxBuffer:1024*1024});
    const {targets,skippedPartitions,bootPartitions}=JSON.parse(stdout);
    return {cleanup,targets:targets.map(({root,partition,skipped,unrepresentable,...android})=>({
      root,kind:'rootfs',...(android.packages?{imagePackages:JSON.parse(fs.readFileSync(android.packages,'utf8'))}:{}),
      metadata:{format:'directory',diskFormat:android.format||path.extname(file).slice(1),source:file,partition,
        ...(android.partitions?{androidPartitions:android.partitions}:{}),
        warnings:[...(android.warnings||[]),...(skipped?[`${skipped} files exceed the per-file disk limit`]:[]),
          ...(unrepresentable?[`${unrepresentable} files have names this system cannot create and were not read`]:[]),
          ...(skippedPartitions?[`${skippedPartitions} partitions use unsupported filesystems`]:[])],
        ...(android.notices?.length?{notices:android.notices.map(message=>({reason:'android-partitions',message}))}:{}),
        ...(bootPartitions?{notices:[{reason:'boot-partitions-not-read',message:`${bootPartitions} boot partition(s) (BIOS boot, EFI system) were not read: they hold the boot loader, not the installed system.`}]}:{})},
    }))};
  } catch(error) {
    await cleanup();
    let progress = {stage:'starting reader',readBytes:0,writtenBytes:0,entries:0,files:0};
    const diagnostics = [];
    for (const line of (error.stderr || '').split('\n')) {
      if (line.startsWith(progressPrefix)) {
        try {progress=JSON.parse(line.slice(progressPrefix.length));} catch { /* An interrupted progress record is not a decoder error. */ }
      } else if (line.trim()) diagnostics.push(line);
    }
    if (error.killed && error.signal === 'SIGKILL' && !error.code) throw Error(
      `Disk reader timed out after ${timeout} ms during ${progress.stage}; last reported: ${progress.readBytes} bytes read, ${progress.writtenBytes} bytes written, ${progress.entries} entries listed, ${progress.files} files created. Configure artifactLimits.maxDiskReadMs through system scan --limits (maximum ${maxDiskReadMs} ms). system collect uses a fixed 15-minute disk timeout.`);
    throw Error(diagnostics.join('\n') || error.message);
  }
}
// A VM disk by its name, or an Android image (file or directory) by its content.
const opens = file => isDisk(file) && fs.statSync(file).isFile() || require('../system-inventory/android/image/read').isAndroidImage(file);
module.exports={isDisk,opens,openDisk,readDisk};
