'use strict';

const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const crypto = require('node:crypto');
const execFile = require('node:util').promisify(require('node:child_process').execFile);

function systemTool(name, systemRoot = process.env.SystemRoot) {
  if (!systemRoot || !/^[a-z]:\\/i.test(systemRoot)) throw Error('Windows SystemRoot must be an absolute local path');
  return path.win32.join(systemRoot, 'System32', name);
}
// Windows PowerShell loads the modules of its own installation only. A PSModulePath inherited from PowerShell 7
// (a pwsh prompt, a CI step) lists PowerShell 7's builds of the system modules first, which Windows PowerShell
// cannot load ("Get-Acl ... the module could not be loaded"), and any directory in it could supply module code.
function powershellEnvironment(systemRoot) {
  const env = Object.fromEntries(Object.entries(process.env).filter(([name]) => name.toLowerCase() !== 'psmodulepath'));
  env.PSModulePath = path.win32.join(systemRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'Modules');
  return env;
}
function powershell(script, options = {}) {
  const executable = systemTool('WindowsPowerShell\\v1.0\\powershell.exe', options.systemRoot);
  return (options.runCommand || execFile)(executable,
    ['-NoLogo', '-NoProfile', '-NonInteractive', '-EncodedCommand', Buffer.from(
      "$ErrorActionPreference='Stop'; [Console]::OutputEncoding=New-Object Text.UTF8Encoding($false); " + script,
      'utf16le').toString('base64')], {...commandOptions, env:powershellEnvironment(options.systemRoot || process.env.SystemRoot),
      ...(options.maxBuffer ? {maxBuffer:options.maxBuffer} : {})});
}
const commandOptions = {shell:false, windowsHide:true, encoding:'utf8', timeout:120000, maxBuffer:4 * 1024 * 1024};
const quote = value => "'" + value.replaceAll("'", "''") + "'";
function contains(root, file, paths = path) {
  const relative = paths.relative(paths.resolve(root), paths.resolve(file));
  return !relative || relative !== '..' && !relative.startsWith('..' + paths.sep) && !paths.isAbsolute(relative);
}
function liveSystemDrive(input, options = {}) {
  if ((options.platform || process.platform) !== 'win32') return false;
  const root = path.win32.parse(options.systemRoot || process.env.SystemRoot || '').root;
  return !!root && path.win32.resolve(input).toLowerCase() === root.toLowerCase();
}

// Create the directory with its final DACL, before a hive can be written. chmod(0700)
// alone does not restrict Windows ACLs. The SID stays in the child process only.
async function privateDirectory(directory, options) {
  if ((options.platform || process.platform) !== 'win32') {
    fs.mkdirSync(directory, {mode:0o700});
    return;
  }
  await powershell(`
    $sid=[Security.Principal.WindowsIdentity]::GetCurrent().User
    $acl=New-Object Security.AccessControl.DirectorySecurity
    $acl.SetOwner($sid)
    $acl.SetAccessRuleProtection($true,$false)
    $rule=New-Object Security.AccessControl.FileSystemAccessRule($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow')
    $acl.AddAccessRule($rule)
    [void][IO.Directory]::CreateDirectory(${quote(directory)},$acl)
  `, options);
}

async function exportFailure(error, options) {
  // reg.exe returns a generic exit code and localized text, which may contain
  // account names. Diagnose elevation from the token, never from that text.
  if (error.code === 'ENOENT') return 'Live registry export unavailable: the system tool is missing.';
  if (/overlaps an inspected path|SystemRoot must/.test(error.message)) return error.message;
  if (error.code === 1) {
    try {
      const token = await powershell("$p=New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent()); [Console]::Write($p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator))", options);
      if (token.stdout.trim() === 'False') return 'Live registry export refused without elevation. Run the collection elevated (Run as administrator).';
    } catch { /* Missing token evidence must not become an elevation diagnosis. */ }
  }
  const cause = error.killed ? 'timeout' : ['ENOSPC','EACCES','ETIMEDOUT','EBUSY'].includes(error.code) ? error.code :
    error.message === 'empty export' ? 'empty export' : 'system tool failed';
  return 'Live registry export incomplete (' + cause + '); check available space, access and system tool policy.';
}

/** Keep raw hive bytes local to the callback, including on partial export or failure. */
async function withLiveRegistry(options, collect) {
  const metadata = {method:'live-export', startedAt:new Date().toISOString(), hives:[],
    consistency:'sequential exports; not a registry/filesystem snapshot; running patch and reboot state unknown'};
  const systemRoot = options.systemRoot || process.env.SystemRoot;
  const windowsRegistry = {live:true, systemDirectory:systemRoot && path.win32.relative(path.win32.parse(systemRoot).root,systemRoot).split('\\').join('/'), layers:[]};
  let directory, reason;
  try {
    try {
      const executable = systemTool('reg.exe', options.systemRoot);
      const parent = options.tempDirectory || os.tmpdir();
      if ((options.inspectedPaths || []).some(root => contains(root, parent)))
        throw Error('Live registry temporary directory overlaps an inspected path; select TEMP/TMP outside the selected roots');
      directory = path.join(parent, 'vigievuln-registry-' + crypto.randomUUID());
      await privateDirectory(directory, options);
      const run = options.runCommand || execFile;
      const fullHives = {};
      windowsRegistry.layers.push({layer:0, fullHives});
      const save = async (key, name, label) => {
        const file = path.join(directory, name + '.hive');
        await run(executable, ['save', key, file], commandOptions);
        if (!fs.lstatSync(file).isFile() || fs.statSync(file).size === 0) throw Error('empty export');
        fullHives[name] = file;
        metadata.hives.push(label);
      };
      await save('HKLM\\SOFTWARE', 'SOFTWARE', 'HKLM\\SOFTWARE');
      await save('HKLM\\SYSTEM', 'SYSTEM', 'HKLM\\SYSTEM');
      if (options.includeUsers) {
        metadata.users = {requested:0, exported:0};
        try {
          const {stdout} = await run(executable, ['query', 'HKU'], commandOptions);
          const sids = [...new Set(String(stdout).split(/\r?\n/).map(line =>
            /^HKEY_USERS\\(S-1-(?:5-21|12-1)(?:-\d+)+)$/i.exec(line.trim())?.[1]).filter(Boolean))];
          metadata.users.requested = sids.length;
          for (const [index, sid] of sids.entries()) {
            try {
              await save('HKU\\' + sid, 'USER-' + index, 'HKU\\<loaded-profile-' + (index + 1) + '>');
              metadata.users.exported++;
            } catch (error) { reason ||= await exportFailure(error, options); }
          }
        } catch (error) { reason = await exportFailure(error, options); }
      }
      metadata.status = reason ? 'incomplete' : 'complete';
      if (reason) metadata.reason = reason;
    } catch (error) {
      reason = await exportFailure(error, options);
      metadata.status = 'incomplete';
      metadata.reason = reason;
      windowsRegistry.failure = reason;
    }
    metadata.finishedAt = new Date().toISOString();
    return await collect({windowsRegistry, metadata, reason});
  } finally {
    if (directory) fs.rmSync(directory, {recursive:true, force:true});
  }
}

module.exports = {withLiveRegistry, liveSystemDrive, systemTool, powershell, contains};
