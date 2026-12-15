'use strict';
const {test} = require('node:test'), assert = require('node:assert/strict');
const fs = require('node:fs'), path = require('node:path'), os = require('node:os');
const {withLiveRegistry, liveSystemDrive, powershell} = require('../lib/system-inventory/windows/live');
const {collectWindowsIdentity} = require('../lib/system-inventory/windows/identity');
const fixture = path.join(__dirname, 'fixtures/windows-registry/base.hive');
function setup(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vv live export '));
  t.after(() => fs.rmSync(dir, {recursive:true, force:true}));
  const root = path.join(dir, 'drive'); fs.mkdirSync(root);
  const calls = [];
  const options = {platform:'linux', systemRoot:'C:\\Windows With Spaces', tempDirectory:dir, inspectedPaths:[root],
    async runCommand(exe, args, settings) {
      calls.push({exe, args, settings});
      assert.equal(settings.shell, false);
      if (exe.endsWith('powershell.exe')) return {stdout:'False'};
      assert.equal(exe, 'C:\\Windows With Spaces\\System32\\reg.exe');
      if (args[0] === 'query') return {stdout:'HKEY_USERS\\S-1-5-21-123\r\nHKEY_USERS\\S-1-5-21-123_Classes\r\nHKEY_USERS\\.DEFAULT\r\n'};
      fs.copyFileSync(fixture, args[2]);
      return {stdout:''};
    }};
  return {dir, root, calls, options};
}
test('live system drive detection uses SystemRoot, never the current drive', () => {
  assert.equal(liveSystemDrive('D:\\', {platform:'win32',systemRoot:'C:\\Windows'}), false);
  assert.equal(liveSystemDrive('c:/', {platform:'win32',systemRoot:'C:\\Windows'}), true);
  assert.equal(liveSystemDrive('C:\\image', {platform:'win32',systemRoot:'C:\\Windows'}), false);
  assert.equal(liveSystemDrive('C:\\', {platform:'linux',systemRoot:'C:\\Windows'}), false);
});
test('live export reuses image identity, records acquisition without SIDs, cleans paths with spaces', async t => {
  const f = setup(t);
  let staging;
  const result = await withLiveRegistry({...f.options,includeUsers:true}, async evidence => {
    staging = path.dirname(evidence.windowsRegistry.layers[0].fullHives.SOFTWARE);
    // The non-Windows branch protects the directory by its mode. Windows reports no such mode (0o666 for any
    // directory); there the protection is a DACL, which the native test below reads.
    if (process.platform !== 'win32') assert.equal(fs.statSync(staging).mode & 0o777, 0o700);
    const identity = await collectWindowsIdentity(f.root, evidence);
    assert.equal(identity.distribution.versionId, '10.0.17763.100');
    assert.equal(identity.coverage[0].status, 'complete');
    assert.deepEqual(identity.ownedDirectories, ['Windows With Spaces']);
    assert.deepEqual(evidence.metadata.hives, ['HKLM\\SOFTWARE','HKLM\\SYSTEM','HKU\\<loaded-profile-1>']);
    assert.doesNotMatch(JSON.stringify(evidence.metadata), /S-1-5-21-123|vigievuln-registry/);
    assert.ok(Date.parse(evidence.metadata.startedAt) <= Date.parse(evidence.metadata.finishedAt));
    return identity;
  });
  assert.equal(result.distribution.versionSource, 'registry');
  assert.equal(f.calls.length, 4);
  assert.equal(fs.existsSync(staging), false);
  assert.deepEqual(fs.readdirSync(f.dir), ['drive']);
});
for (const failure of ['refused','missing','partial','empty']) test('live registry '+failure+' is explicit and leaves no temporary files', async t => {
  const f = setup(t), fake = f.options.runCommand;
  f.options.runCommand = async (exe,args,settings) => {
    if (exe.endsWith('powershell.exe')) return {stdout:'False'};
    if (failure === 'partial' && args[1] === 'HKLM\\SOFTWARE') return fake(exe,args,settings);
    if (failure === 'empty') { fs.writeFileSync(args[2], ''); return {}; }
    fs.writeFileSync(args[2], 'partial sensitive hive');
    throw Object.assign(Error('localized output with private SID'), {code:failure === 'missing' ? 'ENOENT' : 1});
  };
  // Even an accessible raw hive must never become the fallback.
  const raw = path.join(f.root, 'Windows/System32/config'); fs.mkdirSync(raw,{recursive:true});
  fs.copyFileSync(fixture,path.join(raw,'SOFTWARE'));
  await withLiveRegistry(f.options, async evidence => {
    const result = await collectWindowsIdentity(f.root,evidence);
    assert.equal(evidence.metadata.status, 'incomplete');
    assert.match(evidence.reason, failure === 'missing' ? /tool is missing/ : failure === 'empty' ? /empty export/ : /Run.*elevated/);
    assert.doesNotMatch(evidence.reason,/localized|private SID/);
    assert.equal(result.distribution.versionId, failure === 'partial' ? '10.0.17763.100' : null);
    if (failure !== 'partial') assert.equal(result.coverage[0].status,'incomplete');
  });
  assert.deepEqual(fs.readdirSync(f.dir),['drive']);
});
test('cleanup also runs when the collector throws; overlap fails before invoking a tool', async t => {
  const f=setup(t);
  await assert.rejects(withLiveRegistry(f.options,async () => { throw Error('collector failed'); }), /collector failed/);
  assert.deepEqual(fs.readdirSync(f.dir),['drive']);
  const before=f.calls.length;
  await withLiveRegistry({...f.options,inspectedPaths:[f.dir]}, async e => assert.match(e.reason,/overlaps/));
  assert.equal(f.calls.length,before);
  assert.deepEqual(fs.readdirSync(f.dir),['drive']);
});
test('Windows PowerShell runs with its own module path, not one inherited from PowerShell 7', async t => {
  // A pwsh prompt or CI step exports PowerShell 7's module directories first; Windows PowerShell then fails to
  // load Microsoft.PowerShell.Security from there (Get-Acl on the windows-latest runner).
  const saved = Object.entries(process.env).filter(([name]) => name.toLowerCase() === 'psmodulepath');
  const temporary = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-psmodule-'));
  t.after(() => {
    for (const name of Object.keys(process.env)) if (name.toLowerCase() === 'psmodulepath') delete process.env[name];
    for (const [name, value] of saved) process.env[name] = value;
    delete process.env.VIGIEVULN_TEST_KEPT;
    fs.rmSync(temporary, {recursive:true, force:true});
  });
  process.env.PSModulePath = 'C:\\Users\\a\\Documents\\PowerShell\\Modules;C:\\Program Files\\PowerShell\\7\\Modules';
  // Windows names environment variables in any case; elsewhere a second spelling is a second variable.
  if (process.platform !== 'win32') process.env.psmodulepath = 'C:\\Program Files\\PowerShell\\7\\Modules';
  process.env.VIGIEVULN_TEST_KEPT = 'kept';
  const settings = [];
  const runCommand = async (exe, args, options) => {
    if (exe.endsWith('powershell.exe')) { settings.push(options); return {stdout:'False'}; }
    throw Object.assign(Error('refused'), {code:1});
  };
  await powershell('[Console]::Write($true)', {systemRoot:'C:\\Windows With Spaces', runCommand});
  // The elevation check after a refused export runs through the same helper.
  await withLiveRegistry({platform:'linux', systemRoot:'C:\\Windows With Spaces', tempDirectory:temporary, runCommand},
    async e => assert.match(e.reason, /elevated/));
  assert.equal(settings.length, 2);
  for (const options of settings) {
    assert.deepEqual(Object.keys(options.env).filter(name => name.toLowerCase() === 'psmodulepath'), ['PSModulePath']);
    assert.equal(options.env.PSModulePath, 'C:\\Windows With Spaces\\System32\\WindowsPowerShell\\v1.0\\Modules');
    assert.equal(options.env.VIGIEVULN_TEST_KEPT, 'kept');
    assert.equal(options.shell, false);
  }
});
test('native Windows live export uses real reg.exe and a current-user-only DACL', {
  skip:process.platform !== 'win32' ? 'requires native Windows reg.exe and Windows ACLs' : false,
}, async t => {
  const token=await powershell("$p=New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent()); [Console]::Write($p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator))");
  if (token.stdout.trim() !== 'True') { t.skip('requires an elevated Windows CI runner'); return; }
  await withLiveRegistry({}, async e => {
    assert.equal(e.reason,undefined);
    const file=e.windowsRegistry.layers[0].fullHives.SOFTWARE;
    const dir=path.dirname(file);
    t.after(() => assert.equal(fs.existsSync(dir),false));
    const identity=await collectWindowsIdentity(path.parse(process.env.SystemRoot).root,e);
    assert.match(identity.distribution.versionId,/^\d+\.\d+\.\d+\.\d+$/);
    const acl=await powershell(`$a=Get-Acl -LiteralPath '${dir.replaceAll("'","''")}'; $sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value; [Console]::Write(($a.AreAccessRulesProtected -and @($a.Access | Where-Object { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -ne $sid }).Count -eq 0))`);
    assert.equal(acl.stdout.trim(),'True');
  });
});

for (const code of ['ENOSPC', 'EACCES', 'ETIMEDOUT']) test('live export distinguishes '+code+' from elevation refusal', async t => {
  const f=setup(t);
  f.options.runCommand=async()=>{throw Object.assign(Error('private diagnostic'),{code});};
  await withLiveRegistry(f.options, async e=>{
    assert.match(e.reason,new RegExp(code));
    assert.doesNotMatch(e.reason,/elevated|private diagnostic/);
  });
});
test('one unavailable user hive does not poison machine evidence or skip later users', async t=>{
  const f=setup(t), run=f.options.runCommand;
  f.options.runCommand=async(exe,args,settings)=>{
    if(args[0]==='query')return {stdout:['S-1-5-18','S-1-5-19','S-1-5-20','S-1-5-21-1','S-1-5-21-2'].map(s=>'HKEY_USERS\\'+s).join('\n')};
    if(args[1]==='HKU\\S-1-5-21-1')throw Object.assign(Error('locked'),{code:'EBUSY'});
    return run(exe,args,settings);
  };
  await withLiveRegistry({...f.options,includeUsers:true},async e=>{
    assert.equal(e.windowsRegistry.failure,undefined);
    assert.equal(e.metadata.status,'incomplete');
    assert.equal(e.metadata.users.requested,2);
    assert.equal(e.metadata.users.exported,1);
    assert.deepEqual(e.metadata.hives,['HKLM\\SOFTWARE','HKLM\\SYSTEM','HKU\\<loaded-profile-2>']);
    assert.equal((await collectWindowsIdentity(f.root,e)).coverage[0].status,'complete');
  });
});
