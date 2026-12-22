'use strict';

const COMMAND_HELP = `
Commands:
  scan <path|zip|descriptor.json>     scan project sources or offline extracts
  system collect [root] -o <file>     collect a system inventory (root: /)
  system scan <input>                 assess an inventory, image or disk
  watch | system watch <command>      watch projects and systems, with alerts
  diff <baseline> <current>           compare two findings.json documents
  report templates | render           brand templates; render a report again
  login | logout | whoami             account session on the hosted service
  project status | push               projects on the hosted service
  setup | config show                 choose the data sources; show settings
  cache export | import <file>        transfer the complete local cache
  cache prepare <in> --output <file>  prepare an offline archive (online)
  serve-cache                         share a cache of the data sources
Each command has its own --help; watch --help covers alert levels and channels.`;

const SERVE_CACHE_HELP = `Usage: vigievuln serve-cache [options]

Run a shared cache of the public data sources for other scanners, which use it with
--proxy-cache http://<host>:<port>. The store persists across restarts.

Options:
  --port <n>                    listen port (default: 8321)
  --host <address>              listen address (default: 127.0.0.1; 0.0.0.0 shares it, use --token)
  --token <token>               require this token from clients (--proxy-cache-token or
                                VIGIEVULN_PROXY_CACHE_TOKEN on the scanner side)
  --cache-dir <directory>       store directory (default: serve-cache/ of the cache directory,
                                ~/.cache/vigie-vuln/serve-cache on Linux)
  --ttl <seconds>               override the lifetime of every source
  --no-swr                      refetch an expired entry before answering instead of serving it
                                while it refreshes
  --max-body-mb <n>             largest response kept in the store (default: 32)
  --max-transfer-mb <n>         largest upstream response (default: 1024)
  --max-store-mb <n>            store budget; the oldest entries are evicted (default: 2048)
  --max-entries <n>             maximum stored entries (default: 10000)
  --upstream-timeout <seconds>  deadline of one upstream request (default: 120)
  --max-concurrent <n>          simultaneous upstream transfers (default: 16)
  --nvd-key <key>               NVD API key added upstream (default: NVD_API_KEY, then the saved key)
  --wordfence-key <key>         Wordfence API key added upstream (default: WORDFENCE_API_KEY)
  --github-token <token>        GitHub token added upstream (default: GITHUB_TOKEN)
  --upstream-proxy <url>        corporate forward proxy for the server's own requests
  --seed <manifest.json>        fill the store from a VigieVuln dump before serving
  --trust-key <public.pem>      require the dump to be signed with this key
  --seed-only                   exit after seeding
  -h, --help                    display help for command`;

const DIFF_HELP = `Usage: vigievuln diff <baseline.json> <current.json> [--report-json <file>] [--fail-on-new] [--lang <code>]

Compare two findings.json exports: new, worse, fix now available, resolved, unchanged and
not comparable findings, end of life and maintenance changes. No scan and no network access.

Options:
  --report-json <file>  write the differences as JSON (fad-diff/1)
  --lang <code>         language of the text: en (default) or fr
  --fail-on-new         exit 1 when a production CVE finding is new; exit 2 when this
                        cannot be decided from the baseline
  -h, --help            display help for command`;

function routeArguments(input) {
  const args = [...input], command = args[0];
  if (command === 'serve-cache' && args.some(a => a === '--help' || a === '-h')) return { help: SERVE_CACHE_HELP };
  if (command === 'diff' && args.some(a => a === '--help' || a === '-h')) return { help: DIFF_HELP };
  const auth = { login: 'login', logout: 'logout', whoami: 'status' };
  if (Object.hasOwn(auth, command)) return { args: ['auth', auth[command], ...args.slice(1)] };
  if (['collect','analyse','image'].includes(command))
    throw Error(command+' has been removed. Use vigievuln system '+(command==='collect'?'collect':'scan')+'.');
  if(args.some(a=>/^(?:-s|--src|--source)(?:=|$)/.test(a)))
    throw Error('Source flags have been removed. Use vigievuln scan <input>.');
  if(command==='system'){
    if(args.length===1 || ['--help','-h'].includes(args[1]))return {help:'Usage: vigievuln system collect [root] -o inventory.json\n       vigievuln system scan <inventory|path|image|archive|disk> [options]\n       vigievuln system watch list|add|update|rm|check|collect|show|schedule|defaults|hooks|serve\nEach has its own --help: collect writes a portable inventory, scan assesses it (or a filesystem,\nimage or disk directly), watch keeps systems under watch and alerts when they change.'};
    if(!['collect','scan','watch'].includes(args[1]))throw Error('system expects collect, scan or watch; see vigievuln system --help');
    return {args};
  }
  if (command === 'scan') {
    const rest = args.slice(1);
    if(rest[0] && !rest[0].startsWith('-')){
      const source=rest.shift();
      if(rest.some(a=>/^--(?:import-anonymized|prepare-offline)(?:=|$)/.test(a)))throw Error('scan input conflicts with an explicitly selected descriptor');
      let descriptor=false;
      if(/\.json$/i.test(source) && require('node:fs').existsSync(source)){
        const fs=require('node:fs');
        if(fs.statSync(source).size>128*1024*1024)throw Error('Source descriptor exceeds size limit');
        const document=JSON.parse(fs.readFileSync(source,'utf8'));
        if(document.schema==='vigievuln-artifact-inventory/1' || document.bomFormat || document.spdxVersion)
          throw Error('System inventories and SBOMs use vigievuln system scan <input>.');
        if(document.schema!=='fad-deps/1')throw Error('Unknown project descriptor schema. Scan the containing source directory for manifest files.');
        descriptor=true;
      }
      return {args:[descriptor?'--import-anonymized':'--src',source,...rest],sourceInput:source,descriptorScan:descriptor};
    }
    return {args:rest.length?rest:['--help']};
  }
  if (command === 'config') {
    if (args.length === 1 || args.some(a => a === '--help' || a === '-h'))
      return { help: 'Usage: vigievuln config show\nShow configuration with stored credentials masked (alias of --show-config).' };
    if (args.length !== 2 || args[1] !== 'show') throw new Error('usage: vigievuln config show');
    return { args: ['--show-config'] };
  }
  if (command === 'cache') {
    if (args.length === 1 || args.some(a => a === '--help' || a === '-h'))
      return { help: 'Usage: vigievuln cache prepare <descriptor-or-inventory.json> --output <archive.tar.gz> [source options]\n       vigievuln cache export <file> [--verbose] [source options]\n       vigievuln cache import <file> [--replace] [--force] [--verbose] [source options]\nprepare warms the caches for a project descriptor or a system inventory and writes an offline archive;\nexport copies the complete local cache; import merges an archive into it (--replace: replaces it).' };
    const [, operation, file, ...rest] = args;
    if (operation === 'prepare') {
      if (!file || file.startsWith('-')) throw new Error('usage: vigievuln cache prepare <descriptor.json> --output <archive.tar.gz>');
      if (rest.some(a=>/^--(?:export-cache|import-cache|prepare-offline|import-anonymized)(?:=|$)/.test(a))) throw new Error('cache prepare cannot be combined with another cache or descriptor command');
      let artifact=false;
      try {
        const fs=require('node:fs'),stat=fs.statSync(file);
        if(stat.isFile() && stat.size<=128*1024*1024)artifact=JSON.parse(fs.readFileSync(file,'utf8'))?.schema==='vigievuln-artifact-inventory/1';
      } catch { /* Descriptor parsing reports invalid inputs in the regular path. */ }
      if(artifact){
        const args=[],outputs=[];
        for(let i=0;i<rest.length;i++){
          if(rest[i]==='--output'){if(!rest[i+1]||rest[i+1].startsWith('-'))throw Error('--output requires a value');outputs.push(rest[++i]);}
          else if(rest[i].startsWith('--output='))outputs.push(rest[i].slice('--output='.length));
          else args.push(rest[i]);
        }
        if(outputs.length!==1 || !outputs[0])throw Error('cache prepare requires exactly one --output');
        return {args:['system','scan','--inventory',file,'--no-report','--prepare-cache',outputs[0],...args]};
      }
      return {args:['--prepare-offline',file,...rest]};
    }
    if (!['export', 'import'].includes(operation) || !file || file.startsWith('-'))
      throw new Error('usage: vigievuln cache export|import <file> [options]');
    const allowed = operation === 'export' ? ['--include-config', '--verbose'] : ['--force', '--replace', '--verbose'];
    for (let i = 0; i < rest.length; i++) {
      const arg = rest[i];
      if (allowed.includes(arg)) continue;
      const match = /^(--config|--source-profile|--proxy-cache|--cache-dir)(?:=(.*))?$/.exec(arg);
      if (match) {
        const value = match[2] === undefined ? rest[++i] : match[2];
        if (!value || value.startsWith('-')) throw new Error(`${match[1]} requires a value`);
        continue;
      }
      if (arg === '--vigievuln-proxy') {
        if (rest[i + 1] && !rest[i + 1].startsWith('-')) {
          if (!['fr', 'com'].includes(rest[++i])) throw new Error('--vigievuln-proxy accepts fr or com');
        }
        continue;
      }
      if (/^--vigievuln-proxy=(fr|com)$/.test(arg)) continue;
      throw new Error('unexpected cache option; see vigievuln cache --help');
    }
    return { args: [`--${operation}-cache`, file, ...rest] };
  }
  return { args };
}
module.exports = { routeArguments, COMMAND_HELP, SERVE_CACHE_HELP, DIFF_HELP };
