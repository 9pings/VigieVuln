'use strict';

// Isolation is local provenance, not a cryptographic signature of the bundle.
// Never populate this directory from the legacy, unscoped cache.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const preparedScopes=new Set();

function proxyOrigin(input) {
 let url;
 try { url = new URL(input); } catch { throw new Error('Proxy must be an HTTP(S) origin.'); }
 if (!['https:', 'http:'].includes(url.protocol) || url.username || url.password || url.pathname !== '/' || url.search || url.hash)
  throw new Error('Proxy must be an origin without credentials, path, query or fragment.');
 return url.origin;
}

function requireHttpConsent(origin, {acceptedOrigin, allow = false} = {}) {
 const canonical = proxyOrigin(origin);
 if (canonical.startsWith('http://') && !allow && acceptedOrigin !== canonical)
  throw new Error(`HTTP connection to ${canonical} is not encrypted. Run setup to confirm this server or pass --allow-insecure-http for this invocation.`);
 return canonical;
}

const HTTP_WARNING = 'HTTP does not encrypt the connection: passwords, account sessions and proxy keys may be exposed. Use HTTPS on untrusted networks.';

/**
 * The cache directory of one proxy origin: <scopes>/<sha256 of the origin>/cache, beside its origin.json.
 * <scopes>: <root>/proxy-scopes when a cache root is given (--cache-dir), the cache directory of
 * homeDir's account when a home is given (a caller running the CLI with that HOME and no other
 * variable: the hosted server's preparations), else proxy-scopes/ of this account's cache directory
 * (lib/cache/directory.js). The layout before 1.6 (<root>/.vigie-vuln-proxy-scopes/<id>/.vigie-vuln)
 * is renamed into this one when found.
 */
function proxyScope(origin, {root: cacheRoot = null, homeDir = null} = {}) {
 const canonical = proxyOrigin(origin);
 const directory = require('./directory');
 const base = cacheRoot ? path.resolve(cacheRoot) : homeDir ? directory.appDirs({env: {}, home: path.resolve(homeDir)}).cache : null;
 const root = base ? path.join(base, directory.LAYOUT.proxyScopes) : directory.proxyScopesDir();
 const id = crypto.createHash('sha256').update(canonical).digest('hex');
 const scope = path.join(root, id);
 if (cacheRoot) {
  // Before 1.6, a --cache-dir root kept its scopes in .vigie-vuln-proxy-scopes/.
  const legacy = path.join(base, '.vigie-vuln-proxy-scopes'), old = path.join(legacy, id);
  if (!fs.existsSync(scope) && fs.existsSync(old) && !fs.lstatSync(old).isSymbolicLink()) {
   fs.mkdirSync(root, {recursive: true, mode: 0o700});
   fs.renameSync(old, scope);
   try { fs.rmdirSync(legacy); } catch { /* other scopes still there */ }
  }
 }
 let created = false;
 fs.mkdirSync(path.dirname(root), {recursive: true, mode: 0o700});
 for (const dir of [root, scope]) {
  try { fs.mkdirSync(dir, {mode:0o700}); if (dir === scope) created = true; } catch (error) { if (error.code !== 'EEXIST') throw error; }
  const st = fs.lstatSync(dir);
  if (!st.isDirectory() || st.isSymbolicLink()) throw new Error('Unsafe proxy cache scope directory.');
 }
 const marker = path.join(scope, 'origin.json');
 if (created) fs.writeFileSync(marker, JSON.stringify({version:1, origin:canonical}), {flag:'wx', mode:0o600});
 if (!fs.existsSync(marker)) throw new Error('Proxy cache scope has no origin marker.');
 const st = fs.lstatSync(marker);
 if (!st.isFile() || st.isSymbolicLink() || st.nlink !== 1) throw new Error('Unsafe proxy cache scope marker.');
 let meta;
 try { meta = JSON.parse(fs.readFileSync(marker, 'utf8')); } catch { throw new Error('Invalid proxy cache scope marker.'); }
 if (meta.version !== 1 || meta.origin !== canonical) throw new Error('Proxy cache scope origin mismatch.');
 const cacheDir = path.join(scope, 'cache'), before16 = path.join(scope, '.vigie-vuln');
 if (!fs.existsSync(cacheDir) && fs.existsSync(before16) && !fs.lstatSync(before16).isSymbolicLink()) fs.renameSync(before16, cacheDir);
 if (fs.existsSync(cacheDir)) {
  const cacheStat = fs.lstatSync(cacheDir);
  if (!cacheStat.isDirectory() || cacheStat.isSymbolicLink()) throw new Error('Unsafe proxy cache directory.');
 }
 if(!preparedScopes.has(cacheDir)){
  require('./startup').prepareScopedCache(cacheDir);
  preparedScopes.add(cacheDir);
 }
 return cacheDir;
}

module.exports = {proxyScope, proxyOrigin, requireHttpConsent, HTTP_WARNING};
