'use strict';
// Where the installed applications come from and the SHA-256 of their files, as the device itself states them.
// Both commands only read; they are filtered on the device, so that the answer stays small whatever it holds.
const FIELDS = { versionName: 'versionName', installerPackageName: 'installer', initiatingPackageName: 'initiator', originatingPackageName: 'originator', packageSource: 'packageSource' };
const ORIGINS = "/system/bin/dumpsys package packages | /system/bin/grep -E '^Hidden system packages:|^  Package [[]|^    (" + Object.keys(FIELDS).join('|') + ")='";
// Every APK beside the base one: an application installed from a bundle is made of several (splits).
const FILES = '/system/bin/cmd package list packages -f --user 0 | while IFS= read -r line; do file="${line#package:}"; file="${file%=*}"; echo "${file%/*}"; done' +
 ' | /system/bin/sort -u | while IFS= read -r folder; do /system/bin/sha256sum "$folder"/*.apk 2>/dev/null || for file in "$folder"/*.apk; do echo "unreadable  $file"; done; done; true';
const NAME = /^[a-zA-Z0-9_]+(?:\.[a-zA-Z0-9_]+)*$/;
const MAX_LINES = 100000;
const lines = text => {
 const all = text.split('\n').map(line => line.replace(/\r$/, ''));
 if (all.length > MAX_LINES) throw Error('Android application listing line limit exceeded');
 return all;
};

/** package → { versionName, installer, initiator, originator, packageSource, updatedSystem }; a field the release does not state is absent. */
function parseOrigins(text) {
 const packages = new Map(); let current = null, hidden = false;
 for (const line of lines(text)) {
  if (!line) continue;
  if (line === 'Hidden system packages:') { hidden = true; current = null; continue; }
  const head = /^  Package \[([^\]]{1,255})\]/.exec(line);
  if (head) {
   if (!NAME.test(head[1])) throw Error('Invalid Android package name');
   // The factory copy of an application updated since: the entry above is the one that runs.
   if (hidden) { current = null; if (packages.has(head[1])) packages.get(head[1]).updatedSystem = true; continue; }
   if (packages.has(head[1])) throw Error('Duplicate Android package');
   packages.set(head[1], current = {}); continue;
  }
  const field = /^    ([A-Za-z]+)=(.*)$/.exec(line), key = field && Object.hasOwn(FIELDS, field[1]) ? FIELDS[field[1]] : null;
  if (!key) throw Error('Unrecognized Android package state');
  if (!current) continue;
  if (Object.hasOwn(current, key)) throw Error('Duplicate Android package field');
  const value = field[2].trim();
  if (key === 'versionName') current[key] = value && value !== 'null' ? value.replace(/[\x00-\x1f\x7f-\x9f]/g, '').slice(0, 256) : null;
  else if (key === 'packageSource') current[key] = /^\d{1,3}$/.test(value) ? Number(value) : null;
  else { if (value !== 'null' && value && !NAME.test(value)) throw Error('Invalid Android installer name'); current[key] = value && value !== 'null' ? value : null; }
 }
 if (!packages.size) throw Error('Empty Android package state');
 return packages;
}

/** path → SHA-256 of each APK, null for one the device could not read. */
function parseFiles(text) {
 const files = new Map();
 for (const line of lines(text)) {
  if (!line) continue;
  const match = /^([0-9a-f]{64}|unreadable)  (\/[^\x00-\x1f\x7f]{1,4096}\.apk)$/.exec(line);
  if (!match || match[2].split('/').includes('..')) throw Error('Unrecognized Android file hash');
  // When one file of a folder fails, all are named again: those already read keep their hash.
  if (match[1] !== 'unreadable') files.set(match[2], match[1]);
  else if (!files.has(match[2]) && !match[2].endsWith('/*.apk')) files.set(match[2], null);
 }
 if (![...files.values()].some(Boolean)) throw Error('Empty Android file hash listing');
 return files;
}

// The internal storage and an SD card adopted as internal storage.
const INSTALLED = /^(?:\/data|\/mnt\/expand\/[^/]+)\/app\//;
/** The files of the application whose base is `file`: its own folder also holds its splits, the one of a factory application too. */
function filesOf(file, files) {
 if (!file || !files.has(file)) return null;
 const folder = file.slice(0, file.lastIndexOf('/') + 1);
 const beside = f => f.startsWith(folder) && !f.slice(folder.length).includes('/');
 const own = [...files.keys()].filter(f => f === file || (beside(f) && (INSTALLED.test(file) || f.startsWith(folder + 'split_'))));
 return own.sort().map(f => ({ name: f.slice(folder.length), sha256: files.get(f) }));
}
module.exports = { ORIGINS, FILES, parseOrigins, parseFiles, filesOf };
