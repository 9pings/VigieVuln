'use strict';
// The functions a Go executable contains, read from its pclntab, the table the Go runtime
// itself needs for stack traces: it survives `-s -w` stripping. From Go 1.16 the linker
// writes one name table (funcnametab) holding the name of every function of the binary
// and of every function inlined into one of them that kept an instruction, so a function
// absent from that table has no instruction of its own in the binary (the table
// govulncheck reads in binary mode). Older layouts (Go 1.2 to 1.15) give no such table:
// nothing is read from them. Nothing is executed; every offset is checked against the file.

const MAGICS = new Map([[0xfffffffa, 'go1.16'], [0xfffffff0, 'go1.18'], [0xfffffff1, 'go1.20']]);
const OLD_MAGIC = 0xfffffffb;
const SAMPLE = 64;
const SECTIONS = ['.gopclntab', '.data.rel.ro.gopclntab'];

// ELF section headers: name, file offset and size of the sections that hold data.
function elfSections({read, size, header, bits, word, u16, u32}) {
 const shoff = word(header, bits === 32 ? 32 : 40), shentsize = u16(header, bits === 32 ? 46 : 58),
  shnum = u16(header, bits === 32 ? 48 : 60), shstrndx = u16(header, bits === 32 ? 50 : 62);
 if (!shoff || !shnum || shnum > 65280 || shentsize < (bits === 32 ? 40 : 64) || shstrndx >= shnum || shoff + shnum * shentsize > size) return [];
 const table = read(shoff, shnum * shentsize), list = [];
 for (let i = 0; i < shnum; i++) {
  const p = i * shentsize;
  list.push({nameOffset: u32(table, p), type: u32(table, p + 4), offset: word(table, p + (bits === 32 ? 16 : 24)), size: word(table, p + (bits === 32 ? 20 : 32))});
 }
 const names = list[shstrndx];
 if (!names || names.type === 8 || names.offset + names.size > size || names.size > 1024 * 1024) return [];
 const strings = read(names.offset, names.size);
 return list.filter(s => s.type !== 8 && s.size && s.offset + s.size <= size && s.nameOffset < strings.length).map(s => {
  const end = strings.indexOf(0, s.nameOffset);
  return {...s, name: strings.toString('latin1', s.nameOffset, end < 0 ? strings.length : end)};
 });
}

// A pclntab header at file offset `base`, inside a region ending at `limit`: its name table,
// once the header fields agree and a sample of function records names entries of that table.
function tableAt({read, le, ptrSize}, base, limit) {
 const u32 = (b, p) => le ? b.readUInt32LE(p) : b.readUInt32BE(p);
 const i32 = (b, p) => le ? b.readInt32LE(p) : b.readInt32BE(p);
 const ptr = (b, p) => {
  const v = ptrSize === 4 ? BigInt(u32(b, p)) : le ? b.readBigUInt64LE(p) : b.readBigUInt64BE(p);
  if (v > BigInt(Number.MAX_SAFE_INTEGER)) throw Error('pclntab value out of range');
  return Number(v);
 };
 const head = read(base, 8);
 const format = MAGICS.get(u32(head, 0));
 if (!format || head[4] || head[5] || ![1, 2, 4].includes(head[6]) || head[7] !== ptrSize) return null;
 const fields = format === 'go1.16' ? 7 : 8, size = 8 + fields * ptrSize;
 if (base + size > limit) return null;
 const h = read(base, size), at = i => ptr(h, 8 + i * ptrSize), skip = format === 'go1.16' ? 0 : 1;
 const nfunc = at(0), funcname = at(2 + skip), cu = at(3 + skip), filetab = at(4 + skip), pctab = at(5 + skip), pcln = at(6 + skip);
 const entry = format === 'go1.16' ? 2 * ptrSize : 8;
 if (!nfunc || nfunc > 4e6 || funcname < size || cu <= funcname || filetab < cu || pctab < filetab || pcln < pctab ||
  base + pcln + (nfunc + 1) * entry > limit) return null;
 const names = read(base + funcname, cu - funcname);
 // Sampled function records must name the start of a string of that table.
 for (let k = 0; k < Math.min(SAMPLE, nfunc); k++) {
  const i = Math.floor(k * nfunc / Math.min(SAMPLE, nfunc)), e = read(base + pcln + i * entry, entry);
  const funcoff = format === 'go1.16' ? ptr(e, ptrSize) : u32(e, 4), record = base + pcln + funcoff + (format === 'go1.16' ? ptrSize : 4);
  if (record + 4 > limit) return null;
  const nameOff = i32(read(record, 4), 0);
  if (nameOff < 0 || nameOff >= names.length || (nameOff && names[nameOff - 1]) || !names[nameOff]) return null;
 }
 return {format, nfunc, names};
}

/** Every function name of a Go executable: {status:'available', format, names} or {status, reason}. */
function readGoFunctionNames(elf) {
 const {read, size, segments, le, bits, max} = elf, ptrSize = bits / 8, view = {read, le, ptrSize};
 let found = null, old = false;
 try {
  const sections = elfSections(elf);
  for (const name of SECTIONS) {
   const s = sections.find(x => x.name === name);
   if (s && (found = tableAt(view, s.offset, s.offset + s.size))) break;
  }
  // An external linker can merge the table into .data.rel.ro, and a stripped file can
  // lose its section headers: the header is then searched for in the loaded data.
  if (!found) {
   const merged = sections.find(x => x.name === '.data.rel.ro');
   const regions = merged ? [merged] : segments.filter(x => x.type === 1 && x.filesz).map(x => ({offset: x.offset, size: x.filesz}));
   const magics = [...MAGICS.keys(), OLD_MAGIC].map(m => { const b = Buffer.alloc(4); le ? b.writeUInt32LE(m) : b.writeUInt32BE(m); return b; });
   let budget = max;
   search: for (const region of regions) {
    if (region.size > budget) continue;
    budget -= region.size;
    const data = read(region.offset, region.size);
    for (const magic of magics) for (let p = data.indexOf(magic); p >= 0; p = data.indexOf(magic, p + 1)) {
     if (p % 4 || p + 8 > data.length || data[p + 4] || data[p + 5] || data[p + 7] !== ptrSize) continue;
     if (magic === magics.at(-1)) { old = true; continue; }
     if ((found = tableAt(view, region.offset + p, region.offset + region.size))) break search;
    }
   }
  }
 } catch (error) { return {status: 'unavailable', reason: `Go function table unreadable: ${error.message}`}; }
 if (!found) return {status: 'unavailable', reason: old ? 'Go function table of a release before Go 1.16 (no name table)' : 'Go function table not found'};
 const names = found.names.toString('utf8').split('\0').filter(Boolean);
 if (!names.some(n => n.startsWith('runtime.'))) return {status: 'unavailable', reason: 'Go function table without runtime functions'};
 return {status: 'available', format: found.format, functions: found.nfunc, names};
}

// "net/http.(*Server).Serve.func1" → {package:'net/http', symbol:'Server.Serve'}: the
// package path (escaped characters restored), the receiver type without pointer or type
// arguments, and a closure, wrapper or numbered init folded into the function it belongs to.
function parseFunctionName(name) {
 if (typeof name !== 'string' || /^(?:go[.:]|type[.:])/.test(name)) return null;
 let plain = '', depth = 0;
 for (const c of name) {
  if (c === '[') depth++;
  else if (c === ']') { if (!depth) return null; depth--; }
  else if (!depth) plain += c;
 }
 if (depth) return null;
 const slash = plain.lastIndexOf('/'), dot = plain.indexOf('.', slash + 1);
 if (dot <= 0 || dot === plain.length - 1) return null;
 let pkg;
 try { pkg = decodeURIComponent(plain.slice(0, dot)); } catch { return null; }
 const parts = [];
 for (let part of plain.slice(dot + 1).replace(/^\(\*([^)]*)\)/, '$1').split('.')) {
  if (/^(?:func|gowrap|deferwrap)?\d+$/.test(part) || !part) break;
  const wrapper = /^(.+?)-(?:fm|range\d+|tramp)$/.exec(part);
  if (wrapper) { parts.push(wrapper[1]); break; }
  parts.push(part);
 }
 const symbol = parts.join('.');
 return symbol && !/\s/.test(symbol + pkg) ? {package: pkg, symbol} : null;
}

// A standard library package path: no dot in its first element, and not the main package.
const isStandardPackage = pkg => pkg !== 'main' && !pkg.split('/')[0].includes('.');

/** The standard library functions of a binary, per package: {package: "symbol symbol …"}, sorted. */
function standardLibraryTable(names) {
 const packages = new Map();
 for (const name of names) {
  const parsed = parseFunctionName(name);
  if (!parsed || !isStandardPackage(parsed.package)) continue;
  // A FIPS 140 snapshot build (GOFIPS140=v1.0.0) names crypto/internal/fips140/v1.0.0/… the packages advisories
  // name crypto/internal/fips140/…: they are the same packages.
  const pkg = parsed.package.replace(/^crypto\/internal\/fips140\/v\d+\.\d+\.\d+[^/]*\//, 'crypto/internal/fips140/');
  if (!packages.has(pkg)) packages.set(pkg, new Set());
  packages.get(pkg).add(parsed.symbol);
 }
 return Object.fromEntries([...packages.keys()].sort().map(p => [p, [...packages.get(p)].sort().join(' ')]));
}

module.exports = {readGoFunctionNames, parseFunctionName, standardLibraryTable, isStandardPackage, elfSections};
