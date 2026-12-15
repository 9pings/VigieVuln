'use strict';
// The function table of a Go binary (pclntab) and the Go standard library advisories that name functions the binary
// does not contain. The binaries are built here, byte by byte, with the layouts the Go linker writes (Go 1.16, 1.18,
// 1.20 and later; 32 and 64 bits; both byte orders); the record is the public GO-2026-4970 (CVE-2026-39822), whose
// os.Root functions exist only from Go 1.24, matched by version on a Go 1.21.12 binary in the bench input
// nodegoat-project-images (mongo:4.4, usr/bin/bsondump).
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const MAGIC = { 'go1.16': 0xfffffffa, 'go1.18': 0xfffffff0, 'go1.20': 0xfffffff1, 'go1.2': 0xfffffffb };
const RECORD = JSON.parse(fs.readFileSync(path.join(__dirname, 'fixtures', 'go-binary-functions', 'GO-2026-4970.osv.json'), 'utf8'));

// An ELF executable holding a Go build information blob and a pclntab: `functions` have a function record,
// `inlined` names only appear in the name table (functions inlined into others).
function goElf({ functions, inlined = [], format = 'go1.20', bits = 64, le = true, section = '.gopclntab', goVersion = 'go1.21.12',
	settings = { GOOS: 'linux', GOARCH: 'amd64' }, corruptName = false } = {}) {
	const ptr = bits / 8, buf = Buffer.alloc(1 << 16);
	const u16 = (v, p) => le ? buf.writeUInt16LE(v, p) : buf.writeUInt16BE(v, p);
	const u32 = (v, p) => le ? buf.writeUInt32LE(v >>> 0, p) : buf.writeUInt32BE(v >>> 0, p);
	const i32 = (v, p) => le ? buf.writeInt32LE(v, p) : buf.writeInt32BE(v, p);
	const word = (v, p) => ptr === 4 ? u32(v, p) : le ? buf.writeBigUInt64LE(BigInt(v), p) : buf.writeBigUInt64BE(BigInt(v), p);
	// Build information (inline strings, as from Go 1.18).
	const info = 0x100;
	buf.write('\xff Go buildinf:', info, 'latin1'); buf[info + 14] = ptr; buf[info + 15] = 2;
	const text = Buffer.from(['path\texample.org/app', 'mod\texample.org/app\tv1.0.0\t', ...Object.entries(settings).map(([k, v]) => `build\t${k}=${v}`), ''].join('\n'));
	const mod = Buffer.concat([Buffer.alloc(16, 0xff), text, Buffer.alloc(16, 0xfe)]);
	let at = info + 32;
	buf[at++] = goVersion.length; at += buf.write(goVersion, at, 'latin1');
	buf[at++] = (mod.length & 127) | 128; buf[at++] = mod.length >> 7; mod.copy(buf, at);
	// pclntab
	const base = 0x1000, fields = format === 'go1.16' ? 7 : 8, header = 8 + fields * ptr;
	const names = [...functions, ...inlined], offsets = [];
	let names_ = header;
	for (const name of names) { offsets.push(names_ - header); names_ += buf.write(name + '\0', base + names_, 'utf8'); }
	const cu = Math.ceil(names_ / 4) * 4, filetab = cu + 4, pctab = filetab + 4, pcln = Math.ceil((pctab + 4) / 8) * 8;
	const entry = format === 'go1.16' ? 2 * ptr : 8, records = (functions.length + 1) * entry;
	u32(MAGIC[format], base); buf[base + 4] = 0; buf[base + 5] = 0; buf[base + 6] = 1; buf[base + 7] = ptr;
	const values = [functions.length, 1, ...(format === 'go1.16' ? [] : [0x401000]), header, cu, filetab, pctab, pcln];
	values.forEach((v, i) => word(v, base + 8 + i * ptr));
	functions.forEach((_, i) => {
		const funcoff = records + i * 16, e = base + pcln + i * entry, r = base + pcln + funcoff;
		if (format === 'go1.16') { word(0x401000 + i * 16, e); word(funcoff, e + ptr); word(0x401000 + i * 16, r); i32(corruptName ? 1 : offsets[i], r + ptr); }
		else { u32(i * 16, e); u32(funcoff, e + 4); u32(i * 16, r); i32(corruptName ? 1 : offsets[i], r + 4); }
	});
	const pclntabEnd = base + pcln + records + functions.length * 16;
	// Section headers: null, .shstrtab, the table's own section.
	const strtab = Buffer.from(`\0.shstrtab\0${section || ''}\0`), strAt = Math.ceil(pclntabEnd / 16) * 16;
	strtab.copy(buf, strAt);
	const shentsize = bits === 32 ? 40 : 64, shoff = Math.ceil((strAt + strtab.length) / 16) * 16, end = shoff + 3 * shentsize;
	const sh = (i, name, type, offset, size) => {
		const p = shoff + i * shentsize; u32(name, p); u32(type, p + 4);
		if (bits === 32) { u32(offset, p + 16); u32(size, p + 20); } else { word(offset, p + 24); word(size, p + 32); }
	};
	sh(1, 1, 3, strAt, strtab.length); sh(2, 11, 1, base, pclntabEnd - base);
	// ELF header and one loadable, writable segment holding the whole file.
	buf.set([0x7f, 0x45, 0x4c, 0x46, bits === 32 ? 1 : 2, le ? 1 : 2, 1], 0);
	u16(2, 16); u16(bits === 32 ? 3 : 62, 18); u32(1, 20);
	const phoff = bits === 32 ? 52 : 64;
	if (bits === 32) { u32(phoff, 28); u32(section ? shoff : 0, 32); u16(52, 40); u16(32, 42); u16(1, 44); u16(40, 46); u16(section ? 3 : 0, 48); u16(1, 50);
		u32(1, phoff); u32(0, phoff + 4); u32(0, phoff + 8); u32(end, phoff + 16); u32(end, phoff + 20); u32(6, phoff + 24); }
	else { word(phoff, 32); word(section ? shoff : 0, 40); u16(64, 52); u16(56, 54); u16(1, 56); u16(64, 58); u16(section ? 3 : 0, 60); u16(1, 62);
		u32(1, phoff); u32(6, phoff + 4); word(0, phoff + 8); word(0, phoff + 16); word(end, phoff + 32); word(end, phoff + 40); }
	return buf.subarray(0, end);
}

function tmp(t) {
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-go-functions-'));
	t.after(() => { require('../lib/cache/db').closeCacheDbs(); fs.rmSync(dir, { recursive: true, force: true }); });
	return dir;
}
function metadata(t, bytes) {
	const file = path.join(tmp(t), 'app');
	fs.writeFileSync(file, bytes);
	const fd = fs.openSync(file, 'r');
	try { return require('../lib/codecs/binary/elf-metadata').extractElfMetadataFile(fd, bytes.length); } finally { fs.closeSync(fd); }
}

const FUNCTIONS = ['runtime.main', 'main.main', 'os.Open', 'os.(*File).Read', 'net/http.(*Server).Serve', 'net/http.(*Server).Serve.func1',
	'slices.SortFunc[go.shape.[]uint8]', 'gopkg.in/yaml%2ev3.Unmarshal', 'type:.eq.os.File'];

test('the function table is read in every layout the Go linker writes since Go 1.16, inlined functions included', t => {
	for (const options of [{}, { format: 'go1.18' }, { format: 'go1.16' }, { format: 'go1.16', bits: 32 }, { bits: 32 }, { le: false },
		{ section: '.data.rel.ro.gopclntab' }, { section: null }, { format: 'go1.18', section: null, le: false }]) {
		const go = metadata(t, goElf({ functions: FUNCTIONS, inlined: ['os.(*Root).Open', 'internal/poll.(*FD).Read'], ...options })).go;
		const label = JSON.stringify(options);
		assert.equal(go.version, 'go1.21.12', label);
		assert.equal(go.functions.status, 'available', label);
		assert.equal(go.functions.format, options.format || 'go1.20', label);
		assert.equal(go.functions.count, FUNCTIONS.length, label);
		assert.deepEqual(go.functions.standardLibrary, {
			'internal/poll': 'FD.Read', 'net/http': 'Server.Serve', os: 'File.Read Open Root.Open', runtime: 'main', slices: 'SortFunc' }, label);
	}
});

test('a table of a release before Go 1.16, or whose records do not name its entries, is not used', t => {
	assert.deepEqual(metadata(t, goElf({ functions: FUNCTIONS, format: 'go1.2', section: null })).go.functions,
		{ status: 'unavailable', reason: 'Go function table of a release before Go 1.16 (no name table)' });
	for (const section of ['.gopclntab', null])
		assert.deepEqual(metadata(t, goElf({ functions: FUNCTIONS, corruptName: true, section })).go.functions, { status: 'unavailable', reason: 'Go function table not found' });
	assert.equal(metadata(t, goElf({ functions: ['main.main'] })).go.functions.reason, 'Go function table without runtime functions');
});

test('function names: package path, receiver, closures and type arguments folded', () => {
	const { parseFunctionName } = require('../lib/codecs/binary/go-functions');
	for (const [name, expected] of [
		['net/http.(*Server).Serve.func1', ['net/http', 'Server.Serve']], ['os.(*Root).Open', ['os', 'Root.Open']], ['os.Root.Open-fm', ['os', 'Root.Open']],
		['gopkg.in/yaml%2ev3.Unmarshal', ['gopkg.in/yaml.v3', 'Unmarshal']], ['slices.SortFunc[go.shape.[]uint8]', ['slices', 'SortFunc']],
		['os.init.0', ['os', 'init']], ['vendor/golang.org/x/net/http2/hpack.(*Decoder).Write', ['vendor/golang.org/x/net/http2/hpack', 'Decoder.Write']],
		['iter.Pull[go.shape.int].func1.gowrap2', ['iter', 'Pull']], ['maps.Keys-range1', ['maps', 'Keys']],
		['type:.eq.os.Root', null], ['go:buildid', null], ['runtime', null], ['a[b', null],
	]) {
		const parsed = parseFunctionName(name);
		assert.deepEqual(parsed && [parsed.package, parsed.symbol], expected, name);
	}
	const { standardLibraryTable } = require('../lib/codecs/binary/go-functions');
	assert.deepEqual(standardLibraryTable(['crypto/internal/fips140/v1.0.0/aes.New', 'main.main', 'github.com/a/b.F', 'os.Open']),
		{ 'crypto/internal/fips140/aes': 'New', os: 'Open' });
});

test('the table goes to the standard library component, not to the metadata the reports show', async t => {
	const dir = tmp(t);
	fs.writeFileSync(path.join(dir, 'app'), goElf({ functions: FUNCTIONS }));
	fs.writeFileSync(path.join(dir, 'old'), goElf({ functions: FUNCTIONS, format: 'go1.2', section: null, goVersion: 'go1.15.15' }));
	const deps = [...(await require('../lib/codecs/binary.codec').collect(dir)).deps.values()];
	const binary = deps.find(d => d.ecosystem === 'binary' && d.name === 'app'), stdlib = deps.find(d => d.name === 'stdlib' && d.version === 'v1.21.12');
	assert.equal(binary.binaryMetadata.go.functions, undefined);
	assert.deepEqual(stdlib.binaryEvidence.functionTable, { status: 'read', format: 'go1.20', functions: FUNCTIONS.length });
	assert.deepEqual(Object.keys(stdlib.goFunctions), ['goos', 'goarch', 'standardLibrary']);
	assert.equal(stdlib.goFunctions.goos, 'linux');
	const old = deps.find(d => d.name === 'stdlib' && d.version === 'v1.15.15');
	assert.equal(old.goFunctions, undefined);
	assert.equal(old.binaryEvidence.functionTable.status, 'unavailable');
});

const stdlib = (standardLibrary, extra = {}) => ({ ecosystem: 'go', name: 'stdlib', version: 'v1.21.12', binaryEvidence: { binaryPath: 'usr/bin/bsondump' },
	goFunctions: { goos: 'linux', goarch: 'amd64', standardLibrary }, ...extra });
const record = imports => ({ id: 'GO-TEST-1', affected: [{ package: { ecosystem: 'Go', name: 'stdlib' }, ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }] }],
	...(imports ? { ecosystem_specific: { imports } } : {}) }] });

test('an advisory is set aside only when the binary contains none of the functions or packages it names', () => {
	const { functionVerdict } = require('../lib/providers/osv/go-functions');
	const go121 = stdlib({ os: 'File.Close File.Read Open OpenFile init', 'net/http': 'Server.Serve' });
	// CVE-2026-39822: os.Root and os.OpenInRoot came with Go 1.24.
	assert.deepEqual(functionVerdict(go121, RECORD), { present: false, imports: RECORD.affected[0].ecosystem_specific.imports, otherPlatforms: [] });
	assert.deepEqual(functionVerdict(stdlib({ os: 'Open Root.Open' }), RECORD), { present: true, functions: ['os.Root.Open'] });
	// A package named without functions: present when any of its functions is.
	assert.deepEqual(functionVerdict(go121, record([{ path: 'net/http' }])), { present: true, functions: ['net/http'] });
	assert.equal(functionVerdict(go121, record([{ path: 'crypto/tls' }])).present, false);
	// A record limited to other systems or architectures.
	const windows = record([{ path: 'os', symbols: ['Open'], goos: ['windows'] }, { path: 'crypto/tls', symbols: ['Dial'] }]), aside = functionVerdict(go121, windows);
	assert.deepEqual(aside.otherPlatforms, [windows.affected[0].ecosystem_specific.imports[0]]);
	const { absentFunctionsNotice } = require('../lib/providers/osv/go-functions');
	assert.equal(absentFunctionsNotice([{ dep: go121, vuln: windows, verdict: aside }]).items[0].detail,
		'The binary contains none of: crypto/tls.Dial. Concerns only GOOS windows (os.Open); the binary is built for linux/amd64.');
	assert.equal(functionVerdict(go121, record([{ path: 'os', symbols: ['Open'], goarch: ['arm64', 'amd64'] }])).present, true);
	assert.equal(functionVerdict({ ...go121, goFunctions: { ...go121.goFunctions, goos: 'android' } }, record([{ path: 'os', symbols: ['Open'], goos: ['linux'] }])).present, true);
	assert.equal(functionVerdict(stdlib({ os: 'Open' }, { goFunctions: { standardLibrary: { os: 'Open' } } }), record([{ path: 'os', symbols: ['Open'], goos: ['windows'] }])).present, true);
	// "(*Root).Open" and "Root.Open" are the same method.
	assert.equal(functionVerdict(stdlib({ os: 'Root.Open' }), record([{ path: 'os', symbols: ['(*Root).Open'] }])).present, true);
	// No verdict without a function table, for another module, or for a record that names no package.
	for (const [dep, vuln] of [[{ ...go121, goFunctions: undefined }, RECORD], [{ ...go121, name: 'golang.org/x/net' }, RECORD], [go121, record(null)], [go121, record([])]])
		assert.equal(functionVerdict(dep, vuln), null);
});

// A root filesystem holding two Go 1.21.12 binaries, assessed offline against two advisories matched by version:
// GO-2026-4970 (os.Root) and a record naming os.Open, which one binary contains.
test('an offline system scan sets aside the advisory whose functions the binary lacks and keeps the other', async t => {
	const cacheDir = tmp(t), root = tmp(t);
	fs.mkdirSync(path.join(root, 'usr', 'bin'), { recursive: true });
	fs.writeFileSync(path.join(root, 'usr', 'bin', 'bsondump'), goElf({ functions: FUNCTIONS }));
	fs.writeFileSync(path.join(root, 'usr', 'bin', 'legacy'), goElf({ functions: FUNCTIONS, format: 'go1.2', section: null }));
	const open = { ...record([{ path: 'os', symbols: ['Open', 'OpenFile'] }]), id: 'GO-TEST-OPEN', aliases: ['CVE-2099-0001'], modified: '2026-01-01T00:00:00Z' };
	const store = require('../lib/advisories/store').openAdvisoryStore({ cacheDir }), now = Date.now();
	try {
		store.commit({ records: [RECORD, open].map(document => ({ source: 'osv', document, fetchedAt: now })),
			queries: [{ source: 'osv', ecosystem: 'Go', name: 'stdlib', version: 'v1.21.12', ids: [RECORD.id, open.id], fetchedAt: now, complete: true }] });
	} finally { store.close(); }
	const scan = require('../lib/artifacts/scan');
	const targets = await scan.acquireInventories(root, { cacheDir, offline: true });
	const result = await scan.assessInventories(targets, { cacheDir, offline: true, enrich: [], fetcher: () => { throw Error('network forbidden'); } });
	const found = result.cveMatches.filter(m => m.dep.name === 'stdlib').map(m => [m.dep.binaryEvidence.binaryPath, m.cve.sourceAdvisoryId]).sort();
	assert.deepEqual(found, [['usr/bin/bsondump', 'GO-TEST-OPEN'], ['usr/bin/legacy', 'GO-2026-4970'], ['usr/bin/legacy', 'GO-TEST-OPEN']]);
	const kept = result.cveMatches.find(m => m.dep.binaryEvidence.binaryPath === 'usr/bin/bsondump');
	assert.deepEqual(kept.cve.applicabilityEvidence, [{ kind: 'go-functions', evidence: { binaryPath: 'usr/bin/bsondump', functions: ['os.Open'] } }]);
	const notices = [...result.warnings, ...(result.notices || [])].filter(w => w.type === 'go-functions-absent');
	assert.equal(notices.length, 1);
	assert.equal(notices[0].severity, 'info');
	assert.deepEqual(notices[0].items.map(i => i.id), ['GO-2026-4970 · usr/bin/bsondump (Go 1.21.12)']);
	assert.match(notices[0].items[0].detail, /^The binary contains none of: os\.OpenInRoot, os\.Root\.Create, .*os\.rootOpenFileNolog\.$/);
});
