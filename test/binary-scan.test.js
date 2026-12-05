const { test } = require("node:test");
const assert = require("node:assert");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { scanBinaries } = require("../lib/codecs/binary/scan");

function tmpTree() {
	const root = fs.mkdtempSync(path.join(os.tmpdir(), "fad-bin-"));
	// real ELF .so (magic + padding)
	fs.writeFileSync(path.join(root, "libssl.so.1.1"), Buffer.concat([Buffer.from([0x7f, 0x45, 0x4c, 0x46]), Buffer.alloc(60)]));
	// real PE .dll
	fs.writeFileSync(path.join(root, "user32.dll"), Buffer.concat([Buffer.from([0x4d, 0x5a]), Buffer.alloc(62)]));
	// PNG renamed .so → must be REJECTED (magic mismatch)
	fs.writeFileSync(path.join(root, "spoof.so"), Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47]), Buffer.alloc(60)]));
	// genuine image → rejected (extension not allowlisted)
	fs.writeFileSync(path.join(root, "logo.png"), Buffer.from([0x89, 0x50, 0x4e, 0x47]));
	// nested + a skip dir
	fs.mkdirSync(path.join(root, "node_modules"));
	fs.writeFileSync(path.join(root, "node_modules", "ignored.dll"), Buffer.from([0x4d, 0x5a, 0x00, 0x00]));
	fs.mkdirSync(path.join(root, "sub"));
	fs.writeFileSync(path.join(root, "sub", "libz.so"), Buffer.concat([Buffer.from([0x7f, 0x45, 0x4c, 0x46]), Buffer.alloc(60)]));
	return root;
}

test("scanBinaries finds only magic-confirmed binaries, skips assets + skip-dirs", () => {
	const root = tmpTree();
	const out = scanBinaries(root).sort((a, b) => a.path.localeCompare(b.path));
	const names = out.map(r => path.basename(r.path)).sort();
	assert.deepEqual(names, ["libssl.so.1.1", "libz.so", "user32.dll"]);   // no spoof.so, no logo.png, no node_modules
});

test("scanBinaries records kind, size, hashes, declaredName", () => {
	const root = tmpTree();
	const dll = scanBinaries(root).find(r => path.basename(r.path) === "user32.dll");
	assert.equal(dll.kind, "pe");
	assert.equal(dll.size, 64);
	assert.match(dll.sha1, /^[0-9a-f]{40}$/);
	assert.match(dll.sha256, /^[0-9a-f]{64}$/);
	assert.equal(dll.declaredName, "user32.dll");
});

test('source binary collection excludes Python environments, with an explicit override for system/image inventory',t=>{
	const root=fs.mkdtempSync(path.join(os.tmpdir(),'vv-binary-env-'));
	t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
	const binary=Buffer.concat([Buffer.from([0x7f,0x45,0x4c,0x46]),Buffer.alloc(60)]);
	const excluded=['.venv','venv','.tox','site-packages','__pycache__','.mypy_cache'];
	for(const dir of [...excluded,'committed']){
		fs.mkdirSync(path.join(root,'nested',dir),{recursive:true});
		fs.writeFileSync(path.join(root,'nested',dir,'library.so'),binary);
	}
	const progress=[];
	assert.deepEqual(scanBinaries(root,{onProgress:p=>progress.push(p)}).map(r=>path.relative(root,r.path).split(path.sep).join('/')),['nested/committed/library.so']);
	assert.equal(progress.length,1);
	assert.equal(scanBinaries(root,{defaultExcludes:false}).length,excluded.length+1);
	assert.equal(scanBinaries(path.join(root,'nested','.venv')).length,1,'an explicitly selected scan root is still scanned');
});

test('ELF core dumps are rejected by type, independently of name and endianness',t=>{
	const root=fs.mkdtempSync(path.join(os.tmpdir(),'vv-binary-core-'));
	t.after(()=>fs.rmSync(root,{recursive:true,force:true}));
	for(const [name,endian,type] of [['core.64',1,4],['innocent.so',2,4],['library.so',1,3],['program',2,2]]){
		const bytes=Buffer.alloc(64);Buffer.from([127,69,76,70,2,endian,1]).copy(bytes);
		if(endian===1)bytes.writeUInt16LE(type,16);else bytes.writeUInt16BE(type,16);
		fs.writeFileSync(path.join(root,name),bytes);
	}
	assert.deepEqual(scanBinaries(root).map(r=>path.basename(r.path)).sort(),['library.so','program']);
	fs.rmSync(path.join(root,'library.so'));fs.rmSync(path.join(root,'program'));
	assert.deepEqual(scanBinaries(root,{detectOnly:true}),[]);
});

test('an executable under a name that announces other content is kept and marked; ordinary files are not', async t => {
	const root = fs.mkdtempSync(path.join(os.tmpdir(), 'vv-binary-mismatch-'));
	t.after(() => fs.rmSync(root, { recursive: true, force: true }));
	const elf = Buffer.alloc(64); Buffer.from([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1]).copy(elf); elf.writeUInt16LE(3, 16); elf.writeUInt16LE(0x3e, 18);
	const guile = Buffer.from(elf); guile[7] = 0xff; guile.writeUInt16LE(0, 18);   // Guile object file: ELF container, machine "none"
	const pe = Buffer.alloc(256); pe.write('MZ'); pe.writeUInt32LE(0x80, 0x3c); pe.write('PE\0\0', 0x80, 'latin1');
	const macho = Buffer.alloc(64); macho.writeUInt32LE(0xfeedfacf, 0); macho.writeUInt32LE(2, 12);
	const javaClass = Buffer.alloc(64); javaClass.writeUInt32BE(0xcafebabe, 0); javaClass.writeUInt32BE(2, 12);
	const files = {
		'logo.png': elf, 'readme.txt': pe, 'theme.css': macho,          // marked
		'program': elf, 'addon.bare': elf, 'tool.exe': pe,               // executables under their own or a neutral name
		'addon.node': pe,                                                // PE under a neutral name: left alone, as before
		'module.go': guile,                                              // listed as ELF, as before, and not marked
		'notes.txt': Buffer.from('MZ is how this ordinary sentence starts, and it runs on well past the sixty-four bytes of a DOS header.'),
		'Main.java': javaClass,                                          // fat Mach-O magic is also a Java class file
		'photo.jpg': Buffer.concat([Buffer.from([0xff, 0xd8, 0xff, 0xe0]), Buffer.alloc(60)]),
	};
	for (const [name, bytes] of Object.entries(files)) fs.writeFileSync(path.join(root, name), bytes);
	const out = new Map(scanBinaries(root).map(r => [path.basename(r.path), r]));
	assert.deepEqual([...out.keys()].sort(), ['addon.bare', 'logo.png', 'module.go', 'program', 'readme.txt', 'theme.css', 'tool.exe']);
	assert.deepEqual(out.get('logo.png').contentMismatch, { extension: 'png', announced: 'image', actual: 'elf' });
	assert.equal(out.get('logo.png').kind, 'elf');
	assert.deepEqual(out.get('readme.txt').contentMismatch, { extension: 'txt', announced: 'text', actual: 'pe' });
	assert.equal(out.get('readme.txt').kind, 'pe');
	assert.match(out.get('readme.txt').sha256, /^[0-9a-f]{64}$/);
	assert.deepEqual(out.get('theme.css').contentMismatch, { extension: 'css', announced: 'text', actual: 'macho' });
	for (const name of ['program', 'addon.bare', 'tool.exe', 'module.go']) assert.equal(out.get(name).contentMismatch, undefined, name);

	// The codec carries the mark to the dependency record and to the unmanaged inventory,
	// and a tree whose only binary is a disguised PE still activates it.
	const codec = require('../lib/codecs/binary.codec');
	const { deps } = await codec.collect(root);
	assert.deepEqual(deps.get(`binary:${path.join(root, 'readme.txt')}`).contentMismatch, { extension: 'txt', announced: 'text', actual: 'pe' });
	const inventory = require('../lib/inventory/unmanaged').buildInventory(deps);
	assert.deepEqual(inventory.slice(0, 3).map(e => path.basename(e.path)), ['logo.png', 'readme.txt', 'theme.css'], 'mismatches come first');
	assert.equal(inventory.find(e => path.basename(e.path) === 'program').contentMismatch, null);
	assert.equal(await codec.detectFile(path.join(root, 'readme.txt')), true);
	assert.equal(await codec.detectFile(path.join(root, 'notes.txt')), false);
	assert.equal(await codec.detectFile(path.join(root, 'Main.java')), false);
	assert.equal(await codec.detectFile(path.join(root, 'addon.node')), false);
});
