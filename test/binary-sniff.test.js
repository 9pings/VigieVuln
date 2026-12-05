const { test } = require("node:test");
const assert = require("node:assert");
const { sniffKind, extKind } = require("../lib/codecs/binary/sniff");

test("sniffKind detects PE / ELF / Mach-O / ZIP from leading bytes", () => {
	assert.equal(sniffKind(Buffer.from([0x4d, 0x5a, 0x90, 0x00])), "pe");          // "MZ"
	assert.equal(sniffKind(Buffer.from([0x7f, 0x45, 0x4c, 0x46])), "elf");          // \x7FELF
	assert.equal(sniffKind(Buffer.from([0xce, 0xfa, 0xed, 0xfe])), "macho");        // 0xFEEDFACE LE
	assert.equal(sniffKind(Buffer.from([0xcf, 0xfa, 0xed, 0xfe])), "macho");        // 0xFEEDFACF LE
	assert.equal(sniffKind(Buffer.from([0xca, 0xfe, 0xba, 0xbe])), "macho");        // fat 0xCAFEBABE
	assert.equal(sniffKind(Buffer.from([0x50, 0x4b, 0x03, 0x04])), "zip");          // "PK\x03\x04"
});

test("sniffKind returns null for non-binary content (PNG, text)", () => {
	assert.equal(sniffKind(Buffer.from([0x89, 0x50, 0x4e, 0x47])), null);           // PNG
	assert.equal(sniffKind(Buffer.from("hello world")), null);
	assert.equal(sniffKind(Buffer.alloc(0)), null);
});

test("extKind maps allowlisted extensions, rejects assets", () => {
	assert.equal(extKind("user32.dll"), "pe");
	assert.equal(extKind("app.exe"), "pe");
	assert.equal(extKind("libssl.so"), "elf");
	assert.equal(extKind("libssl.so.1.1"), "elf");   // versioned soname
	assert.equal(extKind("libfoo.dylib"), "macho");
	assert.equal(extKind("logo.png"), null);
	assert.equal(extKind("font.ttf"), null);
	assert.equal(extKind("notes.txt"), null);
});

const { announcedContent, confirmExecutable } = require("../lib/codecs/binary/sniff");
const reader = buf => (position, length) => buf.subarray(position, position + length);

test("announcedContent names what an extension says the file is, only when that is not an executable", () => {
	assert.deepEqual(announcedContent("logo.PNG"), { extension: "png", family: "image" });
	assert.deepEqual(announcedContent("/srv/app/notes.txt"), { extension: "txt", family: "text" });
	assert.deepEqual(announcedContent("build.sh"), { extension: "sh", family: "source" });
	assert.deepEqual(announcedContent("backup.tar.gz"), { extension: "gz", family: "archive" });
	// Executable, neutral and unknown extensions announce nothing.
	for (const name of ["app.exe", "user32.dll", "libz.so.1", "addon.node", "addon.bare", "firmware.bin", "store.dat", "busybox", "python3.11", ""])
		assert.equal(announcedContent(name), null, name);
});

test("confirmExecutable requires a coherent header, not only the leading magic", () => {
	const elf = Buffer.alloc(64); Buffer.from([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1]).copy(elf); elf.writeUInt16LE(3, 16); elf.writeUInt16LE(0x3e, 18);
	assert.equal(confirmExecutable(reader(elf)), "elf");
	const bigEndian = Buffer.alloc(64); Buffer.from([0x7f, 0x45, 0x4c, 0x46, 1, 2, 1]).copy(bigEndian); bigEndian.writeUInt16BE(2, 16); bigEndian.writeUInt16BE(0x14, 18);
	assert.equal(confirmExecutable(reader(bigEndian)), "elf");
	// A Guile object file (module.go) is an ELF container for machine "none".
	const guile = Buffer.from(elf); guile[7] = 0xff; guile.writeUInt16LE(0, 18);
	assert.equal(confirmExecutable(reader(guile)), null, "no machine: not an executable");
	const relocatable = Buffer.from(elf); relocatable.writeUInt16LE(1, 16);
	assert.equal(confirmExecutable(reader(relocatable)), null, "an object file is not a program or a library");
	const elfBadIdent = Buffer.concat([Buffer.from([0x7f, 0x45, 0x4c, 0x46]), Buffer.alloc(60)]);
	assert.equal(confirmExecutable(reader(elfBadIdent)), null, "magic followed by an invalid class");

	const pe = Buffer.alloc(256); pe.write("MZ"); pe.writeUInt32LE(0x80, 0x3c); pe.write("PE\0\0", 0x80, "latin1");
	assert.equal(confirmExecutable(reader(pe)), "pe");
	const text = Buffer.from("MZ is how this ordinary sentence starts, and it runs on well past the sixty-four bytes of a DOS header.");
	assert.equal(confirmExecutable(reader(text)), null, "text that happens to start with MZ");
	const truncated = Buffer.alloc(256); truncated.write("MZ"); truncated.writeUInt32LE(0x4000, 0x3c);
	assert.equal(confirmExecutable(reader(truncated)), null, "the PE signature lies beyond the file");

	const macho = Buffer.alloc(32); macho.writeUInt32LE(0xfeedfacf, 0); macho.writeUInt32LE(2, 12);
	assert.equal(confirmExecutable(reader(macho)), "macho");
	const javaClass = Buffer.alloc(32); javaClass.writeUInt32BE(0xcafebabe, 0); javaClass.writeUInt32BE(2, 12);
	assert.equal(confirmExecutable(reader(javaClass)), null, "0xCAFEBABE is also a Java class file");
	assert.equal(confirmExecutable(reader(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 13, 0x49, 0x48, 0x44, 0x52]))), null);
	assert.equal(confirmExecutable(reader(Buffer.alloc(0))), null);
});
