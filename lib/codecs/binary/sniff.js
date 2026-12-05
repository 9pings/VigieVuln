/**
 * lib/codecs/binary/sniff.js — file-type confirmation for the binary codec.
 *
 * ELF is identified by magic irrespective of filename. PE and Mach-O retain
 * extension and magic confirmation, avoiding ambiguous signatures.
 *
 * @author: N.BRAUN
 * @email: pp9ping@gmail.com
 */

// Format detectors are ordered; extensions remain hints for formats whose
// signatures can overlap other file types (notably Mach-O fat binaries).
const detectors = [
 { kind: "pe", matches: b => b[0] === 0x4d && b[1] === 0x5a },
 { kind: "elf", matches: b => b[0] === 0x7f && b[1] === 0x45 && b[2] === 0x4c && b[3] === 0x46 },
 { kind: "zip", matches: b => b[0] === 0x50 && b[1] === 0x4b && b[2] === 0x03 && b[3] === 0x04 },
 { kind: "macho", matches: b => {
   const signatures = [0xfeedface, 0xfeedfacf, 0xcafebabe, 0xcafebabf];
   return signatures.includes(b.readUInt32BE(0)) || signatures.includes(b.readUInt32LE(0));
 } },
];
function sniffKind(buf) {
 if (!buf || buf.length < 4) return null;
 return detectors.find(d => d.matches(buf))?.kind || null;
}

const EXT_PE = /\.(dll|exe)$/i;
const EXT_MACHO = /\.dylib$/i;
const EXT_ELF = /\.so(\.\d+)*$/i;   // .so, .so.1, .so.1.2.3

function extKind(name) {
	if (EXT_PE.test(name)) return "pe";
	if (EXT_MACHO.test(name)) return "macho";
	if (EXT_ELF.test(name)) return "elf";
	return null;
}

// Extensions that announce content which is never a native executable. An executable
// under one of them is named for something it is not. Unknown or neutral extensions
// (.bin, .dat, .node, .bare, none…) announce nothing and are left alone.
const ANNOUNCED = {
	image: "png jpg jpeg jpe gif bmp ico cur webp svg tif tiff avif heic psd",
	font: "woff woff2 ttf otf eot",
	document: "pdf doc docx xls xlsx ppt pptx odt ods odp rtf epub",
	media: "mp3 mp4 m4a m4v wav ogg oga ogv flac avi mov mkv webm",
	text: "txt md markdown rst log csv tsv json json5 jsonl ndjson xml yml yaml toml ini cfg conf properties env lock map po pot html htm xhtml css scss sass less",
	source: "js mjs cjs jsx ts tsx py rb php pl pm lua java kt kts scala groovy go rs c h cc cpp cxx hpp cs vb fs swift m mm sql r sh bash zsh fish ps1 psm1 bat cmd vbs gradle tf vue svelte",
	archive: "zip jar war ear gz tgz bz2 xz zst tar 7z rar",
	certificate: "pem crt cer key csr pub",
};
const ANNOUNCED_BY_EXT = new Map(Object.entries(ANNOUNCED).flatMap(([family, list]) => list.split(" ").map(ext => [ext, family])));

/** What the extension of `name` says the file is, when that is not an executable: { extension, family } or null. */
function announcedContent(name) {
	const m = /\.([A-Za-z0-9]+)$/.exec(String(name || ""));
	const extension = m ? m[1].toLowerCase() : "";
	const family = ANNOUNCED_BY_EXT.get(extension);
	return family ? { extension, family } : null;
}

/**
 * Confirm a native executable from its header, beyond the leading magic: required
 * before a file named for other content is reported as one. `read(position, length)`
 * returns the bytes available there (possibly fewer). Returns "elf", "pe", "macho" or null.
 *  - ELF: magic, a valid class, byte order and version, then a program or shared
 *    library (ET_EXEC, ET_DYN) built for a real machine. Guile object files (`.go`) are
 *    ELF containers for machine "none" and are not executables.
 *  - PE: "MZ", then the "PE\0\0" signature where the header says it is ("MZ" alone
 *    also starts ordinary text).
 *  - Mach-O: a thin image magic and a known file type. The fat magic 0xCAFEBABE is
 *    shared with Java class files and is not accepted here.
 */
function confirmExecutable(read) {
	const head = read(0, 64);
	if (!head || head.length < 16) return null;
	if (head[0] === 0x7f && head[1] === 0x45 && head[2] === 0x4c && head[3] === 0x46) {
		if (!(head[4] === 1 || head[4] === 2) || !(head[5] === 1 || head[5] === 2) || head[6] !== 1 || head.length < 20) return null;
		const u16 = at => head[5] === 1 ? head.readUInt16LE(at) : head.readUInt16BE(at);
		const type = u16(16), machine = u16(18);
		return (type === 2 || type === 3) && machine !== 0 ? "elf" : null;
	}
	if (head[0] === 0x4d && head[1] === 0x5a) {
		if (head.length < 64) return null;
		const at = head.readUInt32LE(0x3c);
		if (at < 4) return null;
		const signature = read(at, 4);
		return signature && signature.length === 4 && signature.readUInt32LE(0) === 0x00004550 ? "pe" : null;
	}
	const be = head.readUInt32BE(0), le = head.readUInt32LE(0);
	const thin = [0xfeedface, 0xfeedfacf];
	if (thin.includes(be) || thin.includes(le)) {
		const fileType = thin.includes(be) ? head.readUInt32BE(12) : head.readUInt32LE(12);
		return fileType >= 1 && fileType <= 12 ? "macho" : null;
	}
	return null;
}

/** `read(position, length)` over an open file descriptor, for confirmExecutable. */
function fdReader(fd) {
	const fs = require("fs");
	return (position, length) => {
		const buf = Buffer.alloc(length);
		return buf.subarray(0, fs.readSync(fd, buf, 0, length, position));
	};
}

module.exports = { sniffKind, extKind, detectors, announcedContent, confirmExecutable, fdReader };
