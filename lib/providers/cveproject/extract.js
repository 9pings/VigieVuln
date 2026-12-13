"use strict";

const fs = require("node:fs");
const path = require("node:path");
const { Inflate } = require("fflate");

// The real archive holds a few files far larger than a CVE record (its change logs): the per-file ceiling bounds a
// runaway entry, the total bounds the archive. Entries are streamed: none of these sizes is held in memory.
const DEFAULT_LIMITS = Object.freeze({ maxEntries: 5000000, maxFileBytes: 512 * 1024 ** 2,
	maxZipBytes: 4 * 1024 ** 3, maxBytes: 20 * 1024 ** 3 });
const crcTable = Uint32Array.from({ length: 256 }, (_, n) => {
	for (let i = 0; i < 8; i++) n = (n >>> 1) ^ ((n & 1) ? 0xedb88320 : 0);
	return n >>> 0;
});

function uint64(buffer, offset) {
	const value = Number(buffer.readBigUInt64LE(offset));
	if (!Number.isSafeInteger(value)) throw Error("ZIP64 value exceeds safe integer range");
	return value;
}

// Read central records individually: neither the directory nor a list of names
// grows in memory with the archive. Separate readers keep local reads sequential.
function reader(fd, size) {
	const buffer = Buffer.alloc(65557);
	let start = -1, length = 0;
	return (offset, bytes) => {
		if (offset < 0 || bytes > buffer.length || offset + bytes > size) throw Error("Truncated ZIP archive");
		if (offset < start || offset + bytes > start + length) {
			start = offset; length = fs.readSync(fd, buffer, 0, Math.min(buffer.length, size - offset), offset);
		}
		if (offset + bytes > start + length) throw Error("Truncated ZIP archive");
		return buffer.subarray(offset - start, offset - start + bytes);
	};
}

// Search backwards in bounded chunks, including archives with a stub or trailer.
function signature(read, value, last, first = 0) {
	while (last >= first) {
		const start = Math.max(first, last - 65532), buffer = read(start, last - start + 4);
		for (let i = last - start; i >= 0; i--) if (buffer.readUInt32LE(i) === value) return start + i;
		last = start - 1;
	}
	return -1;
}

function matchesDirectory(read, start, bytes, count) {
	const stop = start + bytes;
	for (let n = 0; n < count; n++) {
		if (start + 46 > stop) return false;
		const header = read(start, 46);
		if (header.readUInt32LE(0) !== 0x02014b50) return false;
		start += 46 + header.readUInt16LE(28) + header.readUInt16LE(30) + header.readUInt16LE(32);
	}
	return start === stop;
}

function directory(read, size) {
	let offset = size - 22, end;
	while ((offset = signature(read, 0x06054b50, offset)) >= 0) {
		end = read(offset, 22);
		if (offset + 22 + end.readUInt16LE(20) <= size) break;
		offset--;
	}
	if (offset < 0) throw Error("Truncated ZIP end record");
	if (end.readUInt16LE(4) || end.readUInt16LE(6) || end.readUInt16LE(8) !== end.readUInt16LE(10)) throw Error("Multi-disk ZIP is unsupported");
	let count = end.readUInt16LE(10), bytes = end.readUInt32LE(12), start = end.readUInt32LE(16), stop = offset;
	const hasLocator = offset >= 20 && read(offset - 20, 4).readUInt32LE(0) === 0x07064b50;
	// 65535 is also a valid classic ZIP count when no ZIP64 locator follows it.
	if (hasLocator || bytes === 0xffffffff || start === 0xffffffff) {
		const locator = read(offset - 20, 20);
		if (locator.readUInt32LE(0) !== 0x07064b50 || locator.readUInt32LE(4) || locator.readUInt32LE(16) !== 1) throw Error("Invalid ZIP64 locator");
		stop = uint64(locator, 8);
		if (stop > offset - 76 || read(stop, 4).readUInt32LE(0) !== 0x06064b50) stop = signature(read, 0x06064b50, offset - 76);
		if (stop < 0) throw Error("Invalid ZIP64 directory");
		const record = read(stop, 56);
		if (record.readUInt32LE(0) !== 0x06064b50 || stop + 12 + uint64(record, 4) !== offset - 20 || record.readUInt32LE(16) || record.readUInt32LE(20) || uint64(record, 24) !== uint64(record, 32)) throw Error("Invalid ZIP64 directory");
		count = uint64(record, 32); bytes = uint64(record, 40); start = uint64(record, 48);
	}
	if (!count || bytes < count * 46 || start + bytes > stop) throw Error("Invalid or empty ZIP directory");
	const recordedStart = start;
	if (read(start, 4).readUInt32LE(0) !== 0x02014b50) {
		let last = stop - bytes;
		while ((start = signature(read, 0x02014b50, last, recordedStart)) >= 0) {
			if (matchesDirectory(read, start, bytes, count)) break;
			last = start - 1;
		}
		if (start < 0) throw Error("Invalid ZIP central header");
	}
	// A prepended stub shifts all stored offsets; data after the directory does not.
	return { count, start, stop: start + bytes, prefix: start - recordedStart };
}

function extras(buffer) {
	let zip64;
	for (let i = 0; i < buffer.length;) {
		if (i + 4 > buffer.length) throw Error("Invalid ZIP extra field");
		const id = buffer.readUInt16LE(i), size = buffer.readUInt16LE(i + 2);
		if (i + 4 + size > buffer.length) throw Error("Truncated ZIP extra field");
		// These Unix extensions can encode links. UID/GID and timestamps are safe.
		if (id === 0x000d || id === 0x756e) throw Error("ZIP Unix link extension is unsupported");
		if (id === 1) zip64 = buffer.subarray(i + 4, i + 4 + size);
		i += 4 + size;
	}
	return zip64;
}

const cp437 = "ÇüéâäàåçêëèïîìÄÅÉæÆôöòûùÿÖÜ¢£¥₧ƒáíóúñÑªº¿⌐¬½¼¡«»░▒▓│┤╡╢╖╕╣║╗╝╜╛┐└┴┬├─┼╞╟╚╔╩╦╠═╬╧╨╤╥╙╘╒╓╫╪┘┌█▄▌▐▀αßΓπΣσµτΦΘΩδ∞φε∩≡±≥≤⌠⌡÷≈°∙·√ⁿ²■ ";

function safeName(bytes, flags) {
	const name = flags & 0x800 ? bytes.toString("utf8") : Array.from(bytes, b => b < 128 ? String.fromCharCode(b) : cp437[b - 128]).join("");
	const parts = name.replace(/\/$/, "").split("/");
	if (!name || bytes.length > 4096 || /[\x00-\x1f\\:\ufffd]/.test(name) || parts.length > 256 ||
		parts.some(p => !p || p === "." || p === ".." || /[. ]$/.test(p) || /^(con|prn|aux|nul|com[0-9]|lpt[0-9])(?:\.|$)/i.test(p))) throw Error("Unsafe ZIP path");
	return name;
}

async function extractOnce(zip, dest, state) {
	const fd = fs.openSync(zip, "r");
	try {
		const size = fs.fstatSync(fd).size;
		if (size > state.limits.maxZipBytes) throw Error("ZIP compressed size limit exceeded");
		const read = reader(fd, size), local = reader(fd, size), dir = directory(read, size);
		if (state.entries + dir.count > state.limits.maxEntries) throw Error("ZIP entry count limit exceeded");
		fs.mkdirSync(dest, { mode: 0o700 });
		let cursor = dir.start;
		const input = Buffer.alloc(4096);
		for (let n = 0; n < dir.count; n++) {
			const header = read(cursor, 46);
			if (header.readUInt32LE(0) !== 0x02014b50) throw Error("Invalid ZIP central header");
			const flags = header.readUInt16LE(8), method = header.readUInt16LE(10), crc = header.readUInt32LE(16);
			let compressed = header.readUInt32LE(20), bytes = header.readUInt32LE(24), offset = header.readUInt32LE(42);
			const nameLength = header.readUInt16LE(28), extraLength = header.readUInt16LE(30), commentLength = header.readUInt16LE(32);
			const disk = header.readUInt16LE(34), attributes = header.readUInt32LE(38), type = (attributes >>> 16) & 0xf000;
			if (disk || (flags & ~0x080e) || ![0, 8].includes(method)) throw Error("Unsupported ZIP encryption, disk or compression");
			const nameBytes = Buffer.from(read(cursor + 46, nameLength)), name = safeName(nameBytes, flags);
			const isDir = name.endsWith("/") || !!(attributes & 0x10);
			if (type && type !== (isDir ? 0x4000 : 0x8000)) throw Error("ZIP links and special files are unsupported");
			const extra = extras(read(cursor + 46 + nameLength, extraLength));
			let z = 0;
			const next64 = () => { if (!extra || z + 8 > extra.length) throw Error("Missing ZIP64 extra field"); const v = uint64(extra, z); z += 8; return v; };
			if (bytes === 0xffffffff) bytes = next64();
			if (compressed === 0xffffffff) compressed = next64();
			if (offset === 0xffffffff) offset = next64();
			offset += dir.prefix;
			cursor += 46 + nameLength + extraLength + commentLength;
			if (cursor > dir.stop) throw Error("Truncated ZIP central directory");
			const limit = /\.zip$/i.test(name) ? state.limits.maxZipBytes : state.limits.maxFileBytes;
			if (bytes > limit || (isDir && bytes)) throw Error("ZIP entry size limit exceeded");
			if (state.bytes + bytes > state.limits.maxBytes) throw Error("ZIP total size limit exceeded");
			state.entries++;
			const h = local(offset, 30);
			if (h.readUInt32LE(0) !== 0x04034b50 || h.readUInt16LE(6) !== flags || h.readUInt16LE(8) !== method || h.readUInt16LE(26) !== nameLength) throw Error("ZIP local header mismatch");
			const localExtra = h.readUInt16LE(28);
			if (!local(offset + 30, nameLength).equals(nameBytes)) throw Error("ZIP local path mismatch");
			extras(local(offset + 30 + nameLength, localExtra));
			const start = offset + 30 + nameLength + localExtra;
			if (start + compressed > dir.start) throw Error("Truncated ZIP entry");
			const output = path.join(dest, name);
			fs.mkdirSync(isDir ? output : path.dirname(output), { recursive: true, mode: 0o700 });
			// The destination is newly created and only regular files are opened;
			// exclusive creation rejects duplicates and file/directory collisions.
			const out = isDir ? null : fs.openSync(output, "wx", 0o600);
			let written = 0, checksum = 0xffffffff;
			try {
				const consume = data => {
					written += data.length; state.bytes += data.length;
					if (written > bytes || written > limit || state.bytes > state.limits.maxBytes) throw Error("ZIP inflated size limit exceeded");
					for (let i = 0; i < data.length; i++) checksum = (checksum >>> 8) ^ crcTable[(checksum ^ data[i]) & 255];
					if (out !== null) {
						let pos = 0;
						while (pos < data.length) pos += fs.writeSync(out, data, pos, data.length - pos);
					}
				};
				const inflate = method === 8 ? new Inflate(consume) : null;
				for (let pos = 0; pos < compressed;) {
					const length = Math.min(input.length, compressed - pos);
					if (fs.readSync(fd, input, 0, length, start + pos) !== length) throw Error("Truncated ZIP data");
					pos += length;
					if (inflate) inflate.push(input.subarray(0, length), pos === compressed);
					else consume(input.subarray(0, length));
					if (pos % (4 * 1024 ** 2) === 0) await new Promise(resolve => setImmediate(resolve));
				}
				if (written !== bytes || ((checksum ^ 0xffffffff) >>> 0) !== crc) throw Error("ZIP size or CRC mismatch");
			} finally { if (out !== null) fs.closeSync(out); }
			if (n % 256 === 0) await new Promise(resolve => setImmediate(resolve));
		}
		if (cursor !== dir.stop) throw Error("ZIP entry count mismatch");
	} finally { fs.closeSync(fd); }
}

// The published .zip.zip has one inner ZIP. Limits include every nesting level.
async function extractZip(zip, dest, opts = {}) {
	const limits = { ...DEFAULT_LIMITS, ...opts.limits };
	for (const value of Object.values(limits)) if (!Number.isSafeInteger(value) || value < 1) throw Error("Invalid ZIP limit");
	const state = { limits, entries: 0, bytes: 0 };
	async function unpack(input, output, depth) {
		if (depth > 3) throw Error("zip nesting too deep");
		await extractOnce(input, output, state);
		// Read at most two names, even when the archive has a flat layout.
		const dir = await fs.promises.opendir(output);
		let first, second;
		try { first = await dir.read(); second = await dir.read(); } finally { await dir.close(); }
		if (!second && first?.isFile() && /\.zip$/i.test(first.name)) {
			const nested = path.join(output, first.name), inner = path.join(output, "_inner");
			if (opts.verbose) console.log(`   nested zip found: ${first.name} — extracting…`);
			await unpack(nested, inner, depth + 1);
			await fs.promises.rm(nested);
			for await (const entry of await fs.promises.opendir(inner)) await fs.promises.rename(path.join(inner, entry.name), path.join(output, entry.name));
			await fs.promises.rmdir(inner);
		}
	}
	await unpack(zip, dest, 0);
	return { entries: state.entries, bytes: state.bytes };
}

module.exports = { extractZip, DEFAULT_LIMITS };
