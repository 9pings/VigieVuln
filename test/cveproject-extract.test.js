"use strict";
const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs"), os = require("node:os"), path = require("node:path");
const { zipSync } = require("fflate");
const { extractZip } = require("../lib/providers/cveproject/extract");

function workspace(t) {
	const root = fs.mkdtempSync(path.join(os.tmpdir(), "vv-cve-zip-"));
	t.after(() => fs.rmSync(root, { recursive: true, force: true }));
	return root;
}
function archive(root, entries, options) {
	const file = path.join(root, "input.zip");
	fs.writeFileSync(file, zipSync(entries, options));
	return file;
}

test("extracts nested directories and a wrapped ZIP with identical file bytes", async t => {
	const root = workspace(t), files = { "cves/": new Uint8Array(), "cves/2021/CVE-2021-44228.json": Buffer.from('{"id":"CVE-2021-44228"}'), "README": Buffer.from("hello") };
	const zip = archive(root, { "all.zip": zipSync(files) });
	const output = path.join(root, "out"), result = await extractZip(zip, output);
	assert.equal(result.entries, 4);
	assert.deepEqual(fs.readFileSync(path.join(output, "cves/2021/CVE-2021-44228.json")), files["cves/2021/CVE-2021-44228.json"]);
	assert.deepEqual(fs.readFileSync(path.join(output, "README")), files.README);
	assert.deepEqual(fs.readdirSync(output).sort(), ["README", "cves"]);
});

for (const name of ["../escape", "/absolute", "C:/drive", "cves/../../escape", "cves\\escape", "cves/file:stream", "cves/NUL", "cves/file. "]) {
	test(`rejects unsafe ZIP path ${name}`, async t => {
		const root = workspace(t), zip = archive(root, { [name]: Buffer.from("bad") });
		await assert.rejects(extractZip(zip, path.join(root, "out")), /Unsafe ZIP path/);
		assert.equal(fs.existsSync(path.join(root, "escape")), false);
	});
}

test("rejects symlinks, special files and Unix link extensions", async t => {
	for (const attrs of [0xa1ff0000, 0x11ff0000]) {
		const root = workspace(t), zip = archive(root, { link: [Buffer.from("target"), { os: 3, attrs }] });
		await assert.rejects(extractZip(zip, path.join(root, "out")), /links and special/);
	}
	const root = workspace(t), zip = archive(root, { link: [Buffer.from("target"), { extra: { 0x000d: new Uint8Array(16) } }] });
	await assert.rejects(extractZip(zip, path.join(root, "out")), /link extension/);
});

test("honours DOS directory attributes without requiring a trailing slash", async t => {
	const root = workspace(t), zip = archive(root, {
		empty: [new Uint8Array(), { os: 0, attrs: 0x10 }],
		parent: [new Uint8Array(), { os: 0, attrs: 0x10 }],
		"parent/record": Buffer.from("content"),
	});
	await extractZip(zip, path.join(root, "out"));
	assert.ok(fs.statSync(path.join(root, "out/empty")).isDirectory());
	assert.equal(fs.readFileSync(path.join(root, "out/parent/record"), "utf8"), "content");
});

test("does not interpret external attribute 0x400 as a link", async t => {
	const root = workspace(t), zip = archive(root, { record: [Buffer.from("content"), { os: 0, attrs: 0x400 }] });
	await extractZip(zip, path.join(root, "out"));
	assert.equal(fs.readFileSync(path.join(root, "out/record"), "utf8"), "content");
});

test("enforces entry, file, aggregate and compressed limits including nested ZIPs", async t => {
	for (const [limits, expected] of [
		[{ maxEntries: 1 }, /entry count/], [{ maxFileBytes: 10 }, /entry size/],
		[{ maxBytes: 30 }, /total size/], [{ maxZipBytes: 10 }, /compressed size/],
	]) {
		const root = workspace(t), zip = archive(root, { a: Buffer.alloc(20), b: Buffer.alloc(20) });
		await assert.rejects(extractZip(zip, path.join(root, "out"), { limits }), expected);
	}
	const root = workspace(t), zip = archive(root, { "inner.zip": zipSync({ a: Buffer.alloc(20) }) });
	await assert.rejects(extractZip(zip, path.join(root, "out"), { limits: { maxEntries: 1 } }), /entry count/);
});

test("rejects truncated archives, mismatched headers, CRC errors and understated sizes", async t => {
	for (const corrupt of [
		b => b.subarray(0, b.length - 1), b => b.subarray(0, 40),
		b => { b[30] ^= 1; return b; },
		b => { b[b.indexOf(Buffer.from([0x50, 0x4b, 1, 2])) + 16] ^= 1; return b; },
		b => { b.writeUInt32LE(1, b.indexOf(Buffer.from([0x50, 0x4b, 1, 2])) + 24); return b; },
	]) {
		const root = workspace(t), zip = path.join(root, "input.zip");
		fs.writeFileSync(zip, corrupt(Buffer.from(zipSync({ record: Buffer.alloc(50000, 65) }))));
		await assert.rejects(extractZip(zip, path.join(root, "out")), /ZIP|unexpected EOF/);
	}
});

test("reads ZIP64 end records and per-entry sizes without loading the directory", async t => {
	const root = workspace(t), original = Buffer.from(zipSync({ a: Buffer.from("zip64") }));
	const cd = original.indexOf(Buffer.from([0x50, 0x4b, 1, 2])), end = original.length - 22;
	const central = Buffer.from(original.subarray(cd, end)), extra = Buffer.alloc(28);
	extra.writeUInt16LE(1); extra.writeUInt16LE(24, 2);
	extra.writeBigUInt64LE(5n, 4); extra.writeBigUInt64LE(BigInt(central.readUInt32LE(20)), 12); extra.writeBigUInt64LE(0n, 20);
	central.writeUInt16LE(28, 30); central.writeUInt32LE(0xffffffff, 20); central.writeUInt32LE(0xffffffff, 24); central.writeUInt32LE(0xffffffff, 42);
	const record = Buffer.alloc(56), locator = Buffer.alloc(20), eocd = Buffer.from(original.subarray(end));
	record.writeUInt32LE(0x06064b50); record.writeBigUInt64LE(44n, 4);
	record.writeBigUInt64LE(1n, 24); record.writeBigUInt64LE(1n, 32);
	record.writeBigUInt64LE(BigInt(central.length + extra.length), 40); record.writeBigUInt64LE(BigInt(cd), 48);
	locator.writeUInt32LE(0x07064b50); locator.writeBigUInt64LE(BigInt(end + extra.length), 8); locator.writeUInt32LE(1, 16);
	eocd.writeUInt16LE(65535, 8); eocd.writeUInt16LE(65535, 10); eocd.writeUInt32LE(0xffffffff, 12); eocd.writeUInt32LE(0xffffffff, 16);
	const zip = path.join(root, "input.zip");
	const contents = Buffer.concat([original.subarray(0, cd), central, extra, record, locator, eocd]);
	for (const prefix of [0, 100]) {
		fs.writeFileSync(zip, Buffer.concat([Buffer.alloc(prefix), contents]));
		const output = path.join(root, `out-${prefix}`);
		await extractZip(zip, output);
		assert.equal(fs.readFileSync(path.join(output, "a"), "utf8"), "zip64");
	}
});

for (const [label, prefix, gap, suffix, adjusted] of [
	["trailing data", 0, 0, 70000, false],
	["prepended stub", 100, 0, 0, false],
	["stub with adjusted offsets", 100, 0, 0, true],
	["data after central directory", 0, 100, 0, false],
	["stub and data around end record", 100, 100, 70000, false],
]) {
	test(`extracts ZIP with ${label}`, async t => {
		const root = workspace(t), original = Buffer.from(zipSync({ record: Buffer.from("content"), second: Buffer.from("more") }));
		const end = original.length - 22, central = original.readUInt32LE(end + 16);
		if (adjusted) {
			original.writeUInt32LE(central + prefix, end + 16);
			original.writeUInt32LE(prefix, central + 42);
			const second = central + 46 + original.readUInt16LE(central + 28);
			original.writeUInt32LE(original.readUInt32LE(second + 42) + prefix, second + 42);
		}
		const zip = path.join(root, "input.zip");
		fs.writeFileSync(zip, Buffer.concat([Buffer.alloc(prefix), original.subarray(0, end), Buffer.alloc(gap), original.subarray(end), Buffer.alloc(suffix)]));
		await extractZip(zip, path.join(root, "out"));
		assert.equal(fs.readFileSync(path.join(root, "out/record"), "utf8"), "content");
		assert.equal(fs.readFileSync(path.join(root, "out/second"), "utf8"), "more");
	});
}

test("extracts exactly 65535 entries without ZIP64 records", async t => {
	const root = workspace(t), original = Buffer.from(zipSync({ "empty/": new Uint8Array() }));
	const end = original.length - 22, central = original.readUInt32LE(end + 16);
	const record = original.subarray(central, end), eocd = Buffer.from(original.subarray(end));
	eocd.writeUInt16LE(65535, 8); eocd.writeUInt16LE(65535, 10);
	eocd.writeUInt32LE(record.length * 65535, 12);
	// Repeated directory entries are valid and avoid creating 65535 test files.
	const zip = path.join(root, "input.zip");
	fs.writeFileSync(zip, Buffer.concat([original.subarray(0, central), ...Array(65535).fill(record), eocd]));
	const result = await extractZip(zip, path.join(root, "out"));
	assert.equal(result.entries, 65535);
	assert.ok(fs.statSync(path.join(root, "out/empty")).isDirectory());
});

test("decodes CP437 filenames when the UTF-8 flag is unset", async t => {
	const root = workspace(t), original = Buffer.from(zipSync({ "cafX.json": Buffer.from("content") }));
	const central = original.readUInt32LE(original.length - 6);
	original[33] = 0x82; original[central + 49] = 0x82;
	const zip = path.join(root, "input.zip"); fs.writeFileSync(zip, original);
	await extractZip(zip, path.join(root, "out"));
	assert.equal(fs.readFileSync(path.join(root, "out/café.json"), "utf8"), "content");
});
