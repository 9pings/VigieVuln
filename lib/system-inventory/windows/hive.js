'use strict';
// Windows registry hive files, read with hivex (Red Hat, LGPL-2.1-only) compiled to
// WebAssembly: lib/system-inventory/windows/hivex/, rebuilt by scripts/build-hivex-wasm.sh.
// A hive is untrusted data. hivex validates every block it follows, and it runs inside
// the WebAssembly sandbox, without a filesystem. Nothing of the inspected system runs.
const fs = require('node:fs');
const path = require('node:path');

const DEFAULT_MAX_HIVE_BYTES = 1024 ** 3;
// A hive is untrusted: one key cannot make the reader list or copy without bound.
const DEFAULT_MAX_KEY_ENTRIES = 1024 ** 2, DEFAULT_MAX_VALUE_BYTES = 16 * 1024 ** 2;
const TYPES = { 0: 'REG_NONE', 1: 'REG_SZ', 2: 'REG_EXPAND_SZ', 3: 'REG_BINARY', 4: 'REG_DWORD', 5: 'REG_DWORD_BIG_ENDIAN', 6: 'REG_LINK', 7: 'REG_MULTI_SZ', 11: 'REG_QWORD' };
// Layer semantics of a key node in a differencing hive (regf 1.6, "layered keys").
const LAYER = { MERGE: 0, TOMBSTONE: 1, SUPERSEDE_LOCAL: 2, SUPERSEDE_TREE: 3 };

const text = data => { const s = data.toString('utf16le'), end = s.indexOf('\0'); return end < 0 ? s : s.slice(0, end); };
function decode(type, data) {
	if (type === 1 || type === 2) return text(data);
	if (type === 4) return data.length >= 4 ? data.readUInt32LE(0) : null;
	if (type === 5) return data.length >= 4 ? data.readUInt32BE(0) : null;
	if (type === 11) { if (data.length < 8) return null; const n = data.readBigUInt64LE(0); return n <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(n) : n.toString(); }
	if (type === 7) return data.toString('utf16le').split('\0').filter(Boolean);
	return data;
}

/** One WebAssembly instance; its memory is released with it. Open the hives of one registry in it, then drop it. */
async function createHiveReader(options = {}) {
	const maxBytes = options.maxHiveBytes ?? DEFAULT_MAX_HIVE_BYTES;
	if (!Number.isSafeInteger(maxBytes) || maxBytes < 4096 || maxBytes > DEFAULT_MAX_HIVE_BYTES) throw Error('invalid registry hive byte limit');
	const maxEntries = options.maxRegistryKeyEntries ?? DEFAULT_MAX_KEY_ENTRIES, maxValueBytes = options.maxRegistryValueBytes ?? DEFAULT_MAX_VALUE_BYTES;
	if (!Number.isSafeInteger(maxEntries) || maxEntries < 1 || !Number.isSafeInteger(maxValueBytes) || maxValueBytes < 1) throw Error('invalid registry key or value limit');
	const wasm = process.versions.bun ? (await import('./hivex/hivex-wasm.mjs')).default : path.join(__dirname, 'hivex', 'hivex.wasm');
	const M = await require('./hivex/hivex.js')({ wasmBinary: fs.readFileSync(wasm), print() {}, printErr() {} });
	const scratch = M._malloc(8);
	// A zero-terminated array of handles allocated by hivex.
	const handles = (pointer, what) => {
		if (!pointer) throw Error(`unreadable registry ${what}`);
		const out = [];
		for (let i = pointer >>> 2; M.HEAPU32[i]; i++) { if (out.length === maxEntries) { M._free(pointer); throw Error(`registry ${what} exceeds entry limit`); } out.push(M.HEAPU32[i]); }
		M._free(pointer); return out;
	};
	const string = (pointer, what) => { if (!pointer) throw Error(`unreadable registry ${what}`); const s = M.UTF8ToString(pointer); M._free(pointer); return s; };

	function open(file) {
		const size = fs.statSync(file).size;
		if (size > maxBytes) throw Error(`registry hive exceeds byte limit: ${size} bytes`);
		const bytes = fs.readFileSync(file);
		if (bytes.length < 4096 + 32 || bytes.toString('latin1', 0, 4) !== 'regf') throw Error('not a registry hive file');
		const base = M._malloc(bytes.length);
		if (!base) throw Error('not enough memory to read the registry hive');
		M.HEAPU8.set(bytes, base);
		// hivex keeps reading from this buffer: it stays allocated until close().
		let handle = M._hivex_open_memory(base, bytes.length, 0);
		if (!handle) { M._free(base); throw Error('not a readable registry hive'); }
		const closed = () => { if (!handle) throw Error('registry hive is closed'); };
		// A handle is the file offset of its cell: 4 bytes of cell size, then the record.
		const u8 = (cell, offset) => M.HEAPU8[base + cell + 4 + offset];
		const u16 = (cell, offset) => u8(cell, offset) | u8(cell, offset + 1) << 8;
		const u32 = (cell, offset) => (u16(cell, offset) | u16(cell, offset + 2) << 16) >>> 0;
		const names = new Map();
		const hive = {
			format: { major: bytes.readUInt32LE(0x14), minor: bytes.readUInt32LE(0x18) },
			// The two sequence numbers differ when changes are still in the transaction log.
			dirty: bytes.readUInt32LE(4) !== bytes.readUInt32LE(8),
			root() { closed(); const node = M._hivex_root(handle); if (!node) throw Error('registry hive has no root key'); return node; },
			name(node) { closed(); return string(M._hivex_node_name(handle, node), 'key name'); },
			children(node) { closed(); return handles(M._hivex_node_children(handle, node), 'subkey list'); },
			/** The subkey of that name, case-insensitively as in Windows; 0 when there is none. */
			child(node, name) {
				let index = names.get(node);
				if (!index) { index = new Map(); for (const child of hive.children(node)) index.set(hive.name(child).toLowerCase(), child); names.set(node, index); }
				return index.get(String(name).toLowerCase()) || 0;
			},
			layerSemantics(node) { closed(); return u8(node, 13) & 3; },
			/** The values of a key: { name, type, size, data, value }; data and value are read when asked for, while the hive is open. */
			values(node) {
				closed();
				return handles(M._hivex_node_values(handle, node), 'value list').map(value => {
					const name = string(M._hivex_value_key(handle, value), 'value name');
					// A tombstone value deletes the value of a lower layer; it has no data.
					if (u16(value, 0x10) & 2) return { name, tombstone: true };
					// The value record gives the type and the size without reading the data.
					const type = u32(value, 0x0c), size = u32(value, 4) & 0x7fffffff; let data;
					const read = () => {
						closed();
						if (size > maxValueBytes) throw Error(`registry value exceeds byte limit: ${name}`);
						const pointer = M._hivex_value_value(handle, value, scratch, scratch + 4);
						if (!pointer) throw Error(`unreadable registry value: ${name}`);
						const length = M.HEAPU32[(scratch + 4) >>> 2], copy = Buffer.from(M.HEAPU8.subarray(pointer, pointer + Math.min(length, maxValueBytes))); M._free(pointer);
						return copy;
					};
					return { name, type: TYPES[type] || `REG_${type}`, size, get data() { return data ??= read(); }, get value() { return decode(type, this.data); } };
				});
			},
			close() { if (handle) { M._hivex_close(handle); M._free(base); handle = 0; names.clear(); } },
		};
		return hive;
	}
	return { open };
}

module.exports = { createHiveReader, LAYER, DEFAULT_MAX_HIVE_BYTES };
