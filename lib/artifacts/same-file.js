'use strict';
const fs = require('node:fs');

/**
 * Whether two paths are the same existing file (hard links and links included). The identifiers are read as BigInt:
 * an NTFS file identifier has 64 bits, and two neighbouring files share the same one once rounded to a number.
 */
function sameExistingFile(a, b) {
	const options = { bigint: true, throwIfNoEntry: false };
	const left = fs.statSync(a, options), right = left && fs.statSync(b, options);
	return !!right && left.dev === right.dev && left.ino === right.ino;
}

module.exports = { sameExistingFile };
