'use strict';
const { requestKey } = require('../common');
function indexPath(name) {
	if (typeof name !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/.test(name)) throw new Error('invalid Cargo crate name');
	name = name.toLowerCase();
	return name.length < 3 ? `${name.length}/${name}` : name.length === 3 ? `3/${name[0]}/${name}` : `${name.slice(0, 2)}/${name.slice(2, 4)}/${name}`;
}
module.exports = {
	id: 'cargo', ttlMs: 4 * 3600 * 1000,
	key(type, params, scope) { return requestKey('cargo', type, { name: params.name.toLowerCase() }, scope); },
	build(operation, params) {
		if (operation !== 'crate-index') throw new Error('invalid Cargo operation');
		return { url: `https://index.crates.io/${indexPath(params?.name)}` };
	},
	indexPath,
};
