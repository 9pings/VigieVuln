'use strict';
const C = require('./cargo/collect');
module.exports = {
	id: 'cargo', label: 'Rust (Cargo)', osvEcosystem: 'crates.io',
	manifestNames: ['Cargo.toml', 'Cargo.lock'],
	lockNames: C.LOCK_NAMES,
	detect(dir) { return C.findCargoFiles(dir).length > 0; },
	collect: C.collect,
	coordKey(d) { return d.coordKey || `cargo:${d.name}`; },
	formatCoord(d) { return d.version ? `${d.name}@${d.version}` : d.name; },
	osvPackageName(d) { return d.cargoSource != null && !require('./cargo/parse').isPublicSource(d.cargoSource) ? null : d.name; },
	checkRegistry(deps, opts) { return require('./cargo/registry').checkCargoRegistryDeps(deps, opts); },
	resolveEolProduct() { return null; },
	recipe: require('./recipes').cargo,
	nativeScanners: [],
};
