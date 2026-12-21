'use strict';
/**
 * lib/watch/packages.js — the incremental check of a watched host: its package databases only.
 *
 * After a package installation or upgrade, only os-release and the dpkg, APK and RPM databases
 * are read again (lib/system-inventory/collect.js, collectPackageDatabases, through a reader:
 * the local filesystem by default). Their packages replace those of the host target of the last
 * full inventory; binaries, applications, projects and images stay as the last full collection
 * found them, until the next scheduled check collects everything again.
 */
const fs = require('node:fs');

// The package databases a path unit or a package manager hook watches, where they exist.
const PACKAGE_DATABASES = ['/var/lib/dpkg/status', '/lib/apk/db/installed', '/var/lib/rpm/rpmdb.sqlite',
	'/usr/lib/sysimage/rpm/rpmdb.sqlite', '/var/lib/rpm/Packages'];
const MANAGERS = new Set(['dpkg', 'apk', 'rpm']);
const PACKAGE_COLLECTORS = new Set(['os-release', 'dpkg', 'apk', 'rpm', 'system']);

function existingDatabases(reader = require('../system-inventory/collect').localReader('/')) {
	return PACKAGE_DATABASES.filter(file => { try { return reader.stat(file)?.isFile; } catch { return false; } });
}

// Wait until the package databases have not changed for `quietMs`: a package manager writes
// its database several times during one transaction. Gives up waiting after `maxMs`.
async function settle({ quietMs = 60000, maxMs = 15 * 60000, pollMs = 5000, reader, now = Date.now, sleep = ms => new Promise(r => setTimeout(r, ms)) } = {}) {
	const io = reader || require('../system-inventory/collect').localReader('/'), start = now();
	for (;;) {
		const latest = Math.max(0, ...PACKAGE_DATABASES.map(f => { try { return io.stat(f)?.mtimeMs || 0; } catch { return 0; } }));
		if (now() - latest >= quietMs || now() - start >= maxMs) return;
		await sleep(Math.min(pollMs, quietMs));
	}
}

/**
 * targets: the targets of the last full inventory; system: collectPackageDatabases() of the host.
 * → the targets with the host's packages, package coverage and distribution replaced.
 */
function splicePackages(targets, system, { at = new Date().toISOString() } = {}) {
	const { systemDep, coverageRecords } = require('../artifacts/scan');
	const { imageComponentRole, imageComponentSource } = require('../artifacts/component-scope');
	const hosts = targets.filter(t => t.metadata?.acquisition?.kind === 'rootfs-directory');
	if (hosts.length !== 1) throw new Error(`the last inventory has ${hosts.length} host targets; a full check is needed`);
	const host = hosts[0], id = host.id;
	const order = (a, b) => JSON.stringify([a.manager, a.name, a.version, a.architecture, a.manifestPath]).localeCompare(JSON.stringify([b.manager, b.name, b.version, b.architecture, b.manifestPath]));
	const packages = system.packages.map(p => ({ ...p, ...(p.ownedPaths ? { ownedPaths: [...p.ownedPaths].sort() } : {}) })).sort(order);
	const kept = host.deps.filter(d => !(d.ecosystem === 'system' && MANAGERS.has(d.manager)));
	const fresh = packages.map(p => systemDep(p, id, system.distribution));
	for (const dep of fresh) { dep.imageRole = imageComponentRole(dep); dep.imageSource = imageComponentSource(dep); dep.scope = dep.imageRole === 'transitive' ? 'transitive' : 'runtime'; }
	const deps = [...fresh, ...kept];
	const seen = new Set();
	for (const dep of deps) { if (seen.has(dep.coordKey)) throw new Error('duplicate package in the refreshed inventory'); seen.add(dep.coordKey); }
	const warnings = (system.warnings || []).map(w => typeof w === 'string' ? { type: 'dependency-coverage', capability: 'inventory', message: w } : { capability: 'inventory', ...w });
	const known = new Set(host.warnings.map(w => w.message));
	const spliced = { ...host, distribution: system.distribution, packages, deps, componentCount: deps.length,
		// The running kernel is read again with the packages: a reboot since the full collection changes it.
		metadata: { ...(({ runningKernel, ...rest }) => rest)(host.metadata), packagesInventoryAt: at, ...(system.runningKernel ? { runningKernel: system.runningKernel } : {}) },
		coverage: [...coverageRecords(system.coverage, id, 'inventory'), ...host.coverage.filter(c => !(c.capability === 'inventory' && PACKAGE_COLLECTORS.has(c.collector)))],
		warnings: [...host.warnings, ...warnings.filter(w => !known.has(w.message))] };
	return targets.map(t => t === host ? spliced : t);
}

// Reads the package databases of this host and writes the refreshed inventory beside the last one.
// It keeps the date of the full collection (generatedAt): binaries, applications and images are
// as old as that; the refresh is dated on the host target (metadata.packagesInventoryAt).
async function refreshHostInventory(lastInventory, output, { reader, openRpmSqlite } = {}) {
	const { validateSnapshot, writeSnapshot } = require('../artifacts/scan');
	const doc = JSON.parse(fs.readFileSync(lastInventory, 'utf8'));
	const targets = validateSnapshot(doc);
	const system = await require('../system-inventory/collect').collectPackageDatabases('/', { reader, openRpmSqlite: openRpmSqlite || require('../cli-collect').openRpmSqlite });
	const generatedAt = typeof doc.generatedAt === 'string' && !Number.isNaN(Date.parse(doc.generatedAt)) ? doc.generatedAt : undefined;
	await writeSnapshot(output, splicePackages(targets, system), { compact: true, validate: true, generatedAt });
	return { packages: system.packages.length, incomplete: system.coverage.filter(c => c.status === 'incomplete').map(c => `${c.collector}: ${c.reason || 'incomplete'}`) };
}

module.exports = { PACKAGE_DATABASES, existingDatabases, settle, splicePackages, refreshHostInventory };
