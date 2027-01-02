'use strict';
// Which Windows a filesystem holds, read from its registry: the SOFTWARE hive of the
// system and, for an image, the delta hives of the later layers. Nothing is executed.
const fs = require('node:fs');
const path = require('node:path');
const { openRegistry } = require('./registry');

const CURRENT_VERSION = 'Microsoft\\Windows NT\\CurrentVersion';
// The ProductName value keeps the name of an older release on recent builds (a Windows
// Server 2022 says "Windows Server 2016"). A server installation is named by its build.
const SERVER_BUILDS = { 14393: 'Windows Server 2016', 17763: 'Windows Server 2019', 20348: 'Windows Server 2022', 26100: 'Windows Server 2025' };
const SERVER_INSTALLATIONS = ['Server', 'Server Core', 'Nano Server'];

/** A directory entry by its name without regard to case, as Windows resolves it; null when absent or ambiguous. */
function entry(directory, name) {
	let names; try { names = fs.readdirSync(directory); } catch { return null; }
	if (names.includes(name)) return name;
	const found = names.filter(n => n.toLowerCase() === name.toLowerCase());
	return found.length === 1 ? found[0] : null;
}
/** The path of root-relative `parts` as spelled on disk, inside root and without following links; null when absent. */
function locate(root, parts) {
	const found = [];
	for (const part of parts) {
		const name = entry(path.join(root, ...found), part); if (!name) return null;
		found.push(name);
		if (fs.lstatSync(path.join(root, ...found)).isSymbolicLink()) return null;
	}
	return found;
}

const number = value => Number.isSafeInteger(value) && value >= 0 ? value : null;
const text = value => typeof value === 'string' && value.trim() ? value.trim().slice(0, 200) : null;
const versionOf = value => typeof value === 'string' && /^\d+(?:\.\d+){1,3}$/.test(value) ? value : null;

/**
 * @param {string} root            the system drive of the inspected system
 * @param {object} [evidence]      for a Windows image: `windowsRegistry`, the hives of its layers, and its `platform`
 * @returns null when root is not a Windows system; otherwise its identity, with the directory that belongs to Windows
 */
async function collectWindowsIdentity(root, evidence = {}, options = {}) {
	const live = evidence.windowsRegistry?.live;
	const located = live ? null : locate(root, ['Windows', 'System32', 'config', 'SOFTWARE']);
	// An image is Windows when its configuration says so: extraction then hands over `windowsRegistry`,
	// even empty. The platform of an index descriptor is a label and decides nothing here.
	const declared = !!evidence.windowsRegistry;
	if (!located && !declared) return null;
	// A Linux system that merely carries such a file stays a Linux system.
	if (!declared && ['etc/os-release', 'usr/lib/os-release'].some(file => fs.existsSync(path.join(root, file)))) return null;
	const configured = declared && evidence.platform?.os === 'windows' ? versionOf(evidence.platform['os.version']) : null;
	const system = live ? [evidence.windowsRegistry.systemDirectory || 'Windows'] : locate(root, ['Windows']);
	const result = { packages: [], warnings: [], coverage: [], ownedDirectories: system ? [system.join('/')] : [],
		distribution: { id: 'windows', versionId: configured, codename: null, idLike: null, name: null, ...(configured ? { versionSource: 'image-configuration' } : {}) } };
	const incomplete = reason => {
		result.coverage.unshift({ collector: 'windows-registry', status: 'incomplete', reason });
		result.warnings.push(`Windows identity: ${reason}${configured ? `; the version ${configured} comes from the image configuration` : ''}`);
		return result;
	};
	// In an image, the base hive is the one written by the most recent layer that wrote a whole hive, and
	// only the deltas of later layers apply to it. Those later layers white the hive file out of the
	// drive (a container's registry is served from the hives, not from that file), so the file kept at
	// extraction is read. A plain system drive has the hive at its place.
	const named = (files, name) => Object.entries(files || {}).find(([key]) => key.toLowerCase() === name)?.[1];
	const layers = [...(evidence.windowsRegistry?.layers || [])].sort((a, b) => a.layer - b.layer);
	const wrote = l => Object.keys(l.fullHives || {}).some(key => key.toLowerCase() === 'software');
	const writer = layers.filter(wrote).at(-1);
	// A hive that its layer wrote as a link has no kept file: it is the one on the drive.
	const hive = (writer && named(writer.fullHives, 'software')) || (located && path.join(root, ...located));
	if (!hive) return incomplete(evidence.windowsRegistry?.failure || 'the registry (Windows/System32/config/SOFTWARE) is absent');
	const deltas = layers.filter(l => !writer || l.layer > writer.layer).map(l => named(l.hives, 'software_delta')).filter(Boolean);
	let registry;
	try { registry = await openRegistry([hive, ...deltas], options); }
	catch (error) { return incomplete(`the registry cannot be read (${error.message})`); }
	try {
		const software = require('./software').collectWindowsSoftware(registry);
		result.software = software.deps;
		result.coverage.push(...software.coverage);
		result.warnings.push(...software.warnings);
		const key = registry.key(CURRENT_VERSION);
		if (!key) return incomplete(`the registry has no ${CURRENT_VERSION} key`);
		const build = /^\d{1,6}$/.test(key.value('CurrentBuildNumber') ?? key.value('CurrentBuild') ?? '') ? Number(key.value('CurrentBuildNumber') ?? key.value('CurrentBuild')) : null;
		const major = number(key.value('CurrentMajorVersionNumber')), minor = number(key.value('CurrentMinorVersionNumber')), revision = number(key.value('UBR'));
		const installationType = text(key.value('InstallationType')), productName = text(key.value('ProductName'));
		if (build === null) return incomplete('the registry does not give the Windows build number');
		// Before Windows 10 the version is the CurrentVersion string ("6.3") and there is no update revision.
		const prefix = major !== null && minor !== null ? `${major}.${minor}` : /^\d+\.\d+$/.test(key.value('CurrentVersion') || '') ? key.value('CurrentVersion') : null;
		if (!prefix) return incomplete('the registry does not give the Windows version');
		const versionId = [prefix, build, ...(revision !== null ? [revision] : [])].join('.');
		const name = SERVER_INSTALLATIONS.includes(installationType) && SERVER_BUILDS[build] || productName;
		Object.assign(result.distribution, { versionId, name, versionSource: 'registry',
			...(productName ? { productName } : {}), ...(installationType ? { installationType } : {}),
			...(text(key.value('EditionID')) ? { editionId: text(key.value('EditionID')) } : {}),
			...(text(key.value('DisplayVersion') ?? key.value('ReleaseId')) ? { release: text(key.value('DisplayVersion') ?? key.value('ReleaseId')) } : {}) });
		result.coverage.unshift({ collector: 'windows-registry', status: registry.warnings.length || revision === null ? 'incomplete' : 'complete', layers: registry.layers,
			...(revision === null ? { reason: 'the registry does not give the update revision of this build' } : {}) });
		result.warnings.push(...registry.warnings.map(w => `Windows identity: ${w}`));
		if (revision === null) result.warnings.push('Windows identity: the registry does not give the update revision of this build');
		// Both name the image; they differ when a layer updated Windows after the configuration was written.
		if (configured && configured !== versionId) result.distribution.configuredVersion = configured;
		return result;
	} catch (error) { return incomplete(`the registry cannot be read (${error.message})`); }
	finally { registry.close(); }
}

module.exports = { collectWindowsIdentity, locate, SERVER_BUILDS };
