'use strict';
/**
 * lib/system-inventory/running-kernel.js — the kernel a Linux system runs, and which installed
 * kernel package it is.
 *
 * A package database lists the kernels installed, not the one booted: after an update the new
 * kernel is installed and the old one keeps running until a reboot. The running kernel is
 * evidence only a live host (or a copy of its files) gives:
 *   /vigievuln-running-kernel   a file an auditor drops at the root of a rebuilt tree: the
 *                               output of `uname -r`, `uname -a` or a copy of /proc/version
 *   /proc/sys/kernel/osrelease  `uname -r` (a live host, or the shell collector's copy)
 *   /proc/version               release and, on Debian, the version of the build
 * Nothing is executed. An image or a disk has none of these files: its running kernel is unknown.
 */
const versions = require('./versions');

const RELEASE = /^\d+\.\d+(?:\.\d+)?[0-9A-Za-z.+~_-]{0,100}$/;
// Debian prints the version of the build it runs: "#1 SMP PREEMPT_DYNAMIC Debian 6.12.57-1 (2025-11-05)".
const DEBIAN_BUILD = /\bDebian (\d[0-9A-Za-z.+~:-]*) \(\d{4}-\d{2}-\d{2}\)/;
const FILES = ['/vigievuln-running-kernel', '/proc/sys/kernel/osrelease', '/proc/version'];
const MAX_BYTES = 4096;

// One file's evidence: {release, build?} or null when it holds no usable release.
function parseKernelEvidence(text) {
	const lines = String(text || '').split(/\r?\n/).map(l => l.trim()).filter(Boolean);
	if (!lines.length) return null;
	const first = lines[0];
	let release = null;
	let m = /^Linux version (\S+)/.exec(first);          // /proc/version
	if (m) release = m[1];
	else if ((m = /^Linux \S+ (\S+) #/.exec(first))) release = m[1]; // uname -a
	else if (/^\S+$/.test(first)) release = first;        // uname -r
	if (!release || !RELEASE.test(release)) return null;
	const build = DEBIAN_BUILD.exec(lines.join(' '))?.[1] || null;
	return { release, ...(build ? { build } : {}) };
}

/**
 * The running kernel of a system read through `read(path)` (text or null when absent), or null.
 * The first file giving a release wins; a later file giving the same release completes the
 * build version. Files that disagree on the release are not combined.
 */
function readRunningKernel(read) {
	let found = null;
	for (const file of FILES) {
		let text;
		try { text = read(file, MAX_BYTES); } catch { continue; }
		const evidence = text == null ? null : parseKernelEvidence(text);
		if (!evidence) continue;
		if (!found) found = { ...evidence, source: file.slice(1) };
		else if (!found.build && evidence.build && evidence.release === found.release) found.build = evidence.build;
	}
	return found;
}

// "6.12.57+deb13-cloud-amd64" → {abi:"6.12.57+deb13", flavour:"cloud-amd64"}; "5.10.0-28-amd64" → {abi:"5.10.0-28", flavour:"amd64"}.
function splitRelease(release) {
	const m = /^(.*?\d)-([a-z][a-z0-9-]*)$/.exec(String(release || ''));
	return m ? { abi: m[1], flavour: m[2] } : { abi: String(release || ''), flavour: null };
}
const withoutEpoch = v => String(v || '').replace(/^\d+:/, '');

/**
 * The kernel release a bootable kernel image package installs, or null when the package is
 * not one (headers, metapackages, debug symbols, tools, linux-libc-dev).
 *   dpkg  linux-image-<release>, linux-image-unsigned-<release>
 *   rpm   kernel, kernel-core, kernel-rt-core, kernel-uek(-core), kernel-64k-core: <version>.<arch>
 *   apk   linux-<flavour> <x.y.z-rN>: <x.y.z>-<N>-<flavour>
 */
function kernelImageRelease(pkg = {}) {
	const name = String(pkg.name || '');
	const manager = pkg.manager;
	if (manager === 'dpkg' || pkg.packageType === 'deb') {
		const m = /^linux-image-(?:unsigned-)?(\d.*)$/.exec(name);
		if (!m || /-dbg(?:sym)?$/.test(m[1])) return null;
		return m[1];
	}
	if (manager === 'rpm' || pkg.packageType === 'rpm') {
		const m = /^kernel(?:-(rt|64k|debug|rt-debug|uek))?(?:-core)?$|^kernel-(default|azure|rt|kvmsmall|64kb)$/.exec(name);
		if (!m || !pkg.version) return null;
		const version = withoutEpoch(pkg.version);
		// SUSE: kernel-<flavour> 6.4.0-150600.23.25.1 runs as 6.4.0-150600.23.25-<flavour> (no architecture,
		// the last number is the package rebuild).
		// kernel-rt (SLE RT, openSUSE) the same way: 6.4.0-150600.10.20.1 runs as 6.4.0-150600.10.20-rt.
		const suseFlavour = m[2] || (name === 'kernel-rt' ? 'rt' : null);
		if (suseFlavour && /-\d+(?:\.\d+)+$/.test(version) && !/\.el\d|\.fc\d|uek|\.rt\d/.test(version)) return `${version.replace(/\.\d+$/, '')}-${suseFlavour}`;
		const variant = m[1] || (m[2] && m[2] !== 'default' ? m[2] : null);
		// Red Hat 9: a real-time, 64k or debug kernel of the same version runs as <version>.<arch>+rt (+64k, +debug);
		// Red Hat 8 real-time versions carry .rt in the version itself.
		const suffix = variant && variant !== 'uek' && !(variant.startsWith('rt') && /\.rt\d/.test(version)) ? '+' + variant : '';
		return version + (pkg.architecture ? '.' + pkg.architecture : '') + suffix;
	}
	if (manager === 'apk' || pkg.packageType === 'apk') {
		const m = /^linux-([a-z][a-z0-9]*)$/.exec(name), v = /^(\d[^-]*)-r(\d+)$/.exec(String(pkg.version || ''));
		if (!m || !v || ['firmware', 'headers', 'tools', 'pam', 'docs'].includes(m[1])) return null;
		return `${v[1]}-${v[2]}-${m[1]}`;
	}
	return null;
}

// The kernel release a package of the kernel belongs to, beyond the images: modules, headers and build
// files named after their release (dpkg), or of the same version and variant as an installed image (rpm).
// Packages built from the kernel sources but not bound to a release (linux-perf, bpftool, kernel-tools,
// linux-libc-dev) → null: they run, or are used, whatever kernel is booted.
const RPM_BOUND = /^kernel(?:-(rt|64k|debug|rt-debug|uek|default|azure))?-(?:core|modules(?:-core|-extra|-internal|-partner)?|devel(?:-matched)?|uki-virt)$/;
function kernelBoundRelease(pkg = {}, images = []) {
	const own = kernelImageRelease(pkg);
	if (own) return own;
	const name = String(pkg.name || '');
	if (pkg.manager === 'dpkg' || pkg.packageType === 'deb') {
		// Every package of the kernel sources named after its release: modules, headers, build tools (kbuild),
		// the release's own tools; not linux-libc-dev, linux-perf, bpftool or usbip, which carry no release.
		const m = /^linux-(?:headers|modules(?:-extra)?|buildinfo|objects|kbuild|tools|cloud-tools|support|lib)-(\d[^\s]*)$/.exec(name);
		return m ? m[1] : null;
	}
	if (pkg.manager === 'rpm' || pkg.packageType === 'rpm') {
		const m = RPM_BOUND.exec(name);
		if (!m) return null;
		const variant = m[1] || '';
		const image = images.find(i => i.version === pkg.version && (!pkg.architecture || !i.architecture || i.architecture === pkg.architecture) &&
			(/^kernel(?:-(rt|64k|debug|rt-debug|uek|default|azure))?/.exec(i.name)?.[1] || '') === variant);
		return image ? image.release : null;
	}
	return null;
}
// Code that runs with the kernel of its release: the image and its modules (not headers or build files).
function runsWithKernel(pkg = {}) {
	if (kernelImageRelease(pkg)) return true;
	return /^linux-modules(?:-extra)?-\d/.test(String(pkg.name || '')) || /^kernel(?:-[a-z0-9]+)*-(?:core|modules(?:-[a-z]+)?)$/.test(String(pkg.name || ''));
}
// The running release and a bound one name the same kernel (dpkg headers or modules without the flavour: the ABI).
function sameKernelRelease(bound, running) {
	if (!bound || !running) return false;
	if (bound === running) return true;
	const a = splitRelease(bound), b = splitRelease(running);
	return a.abi === b.abi && (!a.flavour || a.flavour === b.flavour || a.flavour === 'common');
}

const compareFor = manager => manager === 'rpm' ? versions.rpm : manager === 'apk' ? versions.apk : versions.debian;

/**
 * Which installed package is the running kernel.
 *   packages  the system's installed packages (name, version, manager, architecture, sourceName)
 *   running   readRunningKernel() result or null
 * → {state, release, build, source, package, images}
 *   state  'unknown'            no evidence of the running kernel (an image, a disk, a tree without it)
 *          'no-kernel-package'  no kernel image installed (a container): nothing to match
 *          'installed'          the running release is an installed kernel image
 *          'build-differs'      same release, but the running build is older than the installed
 *                               package (upgraded in place): findings are those of the package
 *          'not-installed'      the running release is not installed any more (removed or replaced)
 *   images the installed kernel images: [{name, version, architecture, release, flavour, sourceName, running}]
 */
function matchRunningKernel(packages = [], running = null) {
	const images = [];
	for (const p of packages) {
		const release = kernelImageRelease(p);
		if (!release) continue;
		images.push({ name: p.name, version: p.version || null, architecture: p.architecture || null, manager: p.manager || null,
			sourceName: p.sourceName || null, sourceVersion: p.sourceVersion || p.version || null, release, flavour: splitRelease(release).flavour, running: false });
	}
	const base = { release: running?.release || null, ...(running?.build ? { build: running.build } : {}), source: running?.source || null };
	// Running kernel unknown (an image, a disk, an inventory without /proc): the newest installed image is
	// the one the machine boots, assessed as the running one and said so ('assumed'); never every installed one.
	if (!running?.release) {
		if (!images.length) return { state: 'unknown', ...base, package: null, images };
		const newest = [...images].sort((a, b) => compareFor(a.manager)(a.sourceVersion || a.version || '0', b.sourceVersion || b.version || '0') || String(a.release).localeCompare(String(b.release))).at(-1);
		newest.running = true;
		return { state: 'assumed', release: newest.release, source: 'newest-installed', package: { name: newest.name, version: newest.version, ...(newest.architecture ? { architecture: newest.architecture } : {}) }, images };
	}
	if (!images.length) return { state: 'no-kernel-package', ...base, package: null, images };
	const own = images.find(i => i.release === running.release);
	if (!own) return { state: 'not-installed', ...base, package: null, images };
	own.running = true;
	const pkg = { name: own.name, version: own.version, ...(own.architecture ? { architecture: own.architecture } : {}) };
	// Debian's build version is the binary package version: an older one means an in-place upgrade.
	if (running.build && own.manager === 'dpkg' && own.version && versions.debian(own.version, running.build) > 0)
		return { state: 'build-differs', ...base, package: pkg, images };
	return { state: 'installed', ...base, package: pkg, images };
}

/**
 * The newest installed kernel image of the running kernel's flavour and source package whose
 * version reaches `fixVersion` (the distribution's fixed version), or null. A different flavour
 * (cloud, rt) is not what the boot loader takes after a reboot, so it never counts.
 */
function installedFix(match, fixVersion) {
	if (!match?.package || !fixVersion) return null;
	const running = match.images.find(i => i.running);
	if (!running) return null;
	const compare = compareFor(running.manager);
	const flavour = running.flavour;
	const candidates = match.images.filter(i => !i.running && i.flavour === flavour && (i.sourceName || null) === (running.sourceName || null) &&
		i.sourceVersion && compare(i.sourceVersion, fixVersion) >= 0 && compare(i.sourceVersion, running.sourceVersion) > 0);
	candidates.sort((a, b) => compare(a.sourceVersion, b.sourceVersion));
	const best = candidates.at(-1);
	return best ? { name: best.name, version: best.version, release: best.release } : null;
}

module.exports = { kernelBoundRelease, runsWithKernel, sameKernelRelease, FILES, parseKernelEvidence, readRunningKernel, splitRelease, kernelImageRelease, matchRunningKernel, installedFix, compareFor };
