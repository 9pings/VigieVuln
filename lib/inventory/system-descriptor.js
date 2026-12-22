'use strict';
/**
 * lib/inventory/system-descriptor.js — the fad-system/1 descriptor of a collected inventory.
 *
 * What the hosted service monitors for a watched system: per target, its kind, an image label,
 * its distribution and its installed packages, nothing else (no paths, hostnames, owned files or
 * maintainers). The server validates the same shape:
 *
 *   { schema: "fad-system/1", generator: "vigievuln <version>",
 *     targets: [ { kind: "host"|"image", label: "nginx:1.27"|null,
 *       distribution: { id, versionId, codename|null, name|null },
 *       manager: "dpkg"|"apk"|"rpm",
 *       packages: [ [name, version, architecture|null, sourceName|null, sourceVersion|null, extra|null] ] } ] }
 *
 * sourceName null means the same as name; sourceVersion null means the same as version, except
 * when extra.sourceVersionUnknown is true. RPM packages may carry extra.modularityLabel and
 * extra.sourceEpochUnknown. 1 to 50 targets, at most 10 000 packages and 1 600 000 bytes.
 */

const SCHEMA = 'fad-system/1';
const MAX_TARGETS = 50, MAX_PACKAGES = 10000, MAX_BYTES = 1600000;
const MANAGERS = ['dpkg', 'apk', 'rpm'];
const NAME = /^[A-Za-z0-9][A-Za-z0-9+._~@-]{0,199}$/;
const VERSION = /^[A-Za-z0-9][A-Za-z0-9+._~:-]{0,127}$/;
const ARCHITECTURE = /^[A-Za-z0-9_-]{1,32}$/;
const DISTRIBUTION_ID = /^[a-z0-9._-]{1,40}$/;
const RELEASE = /^[A-Za-z0-9._-]{1,40}$/;
const MODULARITY = /^[A-Za-z0-9+._~:-]{1,200}$/;
const TEXT_LIMIT = 200;
// The service's rule for an image label (server lib/projects.js, targetLabel): 1 to 120 characters of
// [A-Za-z0-9 ._:/@+-], and, as Docker reads it, no first path component with a dot or a colon, nor
// "localhost" (it would name a registry host). A label it would refuse is not sent: the service
// would refuse the whole system at every check.
const LABEL = /^[A-Za-z0-9 ._:/@+-]{1,120}$/;
function acceptedLabel(value) {
	if (typeof value !== 'string' || value !== value.trim() || !LABEL.test(value)) return false;
	const first = value.split('/')[0];
	return !(value.includes('/') && (/[.:]/.test(first) || first === 'localhost'));
}

// A host is a live root or a disk; anything acquired from an image source is an image.
function targetKind(target) {
	const kind = target?.metadata?.acquisition?.kind;
	return kind === 'rootfs-directory' || kind === 'vm-disk' || target?.kind === 'rootfs' && !kind ? 'host' : 'image';
}

// repository[:tag] without the registry host; Docker Hub's library/ prefix is left out as users write it.
function imageLabel(target) {
	const meta = target?.metadata || {};
	const candidates = [...(meta.tags || []), ...(meta.localDocker?.tags || []),
		...(meta.acquisition?.kind === 'registry' && meta.acquisition.reference ? [meta.acquisition.reference] : [])];
	const { parseReference } = require('../images/registry');
	for (const value of candidates) {
		try {
			const ref = parseReference(value);
			const repository = ref.registry === 'registry-1.docker.io' ? ref.repository.replace(/^library\//, '') : ref.repository;
			const tag = /^[a-z0-9]+:[a-f0-9]+$/.test(ref.reference) ? null : ref.reference;
			const label = tag ? `${repository}:${tag}` : repository;
			if (acceptedLabel(label)) return label;
		} catch { /* not a reference: try the next one */ }
	}
	return null;
}

// What pairs an image of one check with the same image of the next, never sent nor shown (imageLabel
// is): registry, repository and tag of the reference it was acquired by, else of its first tag in
// sort order, and its platform. null without a tagged reference.
function imageIdentity(target) {
	const meta = target?.metadata || {};
	const { parseReference } = require('../images/registry');
	const tagged = value => {
		try { const ref = parseReference(value); return /^[a-z0-9]+:[a-f0-9]+$/.test(ref.reference) ? null : `${ref.registry}/${ref.repository}:${ref.reference}`; }
		catch { return null; }
	};
	const reference = (meta.acquisition?.reference ? tagged(meta.acquisition.reference) : null) ||
		[...(meta.tags || []), ...(meta.localDocker?.tags || [])].map(tagged).filter(Boolean).sort()[0] || null;
	return reference ? JSON.stringify([reference, meta.platform || null]) : null;
}

function distributionOf(value) {
	if (!value || !DISTRIBUTION_ID.test(value.id || '') || !RELEASE.test(value.versionId || '')) return null;
	const text = v => typeof v === 'string' && v.trim() && v.length <= TEXT_LIMIT && !/[\x00-\x1f\x7f]/.test(v) ? v : null;
	return { id: value.id, versionId: value.versionId,
		codename: typeof value.codename === 'string' && RELEASE.test(value.codename) ? value.codename : null,
		name: text(value.name) };
}

function packageRow(pkg) {
	if (!NAME.test(pkg.name || '') || !VERSION.test(pkg.version || '')) return null;
	if (pkg.architecture != null && !ARCHITECTURE.test(pkg.architecture)) return null;
	const sourceName = pkg.sourceName && pkg.sourceName !== pkg.name ? pkg.sourceName : null;
	if (sourceName && !NAME.test(sourceName)) return null;
	const extra = {};
	let sourceVersion = null;
	if (pkg.sourceVersion == null) extra.sourceVersionUnknown = true;
	else if (pkg.sourceVersion !== pkg.version) {
		if (!VERSION.test(pkg.sourceVersion)) return null;
		sourceVersion = pkg.sourceVersion;
	}
	if (pkg.manager === 'rpm') {
		if (pkg.modularityLabel) { if (!MODULARITY.test(pkg.modularityLabel)) return null; extra.modularityLabel = pkg.modularityLabel; }
		if (pkg.sourceEpochUnknown === true) extra.sourceEpochUnknown = true;
	}
	return [pkg.name, pkg.version, pkg.architecture || null, sourceName, sourceVersion, Object.keys(extra).length ? extra : null];
}

/**
 * targets: the targets of a vigievuln-artifact-inventory/1 snapshot.
 * → { descriptor, leftOut: [{ target, reason, count }] }. Throws when nothing can be sent
 * or a limit is exceeded: a truncated descriptor would silently stop monitoring packages.
 */
// exclude: a RegExp; a package whose name or source package name matches is not sent (internal packages).
function buildSystemDescriptor(targets, { version = require('../../package.json').version, exclude = null } = {}) {
	const out = [], leftOut = [];
	for (const target of targets || []) {
		const kind = targetKind(target), label = kind === 'image' ? imageLabel(target) : null;
		const name = label || (kind === 'host' ? 'host' : 'image');
		const packages = Array.isArray(target?.packages) ? target.packages : [];
		if (!packages.length) { leftOut.push({ target: name, reason: 'no dpkg, APK or RPM package', count: 0 }); continue; }
		const distribution = distributionOf(target.distribution);
		if (!distribution) { leftOut.push({ target: name, reason: 'no valid distribution identity (os-release)', count: packages.length }); continue; }
		const byManager = new Map();
		for (const pkg of packages) {
			if (exclude && [pkg?.name, pkg?.sourceName].some(n => typeof n === 'string' && exclude.test(n))) { leftOut.push({ target: name, reason: 'excluded by --exclude', count: 1 }); continue; }
			if (!MANAGERS.includes(pkg?.manager)) { leftOut.push({ target: name, reason: `package manager ${String(pkg?.manager).slice(0, 20)} not monitored`, count: 1 }); continue; }
			const row = packageRow(pkg);
			// A snapshot version of RPM (1.0^20240101git) is refused by the service: said apart, as what it is.
			if (!row && [pkg.version, pkg.sourceVersion].some(v => typeof v === 'string' && v.includes('^'))) { leftOut.push({ target: name, reason: 'RPM snapshot version (with ^) not accepted by the service', count: 1 }); continue; }
			if (!row) { leftOut.push({ target: name, reason: 'name or version outside the accepted characters', count: 1 }); continue; }
			if (!byManager.has(pkg.manager)) byManager.set(pkg.manager, []);
			byManager.get(pkg.manager).push(row);
		}
		for (const manager of MANAGERS) {
			const rows = byManager.get(manager);
			if (!rows) continue;
			rows.sort((a, b) => JSON.stringify(a) < JSON.stringify(b) ? -1 : 1);
			out.push({ kind, label, distribution, manager, packages: rows });
		}
	}
	const merged = [];
	for (const item of leftOut) {
		const same = merged.find(m => m.target === item.target && m.reason === item.reason);
		if (same) same.count += item.count; else merged.push({ ...item });
	}
	if (!out.length) throw new Error('nothing to monitor: no target with a distribution and dpkg, APK or RPM packages');
	if (out.length > MAX_TARGETS) throw new Error(`the system descriptor has ${out.length} targets; the service accepts at most ${MAX_TARGETS}`);
	const total = out.reduce((n, t) => n + t.packages.length, 0);
	if (total > MAX_PACKAGES) throw new Error(`the system descriptor has ${total} packages; the service accepts at most ${MAX_PACKAGES}`);
	const descriptor = { schema: SCHEMA, generator: `vigievuln ${version}`, targets: out };
	checkSystemDescriptorSize(descriptor);
	return { descriptor, leftOut: merged };
}

function checkSystemDescriptorSize(descriptor) {
	const bytes = Buffer.byteLength(JSON.stringify(descriptor), 'utf8');
	if (bytes > MAX_BYTES) throw new Error(`the system descriptor is ${bytes} bytes; the service accepts at most ${MAX_BYTES}`);
}

// Rebuild a fad-system/1 document from its allowed fields, as the server will: nothing else is sent.
function sanitizeSystemDescriptor(input) {
	if (!input || input.schema !== SCHEMA || !Array.isArray(input.targets) || !input.targets.length || input.targets.length > MAX_TARGETS)
		throw new Error('expected a fad-system/1 descriptor with 1 to 50 targets');
	let total = 0;
	const targets = input.targets.map((t, i) => {
		const distribution = distributionOf(t?.distribution);
		if (!t || !['host', 'image'].includes(t.kind) || !MANAGERS.includes(t.manager) || !distribution || !Array.isArray(t.packages) || !t.packages.length ||
			(t.label !== null && (!acceptedLabel(t.label) || /[\s\x00-\x1f]/.test(t.label))) ||
			(t.kind === 'host' && t.label !== null)) throw new Error(`invalid system target ${i}`);
		total += t.packages.length;
		const packages = t.packages.map((row, j) => {
			if (!Array.isArray(row) || row.length !== 6) throw new Error(`invalid package ${j} of target ${i}`);
			const [name, version, architecture, sourceName, sourceVersion, extra] = row;
			const ok = NAME.test(name || '') && VERSION.test(version || '') && (architecture === null || ARCHITECTURE.test(architecture)) &&
				(sourceName === null || NAME.test(sourceName)) && (sourceVersion === null || VERSION.test(sourceVersion)) &&
				(extra === null || (typeof extra === 'object' && !Array.isArray(extra) && Object.keys(extra).length &&
					Object.entries(extra).every(([k, v]) => (k === 'sourceVersionUnknown' && v === true) ||
						(t.manager === 'rpm' && k === 'sourceEpochUnknown' && v === true) ||
						(t.manager === 'rpm' && k === 'modularityLabel' && typeof v === 'string' && MODULARITY.test(v)))));
			if (!ok) throw new Error(`invalid package ${j} of target ${i}`);
			return [name, version, architecture, sourceName, sourceVersion, extra === null ? null : { ...extra }];
		});
		return { kind: t.kind, label: t.label, distribution, manager: t.manager, packages };
	});
	if (total > MAX_PACKAGES) throw new Error(`the system descriptor has ${total} packages; the service accepts at most ${MAX_PACKAGES}`);
	const generator = typeof input.generator === 'string' && /^vigievuln [0-9A-Za-z.+-]{1,40}$/.test(input.generator) ? input.generator : 'vigievuln';
	const out = { schema: SCHEMA, generator, targets };
	checkSystemDescriptorSize(out);
	return out;
}

module.exports = { buildSystemDescriptor, sanitizeSystemDescriptor, checkSystemDescriptorSize, imageLabel, imageIdentity, targetKind,
	SCHEMA, MAX_TARGETS, MAX_PACKAGES, MAX_BYTES };
