'use strict';
// `system scan -d <sources>`: leave out one source, as `scan -d` does for project scans. The
// switches of whole lanes keep their flags (--no-osv, --no-distro-advisories…); a distribution
// tracker is named by its adapter id (lib/system-inventory/distribution-sources.js), and
// `freexian` names the three Freexian consultations at once. An excluded source is a limit
// (the user's choice), never a failure; an unknown name is refused, never ignored.
const LANES = {osv: 'osv', nvd: 'nvd', kev: 'kev', epss: 'epss', gcve: 'gcve', euvd: 'euvd', certfr: 'certfr', eol: 'eol',
	'distro-advisories': 'distroAdvisories', 'publisher-advisories': 'publisherAdvisories', 'packagist-audit': 'packagistAudit', 'ruby-advisories': 'rubyAdvisories'};
const ALIASES = {freexian: ['freexian-ela', 'freexian-tracker', 'freexian-release-evidence']};
function adapterIds() {
	return [...require('./distribution-sources').adapters.map(a => a.id), 'freexian-release-evidence'];
}
const SYSTEM_SOURCE_TOKENS = [...Object.keys(LANES), 'freexian', 'freexian-ela', 'freexian-tracker', 'freexian-release-evidence',
	'debian-security-tracker-history', 'debian-security-tracker-current-candidates', 'redhat-errata', 'redhat-oval', 'azurelinux-oval', 'chainguard-osv', 'alpine-tracker', 'nginx-vendor-advisories'];

/** Apply -d to the options: lane switches set to false, adapters listed in `disabledSources`. */
function applySystemDisable(options) {
	const raw = options.disable;
	if (!raw) return options;
	const known = new Set(adapterIds()), disabled = new Set(options.disabledSources || []);
	for (const token of String(raw).split(/[,\s]+/).map(s => s.trim().toLowerCase()).filter(Boolean)) {
		if (LANES[token]) { options[LANES[token]] = false; continue; }
		const ids = ALIASES[token] || (known.has(token) ? [token] : null);
		if (!ids) throw new Error(`unknown -d/--disable source "${token}" — expected one of: ${SYSTEM_SOURCE_TOKENS.join(', ')}`);
		for (const id of ids) disabled.add(id);
	}
	options.disabledSources = [...disabled];
	return options;
}

module.exports = {applySystemDisable, SYSTEM_SOURCE_TOKENS};
