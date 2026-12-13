'use strict';

const buildFamily = value => /^(\d+\.\d+\.\d+)(?:\.\d+)?$/.exec(value || '')?.[1];

function windowsLifecycleProduct(identity) {
	if (identity.installationType === 'Client') return 'windows';
	if (['Server', 'Server Core', 'Nano Server'].includes(identity.installationType)) return 'windows-server';
	return null;
}

// EditionID identifies servicing families; product names can retain an older release.
function editionFamily(edition) {
	if (/^(Core|CoreN|CoreSingleLanguage|CoreCountrySpecific|Professional|ProfessionalN|ProfessionalEducation|ProfessionalEducationN|ProfessionalWorkstation|ProfessionalWorkstationN)$/i.test(edition || '')) return 'w';
	if (/^(Enterprise|EnterpriseN|Education|EducationN|IoTEnterprise)$/i.test(edition || '')) return 'e';
	if (/^EnterpriseSN?$/i.test(edition || '')) return 'e-lts';
	if (/^IoTEnterpriseS$/i.test(edition || '')) return 'iot-lts';
	return null;
}

/** Resolve only a unique cycle supported by registry evidence and the feed's builds. */
function findWindowsCycle(identity, cycles) {
	const unknown = (reason, vars) => ({ cycle: null, reason, vars });
	if (identity.versionSource !== 'registry') return unknown('The Windows build must be established by the registry.');
	if (!windowsLifecycleProduct(identity)) return unknown('InstallationType is missing or does not identify a Windows client or server.');
	// Nano Server 2016 ended servicing before Server Core. These two feeds do not
	// establish Nano's own servicing schedule, even when their build numbers agree.
	if (identity.installationType === 'Nano Server') return unknown('Microsoft services Nano Server on its own schedule, which the lifecycle data read does not carry.');
	if (/insider|preview/i.test([identity.name, identity.productName, identity.editionId, identity.release].join(' ')))
		return unknown('An Insider or preview identity does not establish a released Windows lifecycle.');
	const build = buildFamily(identity.versionId);
	if (!build) return unknown('The registry does not give a complete Windows build family (major.minor.build).');
	if (!Array.isArray(cycles) || !cycles.length) return unknown('Windows lifecycle data is unavailable, including in the offline cache.');
	let candidates = cycles.filter(c => buildFamily(c.latest) === build);
	if (!candidates.length) return unknown('The Windows build family {build} is absent from the lifecycle data.', { build });
	if (identity.installationType === 'Client') {
		if (!identity.release) return unknown('DisplayVersion or ReleaseId is missing for the Windows client.');
		const family = editionFamily(identity.editionId);
		if (!family) return unknown('EditionID is missing or does not establish Home/Pro, Enterprise/Education/IoT, or LTSC servicing.');
		const release = identity.release.toLowerCase();
		candidates = candidates.filter(c => {
			const parts = /^(\d+)-([a-z0-9]+)(?:-(e|w|iot))?(-lts)?$/.exec(c.cycle || '');
			return parts && parts[2] === release && !!parts[4] === family.endsWith('-lts') &&
				c.lts === !!parts[4] && (parts[3] ? parts[3] + (parts[4] || '') === family : ['w', 'e'].includes(family));
		});
		if (!candidates.length) return unknown('The registry release and EditionID do not match a lifecycle cycle for this build.');
	}
	// SAC offered no Desktop Experience. Server Core still shares builds and
	// ReleaseId values between channels; a Cor edition suffix alone is not SAC evidence.
	if (identity.installationType === 'Server') {
		candidates = candidates.filter(c => !/-sac$/.test(c.cycle));
		if (!candidates.length) return unknown('The registry InstallationType does not match a lifecycle cycle for this build.');
	}
	if (candidates.length !== 1) return unknown('The registry does not distinguish the servicing cycles for this build: {cycles}.', { cycles: candidates.map(c => c.cycle).join(', ') });
	const cycle = candidates[0];
	if (!(typeof cycle.eol === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(cycle.eol) && Number.isFinite(Date.parse(cycle.eol))))
		return unknown('The selected Windows lifecycle cycle has no usable security-support end date.');
	return { cycle, reason: null };
}

/** Wording shared by maintenance coverage and the update report, without changing its assessment. */
function windowsLifecycleNotice(lifecycle, locale = 'en') {
	const t = require('../../reports/i18n').makeT(locale);
	if (lifecycle.reason) return t('End of support not established: {reason}', {reason: t(lifecycle.reason, lifecycle.vars)});
	if (lifecycle.status !== 'eol') return '';
	let message = t('{product} is out of standard security support since {date}. Microsoft’s guides no longer provide standard security fixes for this release: finding no missing update in the guides read does not show that the system is supported or secure.', {product:lifecycle.label,date:lifecycle.eol});
	if (lifecycle.extendedSupport) message += ' ' + (lifecycle.extendedSupport === 'true'
		? t('Paid Extended Security Updates (ESU) exist; subscription is not established.')
		: t('Paid Extended Security Updates (ESU) exist until {date}; subscription is not established.', {date:lifecycle.extendedSupport}));
	return message;
}

module.exports = { windowsLifecycleProduct, findWindowsCycle, windowsLifecycleNotice };
