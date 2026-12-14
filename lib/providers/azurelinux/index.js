'use strict';
// Microsoft's vulnerability data for CBL-Mariner and Azure Linux: one OVAL file per release,
// regenerated several times a day (github.com/microsoft/AzureLinuxVulnerabilityData).
const FILES = Object.freeze({ '1.0': 'cbl-mariner-1.0-oval.xml', '2.0': 'cbl-mariner-2.0-oval.xml', '3.0': 'azurelinux-3.0-oval.xml' });
const REPOSITORY = 'https://raw.githubusercontent.com/microsoft/AzureLinuxVulnerabilityData/main/';

module.exports = { id: 'azurelinux', ttlMs: 24 * 3600 * 1000, FILES, REPOSITORY, build(type, params) {
	const release = params?.release;
	if (type !== 'oval' || typeof release !== 'string' || !Object.hasOwn(FILES, release)) throw Error('invalid Azure Linux OVAL request');
	return { url: REPOSITORY + FILES[release] };
} };
