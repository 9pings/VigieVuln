'use strict';
// Installed software declared by the merged SOFTWARE registry. Display names are
// inventory evidence, never package coordinates or advisory-source identities.
const { makeDepRecord } = require('../../inventory/dep-record');
const UNINSTALL = 'Microsoft\\Windows\\CurrentVersion\\Uninstall';
const SOURCES = [
	{ key: UNINSTALL, view: 'native', kind: 'program' },
	{ key: 'WOW6432Node\\' + UNINSTALL, view: '32-bit', kind: 'program' },
	{ key: 'Microsoft\\NET Framework Setup\\NDP\\v4\\Full', view: 'native', kind: 'separately-updated-component', name: '.NET Framework', fields: ['Version', 'Release'] },
	{ key: 'Microsoft\\InetStp', view: 'native', kind: 'windows-component', name: 'IIS', fields: ['VersionString', 'MajorVersion', 'MinorVersion'] },
];
const text = value => typeof value === 'string' && value.trim() ? value.trim() : null;

function collectWindowsSoftware(registry) {
	const deps = [], coverage = [], warnings = [];
	for (const source of SOURCES) {
		const check = { collector: 'windows-software', key: source.key, view: source.view, status: 'complete', count: 0, hidden: 0 };
		coverage.push(check);
		try {
			const root = registry.key(source.key);
			if (!root) continue;
			const names = source.kind === 'program' ? root.subkeys() : [null];
			// The hive reader also bounds input bytes, nodes, values and strings.
			if (names.length > 10000) throw Error('software enumeration exceeds 10000 registry entries');
			for (const child of names) {
				try {
					const key = child === null ? root : root.key(child);
					const fields = source.fields || ['DisplayName', 'DisplayVersion', 'Publisher', 'InstallLocation', 'SystemComponent', 'ParentKeyName'];
					const values = Object.fromEntries(fields.map(name => [name, key.value(name)]).filter(([, value]) => value !== undefined));
					if (source.kind === 'program' && (!text(values.DisplayName) || values.SystemComponent === 1 || Object.hasOwn(values, 'ParentKeyName'))) { check.hidden++; continue; }
					const location = child === null ? source.key : source.key + '\\' + child;
					const version = text(values.DisplayVersion ?? values.Version ?? values.VersionString) ||
						(Number.isInteger(values.MajorVersion) && Number.isInteger(values.MinorVersion) ? `${values.MajorVersion}.${values.MinorVersion}` : null);
					const dep = makeDepRecord({ ecosystem: 'image-product', name: source.name || text(values.DisplayName), version, provenance: 'installed', scope: 'runtime' });
					Object.assign(dep, { coordKey: JSON.stringify(['windows-registry', source.view, location.toLowerCase()]),
						imageRole: 'direct', imageSource: { category: 'global', manager: 'windows-registry' }, systemSection: 'runtime',
						installEvidence: { source: 'windows-registry', hive: 'SOFTWARE', key: location, view: source.view, kind: source.kind, values,
							installLocation: text(values.InstallLocation) } });
					deps.push(dep); check.count++;
				} catch (error) { check.status = 'incomplete'; warnings.push(`Windows software (${source.view}, ${source.key}${child ? '\\' + child : ''}): ${error.message}`); }
			}
			if (registry.warnings.length) { check.status = 'incomplete'; check.reason = registry.warnings.join(' '); }
		} catch (error) { check.status = 'incomplete'; check.reason = error.message; warnings.push(`Windows software (${source.view}, ${source.key}): ${error.message}`); }
	}
	return { deps, coverage, warnings };
}
module.exports = { collectWindowsSoftware };
