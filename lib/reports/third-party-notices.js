'use strict';
// The notices of the libraries VigieVuln is distributed with. A standalone executable
// carries them inside one file, without their license files; this text stands for them.
// require() so that the bundler embeds the data in the executable.
const data = require('../../data/third-party-notices.json');

const RULE = '='.repeat(78);

function renderThirdPartyNotices(version) {
	const out = [
		`VigieVuln ${version} — third-party notices`,
		'',
		`VigieVuln runs with the ${data.packages.length} libraries listed below, at the versions of its release.`,
		'The standalone executables contain them all. An npm installation contains hivex',
		'(compiled to WebAssembly) and the subset of Noto Color Emoji that draws the signs',
		'of the severity scale in the HTML pages, and fetches the others as separate',
		'packages, each with these same files.',
		'',
		'The standalone executables also contain the Bun runtime (MIT), which statically',
		'links JavaScriptCore (LGPL-2) and other libraries. Its notices:',
		'https://bun.sh/docs/project/license',
		'',
	];
	// One section per distinct text, under the packages distributed with it.
	const sections = new Map();
	for (const pkg of data.packages) for (const file of pkg.files) {
		if (!sections.has(file.text)) sections.set(file.text, []);
		sections.get(file.text).push(`${pkg.name} ${pkg.version} (${pkg.license}) — ${file.name}${pkg.repository ? ` — ${pkg.repository}` : ''}`);
	}
	for (const [index, holders] of sections) out.push(RULE, ...holders, RULE, '', data.texts[index].trimEnd(), '');
	return out.join('\n');
}

module.exports = { renderThirdPartyNotices };
