'use strict';
const { sections } = require('./read');
const { contexts, reference } = require('./conan-reference');

function parseText(text) {
	const deps = [];
	for (const section of sections(text)) {
		if (!Object.hasOwn(contexts, section.name)) continue;
		for (const line of section.lines) deps.push(reference(line, { scope: contexts[section.name], relation: 'direct',
			evidence: [{ field: section.name }], format: 'conan-text', observation: 'declared' }));
	}
	return deps;
}
module.exports = { parseText };
