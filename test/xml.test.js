'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
const { parseXml, buildXml, decodeXml } = require('../lib/xml');
const plain = value => JSON.parse(JSON.stringify(value));

test('XML: elements, attributes, text, CDATA and comments', () => {
	const doc = parseXml('\uFEFF<?xml version="1.0"?><!-- c --><a k="1&amp;2">\n <b> x </b><b/><c v="2">t</c><d><![CDATA[<z> ]]></d>\n</a>');
	assert.deepEqual(plain(doc), { a: { $: { k: '1&2' }, b: [' x ', ''], c: [{ $: { v: '2' }, _: 't' }], d: ['<z> '] } });
	assert.deepEqual(plain(parseXml('<a><b> x </b><c>1</c><c>2</c></a>', { explicitArray: false, trim: true })), { a: { b: 'x', c: ['1', '2'] } });
	assert.deepEqual(plain(parseXml('<a><b> \n </b><b></b></a>')), { a: { b: [' \n ', ''] } });
	for (const empty of [' \n', '<!-- only a comment -->']) assert.equal(parseXml(empty), null);
	assert.deepEqual(plain(parseXml('<a>1</a><b>2</b>')), { a: '1' }, 'the first root');
	const long = 'é€'.repeat(100_000);
	assert.equal(parseXml(`<a><b>${long}</b></a>`).a.b[0], long);
});

test('XML: no external entity, no entity expansion, malformed text is refused', () => {
	// An entity stays as it is written: nothing is read, nothing is expanded.
	assert.equal(parseXml('<!DOCTYPE a [<!ENTITY x SYSTEM "file:///etc/passwd">]><a>&x;</a>').a, '&x;');
	assert.equal(parseXml('<!DOCTYPE a [<!ENTITY b "bbbb"><!ENTITY c "&b;&b;&b;">]><a>&c;</a>').a, '&c;');
	assert.equal(parseXml('<!DOCTYPE a [<!ENTITY x SYSTEM "file:///etc/passwd">]><a k="&x;"/>').a.$.k, '&x;');
	for (const text of ['<a><b></a>', '<a>', 'not xml', '<a>a & b</a>', '<a>&x;<b></a>']) assert.throws(() => parseXml(text), text);
});

test('XML: names that exist on every object are plain data', () => {
	const doc = parseXml('<a __proto__="z"><__proto__><polluted>1</polluted></__proto__><constructor>c</constructor><toString>s</toString></a>');
	assert.equal({}.polluted, undefined);
	assert.equal(Object.getPrototypeOf(doc.a), Object.prototype);
	assert.deepEqual(Object.getOwnPropertyDescriptor(doc.a, 'constructor').value, ['c']);
	assert.deepEqual(Object.getOwnPropertyDescriptor(doc.a, 'toString').value, ['s']);
});

test('XML: what is written reads back the same, whatever the text holds', () => {
	const doc = { project: { $: { q: '"<&>\'\n\t' }, name: [']]><evil/>]]>&amp;\r'], empty: [''], list: ['1', '2'], sub: [{ $: { a: '1' }, _: 'text' }, { x: ['y'] }, { _: 'mixed\n', b: ['z'] }] } };
	assert.deepEqual(plain(parseXml(buildXml(doc))), doc);
	assert.match(buildXml({ a: { b: [null, undefined, 3] } }), /<b\/>\n {2}<b\/>\n {2}<b>3<\/b>/);
});

// Each of these was read by the model reader of Maven 3.9 or 4.0. A new version of sax must keep them all.
const POM = (name = 'n', attributes = '') => `<project${attributes}><modelVersion>4.0.0</modelVersion><groupId>g</groupId><artifactId>a</artifactId><version>1</version><name>${name}</name>`
	+ '<dependencies><dependency><groupId>d</groupId><artifactId>e</artifactId><version>2</version></dependency></dependencies></project>';
const DECLARATION = '<?xml version="1.0" encoding="UTF-8"?>';
const utf16 = text => Buffer.from(text, 'utf16le');
const TOLERATED_BY_MAVEN = {
	'an empty line before the declaration': `\n${DECLARATION}${POM()}`,
	'a byte order mark, then an empty line': `\uFEFF\n${DECLARATION}${POM()}`,
	'an empty declaration': `<?xml?>${POM()}`,
	'attributes without a space between them': DECLARATION + POM('n', ' a="1"b="2"c=\'3\''),
	'an entity nobody defines': DECLARATION + POM('&foo;'),
	'an entity of the document type': `${DECLARATION}<!DOCTYPE project [<!ENTITY v "9">]>${POM('x&v;')}`,
	'HTML entities': DECLARATION + POM('&copy; caf&eacute;&nbsp;'),
	'a root with a namespace prefix': DECLARATION + POM().replace('<project', '<m:project xmlns:m="http://maven.apache.org/POM/4.0.0"').replace('</project', '</m:project'),
	'a prefix on every element': DECLARATION + POM().replace(/<(\/?)(\w)/g, '<$1m:$2').replace('<m:project', '<m:project xmlns:m="http://maven.apache.org/POM/4.0.0"'),
	'UTF-16 with a byte order mark': utf16(`\uFEFF<?xml version="1.0" encoding="UTF-16"?>${POM('café')}`),
	'UTF-16 that says UTF-8': utf16(`\uFEFF${DECLARATION}${POM('café')}`),
	'UTF-16 big endian': utf16(`\uFEFF${DECLARATION}${POM('café')}`).swap16(),
	'UTF-16 without a byte order mark': utf16(`<?xml version="1.0" encoding="UTF-16"?>${POM('café')}`),
	'UTF-16 big endian without a byte order mark': utf16(`<?xml version="1.0" encoding="UTF-16BE"?>${POM('café')}`).swap16(),
	'ISO-8859-1': Buffer.from(`<?xml version="1.0" encoding="ISO-8859-1"?>${POM('café')}`, 'latin1'),
	'bytes that are not UTF-8': Buffer.from(DECLARATION + POM('café'), 'latin1'),
};
// Refused by Maven, read here until now: a stricter parser would lose the packages they declare.
const READ_ANYWAY = {
	'a comment before the declaration': `<!-- c -->${DECLARATION}${POM()}`,
	'a declaration without a version': `<?xml encoding="UTF-8"?>${POM()}`,
	'an attribute written twice': DECLARATION + POM('n', ' a="1" a="2"'),
	'text after the root': `${DECLARATION}${POM()}\nxx`,
};

test('XML: a pom.xml that is not quite XML is read as Maven reads it', async t => {
	const { parsePomXml } = require('../lib/codecs/maven/transitive');
	const { collectInstalledApplications } = require('../lib/artifacts/applications');
	const root = fs.mkdtempSync(path.join(os.tmpdir(), 'fad-xml-'));
	t.after(() => fs.rmSync(root, { recursive: true, force: true }));
	for (const [label, content] of Object.entries({ ...TOLERATED_BY_MAVEN, ...READ_ANYWAY })) {
		const bytes = Buffer.from(content), pom = await parsePomXml(decodeXml(bytes));
		assert.equal(pom?.artifactId, 'a', label);
		assert.deepEqual(pom.deps.map(d => `${d.groupId}:${d.artifactId}:${d.version}`), ['d:e:2'], label);
		if (/^(?:UTF-16|ISO)/.test(label)) assert.equal(parseXml(decodeXml(bytes)).project.name[0], 'café', label);
		fs.writeFileSync(path.join(root, 'pom.xml'), bytes);
		const { deps, warnings } = await collectInstalledApplications(root, { archiveCollectors: [] });
		assert.deepEqual([[...deps.values()].map(d => `${d.namespace}:${d.name}@${d.version}`), warnings], [['g:a@1'], []], label);
	}
});

test('XML: a UTF-16 pom.xml and project file are inventoried by a scan', async t => {
	const root = fs.mkdtempSync(path.join(os.tmpdir(), 'fad-xml-'));
	t.after(() => fs.rmSync(root, { recursive: true, force: true }));
	const { parseCsproj } = require('../lib/codecs/nuget/parse');
	const project = path.join(root, 'App.csproj');
	fs.writeFileSync(project, utf16('\uFEFF<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="9.0.1"/></ItemGroup></Project>'));
	assert.deepEqual((await parseCsproj(project)).deps.map(d => `${d.name}@${d.version}`), ['Newtonsoft.Json@9.0.1']);
	const { findDeclarations } = require('../lib/inventory/descriptor-refs');
	const pom = path.join(root, 'pom.xml');
	fs.writeFileSync(pom, utf16(`\uFEFF${DECLARATION}\n${POM()}`));
	assert.ok(findDeclarations(pom, { ecosystem: 'maven', namespace: 'd', name: 'e', groupId: 'd', artifactId: 'e' }).length, 'its line is found');
});
