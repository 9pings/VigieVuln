#!/usr/bin/env node
'use strict';
// DEV-TIME ONLY. Write data/maven-relocations.json, the Maven packages that changed name, from the definitions of
// oga-maven-plugin (MIT, licenses/oga-maven-plugin/): node scripts/gen-maven-relocations.js <og-definitions.json>
// https://raw.githubusercontent.com/jonathanlermitage/oga-maven-plugin/master/uc/og-definitions.json
const fs = require('node:fs'), path = require('node:path');
const { date, migration } = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
const NAME = /^[\w.-]+(?::[\w.-]+)?$/, moved = {};
for (const { old, new: to } of migration) if (NAME.test(old) && NAME.test(to) && old !== to && old.includes(':') === to.includes(':')) moved[old] = to;
const sorted = Object.fromEntries(Object.entries(moved).sort(([a], [b]) => a < b ? -1 : 1));
fs.writeFileSync(path.join(__dirname, '..', 'data', 'maven-relocations.json'), JSON.stringify({
	_comment: 'Written by scripts/gen-maven-relocations.js; do not edit.', name: 'oga-maven-plugin (og-definitions)', version: date.replace(/\//g, '-'), license: 'MIT',
	repository: 'https://github.com/jonathanlermitage/oga-maven-plugin', moved: sorted }, null, '\t') + '\n');
console.log(Object.keys(sorted).length + ' packages or groups');
