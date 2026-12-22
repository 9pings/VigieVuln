'use strict';
// Gemfile groups are read as text, never executed: a form the reader does not fully understand
// must never class a production gem as development (fail safe: no development marking).
const test = require('node:test');
const assert = require('node:assert/strict');
const {bundlerGroups, developmentGems} = require('../lib/codecs/ruby/gemfile');
const dev = text => developmentGems(bundlerGroups(text));

test('a group closed by `end if …` does not swallow the gems after it', () => {
	const text = [
		"source 'https://rubygems.org'",
		'group :development do',
		"  gem 'pry'",
		"end if ENV['DEV']",
		"if RUBY_VERSION >= '3.0'",
		"  gem 'rails'",
		'end',
		"gem 'puma'",
	].join('\n');
	assert.equal(dev(text).has('rails'), false, 'rails, after `end if`, was classed as development');
	assert.equal(dev(text).has('puma'), false);
});

test('a computed group in a gem option never classes the gem as development', () => {
	for (const line of ["gem 'rails', groups: [:development, *extra]", "gem 'rails', group: [:test, ENV['G'].to_sym]", "gem 'rails', :groups => [:development, extra]"])
		assert.equal(dev(`source 'https://rubygems.org'\n${line}\n`).has('rails'), false, line);
	assert.equal(dev("gem 'pry', groups: [:development, :test]\n").has('pry'), true, 'literal groups are still read');
	assert.equal(dev("group :test do\n  gem 'rspec'\nend\n").has('rspec'), true);
});
