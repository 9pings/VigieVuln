const { test } = require("node:test");
const assert = require("node:assert/strict");
const { parseGemfile, MAX_LINES } = require("../lib/codecs/ruby/gemfile");

const pins = text => Object.fromEntries(parseGemfile(text).gems.filter(g => g.version).map(g => [g.name, g.version]));
const unpinned = text => parseGemfile(text).gems.filter(g => !g.version).map(g => g.name);

test("only a single literal exact version is a pin", () => {
	assert.deepEqual(pins(`gem 'a', '1.2.3'
gem "b", "= 2.0.1", require: false # comment
gem('c', '3.0.0')
gem 'd', '4.5', platforms: [:mri, :windows], :require => 'd/core'
gem 'e', '1.0.0.rc1'
`), { a: "1.2.3", b: "2.0.1", c: "3.0.0", d: "4.5", e: "1.0.0.rc1" });
	assert.deepEqual(unpinned(`gem 'range', '~> 5.0'
gem 'floor', '>= 3.1.3'
gem 'two', '>= 1.0', '< 2.0'
gem 'not-equal', '!= 1.0.0'
gem 'none'
gem 'none-with-option', require: false
gem 'prerelease-dash', '1.0.0-rc1'
gem 'interpolated', "#{version}"
gem 'computed', version
gem 'conditional', '1.0.0' if ENV['X']
gem 'conditional-option', '1.0.0', require: false unless ENV['X']
gem 'continued', '1.0.0',
  require: false
gem 'escaped', '1.0.0', require: 'a\\'b'
gem('unclosed', '1.0.0'
gem('trailing', '1.0.0') if ENV['X']
`), ["range", "floor", "two", "not-equal", "none", "none-with-option", "prerelease-dash", "interpolated", "computed",
		"conditional", "conditional-option", "continued", "escaped", "unclosed", "trailing"]);
});

test("a gem from git, a path, another source or an unknown option is counted, never inventoried", () => {
	assert.deepEqual(unpinned(`gem 'a', '1.0.0', git: 'https://example.org/a.git'
gem 'b', '1.0.0', github: 'example/b'
gem 'c', '1.0.0', path: '../c'
gem 'd', '1.0.0', :path => '../d'
gem 'e', '1.0.0', source: 'https://gems.example.org'
gem 'f', '1.0.0', internal: 'team/f'
gem 'g', '1.0.0', require: false, branch: 'main'
`), ["a", "b", "c", "d", "e", "f", "g"]);
});

test("a gem declared more than once keeps no version; unreadable declarations are counted", () => {
	const parsed = parseGemfile(`if ENV['NEXT']
  gem 'rails', '8.1.4'
else
  gem 'rails', '8.0.2'
end
gem 'rack', '3.1.3'
gem name, '1.0.0'
gem "prefix-#{suffix}", '1.0.0'
gemspec
platforms(:jruby) { gem 'jdbc', '1.0.0' }
puts "gem 'in-a-string' is not a declaration"
__END__
gem 'after-end', '1.0.0'
`);
	assert.deepEqual(parsed.gems, [{ name: "rails", version: null }, { name: "rails", version: null }, { name: "rack", version: "3.1.3" }]);
	assert.equal(parsed.unread, 4);
});

test("the Gemfile text is read within a line bound", () => {
	assert.throws(() => parseGemfile("\n".repeat(MAX_LINES + 1)), /more than 20000 lines/);
});
