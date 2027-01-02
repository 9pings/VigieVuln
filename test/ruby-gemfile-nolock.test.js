const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const { parseGemfile, parseGemfileFile, MAX_BYTES, MAX_LINES } = require("../lib/codecs/ruby/gemfile");
const { isBlocking, publication, warningKind } = require("../lib/scan/reliability");
const { detectCodecs } = require("../lib/codecs");
const ruby = require("../lib/codecs/ruby.codec");
const composer = require("../lib/codecs/composer.codec");

const FIXTURE = path.join(__dirname, "fixtures", "ruby-gemfile-nolock");
const LOCK = path.join(__dirname, "fixtures", "ruby-app", "Gemfile.lock");

function tmp(t, prefix) {
	const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
	t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
	return dir;
}
const pins = text => Object.fromEntries(parseGemfile(text).gems.filter(g => g.version).map(g => [g.name, g.version]));
const unpinned = text => parseGemfile(text).gems.filter(g => !g.version).map(g => g.name);

test("a Gemfile without Gemfile.lock gives its exactly pinned gems and a no-lockfile warning with counts", async () => {
	assert.equal(ruby.detect(FIXTURE), true);
	assert.deepEqual((await detectCodecs(FIXTURE)).map(c => c.id), ["ruby"]);
	const gemfile = path.join(FIXTURE, "Gemfile");
	const { deps, warnings, parsedManifests } = await ruby.collect(FIXTURE, { srcRoot: FIXTURE });
	// Only the exact pin is a component: ranges, unversioned and conditional gems are not.
	assert.deepEqual([...deps.keys()], ["ruby:rails"]);
	const rails = deps.get("ruby:rails");
	assert.equal(rails.version, "8.1.4");
	assert.deepEqual(rails.versions, ["8.1.4"]);
	assert.deepEqual(rails.versionRelations, { "8.1.4": ["direct"] });
	assert.deepEqual(rails.versionPaths, { "8.1.4": [gemfile] });
	assert.equal(rails.scope, "compile"); // development groups are not established, as with the lock
	assert.equal(rails.isDev, false);
	assert.deepEqual(parsedManifests, [gemfile]);
	assert.deepEqual(warnings, [{ type: "no-lockfile", ecosystem: "ruby", manifestPath: gemfile,
		message: 'Gemfile without Gemfile.lock — best-effort: 1 pinned, 9 not resolvable (range, no version, other source or unread declaration) skipped (run "bundle lock")' }]);
});

test("the Ruby no-lockfile warning is treated like the Composer one: a limit, stated, never incomplete", async t => {
	const dir = tmp(t, "vv-composer-nolock-");
	fs.writeFileSync(path.join(dir, "composer.json"), JSON.stringify({ name: "x/y", require: { "a/pinned": "1.2.3", "b/range": "^2.0" } }));
	const reference = (await composer.collect(dir, {})).warnings.find(w => w.type === "no-lockfile");
	const { deps, warnings } = await ruby.collect(FIXTURE, { srcRoot: FIXTURE });
	assert.equal(warnings.length, 1);
	const { manifestPath, message, ...rest } = warnings[0], { manifestPath: p, message: m, ...expected } = reference;
	assert.deepEqual(rest, { ...expected, ecosystem: "ruby" }); // same type, no field that would change its treatment
	// Without a lock the report is complete for what the Gemfile pins (lib/scan/reliability.js).
	assert.equal(isBlocking(reference), false);
	assert.equal(isBlocking(warnings[0]), false);
	assert.equal(warningKind(warnings[0]), "limit");
	const policy = publication(warnings, { inventoryCount: deps.size });
	assert.equal(policy.cancel, false);
	assert.equal(policy.incomplete, false);
	assert.deepEqual(policy.blockers, []);
	// Nor under --fail-on-incomplete inventory: only a failure counts there.
	assert.equal(publication(warnings, { inventoryCount: deps.size, strict: ["inventory"] }).cancel, false);
});

test("CLI: a lockless Gemfile publishes a complete report with the pinned gem and what was not resolvable", t => {
	const root = tmp(t, "vv-gemfile-nolock-"), home = path.join(root, "home"), hook = path.join(root, "hook.cjs"), out = path.join(root, "out");
	fs.writeFileSync(hook, "require('node:os').homedir = () => process.env.GEMFILE_TEST_HOME;\nglobalThis.fetch = async () => { throw Error('Unexpected network request'); };\n");
	// Cached consultations: the advisory sources answered for the one inventoried gem.
	const store = require("../lib/advisories/store").openAdvisoryStore({ cacheDir: path.join(home, ".vigie-vuln") });
	store.commit({ queries: [{ source: "osv", ecosystem: "RubyGems", name: "rails", version: "8.1.4", ids: [], complete: true, fetchedAt: Date.now() }],
		coverages: [{ source: "cveproject", ecosystem: "*", complete: true, fetchedAt: Date.now() }] });
	store.close();
	const proc = spawnSync(process.execPath, ["--require", hook, path.resolve(__dirname, "../vigievuln.js"), "scan", FIXTURE,
		"--offline", "--cve-offline", "--no-osv-db", "--retries", "0",
		"-d", "nvd,euvd,eol,epss,kev,certfr,retire,gcve,nvd-mirror,binaries,certs,hidden-text,ruby-advisories,all-libs",
		"--report-json", "-o", out], { cwd: root, env: { ...process.env, GEMFILE_TEST_HOME: home, FORCE_COLOR: "0" }, encoding: "utf8", timeout: 60000 });
	assert.ifError(proc.error);
	const log = proc.stdout + proc.stderr;
	assert.equal(proc.status, 0, log);
	const doc = JSON.parse(fs.readFileSync(path.join(out, "findings.json"), "utf8"));
	assert.equal(doc.summary.dependencies, 1, log);
	assert.equal(doc.summary.scanReliable, true);
	assert.deepEqual(doc.warnings.filter(isBlocking), [], JSON.stringify(doc.warnings));
	const stated = doc.warnings.filter(w => w.type === "no-lockfile");
	assert.deepEqual(stated.map(w => w.kind), ["limit"], JSON.stringify(doc.warnings));
	assert.match(stated[0].message, /^Gemfile without Gemfile\.lock — best-effort: 1 pinned, 9 not resolvable/);
	assert.doesNotMatch(log, /Coverage incomplete/);
});

test("a directory with Gemfile and Gemfile.lock is read from the lock only, as before", async t => {
	const lockOnly = tmp(t, "vv-gemfile-lockonly-"), both = tmp(t, "vv-gemfile-both-");
	for (const dir of [lockOnly, both]) fs.copyFileSync(LOCK, path.join(dir, "Gemfile.lock"));
	// Pins that contradict the lock, and a gem the lock does not hold: none may be read.
	fs.writeFileSync(path.join(both, "Gemfile"), "source 'https://rubygems.org'\ngem 'rails', '9.9.9'\ngem 'absent-from-lock', '1.0.0'\ngem 'rack', '~> 2.0'\n");
	const expected = await ruby.collect(lockOnly, { srcRoot: lockOnly });
	const actual = await ruby.collect(both, { srcRoot: both });
	const neutral = (result, dir) => JSON.parse(JSON.stringify({ deps: [...result.deps], warnings: result.warnings, parsedManifests: result.parsedManifests }).split(JSON.stringify(dir).slice(1, -1)).join("<dir>"));
	assert.ok(expected.deps.size > 0);
	assert.deepEqual(neutral(actual, both), neutral(expected, lockOnly));
	assert.deepEqual(actual.parsedManifests, [path.join(both, "Gemfile.lock")]);
	assert.ok(!actual.deps.has("ruby:absent-from-lock"));
	assert.ok(!actual.warnings.some(w => w.type === "no-lockfile"));
	assert.equal(ruby.detect(both), true);
});

test("a lockless Gemfile beside a locked project adds its pins without touching the locked records", async t => {
	const root = tmp(t, "vv-gemfile-mixed-");
	fs.mkdirSync(path.join(root, "locked")); fs.mkdirSync(path.join(root, "lockless"));
	fs.copyFileSync(LOCK, path.join(root, "locked", "Gemfile.lock"));
	fs.writeFileSync(path.join(root, "lockless", "Gemfile"), "gem 'rails', '8.1.4'\ngem 'only-here', '= 2.0.1'\n");
	const lockedVersion = (await ruby.collect(path.join(root, "locked"), {})).deps.get("ruby:rails").version;
	const { deps, warnings } = await ruby.collect(root, { srcRoot: root });
	const rails = deps.get("ruby:rails"), gemfile = path.join(root, "lockless", "Gemfile");
	assert.equal(rails.version, lockedVersion);
	assert.deepEqual(new Set(rails.versions), new Set([lockedVersion, "8.1.4"]));
	assert.deepEqual(rails.versionPaths["8.1.4"], [gemfile]);
	assert.deepEqual(rails.versionPaths[lockedVersion], [path.join(root, "locked", "Gemfile.lock")]);
	assert.equal(deps.get("ruby:only-here").version, "2.0.1");
	assert.deepEqual(warnings.filter(w => w.type === "no-lockfile").map(w => [w.manifestPath, /2 pinned, 0 not resolvable/.test(w.message)]), [[gemfile, true]]);
});

test("a Gemfile that declares no gem gives no warning and no component", async t => {
	const dir = tmp(t, "vv-gemfile-empty-");
	fs.writeFileSync(path.join(dir, "Gemfile"), "source 'https://rubygems.org'\nruby '3.3.0'\n# gem 'rails', '8.1.4'\n=begin\ngem 'rack', '3.1.3'\n=end\n");
	const { deps, warnings, parsedManifests } = await ruby.collect(dir, { srcRoot: dir });
	assert.equal(deps.size, 0);
	assert.deepEqual(warnings, []);
	assert.deepEqual(parsedManifests, [path.join(dir, "Gemfile")]);
});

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

test("gemspec alone is a declaration a lockfile would resolve: warning, no component", async t => {
	const dir = tmp(t, "vv-gemfile-gemspec-");
	fs.writeFileSync(path.join(dir, "Gemfile"), "source 'https://rubygems.org'\ngemspec\n");
	const { deps, warnings } = await ruby.collect(dir, { srcRoot: dir });
	assert.equal(deps.size, 0);
	assert.equal(warnings.length, 1);
	assert.equal(warnings[0].type, "no-lockfile");
	assert.match(warnings[0].message, /0 pinned, 1 not resolvable/);
	assert.equal(warningKind(warnings[0]), "limit");
});

test("excluded gems are neither inventoried nor counted", async () => {
	const { deps, warnings } = await ruby.collect(FIXTURE, { srcRoot: FIXTURE, deps2Exclude: /^(rails|rouge)$/ });
	assert.equal(deps.size, 0);
	assert.match(warnings[0].message, /0 pinned, 8 not resolvable/);
});

test("the Gemfile is read within bounds; an oversized file is a parse error, not a clean result", async t => {
	assert.throws(() => parseGemfile("\n".repeat(MAX_LINES + 1)), /more than 20000 lines/);
	const dir = tmp(t, "vv-gemfile-large-");
	fs.writeFileSync(path.join(dir, "Gemfile"), "gem 'rails', '8.1.4'\n" + "#".repeat(MAX_BYTES));
	assert.throws(() => parseGemfileFile(path.join(dir, "Gemfile")), /file exceeds 2097152 bytes/);
	const { deps, warnings } = await ruby.collect(dir, { srcRoot: dir });
	assert.equal(deps.size, 0);
	assert.deepEqual(warnings.map(w => [w.type, w.manifestPath]), [["parse-error", path.join(dir, "Gemfile")]]);
	assert.equal(isBlocking(warnings[0]), true);
});

test("the Gemfile is never executed", async t => {
	const dir = tmp(t, "vv-gemfile-code-"), marker = path.join(dir, "executed");
	fs.writeFileSync(path.join(dir, "Gemfile"), `File.write(${JSON.stringify(marker)}, "x")\n\`touch ${marker}\`\ngem 'rails', '8.1.4'\n`);
	const { deps } = await ruby.collect(dir, { srcRoot: dir });
	assert.equal(deps.get("ruby:rails").version, "8.1.4");
	assert.equal(fs.existsSync(marker), false);
	assert.doesNotMatch(fs.readFileSync(require.resolve("../lib/codecs/ruby/gemfile"), "utf8"), /child_process|\beval\b|new Function|require\("vm"\)/);
});
