// One entry per ecosystem whose walker reads a lock file, shared by the tests of the walk
// rules (lock files in pruned build directories, test fixtures). Each holds a lock file
// declaring a single package `name`, the directory names of build output its walker prunes,
// a package store it prunes, and a manifest that is not a lock (or null).
module.exports = [
	{
		id: "composer", codec: require("../../lib/codecs/composer.codec"), lock: "composer.lock",
		content: name => JSON.stringify({ packages: [{ name: `acme/${name}`, version: "1.0.0" }], "packages-dev": [] }),
		pruned: ["build", "dist", "out", "target"], stores: ["node_modules", "vendor"],
		other: ["composer.json", JSON.stringify({ name: "acme/alone", require: { "acme/alone-dep": "1.0.0" } })],
	},
	{
		id: "npm", codec: require("../../lib/codecs/npm.codec"), lock: "package-lock.json",
		content: name => JSON.stringify({ name: "app", lockfileVersion: 3, packages: { "": { name: "app" }, [`node_modules/${name}`]: { version: "1.0.0" } } }),
		pruned: ["build", "dist", "out", "target", "coverage"], stores: ["node_modules", "bower_components"],
		other: ["package.json", JSON.stringify({ name: "alone", dependencies: { "alone-dep": "1.0.0" } })],
	},
	{
		id: "ruby", codec: require("../../lib/codecs/ruby.codec"), lock: "Gemfile.lock",
		content: name => `GEM\n  remote: https://rubygems.org/\n  specs:\n    ${name} (1.0.0)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  ${name}\n`,
		pruned: ["build", "dist", "out", "target", "tmp"], stores: ["node_modules", "vendor"],
		other: null,
	},
	{
		id: "pypi", codec: require("../../lib/codecs/pypi.codec"), lock: "poetry.lock",
		content: name => `[[package]]\nname = "${name}"\nversion = "1.0.0"\n`,
		pruned: ["build", "dist", "out", "target"], stores: ["node_modules", "site-packages"],
		other: ["requirements.txt", "alone-dep==1.0.0\n"],
	},
	{
		id: "cargo", codec: require("../../lib/codecs/cargo.codec"), lock: "Cargo.lock",
		content: name => `version = 4\n\n[[package]]\nname = "${name}"\nversion = "1.0.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "${"a".repeat(64)}"\n`,
		pruned: ["dist", "out", "target"], stores: ["node_modules", "vendor"],
		other: ["Cargo.toml", `[package]\nname = "alone"\nversion = "0.1.0"\n\n[dependencies]\nalone-dep = "=1.0.0"\n`],
	},
	{
		id: "go", codec: require("../../lib/codecs/go.codec"), lock: "go.mod",
		content: name => `module example.com/app\n\ngo 1.22\n\nrequire ${name} v1.0.0\n`,
		pruned: ["build", "dist", "out", "target"], stores: ["node_modules", "vendor"],
		other: null,
	},
	{
		id: "nuget", codec: require("../../lib/codecs/nuget.codec"), lock: "packages.lock.json",
		content: name => JSON.stringify({ version: 1, dependencies: { "net8.0": { [name]: { type: "Direct", requested: "[1.0.0, )", resolved: "1.0.0" } } } }),
		pruned: ["build", "dist", "out", "bin", "obj", "target"], stores: ["node_modules", "packages"],
		other: ["app.csproj", `<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="alone-dep" Version="1.0.0" /></ItemGroup></Project>`],
	},
	{
		id: "gradle", codec: require("../../lib/codecs/gradle.codec"), lock: "gradle.lockfile",
		content: name => `# Gradle lockfile\ncom.acme:${name}:1.0.0=compileClasspath,runtimeClasspath\nempty=\n`,
		pruned: ["build", "dist", "out", "target", "bin"], stores: ["node_modules", ".gradle"],
		other: ["build.gradle", "dependencies {\n  implementation 'com.acme:alone-dep:1.0.0'\n}\n"],
	},
	{
		id: "cpp", codec: require("../../lib/codecs/cpp.codec"), lock: "conan.lock",
		content: name => JSON.stringify({ version: "0.5", requires: [`${name}/1.0.0`], build_requires: [], python_requires: [] }),
		pruned: ["build", "dist", "out", "target"], stores: ["node_modules", "vendor"],
		other: ["conanfile.txt", "[requires]\nalone-dep/1.0.0\n"],
	},
];
