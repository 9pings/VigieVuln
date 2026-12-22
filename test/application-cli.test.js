const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");

const CLI = path.join(__dirname, "..", "vigievuln.js");

// Offline with nothing saved for the Composer packages (no OSV, no Packagist answer): the report is written,
// it says those packages were not checked (not in the saved data), and since nothing at all could be checked
// the run exits 2. → the findings document.
function nothingSaved(run, out, { packages, gate = false } = {}) {
	const log = `${run.stdout}\n${run.stderr}`;
	assert.equal(run.status, 2, log);
	assert.doesNotMatch(log, /Scan cancelled|Scan annulé|Coverage incomplete/);
	assert.match(run.stderr, gate ? /Exit code 2: no package could be checked; partly checked/ : /Exit code 2: no package could be checked\./);
	assert.match(run.stdout, new RegExp(`Not checked: ${packages} of ${packages} packages? \\(Packagist\\) — not in the saved data`));
	const doc = JSON.parse(fs.readFileSync(out, "utf8"));
	assert.equal(doc.verification.state, "partial");
	assert.equal(doc.verification.nothingChecked, true);
	assert.equal(doc.summary.scanReliable, false);
	const gap = doc.verification.unverified.find(g => g.unit === "package");
	assert.deepEqual([gap.cause, gap.source, gap.count], ["not-saved", "osv", packages], JSON.stringify(doc.verification.unverified));
	return doc;
}

test("CLI lists bundled application plugins without a scan root", () => {
	const run = spawnSync(process.execPath, [CLI, "--list-app-plugins"], { encoding: "utf8" });
	assert.equal(run.status, 0, run.stderr);
	for (const name of ["symfony", "wordpress", "drupal", "laravel"]) assert.match(run.stdout, new RegExp(name));
});

test("Wordfence live scanning requires a key and explains how to provide it", () => {
	const temp = fs.mkdtempSync(path.join(os.tmpdir(), "fad-wordfence-key-"));
	try {
		const out = path.join(temp, "findings.json");
		const config = path.join(temp, "direct.json");
		fs.writeFileSync(config, JSON.stringify({ proxyCache: null, proxyCacheToken: null }));
		const { WORDFENCE_PRODUCTION_URL } = require("../lib/applications/live-snapshot");
		const env = { ...process.env, FORCE_COLOR: "0" };
		delete env.WORDFENCE_API_KEY;
		const run = spawnSync(process.execPath, [CLI, "scan", path.join(__dirname, "fixtures", "wordpress-custom"), "--config", config,
			"--ecosystem", "composer", "--app-plugins", "wordpress", "--wordfence-feed-url", WORDFENCE_PRODUCTION_URL,
			"--report-json", out, "--no-checksums"], { encoding: "utf8", timeout: 30000, env });
		assert.equal(run.status, 2, `${run.stdout}\n${run.stderr}`);
		assert.match(run.stdout + run.stderr, /--wordfence-api-key.*WORDFENCE_API_KEY/);
		assert.equal(fs.existsSync(out), false);
	} finally { fs.rmSync(temp, { recursive: true, force: true }); }
});

// Offline with nothing saved for any package (no WPVulnerability answer, no OSV, no CVE list): nothing could
// be checked; the report is written and says so, and the run exits 2.
test("CLI writes the report of an offline scan of a private WordPress plugin with nothing saved, and exits 2", () => {
	const temp = fs.mkdtempSync(path.join(os.tmpdir(), "fad-app-cli-"));
	try {
		const src = path.join(__dirname, "fixtures", "wordpress-custom");
		const out = path.join(temp, "findings.json");
		const args = [CLI, "scan", src, "--ecosystem", "composer", "--app-plugins", "wordpress",
			"--private-component", "site/wp-content/plugins/acme", "--offline", "-d", "eol,nvd,epss,kev,retire,transitive",
			"--report-json", out, "--no-checksums"];
		const run = spawnSync(process.execPath, args, { encoding: "utf8", timeout: 30000, env: { ...process.env, FORCE_COLOR: "0" } });
		const doc = nothingSaved(run, out, { packages: 1 });
		// The private plugin is listed as private; the WordPress answers missing from the saved data are named.
		assert.ok(doc.warnings.some(w => w.type === "private-libs" && w.items.some(i => i.ecosystem === "wordpress")), JSON.stringify(doc.warnings));
		assert.ok(doc.warnings.some(w => w.code === "CMS_PROVIDER_FAILED" && /No cached WPVulnerability response for core\/6\.6\.2/.test(w.message)), JSON.stringify(doc.warnings));
	} finally { fs.rmSync(temp, { recursive: true, force: true }); }
});

test("--fail-on-incomplete adds its reason to exit 2 and the report is still written", () => {
	const temp = fs.mkdtempSync(path.join(os.tmpdir(), "fad-app-gate-"));
	try {
		const out = path.join(temp, "findings.json");
		const src = path.join(__dirname, "fixtures", "wordpress-custom");
		const run = spawnSync(process.execPath, [CLI, "scan", src, "--ecosystem", "composer", "--app-plugins", "wordpress",
			"--offline", "-d", "eol,nvd,epss,kev,retire,transitive", "--report-json", out, "--no-checksums",
			"--fail-on-incomplete", "advisories"], { encoding: "utf8", timeout: 30000, env: { ...process.env, FORCE_COLOR: "0" } });
		nothingSaved(run, out, { packages: 1, gate: true });
	} finally { fs.rmSync(temp, { recursive: true, force: true }); }
});

test("a local Wordfence match cannot override other missing required checks", () => {
	const temp = fs.mkdtempSync(path.join(os.tmpdir(), "fad-wordfence-cli-"));
	try {
		const feed = path.join(temp, "feed.json");
		const out = path.join(temp, "findings.json");
		const uuid = "123e4567-e89b-12d3-a456-426614174000";
		fs.writeFileSync(feed, JSON.stringify({ [uuid]: { id: uuid, title: "Fixture advisory", cve: null,
			software: [{ type: "plugin", slug: "acme", affected_versions: { "1-3": {
				from_version: "1", from_inclusive: true, to_version: "3", to_inclusive: true,
			} }, patched_versions: ["3.1"] }], copyrights: { defiant: { notice: "Fixture copyright" } },
		} }));
		const src = path.join(temp, "scan");
		fs.cpSync(path.join(__dirname, "fixtures", "wordpress-custom"), src, { recursive: true });
		const pluginFile = path.join(src, "site/wp-content/plugins/acme/acme.php");
		fs.writeFileSync(pluginFile, fs.readFileSync(pluginFile, "utf8").replace(/^Update URI:.*\r?\n/m, ""));
		const args = [CLI, "scan", src, "--ecosystem", "composer", "--app-plugins", "wordpress",
			"--wordfence-feed", feed, "--public-component", "site/wp-content/plugins/acme=acme",
			"--offline", "-d", "eol,nvd,epss,kev,retire,transitive", "--report-json", out, "--no-checksums"];
		const run = spawnSync(process.execPath, args, { encoding: "utf8", timeout: 30000, env: { ...process.env, FORCE_COLOR: "0" } });
		// The Wordfence match is reported, and it does not make the Composer package that nothing checked a checked one.
		const doc = nothingSaved(run, out, { packages: 1 });
		assert.ok(doc.cve.some(c => c.id === `WF-${uuid}`), JSON.stringify(doc.cve.map(c => c.id)));
		assert.deepEqual(doc.verification.unverified.find(g => g.unit === "package").items, ["vendor/vulnerable-lib@1.0.0"]);
	} finally { fs.rmSync(temp, { recursive: true, force: true }); }
});

test("a Drupal scan whose Composer packages nothing checked is written, partial, and exits 2", () => {
	const temp = fs.mkdtempSync(path.join(os.tmpdir(), "fad-drupal-cli-"));
	try {
		const feed = path.join(temp, "feed.json");
		const out = path.join(temp, "findings.json");
		fs.writeFileSync(feed, JSON.stringify({ queriedPackages: ["drupal/core"], advisories: { "drupal/core": [
			{ advisoryId: "SA-CORE-2099-001", packageName: "drupal/core", title: "Drupal core - Critical - Fixture",
				link: "https://www.drupal.org/sa-core-2099-001", cve: null, affectedVersions: ">=10.3.0 <10.3.2" },
		] } }));
		const src = path.join(__dirname, "fixtures", "drupal-custom");
		const args = [CLI, "scan", src, "--ecosystem", "composer", "--app-plugins", "drupal",
			"--drupal-advisories", feed, "--offline", "-d", "eol,nvd,epss,kev,retire,transitive",
			"--report-json", out, "--no-checksums", "--fail-on-incomplete", "advisories"];
		const run = spawnSync(process.execPath, args, { encoding: "utf8", timeout: 30000, env: { ...process.env, FORCE_COLOR: "0" } });
		const doc = nothingSaved(run, out, { packages: 4, gate: true });
		// The Drupal advisory found is reported; the custom module is listed as private.
		assert.ok(doc.cve.some(c => c.id === "SA-CORE-2099-001"), JSON.stringify(doc.cve.map(c => c.id)));
		assert.ok(doc.warnings.some(w => w.type === "private-libs"), JSON.stringify(doc.warnings));
	} finally { fs.rmSync(temp, { recursive: true, force: true }); }
});

test("an invalid explicitly configured advisory snapshot exits 2 without writing a report", () => {
	for (const [plugin, flag, fixture] of [
		["wordpress", "--wordfence-feed", "wordpress-custom"],
		["drupal", "--drupal-advisories", "drupal-custom"],
	]) {
		const temp = fs.mkdtempSync(path.join(os.tmpdir(), `fad-${plugin}-invalid-`));
		try {
			const feed = path.join(temp, "broken.json");
			const out = path.join(temp, "findings.json");
			fs.writeFileSync(feed, "<html>not JSON</html>");
			const src = path.join(__dirname, "fixtures", fixture);
			const run = spawnSync(process.execPath, [CLI, "scan", src, "--ecosystem", "composer",
				"--app-plugins", plugin, flag, feed, "--offline", "-d", "eol,nvd,epss,kev,retire,transitive",
				"--report-json", out, "--no-checksums"],
			{ encoding: "utf8", timeout: 30000, env: { ...process.env, FORCE_COLOR: "0" } });
			assert.equal(run.status, 2, `${run.stdout}\n${run.stderr}`);
			assert.equal(fs.existsSync(out), false);
		} finally { fs.rmSync(temp, { recursive: true, force: true }); }
	}
});

test("a configured advisory source cannot be silently ignored by auto plugin selection", () => {
	const temp = fs.mkdtempSync(path.join(os.tmpdir(), "fad-source-unselected-"));
	try {
		const out = path.join(temp, "findings.json");
		const src = path.join(__dirname, "fixtures", "wordpress-custom");
		const run = spawnSync(process.execPath, [CLI, "scan", src, "--ecosystem", "composer",
			"--wordfence-feed", path.join(temp, "feed.json"), "--offline", "-d", "eol,nvd,epss,kev,retire,transitive",
			"--report-json", out, "--no-checksums"],
		{ encoding: "utf8", timeout: 30000, env: { ...process.env, FORCE_COLOR: "0" } });
		assert.equal(run.status, 2, `${run.stdout}\n${run.stderr}`);
		assert.equal(fs.existsSync(out), false);
	} finally { fs.rmSync(temp, { recursive: true, force: true }); }
});

test("an explicitly configured local advisory source is validated before discovery, even with no matching instance", () => {
	const uuid = "123e4567-e89b-12d3-a456-426614174000";
	const validWordfence = JSON.stringify({ _fadSnapshot: { collectedAt: new Date().toISOString() }, [uuid]: { id: uuid, title: "Fixture advisory", cve: null,
		software: [{ type: "plugin", slug: "acme", affected_versions: { "1-3": { from_version: "1",
			from_inclusive: true, to_version: "3", to_inclusive: true } }, patched_versions: ["3.1"] }] } });
	const validDrupal = JSON.stringify({ collectedAt: new Date().toISOString(),
		queriedPackages: ["drupal/core"], advisories: { "drupal/core": [{ advisoryId: "SA-CORE-2099-001",
			packageName: "drupal/core", title: "Fixture", link: "https://www.drupal.org/sa-core-2099-001",
			cve: null, affectedVersions: ">=10.3.0 <10.3.2" }] } });
	// wordpress-custom holds no Drupal instance and drupal-custom holds no WordPress instance,
	// so no plugin assess() can ever reach the file: only a pre-discovery validation can fail.
	const noMatchTree = [
		["wordpress", "--wordfence-feed", "wordpress-custom", "<html>not JSON</html>"],
		["wordpress", "--wordfence-feed", "wordpress-custom", "{\"notAFeed\": true}"],
		["drupal", "--drupal-advisories", "drupal-custom", "<html>not JSON</html>"],
		["drupal", "--drupal-advisories", "drupal-custom", "{\"queriedPackages\": \"nope\", \"advisories\": {}}"],
	];
	for (const [plugin, flag, fixture, content] of noMatchTree) {
		for (const withAge of [false, true]) {
			const temp = fs.mkdtempSync(path.join(os.tmpdir(), `fad-nomatch-${plugin}-`));
			try {
				const out = path.join(temp, "findings.json");
				const args = [CLI, "scan", path.join(__dirname, "fixtures", fixture), "--ecosystem", "composer",
					"--app-plugins", plugin, flag, path.join(temp, "feed.json"), "--offline",
					"-d", "eol,nvd,epss,kev,retire,transitive", "--report-json", out, "--no-checksums"];
				if (withAge) args.push("--max-advisory-age", "72h");
				fs.writeFileSync(path.join(temp, "feed.json"), content);
				const run = spawnSync(process.execPath, args, { encoding: "utf8", timeout: 30000, env: { ...process.env, FORCE_COLOR: "0" } });
				assert.equal(run.status, 2, `${plugin} must fail before any report (${withAge ? "with" : "without"} --max-advisory-age)\n${run.stdout}\n${run.stderr}`);
				assert.equal(fs.existsSync(out), false, "no report may be written for an unusable configured source");
			} finally { fs.rmSync(temp, { recursive: true, force: true }); }
		}
	}
	// A valid configured source stays accepted even when no instance matches it.
	for (const [plugin, flag, fixture, content] of [
		["wordpress", "--wordfence-feed", "wordpress-custom", validWordfence],
		["drupal", "--drupal-advisories", "drupal-custom", validDrupal],
	]) {
		const temp = fs.mkdtempSync(path.join(os.tmpdir(), `fad-valid-nomatch-${plugin}-`));
		try {
			const out = path.join(temp, "findings.json");
			fs.writeFileSync(path.join(temp, "feed.json"), content);
			const run = spawnSync(process.execPath, [CLI, "scan", path.join(__dirname, "fixtures", fixture),
				"--ecosystem", "composer", "--app-plugins", plugin, flag, path.join(temp, "feed.json"),
				"--offline", "-d", "eol,nvd,epss,kev,retire,transitive", "--report-json", out, "--no-checksums",
				"--max-advisory-age", "72h"], { encoding: "utf8", timeout: 30000, env: { ...process.env, FORCE_COLOR: "0" } });
			// Accepted: the scan runs and writes its report (exit 2 only because no Composer package was saved).
			nothingSaved(run, out, { packages: plugin === "drupal" ? 4 : 1 });
		} finally { fs.rmSync(temp, { recursive: true, force: true }); }
	}
	// A configured path that does not exist fails the same way, before discovery.
	for (const [plugin, flag, fixture] of [
		["wordpress", "--wordfence-feed", "wordpress-custom"],
		["drupal", "--drupal-advisories", "drupal-custom"],
	]) {
		const temp = fs.mkdtempSync(path.join(os.tmpdir(), `fad-absent-${plugin}-`));
		try {
			const out = path.join(temp, "findings.json");
			const run = spawnSync(process.execPath, [CLI, "scan", path.join(__dirname, "fixtures", fixture),
				"--ecosystem", "composer", "--app-plugins", plugin, flag, path.join(temp, "missing.json"),
				"--offline", "-d", "eol,nvd,epss,kev,retire,transitive", "--report-json", out, "--no-checksums"],
				{ encoding: "utf8", timeout: 30000, env: { ...process.env, FORCE_COLOR: "0" } });
			assert.equal(run.status, 2, `${run.stdout}\n${run.stderr}`);
			assert.equal(fs.existsSync(out), false);
		} finally { fs.rmSync(temp, { recursive: true, force: true }); }
	}
});

test("CLI lists a standalone private plugin with the private packages; the report is not marked incomplete", () => {
	const temp = fs.mkdtempSync(path.join(os.tmpdir(), "fad-wp-component-cli-"));
	try {
		const src = path.join(temp, "plugin");
		fs.mkdirSync(src);
		fs.writeFileSync(path.join(src, "plugin.php"), "<?php /* Plugin Name: Custom Plugin\nVersion: 1.2.3\nUpdate URI: https://private.invalid/update\n */");
		fs.writeFileSync(path.join(src, "composer.json"), '{"name":"acme/plugin"}');
		const out = path.join(temp, "findings.json");
		const run = spawnSync(process.execPath, [CLI, "scan", src, "--ecosystem", "composer", "--app-plugins", "wordpress",
			"--scan-context", "component", "--offline", "-d", "eol,nvd,epss,kev,retire,transitive",
			"--report-json", out, "--no-checksums"],
		{ encoding: "utf8", timeout: 30000, env: { ...process.env, FORCE_COLOR: "0" } });
		// A private extension is handled like a private package of any other ecosystem:
		// listed as private, without failing the scan or marking the report incomplete.
		assert.equal(run.status, 0, `${run.stdout}\n${run.stderr}`);
		assert.doesNotMatch(run.stdout + run.stderr, /Coverage incomplete|Scan cancelled/);
		const doc = JSON.parse(fs.readFileSync(out, "utf8"));
		assert.equal(doc.summary.scanReliable, true);
		const listed = doc.warnings.find(w => w.type === "private-libs");
		assert.deepEqual(listed.items.map(i => [i.id, i.ecosystem]), [["plugin · Custom Plugin@1.2.3", "wordpress"]]);
		assert.ok(!doc.warnings.some(w => w.type === "scan-reliability"), JSON.stringify(doc.warnings));
	} finally { fs.rmSync(temp, { recursive: true, force: true }); }
});

// --max-advisory-age is now an alias of --max-age: it never removes data. A Drupal snapshot, stale or
// without a collection date, is read and its advisories reported; only a duration without its unit is refused.
test("--max-advisory-age reads a stale or undeclared Drupal snapshot; a duration without unit is refused", () => {
	const temp = fs.mkdtempSync(path.join(os.tmpdir(), "fad-max-age-cli-"));
	try {
		const out = path.join(temp, "findings.json");
		const src = path.join(__dirname, "fixtures", "drupal-custom");
		const common = [CLI, "scan", src, "--ecosystem", "composer", "--app-plugins", "drupal",
			"--drupal-advisories", path.join(temp, "feed.json"), "--offline",
			"-d", "eol,nvd,epss,kev,retire,transitive", "--report-json", out, "--no-checksums"];
		const advisories = { "drupal/core": [{ advisoryId: "SA-CORE-2099-001", packageName: "drupal/core", title: "Fixture",
			link: "https://www.drupal.org/sa-core-2099-001", cve: null, affectedVersions: ">=10.3.0 <10.3.2" }] };
		for (const collectedAt of ["2026-09-01T00:00:00Z", new Date().toISOString(), undefined]) {
			fs.writeFileSync(path.join(temp, "feed.json"), JSON.stringify({ ...(collectedAt ? { collectedAt } : {}), queriedPackages: ["drupal/core"], advisories }));
			const run = spawnSync(process.execPath, [...common, "--max-advisory-age", "72h"],
				{ encoding: "utf8", timeout: 30000, env: { ...process.env, FORCE_COLOR: "0" } });
			assert.match(run.stderr, /--max-advisory-age becomes --max-age: saved data older than 72h is still read and dated; its checks no longer count/);
			assert.doesNotMatch(run.stderr, /stale|collection date/);
			const doc = nothingSaved(run, out, { packages: 4 });
			assert.ok(doc.cve.some(c => c.id === "SA-CORE-2099-001"), `${collectedAt}: ${JSON.stringify(doc.cve.map(c => c.id))}`);
		}
		fs.rmSync(out, { force: true });
		const badDuration = spawnSync(process.execPath, [...common, "--max-advisory-age", "3 weeks"],
			{ encoding: "utf8", timeout: 30000, env: { ...process.env, FORCE_COLOR: "0" } });
		assert.equal(badDuration.status, 2, `${badDuration.stdout}\n${badDuration.stderr}`);
		assert.match(badDuration.stderr, /"3 weeks" is not a duration/);
		assert.equal(fs.existsSync(out), false);
	} finally { fs.rmSync(temp, { recursive: true, force: true }); }
});
