#!/usr/bin/env node
/**
 * VigieVuln — autonomous dependency auditor — CLI entry point.
 *
 * Thin wrapper around lib/* modules. The heavy lifting lives in:
 *   lib/codecs/maven/pom.js          POM parsing & rewriting
 *   lib/providers/cveproject/download.js  CVE bulk download + index build
 *   lib/advisories/cve-match.js     dependency collection + CVE matching
 *   lib/reports/cve-report.js    HTML / Word report generation
 *   lib/maintenance/outdated.js      EOL + obsolete + outdated checks
 *   lib/providers/snyk/client.js          optional Snyk integration
 */
const fs = require("fs");
const path = require("path");
const originalArgv=process.argv.slice();
let routedCommand;
// HTTPS_PROXY / HTTP_PROXY of the environment (NO_PROXY for the exceptions): Node's built-in fetch honours
// them only with NODE_USE_ENV_PROXY=1 set at process start, so the process re-execs itself with it, before
// any command runs (the watch, its hosted copy and its alerts included). --proxy <url> has its own re-exec below.
// A value without a scheme is http:// (as curl reads it); one Node cannot use is left out, with a warning.
if (!process.env.__FAD_PROXY_REEXEC__ && !process.env.__FAD_RETIRE__ && process.argv[2] !== '__read-system-disk') {
	const proxyCache = require("./lib/cache/proxy-cache");
	if (!proxyCache.parseProxyFlag()) {
		const settings = proxyCache.environmentProxySettings();
		for (const warning of settings.warnings) process.stderr.write(`VigieVuln: warning: ${warning}.\n`);
		// The child processes of this run (watch checks, retire) read the same variables, as Node can use them.
		if (settings.changed) { for (const key of ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"]) delete process.env[key]; Object.assign(process.env, settings.env); }
		if (proxyCache.environmentProxy()) {
			if (proxyCache.runtimeSupportsEnvProxy()) { proxyCache.reexecWithEnvironmentProxy({ argv: originalArgv }); return; }
			process.stderr.write(`VigieVuln: warning: Node ${process.versions.node} ignores HTTPS_PROXY/HTTP_PROXY for its requests (Node 22.21, 24 or later honour them); the requests go out directly.\n`);
		}
	}
}
if (process.argv[2] === '__read-system-disk') {
	require('./lib/artifacts/disk').readDisk(process.argv[3], process.argv[4], {
		onProgress: progress => fs.writeSync(2,'VIGIEVULN_DISK_PROGRESS '+JSON.stringify(progress)+'\n'),
	}).catch(error => {
		console.error(error.message); process.exitCode = 2;
	});
	return;
}
// Production collection must dispatch before cache migration or configuration loading.
if (process.argv[2] === "system" && process.argv[3] === "collect" && !process.env.__FAD_RETIRE__) {
	require("./lib/cli-collect").run(process.argv.slice(4)).catch(error => {
		console.error(error.message); process.exitCode = 2;
	});
	return;
}
// The watch manages entries and runs each check as a child scan: no cache or configuration here, only
// the move of the files of older releases (the watch state among them) before the entries are read.
if ((process.argv[2] === "watch" || (process.argv[2] === "system" && process.argv[3] === "watch")) && !process.env.__FAD_RETIRE__) {
	const kind = process.argv[2] === "watch" ? "project" : "system";
	try { require("./lib/cache/migration").migrateHome(); }
	catch (error) { process.stderr.write(`VigieVuln: warning: the files of older releases were not moved out of the home directory: ${error.message}\n`); }
	process.stdout.on("error", error => { if (error.code !== "EPIPE") throw error; });
	require("./lib/cli-watch").run(kind, process.argv.slice(kind === "project" ? 3 : 4)).then(code => { process.exitCode = code; }, error => {
		console.error(`❌  ${error.message}`); process.exitCode = 2;
	});
	return;
}
// Third-party notices: nothing is scanned, no cache or configuration is read or created.
if (process.argv.includes("--third-party-notices") && !process.env.__FAD_RETIRE__) {
	// No process.exit(): a text of this size must drain when the output is a pipe.
	process.stdout.on("error", error => { if (error.code !== "EPIPE") throw error; });
	process.stdout.write(require("./lib/reports/third-party-notices").renderThirdPartyNotices(require("./package.json").version) + "\n");
	return;
}
if (!process.env.__FAD_RETIRE__) {
	// A directory that cannot be used (created by root, a link, an unwritable home) stops here with a
	// message naming VIGIEVULN_CACHE_DIR / VIGIEVULN_CONFIG_DIR, never a raw stack.
	const startup = require('./lib/cache/startup');
	try { startup.prepareDirectCache(); require('./lib/config').load(); }
	catch (error) { process.stderr.write(startup.startupMessage(error) + '\n'); process.exit(2); }
}
const { rimraf } = require("rimraf");
const chalk = require("chalk");
const pLimit = require("p-limit");
const { program } = require("commander");
const ui = require("./lib/ui");
const { createSourceHealth, guardedFetch, setActiveLedger, setRetryAttempts } = require("./lib/scan/source-health");

const core = require("./lib/codecs/maven/pom");

// require() (not fs.readFileSync) so bun --compile statically bundles package.json
// into the binary — otherwise the compiled exe tries to read it off disk at runtime
// (from $bunfs/root) and crashes with ENOENT. Keeps the bun builds fully standalone.
const pkg = require("./package.json");

// -------- compiled-binary retire mode --------
// The bun-compiled single binary has no node_modules to spawn the retire CLI from,
// and an air-gapped box has no `retire` on PATH. So lib/providers/retire/scan.js re-execs THIS
// binary with __FAD_RETIRE__ set; here we hand off to the statically-bundled retire
// CLI (it self-runs, reading process.argv — bun's argv mirrors node's). The entire
// normal CLI body is gated behind `else` so fad's own commander setup never runs in
// retire mode (retire shares commander's singleton `program`). Lets vendored-JS
// scanning work fully offline from the one binary, no external retire needed.
if (process.env.__FAD_RETIRE__) {
	require("retire/lib/cli.js");
} else {

try {
	const routed = require("./lib/cli-command-routing").routeArguments(process.argv.slice(2));
	routedCommand=routed;
	if (routed.help) { console.log(routed.help); process.exit(0); }
	process.argv = [...process.argv.slice(0, 2), ...routed.args];
} catch (error) { console.error(`❌  ${error.message}`); process.exit(2); }

const artifactCommand = "system scan";
if (process.argv[2] === "system" && process.argv[3] === "scan") {
 if (!process.env.__FAD_PROXY_REEXEC__) {
  const { parseProxyFlag, runtimeSupportsEnvProxy, reexecWithProxy } = require('./lib/cache/proxy-cache');
  const corpProxy = parseProxyFlag();
  if (corpProxy) {
   const proxyUrl = require('./lib/cache/proxy-cache').normaliseProxyUrl(corpProxy);
   if (!proxyUrl.url) { console.error(`❌  --proxy expects an http(s) proxy (${proxyUrl.error}): ${proxyUrl.shown}`); process.exit(2); }
   if (!runtimeSupportsEnvProxy()) console.warn('⚠️  This Node version may not support environment proxy settings.');
   const i=process.argv.indexOf('--proxy-cache');
   let proxyCache=i>=0?process.argv[i+1]:null;
   if(!proxyCache) {
    const command=require('./lib/cli-image').makeCommand(artifactCommand);command.exitOverride().configureOutput({writeErr(){},writeOut(){}});
    try{command.parse(process.argv.slice(4),{from:'user'});const layers=require('./lib/options-env').loadLayers({configPath:command.opts().config,program:command});proxyCache=require('./lib/options-env').applyLayers(command,layers,require('./lib/config').load()).proxyCache;}catch{}
   }
   let noProxyHost=null;try{noProxyHost=new URL(proxyCache).hostname}catch{}
   reexecWithProxy({proxyUrl:proxyUrl.url,noProxy:noProxyHost,argv:originalArgv});return;
  }
 }
	require("./lib/cli-image").run(process.argv.slice(4), {}, artifactCommand).catch(err => {
		console.error(`❌  ${err.message}`); process.exitCode = 2;
	}).finally(() => { require('./lib/cache/db').closeCacheDbs(); });
} else if (process.argv[2] === "report") {
	require("./lib/cli-report").run(process.argv.slice(3)).then(code => { process.exitCode = code; }).catch(err => {
		console.error(`❌  ${err.message}`); process.exitCode = 2;
	});
} else if (process.argv[2] === "setup") {
	require("./lib/cli-setup").run(process.argv.slice(3)).catch(err => {
		console.error(`❌  ${err.message}`); process.exitCode = 2;
	}).finally(() => process.exit(process.exitCode || 0));
} else if (["auth", "project"].includes(process.argv[2])) {
	require("./lib/cli-project-commands").run(process.argv.slice(2)).catch(err=>{
		console.error(`❌  ${err.message}`); process.exitCode=2;
	}).finally(()=>process.exit(process.exitCode || 0));
} else {

// -------- bash/zsh completion shortcut (must run before required-options parse) --------
if (process.argv.includes("--completion")) {
	const shellIdx = process.argv.indexOf("--completion") + 1;
	const shell = process.argv[shellIdx] && !process.argv[shellIdx].startsWith("-")
		? process.argv[shellIdx]
		: "bash";
	// The standalone executable embeds the scripts (completions/files.mjs); __dirname is the build machine's there.
	const embedded = process.versions.bun ? require("./completions/files.mjs").default : null;
	const completionPath = !/^[a-z]+$/.test(shell) ? null : embedded ? (Object.hasOwn(embedded, shell) ? embedded[shell] : null) : path.join(__dirname, "completions", `vigievuln.${shell}`);
	try {
		if (!completionPath) throw new Error("unknown shell");
		process.stdout.write(fs.readFileSync(completionPath, "utf8"));
		process.exit(0);
	} catch (_) {
		console.error(`Completion for ${shell} not available.`);
		process.exit(1);
	}
}

// -------- --set-nvd-key shortcut (must run before required-options parse) --------
if (process.argv.includes("--set-proxy-cache-token") || process.argv.includes("--unset-proxy-cache-token")) {
	const config = require("./lib/config");
	config.set("proxyCacheTokenOrigin", null);
	if (process.argv.includes("--unset-proxy-cache-token")) config.set("proxyCacheToken", null);
	else {
		const token = process.argv[process.argv.indexOf("--set-proxy-cache-token") + 1];
		if (!token || token.startsWith("-")) { console.error("--set-proxy-cache-token requires a key"); process.exit(1); }
		config.set("proxyCacheToken", token);
	}
	console.log("Proxy key configuration updated in " + config.CONFIG_PATH);
	process.exit(0);
}
if (process.argv.includes("--set-proxy-cache") || process.argv.includes("--unset-proxy-cache")) {
	const config = require("./lib/config");
	if (process.argv.includes("--unset-proxy-cache")) {
		if (config.get("sourceProfile") === "proxy") {
			console.error("The saved source profile requires this proxy. Run 'vigievuln setup --mode direct --sources all' (or choose us/eu) to explicitly switch to direct sources, or run setup to select another proxy.");
			process.exit(2);
		}
		config.set("proxyCache", null);
		console.log("Proxy cache removed from " + config.CONFIG_PATH);
	} else {
		const value = process.argv[process.argv.indexOf("--set-proxy-cache") + 1];
		if (!value || !(/^(vigievuln|default)$/i.test(value) || /^https?:\/\/[^\s]+$/i.test(value))) {
			console.error("--set-proxy-cache requires vigievuln, default, or an http(s) URL");
			process.exit(1);
		}
		config.set("proxyCache", value);
		console.log("Proxy cache saved to " + config.CONFIG_PATH);
	}
	process.exit(0);
}
if (process.argv.includes("--set-nvd-key")) {
	const config = require("./lib/config");
	const idx = process.argv.indexOf("--set-nvd-key");
	const key = process.argv[idx + 1];
	if (!key || key.startsWith("-")) {
		console.error(chalk.red("❌  --set-nvd-key requires a key argument"));
		console.error("   Get one (free, instant) at https://nvd.nist.gov/developers/request-an-api-key");
		process.exit(1);
	}
	config.set("nvd_api_key", key);
	console.log(chalk.green("✅ NVD API key saved to") + " " + chalk.cyan(config.CONFIG_PATH));
	console.log(chalk.gray("   Rate limit: 50 requests per 30 s instead of 5."));
	process.exit(0);
}
if (process.argv.includes("--show-config")) {
	const config = require("./lib/config");
	const cfg = config.load();
	const masked = { ...cfg };
	if (masked.nvd_api_key) masked.nvd_api_key = masked.nvd_api_key.slice(0, 8) + "…" + masked.nvd_api_key.slice(-4);
	if (masked.proxyCacheToken) masked.proxyCacheToken = "***";
	if (masked.registries && typeof masked.registries === "object") {
		masked.registries = Object.fromEntries(Object.entries(masked.registries).map(([eco, list]) =>
			[eco, (list || []).map(r => ({ ...r, auth: r.auth ? "***" : undefined, token: r.token ? "***" : undefined }))]));
	}
	console.log(JSON.stringify(masked, null, 2));
	console.log(chalk.gray("Config file: " + config.CONFIG_PATH));
	process.exit(0);
}

if (process.argv.includes("--list-app-plugins")) {
	const { allApplicationPlugins } = require("./lib/applications/plugins");
	for (const plugin of allApplicationPlugins()) {
		console.log(`${plugin.id}\t${plugin.version}\tinventory: ${plugin.capabilities.inventory}\tadvisories: ${plugin.capabilities.advisories || "unavailable"}`);
	}
	process.exit(0);
}

// -------- --proxy <url> / serve-cache --upstream-proxy <url> (re-exec, before anything runs) --------
// A corporate forward proxy for EVERY outbound request. Node's built-in fetch only
// honours HTTP(S)_PROXY with NODE_USE_ENV_PROXY set at process start (verified: the
// env is read at bootstrap — setting it mid-run is silently ignored), so the process
// re-execs itself with the env applied and the child takes over. The sentinel env
// prevents recursion. A --proxy-cache URL given in the same command is added to
// NO_PROXY: traffic to the shared cache is local and must not enter the tunnel.
if (!process.env.__FAD_PROXY_REEXEC__) {
	const { parseProxyFlag, runtimeSupportsEnvProxy, reexecWithProxy } = require("./lib/cache/proxy-cache");
	const corpProxy = parseProxyFlag();
	if (corpProxy) {
		const proxyUrl = require("./lib/cache/proxy-cache").normaliseProxyUrl(corpProxy);
		if (!proxyUrl.url) {
			console.error(chalk.red(`❌  ${process.argv[2] === "serve-cache" ? "--upstream-proxy" : "--proxy"} expects an http(s) proxy (${proxyUrl.error}), got "${proxyUrl.shown}"`));
			process.exit(2);
		}
		if (!runtimeSupportsEnvProxy()) {
			console.warn(chalk.yellow(`⚠️  Node ${process.versions.node} ignores HTTP(S)_PROXY for fetch (needs Node 22.21, 24 or later, or bun) — continuing anyway`));
		}
		let noProxyHost = null;
		const pcIdx = process.argv.indexOf("--proxy-cache");
		const pcUrl = pcIdx > -1 && process.argv[pcIdx + 1] && !process.argv[pcIdx + 1].startsWith("-") ? process.argv[pcIdx + 1] : null;
		if (pcUrl) { try { noProxyHost = new URL(pcUrl).hostname; } catch { /* ignore */ } }
		reexecWithProxy({ proxyUrl: proxyUrl.url, noProxy: noProxyHost, argv:originalArgv });
		return; // the child owns the run; this process just relays its exit code
	}
}

// -------- --add-repo / --remove-repo / --list-repos (run before program.parse) --------
if (process.argv.includes("--add-repo") || process.argv.includes("--remove-repo") || process.argv.includes("--list-repos")) {
	const config = require("./lib/config");
	const { SUPPORTED } = require("./lib/providers/registries");
	const ecoErr = eco => {
		if (!SUPPORTED.includes(eco)) {
			console.error(chalk.red(`❌  unknown ecosystem "${eco}". Supported: ${SUPPORTED.join(", ")}`));
			process.exit(1);
		}
	};
	if (process.argv.includes("--list-repos")) {
		const map = config.getRegistryMap();
		const ecos = Object.keys(map).filter(e => (map[e] || []).length);
		if (!ecos.length) {
			console.log(chalk.gray("No custom registries configured (public registries are always the fallback)."));
		} else {
			for (const eco of ecos) {
				console.log(chalk.bold(`${eco} (tried in order, then public):`));
				for (const r of map[eco]) {
					const authMark = (r.auth || r.token) ? chalk.yellow(" [auth]") : "";
					console.log(`  • ${chalk.cyan(r.name)} → ${r.url}${authMark}`);
				}
			}
		}
		process.exit(0);
	}
	if (process.argv.includes("--add-repo")) {
		const idx = process.argv.indexOf("--add-repo");
		const [eco, name, url] = [process.argv[idx + 1], process.argv[idx + 2], process.argv[idx + 3]];
		if (!eco || !name || !url || [eco, name, url].some(a => a.startsWith("-"))) {
			console.error(chalk.red("❌  --add-repo requires <ecosystem> <name> <url>"));
			console.error("   Example: vigievuln --add-repo npm verdaccio https://npm.acme/ --token TOK");
			console.error("   Maven:   vigievuln --add-repo maven nexus https://nexus.acme/maven-public/ --auth user:pass");
			process.exit(1);
		}
		ecoErr(eco);
		const authIdx = process.argv.indexOf("--auth");
		const tokIdx = process.argv.indexOf("--token");
		config.addRegistry(eco, name, url, {
			auth: authIdx > -1 ? process.argv[authIdx + 1] : null,
			token: tokIdx > -1 ? process.argv[tokIdx + 1] : null,
		});
		console.log(chalk.green(`✅ Added ${eco} registry "${name}" → ${url}`));
		process.exit(0);
	}
	if (process.argv.includes("--remove-repo")) {
		const idx = process.argv.indexOf("--remove-repo");
		const [eco, name] = [process.argv[idx + 1], process.argv[idx + 2]];
		if (!eco || !name || [eco, name].some(a => a.startsWith("-"))) {
			console.error(chalk.red("❌  --remove-repo requires <ecosystem> <name>"));
			process.exit(1);
		}
		ecoErr(eco);
		const removed = config.removeRegistry(eco, name);
		console.log(removed ? chalk.green(`✅ Removed ${eco} registry "${name}"`) : chalk.yellow(`⚠️  No ${eco} registry named "${name}"`));
		process.exit(removed ? 0 : 1);
	}
}

if (process.argv.includes('--prepare-offline') && (process.argv.includes('--export-cache') || process.argv.includes('--import-cache'))) {
	console.error(chalk.red('❌  cache prepare cannot be combined with cache import or export.'));
	process.exit(2);
}
// -------- --export-cache / --import-cache (handled before program.parse) --------
if (process.argv.includes("--export-cache") || process.argv.includes("--import-cache")) {
	(async () => {
		try {
		// Resolve the same profile layers as a scan before the early archive command.
		const { Command } = require("commander");
		const archiveProgram = new Command().allowUnknownOption(true).allowExcessArguments(true)
			.option("--config <file>").option("--source-profile <profile>").option("--cache-dir <directory>")
			.option("--proxy-cache <url>").option("--vigievuln-proxy [domain]");
		archiveProgram.parse(process.argv);
		const layersApi = require("./lib/options-env");
		const layers = layersApi.loadLayers({ configPath: archiveProgram.opts().config, program: archiveProgram });
		let archiveOptions = layersApi.applyLayers(archiveProgram, layers, require("./lib/config").load());
		archiveOptions = { ...archiveOptions, ...require("./lib/service/hosted-proxy").resolveHostedProxy({ ...archiveOptions, offline: true }) };
		archiveOptions = require("./lib/scan/source-profile").applySourceProfile(archiveOptions).options;
		const proxyOrigin = archiveOptions.sourceProfile === "proxy" || (archiveOptions.cacheDir && archiveOptions.proxyCache) ? require("./lib/cache/proxy-scope").proxyOrigin(archiveOptions.proxyCache) : null;
        const customRoot = archiveOptions.cacheDir ? path.resolve(archiveOptions.cacheDir) : null;
        if (proxyOrigin && customRoot) fs.mkdirSync(customRoot, {recursive:true,mode:0o700});
        const cacheDir = proxyOrigin ? require("./lib/cache/proxy-scope").proxyScope(proxyOrigin, customRoot ? {root:customRoot} : {}) : customRoot || require("./lib/cache/directory").getCacheDir();
		const { exportCache, importCache } = require("./lib/cache/archive");
		const verbose = process.argv.includes("--verbose");
		const exportIdx = process.argv.indexOf("--export-cache");
		const importIdx = process.argv.indexOf("--import-cache");
			if (exportIdx !== -1) {
				const dest = process.argv[exportIdx + 1];
				if (!dest || dest.startsWith("-")) {
					console.error(chalk.red("❌  --export-cache requires a destination path (e.g. vigievuln-cache.tar.gz)"));
					process.exit(1);
				}
				if (process.argv.includes("--include-config")) console.warn(chalk.yellow("⚠  --include-config is ignored: the cache bundle never contains config.json (it holds API keys)."));
				const { path: out, size, excluded, scope } = await exportCache(dest, { sourceDir: cacheDir, proxyOrigin });
				const mb = (size / 1024 / 1024).toFixed(2);
				console.log(chalk.green(`✅ Cache exported (${mb} MB) → ${out}`));
				console.log(chalk.gray(`   Source: ${cacheDir}`));
				console.log(chalk.gray(`   Scope: ${scope === 'project' ? 'last prepared project' : 'complete local cache'}`));
				if (excluded?.length) console.log(chalk.gray(`   Local configuration excluded: ${excluded.join(", ")}`));
			} else {
				const src = process.argv[importIdx + 1];
				if (!src || src.startsWith("-")) {
					console.error(chalk.red("❌  --import-cache requires a source path"));
					process.exit(1);
				}
				const force = process.argv.includes("--force");
				const replace = process.argv.includes("--replace");
				const phases = {validating:'Checking bundle contents',extracting:'Extracting SQLite database',checking:'Checking SQLite integrity',merging:'Merging SQLite cache'};
				const { dir, mode, stats } = await importCache(src, { force, replace, targetDir: cacheDir, proxyOrigin,
					onProgress: ({phase}) => { if (phases[phase]) console.error(chalk.gray(`   ${phases[phase]}…`)); } });
				if (mode === "merge") {
					console.log(chalk.green(`✅ Cache merged → ${dir}`));
				console.log(chalk.gray(`   SQLite database merged with local entries.`));
					if (stats.skipped.length) console.warn(chalk.yellow(`   Cache entries not imported: ${stats.skipped.join(", ")}`));
				} else {
					console.log(chalk.green(`✅ Cache imported → ${dir}`));
				console.log(chalk.gray(`   SQLite database installed; local configuration retained.`));
					if (stats.skipped.length) console.warn(chalk.yellow(`   Cache entries not imported: ${stats.skipped.join(", ")}`));
				}
			}
			process.exit(0);
		} catch (err) {
			console.error(chalk.red(`❌  ${err.message}`));
			process.exit(1);
		}
	})();
	return;
}

// -------- `fad diff <baseline.json> <current.json>` subcommand (pre-parse) --------
// Standalone differential audit between two findings JSON exports. Mirrors the other
// pre-parse intercepts so it never collides with the main option set (which requires -s).
if (process.argv[2] === "diff") {
	const { diffFindings, summarizeDiff, newProductionCveCount, isProductionCve, validateFindingsDocument, baselineProjectWarning } = require("./lib/findings/diff");
	const rest = process.argv.slice(3);
	// The value of an option is not an input file.
	const valued = new Set(["--report-json", "--lang"]);
	const positionals = rest.filter((a, i) => !a.startsWith("-") && !valued.has(rest[i - 1]));
	const lIdx = rest.indexOf("--lang");
	const lang = require("./lib/reports/i18n").normaliseLocale(lIdx > -1 ? rest[lIdx + 1] : "en");
	const [basePath, curPath] = positionals;
	const failOnNew = rest.includes("--fail-on-new");
	const jIdx = rest.indexOf("--report-json");
	const jsonOut = jIdx > -1 && rest[jIdx + 1] && !rest[jIdx + 1].startsWith("-") ? rest[jIdx + 1] : null;
	if (!basePath || !curPath) {
		console.error(chalk.red("❌  usage: vigievuln diff <baseline.json> <current.json> [--report-json <file>] [--fail-on-new] [--lang <code>]"));
		process.exit(2);
	}
	let baseDoc, curDoc;
	try { baseDoc = validateFindingsDocument(JSON.parse(fs.readFileSync(basePath, "utf8"))); }
	catch (e) { console.error(chalk.red(`❌  cannot read baseline ${basePath}: ${e.message}`)); process.exit(2); }
	try { curDoc = validateFindingsDocument(JSON.parse(fs.readFileSync(curPath, "utf8"))); }
	catch (e) { console.error(chalk.red(`❌  cannot read current ${curPath}: ${e.message}`)); process.exit(2); }
	const baselineWarning = baselineProjectWarning(baseDoc, curDoc);
	if (baselineWarning) console.error(chalk.yellow(`⚠  ${baselineWarning.message}`));
	const d = diffFindings(baseDoc, curDoc);
	const s = summarizeDiff(d);
	const newProd = newProductionCveCount(d);
	// The terminal rendering of the delta (vigievuln-delta/1, lib/reports/delta): the template of
	// lib/reports/templates/builtin/default/alerts/terminal.<lang>.txt, every event at every level.
	// "1 critique, 2 majeures": the severity words of the scale, in the form that agrees with the count.
	const S = require("./lib/reports/html/app/severity.js");
	const plurals = S.SETS.final.plurals[lang] || S.SETS.final.plurals.en;
	const counted = (k, n) => { const [one, many] = plurals[S.indexOf(k)].split("|"); return `${n.toLocaleString(lang === "fr" ? "fr-FR" : "en-US")} ${(lang === "fr" ? n < 2 : n === 1) ? one : many}`; };
	const sev = Object.entries(s.cve.addedBySeverity).filter(([, n]) => n).map(([k, n]) => counted(k, n)).join(", ") || (lang === "fr" ? "aucune" : "none");
	const delta = require("./lib/reports/delta").buildDelta(baseDoc, curDoc, { level: "low" });
	process.stdout.write("\n" + require("./lib/reports/text").renderTerminal(delta, { lang, ascii: require("./lib/ui").asciiSigns(),
		extra: { files: { baseline: basePath, current: curPath }, production: { added: newProd, bySeverity: sev } } }) + "\n");
	if (jsonOut) {
		const out = { tool: "vigievuln", kind: "fad-diff/1", baseline: basePath, current: curPath, summary: s, diff: d,
			warnings: baselineWarning ? [baselineWarning] : [] };
		try {
			fs.mkdirSync(path.dirname(path.resolve(jsonOut)), { recursive: true });
			fs.writeFileSync(jsonOut, JSON.stringify(out, null, 2) + "\n");
		} catch (err) {
			console.error(chalk.red(`❌  cannot write diff report to ${jsonOut}: ${err.message}`));
			process.exit(2);
		}
		console.log(chalk.green(`\n✅ ${lang === "fr" ? "Différences écrites" : "Differences written"} → ${jsonOut}`));
	}
	console.log();
	if (failOnNew && s.cve.unassessedAddedProduction) {
		console.error(lang === "fr" ? "Impossible de dire si toutes les vulnérabilités de production actuelles sont nouvelles\u00a0: la référence est incomplète ou ne les couvre pas toutes."
			: "Cannot tell whether every current production finding is new: the baseline is incomplete or does not cover them all.");
		process.exit(2);
	}
	process.exit(failOnNew && newProd > 0 ? 1 : 0);
}

// -------- `vigievuln serve-cache` subcommand (pre-parse) --------
// A long-running shared cache for the public data sources. Other instances point at it
// with `--proxy-cache http://host:port` and stop making their own upstream calls:
// one lookup per URL per TTL for the whole fleet, served from a persistent on-disk
// store that survives restarts (and ships inside --export-cache archives). Mirrors
// the other pre-parse intercepts so it never collides with the main option set.
if (process.argv[2] === "serve-cache") {
	const arg = (name, def) => {
		const i = process.argv.indexOf(name);
		return i > -1 && process.argv[i + 1] && !process.argv[i + 1].startsWith("-") ? process.argv[i + 1] : def;
	};
	const port = parseInt(arg("--port", "8321"), 10);
	const host = arg("--host", "127.0.0.1");
	const cacheDir = arg("--cache-dir", null);
	const ttlS = parseInt(arg("--ttl", "0"), 10);
	const maxMb = parseFloat(arg("--max-body-mb", "32"));
	const token = arg("--token", null);
	const swr = !process.argv.includes("--no-swr");
	// --upstream-proxy was already applied by the pre-parse re-exec above (it must be
	// in the environment at process start); read it back just for the banner.
	const upstreamProxy = arg("--upstream-proxy", null);
	// API keys the SERVER injects upstream, so the instances behind it need none:
	// flags > env > persisted config. Same wire formats as the scan-side lanes
	// (lib/providers/nvd/enrich.js `apiKey` header, Wordfence/GitHub `Authorization: Bearer`).
	const { getNvdApiKey } = require("./lib/config");
	const keys = {
		nvd: arg("--nvd-key", null) || process.env.NVD_API_KEY || getNvdApiKey() || null,
		wordfence: arg("--wordfence-key", null) || process.env.WORDFENCE_API_KEY || null,
		github: arg("--github-token", null) || process.env.GITHUB_TOKEN || null,
	};
	const { startProxyCacheServer, DEFAULT_CACHE_DIR, CLIENT_CACHE_DIR, createCacheStore } = require("./lib/cache/proxy-cache");
	const storeDir = path.resolve(cacheDir || DEFAULT_CACHE_DIR());
	// The scan's per-pass caches and the shared server base are two different roles:
	// a store sharing the client's cache.sqlite would be bundled/swapped by --export-cache /
	// --import-cache together with the client's own caches. Separate databases, always.
	const clientRoot = path.resolve(CLIENT_CACHE_DIR());
	if (storeDir === clientRoot) {
		console.warn(chalk.yellow(`⚠️  --cache-dir is the client cache directory (${clientRoot}) — --export-cache/--import-cache would bundle or swap the shared base together with the scan's own caches. Keep the two stores separate.`));
	}
	// --seed <dump.manifest.json>: fill the store from a vigievuln dump before serving
	// (an air-gapped relay seeded from a signed build). --trust-key <public.pem> makes the
	// signature mandatory; the payload sha256 is always checked. --seed-only exits after.
	const seedManifest = arg("--seed", null);
	const trustKey = arg("--trust-key", null);
	const seeding = !seedManifest ? Promise.resolve() : (async () => {
		const { openDump, seedResourceStore, keyFingerprint } = require("./lib/cache/dump-format");
		const publicKeyPem = trustKey ? fs.readFileSync(trustKey, "utf8") : null;
		const { manifest, payloadPath } = await openDump(seedManifest, { publicKeyPem });
		if (!publicKeyPem) console.warn(chalk.yellow("⚠️  --seed without --trust-key: integrity checked (sha256), origin NOT verified"));
		else console.log(chalk.gray(`   signature ok — key ${keyFingerprint(publicKeyPem)}`));
		const r = await seedResourceStore(createCacheStore(storeDir), payloadPath);
		console.log(chalk.green(`✅  seeded from ${manifest.id} (${manifest.createdAt}): ${r.imported} entries imported, ${r.kept} kept (fresher locally)`));
		if (process.argv.includes("--seed-only")) process.exit(0);
	})();
	seeding.then(() => startProxyCacheServer({
		port, host,
		store: createCacheStore(storeDir),
		overrideTtlMs: ttlS > 0 ? ttlS * 1000 : null,
		maxBodyBytes: maxMb * 1024 * 1024,
		maxTransferBytes: Number(arg("--max-transfer-mb", "1024")) * 1024 * 1024,
		maxStoreBytes: Number(arg("--max-store-mb", "2048")) * 1024 * 1024,
		upstreamTimeoutMs: Number(arg("--upstream-timeout", "120")) * 1000,
		maxConcurrent: Number(arg("--max-concurrent", "16")),
		maxEntries: Number(arg("--max-entries", "10000")),
		token, swr, keys,
	})).then(({ server, url }) => {
		console.log(chalk.green(`✅  proxy-cache listening on ${url}`));
		console.log(chalk.gray(`   store:    ${storeDir}  (persists across restarts; separate from the scan's own cache database)`));
		console.log(chalk.gray(`   upstream: ${upstreamProxy ? "via corporate proxy" : "direct"}`));
		console.log(chalk.gray(`   stats:    ${url}/__stats    clear: POST ${url}/__clear`));
		const active = Object.entries(keys).filter(([, v]) => v).map(([k]) => k);
		console.log(chalk.gray(`   api keys: ${active.length ? active.join(", ") + " (injected upstream; instances behind --proxy-cache need none)" : "none configured (client-sent credentials are forwarded as-is)"}`));
		console.log(chalk.gray(`   point scans at it with:  --proxy-cache ${url}`));
		if (host === "0.0.0.0" && !token) console.log(chalk.yellow("⚠️  bound on all interfaces without --token: anyone on the network can read/drive this cache"));
		const stop = () => server.close(() => process.exit(0));
		process.on("SIGINT", stop);
		process.on("SIGTERM", stop);
	}).catch(err => {
		console.error(chalk.red(`❌  serve-cache failed to start: ${err.message}`));
		process.exit(1);
	});
	return;
}

const USAGE = `scan <path|zip|descriptor.json> [options]
       vigievuln watch <command> [options]
       vigievuln login | logout | whoami`;

// Every help surface names the running build: a user reading `--help` (or a bare
// invocation) is often checking WHICH version they have before reporting something.
const TITLE_LINE = `${ui.TITLE_A} v${pkg.version} · ${ui.TITLE_B}`;

program
	.name(pkg.name)
	.version(pkg.version, "-v, --version", "print the version number")
	.showHelpAfterError()
	.addHelpText("beforeAll", () => chalk.cyan(TITLE_LINE) + "\n")
	.usage(USAGE)
	.description(require("./lib/cli-command-routing").COMMAND_HELP.trim())
	.option("-t, --target <dir>", "extraction mode: write the cleaned tree to this directory (a non-empty one requires --force)")
	// Not a requiredOption: --import-anonymized scans a descriptor with no source tree.
	.addOption(new (require("commander").Option)("--src <src>", "internal source argument").hideHelp())
	.option("--config <file>", "load default options from a trusted JSON file")
	.option("--source-profile <profile>", "operators of the data sources to use: all (default), us, eu or proxy")
	.option("-d, --disable <list>", "turn off features that are on by default (comma-separated; tokens below)")
	.option("-a, --activate <list>", "turn on features that are off by default (comma-separated; tokens below)")
	.option("-r, --report <list>", "outputs to write, comma-separated: html,doc,xlsx,sbom,csaf,json,sarif (default: html,json)")
	.option("--help-all", "show every option, including the cache and configuration ones")
	.option("-e, --exclude <regex>", "leave out the dependencies whose groupId or name matches, e.g. '^(client|private)\\.'")
	.option("--exclude-path <glob...>", "leave sub-paths out of the walk (gitignore-style glob, relative to the scanned directory); repeatable")
	.option("--no-default-excludes", "walk everything, including node_modules/vendor/target/…")
	.option("--verbose", "print more detail while scanning")   // -v is the version flag; verbose is long-form only
	// Freshness: one strategy and two durations (lib/freshness/options.js); the former options are aliases for one minor version.
	.option("--freshness <strategy>", "online (default), cached, offline or strict: how saved data is used and when a report is complete (table below)")
	.option("--refresh-after <[family|source=]duration>", "ask a source again past this age: 90s, 30m, 6h, 7d, 0 (always) or never; e.g. nvd=24h (repeatable)", (v, p) => [...(p || []), v])
	.option("--max-age <[family|source=]duration>", "a saved check older than this no longer counts (its results stay, dated); e.g. 30d, kev=72h (repeatable)", (v, p) => [...(p || []), v])
	.option("--quiet", "print only the findings and the verification statement")
	.option("--include-minor", "also count the CVEs a distribution rates without security impact in the images scanned (Debian \"unimportant\", Ubuntu \"negligible\")")
	.addOption(new (require("commander").Option)("--force-update", "former name of --refresh-after 0").hideHelp())
	.addOption(new (require("commander").Option)("--reuse-stable-advisories", "ignored: a record unchanged for a year is reused by the freshness policy").default(true).hideHelp())
	.addOption(new (require("commander").Option)("--no-reuse-stable-advisories", "ignored").hideHelp())
	.addOption(new (require("commander").Option)("--stable-advisory-age-days <days>", "ignored").argParser(Number).hideHelp())
	// Defaults: report + transitive + allLibs all ON. Use --no-* to disable.
	.option("--no-report", "write no output file; the scan, the terminal summary and the --fail-on gate still run (CI gate)")
	.option("--no-transitive", "skip transitive dependency resolution")
	.option("--no-all-libs", "skip the registry queries: newer versions (outdated check) and presence on Maven Central")
	.option("--no-osv", "skip OSV.dev, the aggregated open-source advisory database")
	.addOption(new (require("commander").Option)("--advisory-query-ttl <hours>", "former name of --refresh-after advisories=<hours>h").hideHelp())
	.option("--no-ruby-advisories", "skip the Ruby advisory database for RubyGems dependencies (rubysec/ruby-advisory-db, the data `bundler-audit` reads: advisories OSV does not carry)")
	.option("--no-packagist-audit", "skip the Packagist security advisories for Composer dependencies (the data `composer audit` queries: CVEs that OSV carries without Composer coordinates)")
	.option("--no-nvd", "skip NIST NVD enrichment of matched CVEs")
	.option("--nvd-cpe-match", "also match dependencies against NVD CPE version ranges (low precision: about 12% of the findings it adds were corroborated by another scanner; a triage aid)")
	.option("--no-epss", "skip EPSS (FIRST.org exploit-prediction) enrichment")
	.option("--no-eol", "skip the end-of-life check (endoflife.date)")
	.option("--no-kev", "skip CISA KEV (known-exploited) enrichment")
	.option("--no-euvd", "skip ENISA EUVD enrichment (EUVD ID and ENISA catalogue of exploited vulnerabilities)")
	.option("--no-gcve", "skip independent GCVE advisory collection and matching")
	.addOption(new (require("commander").Option)("--gcve-offline", "former name of --refresh-after gcve=never").hideHelp())
	.option("--no-certfr", "skip CERT-FR (ANSSI) advisory references")
	// Output family: each --report-<type> takes an OPTIONAL path (omit → default name
	// under --report-output). With NO --report-* flag at all, HTML + findings JSON are written
	// by default. --no-report writes nothing (scan + gate only).
	.option("--report-html [file]", "write the self-contained HTML report (default: <report-output>/cve-report.html)")
	.option("--report-template <dir|name>", "brand template of the HTML report: a directory with template.json, or a name (~/.config/vigie-vuln/templates/<name> on Linux, or bundled: default, atelier-exemple)")
	.option("--report-var <key=value>", "value of a variable the report template declares (repeatable)", (v, p) => [...(p || []), v])
	.option("--report-url <url>", "where the HTML report will be published (http/https): copied tickets, prompts and JSON then carry links to it")
	.option("--report-html-legacy", "write the HTML report with the previous renderer (kept for one minor version)")
	.option("--report-doc [file]", "write the Word-compatible .doc report (default: <report-output>/cve-report.doc)")
	.option("--report-xlsx [file]", "write an Excel workbook (default: <report-output>/findings.xlsx)")
	.option("--report-sbom [file]", "write a CycloneDX 1.6 SBOM, vulnerabilities inline (default: <report-output>/sbom.cdx.json)")
	.option("--report-csaf [file]", "write a CSAF 2.0 VEX document (default: <report-output>/csaf-vex.json)")
	.option("--report-json [file]", "write a flat machine-readable findings JSON (default: <report-output>/findings.json)")
	.option("--report-sarif [file]", "write a SARIF 2.1.0 log for GitHub/GitLab code scanning (default: <report-output>/fad.sarif)")
	.option("--fail-on <level>", "exit 1 when a production finding reaches <level>: low, medium, high, critical, kev (known exploited) or none, or eol for an end-of-life runtime or framework; combine with commas", "none")
	.option("--baseline <file>", "compare this scan with a previous findings.json (adds the changes chapter)")
	.option("--fail-on-new", "exit 1 when a production CVE finding is new since --baseline")
	.option("--fail-on-incomplete [capabilities]", "exit 2 when the report is partly checked for these capabilities: inventory, advisories, recipes, sources (default: inventory,advisories,sources); the report is written")
	.option("--no-checksums", "don't write a SHA256SUMS integrity manifest alongside the report files")
	.option("--ignore <file>", "triage file: CVE IDs and coordinate globs to suppress")
	.option("--vex <file>", "read a CSAF VEX document and suppress what it marks not affected or fixed")
	.option("--licenses", "detect licenses and check the copyleft policy (off by default)")
	.option("--offline", "no network: the saved data, as it is (= --freshness offline)")
	.option("--timeout <duration>", "stop network lookups after this running time (90s, 15m, 2h); the report is still written and says what was not checked")
	.option("--source-timeout <source=duration,...>", "time budget per source, e.g. nvd=5m,osv=10m; a spent budget stops that source only")
	.option("--no-nvd-mirror", "do not fall back to the fkie-cad/nvd-json-data-feeds mirror when NVD does not answer")
	.option("--retries <n>", "retries before a data source is marked unavailable, waiting 5+n s each; 0 for none", "5")
	.option("--proxy-cache <url|vigievuln|default>", "shared data-source cache or official VigieVuln proxy")
	.option("--proxy-rate-limit-wait-ms <milliseconds>", "maximum proxy retry wait per request (default: 45000)", Number)
	.option("--allow-insecure-http", "allow unencrypted HTTP to the selected proxy for this invocation")
	.option("--set-proxy-cache <url|vigievuln|default>", "save the proxy cache for future scans")
	.option("--unset-proxy-cache", "remove the saved proxy cache")
	.option("--set-proxy-cache-token <token>", "save a proxy key for future scans")
	.option("--unset-proxy-cache-token", "remove the saved proxy key")
	.option("--vigievuln-proxy [domain]", "legacy hosted cache option: fr or com")
	.option("--proxy-cache-token <token>", "authenticate to a shared proxy-cache server (or set VIGIEVULN_PROXY_CACHE_TOKEN)")
	.option("--proxy <url>", "corporate proxy for all requests")
	.option("--set-nvd-key <key>", "save an NVD API key in config.json of the configuration directory (10× faster NVD enrichment)")
	.option("--show-config", "print the persisted configuration (config.json)")
	.option("--export-cache <file>", "export the SQLite cache as a tar.gz bundle (excludes local configuration)")
	.option("--import-cache <file>", "merge a previously exported archive into the cache directory (keeps the local cache; the configuration is never touched; the newest entry wins)")
	.option("--replace", "with --import-cache: replace the cache database instead of merging (the previous one is kept as .bak unless --force; the configuration is never touched)")
	.option("--include-config", "deprecated, ignored: the cache bundle never contains config.json (it holds API keys)")
	.option("--export-anonymized <file>", "offline: write a path-free dependency descriptor and exit")
	.option("--prepare-project <file>", "offline: prepare a path-free project descriptor for review")
	.option("--import-anonymized <file>", "online, without a source tree: scan a descriptor to warm the caches")
	.option("--prepare-offline <file>", "prepare a project archive from an anonymized descriptor")
	.option("--output <file>", "archive destination for --prepare-offline")
	.option("--force", "allow replacing a non-empty --target directory; with --import-cache --replace, skip the backup")
	.option("-o, --report-output <dir>", "report output directory", "./vigievuln-report")
	.option("--ignore-test", "leave test-scoped dependencies out of the report")
	.addOption(new (require("commander").Option)("--cve-refresh", "former name of --refresh-after cveproject=0").hideHelp())
	.addOption(new (require("commander").Option)("--cve-offline", "former name of --refresh-after cveproject=never").hideHelp())
	.option("--osv-db", "enable matching against locally stored OSV advisories")
	.option("--no-osv-db", "skip range matching against locally stored OSV advisories")
	.addOption(new (require("commander").Option)("--osv-db-refresh", "former name of --refresh-after osv=0").hideHelp())
	.option("--snyk", "run Snyk on the cleaned POMs and merge its findings into the report (requires --target)")
	.option("--typosquat", "flag npm and PyPI dependencies whose name is one edit away from a popular package (heuristic typosquat/slopsquat detection)")
	.option("--no-retire", "skip the retire.js scan of vendored JavaScript")
	.option("--no-vendored-js-inventory", "list only the vulnerable vendored JavaScript libraries, not every one identified")
	.addOption(new (require("commander").Option)("--retire-refresh", "former name of --refresh-after retire=0").hideHelp())
	.option("--transitive-depth <n>", "maximum depth of transitive resolution", "20")
	.option("--ecosystem <list>", "auto, all, or a comma-separated list of codec IDs", "auto")
	.option("--app-plugins <list>", "auto, none, all, or a comma-separated list of bundled application plugins", "auto")
	.option("--scan-context <kind>", "what the application input is: source, installation or component", "source")
	.option("--list-app-plugins", "list bundled application plugins and their qualified capabilities")
	.option("--private-component <path>", "mark an application component path private; repeatable", (value, list = []) => [...list, value])
	.option("--public-component <path=slug>", "verify a public WordPress plugin/theme catalogue slug; repeatable", (value, list = []) => [...list, value])
	.option("--wordfence-feed <file>", "local Wordfence v3 vulnerability feed JSON snapshot for WordPress advisories")
	.option("--drupal-advisories <file>", "local packages.drupal.org security-advisories JSON snapshot")
	.option("--wordfence-live", "query Wordfence advisories (targeted software projection through a proxy; direct feed requires a client key)")
	.option("--wordfence-feed-url <url>", "override the official Wordfence v3 production-feed URL for a live scan; custom URLs require a client API key")
	.option("--wordfence-api-key <key>", "Wordfence v3 bearer key for a live feed (or set WORDFENCE_API_KEY)")
	.option("--drupal-advisories-live [url]", "query the official packages.drupal.org security-advisories API live for the inventoried Drupal packages")
	.option("--prestashop-advisories <file>", "local PrestaShop GitHub security-advisories JSON snapshot (the publisher's own machine feed)")
	.option("--prestashop-advisories-live [url]", "query the official PrestaShop GitHub security-advisories feed live for the inventoried PrestaShop components")
	.option("--typo3-advisories <file>", "local TYPO3 GitHub security-advisories JSON snapshot (the publisher's own machine feed)")
	.option("--typo3-advisories-live [url]", "query the official TYPO3 GitHub security-advisories feed live for the inventoried TYPO3 components")
	.option("--spip-advisories <file>", "local NVD SPIP security-advisories JSON snapshot (the only machine-readable SPIP source)")
	.option("--spip-advisories-live [url]", "query the NVD SPIP product CVEs (cpe:2.3:a:spip:spip) live for the observed SPIP core version")
	.option("--wp-checksums <file>", "local api.wordpress.org core checksums JSON snapshot to compare the WordPress core files against")
	.option("--wp-checksums-live [url]", "fetch the official api.wordpress.org core checksums live and compare the WordPress core files; divergences are diagnostics, not CVEs")
	.option("--wp-checksums-locale <locale>", "locale of the WordPress distribution checksums reference", "en_US")
	.addOption(new (require("commander").Option)("--max-advisory-age <duration>", "former name of --max-age").hideHelp())
	.option("--no-maven", "skip the Maven codec")
	.option("--no-gradle", "skip the Gradle codec")
	.option("--no-npm", "skip the npm codec")
	.option("--no-yarn", "skip the Yarn codec")
	.option("--no-nuget", "skip the NuGet (C#/.NET) codec")
	.option("--no-composer", "skip the Composer (PHP) codec")
	.option("--no-pypi", "skip the PyPI (Python) codec")
	.option("--no-go", "skip the Go codec")
	.option("--no-cargo", "skip the Rust (Cargo) codec")
	.option("--no-ruby", "skip the Ruby (Bundler) codec")
	.option("--no-cpp", "skip Conan lockfiles and text manifests, Meson wraps and git submodules")
	.option("--no-binaries", "skip the committed native binaries (.dll/.exe/.so/.dylib)")
	.option("--no-image-retire", "disable RetireJS inspection of image contents")
	.option("--image-retire", "scan bundled JavaScript in image contents with RetireJS (excludes package stores)", false)
	.option("--images", "analyse the container images a source tree declares", false)
	.option("--no-images", "skip image declaration discovery and image analysis in source-tree scans")
	.option("--images-only", "scan only the container images the project declares (Dockerfile, Compose, Kubernetes…), into ./vigievuln-report-images: dependencies, CMS instances, binaries and certificates are left to a scan without this option")
	.option("--image-platform <os/arch[/variant]>", "image platform when no platform is declared", "linux/amd64")
	.option("--no-jars", "skip the Maven coordinates of embedded .jar/.war/.ear archives")
	.option("--no-certs", "skip the committed certificates, private and public keys (PEM/SSH/PuTTY/PGP) and keystores")
	.option("--no-hidden-text", "skip the search for runs of invisible Unicode characters in text files")
	.option("--cert-expiry-days <n>", "warn on certificates expiring within N days", "90")
	.option("--lang <code>", "report language, en or fr: the report's own texts and CWE titles, never the advisory texts", "en")
	.option("--eol-support", "also report frameworks and runtimes whose active (bug-fix) support has ended but that still receive security fixes (status: unsupported)")
	.option("--no-js", "skip the npm and Yarn manifests even if present (alias of -d npm,yarn)")
	.option("--repo <eco=url...>", "extra registry as <ecosystem>=<url>, tried before the public one; repeatable")
	.option("--add-repo <eco>", "persist a registry: --add-repo <ecosystem> <name> <url> [--auth user:pass] [--token TOK]")
	.option("--remove-repo <eco>", "remove a persisted registry: --remove-repo <ecosystem> <name>")
	.option("--list-repos", "list configured registries (grouped by ecosystem) and exit")
	.option("--auth <user:pass>", "basic authentication for --add-repo")
	.option("--token <token>", "bearer token for --add-repo")
	.option("--completion <shell>", "print the shell completion script (bash or zsh)")
	.option("--third-party-notices", "print the licenses and notices of the libraries VigieVuln is distributed with, and exit");

// The -d / -a vocabularies, laid out once under the options instead of wrapped inside two
// option descriptions where they cost fifteen lines.
program.addHelpText("after", `
  -d  eol nvd nvd-mirror osv packagist-audit ruby-advisories epss kev euvd gcve certfr retire transitive all-libs checksums
      osv-db report vendored-js-inventory default-excludes
      maven gradle npm yarn nuget composer pypi go ruby cargo cpp js jars binaries certs hidden-text images
  -a  images licenses eol-support typosquat snyk osv-db nvd-cpe-match
  e.g.  vigievuln scan . -d nvd,epss,certs -a licenses,typosquat -o ./audit
  --help-all lists the individual flags these replace.  Full guide: docs/USAGE.md

${require("./lib/freshness/options").HELP}`);
// -d / -a fold thirty-six boolean flags into two lists. The flags still WORK — hiding them
// costs nothing and breaks no existing script, whereas removing them would break every one
// in the wild to achieve the same one-screen help. --help-all shows them.
if (!process.argv.includes("--help-all")) {
	const { foldedFlags } = require("./lib/cli-groups");
	const { ADMIN_FLAGS, REPORTS } = require("./lib/cli-groups");
	const folded = new Set([...foldedFlags(), ...ADMIN_FLAGS, ...REPORTS.map(r => `--report-${r}`),
		"--images", "--report-template", "--report-var", "--report-url", "--report-html-legacy", "--image-retire", "--no-image-retire", "--image-platform", "--reuse-stable-advisories", "--no-reuse-stable-advisories", "--stable-advisory-age-days", "--proxy-rate-limit-wait-ms",
		"--source", "--list-app-plugins", "--scan-context", "--private-component", "--public-component", "--wordfence-live", "--wordfence-feed", "--drupal-advisories", "--wordfence-feed-url", "--drupal-advisories-live", "--prestashop-advisories", "--prestashop-advisories-live", "--typo3-advisories", "--typo3-advisories-live", "--spip-advisories", "--spip-advisories-live", "--wp-checksums", "--wp-checksums-live", "--wp-checksums-locale", "--source-timeout", "--vigievuln-proxy", "--fail-on-incomplete", "--proxy-cache-token", "--prepare-offline", "--output"]);
	for (const opt of program.options) if (folded.has(opt.long)) opt.hidden = true;
} else {
	process.argv = process.argv.map(a => a === "--help-all" ? "--help" : a);
}
// Back-compat: -V was the version flag before -v was freed from --verbose. commander
// allows a single short flag per option, so alias it in argv rather than declare it.
if (process.argv.includes("-V")) process.argv = process.argv.map(a => a === "-V" ? "--version" : a);
// Back-compat: license detection is now OFF by default (enable with --licenses).
// A legacy `--no-licenses` is therefore a no-op — drop it so old invocations don't
// trip commander's unknown-option error.
if (process.argv.includes("--no-licenses")) process.argv = process.argv.filter(a => a !== "--no-licenses");
// -------- bare invocation → a mini help --------
// Typing just the tool's name is a question ("what is this, which version, how do I
// run it"), not a malformed command; commander's "required option --src" error answers
// none of it. Runs before parse so that error never fires. Exit stays non-zero: nothing
// was scanned, so this must not read as a clean run to a CI job that mis-invoked it.
// A lone --verbose is included: verbose modifies a scan, and there is no scan here, so it
// would otherwise die on "required option --src" without answering what the user asked.
const BARE_ARGV = (!routedCommand?.sourceInput && process.argv.length <= 2)
	|| (process.argv.length === 3 && process.argv[2] === "--verbose");
if (BARE_ARGV) {
	ui.banner(pkg.version);
	console.log(`
  Audit a source tree for ${chalk.bold("vulnerable")}, ${chalk.bold("end-of-life")}, ${chalk.bold("obsolete")} and ${chalk.bold("outdated")} dependencies.
  Maven · Gradle · npm · Yarn · pnpm · Composer · PyPI · NuGet · Go · Ruby · Rust · C/C++ (Conan) — no build tool needed.

  ${chalk.cyan("vigievuln scan <dir>")}                    full report: vulnerabilities, end of life, obsolete, outdated
  ${chalk.cyan("vigievuln scan <input> --offline")}        air-gapped: the warmed cache only, no network
  ${chalk.cyan("vigievuln scan <input> --fail-on high")}   CI gate: exit 1 on a high or critical production finding
  ${chalk.cyan("vigievuln watch add <name> <dir>")}        keep a project under watch, alert when it changes
  ${chalk.cyan("vigievuln system watch add <name> /")}     the same for this host, an inventory or an image
  ${chalk.cyan("vigievuln login | logout | whoami")}       account session on the hosted service
  ${chalk.cyan("vigievuln project status")}                list your projects on the hosted service

  ${chalk.dim("-h, --help")} for every option · ${chalk.dim("-v, --version")} · ${chalk.dim("docs/USAGE.md")} for the full guide
`);
	process.exit(1);
}

program.parse(process.argv);

const options = program.opts();
// Layered config: CLI flags > explicitly selected config file (--config, JSON) >
// FAD_CHECKER_ENV (a CLI-flag string) > global config.json (configuration directory) >
// commander defaults. A file/env value fills an option only if the CLI didn't
// set it. `registries` are unioned separately (below). Source has src/source aliases.
const { loadLayers, applyLayers } = require("./lib/options-env");
let _layers = { fileLayer: {}, envLayer: {}, envRepos: [] };
try {
	_layers = loadLayers({ cwd: process.cwd(), configPath: options.config, program });
} catch (err) {
	console.error(chalk.red(`❌  ${err.message}`));
	process.exit(1);
}
Object.assign(options, applyLayers(program, _layers, require("./lib/config").load()));
// A strategy without network (--freshness offline, the configuration's preset) is an --offline run.
try { require('./lib/freshness/options').applyOfflineStrategy(options); }
catch (err) { console.error(chalk.red(`❌  ${err.message}`)); process.exit(2); }
if (options.prepareOffline) {
	if (options.importAnonymized || !options.output || options.offline || options.src || options.source) {
		console.error(chalk.red('❌  cache prepare requires a descriptor and --output, runs online, and cannot be combined with a source path or --import-anonymized.'));
		process.exit(2);
	}
	if (path.resolve(options.prepareOffline) === path.resolve(options.output)) {
		console.error(chalk.red('❌  archive destination must differ from the descriptor.'));
		process.exit(2);
	}
	options.importAnonymized=options.prepareOffline;
} else if (options.output) {
	console.error(chalk.red('❌  --output is used with cache prepare.'));
	process.exit(2);
}
// An anonymized export is strictly local, including proxy resolution and preflight.
if (options.exportAnonymized || options.prepareProject) options.offline = true;
if (!options.offline && /^http:\/\//i.test(String(options.proxyCache || ''))) {
	try {
		const {proxyOrigin,requireHttpConsent,HTTP_WARNING}=require('./lib/cache/proxy-scope');
		const config=require('./lib/config'), origin=proxyOrigin(options.proxyCache);
		const allowed=program.getOptionValueSource('allowInsecureHttp') === 'cli' && !!options.allowInsecureHttp;
		ui.warn(HTTP_WARNING);
		if (!allowed && config.get('insecureHttpOrigin') !== origin && process.stdin.isTTY && process.stderr.isTTY) {
			process.stderr.write(`Allow unencrypted HTTP to ${origin}? [y/N] `);
			const input=Buffer.alloc(1024), n=require('node:fs').readSync(0,input,0,input.length,null);
			if (!/^y(?:es)?$/i.test(input.subarray(0,n).toString('utf8').trim())) throw new Error('Scan cancelled: HTTP connection not approved.');
			config.set('insecureHttpOrigin',origin);
		}
		requireHttpConsent(origin,{acceptedOrigin:config.get('insecureHttpOrigin'),allow:allowed});
	} catch (err) { console.error(chalk.red(`❌  ${err.message}`)); process.exit(2); }
}
let hostedAccountSession = null;
if (!options.offline && !options.proxyCacheToken && !process.env.VIGIEVULN_PROXY_CACHE_TOKEN && !process.env.FAD_PROXY_CACHE_TOKEN &&
	(options.vigievulnProxy || /^(default|vigievuln|https:\/\/api\.vigievuln\.(fr|com)\/?$)$/i.test(String(options.proxyCache || "")))) {
	try { hostedAccountSession = require("./lib/service/account-session").createAccountSessionStore().read(); }
	catch (err) { console.error(chalk.red(`❌  ${err.message}`)); process.exit(2); }
}
try { Object.assign(options, require("./lib/service/hosted-proxy").resolveHostedProxy({ ...options, allowProxyLogin: !!hostedAccountSession || !!(process.stdin.isTTY && process.stderr.isTTY) })); }
catch (err) { console.error(chalk.red(`❌  ${err.message}`)); process.exit(2); }
// An explicitly anonymous server must not receive an inherited key from a
// different setup. An explicit CLI/environment/file token still takes priority.
if (options.proxyCache && require('./lib/config').get('proxyAnonymousOrigin') === String(options.proxyCache).replace(/\/+$/, '') &&
    !program.getOptionValueSource('proxyCacheToken')?.match(/^(cli|env)$/) &&
    !Object.hasOwn(_layers.fileLayer, 'proxyCacheToken') && !Object.hasOwn(_layers.envLayer, 'proxyCacheToken') &&
    !process.env.VIGIEVULN_PROXY_CACHE_TOKEN && !process.env.FAD_PROXY_CACHE_TOKEN) options.proxyCacheToken = null;
const savedProxyTokenOrigin = require('./lib/config').get('proxyCacheTokenOrigin');
if (options.proxyCache && options.proxyCacheToken && savedProxyTokenOrigin &&
    !program.getOptionValueSource('proxyCacheToken')?.match(/^(cli|env)$/) &&
    !Object.hasOwn(_layers.fileLayer, 'proxyCacheToken') && !Object.hasOwn(_layers.envLayer, 'proxyCacheToken') &&
    !process.env.VIGIEVULN_PROXY_CACHE_TOKEN && !process.env.FAD_PROXY_CACHE_TOKEN &&
    savedProxyTokenOrigin !== String(options.proxyCache).replace(/\/+$/, '')) {
	console.error(chalk.red('❌  The saved proxy key belongs to another server. Sign in to the configured proxy or provide its key explicitly.'));
	process.exit(2);
}
// A saved official account key must never follow a changed proxy URL to an
// unrelated service. Custom proxies require a token supplied for this run.
if (options.proxyCache && !options.vigievulnProxy && options.proxyCacheToken &&
    !program.getOptionValueSource('proxyCacheToken')?.match(/^(cli|env)$/) &&
    !Object.hasOwn(_layers.fileLayer, 'proxyCacheToken') && !Object.hasOwn(_layers.envLayer, 'proxyCacheToken') &&
    !process.env.VIGIEVULN_PROXY_CACHE_TOKEN && !process.env.FAD_PROXY_CACHE_TOKEN &&
    require('./lib/config').get('proxyCacheTokenOrigin') !== String(options.proxyCache).replace(/\/+$/, '')) {
	console.error(chalk.red('❌  A saved proxy key cannot be sent to a custom proxy. Supply its token explicitly for this run.'));
	process.exit(2);
}
// --source CLI alias → src (applyLayers already maps the file/env JSON 'source' key).
if (!options.src && options.source) options.src = options.source;

// Grouped and individual switches have the same layer precedence. Direct
// switches win over conflicting groups in the same layer.
{
	const { applyLayeredGroups } = require("./lib/cli-groups");
	const { applyReports } = require("./lib/cli-groups");
	const { errors } = applyLayeredGroups(options, { program, layers: _layers, globalStore: require("./lib/config").load() });
	errors.push(...applyReports(options, options.report && options.report !== true ? options.report : "").errors);
	if (errors.length) {
		for (const e of errors) console.error(chalk.red(`❌  ${e}`));
		process.exit(2);
	}
}
if (options.offline && options.snyk) {
	console.error(chalk.red('❌  --snyk requires network access and cannot be combined with --offline.'));
	process.exit(1);
}
if (options.imagePlatform && (() => { try { require('./lib/images/registry').parsePlatform(options.imagePlatform); return false; } catch { return true; } })()) {
	console.error(chalk.red('❌  --image-platform must be os/architecture[/variant] or os(osversion)/architecture[/variant].'));
	process.exit(2);
}
// Images of a project can yield far more findings than its dependencies: --images-only keeps
// them in a report of their own, so a scan without it stays the dependency report.
if (options.imagesOnly) {
	if (program.getOptionValueSource('images') === 'cli' && options.images === false) { console.error(chalk.red('❌  --images-only cannot be combined with --no-images.')); process.exit(2); }
	if (options.importAnonymized || options.prepareOffline || options.exportAnonymized || options.prepareProject) { console.error(chalk.red('❌  --images-only applies to a source tree scan: vigievuln scan <path> --images-only.')); process.exit(2); }
	options.images = true;
	options.certs = false;
	options.hiddenText = false;
	if (program.getOptionValueSource('reportOutput') !== 'cli') options.reportOutput = "./vigievuln-report-images";
}
// The freshness policy of the run: --freshness, --refresh-after, --max-age, the configuration's
// `freshness` section and the options they replace (lib/freshness/options.js).
if (options.forceUpdate && (options.offline || options.exportAnonymized || options.prepareProject)) {
	console.error(chalk.red('❌  --force-update requires an online scan or cache preparation.'));
	process.exit(2);
}
try { ({ policy: options.freshnessPolicy, notices: options.freshnessNotices } = require('./lib/freshness/options').policyFromOptions(options)); }
catch (err) { console.error(chalk.red(`❌  ${err.message}`)); process.exit(2); }
// The lanes' lifetime of saved consultations follows the policy; no lane bounds what it reads.
options.advisoryQueryTtlMs = require('./lib/freshness/options').laneTtl(options.freshnessPolicy);
options.maxAdvisoryAgeMs = 0;
for (const [key, value] of Object.entries(require('./lib/freshness/options').laneFlags(options.freshnessPolicy))) if (value) options[key] = true;
let profileWarnings = [], profileNotices = [];
try {
	const explicit = name => program.getOptionValueSource(name) === 'cli' || (name === 'osvDb' && String(options.activate || '').split(',').includes('osv-db'));
	const result = require('./lib/scan/source-profile').applySourceProfile(options, {explicit});
	Object.assign(options, result.options); profileWarnings = result.warnings; profileNotices = result.notices || [];
	for (const warning of profileWarnings) ui.warn(warning);
} catch (err) { console.error(chalk.red(`❌  ${err.message}`)); process.exit(2); }
if (options.sourceProfile === 'proxy') {
	try {
		const scoped = require('./lib/cache/proxy-scope').proxyScope(options.proxyCache);
		require('./lib/cache/directory').setActiveCacheDir(scoped);
	} catch (err) { console.error(chalk.red(`❌  ${err.message}`)); process.exit(2); }
}
const deps2Exclude = options.exclude ? new RegExp(options.exclude) : null;
const verbose = !!options.verbose;

// ---- Source health: a remote source that goes dark must not produce a quiet hole ----
// Online only, and installed before the first request of the run (collection and the Maven
// existence check both fetch before the report flow starts). Every module goes through
// globalThis.fetch, so wrapping it once covers all of them — and a lookup served from the
// warm cache issues no request at all, which IS the "100% from cache, stay silent" rule.
const sourceHealth = createSourceHealth();
// The cancellation, and when the run met no network at all (lib/scan/source-health), a line that says so.
function cancellationText(reasons, lang) {
	const text = require('./lib/scan/reliability').cancellation(reasons, lang), down = sourceHealth.networkDown();
	if (!down) return text;
	return text + '\n' + (lang === 'fr'
		? `Pas de réseau : ${down.code} pour ${down.host} (le résolveur de noms ou une route est injoignable) ; les sources n’ont pas été réessayées. Relancer avec le réseau, ou hors ligne (--offline) avec des données enregistrées.`
		: `No network: ${down.code} for ${down.host} (the name resolver or a route could not be reached); the sources were not retried. Run again with the network, or offline (--offline) with saved data.`);
}
// Image registries supply dependency artifacts, while advisory requests retain
// their configured proxy route. Never send a VigieVuln proxy token to a registry.
const registryFetch = globalThis.fetch;
const officialAccountFetch = options.sourceProfile === 'proxy' && options.vigievulnProxy && !options.offline
	? require('./lib/scan/source-profile').officialAccountFetch(globalThis.fetch) : null;
try { setRetryAttempts(options.retries == null ? 5 : options.retries); }
catch (err) { console.error(chalk.red(`❌  ${err.message}`)); process.exit(2); }
// Circuits per source, time budgets, the resume watch and the refresh policy of this run
// (lib/scan/network-run.js). A source the proxy fails may be asked directly unless the
// proxy-only profile forbids it.
let networkRun;
try { networkRun = require('./lib/scan/network-run').startNetworkRun(require('./lib/scan/network-run').networkOptions(options), {offline: !!options.offline}); }
catch (err) { console.error(chalk.red(`❌  ${err.message}`)); process.exit(2); }
if (networkRun.circuits) require("./lib/providers").configureResourceRoute({circuits: networkRun.circuits, resumeWatch: networkRun.resumeWatch, directFallback: options.sourceProfile !== 'proxy', notify: null});
if (!options.offline) {
	// The mirror/registry rotations report their own exhaustion (their requests bypass the
	// guard: they carry their own AbortSignal and failover).
	setActiveLedger(sourceHealth);
	const onRetry = require('./lib/scan/source-health').displaySourceRetry;
	const baseFetch = options.sourceProfile === 'proxy'
		? require('./lib/scan/source-profile').proxyOnlyFetch(globalThis.fetch, options.proxyCache)
		: globalThis.fetch;
	// Public data clients call getResource(provider, type, params); configure its
	// transport once, before any lookup. Custom registry URLs stay direct.
	if (options.proxyCache) {
		const { configureResourceRoute } = require("./lib/providers");
		const { createCacheStore } = require("./lib/cache/proxy-cache");
		try {
			configureResourceRoute({ proxyUrl: options.proxyCache, hosted: !!options.vigievulnProxy, resetRateLimit:true, proxyRateLimitMaxWaitMs:options.proxyRateLimitWaitMs,
				token: options.proxyCacheToken || (process.env.VIGIEVULN_PROXY_CACHE_TOKEN ?? process.env.FAD_PROXY_CACHE_TOKEN) || null,
				health: sourceHealth, fetcher: baseFetch, onRetry,
				store: options.vigievulnProxy ? null : createCacheStore(require("node:path").join(require("./lib/cache/directory").getCacheDir(), "resource-cache")),
				hostedStore: options.vigievulnProxy ? createCacheStore(require("node:path").join(require("./lib/cache/directory").getCacheDir(), "hosted-resources", require("node:crypto").createHash("sha256").update(options.proxyCache).digest("hex"))) : null });
		} catch (err) {
			console.error(chalk.red(`❌  ${err.message}`));
			process.exit(2);
		}
		if (verbose) console.log(chalk.gray(`   proxy-cache: ${options.proxyCache}`));
	}
	globalThis.fetch = guardedFetch({
		health: sourceHealth,
		fetch: baseFetch,
		onRetry,
	});
} else if (options.proxyCache) {
	console.warn(chalk.yellow("⚠️  --proxy-cache ignored (--offline makes no requests at all)"));
}
/**
 * The final coverage check decides whether the scan may publish its results.
 */
function warnIfDegraded(handledKeys = []) {
	const bad = sourceHealth.unreportedOutages(handledKeys);
	if (!bad.length) return;
	ui.warn(`Sources unavailable: ${bad.map(s => s.id).join(", ")}.`);
}

// Validate --fail-on early: an unrecognised value (typo like "hgih", wrong case)
// must HARD-FAIL, never silently disable the CI gate.
// An empty value (an unset CI variable: --fail-on "$LEVEL") is refused as well, never read as "no gate".
if (options.failOn != null) {
	const { parseFailOn, LEVELS: FAIL_ON_LEVELS } = require("./lib/findings/gate");
	const levels = parseFailOn(options.failOn);
	if (!levels) {
		console.error(chalk.red(String(options.failOn).trim() === ""
			? `❌  --fail-on is empty (an unset variable?): give one of ${FAIL_ON_LEVELS.join(", ")} (comma-separated), or leave the option out`
			: `❌  invalid --fail-on "${options.failOn}" — expected one of: ${FAIL_ON_LEVELS.join(", ")} (comma-separated)`));
		process.exit(2);
	}
	if (levels.includes("eol") && options.eol === false) {
		console.error(chalk.red("❌  --fail-on eol needs the end-of-life check: remove --no-eol / -d eol"));
		process.exit(2);
	}
	if (levels.includes("kev") && options.kev === false) {
		console.error(chalk.red("❌  --fail-on kev needs the exploitation check: remove --no-kev / -d kev"));
		process.exit(2);
	}
	options.failOn = levels.join(",");
}
try { require('./lib/freshness/outcome').requiredCapabilities(options.failOnIncomplete); }
catch (err) { console.error(chalk.red(`❌  ${err.message}`)); process.exit(2); }
let baselineDoc = null;
if (options.failOnNew && !options.baseline) {
	console.error(chalk.red("❌  --fail-on-new requires --baseline <findings.json>"));
	process.exit(2);
}
if (options.baseline) {
	try {
		baselineDoc = require("./lib/findings/diff").validateFindingsDocument(JSON.parse(fs.readFileSync(options.baseline, "utf8")));
	} catch (err) {
		console.error(chalk.red(`❌  cannot read baseline ${options.baseline}: ${err.message}`));
		process.exit(2);
	}
}
// A report template that does not validate stops the run before the scan: a branded report never
// goes out with half of its brand (exit 2).
if (options.report !== false) {
	try { require("./lib/reports/html/options").checkReportOptions(options); }
	catch (err) { console.error(chalk.red(`❌  ${err.message}`)); process.exit(2); }
}
// Read-only when no target is given. No need for an explicit --test flag.
const readOnly = !options.target;
// -t is an EXTRACTION step (walk + link the reactor + cleaned tree + POM analysis),
// not a scan. The vulnerability scan only joins the run when something explicitly
// needs its output: a Snyk merge, a report file, or a CI gate.
const scanRequested = !!(options.snyk || options.baseline || options.failOnNew
	|| options.failOnIncomplete
	|| (options.failOn && options.failOn !== "none")
	|| [options.reportHtml, options.reportDoc, options.reportXlsx, options.reportSbom, options.reportCsaf, options.reportJson, options.reportSarif].some(v => v !== undefined));
const extractOnly = !readOnly && !scanRequested;

// --src is required for every mode except --import-anonymized (which scans a
// descriptor and has no source tree).
if (!options.src && !options.importAnonymized) {
	console.error(chalk.red("❌  scan requires an input path, ZIP or descriptor"));
	process.exit(1);
}
if (options.src && options.importAnonymized) {
	console.warn(chalk.yellow("⚠️  the dependency descriptor supplies the scan input"));
}

function assertSafeExtractionTarget() {
	if (!options.src || !options.target) return;
	// --force may replace --target before writing, so it must NOT overlap --src in
	// EITHER direction: not the same dir, not a subdir of --src, and — the
	// catastrophic case — not a PARENT of --src (which would delete the source tree
	// and everything beside it).
	let srcAbs;
	try { srcAbs = fs.realpathSync(path.resolve(options.src)); }
	catch { console.error(chalk.red("❌  scan input must exist")); process.exit(1); }
	const targetInput = path.resolve(options.target);
	const targetStat = fs.lstatSync(targetInput, { throwIfNoEntry: false });
	if (targetStat && (!targetStat.isDirectory() || targetStat.isSymbolicLink())) {
		console.error(chalk.red("❌  --target must be a real directory, not a file or symlink"));
		process.exit(1);
	}
	let ancestor = targetInput;
	const suffix = [];
	while (!fs.existsSync(ancestor) && path.dirname(ancestor) !== ancestor) {
		suffix.unshift(path.basename(ancestor));
		ancestor = path.dirname(ancestor);
	}
	const tgtAbs = path.join(fs.realpathSync(ancestor), ...suffix);
	const relFromSrc = path.relative(srcAbs, tgtAbs); // target as seen from src
	const relToSrc = path.relative(tgtAbs, srcAbs);   // src as seen from target
	const targetInsideSrc = !relFromSrc || (!relFromSrc.startsWith("..") && !path.isAbsolute(relFromSrc));
	const srcInsideTarget = !relToSrc || (!relToSrc.startsWith("..") && !path.isAbsolute(relToSrc));
	if (targetInsideSrc || srcInsideTarget) {
		console.error(chalk.red("❌  --target must not overlap the scan input"));
		process.exit(1);
	}
	if (targetStat) {
		if (fs.readdirSync(targetInput).length && !options.force) {
			console.error(chalk.red("❌  --target is non-empty; pass --force to replace it"));
			process.exit(1);
		}
	}
}
assertSafeExtractionTarget();

// Shared by source scans and descriptor imports, so the air-gapped warm-up also
// refreshes presence. Only per-entry, repository-scoped 404/410 evidence is trusted.
const MAVEN_EXISTS_CACHE_PATH = require("path").join(require("./lib/maintenance/outdated").CACHE_DIR, "maven-exists-cache.json");
async function classifyMavenLibs(ids, repos) {
	const { loadJsonCache, saveJsonCache } = require("./lib/maintenance/outdated");
	const { MAX_AGE_MS, discardUnverifiedEntries, checkMavenLibExist } = require("./lib/providers/maven/presence");
	const cache = loadJsonCache(MAVEN_EXISTS_CACHE_PATH);
	const migrated = discardUnverifiedEntries(cache);
	let probeRepos = repos;
	if (!options.offline) {
		probeRepos = await require("./lib/providers/maven/repo").reachableRepos(repos, { timeoutMs: 5000 });
		if (!probeRepos.length) ui.warn("no Maven repository reachable: existence check skipped, cache reused; pass --offline on an air-gapped machine");
	}
	const noNetwork = options.offline || !probeRepos.length;
	const fresh = cache.meta?.fetchedAt && require('./lib/cache/policy').fresh(cache.meta.fetchedAt, MAX_AGE_MS);
	const previous = !fresh && !noNetwork ? {entries:cache.entries,fetchedAt:cache.meta?.fetchedAt} : null;
	if (!fresh && !noNetwork) cache.entries = {};
	const limit = pLimit(10);
	const results = await Promise.all([...new Set(ids)].map(id => limit(async () => {
		const [g, a] = id.split(":");
		return { id, found: await checkMavenLibExist(g, a, probeRepos, cache, { offline: noNetwork, configuredRepos: repos }) };
	})));
	if (!noNetwork) cache.meta = { fetchedAt: Date.now() };
	if (!noNetwork) require('./lib/cache/policy').preserveEntries(cache,previous);
	if (!noNetwork || migrated) saveJsonCache(MAVEN_EXISTS_CACHE_PATH, cache);
	const absent = results.filter(r => r.found === false).map(r => r.id);
	const unknown = results.filter(r => r.found === null).length;
	if (absent.length) {
		ui.warn(`${ui.count(absent.length, "library", "libraries")} absent from every configured Maven repository (possibly private):`);
		for (const id of absent.slice(0, 10)) ui.info(chalk.magenta(id));
		if (absent.length > 10) ui.info(chalk.dim(`…and ${absent.length - 10} more`));
	}
	if (unknown) ui.info(chalk.dim(`${ui.count(unknown, "library", "libraries")} with unknown registry presence: warm the presence cache online to classify them`));
	return absent;
}

/**
 * Build an onProgress callback for the embedded-JAR scan so the user sees what's
 * happening — the scan reads + unzips archives synchronously and can block for a
 * while on big or numerous fat-jars (incl. the silent recursion through a fat-jar's
 * bundled libs). The scanner reports EVERY archive (top-level + nested):
 *   - On a TTY: one transient line, rewritten in place, naming the archive being
 *     read right now (so a long pause clearly points at the culprit). Cleared at end.
 *   - Off a TTY (CI/pipe): a throttled line every ~250 archives so logs show forward
 *     motion without being spammed, plus a start and a final summary line.
 * Returns a fresh closure per codec.
 */
function makeJarProgress() {
	let total = 0, lastLogged = 0;
	const STEP = 250;
	return (ev) => {
		if (!ev) return;
		if (ev.phase === "start") {
			total = ev.total || 0;
			if (total && !ui.isTTY) ui.info(chalk.dim(`scanning ${ui.count(total, "embedded archive")} (.jar/.war/.ear)…`));
		} else if (ev.phase === "scan" && total) {
			if (ui.isTTY) {
				const head = total ? `${ev.scanned}/${total}+` : String(ev.scanned);
				process.stdout.write(`\r  ${chalk.dim("·")} ${chalk.dim(`reading embedded JARs (${head})`)} ${chalk.dim(ev.path)}\x1b[K`);
			} else if (ev.scanned - lastLogged >= STEP) {
				lastLogged = ev.scanned;
				ui.info(chalk.dim(`… ${ui.count(ev.scanned, "archive")} read (current: ${ev.path})`));
			}
		} else if (ev.phase === "done") {
			if (total && ui.isTTY) process.stdout.write("\r\x1b[K");
			else if (total && !ui.isTTY) ui.info(chalk.dim(`scanned ${ui.count(ev.scanned, "archive")} → ${ui.count(ev.found, "embedded coordinate")}`));
		}
	};
}

/**
 * Run `fn` (sync or async) while telling the user which phase is in flight, so a
 * long pause is attributable instead of a silent hang. TTY: a transient line that's
 * cleared when done. Non-TTY: a plain "· <label> …" line. Either way, a phase that
 * takes >3s prints "· <label> took Ns" so slow steps self-report even without -v.
 */
async function timedPhase(label, fn) {
	if (ui.isTTY) process.stdout.write(`  ${chalk.dim("·")} ${chalk.dim(label + " …")}\x1b[K`);
	else ui.info(chalk.dim(label + " …"));
	const t0 = Date.now();
	try {
		return await fn();
	} finally {
		const ms = Date.now() - t0;
		if (ui.isTTY) process.stdout.write("\r\x1b[K");
		if (ms > 3000) ui.info(chalk.dim(`${label} took ${(ms / 1000).toFixed(1)}s`));
		else if (verbose) ui.info(chalk.dim(`${label} done in ${ms}ms`));
	}
}

let preparedSource;
(async function main() {
	if(options.src){preparedSource=await require("./lib/source-input").prepareSource(options.src);options.src=preparedSource.root;assertSafeExtractionTarget();}
	if (options.vigievulnProxy && !options.offline) {
		if (!options.proxyCacheToken) {
			try {
				const readline = require("node:readline");
				const { Writable } = require("node:stream");
				const ask = (prompt, secret = false) => new Promise(resolve => {
					process.stderr.write(prompt);
					const output = secret ? new Writable({ write(_chunk, _encoding, done) { done(); } }) : process.stderr;
					const rl = readline.createInterface({ input: process.stdin, output, terminal: true });
					rl.question("", answer => { rl.close(); if (secret) process.stderr.write("\n"); resolve(answer); });
				});
				if (hostedAccountSession) {
					const account = require("./lib/service/account-client").createAccountClient(officialAccountFetch ? {fetcher:officialAccountFetch} : {});
					const current = await account.me();
					await require("./lib/service/account-terms").requireTerms({account, terms:current.terms, ask});
					options.proxyCacheToken = await require("./lib/service/hosted-proxy").createProxyKey(account);
					require("./lib/config").set("proxyCacheToken", options.proxyCacheToken);
					require("./lib/config").set("proxyCacheTokenOrigin", null);
					require("./lib/providers").configureResourceRoute({proxyUrl:options.proxyCache,token:options.proxyCacheToken});
					console.error("Proxy key created from your signed-in account and saved for future scans.");
				} else {
				console.error("Sign in to your verified Vigie Vuln account to create a proxy key.");
				console.error("No account? Register at https://www.vigievuln.fr/account");
				const email = await ask("Email: ");
				const password = await ask("Password: ", true);
				options.proxyCacheToken = await require("./lib/service/hosted-proxy").loginForProxy({email,password,ask,...(officialAccountFetch ? {fetcher:officialAccountFetch} : {})});
				require("./lib/config").set("proxyCacheToken", options.proxyCacheToken);
				require("./lib/config").set("proxyCacheTokenOrigin", null);
				require("./lib/providers").configureResourceRoute({proxyUrl:options.proxyCache,token:options.proxyCacheToken});
				console.error("Proxy key saved for future scans.");
				}
			} catch (err) { console.error(chalk.red(`❌  ${err.message}`)); process.exitCode = 2; return; }
		}
		try { await require("./lib/service/hosted-proxy").checkHostedProxy(options.proxyCache, options.proxyCacheToken, globalThis.fetch, {waitBudgetMs:options.proxyRateLimitWaitMs}); }
		catch (err) { console.error(chalk.red(`❌  ${err.message}`)); process.exitCode = 2; return; }
	}
	ui.banner(pkg.version);

	// Build the Maven repo list once: persisted repos (from config.json)
	// + ad-hoc --repo URLs + Maven Central as final fallback. Used by transitive
	// resolution, outdated-version check, and existence check.
	const { getRegistryMap } = require("./lib/config");
	const { buildRepoList } = require("./lib/providers/maven/repo");
	const { buildRegistryList } = require("./lib/providers/registries");
	// One-off --repo eco=url (from the CLI and the env layer), grouped by ecosystem.
	const cliRepoMap = {};
	for (const spec of [...(options.repo || []), ...(_layers.envRepos || [])]) {
		const m = /^([a-z]+)=(.+)$/i.exec(String(spec));
		if (!m) { console.error(chalk.red(`❌  --repo expects <ecosystem>=<url>, got "${spec}"`)); process.exit(1); }
		(cliRepoMap[m[1]] ||= []).push({ url: m[2] });
	}
	// Union the registry sources: global config + config-file JSON + CLI/env one-offs.
	const fileRegMap = (_layers.fileLayer && _layers.fileLayer.registries) || {};
	const globalRegMap = getRegistryMap();
	const regMap = {};
	for (const eco of new Set([...Object.keys(globalRegMap), ...Object.keys(fileRegMap), ...Object.keys(cliRepoMap)])) {
		regMap[eco] = buildRegistryList(eco, [globalRegMap[eco], fileRegMap[eco], cliRepoMap[eco]]);
	}
	const registriesFor = eco => regMap[eco] || [];
	const mavenRepos = buildRepoList(regMap.maven || [], []); // appends Maven Central last

	// Walk-pruning: union --exclude-path globs across every config layer (CLI + file
	// + env + global), like registries. `defaultExcludes` (a scalar, false via
	// --no-default-excludes) already flowed through applyLayers.
	const excludePath = [...new Set([
		...(options.excludePath || []),
		...((_layers.fileLayer && _layers.fileLayer.excludePath) || []),
		...((_layers.envLayer && _layers.envLayer.excludePath) || []),
		...(require("./lib/config").get("excludePath") || []),
	].filter(Boolean))];
	const defaultExcludes = options.defaultExcludes !== false;
	const walkOpts = { excludePath, defaultExcludes };
	// Anonymized export (phase 1, --export-anonymized) is a purely local operation — parse the tree,
	// emit public coordinates, exit. Force offline so no source ever touches the network.
	if (options.exportAnonymized || options.prepareProject) options.offline = true;
	const runMode = options.prepareProject ? "offline (project descriptor preparation)" : options.exportAnonymized ? "offline (anonymized export · phase 1)"
		: options.importAnonymized ? "import descriptor"
		: (options.offline ? "offline" : "online");
	if (options.src) ui.kv("source", chalk.white(options.src));
	if (mavenRepos.length > 1) ui.kv("repos", chalk.white(mavenRepos.map(r => r.name).join(chalk.dim(" → "))));
	const otherRegs = Object.keys(regMap).filter(e => e !== "maven" && regMap[e].length);
	if (otherRegs.length) ui.kv("registries", chalk.white(otherRegs.map(e => `${e}:${regMap[e].length}`).join(" ")));
	if (excludePath.length) ui.kv("exclude-path", chalk.white(excludePath.join(chalk.dim(", "))));
	if (!defaultExcludes) ui.kv("default-excludes", chalk.yellow("off (walking node_modules/vendor/.git/…)"));
	ui.kv("mode", chalk.white(runMode));
	if (options.imagesOnly) ui.kv("scope", chalk.white("container images only") + chalk.dim(" — dependencies are scanned without --images-only"));
	// Never prints credentials, nor a URL that does not parse.
	if (options.proxyCache && !options.offline) ui.kv("proxy", chalk.white(require("./lib/reports/terminal").proxyLabel(options.proxyCache)));

	let wrotePom = 0;

	// --- Anonymized phase 2: import a descriptor instead of collecting ---
	// Scans the descriptor's public coordinates online to WARM the coordinate-keyed
	// caches (OSV/NVD/CVE/registry/EOL) + retire signatures. Pair with --export-cache.
	if (options.importAnonymized) {
		const { deserializeDeps } = require("./lib/inventory/deps-descriptor");
		let descriptor;
		try { descriptor = JSON.parse(fs.readFileSync(options.importAnonymized, "utf8")); }
		catch (e) { console.error(chalk.red(`❌  could not read --import-anonymized file: ${e.message}`)); process.exit(1); }
		let imported;
		try { imported = deserializeDeps(descriptor, { images: options.images }); }
		catch (e) { console.error(chalk.red(`❌  invalid descriptor: ${e.message}`)); process.exit(1); }
		const { resolved, activeIds, runMaven, runNpm, externalParents = [], importBoms = [], propertyOverrides = {}, applications = [], imageReferences = [], reactor } = imported;
		// Resolve the project and query its package versions below. A global OSV
		// seed is optional and must not be downloaded for a project archive.
		ui.section("Anonymized descriptor");
		ui.ok(`imported ${chalk.bold(ui.count(resolved.size, "dependency", "dependencies"))} across ${activeIds.join(", ") || "—"}`
			+ (applications.length ? ` · ${chalk.bold(ui.count(applications.length, "application"))} (${[...new Set(applications.map(a => a.type))].join(", ")})` : ""));
		if (options.offline) ui.warn("--offline: the caches are not warmed; this only renders again from a cache that is already warm");
		if (runMaven && !reactor) ui.warn("This descriptor lacks Maven module resolution information; the offline cache may be incomplete. Re-export the descriptor from the extracted manifests with this version.");
		if (!routedCommand?.descriptorScan && !resolved.size && !applications.length && !imageReferences.length) { ui.warn("the descriptor has no dependency or application: nothing to scan"); process.exit(0); }
		// Replay the external-parent / import-BOM backfill from the descriptor's carried hints.
		// Workflow B has no source tree here, so the mainline store-based backfill can't run —
		// without this, versionless deps (spring-boot-starter-*) stay unresolved and their CVE
		// caches never warm, forcing a SECOND air-gapped exchange. Online only (needs the POMs).
		if (runMaven && !options.offline && (externalParents.length || importBoms.length)) {
			const { resolveBomManagedVersions, backfillVersions } = require("./lib/codecs/maven/bom");
			const base = { repos: mavenRepos, offline: options.offline, verbose, effCache: new Map() };
			const mgmt = await resolveBomManagedVersions(importBoms, base);
			const parentMgmt = await resolveBomManagedVersions(externalParents, { ...base, via: "parent", propertyOverrides });
			for (const [k, v] of parentMgmt) if (!mgmt.has(k)) mgmt.set(k, v);
			const filled = backfillVersions(resolved, mgmt);
			if (filled) ui.ok(`backfilled ${chalk.bold(ui.count(filled, "version"))} from ${ui.count(externalParents.length, "parent")} and ${ui.count(importBoms.length, "BOM")} in the descriptor`);
		}
		// Warm retire signatures (online) so the archive carries them: the offline scan looks
		// for vendored JavaScript in any tree, with or without an npm manifest in the descriptor.
		if (!options.offline && options.retire !== false) {
			const { warmRetireSignatures } = require("./lib/providers/retire/scan");
			await warmRetireSignatures({ verbose });
		}
		// Warm the per-publisher CMS advisory snapshots the air-gapped phase 3 consumes
		// automatically (runner offline fallback): the Drupal feed is keyed by the
		// descriptor's drupal/* identities and PrestaShop/TYPO3 are whole-repository
		// feeds, so no source tree is needed. Application identities also justify SPIP
		// and WordPress snapshots; --wordfence-live can use a key held by the proxy.
		if (!options.offline && options.appPlugins !== "none") {
			const { warmCmsAdvisorySnapshots } = require("./lib/applications/snapshot-warm");
			try {
				const warmed = await warmCmsAdvisorySnapshots(resolved, {
					fetchImpl: (...args) => fetch(...args),
					advisoryCacheDir: path.join(require("./lib/cache/directory").getCacheDir(), "advisory-snapshots"),
					drupalUrl: typeof options.drupalAdvisoriesLive === "string" ? options.drupalAdvisoriesLive : undefined,
					prestashopUrl: typeof options.prestashopAdvisoriesLive === "string" ? options.prestashopAdvisoriesLive : undefined,
					typo3Url: typeof options.typo3AdvisoriesLive === "string" ? options.typo3AdvisoriesLive : undefined,
					spipUrl: typeof options.spipAdvisoriesLive === "string" ? options.spipAdvisoriesLive : undefined,
					applications,
					wordfenceApiKey: options.wordfenceApiKey || process.env.WORDFENCE_API_KEY || null,
					wordfenceUrl: options.wordfenceFeedUrl || undefined,
					wordfenceLive: !!(options.wordfenceLive || options.wordfenceFeedUrl),
					wpChecksumsLocale: options.wpChecksumsLocale || "en_US",
					nvdApiKey: require("./lib/config").getNvdApiKey(),
				});
				if (warmed.drupal) ui.ok(`Drupal advisory snapshot warmed (${ui.count(warmed.drupal, "package")}) → advisory-snapshots/ — carried by --export-cache, reused offline`);
				if (warmed.prestashop) ui.ok("PrestaShop advisory snapshot warmed → advisory-snapshots/ — carried by --export-cache, reused offline");
				if (warmed.typo3) ui.ok("TYPO3 advisory snapshot warmed → advisory-snapshots/ — carried by --export-cache, reused offline");
				if (warmed.spip) ui.ok("SPIP advisory snapshot warmed (NVD product CVEs) → advisory-snapshots/ — carried by --export-cache, reused offline");
				for (const version of warmed.wpChecksums) ui.ok(`WordPress checksums reference warmed (${version}) → advisory-snapshots/ — carried by --export-cache, reused offline`);
				if (warmed.wordfence) ui.ok("Wordfence advisories warmed (targeted identities in proxy mode) → advisory-snapshots/ — carried by --export-cache, reused offline without a key");
				if (warmed.wpvulnerability) ui.ok(`WPVulnerability advisories warmed (${warmed.wpvulnerability} public component queries) → advisory-snapshots/ — reused offline without a key`);
			}
			catch (error) {
				console.error(chalk.red(`❌  CMS advisory snapshot warming failed: ${error.message}`));
				process.exit(2);
			}
		}
		// --import-anonymized is a cache-WARMING step (pair with --export-cache), not a
		// reporting one: the path-bearing report is produced later, offline, from the warmed
		// cache against the real source tree. So suppress the default HTML+JSON output here
		// (still honor an explicit --report-<type> if a user really wants a path-free one).
		const anyReportRequested = [options.reportHtml, options.reportDoc, options.reportXlsx, options.reportSbom, options.reportCsaf, options.reportJson, options.reportSarif].some(v => v !== undefined);
		if (!anyReportRequested && !routedCommand?.descriptorScan) options.report = false;
		const privateLibIds = runMaven && options.allLibs
			? await classifyMavenLibs([...resolved.values()].filter(d => d.ecosystem === "maven")
				.map(d => `${d.namespace || d.groupId}:${d.name || d.artifactId}`), mavenRepos)
			: [];
		const warmedReport = await runReportFlow(resolved, { activeIds, runMaven, runNpm, privateLibIds, mavenRepos, regMap, collectWarnings: [], walkOpts, mavenStore: reactor?.store, mavenPropsByPom: reactor?.propsByPom, imageReferences });
		if (options.prepareOffline && !process.exitCode) {
			const scope=require('./lib/cache/airgap-project').buildProjectScope(resolved,{cves:warmedReport?.cveIds || [],imageReferences:warmedReport?.imageReferences || [],images:options.images});
			const cacheDir=require('./lib/cache/directory').getCacheDir();
			const proxyOrigin=options.sourceProfile==='proxy' ? require('./lib/cache/proxy-scope').proxyOrigin(options.proxyCache) : null;
			try {
				const result=await require('./lib/cache/archive').exportCache(options.output,{sourceDir:cacheDir,proxyOrigin,project:scope});
				ui.ok(`offline archive prepared: ${result.path} (${(result.size/1048576).toFixed(2)} MiB; ${scope.packages.length} packages)`);
			} catch(error) {console.error(chalk.red(`❌  could not prepare offline archive: ${error.message}`));process.exitCode=2;}
		}
		return;
	}

	// --- Codec detection + selection ---
	const { detectCodecs, allCodecs, getCodec } = require("./lib/codecs");
	const { resolveActiveCodecs } = require("./lib/codecs/select");
	const eco = (options.ecosystem || "auto").toLowerCase();
	const detected = options.imagesOnly ? []
		: (eco === "auto")
		? (await timedPhase("detecting ecosystems", () => detectCodecs(options.src, walkOpts))).map(c => c.id)
		: allCodecs().map(c => c.id);
	// The binary scanner is a cross-cutting catch-all (committed native libs in ANY
	// project), and detectCodecs' manifest-glob matcher misses versioned sonames
	// (libz.so.1). Always make it a candidate in auto mode; --no-binaries removes it.
	if (eco === "auto" && !options.imagesOnly && !detected.includes("binary")) detected.push("binary");
	const noCodecs = ["maven", "gradle", "npm", "yarn", "nuget", "composer", "pypi", "go", "ruby", "cargo", "cpp"].filter(id => options[id] === false);
	// `--no-binaries` maps to options.binaries (plural) but the codec id is `binary`.
	if (options.binaries === false) noCodecs.push("binary");
	const activeIds = options.imagesOnly ? [] : resolveActiveCodecs(eco, detected, { noCodecs, noJs: !options.js });
	const runMaven = activeIds.includes("maven");
	const runGradle = activeIds.includes("gradle");
	const runNpm = activeIds.includes("npm") || activeIds.includes("yarn");

	// --- Collect deps from every active codec into one Map (coordKeys never collide) ---
	// Section header first so the embedded-JAR scan can print live progress under it
	// (the scan reads + unzips archives synchronously and would otherwise block silently).
	ui.section("Collection");
	const resolved = new Map();
	let mavenCtx = null;
	let gradleCtx = null;
	let composerCtx = null;
	const collectWarnings = [];
	// Every descriptor file each codec actually parsed (tagged with its ecosystemType =
	// codec id), so the report's "Scanned dependency descriptors" appendix is a COMPLETE
	// inventory — including files parsed that contributed no scannable dep (ranges-only /
	// no lockfile), which would otherwise be invisible.
	const parsedManifests = [];
	const imageDiscovery = options.images === false ? { references: [], warnings: [] }
		: require('./lib/images/references').discoverImageReferences(options.src, walkOpts);
	// A declaration without platform gets the option's value. When that value is only the built-in default,
	// the reference keeps the fact: an image that has no such platform (a Windows image) is then scanned as it is.
	const imagePlatformAssumed = program.getOptionValueSource('imagePlatform') === 'default';
	for (const ref of imageDiscovery.references) if (!ref.platform) { ref.platform = options.imagePlatform; if (imagePlatformAssumed) ref.platformAssumed = true; }
	// Declarations and unresolved CI variables belong to image coverage details.
	// Only actual discovery failures enter the scan diagnostics.
	collectWarnings.push(...imageDiscovery.warnings);
	for (const id of activeIds) {
		if (id === "yarn") continue;   // the npm codec already collects yarn.lock
		const codec = getCodec(id);
		let res;
		try {
			res = await timedPhase(`collecting ${codec.label || id}`, () => codec.collect(options.src, { ignoreTest: !!options.ignoreTest, deps2Exclude, verbose, offline: !!options.offline, scanJars: options.jars !== false, srcRoot: options.src, excludePath, defaultExcludes, onJarProgress: makeJarProgress(), onBinaryProgress: null }));
		} catch (err) {
			console.warn(chalk.red(`❌  ${id} collect failed:`), chalk.dim(err.message));
			continue;
		}
		for (const [k, v] of res.deps) {
			// Maven and Gradle both key a coordinate as bare `g:a`. In a hybrid tree the second
			// codec used to OVERWRITE the first's record — a Gradle constraint on a coord a pom
			// declares turned the Maven dependency into a managed-only pin, dropped later. Keep
			// both: the later one is filed under a build-tool-qualified key (matching reads
			// groupId/artifactId, not the key).
			const prev = resolved.get(k);
			if (prev && prev.ecosystem === v.ecosystem && (prev.ecosystemType || prev.ecosystem) !== (v.ecosystemType || v.ecosystem)) {
				const alt = `${v.ecosystemType}:${k}`;
				v.coordKey = alt;
				resolved.set(alt, v);
				continue;
			}
			resolved.set(k, v);
		}
		if (res.warnings?.length) collectWarnings.push(...res.warnings);
		for (const p of (res.parsedManifests || [])) parsedManifests.push({ path: p, ecosystemType: id });
		if (id === "maven") mavenCtx = res._maven;
		if (id === "gradle") gradleCtx = res._gradle;
		if (id === "composer") composerCtx = res._composer;
	}

	// --- Collection summary ---
	const ecoCount = {};
	let embeddedCount = 0;
	let binaryCount = 0;
	for (const d of resolved.values()) {
		if (d.provenance === "embedded") { embeddedCount++; continue; } // counted separately below
		if (d.provenance === "binary") { binaryCount++; continue; }     // committed native libs, no manifest
		// Key by ecosystemType so Gradle (ecosystem "maven") gets its own line/label.
		const ecoKey = d.ecosystemType || d.ecosystem;
		ecoCount[ecoKey] = (ecoCount[ecoKey] || 0) + 1;
	}
	if (runMaven) ui.ok(`${chalk.bold("Maven".padEnd(8))} ${mavenCtx ? ui.count(mavenCtx.pomFiles.length, "module") + " · " : ""}${ui.count(ecoCount.maven || 0, "direct dependency", "direct dependencies")}`);
	if (runGradle) ui.ok(`${chalk.bold("Gradle".padEnd(8))} ${ui.count(ecoCount.gradle || 0, "direct dependency", "direct dependencies")}`);
	if (runNpm)   ui.ok(`${chalk.bold("npm/yarn".padEnd(8))} ${ui.count(ecoCount.npm || 0, "dependency", "dependencies")}`);
	for (const [id, n] of Object.entries(ecoCount)) {
		if (id === "maven" || id === "gradle" || id === "npm") continue;
		ui.ok(`${chalk.bold(((getCodec(id)?.label) || id).padEnd(8))} ${ui.count(n, "dependency", "dependencies")}`);
	}
	if (embeddedCount) ui.ok(`${chalk.bold("Embedded".padEnd(8))} ${ui.count(embeddedCount, "coordinate")} in .jar/.war/.ear`);
	if (binaryCount) ui.ok(`${chalk.bold("Binary".padEnd(8))} ${ui.count(binaryCount, "native library", "native libraries")} (.dll/.exe/.so/.dylib)`);
	if (!Object.keys(ecoCount).length && !embeddedCount && !binaryCount && !imageDiscovery.references.length) ui.warn("no dependency found in the source tree");
	if (collectWarnings.length) {
		ui.warn(`${ui.count(collectWarnings.length, "manifest warning")} (best effort, no lockfile):`);
		for (const w of collectWarnings.slice(0, 5)) ui.info(chalk.dim(w.message));
		if (collectWarnings.length > 5) ui.info(chalk.dim(`…and ${collectWarnings.length - 5} more`));
	}

	// --- Anonymized phase 1: export a descriptor and exit (no network, no report) ---
	if (options.prepareProject) {
		const descriptor = require("./lib/inventory/project-descriptor").buildProjectDescriptor(resolved, {generator:`vigievuln ${pkg.version}`,imageReferences:imageDiscovery.references,images:options.images});
		try { fs.writeFileSync(options.prepareProject, JSON.stringify(descriptor, null, 2) + "\n", {mode:0o600}); fs.chmodSync(options.prepareProject,0o600); }
		catch (e) { console.error(chalk.red(`❌  could not write project descriptor: ${e.message}`)); process.exitCode=1; return; }
		const counts = Object.fromEntries(["direct","transitive","unknown"].map(k=>[k,descriptor.deps.filter(d=>d.relation===k).length]));
		ui.ok(`Project descriptor saved: ${counts.direct} direct, ${counts.transitive} transitive, ${counts.unknown} unknown.`);
		ui.warn("Review coordinates before sharing: private package names and versions can identify your project.");
		return;
	}
	if (options.exportAnonymized) {
		const { serializeDeps } = require("./lib/inventory/deps-descriptor");
		const { collectExternalParents, collectImportBoms, collectPropertyOverrides, collectVersionPropertyNames } = require("./lib/codecs/maven/bom");
		const pkgVersion = require("./package.json").version;
		// Carry the Maven resolution hints so a no-source-tree online warm run (Phase 2) can
		// resolve the versionless deps' versions and warm their CVE caches in ONE exchange.
		const externalParents = (mavenCtx?.store ? collectExternalParents(mavenCtx.store) : []).filter(c => !deps2Exclude || !deps2Exclude.test(c.groupId || ''));
		const importBoms = (mavenCtx?.propsByPom ? collectImportBoms(mavenCtx.propsByPom) : []).filter(c => !deps2Exclude || !deps2Exclude.test(c.groupId || ''));
		const propertyOverrides = mavenCtx?.store ? collectPropertyOverrides(mavenCtx.store) : {};
		// Application identities (public product coordinates — type + core version, no
		// paths): they let a Phase-2 online run warm what no package coordinate carries
		// (WordPress checksums pinned by core version, publisher feeds of installs whose
		// lock holds none of the publisher's own packages). Local reads only — discovery
		// never touches the network, and a discovery failure only drops the section.
		let applications = [];
		if (options.appPlugins !== "none") {
			try {
				const { allApplicationPlugins } = require("./lib/applications/plugins");
				const { runApplicationPlugins } = require("./lib/applications/plugins/runner");
				const appState = await runApplicationPlugins(options.src, { plugins: allApplicationPlugins(),
					selection: options.appPlugins, resolvedDeps: resolved, activeCodecIds: activeIds, offline: true,
					publicComponents: options.publicComponent || [], privateComponentPaths: options.privateComponent || [] });
				applications = appState.applications.map(app => {
					const core = appState.inventory.find(c => c.applicationId === app.id && c.kind === "core");
					// Public catalogue identities only — private/custom components never
					// leave the enclave, exactly like the live query that filters them out.
					const components = app.type === "wordpress"
						? require("./lib/providers/wpvulnerability/assess").publicComponentQueries(
							appState.inventory.filter(c => c.applicationId === app.id)).map(q => `wordpress:${q.type}:${q.slug}`)
						: [...new Set(appState.inventory
						.filter(c => c.applicationId === app.id && c.visibility !== "private"
							&& typeof c.coord === "string" && c.coord)
						.map(c => c.coord.toLowerCase()))].sort();
					return { type: app.type, version: core?.version || null, ...(components.length ? { components } : {}) };
				});
			} catch { /* the descriptor stays valid without application identities */ }
		}
		let omittedProperties = 0;
		const reactor = mavenCtx?.store && mavenCtx?.propsByPom ? require('./lib/codecs/maven/airgap').buildReactorHints(mavenCtx, { exclude: deps2Exclude, versionPropertyNames: collectVersionPropertyNames(mavenCtx.store) }) : null;
		const descriptor = serializeDeps(resolved, { generator: `vigievuln ${pkgVersion}`, externalParents, importBoms, reactor,
			imageReferences: imageDiscovery.references, images: options.images,
			propertyOverrides, versionPropertyNames: collectVersionPropertyNames(mavenCtx?.store), applications,
			onOmittedProperties: n => { omittedProperties = n; } });
		try { fs.writeFileSync(options.exportAnonymized, JSON.stringify(descriptor, null, 2) + "\n"); }
		catch (e) { console.error(chalk.red(`❌  could not write --export-anonymized file: ${e.message}`)); process.exit(1); }
		const ecoSummary = Object.entries(descriptor.summary.byEcosystem).map(([k, v]) => `${k}:${v}`).join(", ");
		ui.section("Anonymized export");
		ui.ok(`${chalk.bold(ui.count(descriptor.summary.total, "dependency", "dependencies"))} (${ecoSummary || "none"}) → ${chalk.white(options.exportAnonymized)}`);
		ui.info(chalk.dim("dependency coordinates and filtered version hints: leave out private coordinates and review the file before transferring it."));
		if (omittedProperties) ui.warn(`${ui.count(omittedProperties, "Maven property value")} omitted for privacy. Unusual version-property overrides used only by uncached external parents may require review.`);
		if (!descriptor.summary.total && !descriptor.imageReferences?.length) ui.warn("no dependency collected: the descriptor is empty");
		// Guide the operator through the remaining two phases (the descriptor file +
		// this run's --src are filled in so the commands are copy-paste ready).
		const descFile = options.exportAnonymized;
		const srcShown = options.src || "./proj";
		ui.section("Next steps");
		ui.info(`${chalk.dim("Phase 2 —")} ${chalk.cyan("ONLINE")} ${chalk.dim("(any machine, without the sources): warm the caches, then bundle them")}`);
		ui.info("  " + chalk.white(`vigievuln cache prepare ${descFile} --output vigievuln-cache.tar.gz`));
		ui.info(`${chalk.dim("Phase 3 —")} ${chalk.cyan("OFFLINE")} ${chalk.dim("(back here): import the cache, then run the full report")}`);
		ui.info("  " + chalk.white("vigievuln cache import vigievuln-cache.tar.gz"));
		ui.info("  " + chalk.white(`vigievuln scan ${srcShown} --offline`));
		return;
	}

	if (!readOnly) {
		assertSafeExtractionTarget();
		if (options.force) await rimraf(options.target);
	}

	// Maven POM rewrite (cleanup feature). Parse + inheritance already happened
	// inside the maven codec's collect(); we reuse its metadata store here.
	if (runMaven && mavenCtx) {
		const { store, propsByPom, pomFiles } = mavenCtx;
		const rewriteOpts = { srcRoot: options.src, targetRoot: options.target, deps2Exclude, verbose, readOnly };
		for (const pom of pomFiles) {
			try {
				if (await core.rewritePoms(pom, store, propsByPom, rewriteOpts)) wrotePom++;
			} catch (err) {
				console.error(chalk.red(`  ✗ rewrite failed for ${pom}:`), err.message);
			}
		}
	}

	// Mirror every non-Maven lockfile/manifest (npm/yarn/pnpm, composer, pypi, nuget,
	// go, ruby) into the cleaned tree so `snyk test --all-projects` scans the WHOLE
	// polyglot project, not just the cleaned POMs. Maven POMs are the rewrite above.
	let copiedManifests = 0;
	if (!readOnly) {
		try {
			const { copyEcosystemManifests } = require("./lib/inventory/manifest-copy");
			const r = await copyEcosystemManifests(options.src, options.target, { excludePath, defaultExcludes });
			copiedManifests = r.copied;
		} catch (err) { console.error(chalk.red("  ✗ manifest copy failed:"), err.message); }
	}

	// ---------- Maven POM analysis summary (parents missing / excluded) ----------
	let privateLibIds = [];
	if (runMaven && mavenCtx) {
		const allPomMetadata = mavenCtx.store;   // reuse the codec's parsed metadata
		ui.section("Maven POM analysis");

		const missingParents = Object.keys(allPomMetadata.missingById)
			.filter(id => {
				const parts = id.split(":");
				if (parts.length === 2) return false;
				return !(allPomMetadata.byId[id] || allPomMetadata.byId[`${parts[0]}:${parts[1]}`]);
			});
		if (missingParents.length) {
			// A parent absent from the source tree is EXTERNAL, not necessarily private. fad
			// resolves a PUBLIC one (spring-boot-starter-parent, …) from Maven Central / warmed
			// cache and backfills its managed versions — so only classify as "likely private"
			// the ones it genuinely can't resolve. effectivePom is cache-first + offline-aware,
			// and warms the cache the BOM/parent backfill reuses later in the report flow.
			const { effectivePom } = require("./lib/codecs/maven/transitive");
			const resolvable = [], unresolved = [];
			let managing = 0;
			await Promise.all(missingParents.map(async id => {
				const [g, a, v] = id.split(":");
				let eff = null;
				if (g && a && v) { try { eff = await effectivePom(g, a, v, { repos: mavenRepos, offline: options.offline }); } catch { eff = null; } }
				// A parent that manages no dependency (org.apache:apache) is still a public POM, resolved.
				(eff ? resolvable : unresolved).push(id);
				if (eff?.depMgmt?.length) managing++;
			}));
			if (resolvable.length) {
				ui.ok(`${ui.count(resolvable.length, "external parent POM")} resolved from Maven Central${options.offline ? " (cache)" : ""}${managing ? ": managed versions backfilled" : ""}`);
				for (const id of resolvable.slice(0, 10)) ui.info(chalk.green(id));
				if (resolvable.length > 10) ui.info(chalk.dim(`…and ${resolvable.length - 10} more`));
			}
			if (unresolved.length) {
				ui.warn(`${ui.count(unresolved.length, "parent POM")} not resolvable, likely private${options.offline ? " (or not in the warmed cache)" : ""}${options.target ? "; Snyk will fail on these" : ""}:`);
				for (const id of unresolved.slice(0, 10)) ui.info(chalk.yellow(id));
				if (unresolved.length > 10) ui.info(chalk.dim(`…and ${unresolved.length - 10} more`));
			}
		} else {
			ui.ok("no missing Maven parent POMs");
		}

		// Private-lib detection asks each configured repo whether a missing coord
		// exists (→ absent = likely private). Results are cached + bundled, so an
		// --offline run reads the online-warmed cache instead of probing the network.
		// A coord that's neither cached nor probeable (offline + cold) stays UNKNOWN —
		// we never fake it as "private", which is what made offline both wrong and slow.
		if (options.allLibs) {
			const anyMissingLibs = Object.keys(allPomMetadata.anyMissingById)
				.filter(id => {
					const parts = id.split(":");
					if (parts.length === 3) return false;
					return !(allPomMetadata.byId[id] || allPomMetadata.byId[`${parts[0]}:${parts[1]}`]);
				});
			privateLibIds = await classifyMavenLibs(anyMissingLibs, mavenRepos);
		}

		if (deps2Exclude) {
			const excludedLibs = Object.keys(allPomMetadata.excludedById)
				.filter(id => {
					const parts = id.split(":");
					if (parts.length === 2) return false;
					return !(allPomMetadata.byId[id] || allPomMetadata.byId[`${parts[0]}:${parts[1]}`]);
				});
			if (excludedLibs.length) {
				ui.warn(`${ui.count(excludedLibs.length, "excluded and missing library", "excluded and missing libraries")}:`);
				for (const id of excludedLibs.slice(0, 10)) ui.info(chalk.magenta(id));
				if (excludedLibs.length > 10) ui.info(chalk.dim(`…and ${excludedLibs.length - 10} more`));
			} else {
				ui.ok("no excluded and missing libraries");
			}
		}

		if (!readOnly) ui.ok(`${chalk.bold(ui.count(wrotePom, "cleaned POM"))} written → ${chalk.white(options.target)}`);
		else ui.info(chalk.dim(`${ui.count(wrotePom, "POM")} can be cleaned (read-only: pass -t <dir> to write the cleaned files)`));
	}

	if (!readOnly && copiedManifests) {
		ui.ok(`${chalk.bold(ui.count(copiedManifests, "non-Maven lockfile or manifest", "non-Maven lockfiles and manifests"))} copied → ${chalk.white(options.target)} ${chalk.dim("(so that snyk --all-projects scans every ecosystem)")}`);
	}

	// ---------- Extraction mode: -t without an explicit scan consumer stops here ----------
	// The tree is written, the reactor is linked, the POM analysis (incl. the online
	// existence check, when online) is printed. No CVE/EOL/outdated pass, no report.
	if (extractOnly) {
		ui.section("Extraction done");
		ui.info(chalk.dim("-t only extracts: the cleaned tree and the POM analysis, no vulnerability scan."));
		ui.info(chalk.dim("for the VigieVuln report: ") + chalk.white(`vigievuln scan ${options.src}`) + chalk.dim("  ·  or add --snyk, --report-<type> or --fail-on to this command"));
		ui.section("Next step");
		ui.info(`run Snyk on the cleaned tree:`);
		console.log("    " + chalk.white(`cd ${options.target} && snyk test --json --all-projects | snyk-to-html -o ../snyk-deps-check.html`));
		return;
	}

	// ---------- Scan flow (CVE / EOL / Obsolete) ----------
	// The scan always runs — it feeds the terminal summary, the file outputs and the
	// CI gate. Which files get written is decided by the --report-* family inside
	// (HTML + findings JSON by default; --no-report writes nothing).
	await runReportFlow(resolved, { activeIds, runMaven, runGradle, runNpm, privateLibIds, mavenRepos, regMap, collectWarnings, mavenPropsByPom: mavenCtx?.propsByPom, mavenStore: mavenCtx?.store, gradlePlatformBoms: gradleCtx?.platformBoms || [], parsedManifests, composerPlatforms: composerCtx?.platforms || [], walkOpts, imageReferences: imageDiscovery.references });
	if (!readOnly) {
		ui.section("Next step");
		ui.info(`run Snyk on the cleaned tree:`);
		console.log("    " + chalk.white(`cd ${options.target} && snyk test --json --all-projects | snyk-to-html -o ../snyk-deps-check.html`));
	}
})().catch(err => {
	console.error(chalk.red(`❌  scan failed: ${err.message || String(err)}`));
	if (verbose && err.stack) console.error(err.stack);
	process.exitCode = 2;
}).finally(async()=>{
	// The run's network state ends with it: the resume watch's timer, the circuits' deadline (an
	// embedder of this entry point keeps no interval running after the scan).
	try { networkRun?.stop(); } catch { /* already stopped */ }
	await preparedSource?.cleanup();
});

async function runReportFlow(resolved, ecoFlags = {}) {
	if (!options.proxyCache && !options.importAnonymized) {
		const t = require("./lib/reports/i18n").makeT(options.lang);
		console.error("\n  " + chalk.yellow("⚠") + " " + chalk.yellow(t("For faster scans with the VigieVuln DB or a seed → vigievuln setup")));
	}
	const { activeIds = [], runMaven = true, runGradle = false, runNpm = false, privateLibIds = [], mavenRepos = [], regMap = {}, collectWarnings = [], mavenPropsByPom = null, mavenStore = null, gradlePlatformBoms = [], parsedManifests = [], composerPlatforms = [], walkOpts = {} } = ecoFlags;
	const { excludePath = [], defaultExcludes = true } = walkOpts;
	const registriesFor = eco => regMap[eco] || [];
	const { expandWithTransitives } = require("./lib/advisories/cve-match");
	const { writeReports, computeStats } = require("./lib/reports/cve-report");
	const { getCodec } = require("./lib/codecs");
	const outdated = require("./lib/maintenance/outdated");
	const { getNvdApiKey } = require("./lib/config");
	const offline = !!options.offline;


	// Collection counts already shown in the "Collection" section by main();
	// for --import-anonymized they were shown in the "Anonymized descriptor" section.
	const npmWarnings = collectWarnings || [];
	const scanNotices = [...profileNotices];
	let scanWarnings = profileWarnings.map(message => ({type:'source-unavailable', message}));
	const reliability = require('./lib/scan/reliability');
	const discoveryCoverage = reliability.createDiscoveryCoverage();
	const matchedNativeSources = [];
	const completeDiscoverySources = [];
	let reviewedMatched = false;
	const sourceLimitations = [];
	const noteSourceLimitation = (source, message) => {
		if (!sourceLimitations.some(note => note.source === source && note.message === message)) sourceLimitations.push({source,message});
	};
	let registryPrivateHits = [];
	const directCount = resolved.size;
	let appState = { applications: [], inventory: [], findings: [], coverage: [], diagnostics: [] };
	let applicationRelations = [];
	if (options.src && !options.imagesOnly) {
		const wordfenceApiKey = ['us', 'eu'].includes(options.sourceProfile) ? null : (options.wordfenceApiKey || process.env.WORDFENCE_API_KEY || null);
		const { DRUPAL_ADVISORIES_URL, WORDFENCE_PRODUCTION_URL, PRESTASHOP_GITHUB_ADVISORIES_URL, TYPO3_GITHUB_ADVISORIES_URL } = require("./lib/applications/live-snapshot");
		const wordfenceLiveUrl = options.wordfenceFeedUrl || ((options.wordfenceLive || wordfenceApiKey) && !options.wordfenceFeed ? WORDFENCE_PRODUCTION_URL : null);
		const spipLiveUrl = options.spipAdvisoriesLive
			? (options.spipAdvisoriesLive === true ? require("./lib/providers/spip/advisories").SPIP_ADVISORIES_URL : options.spipAdvisoriesLive) : null;
		if (offline && (wordfenceLiveUrl || options.drupalAdvisoriesLive || options.prestashopAdvisoriesLive || options.typo3AdvisoriesLive || options.wpChecksumsLive || spipLiveUrl)) {
			console.error(chalk.red("❌  --offline cannot fetch live advisory sources; supply a local --wordfence-feed / --drupal-advisories / --prestashop-advisories / --typo3-advisories / --spip-advisories / --wp-checksums snapshot instead"));
			process.exit(2);
		}
		if (wordfenceLiveUrl && !wordfenceApiKey && !(wordfenceLiveUrl === WORDFENCE_PRODUCTION_URL && options.proxyCache)) {
			ui.warn("Wordfence live scan requires an API key: use --wordfence-api-key or WORDFENCE_API_KEY. No report was written.");
			process.exit(2);
		}
		const maxAdvisoryAgeMs = options.maxAdvisoryAgeMs;
		const drupalLiveUrl = options.drupalAdvisoriesLive
			? (options.drupalAdvisoriesLive === true ? DRUPAL_ADVISORIES_URL : options.drupalAdvisoriesLive) : null;
		const prestashopLiveUrl = options.prestashopAdvisoriesLive
			? (options.prestashopAdvisoriesLive === true ? PRESTASHOP_GITHUB_ADVISORIES_URL : options.prestashopAdvisoriesLive) : null;
		const typo3LiveUrl = options.typo3AdvisoriesLive
			? (options.typo3AdvisoriesLive === true ? TYPO3_GITHUB_ADVISORIES_URL : options.typo3AdvisoriesLive) : null;
		const wpChecksumsLiveUrl = options.wpChecksumsLive
			? (options.wpChecksumsLive === true ? require("./lib/providers/wordpress/checksums").WP_CHECKSUMS_API : options.wpChecksumsLive) : null;
		try {
			const { allApplicationPlugins } = require("./lib/applications/plugins");
			const { runApplicationPlugins } = require("./lib/applications/plugins/runner");
			const { buildApplicationRelations } = require("./lib/applications/inventory");
			appState = await runApplicationPlugins(options.src, { plugins: allApplicationPlugins(), selection: options.appPlugins,
				reportProviderFailures: true,
				// Publisher advisories of a detected CMS are consulted without a flag.
				automaticLiveSources: options.sourceProfile === "all",
				resolvedDeps: resolved, activeCodecIds: activeIds, excludePath, defaultExcludes, scanContext: options.scanContext,
				privateComponentPaths: options.privateComponent || [], publicComponents: options.publicComponent || [],
				wordfenceFeedPath: options.wordfenceFeed || null, drupalAdvisoriesPath: options.drupalAdvisories || null,
				prestashopAdvisoriesPath: options.prestashopAdvisories || null, typo3AdvisoriesPath: options.typo3Advisories || null,
				spipAdvisoriesPath: options.spipAdvisories || null,
				liveWordfenceUrl: wordfenceLiveUrl, wordfenceApiKey, liveDrupalAdvisoriesUrl: drupalLiveUrl,
				livePrestashopAdvisoriesUrl: prestashopLiveUrl, liveTypo3AdvisoriesUrl: typo3LiveUrl,
				liveSpipAdvisoriesUrl: spipLiveUrl, spipAdvisoriesApiKey: getNvdApiKey(),
				wpChecksumsPath: options.wpChecksums || null, liveWpChecksumsUrl: wpChecksumsLiveUrl,
				wpChecksumsLocale: options.wpChecksumsLocale || "en_US",
				advisoryCacheDir: path.join(require("./lib/cache/directory").getCacheDir(), "advisory-snapshots"),
				offline,
				fetchImpl: (...args) => fetch(...args),
				maxAdvisoryAgeMs,
				requiredProviderIds: [options.wordfenceFeed && "wordfence-v3", options.drupalAdvisories && "drupal-security-advisories",
					wordfenceLiveUrl && "wordfence-v3", options.drupalAdvisoriesLive && "drupal-security-advisories",
					(options.prestashopAdvisories || prestashopLiveUrl) && "github-prestashop-advisories",
					(options.typo3Advisories || typo3LiveUrl) && "github-typo3-advisories",
					(options.spipAdvisories || spipLiveUrl) && "spip-security-advisories",
					(options.wpChecksums || wpChecksumsLiveUrl) && "wordpress-checksums"].filter(Boolean) });
			applicationRelations = buildApplicationRelations(options.src, appState.applications, appState.inventory, resolved);
			if (appState.applications.length) ui.info(chalk.dim(`${ui.count(appState.applications.length, "application")}, ${ui.count(appState.inventory.length, "component")} inventoried`));
			// Cached advisory snapshots (drupal/prestashop/typo3 feeds, wp checksums) auto-
			// reused under --offline carry completeness "tool-fetched" — live fetches are
			// impossible here, so any such row is a cache reuse worth announcing.
			if (offline && appState.coverage.some(c => c.sourceSnapshot?.completeness === "tool-fetched"))
				ui.info(chalk.dim("--offline: advisory snapshots reused from the imported cache (advisory-snapshots/)"));
			// The lanes may have run from a cached snapshot (auto-consumed) — only warn
			// when the coverage rows say the lane genuinely did not execute.
			const laneRan = sourceId => appState.coverage.some(c => c.sourceId === sourceId && c.execution !== "not-run");
			if (appState.applications.some(app => app.type === "wordpress") && !options.wordfenceFeed && !wordfenceLiveUrl && !laneRan("wordfence-v3") && !laneRan('wpvulnerability'))
				ui.warn("WordPress advisory scan did not run: check the public component identities and the WPVulnerability cache or source diagnostics.");
			if (appState.applications.some(app => app.type === "prestashop") && !options.prestashopAdvisories && !prestashopLiveUrl && !laneRan("github-prestashop-advisories"))
				ui.warn("PrestaShop advisory scan did not run: no advisory snapshot is cached for an offline or restricted scan. Run once online, or supply --prestashop-advisories.");
			if (appState.applications.some(app => app.type === "typo3") && !options.typo3Advisories && !typo3LiveUrl && !laneRan("github-typo3-advisories"))
				ui.warn("TYPO3 advisory scan did not run: no advisory snapshot is cached for an offline or restricted scan. Run once online, or supply --typo3-advisories.");
			if (appState.applications.some(app => app.type === "spip") && !options.spipAdvisories && !spipLiveUrl && !laneRan("spip-security-advisories"))
				ui.warn("SPIP advisory scan did not run: no advisory snapshot is cached for an offline or restricted scan. Run once online, or supply --spip-advisories.");
		} catch (error) {
			console.error(chalk.red(`❌  application plugin selection failed: ${error.message}`));
			process.exit(2);
		}
	}
	// NOTE: scan-completeness (unresolved-versions) is computed LATER — after the BOM
	// version-resolution step backfills external-BOM-managed versions — so it reflects
	// what's *genuinely* still unresolved, not what a Maven Central BOM fetch will fix.

	// ---- Vulnerability database update (global step progress) ----
	ui.section("Vulnerability database update");
	if (offline) ui.info(chalk.dim("--offline: cached data only, no network"));
	else ui.info(chalk.dim("The first scans take longer while the caches fill."));

	const hasNvdKey = !!getNvdApiKey();
	if (options.nvd && !offline && !hasNvdKey && !options.vigievulnProxy) {
		ui.warn(chalk.yellow("No NVD API key: enrichment is limited to 5 requests per 30 s (slow)."));
		ui.info(chalk.dim("A free key, issued at once: https://nvd.nist.gov/developers/request-an-api-key"));
		ui.info(chalk.dim("then: vigievuln --set-nvd-key <key>"));
	}

	// Decide which update steps will run (from flags) so the [n/N] counter is accurate.
	// Gradle deps are Maven coordinates (ecosystem "maven"), so the Maven CVE-index scanner
	// and the Maven-Central transitive/BOM/outdated/EOL passes cover them — they're EXCLUDED
	// from the per-codec registry loop below to avoid double-processing.
	const cveScanner = (runMaven || runGradle) ? (getCodec("maven").nativeScanners || []).find(s => s.kind === "cve") : null;
	const cveStore = require("./lib/advisories/store").openAdvisoryStore();
	const cveIndexExists = !!require("./lib/providers/cveproject/download").loadCveIndex() || !!cveStore.getSourceCoverage("cveproject", "*") || !!cveStore.getSourceCoverage("cveproject-legacy", "*");
	const otherRegistryIds = activeIds.filter(id => id !== "maven" && id !== "gradle" && id !== "npm" && id !== "yarn" && getCodec(id)?.checkRegistry);
	const willCve = !options.disableCveProject && !!cveScanner && (!(options.cveOffline || offline) || cveIndexExists);
	const willPrepareNativeCve = !willCve && !options.disableCveProject;
	// Maven with a source tree: every module is resolved on ITS OWN effective model
	// (lib/codecs/maven/reactor.js) and the scan set is rebuilt from the union — this replaces the
	// old global merged pass + additive per-module overlay, which let one project's pins
	// re-version another's. Runs even with --no-transitive (directs and their managed
	// versions are still per module). The global pass remains for Gradle records and for a
	// descriptor import without a source tree.
	const willReactor = !!(runMaven && mavenPropsByPom && mavenStore);
	const willTransitive = !!(options.transitive && (runGradle || (runMaven && !willReactor)));
	// External import BOMs (e.g. spring-boot-dependencies): resolve their managed
	// versions to backfill declared deps that pin no version of their own (the usual
	// Spring Boot setup). Cached via poms-cache; offline-aware (uses warmed POMs,
	// never the network — same as transitive resolution).
	const importBoms = (runMaven && mavenPropsByPom)
		? require("./lib/codecs/maven/bom").collectImportBoms(mavenPropsByPom) : [];
	// Gradle `platform(...)` BOMs are the same as Maven `<scope>import</scope>` BOMs — feed
	// them through the same managed-version backfill (e.g. spring-boot-dependencies → all the
	// versionless spring-boot-starter-* declared in build.gradle get their version).
	const gradleBoms = (gradlePlatformBoms || [])
		.filter(b => !b.inferred)
		.map(b => ({ groupId: b.group, artifactId: b.name, version: b.version }))
		.filter(b => b.groupId && b.artifactId && b.version);
	const inferredGradleBoms = (gradlePlatformBoms || []).filter(b => b.inferred && b.manifestPath)
		.map(b => ({ groupId: b.group, artifactId: b.name, version: b.version, manifestPath: b.manifestPath }));
	const allBoms = importBoms.concat(gradleBoms);
	// External <parent> POMs (e.g. spring-boot-starter-parent) manage versionless declared
	// deps via their own inherited depMgmt (spring-boot-dependencies). core.js only follows
	// LOCAL parents, so feed the external ones through the SAME backfill as import BOMs. This
	// runs in the MAINLINE flow (not just the --transitive overlay) so the warmed cache always
	// captures the parent POMs for offline reuse.
	const externalParents = (runMaven && mavenStore)
		? require("./lib/codecs/maven/bom").collectExternalParents(mavenStore) : [];
	const willBom = allBoms.length > 0 || inferredGradleBoms.length > 0 || externalParents.length > 0;
	const willOsv = !!options.osv || options.osvDb === true;
	// Packagist security-advisories lane (Composer): the advisory DB `composer audit`
	// queries. OSV misses CVEs that exist there only as CVEProject entries without
	// Packagist coordinates (measured: twig/twig CVE-2026-46636/46627, knp-snappy
	// CVE-2026-46643 on the real-instance corpus) — this lane is their official home.
	const willPackagistAudit = options.packagistAudit !== false &&
		[...resolved.values()].some(d => d.ecosystem === "composer");
	// Ruby advisory database lane (RubyGems): what `bundler-audit` reads. It records
	// advisories GitHub's reviewed database, hence OSV, does not carry for gems.
	const willRubyAdvisories = options.rubyAdvisories !== false &&
		[...resolved.values()].some(d => d.ecosystem === "ruby");
	const willOutdated = !!options.allLibs;
	const willNvd = !!options.nvd;
	// ConanCenter packages assessed by NVD product and version (curated table). The
	// step also runs when NVD is excluded: it then records why nothing was assessed.
	const conanProductScanner = (getCodec("cpp")?.nativeScanners || []).find(s => s.kind === "product");
	const willConanProducts = !!conanProductScanner && [...resolved.values()].some(d => d.ecosystem === "cpp" && d.packageMetadata?.cpp?.package?.manager === "conan");
	const willEpss = !!options.epss;
	const willKev = !!options.kev;
	const willGcve = options.gcve !== false && !options.disableGcve;
	const willGcvePackages = willGcve && [...resolved.values()].some(d => d.provenance !== 'binary' && require('./lib/advisories/native-package-match').depIdentity(d));
	const willEuvd = options.euvd !== false;
	const willCertFr = options.certfr !== false;
	const willEol = options.eol !== false;
	const willLicenses = !!options.licenses;
	const willRetire = !!options.retire;
	// Committed crypto material (certs / keys / keystores) — local file scan, no network.
	const willCerts = options.certs !== false && !!options.src;
	const certExpiryDays = parseInt(options.certExpiryDays, 10) || 90;
	// Runs of invisible characters in text files — local file scan, no network.
	const willHiddenText = options.hiddenText !== false && !!options.src;
	// Identify committed native binaries by checksum (deps.dev + CIRCL) when present.
	const willBinaryId = !options.disableBinaryId && [...resolved.values()].some(d => !d.artifactTargetId && d.provenance === "binary");
	// License detection piggybacks on the registry passes (same fetched metadata),
	// so it adds no progress step of its own.
	// Ruby, Node.js and Python versions declared next to the manifests the codecs read (and in
	// their parents up to the scanned root): version files, Gemfile.lock, Pipfile.lock, engines.
	const declaredRuntimes = willEol && options.src && !options.imagesOnly
		? require("./lib/maintenance/runtime-versions").readDeclaredRuntimes(
			parsedManifests.map(m => path.dirname(path.resolve(options.src, m.path))), { root: options.src })
		: [];
	const totalSteps = [willBom, willReactor, willTransitive, willCve, willEol, willEol && composerPlatforms.length > 0, declaredRuntimes.length > 0,
		willOutdated, /*npm reg*/ true, ...otherRegistryIds.map(() => true), willConanProducts, willOsv, willPackagistAudit,
		willPrepareNativeCve, willNvd, willEpss, willKev, willGcvePackages, willEuvd, willCertFr, willRetire, willCerts, willHiddenText, willBinaryId, options.allLibs !== false].filter(Boolean).length;
	const progress = new ui.Progress(totalSteps);
	// Keep confirmed repository absence separate from unavailable structural
	// data. The former is an alert; the latter cancels report publication.
	const missingMavenPoms = new Set();
	const absentMavenPoms = new Set();
	// The project's own modules: their source is in the scanned tree, so a repository that does not publish them
	// says nothing private or missing (a sibling module resolved as a dependency, Apache Dubbo's dubbo-demo-*).
	const localModuleGAs = new Set(Object.values(mavenStore?.byPath || {}).filter(m => m?.groupId && m?.artifactId)
		.map(m => `${m.groupId}:${m.artifactId}`));
	const isLocalModule = (groupId, artifactId) => localModuleGAs.has(`${groupId}:${artifactId}`);
	const mavenVariantCollisions = new Set();
	let mavenDepthLimited = false;
	let mavenResolutionErrors = 0;
	const mavenCoverage = {
		onMissingPom: ({groupId, artifactId, version}) => { if (!isLocalModule(groupId, artifactId)) missingMavenPoms.add(`${groupId}:${artifactId}:${version}`); },
		onAbsentPom: ({groupId, artifactId, version}) => { if (!isLocalModule(groupId, artifactId)) absentMavenPoms.add(`${groupId}:${artifactId}:${version}`); },
		onDepthLimit: count => { if (count > 0) mavenDepthLimited = true; },
		onVariantCollision: ({groupId, artifactId}) => mavenVariantCollisions.add(`${groupId}:${artifactId}`),
		onResolutionError: () => { mavenResolutionErrors++; },
		onPomCycle: () => { mavenResolutionErrors++; },
	};

	// The external import-BOM + <parent> managed table, kept for the transitive pass: Maven
	// pins transitive versions with it too, not only versionless declarations.
	let bomDepMgmt = new Map();
	let gradleBomDepMgmt = new Map();
	if (willBom) {
		const st = progress.start("BOM / parent version resolution (Maven Central)");
		try {
			const { resolveBomManagedVersions, backfillVersions } = require("./lib/codecs/maven/bom");
			const effCache = new Map();
			const base = { repos: mavenRepos, offline, verbose, effCache, ...mavenCoverage };
			// Import BOMs first: a local <scope>import</scope> declaration wins over the
			// versions inherited from an external parent (Maven precedence). Import BOMs
			// resolve in their own context — the project's property overrides do NOT reach
			// them (Maven), so they get no propertyOverrides.
			const mgmt = await resolveBomManagedVersions(allBoms, base);
			// External parents second: fill only coords the BOMs didn't already manage, and
			// honor the project's own <properties> overrides (e.g. a patched <log4j2.version>)
			// so the version reflects the classpath, not the framework default.
			const propertyOverrides = require("./lib/codecs/maven/bom").collectPropertyOverrides(mavenStore);
			const parentMgmt = await resolveBomManagedVersions(externalParents, { ...base, via: "parent", propertyOverrides });
			for (const [k, v] of parentMgmt) if (!mgmt.has(k)) mgmt.set(k, v);
			bomDepMgmt = mgmt;
			const filled = backfillVersions(resolved, mgmt);
			gradleBomDepMgmt = await resolveBomManagedVersions(inferredGradleBoms, base);
			const gradleFilled = backfillVersions(resolved, gradleBomDepMgmt);
			st.done(`${ui.count(filled + gradleFilled, "dependency version")} from ${ui.count(allBoms.length + inferredGradleBoms.length, "BOM")} and ${ui.count(externalParents.length, "parent")}`);
		} catch (err) { st.fail(err.message); scanWarnings.push({type:'dependency-coverage',message:'Maven BOM or parent resolution failed; dependency coverage is incomplete.'}); }
	}

	if (willReactor) {
		const st = progress.start(options.transitive ? "Maven resolution, module by module (Maven Central)" : "Maven direct versions, module by module");
		try {
			const { resolveReactor } = require("./lib/codecs/maven/reactor");
			const rr = await resolveReactor(resolved, mavenStore, mavenPropsByPom, {
				verbose,
				offline,
				maxDepth: parseInt(options.transitiveDepth, 10) || 20,
				includeTestDeps: !options.ignoreTest,
				repos: mavenRepos,
				transitive: !!options.transitive,
				deps2Exclude,
				...mavenCoverage,
			});
			st.done(`${ui.count(rr.modules, "module")}, ${ui.count(resolved.size, "dependency", "dependencies")}${rr.dropped.length ? `, ${ui.count(rr.dropped.length, "managed-only coordinate")} on no classpath` : ""}`);
			if (verbose && rr.dropped.length) console.log(chalk.gray(`   not on any classpath, not scanned: ${rr.dropped.slice(0, 10).join(", ")}${rr.dropped.length > 10 ? ", …" : ""}`));
		} catch (err) { st.fail(err.message); scanWarnings.push({type:'dependency-coverage',message:'Maven reactor resolution failed; dependency coverage is incomplete.'}); }
	}

	if (willTransitive) {
		const st = progress.start("Transitive resolution (Maven Central)");
		await expandWithTransitives(resolved, {
			verbose,
			offline,
			maxDepth: parseInt(options.transitiveDepth, 10) || 20,
			includeTestDeps: !options.ignoreTest,
			repos: mavenRepos,
			bomDepMgmt,
			gradleBomDepMgmt,
			...mavenCoverage,
			// With the reactor in charge of the Maven records, only Gradle ones are seeded here.
			...(willReactor ? { only: d => d.ecosystemType === "gradle" } : {}),
		});
		st.done(`+${resolved.size - directCount} transitive (total ${resolved.size})`);
	}
	const unresolvedMavenPoms=[...missingMavenPoms].filter(id=>!absentMavenPoms.has(id));
	if (unresolvedMavenPoms.length) scanWarnings.push({type:'dependency-coverage',count:unresolvedMavenPoms.length,
		items:unresolvedMavenPoms.sort().map(id=>({id})),
		message:`${unresolvedMavenPoms.length} Maven POM(s) could not be resolved; transitive dependency coverage may be incomplete.`});
	if (mavenVariantCollisions.size) scanWarnings.push({type:'dependency-coverage',count:mavenVariantCollisions.size,
		items:[...mavenVariantCollisions].sort().map(id=>({id})),
		message:`${mavenVariantCollisions.size} Maven coordinate(s) occur with types or classifiers that resolve to different versions; only one version of each was assessed.`});
	if (mavenResolutionErrors) scanWarnings.push({type:'dependency-coverage',count:mavenResolutionErrors,
		message:'Maven transitive resolution failed for part of the dependency graph; coverage is incomplete.'});

	// <dependencyManagement>-only pins: keep the ones a resolution pass reached (now
	// transitives), drop the rest — a pin nothing pulls in is on no classpath.
	{
		const { settleManagedOnly } = require("./lib/advisories/cve-match");
		const settled = settleManagedOnly(resolved);
		if (verbose && settled.dropped.length) {
			console.log(chalk.gray(`   ${ui.count(settled.dropped.length, "<dependencyManagement>-only pin")} on no classpath, not scanned: ${settled.dropped.slice(0, 10).join(", ")}${settled.dropped.length > 10 ? ", …" : ""}`));
		}
	}

	// Scan-completeness signals — computed NOW (after BOM backfill) so only the deps
	// still without a concrete version (external BOM truly unreachable, or offline)
	// are flagged, not the ones we just resolved from spring-boot-dependencies & co.
	if (runMaven || runGradle) {
		const { detectScanCompletenessWarnings } = require("./lib/scan/completeness");
		scanWarnings.push(...detectScanCompletenessWarnings(resolved, { ranSnyk: !!options.snyk, ranTransitive: !!options.transitive }));
	}

	// 1. CVE — native scanner contributed by the maven codec (local cvelistV5 index).
	let cveMatches = [];
	const sourceConsultations = [];
	const undecidableAdvisories = [];
	let cveDataDate = null;
	const cveWarningStart = scanWarnings.length;
	if (willCve) {
		const st = progress.start("CVE index (CVEProject)");
		const publicMavenDeps=discoveryCoverage.publicDependencies(resolved,{privateMavenIds:[...privateLibIds,...absentMavenPoms]});
		if (![...publicMavenDeps.values()].some(d=>d.ecosystem==='maven')) st.skip('no public Maven packages');
		else try {
			const r = await cveScanner.scan(publicMavenDeps, { cveRefresh: !!options.cveRefresh, cveOffline: !!options.cveOffline, offline, verbose, hostedProxy: !!options.vigievulnProxy, queryTtlMs:options.advisoryQueryTtlMs });
			cveMatches = r.matches || [];
			cveDataDate = r.meta?.cveDataDate || null;
			// Offline the saved list is taken as it is: checked, with the date of the list used.
			if (!r.meta?.incomplete && (offline || (!r.meta?.stale && !r.meta?.timestampUnknown))) for (const dep of publicMavenDeps.values()) {
				if (dep.ecosystem === 'maven') for (const version of dep.versions?.length ? dep.versions : [dep.version])
					discoveryCoverage.consulted(dep,'cveproject',version,r.meta?.fetchedAt);
			}
			if (r.meta?.incomplete) {
				if (!r.meta.refreshError) noteSourceLimitation('CVEProject','The Maven lookup uses a partial native or legacy projection; some source records may not be represented.');
				else scanWarnings.push({type:"source-unavailable",message:`CVEProject: ${r.meta.refreshError ? `refresh failed (${r.meta.refreshError}); ` : ""}native or legacy source coverage is partial; Maven advisory coverage is incomplete.`});
			}
			if (r.meta?.identityUncertain) {
				noteSourceLimitation('CVEProject','Some advisory candidates have insufficient product identity or version evidence to establish applicability; they were not reported as findings.');
			}
			if (r.meta?.stale || r.meta?.timestampUnknown) scanWarnings.push({type:"source-stale",source:"cveproject",message:`CVEProject: proxy response ${r.meta.timestampUnknown ? "has no trustworthy collection timestamp" : "is stale"}; advisory coverage may be outdated.`,...require('./lib/cache/policy').savedDataNote(offline,'cveproject','stale',r.meta?.fetchedAt)});
			// The native revision answered: a note on the data used, not a gap.
			if (r.meta?.conflict) scanWarnings.push({type:"source-unavailable",severity:"info",kind:"limit",message:"CVEProject: a native record conflicts with the proxy corpus; the native revision or rejection was used."});
			st.done(`${ui.count(cveMatches.length, "match", "matches")}${cveDataDate ? ` · ${String(cveDataDate).slice(0, 10)}` : ""}`);
		} catch (err) {
			st.fail(err.message);
			scanWarnings.push({type:"source-unavailable",source:"cveproject",message:`CVEProject: ${err.message}; Maven CVE coverage is incomplete.`,...(err.savedData ? {kind:err.kind,savedData:err.savedData} : {})});
		}
	}


	for (const warning of scanWarnings.slice(cveWarningStart)) if (warning.severity !== 'info' && reliability.warningKind(warning) !== 'limit') warning.reliabilityFailure = true;

	// 1c. Identify committed native binaries by checksum (deps.dev → CIRCL).
	if (willBinaryId) {
		const st = progress.start("Binary identification (deps.dev + CIRCL)");
		try {
			const { enrichUnmanaged } = require("./lib/inventory/unmanaged");
			const s = await enrichUnmanaged(resolved, { offline, onProgress: (p, t) => st.tick(p, t) });
			const bits = [`${s.identified}/${s.total} identified`, s.pristine ? `${s.pristine} pristine` : null, s.unknown ? `${s.unknown} unknown` : null, s.malicious ? `${s.malicious} ⚠ malicious` : null].filter(Boolean).join(", ");
			st.done(bits);
		} catch (err) { st.fail(err.message); }
	}

	// 2. EOL frameworks (endoflife.date) — always a step. --eol-support adds the band
	// "active support ended, security fixes still provided" (status: unsupported).
	const eolSummaryLabel = list => {
		const u = list.filter(e => e.status === "unsupported").length;
		return `${list.length - u} at end of life${u ? `, ${u} out of active support` : ""}`;
	};
	let eolResults = [];
	// End-of-life dates near of components not reported at end of life: the watch's advance warning (findings.json eolUpcoming).
	const eolUpcoming = [];
	let commercialBuildNotes = [];
	// Lifecycle data older than --max-advisory-age is not used (lib/maintenance/outdated.js): said once per product, a limit.
	const eolTooOld = new Map(), onTooOld = (product, reason, at) => eolTooOld.set(product, {reason, at});
	// A runtime or a component without lifecycle data (none, even cached) has no established end of life: a
	// limit stated in the report, and a --fail-on eol gate that cannot pass (exit 2, as system scan) when it is
	// outside the development scope.
	const eolUndetermined = [];
	const noteEolUndetermined = (names, why, { gate = true, what = "declared runtime", say = true } = {}) => {
		if (gate) eolUndetermined.push(...names);
		if (say) scanWarnings.push({type:'source-unavailable', capability:'sources', source:'eol', kind:'limit', severity:'info', affectsCompleteness:false,
			message:`End of life: no lifecycle data for ${names.join(', ')} (endoflife.date${offline ? ', offline cache' : ''}${why ? `: ${why}` : ''}); the end of life of the ${what} is not established.`});
	};
	if (willEol) {
		const st = progress.start("End of life (endoflife.date)");
		const undetermined = [];
		try {
			eolResults = await outdated.checkEolDeps(resolved, { verbose, offline, eolSupport: !!options.eolSupport, upcoming: eolUpcoming, onTooOld, undetermined });
			st.done([eolSummaryLabel(eolResults), undetermined.length ? `no lifecycle data for ${[...new Set(undetermined.map(u => u.label))].join(", ")}` : null].filter(Boolean).join(", "));
		} catch (err) { st.fail(err.message); noteEolUndetermined(["the dependencies' frameworks and libraries"], err.message, { what: "components" }); }
		// Development dependencies are stated, outside the gate (it reads the development scope like the CVE gate).
		const dev = d => d?.isDev ?? ["dev", "test", "provided", "development"].includes(d?.scope);
		for (const production of [true, false]) {
			const byProduct = new Map();
			for (const u of undetermined.filter(u => !dev(u.dep) === production)) {
				// Refused as older than --max-advisory-age: said once below (eolTooOld), in the gate here.
				if (eolTooOld.has(u.product)) { if (production) noteEolUndetermined([u.label], "", { say: false }); continue; }
				const why = u.error || "";
				const key = JSON.stringify([why]);
				if (!byProduct.has(key)) byProduct.set(key, { why, names: new Set() });
				byProduct.get(key).names.add(u.label);
			}
			for (const { why, names } of byProduct.values())
				noteEolUndetermined([...names].sort(), why, { gate: production, what: production ? "component" : "development component" });
		}
	}

	// 2b. PHP runtime — the Composer platform constraint against endoflife.date/php.
	// A FINDING, never a dependency: it does not enter `resolved` (no CVE/OSV/SBOM/purl).
	if (willEol && composerPlatforms.length) {
		const { evaluatePhpRuntime } = require("./lib/codecs/composer/platform");
		const st = progress.start("PHP runtime (endoflife.date/php)");
		try {
			const phpCycles = await outdated.getEolCycles("php", { offline, onTooOld });
			// A bounded constraint (one a lifecycle can judge) without lifecycle data: not established.
			if (!Array.isArray(phpCycles) && composerPlatforms.some(p => p?.constraint && require("./lib/codecs/composer/platform").phpCeiling(p.constraint)))
				noteEolUndetermined(["php"], "", { what: "PHP runtime the project allows", say: !eolTooOld.has("php") });
			const r = evaluatePhpRuntime(composerPlatforms, phpCycles, { eolSupport: !!options.eolSupport });
			eolResults.push(...r.findings);
			st.done(r.findings.length ? eolSummaryLabel(r.findings) : "supported");
		} catch (err) { st.fail(err.message); }
	}

	// 2c. Declared runtimes (endoflife.date ruby / nodejs / python). Findings, never dependencies.
	// Without lifecycle data: noteEolUndetermined above.
	if (declaredRuntimes.length) {
		const { evaluateRuntimeEol } = require("./lib/maintenance/runtime-versions");
		const st = progress.start("Declared runtimes (endoflife.date)");
		try {
			const cycles = {};
			for (const runtime of new Set(declaredRuntimes.map(d => d.runtime))) cycles[runtime] = await outdated.getEolCycles(runtime, { offline, onTooOld });
			const found = evaluateRuntimeEol(declaredRuntimes, cycles, { eolSupport: !!options.eolSupport, upcoming: eolUpcoming });
			eolResults.push(...found);
			const missing = Object.keys(cycles).filter(r => !cycles[r]);
			for (const runtime of missing.filter(r => eolTooOld.has(r))) noteEolUndetermined([runtime], eolTooOld.get(runtime).reason);
			if (missing.some(r => !eolTooOld.has(r))) noteEolUndetermined(missing.filter(r => !eolTooOld.has(r)));
			st.done([found.length ? eolSummaryLabel(found) : "supported or undetermined", missing.length ? `no lifecycle data for ${missing.join(", ")}` : null].filter(Boolean).join(", "));
		} catch (err) { st.fail(err.message); noteEolUndetermined([...new Set(declaredRuntimes.map(d => d.runtime))], err.message); }
	}

	for (const [product, {reason, at}] of eolTooOld) if (!declaredRuntimes.some(d => d.runtime === product))
		scanWarnings.push({type:'source-unavailable', capability:'sources', source:'eol', kind:'limit', affectsCompleteness:false,
			...(offline ? require('./lib/cache/policy').savedDataNote(true,'eol','too-old',at) : {severity:'info'}), message:`End of life (${product}): ${reason}.`});
	// License findings accumulate from each registry pass (same fetched metadata)
	// plus Maven's cached POMs — assessed against the copyleft policy below.
	let licenseFindings = [];

	// 3. Obsolete / deprecated — local curated list, instant (no network step).
	let obsoleteResults = [];
	try { obsoleteResults = outdated.checkObsoleteDeps(resolved); }
	catch (err) { ui.warn(`obsolete check skipped: ${err.message}`); }

	// 4. Outdated (latest Maven Central) — gated by --all-libs.
	let outdatedResults = [];
	if (willOutdated) {
		const st = progress.start("Maven Central (outdated)");
		try {
			outdatedResults = await outdated.checkOutdatedDeps(resolved, { verbose, offline, repos: mavenRepos, onProgress: (p, t) => st.tick(p, t) });
			st.done(`${outdatedResults.length} outdated`);
		} catch (err) { st.fail(err.message); }
	}

	// 4a. npm registry — deprecation (always, authoritative) + outdated (with --all-libs).
	// Covers npm deps and WebJars, so it runs even in Maven-only mode.
	{
		const st = progress.start("npm registry");
		try {
			const { checkNpmRegistryDeps } = require("./lib/codecs/npm/registry");
			const npmReg = await checkNpmRegistryDeps(resolved, { verbose, offline, allLibs: options.allLibs, registries: registriesFor("npm"), onWarning: w => scanWarnings.push(w), onProgress: (p, t) => st.tick(p, t) });
			obsoleteResults = obsoleteResults.concat(npmReg.deprecated);
			outdatedResults = outdatedResults.concat(npmReg.outdated);
			licenseFindings = licenseFindings.concat(npmReg.licensed || []);
			registryPrivateHits = registryPrivateHits.concat(npmReg.private || []);
			st.done(`${npmReg.deprecated.length} deprecated, ${npmReg.outdated.length} outdated`);
		} catch (err) { st.fail(err.message); }
	}

	// Coordinates every configured registry answered 404/410 for — internal packages.
	// Maven finds these with a dedicated probe; the other ecosystems get it for free from the
	// registry pass they already run.
	// 4b. Per-codec registry for ecosystems beyond maven/npm (composer/pypi/nuget).
	for (const id of otherRegistryIds) {
		const codec = getCodec(id);
		const st = progress.start(`${codec.label || id} registry`);
		try {
			const reg = await codec.checkRegistry(resolved, { verbose, offline, allLibs: options.allLibs, registries: registriesFor(id), onWarning: w => scanWarnings.push(w), onProgress: (p, t) => st.tick(p, t) });
			obsoleteResults = obsoleteResults.concat(reg.deprecated || []);
			outdatedResults = outdatedResults.concat(reg.outdated || []);
			licenseFindings = licenseFindings.concat(reg.licensed || []);
			registryPrivateHits = registryPrivateHits.concat(reg.private || []);
			st.done(`${(reg.deprecated || []).length} deprecated, ${(reg.outdated || []).length} outdated`);
		} catch (err) { st.fail(err.message); }
	}

	// The plan still needs the last version of what the end-of-life and obsolete chapters list (lib/findings/remediation-plan.js).
	const latestKnown = outdatedResults;
	// Cross-section dedup: drop entries from outdated that already appear in EOL/Obsolete
	const eolKeys = new Set(eolResults.map(r => `${r.dep.groupId}:${r.dep.artifactId}`));
	const obsKeys = new Set(obsoleteResults.map(r => `${r.dep.groupId}:${r.dep.artifactId}`));
	outdatedResults = outdatedResults.filter(r => {
		const k = `${r.dep.groupId}:${r.dep.artifactId}`;
		return !eolKeys.has(k) && !obsKeys.has(k);
	});
	// Outdated is a maintenance signal for deps you actually declare and can bump. An
	// INDIRECT (transitive) dep's "latest" isn't directly actionable — you'd bump the parent
	// — so drop transitives from the Outdated chapter (EOL/obsolete keep them: security).
	// scope==="transitive" is the marker set by the Maven/Gradle resolver and the npm parser.
	// The Maven pass (checkOutdatedDeps) already skips transitives at FETCH time (perf);
	// this filter covers the npm/composer/pypi/nuget registry passes, which must still
	// query transitives for the authoritative deprecation signal.
	outdatedResults = outdatedResults.filter(r => r.dep.scope !== "transitive");
	Object.defineProperty(outdatedResults, 'latestKnown', { value: latestKnown });

	// The project's own modules are its code, not published packages: no advisory source is asked about them.
	const privateDiscovery = {privateMavenIds:[...privateLibIds,...absentMavenPoms,...localModuleGAs],
		privateDeps:registryPrivateHits.filter(h=>h.ecosystem===h.dep.ecosystem).map(h=>h.dep)};
	Object.defineProperty(resolved, 'ownModules', { value: localModuleGAs, configurable: true });
	const publicAdvisoryDeps = discoveryCoverage.publicDependencies(resolved,privateDiscovery);
	const privateAdvisoryDeps = discoveryCoverage.publicDependencies(resolved,privateDiscovery,true);
	if (!options.disableCveProject && cveScanner && (options.cveOffline || offline) && !cveIndexExists &&
		[...publicAdvisoryDeps.values()].some(d=>d.ecosystem==='maven')) {
		// Offline (or -a cve-offline) the saved list is all there is: a missing one is a limit of it (lib/scan/freshness.js).
		scanWarnings.push({type: "source-unavailable", source: "cveproject", ...require('./lib/cache/policy').savedDataNote(true,'cveproject','missing'), message: "CVEProject: local Maven CVE index is missing; Maven CVE coverage is incomplete."});
	}
	const advisoryWarningStart = scanWarnings.length;
	// CVEProject also publishes explicit npm PURLs. They are independent of
	// the Maven-only projected index and complement OSV when a CNA advisory is
	// absent there; never infer npm identity from the product description.
	if (!options.disableCveProject && runNpm) {
		try {
			if (!offline && !options.cveOffline && require('./lib/providers').hasHostedProxy()) {
				try {
					const status=await require('./lib/providers/cveproject/npm-proxy').refreshNpmCves(publicAdvisoryDeps,cveStore,{ttlMs:options.advisoryQueryTtlMs});
					if(status.incomplete)noteSourceLimitation('CVEProject','Available npm proxy records were assessed; the response does not certify an exhaustive, current catalogue.');
				} catch (err) {scanWarnings.push({type:'source-unavailable',message:`CVEProject npm proxy: ${err.message}; cached records are still matched.`});}
			}
			const npmCves = require('./lib/advisories/native').matchNativeNpmCves(resolved, cveStore);
			cveMatches = require('./lib/findings/merge').mergeBySource(cveMatches, npmCves.matches);
			undecidableAdvisories.push(...npmCves.unknown);
			const npmNames=require('./lib/providers/cveproject/npm-proxy').packageNames(publicAdvisoryDeps);
			if (!cveStore.getSourceCoverage('cveproject','*')?.complete && npmNames.some(name=>{const q=cveStore.getQuery({source:'cveproject',ecosystem:'npm',name,version:'*'},{ttlMs:options.advisoryQueryTtlMs});return !q || q.provenance?.stale || !require('./lib/cache/policy').withinMaxAge(q.fetchedAt) || (!(offline || options.cveOffline) && !q.fresh);})) noteSourceLimitation('CVEProject','Available native npm records were assessed; this dataset does not certify an exhaustive catalogue.');
		} catch (err) { scanWarnings.push({type:'source-unavailable',message:`CVEProject npm: ${err.message}; advisory coverage is incomplete.`}); }
	}

	// Consult our published records by package even when the operator already
	// has a complete OSV seed. The saved consultation makes removals effective
	// offline too, without downloading the global cache again.
	if (!offline && require('./lib/providers').hasProxyRoute() && (options.sourceProfile === 'proxy' || require('./lib/providers').hasHostedProxy())) {
		try { await require('./lib/providers/vigievuln/advisories').refreshReviewed(publicAdvisoryDeps,cveStore,{ttlMs:options.advisoryQueryTtlMs}); }
		catch (err) { scanWarnings.push({type:'source-unavailable',message:`VigieVuln: reviewed advisory refresh failed (${err.message}); cached records are used with incomplete coverage.`}); }
	}
	// 4a-bis. C/C++: ConanCenter packages by NVD product and version. Before OSV, so
	// that a component assessed here is not reported as unmatchable by the repository lane.
	if (willConanProducts) {
		const st = progress.start("NVD products (ConanCenter)");
		try {
			// The CVE record lane reads the local CVE list: refreshed here when the scan may (online, without a relay).
			// Through a relay, the relay answers the records of the products assessed (there is no local list).
			const cveListDir = options.cacheDir || require("./lib/cache/directory").getCacheDir();
			const refreshCveList = offline || options.cveOffline || options.disableCveProject ? undefined
				: require("./lib/providers").hasProxyRoute()
					? products => require("./lib/providers/cveproject/product-records-proxy").importProductRecordsFromRelay(products,
						{ cacheDir: cveListDir, ttlMs: options.advisoryQueryTtlMs ?? 4 * 3600000 })
					: () => require("./lib/providers/cveproject/download").ensureCveIndex({ force: !!options.forceUpdate, offline: false,
						ttlMs: options.advisoryQueryTtlMs ?? 4 * 3600000, cacheDir: cveListDir });
			const products = await conanProductScanner.scan(publicAdvisoryDeps, { ...options, verbose, offline, onConsulted: discoveryCoverage.consulted,
				refreshCveList, onProgress: (p, t) => st.tick(p, t), onWarning: w => scanWarnings.push(w) });
			const before = cveMatches.length;
			cveMatches = mergeBySource(cveMatches, products.matches);
			st.done(`${ui.count(products.matches.length, "vulnerability", "vulnerabilities")} · +${cveMatches.length - before} after merge`);
		} catch (err) {
			st.fail(err.message);
			scanWarnings.push({type:"source-unavailable",message:`NVD products (C/C++): ${err.message}; advisory coverage is incomplete.`});
		}
	}
	// 4b. OSV.dev — Maven-native CVE+GHSA feed (huge recall win over raw CVEProject)
	if (willOsv) {
		const st = progress.start("OSV.dev");
		try {
			const { queryOsvForDeps } = require("./lib/providers/osv/query");
			const osvMatches = await queryOsvForDeps(publicAdvisoryDeps, { ...options, verbose, offline, allowStaleFallback:true, onConsulted:discoveryCoverage.consulted, queryTtlMs:options.osvDbRefresh ? 0 : options.advisoryQueryTtlMs, useStoredRanges:options.osvDb !== false,
				onProgress: (p, t) => st.tick(p, t), onWarning: w => scanWarnings.push(w) });
			// Confirmed private coordinates can still match existing advisory evidence;
			// unavailable public lookups are not required for their classification.
			if (privateAdvisoryDeps.size) osvMatches.push(...await queryOsvForDeps(privateAdvisoryDeps,
				{...options,offline:true,allowStaleFallback:true,onWarning:()=>{}}));
			reviewedMatched = true;
			const before = cveMatches.length;
			cveMatches = mergeBySource(cveMatches, osvMatches);
			st.done(`${ui.count(osvMatches.length, "vulnerability", "vulnerabilities")} · +${cveMatches.length - before} after merge`);
		} catch (err) {
			st.fail(err.message);
			scanWarnings.push({type:"source-unavailable",message:`OSV: ${err.message}; advisory coverage is incomplete. Existing advisory data was preserved.`});
		}
	}
	else {
		// Without OSV the reviewed records are still a consulted advisory source:
		// the coverage assessment must count them, or the scan looks unassessed.
		try { cveMatches=mergeBySource(cveMatches,require('./lib/providers/osv/query').queryReviewedForDeps(resolved,{store:cveStore,offline,maxAdvisoryAgeMs:options.maxAdvisoryAgeMs,queryTtlMs:options.advisoryQueryTtlMs,onWarning:w=>scanWarnings.push(w)})); reviewedMatched = true; }
		catch(err) { scanWarnings.push({type:'source-unavailable',message:`VigieVuln: reviewed advisory matching failed (${err.message}); coverage is incomplete.`}); }
	}

	// 4b-bis. Packagist security advisories (Composer) — the database `composer audit`
	// queries. Default-on like OSV: silently missing it shrinks the report; `-d
	// packagist-audit` turns it off. Only package NAMES travel to packagist.org.
	if (willPackagistAudit) {
		const st = progress.start("Packagist security advisories");
		try {
			const { queryPackagistAudit } = require("./lib/providers/packagist/audit");
			let skippedOtherRegistry = [];
			let unknownPackages = [];
			const pkMatches = await queryPackagistAudit(publicAdvisoryDeps, { verbose, offline, onConsulted:discoveryCoverage.consulted,
				onProgress: (p, t) => st.tick(p, t), onSkipped: names => { skippedOtherRegistry = names; },
				onWarning: warning => scanWarnings.push(warning), onUnknown: names => { unknownPackages = names; } });
			const before = cveMatches.length;
			cveMatches = mergeBySource(cveMatches, pkMatches);
			st.done(`${ui.count(pkMatches.length, "advisory", "advisories")} matched · +${cveMatches.length - before} after merge` +
				(skippedOtherRegistry.length ? ` · ${ui.count(skippedOtherRegistry.length, "non-Packagist package")} skipped` : "") +
				(unknownPackages.length ? ` · ${ui.count(unknownPackages.length, "package")} with unknown coverage` : ""));
			if (skippedOtherRegistry.length) scanWarnings.push({ type: "packagist-non-packagist-package",
				message: `${skippedOtherRegistry.length} Composer package(s) from another registry were not queried against Packagist: ${skippedOtherRegistry.join(", ")}. Their application advisory coverage remains incomplete.` });
			// Offline, packages without saved Packagist advisories: a limit of the saved data (lib/scan/freshness.js).
			if (unknownPackages.length) scanWarnings.push({ type: "packagist-advisory-data-unknown", source: "packagist",
				...(offline ? {...require('./lib/cache/policy').savedDataNote(true,'packagist','missing'), items: unknownPackages.map(id => ({id}))} : {}),
				message: `No ${offline ? "cached " : ""}Packagist advisory data was available for ${unknownPackages.length} Composer package(s): ${unknownPackages.join(", ")}. Their Packagist advisory coverage is unknown.` });
		} catch (err) {
			st.fail(err.message);
			scanWarnings.push({type:"source-unavailable",source:"packagist",message:`Packagist: ${err.message}; advisory coverage is incomplete.`,...(err.savedData ? {kind:err.kind,savedData:err.savedData} : {})});
		}
	}

	// 4b-ter. Ruby advisory database (RubyGems). Default-on like Packagist; one archive is
	// fetched, no package name leaves the machine.
	if (willRubyAdvisories) {
		const st = progress.start("Ruby advisory database");
		try {
			const rubyMatches = await require("./lib/providers/rubysec/advisories").queryRubyAdvisories(publicAdvisoryDeps, { offline,
				forceUpdate: options.forceUpdate, onConsulted: discoveryCoverage.consulted, onWarning: warning => scanWarnings.push(warning) });
			const before = cveMatches.length;
			cveMatches = mergeBySource(cveMatches, rubyMatches);
			st.done(`${ui.count(rubyMatches.length, "advisory", "advisories")} matched · +${cveMatches.length - before} after merge`);
		} catch (err) {
			st.fail(err.message);
			// Offline, a missing or too old saved database is a limit of the saved data (lib/cache/policy.js savedDataNote).
			scanWarnings.push({type:"source-unavailable",source:"rubysec",message:`Ruby advisory database: ${err.message}${err.savedData ? "" : "; advisory coverage is incomplete"}.`,...(err.savedData ? {kind:err.kind,savedData:err.savedData} : {})});
		}
	}

	// GCVE records are matched locally, including when imported in a cache seed.
	// Online scans refresh the index through the configured proxy when one is active.
	if (willGcvePackages && [...publicAdvisoryDeps.values()].some(d=>d.provenance!=='binary' && require('./lib/advisories/native-package-match').depIdentity(d))) {
		const st = progress.start("GCVE (local index)");
		try {
			const path = require('node:path');
			const { readGcveIndex } = require('./lib/providers/gcve/local-index');
			const store = require('./lib/advisories/store').openAdvisoryStore();
			const file = path.join(require('./lib/cache/directory').getCacheDir(), 'gcve-data', 'index.json');
			let index = null;
			try { index = readGcveIndex(file); } catch {}
			let nativeCoverage = store.getSourceCoverage('gcve','*');
			const policy = require('./lib/cache/policy'), gcveOff = offline || options.gcveOffline;
			let oldest = index?.coverage?.map(c => Date.parse(c.collectedAt)).filter(Number.isFinite) || (nativeCoverage?.fetchedAt ? [nativeCoverage.fetchedAt] : []);
			let stale = !oldest.length || Date.now() - Math.min(...oldest) >= options.advisoryQueryTtlMs;
			// --max-advisory-age: an index older than the bound is asked again, and is no answer after a failed refresh or offline.
			const tooOld = () => policy.refreshPolicy().maxAgeMs && !policy.withinMaxAge(oldest.length ? Math.min(...oldest) : null);
			if ((!index && !nativeCoverage || stale || tooOld() || options.forceUpdate) && !offline && !options.gcveOffline) {
				try {
					const feed=require('./lib/providers/gcve/feed');
					index = (await feed.updateGcveIndex({cacheFile:file,
						...(options.proxyCache?{fetcher:feed.proxyGcveFetcher}:{})})).index;
					stale = false;
					oldest = index?.coverage?.map(c => Date.parse(c.collectedAt)).filter(Number.isFinite) || [];
				}
				catch (err) {
					if (!index && !nativeCoverage) throw err;
					scanWarnings.push({type:'source-unavailable',message:`GCVE refresh failed: ${err.message}; previous index retained.`});
				}
			}
			let refused = null;
			if ((index || nativeCoverage) && tooOld()) { refused = policy.tooOld('The saved GCVE index', oldest.length ? Math.min(...oldest) : null); index = null; nativeCoverage = null; }
			if (!index && !nativeCoverage) throw Object.assign(new Error(refused || (gcveOff
				? 'GCVE has no local data for an offline scan; run an online scan first or import a GCVE cache seed'
				: 'GCVE source returned no advisory data')), gcveOff ? policy.savedDataNote(true, 'gcve', refused ? 'too-old' : 'missing') : {});
			const asOf = oldest.length ? Math.min(...oldest) : 0;
			if (index && (!nativeCoverage || nativeCoverage.fetchedAt < asOf)) await require('./lib/advisories/native').importGcveIndex(store,index,{provenance:{transport:'cache'}});
			const result = require('./lib/advisories/native').matchGcveStore(resolved,store,index);
			const before = cveMatches.length;
			cveMatches = mergeBySource(cveMatches,result.matches);
			// Offline the saved index is taken as it is: its date is in the data sources, no warning.
			if (stale && !gcveOff) scanWarnings.push({type:'source-stale',message:'GCVE index is older than the advisory query TTL or lacks a source timestamp; advisory coverage may be outdated.'});
			const skipped = index?.directory?.notCollected;
			const unindexed = result.coverage.reduce((n,c)=>n+(c.unindexed || 0),0);
			if (!result.sourceCoverage?.complete || (index && (!index.directory?.verified || !result.coverage.length || result.coverage.some(c=>!c.complete) || skipped || unindexed)))
				noteSourceLimitation('GCVE',`Partial source coverage: ${skipped ?? 'unknown'} GNA source(s) not collected; ${unindexed} source records lack explicit package coordinates. These records are not necessarily relevant to this project.`);
			if (!stale && index?.directory?.verified && index.directory.notCollected === 0 && index.coverage?.length && index.coverage.every(c=>c.complete) && !unindexed)
				completeDiscoverySources.push('gcve');
			undecidableAdvisories.push(...result.unknown);
			st.done(`${result.matches.length} matched · +${cveMatches.length-before} new`);
		} catch (err) {
			st.fail(err.message);
			scanWarnings.push({type:'source-unavailable',source:'gcve',message:`GCVE: ${err.message}; advisory coverage is incomplete.`,...(err.savedData ? {kind:err.kind,savedData:err.savedData} : {})});
		}
	}

	// Typed native package records share one SQL matching path for every
	// ecosystem. This pass is independent of OSV/NVD results and complements
	// the older Maven/npm projections without guessing product identities.
	{
		const sources = [!options.disableCveProject && 'cveproject', willGcve && 'gcve'].filter(Boolean);
		const st = willPrepareNativeCve ? progress.start("CVEProject package index") : null;
		try {
			let preparationIssue;
			// The Maven scanner already prepares CVEProject. Other ecosystems
			// need the same preparation even when OSV has returned no findings.
			if (st && [...publicAdvisoryDeps.values()].some(d => d.provenance !== 'binary' && require('./lib/advisories/native-package-match').depIdentity(d))) {
				st.phase("Checking source data");
				const prepared = await require('./lib/advisories/native-source-prepare').prepareNativeSources(publicAdvisoryDeps,{
					...options, offline, store:cveStore, nativeSources:['cveproject'],
					onCveProgress: (phase, detail) => st.phase(phase, detail),
				});
				for (const c of prepared.coverage) {
					const note = c.savedData ? {kind:c.kind,savedData:c.savedData} : {};
					sourceConsultations.push({capability:'sources',collector:c.source,execution:c.execution,result:c.status,reason:c.reason,fetchedAt:c.fetchedAt,...note});
					if (c.issue && c.issue!=='refresh-failed') scanWarnings.push({type:'source-unavailable',source:c.source,message:`CVEProject: ${String(c.reason).replace(/\.$/, '')}.`,...note});
					if (c.issue) preparationIssue = c;
				}
				for (const warning of prepared.warnings) scanWarnings.push(typeof warning==='string'?{type:'source-unavailable',message:warning}:warning);
			} else if (st) st.skip("no eligible packages");
			st?.phase("Matching packages");
			const native = require('./lib/advisories/native').matchNativePackages(resolved,cveStore,{
				sources, onProgress: count => st?.phase("Matching packages", `${count} records checked`),
			});
			cveMatches = mergeBySource(cveMatches,native.matches);
			matchedNativeSources.push(...sources);
			undecidableAdvisories.push(...native.unknown);
			if (preparationIssue?.issue === 'missing-source') st.skip(preparationIssue.reason);
			else if (preparationIssue) st.fail(preparationIssue.reason);
			else st?.done("package matching complete");
		} catch (err) {
			st?.fail(err.message);
			scanWarnings.push({type:'source-unavailable',message:`Native advisories: ${err.message}; coverage is incomplete.`});
		}
	}

	// Application-provider findings enter the shared enrichment, priority and gate
	// pipeline through the same alias-aware seam as every other CVE source: a publisher
	// constat that the standard Composer lane already found (same coord+version+CVE —
	// e.g. the exact pin in a TYPO3 sysext manifest alongside the observed core marker)
	// merges into ONE finding with the union of sources, and the application attribution
	// is rebuilt from the physical occurrence (expandComposerFindings). Findings the
	// standard lanes cannot see (Drupal core, WordPress catalogue) pass through intact.
	if (appState.findings.length) cveMatches = require("./lib/findings/merge").mergeBySource(cveMatches, appState.findings);

	// 4c. NVD enrichment — canonical description + full CVSS for matched CVEs.
	if (willNvd) {
		const st = progress.start("NVD enrichment");
		let nvdBindings = [];
		if (willOsv && options.osvDb !== false) try {
			nvdBindings = require('./lib/providers/nvd/package-ranges').collectPackageNvdBindings(publicAdvisoryDeps, cveStore, cveMatches);
		} catch (err) {
			scanWarnings.push({type:'source-unavailable',message:`NVD package candidates: ${err.message}; additional range coverage is incomplete.`});
		}
		if (!cveMatches.length && !nvdBindings.length) {
			st.skip("no CVE to enrich");
		} else {
			try {
				const { enrichMatches, hasCachedAbsence } = require("./lib/providers/nvd/enrich");
				const nvdCandidates = [...cveMatches, ...nvdBindings];
				const answeredAbsent = new Set();
				await enrichMatches(nvdCandidates, { ...options, verbose, offline, mirror: options.nvdMirror !== false, onProgress: (p, t) => st.tick(p, t), onAbsent:id=>answeredAbsent.add(id) });
				const isAbsent = id => answeredAbsent.has(id) || hasCachedAbsence(id,{offline});
				const unavailableBindings = new Set(nvdBindings.filter(m => !m.source.split('+').includes('nvd') && !isAbsent(m.cve.id)).map(m => m.cve.id));
				const absentBindings = new Set(nvdBindings.filter(m => !m.source.split('+').includes('nvd') && isAbsent(m.cve.id)).map(m => m.cve.id));
				if (unavailableBindings.size) scanWarnings.push({type:'source-unavailable',message:`NVD: ${unavailableBindings.size} package-bound CVE record(s) unavailable; additional version-range coverage is incomplete.`});
				if (absentBindings.size) noteSourceLimitation('NVD',`NVD returned no record for ${absentBindings.size} package-linked CVE(s) at the last consultation.`);

				// 4c-bis. Complement OSV's ranges with NVD only when both sources
				// identify the same artifact. Stored OSV package bindings can supply
				// candidates even when this scan has no OSV hit for that CVE. Those
				// candidates become findings only after an artifact-level CPE/range
				// match; neither generic framework CPEs nor guessed names qualify.
				let nvdAdded = 0;
				const {matchBoundNvdRanges,matchNvdAffected} = require('./lib/providers/nvd/package-ranges');
				let nativeNvdUncertain = false, nativeNvdCandidates = false;
				const needsReview=require('./lib/advisories/coverage-diagnostics').needsMavenReview;
				const boundNvd = [...matchNvdAffected(resolved, nvdCandidates, {onUncertain:candidate=>{nativeNvdCandidates=true;if(needsReview(candidate,cveStore,{ttlMs:options.advisoryQueryTtlMs}))nativeNvdUncertain=true;}}), ...matchBoundNvdRanges(resolved, nvdCandidates)];
				if (nativeNvdUncertain) scanWarnings.push({type:'source-unavailable',severity:'info',message:'NVD: some native affected entries have unverified package identities or version applicability; those candidates were not reported and coverage is incomplete.'});
				else if (nativeNvdCandidates) noteSourceLimitation('NVD','Some product-only candidates lack a reliable Maven package identity; independent OSV evidence is used when available.');
				if (boundNvd.length) {
					const before = cveMatches.length;
					cveMatches = mergeBySource(cveMatches, boundNvd);
					nvdAdded += cveMatches.length - before;
				}
				if (options.nvdCpeMatch) try {
					const { matchDepsAgainstNvdCpe } = require("./lib/providers/nvd/cpe");
					const records = {};
					for (const m of cveMatches) {
						const id = m.cve?.id;
						if (id && m.cve.configurations?.length && !records[id]) records[id] = m.cve;
					}
					const extra = matchDepsAgainstNvdCpe(resolved, records);
					if (extra.length) {
						const before = cveMatches.length;
						cveMatches = mergeBySource(cveMatches, extra);
						nvdAdded += cveMatches.length - before;
					}
				} catch (err) { ui.warn(`NVD CPE matching skipped: ${err.message}`); }
				// 4d. CPE refinement — use NVD's CPE configurations to upgrade match
				// confidence and flag likely false positives (version outside CPE range).
				let filtered = 0;
				try {
					const { refineMatchesWithCpe } = require("./lib/providers/nvd/cpe");
					refineMatchesWithCpe(cveMatches);
					filtered = cveMatches.filter(m => m.cpeFiltered).length;
				} catch (err) { ui.warn(`CPE refinement skipped: ${err.message}`); }
				const uniqueCves = new Set(cveMatches.map(m => m.cve?.id)).size;
				st.done(`${ui.count(uniqueCves, "CVE")}${nvdAdded ? ` · +${nvdAdded} via NVD ranges` : ""}${filtered ? ` · ${ui.count(filtered, "false positive")} filtered` : ""}${hasNvdKey || options.vigievulnProxy ? "" : " · no key (slow)"}`);
			} catch (err) {
				st.fail(err.message);
				scanWarnings.push(nvdBindings.length
					? {type:'source-unavailable',message:`NVD: ${err.message}; additional version-range coverage is incomplete.`}
					: {type:'cve-record-source',source:'nvd',affectsCompleteness:false,message:err.message});
			}
		}
	}

	// Every package/version to check, with the dated checks of each source (lib/freshness/verification.js).
	scanWarnings.push(...discoveryCoverage.assessAll(resolved,{store:cveStore,options,
		nativeSources:matchedNativeSources,completeSources:completeDiscoverySources,reviewed:reviewedMatched,...privateDiscovery}));
	// 4e. EPSS — exploit-prediction percentile for each matched CVE (FIRST.org).
	if (willEpss) {
		const st = progress.start("EPSS (FIRST.org)");
		if (!cveMatches.length) { st.skip("no CVE"); }
		else {
			try {
				const { enrichEpss } = require("./lib/providers/epss/enrich");
				// Offline, scores not saved (or older than --max-advisory-age): a limit, folded into the freshness warning.
				await enrichEpss(cveMatches, { verbose, offline, onProgress: (p, t) => st.tick(p, t),
					onSavedData: note => scanWarnings.push({type:"source-unavailable", capability:"sources", source:"epss", ...note, message:`EPSS: ${note.savedData.state === 'too-old' ? 'saved scores older than --max-advisory-age are not used' : 'no saved scores'}${note.savedData.count ? ` for ${note.savedData.count} CVE(s)` : ''}.`}) });
				const scored = cveMatches.filter(m => m.cve?.epssPercentile != null).length;
				st.done(`${scored} scored`);
			} catch (err) { st.fail(err.message); scanWarnings.push({type:"source-unavailable",message:`EPSS: ${err.message}; enrichment is incomplete.`}); }
		}
	}

	// 4f. CISA KEV — flag CVEs known to be exploited in the wild.
	if (willKev) {
		const st = progress.start("CISA KEV");
		if (!cveMatches.length) { st.skip("no CVE"); }
		else {
			try {
				const { enrichKev } = require("./lib/providers/kev/enrich");
				await enrichKev(cveMatches, { verbose, offline, hostedProxy: !!options.vigievulnProxy,
					onSavedData: note => scanWarnings.push({type:"source-unavailable", capability:"sources", source:"kev", ...note, message:`CISA KEV: ${note.savedData.state === 'too-old' ? 'the saved catalogue is older than --max-advisory-age and is not used' : 'no saved catalogue'}${note.savedData.count ? ` for ${note.savedData.count} CVE(s)` : ''}.`}) });
				const kevd = cveMatches.filter(m => m.cve?.kev).length;
				st.done(`${kevd} known exploited`);
			} catch (err) { st.fail(err.message); scanWarnings.push({type:"source-unavailable",message:`CISA KEV: ${err.message}; exploitation status is incomplete.`}); }
		}
	}

	// 4g. Composite priority (KEV > EPSS-weighted CVSS). Always — cheap, pure.
	try {
		const { attachPriority } = require("./lib/findings/priority");
		attachPriority(cveMatches);
	} catch (err) { ui.warn(`priority scoring skipped: ${err.message}`); }

	// 5. retire.js — native "vendored" scanner contributed by the npm codec. Scans
	//    vendored JS files (jquery copies, bootstrap, pdf.js, …) that live in the
	//    source tree without any lockfile to back them.
	// Not gated by an active npm ecosystem: retire scans the source tree for
	// vendored .js (which can live in a Maven project's resources too). The
	// scanner is owned by the npm codec but runs whenever --retire is on.
	let retireMatches = [];
	let vendoredJsInventory = [];
	let retireWarnings = [];
	if (willRetire) {
		const st = progress.start("retire.js (vendored JS)");
		const sc = (getCodec("npm").nativeScanners || []).find(s => s.kind === "vendored");
		if (!sc) { st.skip("scanner unavailable"); }
		else if (!options.src) { st.skip("no source tree (descriptor import)"); }
		else {
			try {
				const r = await sc.scan(resolved, { src: options.src, verbose, retireRefresh: !!(options.retireRefresh || options.forceUpdate), offline, excludePath, defaultExcludes });
				retireMatches = r.matches || [];
				if (options.vendoredJsInventory !== false) vendoredJsInventory = r.meta?.inventory || [];
				const invN = vendoredJsInventory.length;
				// Offline, saved signatures missing or too old: a limit of the saved data (lib/providers/retire/scan.js).
				if (r.meta?.warning) retireWarnings.push(r.meta.warning);
				if (r.meta?.error) {
					// A genuine scan failure — surface it instead of letting an empty
					// vendored-JS chapter look like "nothing found".
					st.fail(r.meta.error);
					retireWarnings.push({ type: "retire-failed", message: `${r.meta.error} — the vendored-JS scan (chapters 1D / 2) could not run, so any vendored \`.js\` (jQuery, Bootstrap, …) is NOT covered. Re-run with \`-v\` for the exact error; check the \`--src\` path exists and is readable.` });
				} else {
					// The vendored-JS chapter lists CWEs on the library row — retire.js itself
					// has none, so the matches join the SAME NVD enrichment the composer/npm
					// findings already went through (per-CVE cache, only CVE-shaped ids queried).
					// The enrichment also upgrades retire's one-line summary to NVD's canonical
					// description. Folded into this step so the progress count stays exact.
					if (retireMatches.length && willNvd) {
						try {
							const { enrichMatches } = require("./lib/providers/nvd/enrich");
							await enrichMatches(retireMatches, { ...options, verbose, offline, mirror: options.nvdMirror !== false, onProgress: (p, t) => st.tick(p, t) });
						} catch (err) { if (verbose) ui.warn(`NVD enrichment of vendored JavaScript skipped: ${err.message}`); }
					}
					st.done(`${ui.count(retireMatches.length, "finding")}${invN ? ` · ${ui.count(invN, "library", "libraries")} inventoried` : ""}`);
				}
			} catch (err) { st.fail(err.message); retireWarnings.push({ type: "retire-failed", message: `retire.js scan failed: ${err.message} — vendored-JS chapters (1D / 2) not covered.` }); }
		}
	}

	// 5b. Certificate / key-material scan — committed certs, private/public keys
	// (PEM, OpenSSH every algorithm, PuTTY, PGP, SSH one-liners) and keystores.
	// Pure local file walk: no network, so it runs the same online or offline.
	let certFindings = [];
	if (willCerts) {
		const st = progress.start("Certificates & keys");
		try {
			const { scanCertificates } = require("./lib/certs");
			certFindings = scanCertificates(options.src, { srcRoot: options.src, excludePath, defaultExcludes, expiryDays: certExpiryDays });
			const priv = certFindings.filter(c => c.kind === "private-key").length;
			const expired = certFindings.filter(c => c.issues.some(i => i.type === "cert-expired")).length;
			st.done(`${ui.count(certFindings.length, "item")}${priv ? ` · ${ui.count(priv, "private key")}` : ""}${expired ? ` · ${expired} expired` : ""}`);
		} catch (err) { st.fail(err.message); }
	}

	// 5c. Hidden text — runs of invisible Unicode characters in the text files of the
	// tree (lib/hidden-text). Pure local file walk, the same online or offline.
	let hiddenText = null;
	if (willHiddenText) {
		const st = progress.start("Hidden text");
		try {
			hiddenText = require("./lib/hidden-text/scan").scanHiddenText(options.src, { srcRoot: options.src, excludePath, defaultExcludes });
			st.done(`${ui.count(hiddenText.examined, "file")} examined · ${hiddenText.findings.length} with invisible characters${hiddenText.notExamined.length ? ` · ${hiddenText.notExamined.length} not examined` : ""}`);
		} catch (err) { st.fail(err.message); }
	}

	// 6. Snyk (optional)
	let snykMatches = [];
	if (options.snyk) {
		if (!options.target) {
			const message="--snyk requires --target (snyk runs on cleaned POMs)";
			ui.warn(message);scanWarnings.push({type:'source-unavailable',message});
		} else {
			const snyk = require("./lib/providers/snyk/client");
			try {
				const raw = await snyk.runSnykTest(options.target, { verbose });
				const errors = raw.filter(project => project?.ok === false && project.error).map(project => String(project.error));
				if (errors.length) {
					const message = `Snyk could not scan ${errors.length} project(s): ${[...new Set(errors)].join('; ')}`;
					ui.warn(message);scanWarnings.push({ type: 'source-unavailable', message });
				}
				snykMatches = snyk.parseSnykResults(raw);
				cveMatches = snyk.mergeWithFadResults(cveMatches, snykMatches, resolved);
				ui.ok(`Snyk: ${snykMatches.length} findings merged`);
			} catch (err) {
				const message=`Snyk run failed: ${err.message}`;
				ui.warn(message);scanWarnings.push({ type: 'source-unavailable', message });
			}
		}
	}

	// Context applies to every finding origin, including vendored JS and optional
	// late providers. Each source runs independently and keeps per-CVE evidence.
	{
		const { enrichEuropeanFindings, europeanAdapters } = require('./lib/findings/enrichment');
		const contextMatches = [...cveMatches, ...retireMatches];
		const enabled = {gcve:willGcve,euvd:willEuvd,certfr:willCertFr};
		for (const adapter of europeanAdapters.filter(a => enabled[a.id])) {
			const st = adapter.id === 'gcve' ? null : progress.start(adapter.id === 'euvd' ? 'ENISA EUVD' : 'CERT-FR advisories');
			const result = await enrichEuropeanFindings(contextMatches, {
				...options, verbose, offline, hostedProxy:!!options.vigievulnProxy,
				europeanAdapters:[adapter,...europeanAdapters.filter(a=>a.parent===adapter.id)],
				onEnrichmentProgress:event=>st?.tick(`${event.source} ${event.completed}/${event.total}`),
			});
			const recordEnrichment = adapter.id === 'euvd';
			sourceConsultations.push(...result.coverage.map(c => ({...c,...(recordEnrichment?{affectsCompleteness:false,diagnostics:result.warnings.filter(w=>w.source===c.collector)}:{})})));
			if (!recordEnrichment) scanWarnings.push(...result.warnings);
			const status = result.coverage[0];
			if (status?.execution === 'not-applicable') st?.skip('no CVE');
			else if (status?.execution === 'failed') st?.fail(status.reason);
			else st?.done(`${ui.count(status?.count || 0, 'CVE')} enriched${status?.execution === 'partial' ? (recordEnrichment ? ' · some enrichment unavailable' : ' · incomplete coverage') : ''}`);
		}
	}

	// Source declarations and anonymous descriptors share the same acquisition and
	// assessment pipeline. Only the isolated report binds local source locations.
	const imageProgress = new ui.Progress(2);
	let imageProgressStep = null, imageProgressPhase = null;
	const imageState = await require('./lib/images/source-scan').scanSourceImages(ecoFlags.imageReferences, {
		...options, offline, cacheDir:require('./lib/cache/directory').getCacheDir(),
		platform:options.imagePlatform, fetcher:globalThis.fetch,
		registryFetcher:offline ? async () => { throw Error('Registry access is disabled offline'); } : registryFetch,
		queryTtlMs:options.advisoryQueryTtlMs,
		onImageProgress:event => {
			const phase=event.phase==='acquiring'||event.phase==='acquired'?'inventory':'advisories';
			if(phase!==imageProgressPhase){
				if(!imageProgressPhase)ui.section('Images');
				const label=phase==='inventory'?'Image inventories':'Image vulnerability analysis';
				if(!ui.isTTY)ui.info(`${label}: ${ui.count(event.total, 'image')}`);
				imageProgressStep=imageProgress.start(label);imageProgressPhase=phase;
			}
			const finished=event.phase==='acquired'||event.phase==='assessed';
			const detail=event.stage?`${event.stage}${event.items?` ${event.processed}/${event.items}`:''} · `:'';
			imageProgressStep.tick(`${finished?event.completed:event.completed+1}/${event.total} · ${detail}${event.reference}`);
			if(finished && event.completed===event.total)imageProgressStep.done(`${ui.count(event.total, 'image')} processed`);
		},
	});
	cveMatches = mergeBySource(cveMatches, imageState.matches);
	// The images' real exposure (lib/findings/exposure.js): older kernels that do not run, CVEs the distribution dismisses.
	if (imageState.artifacts.length) scanWarnings.push(...require('./lib/findings/exposure').applyExposure({ cveMatches, artifacts: imageState.artifacts }, { includeMinor: !!options.includeMinor, lang: options.lang, cacheDir: options.cacheDir, kevRead: require('./lib/freshness/record').read('kev') }).notes);
	for(const [key, dep] of imageState.resolvedDeps) resolved.set(key, dep);
	scanWarnings.push(...imageState.warnings);
	scanNotices.push(...imageState.notices);
	// The versions that fix the findings, from what the registries publish (lib/findings/published-releases.js).
	if (options.allLibs !== false) {
		const st = progress.start('Fixed versions');
		const read = await require('./lib/findings/published-releases').applyPublishedReleases(cveMatches, { offline, obsolete: obsoleteResults, registriesFor, mavenRepos, advisoryCacheDir: path.join(require('./lib/cache/directory').getCacheDir(), 'advisory-snapshots'), onProgress: (n, total) => st.tick(n, total) });
		st.done(`${ui.count(read.packages, 'package')} compared with their published versions`);
	}
	const imageAcquisitionFailed = imageState.references.some(ref => ['failed','assessment-failed'].includes(ref.imageScan?.status));
	// A preparation must not advertise a usable archive when a requested image
	// could not be acquired or its assessment failed. Preserve the diagnostics.
	if(options.prepareOffline && imageAcquisitionFailed) {
		ui.warn('Offline archive preparation blocked: required image acquisition or assessment failed. See the image diagnostics.');
		process.exitCode = 2;
	}

	// 6a-bis. Attribute every match to the manifest/module that actually resolves the
	// version it matched on. A depRecord is coord-wide (versions[] and manifestPaths[]
	// with no link between them); a match carries ONE version. Must run after ALL match
	// sources are merged and before anything reads scope/paths (exec summary, charts,
	// chapters, exports, gate) — otherwise, on a root spanning several independent
	// projects, every version is reported against every manifest holding the coord.
	{
		const { attributeMatchOrigins } = require("./lib/findings/attribution");
		const reattributed = attributeMatchOrigins(cveMatches);
		if (reattributed && verbose) console.log(`   ${ui.count(reattributed, "match", "matches")} attributed again to the manifest or module that resolves them`);
	}
	// 6a-ter. Paid support past the open-source end of life (endoflife.date extendedSupport):
	// per EOL finding, the build of its own branch that fixes the CVEs found, the newest
	// vendor build when a vendor repository is configured, and — when the project already
	// runs a vendor build — the finding leaves the EOL list for a chapter-0 note.
	if (eolResults.length) {
		try {
			const { annotateCommercialSupport } = require("./lib/maintenance/commercial-support");
			const { commercialBuilds } = await annotateCommercialSupport(eolResults, cveMatches, { offline, repos: mavenRepos });
			if (commercialBuilds.length) {
				eolResults = eolResults.filter(e => e.status !== "commercial");
				commercialBuildNotes = commercialBuilds;
			}
		} catch (err) { if (verbose) console.warn(chalk.yellow(`   commercial-support annotation skipped: ${err.message}`)); }
	}
	if (options.src) {
		const { expandComposerFindings } = require("./lib/applications/inventory");
		cveMatches = expandComposerFindings(cveMatches, options.src, applicationRelations);
		require("./lib/applications/layout").attributeLayoutFindings(cveMatches,appState.applications,appState.inventory,options.src);
	}
	{
		const { coalescePhysicalFindings } = require("./lib/findings/summary");
		cveMatches = coalescePhysicalFindings(cveMatches, options.src || null);
		const { attachPriority } = require("./lib/findings/priority");
		attachPriority(cveMatches);
	}

	// 6b. Supply-chain risk lane (pure + offline): flag KNOWN-MALICIOUS advisories
	// (OSV MAL-… already in the match set) always, and detect suspected TYPOSQUATS
	// (opt-in --typosquat, heuristic — names one edit from a popular package).
	const { flagMalicious, detectTyposquats, withoutForeignMalicious } = require("./lib/findings/malware");
	const foreignMalicious = withoutForeignMalicious(cveMatches);
	cveMatches = foreignMalicious.matches;
	for (const m of foreignMalicious.dropped) noteSourceLimitation('OSV', `${m.cve.id} designates the registry package ${m.dep.name}; this project resolves ${m.dep.name} from ${m.dep.resolved}, another artifact of the same name. The malicious-package advisory was not applied.`);
	const maliciousCount = flagMalicious(cveMatches);
	const typosquats = options.typosquat ? detectTyposquats(resolved) : [];
	if (maliciousCount || typosquats.length) {
		ui.section("Supply-chain risk");
		if (maliciousCount) ui.warn(chalk.red.bold(`${ui.count(maliciousCount, "known malicious package advisory", "known malicious package advisories")} (MAL-…): treat the build as compromised`));
		if (typosquats.length) {
			ui.warn(`${ui.count(typosquats.length, "suspected typosquat")} (heuristic: check that each one is intended):`);
			for (const t of typosquats.slice(0, 15)) console.log("    " + chalk.yellow(t.name) + chalk.dim(` (${t.ecosystem}) ≈ ${t.resembles}`));
			if (typosquats.length > 15) console.log(chalk.dim(`    …and ${typosquats.length - 15} more (see the JSON export)`));
		}
	}

	// Split prod vs dev based on the dep's isDev flag (set at collection time
	// from Maven scope=test/provided and npm dev/devOptional/optional). Keep the
	// full per-bucket list (including cpeFiltered) so the HTML report can render
	// its "Likely false positives" appendix — only the CLI headline excludes
	// cpeFiltered to avoid alarming on triaged-out matches.
	// Triage — suppress accepted-risk / false-positive findings (--ignore / --vex).
	// Marked in place; kept in the machine exports (flagged) but dropped from the
	// human report's active chapters and from CI gating.
	let suppressedCount = 0;
	const triageWarnings = [];
	if (options.ignore || options.vex) {
		try {
			const { parseIgnoreFile, parseVex, applySuppressions, hasGlobalIgnoreRule } = require("./lib/findings/suppress");
			const rules = [];
			if (options.ignore) rules.push(...parseIgnoreFile(fs.readFileSync(options.ignore, "utf8")));
			if (options.vex) rules.push(...parseVex(JSON.parse(fs.readFileSync(options.vex, "utf8"))));
			if (hasGlobalIgnoreRule(rules)) {
				const warning = { type: "global-ignore", message: "The --ignore file contains a global wildcard: all CVE findings are suppressed, including CI gates. Use an advisory ID or package scope to narrow it." };
				triageWarnings.push(warning);
				ui.warn(warning.message);
			}
			suppressedCount = applySuppressions(cveMatches, rules);
			const via = [options.ignore && "--ignore", options.vex && "--vex"].filter(Boolean).join(" + ");
			if (suppressedCount) ui.info(chalk.dim(`triage: ${ui.count(suppressedCount, "finding")} suppressed by ${via}`));
		} catch (err) { ui.warn(`suppression skipped: ${err.message}`); }
	}

	const { sortByPriority } = require("./lib/findings/priority");
	const isEmbedded  = m => !m.dep?.artifactTargetId && m.dep?.provenance === "embedded";
	// Embedded-binary findings get their own chapter, so keep them out of the
	// declared prod/dev sets (a coord that's both declared AND embedded yields two
	// distinct records — one in each — which is the intended, audit-useful split).
	const prodMatches     = cveMatches.filter(m => !m.dep?.isDev && !m.suppressed && !isEmbedded(m));
	const devMatches      = cveMatches.filter(m =>  m.dep?.isDev && !m.suppressed && !isEmbedded(m));
	const embeddedMatches = cveMatches.filter(m => isEmbedded(m) && !m.suppressed);
	const prodActive  = sortByPriority(prodMatches.filter(m => !m.cpeFiltered));
	const devActive   = sortByPriority(devMatches.filter(m => !m.cpeFiltered));
	const embeddedActive = sortByPriority(embeddedMatches.filter(m => !m.cpeFiltered));
	// Counted as the report counts them (lib/findings/summary.js): one per vulnerability and source package of an
	// image, the platforms of one image once; every occurrence stays listed.
	const prodCounted = require("./lib/findings/summary").summarizeFindings(prodActive, { artifacts: imageState.artifacts });
	const kevCount    = prodCounted.kev;
	const cpeFilteredCount = (prodMatches.length - prodActive.length) + (devMatches.length - devActive.length);

	const stats = computeStats(prodActive);
	const devStats = computeStats(devActive);
	const sev = ui.sevColor;
	const terminal = require("./lib/reports/terminal");
	const { depLabel, fmtStats, heading } = terminal;
	const coordOf = depLabel;   // npm deps show as "npm:name", others as "g:a"
	// Where a finding's dependency was declared — the pom.xml / package.json / jar
	// (embedded jars carry a "app.jar!/BOOT-INF/lib/…" manifestPath). Shown so EOL /
	// obsolete / outdated entries point at the file the reader has to edit.
	const definedInOf = d => {
		const paths = (d?.manifestPaths?.length ? d.manifestPaths : d?.pomPaths?.length ? d.pomPaths : []);
		if (!paths.length) return "";
		const rel = paths.map(p => { try { return path.relative(options.src, p); } catch { return p; } });
		return chalk.dim(`  ← ${rel[0]}${rel.length > 1 ? ` (+${rel.length - 1})` : ""}`);
	};

	if (undecidableAdvisories.length) scanWarnings.push(require('./lib/scan/diagnostics').advisoryEvidenceDiagnostic(undecidableAdvisories));
	const durableIssues = require('./lib/inventory/package-versions').drainIssues();
	if (durableIssues.length) scanWarnings.push({type:'source-unavailable', message:`${durableIssues.length} package version observation(s) are conflicting or invalid; dependency coverage may be incomplete.`,items:durableIssues});
	// Reconcile source and image enrichment by CVE identity, once for the whole scan.
	await require('./lib/findings/cve-descriptions').completeCveDescriptions([...cveMatches,...retireMatches],{...options,nvd:willNvd,euvd:willEuvd,offline});
	const recordSummary = require('./lib/findings/cve-record-coverage').summarizeCveRecords([...cveMatches, ...retireMatches], {
		...options, nvd:willNvd, euvd:willEuvd, offline,
		coverage:[...sourceConsultations,...imageState.artifacts.flatMap(a=>a.coverage||[])],
	});
	const enrichmentRequestKeys = recordSummary.requestKeys;
	scanWarnings = scanWarnings.filter(w=>w.type!=='cve-enrichment-summary' && w.type!=='cve-record-source');
	if (recordSummary.warning) scanWarnings.push(recordSummary.warning);
	sourceConsultations.push(recordSummary.coverage);
	{ const split=require('./lib/scan/diagnostics').partitionDiagnostics(scanWarnings); scanWarnings=split.warnings; scanNotices.push(...split.notices); }
	// What was assessed: the notes on the input and the sources (lib/scan/reliability.js); a source's silence
	// is no note of its own here, the verification says what it left unchecked at the end.
	if (!options.quiet) terminal.printScanWarnings(require('./lib/freshness/from-scan').settleWarnings(scanWarnings, {offline}).filter(w => !require('./lib/freshness/from-scan').warningRole(w, offline).role));

	// License assessment — Maven licenses come (network-free) from cached POMs;
	// the registry passes already filled licenseFindings for the other ecosystems.
	let licenseResults = null;
	if (willLicenses) {
		try {
			if (runMaven || runGradle) {
				const { collectMavenLicenses } = require("./lib/codecs/maven/license");
				licenseFindings = licenseFindings.concat(collectMavenLicenses(resolved));
			}
			const { assessLicenses } = require("./lib/inventory/license-policy");
			licenseResults = assessLicenses(licenseFindings);
			const flaggedN = licenseResults.flagged.length;
			heading("Licenses", licenseResults.assessed.length, flaggedN ? chalk.yellow(`${flaggedN} to review`) : "");
			for (const e of licenseResults.flagged.slice(0, 8)) {
				console.log("    " + chalk.yellow((e.category).padEnd(16)) + " " + chalk.dim(`${coordOf(e.dep)}`) + " " + chalk.dim((e.ids.concat(e.raw)).join(", ") || "—"));
			}
			if (licenseResults.flagged.length > 8) console.log(chalk.dim(`    …and ${licenseResults.flagged.length - 8} more`));
		} catch (err) { ui.warn(`license assessment skipped: ${err.message}`); }
	}

	const reportDir = options.reportOutput || "./vigievuln-report";
	// --import-anonymized has no source tree; keep the report path-free (consistent
	// with the anonymized descriptor it was fed).
	const srcResolved = options.src ? path.resolve(options.src) : null;
	const projectInfo = {
		name: preparedSource?.name || (routedCommand?.descriptorScan ? path.basename(routedCommand.sourceInput) : srcResolved ? path.basename(srcResolved) || srcResolved : "anonymized-descriptor"),
		src: srcResolved || "(anonymized descriptor — source path withheld)",
		...(preparedSource?.archive ? {sourceArchive:preparedSource.archive} : {}),
		generatedAt: new Date().toISOString(),
		toolVersion: pkg.version,
		cveDataDate,
		...(imageState.references.length ? { imageReferences: imageState.references } : {}),
		...(imageState.artifacts.length ? { artifacts:imageState.artifacts } : {}),
	};
	// Scan-provenance manifest: data-source freshness + run configuration, for a
	// reproducible/defensible audit. Surfaced in the report's Methodology chapter and
	// the JSON export's `provenance` block.
	try {
		const { buildScanProvenance } = require("./lib/scan/provenance");
		projectInfo.provenance = buildScanProvenance({ toolVersion: pkg.version, generatedAt: projectInfo.generatedAt, options,
			ecosystems:new Set([...resolved.values()].filter(d=>d.provenance!=='binary').map(d=>d.ecosystem)) });
		if (sourceLimitations.length) projectInfo.provenance.sourceLimitations=sourceLimitations;
		projectInfo.provenance.sourceConsultations = sourceConsultations;
		projectInfo.provenance.notices = scanNotices;
		if (mavenDepthLimited) projectInfo.provenance.mavenDepthLimitReached=true;
	} catch (err) { if (verbose) ui.warn(`provenance manifest skipped: ${err.message}`); }

	// --- Output target resolution -------------------------------------------------
	// One --report-<type> flag per output, each taking an OPTIONAL path: a string is
	// an explicit path, `true` means "use the default name under --report-output",
	// undefined means "not requested". If NO --report-* flag is given at all, fall
	// back to the default set: HTML + findings JSON. The JSON is there so the NEXT run has
	// something to --baseline against without anyone having to remember a flag; the .doc is
	// still one --report-doc away but is no longer written for people who never open it.
	// file outputs (the scan, terminal summary and --fail-on gate still ran).
	const DEFAULT_NAMES = { html: "cve-report.html", doc: "cve-report.doc", xlsx: "findings.xlsx", sbom: "sbom.cdx.json", csaf: "csaf-vex.json", json: "findings.json", sarif: "fad.sarif" };
	const sel = { html: options.reportHtml, doc: options.reportDoc, xlsx: options.reportXlsx, sbom: options.reportSbom, csaf: options.reportCsaf, json: options.reportJson, sarif: options.reportSarif };
	const anySpecified = Object.values(sel).some(v => v !== undefined);
	const resolveOut = key => {
		const v = sel[key];
		if (v === undefined) return (!anySpecified && (key === "html" || key === "json")) ? path.join(reportDir, DEFAULT_NAMES[key]) : null;
		return (v === true) ? path.join(reportDir, DEFAULT_NAMES[key]) : v;
	};
	const out = options.report === false
		? { html: null, doc: null, xlsx: null, sbom: null, csaf: null, json: null, sarif: null }
		: { html: resolveOut("html"), doc: resolveOut("doc"), xlsx: resolveOut("xlsx"), sbom: resolveOut("sbom"), csaf: resolveOut("csaf"), json: resolveOut("json"), sarif: resolveOut("sarif") };
	const ensureDir = async p => { if (p) await fs.promises.mkdir(path.dirname(path.resolve(p)), { recursive: true }); };

	// Ignored-directories appendix: re-walk --src ONCE under the same prune policy the
	// codec walkers use (the default-exclude union at any depth + --exclude-path,
	// anchored to --src) so the report can list exactly which directories the scan
	// skipped, and why. Only computed when an output that renders it is requested.
	let excludedDirs = [];
	if (options.src && (out.html || out.doc || out.xlsx || out.json)) {
		try {
			const { collectExcludedDirs } = require("./lib/inventory/path-filter");
			// The lock files the codecs read: one read in a pruned build directory is named beside that directory.
			const lockFilesRead = parsedManifests.filter(m => getCodec(m.ecosystemType)?.lockNames?.includes(path.basename(m.path))).map(m => m.path);
			// The manifest names of the codecs that ran: a test fixture directory holding some is listed with them.
			const manifestNames = [...new Set(activeIds.filter(id => id !== "binary").flatMap(id => getCodec(id)?.manifestNames || []))];
			excludedDirs = collectExcludedDirs({ srcRoot: options.src, excludePath, defaultExcludes, lockFilesRead, manifestNames });
		} catch { /* best effort — never block the report on the appendix walk */ }
	}

	if (mavenDepthLimited) scanWarnings.push(reliability.coverageWarning('The Maven dependency graph reached its configured depth limit.'));
	if (imageAcquisitionFailed) scanWarnings.push(reliability.coverageWarning('A requested image could not be acquired or assessed.'));
	for (const c of appState.coverage.filter(reliability.incompleteCheck)) {
		const reason=appState.diagnostics.find(d=>d.applicationId===c.applicationId && d.code===c.diagnostic)?.message;
		// The check itself is the verification's (lib/freshness/from-scan.js checkRole): its warning says it, once.
		scanWarnings.push(reliability.coverageWarning(`Incomplete ${c.capability} check for ${c.applicationId} (${c.sourceId || c.diagnostic || c.execution}).${reason ? ' '+reason : ''}`, {check: true, collector: c.collector || c.sourceId, applicationId: c.applicationId}));
	}
	const reportWarnings = [
		...triageWarnings,
		// An advisory or enrichment source this run asked and that did not answer, no other warning saying it:
		// a failure (CLAUDE.md), as --fail-on-incomplete and sourceFailed() read it, so that summary.scanReliable
		// and the banner agree. The registries and the other sources keep their reading (measured: a registry's
		// metadata decides no vulnerability).
		...sourceHealth.unreportedOutages([...enrichmentRequestKeys,...scanWarnings.flatMap(w=>w.requestKeys||[])]).map(s => ({type:"source-unavailable",
			...(['osv','nvd','epss','kev','euvd','certfr','cve','githubApi','wordfence','wpvulnerability','drupalAdvisories'].includes(s.id) ? {kind:"failure",source:s.id} : {}),count:1,
			message:`${s.id}: requested source data could not be retrieved (${s.codes.join(", ") || "no response"}).${s.remedy ? ` Remedy: ${s.remedy}.` : ''}`})),
		...require('./lib/scan/network-run').budgetWarnings(networkRun.circuits, networkRun.settings),
		...sourceHealth.unreportedStale([...enrichmentRequestKeys,...scanWarnings.flatMap(w=>w.requestKeys||[])]).map(s => ({ type:"source-stale", count:1,...(!s.blocking?{severity:'info'}:{}),...(s.refreshFailure?{refreshFailure:s.refreshFailure}:{}),
			message:s.blocking ? `${s.id}: source refresh failed${s.refreshFailure ? ` (${s.refreshFailure.cause}, HTTP ${s.refreshFailure.status}${s.refreshFailure.retryAfterSeconds!=null?`, retry after ${s.refreshFailure.retryAfterSeconds}s`:''})` : ''}; cached data${s.at ? ` from ${new Date(s.at).toISOString()}` : " of unknown age"} was used. Coverage may be incomplete.` : `${s.id}: cached data${s.at ? ` from ${new Date(s.at).toISOString()}` : " of unknown age"} was used; freshness was not confirmed.` })),
		// A project already on a vendor build of an open-source-EOL cycle: covered by the paid
		// support that build comes from, so it is a note, not an EOL finding.
		...commercialBuildNotes.map(e => ({ type: "commercial-build", severity:"info",
			product: e.product, cycle: e.cycle, coord: `${e.dep.groupId}:${e.dep.artifactId}`,
			version: e.commercialBuild.version, lastPublic: e.commercialBuild.lastPublic, until: e.extendedSupport,
			...(e.dep.manifestPaths?.[0] ? { manifestPath: e.dep.manifestPaths[0] } : {}),
			message: `${e.dep.groupId}:${e.dep.artifactId} ${e.commercialBuild.version} is not on Maven Central and is newer than the last public ${e.product} ${e.cycle} release (${e.commercialBuild.lastPublic}): a vendor build under paid support${e.extendedSupport && e.extendedSupport !== "true" ? ` (until ${e.extendedSupport})` : ""}, not reported as end-of-life.` })),
		...require('./lib/scan/coverage').applicationWarnings(appState,options.src),
		...(suppressedCount ? [{
			type: "suppressed", severity:"info",
			count: suppressedCount,
			message: `${suppressedCount} finding(s) suppressed via triage (--ignore/--vex) — excluded from the chapters above and from CI gating, but retained (flagged) in the JSON/SBOM/CSAF exports.`,
		}] : []),
		...npmWarnings,
		...scanWarnings,
		...retireWarnings,
		...(() => {
			// Maven probes for these explicitly; every other ecosystem now reports the same thing
			// out of its registry pass. One warning either way — an auditor wants "here is what
			// is internal", not one list per package manager.
			const { buildPrivateItems } = require("./lib/inventory/private-deps");
			const mavenItems = [...new Set([...privateLibIds,...absentMavenPoms])].map(id => {
				const dep = resolved.get(id);
				const paths = options.src ? (dep?.pomPaths || []).map(p => path.relative(options.src, p)) : [];
				return { id, ecosystem: "maven", manifestPaths: paths };
			});
			const otherItems = buildPrivateItems(registryPrivateHits.filter(h => h.reason !== 'non-public-source'), { relativise: p => options.src ? path.relative(options.src, p) : '' });
			// CMS extensions follow the same rule: declared private, or unknown to the public catalogue.
			const applicationItems = require("./lib/scan/coverage").privateComponents(appState);
			const items = [...mavenItems, ...otherItems, ...applicationItems];
			if (!items.length) return [];
			const ecos = [...new Set(items.map(i => i.ecosystem))].sort().join(", ");
			return [{
				type: "private-libs",
				count: items.length,
				items,
				message: `${items.length} coordinate(s) absent from all configured registries (${ecos}) — possibly private/internal, removed, or incorrect coordinates. This does not exclude them from CVE matching against available data; coverage is not guaranteed. Audit internal packages against your internal feed. Only definitive 404/410 answers from every configured registry count; timeouts and errors leave presence unknown.`,
			}];
		})(),
	];
	// The verification of this scan (lib/freshness/verification.js): every unit to check, when and by
	// which source it was checked, and whether the report is complete.
	{
		const targetName = id => { if (!id) return null; const artifact = imageState.artifacts.find(a => a.id === id); return artifact ? require('./lib/artifacts/system-report').targetName(artifact) : null; };
		projectInfo.verification = require('./lib/freshness/verification').buildVerification({
			...require('./lib/freshness/from-scan').fromScan({
				units: [...discoveryCoverage.verificationUnits(), ...(imageState.verificationUnits || [])],
				scopes: require('./lib/freshness/record').scopes(), warnings: reportWarnings,
				coverage: [...imageState.artifacts.flatMap(a => a.coverage || []), ...appState.coverage],
				matches: [...cveMatches, ...retireMatches], records: { unrated: [...(recordSummary.unrated || []), ...(imageState.unrated || [])] },
				options, offline }),
			policy: require('./lib/freshness/policy').current(), offline, targetName, runStart: require('./lib/freshness/record').startedAt(),
			archive: require('./lib/cache/archive-import').forVerification({ offline }) });
	}
	// The verification decides completeness: a source's silence is a note, VigieVuln's own failures stay failures
	// (lib/freshness/from-scan.js settleWarnings). The checked-coordinates table stays in findings.json.
	{
		const freshness = require('./lib/scan/freshness');
		reportWarnings.splice(0, reportWarnings.length, ...require('./lib/freshness/from-scan').settleWarnings(reportWarnings, {offline,
			coverage: [...imageState.artifacts.flatMap(a => a.coverage || []), ...appState.coverage]}));
		projectInfo.freshness = {mode: offline ? 'offline' : 'online', ...(freshness.merge([discoveryCoverage.freshness(), imageState.freshness]) || freshness.summarize([]))};
	}
	// Freshness is provenance, not a source outage. Keep the evidence in JSON
	// and scan context, without classifying normal provenance as failed work.
	const informational=require('./lib/scan/diagnostics').partitionDiagnostics(reportWarnings);
	if(informational.notices.length){
		projectInfo.provenance ||= {mode:offline?'offline':'online'};
		projectInfo.provenance.notices=[...(projectInfo.provenance.notices||[]),...informational.notices];
		reportWarnings.splice(0,reportWarnings.length,...informational.warnings);
	}
	const freshnessNotices = [];
	const { freshnessNotice } = require('./lib/reports/cve-report');
	for (let i = reportWarnings.length - 1; i >= 0; i--) {
		const info = freshnessNotice(reportWarnings[i], !offline);
		if (info) { freshnessNotices.unshift(info); reportWarnings.splice(i, 1); }
	}
	if (freshnessNotices.length) {
		projectInfo.provenance ||= { mode: offline ? 'offline' : 'online' };
		projectInfo.provenance.freshnessNotices = freshnessNotices;
	}

	const warmingOnly=options.importAnonymized && options.report===false && (!options.failOn || options.failOn==='none') && !options.failOnNew;
	// The report is always written (lib/freshness/outcome.js): a partial verification says what was not checked;
	// exit 2 when nothing could be checked, or when --fail-on-incomplete, the strict strategy or --fail-on kev
	// asks for what was not. The scan is cancelled only when a failure left no inventory at all.
	let strictCapabilities;
	try { strictCapabilities = require('./lib/freshness/outcome').requiredCapabilities(options.failOnIncomplete); }
	catch (err) { console.error(chalk.red(`❌  ${err.message}`)); process.exitCode = 2; console.error(cancellationText([], options.lang)); return; }
	const publication = reliability.publication(reportWarnings, { inventoryCount: resolved.size + appState.inventory.length });
	if (!warmingOnly && publication.cancel) {
		console.error(cancellationText(publication.reasons,options.lang));
		process.exitCode=2;
		return;
	}
	const verificationOutcome = warmingOnly ? { exit2: false, reasons: [] }
		: require('./lib/freshness/outcome').outcome(projectInfo.verification, { required: strictCapabilities, failOn: options.failOn });

	// Differential audit vs --baseline: build the current findings doc once, diff it
	// against the prior export → a `diff` block for the report + JSON export, and a
	// `--fail-on-new` gate signal. The baseline is validated before scanning.
	let diff = null, jsonDiff = null;
	if (options.baseline) {
		try {
			const baseDoc = baselineDoc;
			const { buildFindings } = require("./lib/reports/json-export");
			const curDoc = buildFindings({ cveMatches, retireMatches, vendoredJsInventory, eolResults, eolUpcoming, obsoleteResults, outdatedResults, licenseResults,
				excludedDirs, resolvedDeps: resolved, parsedManifests, projectInfo, toolVersion: pkg.version, typosquats,
				applications: appState.applications, applicationInventory: appState.inventory,
				applicationRelations, coverage: appState.coverage, warnings: reportWarnings });
			const { diffFindings, summarizeDiff, baselineProjectWarning } = require("./lib/findings/diff");
			const warning = baselineProjectWarning(baseDoc, curDoc);
			if (warning) { reportWarnings.push(warning); ui.warn(warning.message); }
			const dd = diffFindings(baseDoc, curDoc);
			diff = { ...dd, summary: summarizeDiff(dd) };
			jsonDiff = { summary: diff.summary, cve: { added: dd.cve.added, removed: dd.cve.removed, unassessed: dd.cve.unassessed, unassessedAdded: dd.cve.unassessedAdded } };
		} catch (err) { throw new Error(`baseline diff failed (${options.baseline}): ${err.message}`); }
	}

	const wrote = [];
	if (options.failOnNew && diff?.summary.cve.unassessedAddedProduction) {
		console.error("Cannot tell whether every current production finding is new: the baseline is incomplete or does not cover them all.");
		process.exitCode = 2;
		console.error(cancellationText([],options.lang));
		return;
	}
	ui.section("Results");

	heading("CVE · production", prodCounted.total, fmtStats(prodCounted.bySeverity) + (kevCount ? "  " + terminal.kevBadge(kevCount) : ""));
	terminal.printFindings(prodActive, 12);
	if (cpeFilteredCount) console.log(chalk.dim(`    ${ui.count(cpeFilteredCount, "likely false positive")} → report appendix`));

	heading("CVE · dev", devActive.length, devActive.length ? fmtStats(devStats) : "");

	if (embeddedActive.length) {
		heading("CVE · embedded binaries", embeddedActive.length, fmtStats(computeStats(embeddedActive)));
		for (const m of embeddedActive.slice(0, 8)) {
			const top = (m.dep.manifestPaths?.[0] || "").split("!/")[0];
			console.log(terminal.findingLine(m, { scores: false, suffix: chalk.dim(`  ⊂ ${top}`) }));
		}
		if (embeddedActive.length > 8) console.log(chalk.dim(`    …and ${embeddedActive.length - 8} more (see the report)`));
	}

	{
		const { buildInventory } = require("./lib/inventory/unmanaged");
		const inv = buildInventory(new Map([...resolved].filter(([, dep]) => !dep.artifactTargetId)));
		if (inv.length) {
			const mismatched = inv.filter(e => e.contentMismatch).length;
			heading("Unmanaged binaries", inv.length, mismatched ? chalk.red(`${mismatched} extension≠content`) : "");
			for (const e of inv.slice(0, 10)) {
				const id = e.identity ? `${e.identity.ecosystem ? e.identity.ecosystem + ":" : ""}${e.identity.name || ""}${e.identity.version ? "@" + e.identity.version : ""}` : chalk.dim("unknown");
				const flags = [e.knownMalicious ? chalk.bgRed.white(" malicious ") : null, e.contentMismatch ? chalk.red(`extension≠content (.${e.contentMismatch.extension} → ${e.contentMismatch.actual})`) : null, e.nameMismatch ? chalk.yellow("name≠checksum") : null, e.shouldBeManaged ? chalk.cyan("should-be-managed") : null, (e.noOnlineInfo ? chalk.dim("unknown") : null)].filter(Boolean).join(" ");
				console.log("    " + chalk.white(path.basename(String(e.path))) + "  " + chalk.dim(id) + (flags ? "  " + flags : ""));
			}
			if (inv.length > 10) console.log(chalk.dim(`    …and ${inv.length - 10} more (see the report)`));
		}
	}

	if (certFindings.length) {
		const privN = certFindings.filter(c => c.kind === "private-key").length;
		const expiredN = certFindings.filter(c => c.issues.some(i => i.type === "cert-expired")).length;
		heading("Certificates & keys", certFindings.length, [privN ? chalk.red(ui.count(privN, "private key")) : null, expiredN ? chalk.yellow(`${expiredN} expired`) : null].filter(Boolean).join("  "));
		for (const c of certFindings.slice(0, 10)) {
			const vis = c.keyVisibility ? chalk.dim(`[${c.keyVisibility}]`) : "";
			const label = c.kind === "certificate" ? `${c.subject || "?"}` : `${c.algorithm || ""} ${c.kind}`.trim();
			console.log("    " + sev(c.severity.toUpperCase())((c.severity || "?").padEnd(8)) + " " + chalk.white(path.basename(String(c.path))) + " " + vis + " " + chalk.dim(label));
		}
		if (certFindings.length > 10) console.log(chalk.dim(`    …and ${certFindings.length - 10} more (see the report)`));
	}

	if (hiddenText?.findings.length) {
		heading("Hidden text", hiddenText.findings.length, chalk.red("invisible characters"));
		for (const f of hiddenText.findings.slice(0, 10)) {
			const run = f.longest;
			console.log("    " + chalk.white(path.relative(options.src, String(f.path)) || path.basename(String(f.path))) + chalk.dim(`:${run.line}:${run.column}`) + "  " + chalk.red(`${run.length} ${run.kind}`) + (f.runs > 1 ? chalk.dim(`  (${ui.count(f.runs, "run")})`) : ""));
		}
		if (hiddenText.findings.length > 10) console.log(chalk.dim(`    …and ${hiddenText.findings.length - 10} more (see the report)`));
	}

	const eolDirectN = eolResults.filter(e => e.dep?.scope !== "transitive").length;
	heading("End of life", eolResults.length, eolResults.length ? chalk.dim(`${eolDirectN} direct, ${eolResults.length - eolDirectN} transitive`) : "");
	const { eolWhenText } = terminal;
	for (const e of eolResults.slice(0, 8)) console.log("    " + chalk.yellow(e.product.padEnd(18)) + " " + chalk.dim(`${coordOf(e.dep)}:${e.dep.version}`) + " " + chalk.dim(eolWhenText(e)) + (e.components?.length > 1 ? chalk.dim(` (+${ui.count(e.components.length - 1, "component")})`) : "") + definedInOf(e.dep));
	if (eolResults.length > 8) console.log(chalk.dim(`    …and ${eolResults.length - 8} more`));

	heading("Obsolete / deprecated", obsoleteResults.length);
	for (const o of obsoleteResults.slice(0, 8)) console.log("    " + chalk.dim(`${coordOf(o.dep)}:${o.dep.version}`) + " → " + (o.replacement || chalk.dim("n/a")) + definedInOf(o.dep));
	if (obsoleteResults.length > 8) console.log(chalk.dim(`    …and ${obsoleteResults.length - 8} more`));

	heading("Outdated", outdatedResults.length, options.allLibs ? "" : chalk.dim("registries not queried (-d all-libs)"));

	if (retireMatches.length) {
		heading("Vendored JS (retire.js)", retireMatches.length);
		for (const m of retireMatches.slice(0, 8)) console.log("    " + sev(m.cve.severity)((m.cve.severity || "?").padEnd(8)) + " " + chalk.white(m.cve.id) + " " + chalk.dim(`${m.dep.artifactId}@${m.dep.version}`));
		if (retireMatches.length > 8) console.log(chalk.dim(`    …and ${retireMatches.length - 8} more`));
	}

	let exportFailed = false;
	// Announce coverage gaps for every output combination, including JSON-only.
	warnIfDegraded(enrichmentRequestKeys);
	for (const [format, label] of [["html", "HTML report"], ["doc", "Word .doc"]]) {
		if (!out[format]) continue;
		try {
			// Write formats independently: a failed destination must not prevent
			// the remaining requested artifacts or the gate summary from running.
			const reportPayload = {
				cveMatches: prodMatches, devCveMatches: devMatches, embeddedMatches, retireMatches, vendoredJsInventory, certFindings, hiddenText,
				eolResults, obsoleteResults, outdatedResults, licenseResults, excludedDirs,
				resolvedDeps: resolved, projectInfo, warnings: reportWarnings, parsedManifests, diff, locale: options.lang,
				applications: appState.applications, applicationInventory: appState.inventory, applicationRelations, coverage: appState.coverage,
			};
			// The HTML report (lib/reports/html); the previous renderer under --report-html-legacy, and for Word.
			if (format === "html" && !options.reportHtmlLegacy) {
				await ensureDir(out.html);
				require("./lib/reports/html/options").writeHtml({ ...reportPayload, cveMatches, eolUpcoming, diff: jsonDiff,
					toolVersion: pkg.version, typosquats, baselineDoc }, out.html, options);
			} else await writeReports({ ...reportPayload, htmlPath: format === "html" ? out.html : null, docPath: format === "doc" ? out.doc : null });
			wrote.push([label, out[format]]);
		} catch (err) {
			exportFailed = true;
			ui.warn(`${label} export failed (${out[format]}): ${err.message}`);
		}
	}

	// Machine-readable exports. Use the full match set (prod + dev + cpe-filtered) so
	// the artifacts are complete; cpeFiltered is marked as a property/flag, not dropped.
	if (out.sbom) {
		try {
			const { writeCycloneDx } = require("./lib/reports/sbom-export");
			await ensureDir(out.sbom);
			writeCycloneDx(resolved, cveMatches, out.sbom, { projectInfo, toolVersion: pkg.version, timestamp: projectInfo.generatedAt, licenseResults,
				applications: appState.applications, applicationInventory: appState.inventory });
			wrote.push(["CycloneDX SBOM", out.sbom]);
		} catch (err) { exportFailed = true; ui.warn(`SBOM export failed: ${err.message}`); }
	}
	if (out.csaf) {
		try {
			const { writeCsaf } = require("./lib/reports/csaf-export");
			await ensureDir(out.csaf);
			writeCsaf(resolved, cveMatches, out.csaf, { projectInfo, toolVersion: pkg.version, timestamp: projectInfo.generatedAt });
			wrote.push(["CSAF 2.0 VEX", out.csaf]);
		} catch (err) { exportFailed = true; ui.warn(`CSAF export failed: ${err.message}`); }
	}
	if (out.json) {
		try {
			const { writeFindings } = require("./lib/reports/json-export");
			await ensureDir(out.json);
			writeFindings({ cveMatches, retireMatches, vendoredJsInventory, certFindings, hiddenText, eolResults, eolUpcoming, obsoleteResults,
				outdatedResults, licenseResults, excludedDirs, resolvedDeps: resolved, parsedManifests, projectInfo, toolVersion: pkg.version,
				typosquats, diff: jsonDiff, applications: appState.applications, applicationInventory: appState.inventory,
				applicationRelations, coverage: appState.coverage, warnings: reportWarnings }, out.json);
			wrote.push(["Findings JSON", out.json]);
		} catch (err) { exportFailed = true; ui.warn(`JSON export failed: ${err.message}`); }
	}
	if (out.xlsx) {
		try {
			const { writeXlsx } = require("./lib/reports/xlsx-export");
			await ensureDir(out.xlsx);
			writeXlsx({ cveMatches, retireMatches, vendoredJsInventory, certFindings, hiddenText, eolResults, obsoleteResults,
				outdatedResults, licenseResults, excludedDirs, resolvedDeps: resolved, parsedManifests, projectInfo, toolVersion: pkg.version,
				typosquats, diff: jsonDiff, applications: appState.applications, applicationInventory: appState.inventory,
				applicationRelations, coverage: appState.coverage, warnings: reportWarnings }, out.xlsx);
			wrote.push(["Excel workbook", out.xlsx]);
		} catch (err) { exportFailed = true; ui.warn(`XLSX export failed: ${err.message}`); }
	}
	if (out.sarif) {
		try {
			const { writeSarif } = require("./lib/reports/sarif-export");
			await ensureDir(out.sarif);
			writeSarif(cveMatches.filter(m => !m.suppressed), out.sarif, { projectInfo, toolVersion: pkg.version, certFindings, hiddenText,
				unmanaged: require("./lib/inventory/unmanaged").buildInventory(new Map([...resolved].filter(([, dep]) => !dep.artifactTargetId))) });
			wrote.push(["SARIF", out.sarif]);
		} catch (err) { exportFailed = true; ui.warn(`SARIF export failed: ${err.message}`); }
	}

	// Integrity manifest: a standard SHA256SUMS over every artifact written this run,
	// for a tamper-evident deliverable (verify with `sha256sum -c SHA256SUMS`). On by
	// default; --no-checksums disables. Written beside the first artifact.
	if (wrote.length && options.checksums !== false) {
		try {
			const { writeChecksums } = require("./lib/reports/integrity");
			const files = wrote.map(([, p]) => p);
			const manifestDir = path.dirname(path.resolve(files[0]));
			const manifestPath = path.join(manifestDir, "SHA256SUMS");
			writeChecksums(files, manifestPath, { baseDir: manifestDir });
			wrote.push(["Integrity (SHA-256)", manifestPath]);
		} catch (err) { ui.warn(`checksum manifest skipped: ${err.message}`); }
	}

	// The verification, in three lines at most (lib/freshness/statement.js), before the files written.
	terminal.printVerification(projectInfo.verification, options.lang);
	if (wrote.length) {
		terminal.printOutput(wrote);
	} else if (options.report === false) {
		ui.info(chalk.dim(options.importAnonymized
			? (options.prepareOffline ? "descriptor prepared; building the offline archive" : "import-anonymized: caches warmed, no report written (pair with --export-cache, then report offline from the real source tree)")
			: "--no-report: no files written (scan + gate only)"));
	}
	console.log();

	// Differential-audit summary (vs --baseline).
	if (diff && diff.summary) {
		const s = diff.summary;
		ui.section("Changes since the baseline");
		const sev = Object.entries(s.cve.addedBySeverity).filter(([, n]) => n).map(([k, n]) => `${n} ${k.toLowerCase()}`).join(", ") || "none";
		console.log(`  CVE  ${chalk.red(`+${s.cve.added} new`)}  ${chalk.green(`-${s.cve.removed} resolved`)}  ${chalk.dim(`${s.cve.unchanged} unchanged`)}${s.cve.unassessed ? `  ${s.cve.unassessed} gone but not confirmed resolved (incomplete scan)` : ''}${s.cve.unassessedAdded ? `  ${s.cve.unassessedAdded} not confirmed new (incomplete baseline)` : ''}`);
		console.log(`  ${chalk.bold("New production CVE findings:")} ${s.cve.addedProduction ? chalk.red.bold(s.cve.addedProduction) : chalk.green("0")} ${chalk.dim(`(${sev})`)}`);
		console.log();
	}


	// CI gating — set a non-zero exit code (after all reports/exports are written)
	// when a production finding meets the --fail-on threshold, OR (--fail-on-new) when
	// the scan introduces any new production CVE finding vs the --baseline.
	const newProd = (options.failOnNew && diff && diff.summary) ? diff.summary.cve.addedProduction : 0;
	// A known-malicious package always blocks, with or without --fail-on (as in system scan).
	// Cache preparation only warms the caches: it reports the package and writes its archive.
	const maliciousActive = warmingOnly ? [] : [...prodActive, ...embeddedActive].filter(m => m.malicious);
	if ((options.failOn && options.failOn !== "none") || options.failOnNew || maliciousActive.length) {
		const { evaluateGate } = require("./lib/findings/gate");
		// Embedded-binary findings are real production risk → gate on them too.
		const gate = (options.failOn && options.failOn !== "none")
			? evaluateGate([...prodActive, ...embeddedActive], options.failOn, { eolResults, artifacts: imageState.artifacts })
			: { failed: false, reason: "" };
		// --fail-on eol cannot pass when the end of life of a declared runtime was not established.
		const eolGateOpen = !gate.failed && !maliciousActive.length && !newProd && String(options.failOn || '').split(',').map(s => s.trim()).includes('eol') && eolUndetermined.length > 0;
		if (eolGateOpen) {
			ui.section("Gate");
			console.log(chalk.yellow(`⚠ --fail-on eol: the end of life of ${[...new Set(eolUndetermined)].join(', ')} could not be established (no lifecycle data); the gate cannot pass.`));
			process.exitCode = 2;
		} else if (gate.failed || maliciousActive.length || newProd > 0) {
			ui.section("Gate");
			if (maliciousActive.length) console.log(chalk.red.bold(`✗ ${ui.count(maliciousActive.length, "known malicious package")} detected: always blocks`));
			if (gate.failed) console.log(chalk.red(`✗ --fail-on ${options.failOn}: ${gate.reason}`));
			if (newProd > 0) console.log(chalk.red(`✗ --fail-on-new: ${ui.count(newProd, "new production CVE finding")} since the baseline`));
			process.exitCode = 1;
		} else if (verbose) {
			ui.info(chalk.dim(`gate: no blocking finding`));
		}
	}
	if (verificationOutcome.exit2) {
		console.error(chalk.yellow(require('./lib/freshness/outcome').exitLine(verificationOutcome, options.lang)));
		process.exitCode = 2;
	}
	if (exportFailed) process.exitCode = 2;
	return {imageReferences:imageState.references,cveIds:[...new Set(cveMatches.map(m=>m.cve?.id).filter(id=>/^CVE-\d{4}-\d{4,7}$/.test(id||'')))]};
}

// mergeBySource now lives in lib/findings/merge.js (extracted to be unit-testable,
// and made alias-aware: the same advisory can arrive keyed by its CVE from one source
// and by its GHSA remoteId from another — see that module's header).
const { mergeBySource } = require("./lib/findings/merge");

} // end: regular scan / dedicated CLI commands
} // end: compiled-binary retire-mode guard (see top of file)
