/**
 * lib/config.js — persistent user config: config.json of the configuration directory
 * (~/.config/vigie-vuln/config.json on Linux; lib/cache/directory.js for every platform).
 *
 * Stores credentials and per-user preferences that should survive across runs.
 * Currently: NVD API key (so users don't have to re-export the env var).
 *
 * @author: N.BRAUN
 * @email: pp9ping@gmail.com
 */
const fs = require("fs");
const path = require("path");

// Resolved at each use: the environment, or a migration postponed at startup, decide (lib/cache/directory.js).
const configPath = () => require("./cache/directory").configFile();

function load() {
	// Twice: an old place read while another vigievuln moves the file out of it is gone at the second
	// resolution, which names the new place.
	// A file that exists and cannot be read (a directory created by root, wrong permissions) is said, never
	// read as an empty configuration: the keys, registries and proxy it holds would be silently dropped.
	for (let attempt = 0; attempt < 2; attempt++) {
		const file = configPath();
		let text;
		try { text = fs.readFileSync(file, "utf8"); }
		catch (error) {
			if (error.code === "ENOENT") continue;
			throw Object.assign(new Error(`cannot read the configuration ${file} (${error.code || error.message}): make it readable by this user, or choose another configuration directory with VIGIEVULN_CONFIG_DIR`),
				{ code: "VIGIEVULN_CONFIG_UNREADABLE" });
		}
		try { return JSON.parse(text); } catch { return {}; }
	}
	return {};
}

function save(cfg) {
	const file = configPath();
	fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
	// 0o600 so an API key isn't world-readable
	fs.writeFileSync(file, JSON.stringify(cfg, null, 2), { mode: 0o600 });
	try { fs.chmodSync(file, 0o600); } catch { /* ignore on platforms without chmod */ }
}

function set(key, value) {
	const cfg = load();
	if (value == null || value === "") delete cfg[key];
	else cfg[key] = value;
	save(cfg);
	return cfg;
}

function get(key) {
	return load()[key];
}

/** NVD API key resolution: env var first, then config.json. */
function getNvdApiKey() {
	return process.env.NVD_API_KEY || get("nvd_api_key") || null;
}

/**
 * Per-ecosystem custom registries (Nexus/Artifactory/JBoss, Verdaccio, devpi,
 * Gemfury, Athens, …) the user has configured. Stored under config key
 * `registries`: { <ecosystem>: [{ name, url, auth?, token? }] } where `auth` is
 * "user:pass" (→ Basic) and `token` is a Bearer token.
 *
 * Public registries (Maven Central, registry.npmjs.org, …) are intentionally
 * NOT stored here — callers append them as the final fallback so the user's
 * registries stay in priority order while the public one is always a safety net.
 */
function getRegistryMap() {
	const m = get("registries");
	return (m && typeof m === "object" && !Array.isArray(m)) ? m : {};
}

function getRegistries(ecosystem) {
	const list = getRegistryMap()[ecosystem];
	return Array.isArray(list) ? list : [];
}

function setRegistryMap(map) {
	return set("registries", map && Object.keys(map).length ? map : null);
}

function addRegistry(ecosystem, name, url, { auth = null, token = null } = {}) {
	const map = getRegistryMap();
	const list = (map[ecosystem] || []).filter(r => r.name !== name);
	list.push({ name, url, ...(auth ? { auth } : {}), ...(token ? { token } : {}) });
	map[ecosystem] = list;
	setRegistryMap(map);
	return list;
}

function removeRegistry(ecosystem, name) {
	const map = getRegistryMap();
	const before = (map[ecosystem] || []).length;
	map[ecosystem] = (map[ecosystem] || []).filter(r => r.name !== name);
	if (!map[ecosystem].length) delete map[ecosystem];
	setRegistryMap(map);
	return before !== (map[ecosystem]?.length || 0);
}

module.exports = {
	get CONFIG_PATH() { return configPath(); },
	get CONFIG_DIR() { return path.dirname(configPath()); },
	load,
	save,
	set,
	get,
	getNvdApiKey,
	getRegistryMap,
	getRegistries,
	setRegistryMap,
	addRegistry,
	removeRegistry,
};
