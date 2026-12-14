"use strict";

// What a CVE list refresh (download.js) keeps in the cache directory while it runs: its lock and its staging
// directory. Processes sharing a cache (parallel scans, containers mounting one directory) must leave them alone:
// only the refresh itself removes them, an abandoned lock by taking it over and the staging directory of a killed
// refresh once it has been idle long enough. Loaded at every CLI start: keep this module free of dependencies.
const REFRESH_LOCK = ".cve-refresh.lock";
const STAGING_PREFIX = ".cve-refresh-";
const isRefreshEntry = name => name === REFRESH_LOCK || name.startsWith(STAGING_PREFIX);

module.exports = { REFRESH_LOCK, STAGING_PREFIX, isRefreshEntry };
