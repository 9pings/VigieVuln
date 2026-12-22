'use strict';
// The configuration and cache directories the CLI uses for a test HOME (lib/cache/directory.js), with
// none of the XDG_* / VIGIEVULN_*_DIR variables set (scripts/run-tests.js unsets them).
const { appDirs } = require('../../lib/cache/directory');

const cacheDirOf = home => appDirs({ env: {}, home }).cache;
const configDirOf = home => appDirs({ env: {}, home }).config;
const configFileOf = home => require('node:path').join(configDirOf(home), 'config.json');

module.exports = { cacheDirOf, configDirOf, configFileOf };
